//! Storage: one schema on SQLite and Postgres through sqlx's `Any` driver.
//!
//! Queries are written once, in the SQL both backends accept (`$n`
//! placeholders, `RETURNING`, partial indexes, `ON CONFLICT`); only the
//! migrations differ per backend (`BLOB`/`BYTEA`, `INTEGER`/`BIGINT`).
//! Every operation runs in a transaction: writes take the organization row lock
//! first (the revision bump), reads run in a consistent snapshot.

mod admin;
mod analytics;
mod asks;
mod backup;
mod changes;
mod devices;
mod directory;
mod dns_filter_lock;
mod dns_lists;
mod dns_rules;
pub(crate) mod erase;
mod facts;
mod groups;
mod inspect;
mod invites;
mod logins;
mod netmaps;
mod orgs;
mod policies;
mod replicas;
mod retention;
mod scim;
mod tokens;
mod upkeep;
mod users;
mod webhooks;

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Instant;

use acequia_core::{Id, IdKind, LocalId, OrgId};
use sqlx::any::{AnyConnectOptions, AnyPoolOptions, AnyRow};
use sqlx::migrate::{MigrateError, Migrator};
use sqlx::{Any, AnyPool, Row as _, Transaction};

use crate::metrics::{CounterVec, Exposition, HistogramVec, SECONDS};
use crate::model::Timestamp;

pub(crate) use admin::{
    ExitRow, LockPolicy, PostureRow, ProfileRow, RequestRow, Settings, ShareRow, StoredLock,
    VersionMeta, VersionRow,
};
pub(crate) use analytics::{AnalyticsSettingsRow, DomainsFrom, MoreFrom};
pub(crate) use asks::AskRow;
pub use backup::MigrationRecord;
pub(crate) use changes::{Changed, Span};
pub(crate) use devices::NewDevice;
pub(crate) use dns_lists::DnsListRow;
pub(crate) use dns_rules::DnsRuleRow;
pub(crate) use erase::TextColumn;
pub(crate) use facts::{DeviceFact, PersonFact};
pub(crate) use inspect::{SchemaState, ServerConnections, existing};
pub(crate) use logins::{LoginOutcome, LoginRow};
pub(crate) use netmaps::Slot;
pub(crate) use scim::{ConnectionRow, ScimKey};
pub(crate) use tokens::{ActivityRow, Origin, TokenRow};
pub use tokens::{AuditRow, KeyUse};
pub(crate) use upkeep::ProofRow;
pub(crate) use webhooks::{
    Attempted, Claimed, DeliveryCounts, DeliveryRow, EventRow, PauseKind, WebhookRow, base32,
};

static SQLITE_MIGRATIONS: Migrator = sqlx::migrate!("./migrations/sqlite");
static POSTGRES_MIGRATIONS: Migrator = sqlx::migrate!("./migrations/postgres");

/// Database engine behind a [`Store`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backend {
    /// SQLite: single-node deployments.
    Sqlite,
    /// Postgres: replicated coordinators.
    Postgres,
}

impl Backend {
    /// Engine named by a database URL's scheme.
    ///
    /// # Errors
    ///
    /// [`StoreError::UnsupportedUrl`] for any other scheme.
    pub fn from_url(url: &str) -> Result<Self, StoreError> {
        let scheme = url.split_once(':').map_or("", |(scheme, _)| scheme);
        match scheme {
            "sqlite" => Ok(Self::Sqlite),
            "postgres" | "postgresql" => Ok(Self::Postgres),
            _ => Err(StoreError::UnsupportedUrl {
                scheme: scheme.to_owned(),
            }),
        }
    }

    const fn migrator(self) -> &'static Migrator {
        match self {
            Self::Sqlite => &SQLITE_MIGRATIONS,
            Self::Postgres => &POSTGRES_MIGRATIONS,
        }
    }

    /// `BEGIN` for transactions that write. SQLite takes the write lock up
    /// front so concurrent writers wait instead of failing on upgrade.
    const fn begin_write(self) -> &'static str {
        match self {
            Self::Sqlite => "BEGIN IMMEDIATE",
            Self::Postgres => "BEGIN",
        }
    }

    /// `BEGIN` for transactions that must see one consistent snapshot.
    const fn begin_snapshot(self) -> &'static str {
        match self {
            Self::Sqlite => "BEGIN",
            Self::Postgres => "BEGIN ISOLATION LEVEL REPEATABLE READ",
        }
    }
}

/// Why a storage operation failed. Never carries the database URL, which may
/// hold a password.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The URL names an unsupported engine.
    #[error("unsupported database URL scheme `{scheme}`; use sqlite: or postgres:")]
    UnsupportedUrl {
        /// The scheme found.
        scheme: String,
    },
    /// The database could not be reached or opened.
    #[error("cannot connect to the {backend:?} database")]
    Connect {
        /// Engine.
        backend: Backend,
        /// Driver error.
        #[source]
        source: sqlx::Error,
    },
    /// Migrations failed.
    #[error("cannot migrate the database schema")]
    Migrate(#[source] MigrateError),
    /// A statement failed.
    #[error("database error while trying to {op}")]
    Query {
        /// What was being done.
        op: &'static str,
        /// Driver error.
        #[source]
        source: sqlx::Error,
    },
    /// A transaction recorded directory changes without bumping the
    /// revision, so they would never reach the change log.
    #[error("directory changes recorded without a revision bump")]
    Unversioned,
    /// A stored value does not decode into its type.
    #[error("corrupt {what} in the database: {detail}")]
    Corrupt {
        /// Which value.
        what: &'static str,
        /// What is wrong.
        detail: String,
    },
}

impl StoreError {
    pub(crate) fn query(op: &'static str) -> impl FnOnce(sqlx::Error) -> Self {
        move |source| Self::Query { op, source }
    }

    pub(crate) fn corrupt(what: &'static str, detail: impl std::fmt::Display) -> Self {
        Self::Corrupt {
            what,
            detail: detail.to_string(),
        }
    }

    /// Whether a transaction lost a race with a concurrent one and may
    /// simply be run again (Postgres `serialization_failure` and
    /// `deadlock_detected`; SQLite serializes writers instead).
    pub(crate) fn is_retryable(&self) -> bool {
        matches!(self, Self::Query { source: sqlx::Error::Database(error), .. }
            if error.code().is_some_and(|code| code == "40001" || code == "40P01"))
    }

    /// Whether a statement failed on a unique constraint.
    pub(crate) fn is_unique_violation(&self) -> bool {
        matches!(self, Self::Query { source: sqlx::Error::Database(error), .. }
            if error.is_unique_violation())
    }
}

/// Connection pool to the coordinator database.
#[derive(Clone, Debug)]
pub struct Store {
    pool: AnyPool,
    backend: Backend,
    stats: Arc<StoreStats>,
}

/// How long transactions wait for a connection and stay open, by kind
/// (`read`, `write`, `snapshot`), and how they end.
#[derive(Debug)]
pub struct StoreStats {
    begin: HistogramVec<1>,
    held: HistogramVec<1>,
    ended: CounterVec<2>,
    begin_failed: CounterVec<1>,
}

impl Default for StoreStats {
    fn default() -> Self {
        Self {
            begin: HistogramVec::new(SECONDS),
            held: HistogramVec::new(SECONDS),
            ended: CounterVec::default(),
            begin_failed: CounterVec::default(),
        }
    }
}

impl StoreStats {
    /// How long transactions were held open, every kind together, and the
    /// bucket bounds.
    #[must_use]
    pub fn held(&self) -> (&'static [f64], crate::metrics::HistogramData) {
        let bounds = self.held.bounds();
        let mut total = crate::metrics::HistogramData {
            buckets: vec![0; bounds.len() + 1],
            count: 0,
            sum: 0.0,
        };
        for (_, data) in self.held.snapshot() {
            for (sum, bucket) in total.buckets.iter_mut().zip(&data.buckets) {
                *sum += bucket;
            }
            total.count += data.count;
            total.sum += data.sum;
        }
        (bounds, total)
    }

    /// Transactions of `kind` that ended with `outcome` (`commit`,
    /// `rollback`).
    #[must_use]
    pub fn ended(&self, kind: &'static str, outcome: &'static str) -> u64 {
        self.ended.get([kind, outcome])
    }

    /// Writes the database metrics of `store` (pool and transactions).
    pub fn render(&self, out: &mut Exposition, store: &Store) {
        let size = i64::from(store.pool.size());
        let idle = i64::try_from(store.pool.num_idle()).unwrap_or(i64::MAX);
        out.gauge(
            "acequia_coordinator_db_connections",
            "Database pool connections: idle, in use, and the configured maximum.",
            ["state"],
            [
                (["idle"], idle),
                (["used"], size.saturating_sub(idle).max(0)),
                (
                    ["max"],
                    i64::from(store.pool.options().get_max_connections()),
                ),
            ],
        );
        out.histogram(
            "acequia_coordinator_db_begin_seconds",
            "Time to get a connection and begin a transaction, by kind.",
            ["kind"],
            self.begin.bounds(),
            self.begin.snapshot(),
        );
        out.histogram(
            "acequia_coordinator_db_transaction_seconds",
            "Time transactions stayed open, by kind.",
            ["kind"],
            self.held.bounds(),
            self.held.snapshot(),
        );
        out.counter(
            "acequia_coordinator_db_transactions",
            "Transactions by kind and outcome (commit, rollback).",
            ["kind", "outcome"],
            self.ended.snapshot(),
        );
        out.counter(
            "acequia_coordinator_db_begin_failures",
            "Transactions that could not begin (no connection, database down), by kind.",
            ["kind"],
            self.begin_failed.snapshot(),
        );
    }
}

/// Times one transaction; records how it ended when dropped.
#[derive(Debug)]
struct TxTimer {
    stats: Arc<StoreStats>,
    kind: &'static str,
    started: Instant,
    committed: bool,
}

impl Drop for TxTimer {
    fn drop(&mut self) {
        self.stats
            .held
            .observe_duration([self.kind], self.started.elapsed());
        let outcome = if self.committed { "commit" } else { "rollback" };
        self.stats.ended.inc([self.kind, outcome]);
    }
}

impl Store {
    /// Connects to `url` (`sqlite:…` or `postgres://…`). An in-memory SQLite
    /// database (`sqlite::memory:`) uses one long-lived connection, since
    /// each connection would otherwise see its own empty database.
    ///
    /// # Errors
    ///
    /// [`StoreError`] when the URL is unsupported or the database is
    /// unreachable.
    pub async fn connect(url: &str, max_connections: u32) -> Result<Self, StoreError> {
        sqlx::any::install_default_drivers();
        let backend = Backend::from_url(url)?;
        let connect = |source| StoreError::Connect { backend, source };
        let options = AnyConnectOptions::from_str(url).map_err(connect)?;
        let in_memory = backend == Backend::Sqlite && url.contains(":memory:");
        let pool = if in_memory {
            AnyPoolOptions::new()
                .max_connections(1)
                .min_connections(1)
                .idle_timeout(None)
                .max_lifetime(None)
        } else {
            AnyPoolOptions::new().max_connections(max_connections.max(1))
        }
        .connect_with(options)
        .await
        .map_err(connect)?;
        Ok(Self {
            pool,
            backend,
            stats: Arc::default(),
        })
    }

    /// Applies pending migrations.
    ///
    /// # Errors
    ///
    /// [`StoreError::Migrate`] when a migration fails or an applied one was
    /// changed.
    pub async fn migrate(&self) -> Result<(), StoreError> {
        self.backend
            .migrator()
            .run(&self.pool)
            .await
            .map_err(StoreError::Migrate)
    }

    /// Database engine.
    #[must_use]
    pub const fn backend(&self) -> Backend {
        self.backend
    }

    /// Transaction timings of this pool.
    #[must_use]
    pub fn stats(&self) -> &StoreStats {
        &self.stats
    }

    /// Begins a transaction of `kind` with `begin`, timing it.
    async fn begin(
        &self,
        kind: &'static str,
        begin: &'static str,
        what: &'static str,
    ) -> Result<Tx, StoreError> {
        let started = Instant::now();
        let inner = match self.pool.begin_with(begin).await {
            Ok(inner) => inner,
            Err(error) => {
                self.stats.begin_failed.inc([kind]);
                return Err(StoreError::query(what)(error));
            }
        };
        self.stats.begin.observe_duration([kind], started.elapsed());
        Ok(Tx::new(
            inner,
            TxTimer {
                stats: Arc::clone(&self.stats),
                kind,
                started: Instant::now(),
                committed: false,
            },
        ))
    }

    /// Closes every connection.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    /// Rows per table of the schema: for operators and for checking what a
    /// code path writes.
    ///
    /// # Errors
    ///
    /// [`StoreError::Query`] when the catalog or a table cannot be read.
    pub async fn table_rows(&self) -> Result<BTreeMap<String, i64>, StoreError> {
        let catalog = match self.backend {
            Backend::Sqlite => {
                "SELECT name FROM sqlite_master WHERE type = 'table' \
                 AND name NOT LIKE 'sqlite_%'"
            }
            Backend::Postgres => {
                "SELECT CAST(table_name AS TEXT) AS name FROM information_schema.tables \
                 WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'"
            }
        };
        let names: Vec<String> = sqlx::query(catalog)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::query("list tables"))?
            .iter()
            .map(|row| row.get_text("name"))
            .collect::<Result<_, _>>()?;
        let mut rows = BTreeMap::new();
        for name in names {
            // Names come from the catalog, never from input.
            let sql = sqlx::AssertSqlSafe(format!("SELECT COUNT(*) AS n FROM \"{name}\""));
            let count = sqlx::query(sql)
                .fetch_one(&self.pool)
                .await
                .map_err(StoreError::query("count rows"))?
                .get_int("n")?;
            rows.insert(name, count);
        }
        Ok(rows)
    }

    /// Starts a transaction that writes.
    pub(crate) async fn write(&self) -> Result<Tx, StoreError> {
        self.begin(
            "write",
            self.backend.begin_write(),
            "begin a write transaction",
        )
        .await
    }

    /// Starts a transaction that reads one snapshot and writes rows no other
    /// transaction of the same device races on (netmap state).
    pub(crate) async fn snapshot_write(&self) -> Result<Tx, StoreError> {
        let begin = match self.backend {
            Backend::Sqlite => Backend::Sqlite.begin_write(),
            Backend::Postgres => Backend::Postgres.begin_snapshot(),
        };
        self.begin("snapshot", begin, "begin a snapshot transaction")
            .await
    }

    /// Starts a transaction whose reads all see one snapshot.
    pub(crate) async fn read(&self) -> Result<Tx, StoreError> {
        self.begin(
            "read",
            self.backend.begin_snapshot(),
            "begin a read transaction",
        )
        .await
    }
}

/// An open transaction. Dropping it without [`Tx::commit`] rolls back.
#[derive(Debug)]
pub(crate) struct Tx {
    inner: Transaction<'static, Any>,
    /// The organization and revision [`Tx::bump_revision`] moved to.
    bumped: Option<(OrgId, u64)>,
    /// Changes for the change log, written on commit.
    changes: BTreeSet<Changed>,
    timer: TxTimer,
}

impl Tx {
    fn new(inner: Transaction<'static, Any>, timer: TxTimer) -> Self {
        Self {
            inner,
            bumped: None,
            changes: BTreeSet::new(),
            timer,
        }
    }

    /// Runs a statement without parameters or results (savepoints).
    async fn execute_raw(
        &mut self,
        sql: &'static str,
        what: &'static str,
    ) -> Result<(), StoreError> {
        sqlx::raw_sql(sql)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query(what))?;
        Ok(())
    }

    /// The revision this transaction bumped the directory to, if it did.
    pub(crate) const fn bumped_revision(&self) -> Option<u64> {
        match self.bumped {
            Some((_, revision)) => Some(revision),
            None => None,
        }
    }

    /// Writes the recorded changes under the bumped revision, then commits.
    pub(crate) async fn commit(mut self) -> Result<(), StoreError> {
        self.flush_changes().await?;
        self.inner
            .commit()
            .await
            .map_err(StoreError::query("commit"))?;
        self.timer.committed = true;
        Ok(())
    }
}

/// Column encodings shared by every table.
pub(crate) fn org_blob(org: OrgId) -> Vec<u8> {
    org.as_bytes().to_vec()
}

pub(crate) fn local_blob<K: IdKind>(id: Id<K>) -> Vec<u8> {
    id.local().as_bytes().to_vec()
}

pub(crate) fn count(value: i64, what: &'static str) -> Result<u32, StoreError> {
    u32::try_from(value).map_err(|_| StoreError::corrupt(what, value))
}

pub(crate) fn flag(value: bool) -> i64 {
    i64::from(value)
}

/// Typed column access with corruption errors instead of panics.
pub(crate) trait RowExt {
    fn get_blob(&self, column: &'static str) -> Result<Vec<u8>, StoreError>;
    fn get_opt_blob(&self, column: &'static str) -> Result<Option<Vec<u8>>, StoreError>;
    fn get_text(&self, column: &'static str) -> Result<String, StoreError>;
    fn get_opt_text(&self, column: &'static str) -> Result<Option<String>, StoreError>;
    fn get_int(&self, column: &'static str) -> Result<i64, StoreError>;
    fn get_opt_int(&self, column: &'static str) -> Result<Option<i64>, StoreError>;

    fn get_flag(&self, column: &'static str) -> Result<bool, StoreError> {
        match self.get_int(column)? {
            0 => Ok(false),
            1 => Ok(true),
            other => Err(StoreError::corrupt(column, other)),
        }
    }

    fn get_time(&self, column: &'static str) -> Result<Timestamp, StoreError> {
        self.get_int(column).map(Timestamp)
    }

    fn get_opt_time(&self, column: &'static str) -> Result<Option<Timestamp>, StoreError> {
        Ok(self.get_opt_int(column)?.map(Timestamp))
    }

    fn get_bytes<const N: usize>(&self, column: &'static str) -> Result<[u8; N], StoreError> {
        let blob = self.get_blob(column)?;
        <[u8; N]>::try_from(blob.as_slice())
            .map_err(|_| StoreError::corrupt(column, format!("{} bytes, expected {N}", blob.len())))
    }

    fn get_local(&self, column: &'static str) -> Result<LocalId, StoreError> {
        self.get_bytes::<16>(column).map(LocalId::from)
    }

    /// Id of kind `K` in `org`, from a local-id column.
    fn get_id<K: IdKind>(&self, org: OrgId, column: &'static str) -> Result<Id<K>, StoreError> {
        self.get_local(column).map(|local| Id::new(org, local))
    }
}

impl RowExt for AnyRow {
    fn get_blob(&self, column: &'static str) -> Result<Vec<u8>, StoreError> {
        self.try_get(column)
            .map_err(|error| StoreError::corrupt(column, error))
    }

    fn get_opt_blob(&self, column: &'static str) -> Result<Option<Vec<u8>>, StoreError> {
        self.try_get(column)
            .map_err(|error| StoreError::corrupt(column, error))
    }

    fn get_text(&self, column: &'static str) -> Result<String, StoreError> {
        self.try_get(column)
            .map_err(|error| StoreError::corrupt(column, error))
    }

    fn get_opt_text(&self, column: &'static str) -> Result<Option<String>, StoreError> {
        self.try_get(column)
            .map_err(|error| StoreError::corrupt(column, error))
    }

    fn get_int(&self, column: &'static str) -> Result<i64, StoreError> {
        self.try_get(column)
            .map_err(|error| StoreError::corrupt(column, error))
    }

    fn get_opt_int(&self, column: &'static str) -> Result<Option<i64>, StoreError> {
        self.try_get(column)
            .map_err(|error| StoreError::corrupt(column, error))
    }
}
