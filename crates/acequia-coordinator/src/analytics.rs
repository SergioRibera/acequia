//! Organization analytics (docs/analytics.md): the separate store nodes'
//! hourly reports land in, their ingestion, the queries administrators
//! and data teams run, and the store's upkeep.
//!
//! The settings live in the directory database (each change is a policy
//! version, `store::analytics`); everything reported lives in
//! [`AnalyticsStore`], its own pool with its own migrations
//! (`migrations/analytics/{sqlite,postgres}`): a second SQLite file beside
//! `coordinator.db`, or the schema [`SCHEMA`] of the Postgres database
//! (partitioned by time there, so expired data is dropped whole).
//!
//! No stored row holds an address, a name that was not blocked, an owner,
//! or a pair of devices: hourly and daily counters per organization,
//! group, list, allowed-domain entry or blocked name, per-device daily
//! counters only while the organization keeps them, and per cell the
//! buckets of a keyed hash of its owners (a lower bound of the people
//! behind it, for the `k` threshold).

mod erase;
mod ingest;
mod maintain;
pub(crate) mod metric;
pub mod parquet;
pub(crate) mod query;
mod schema;
pub(crate) mod snapshot;

use std::collections::HashSet;
use std::str::FromStr;
use std::sync::Mutex;

use acequia_core::control::admin::{AnalyticsSettingsSpec, SENSITIVE_RETENTION_MAX};
use acequia_core::control::analytics::{
    AnalyticsPolicy, DOMAIN_CONNECTIVITY, DOMAIN_DNS, DOMAIN_EXIT, DOMAIN_INVENTORY, DOMAIN_POLICY,
    DOMAIN_TRAFFIC, DnsLevel, DomainLevel, HourStamp, READERS_AUDITORS, READERS_NETWORK_ADMINS,
    READERS_OWNERS, SHOWS_FEW,
};
use acequia_core::{BlocklistFormat, OrgSigningKey, UserId};
use sqlx::any::{AnyConnectOptions, AnyPoolOptions};
use sqlx::migrate::Migrator;
use sqlx::{Any, AnyPool, Transaction};
use zeroize::Zeroizing;

pub(crate) use erase::Row as AnalyticsRow;

pub use crate::service::analytics::{Presence, RelayUsage, SessionEnd};
pub use ingest::{AnalyticsAckOutcome, FlushReport, Flushed};
pub(crate) use ingest::{FlushContext, Ingest, Pending};
pub use maintain::MaintenanceReport;
pub use schema::SCHEMA;

use crate::store::{
    AnalyticsSettingsRow, Backend, MigrationRecord, RowExt as _, SchemaState, StoreError,
};

static SQLITE_MIGRATIONS: Migrator = sqlx::migrate!("./migrations/analytics/sqlite");
static POSTGRES_MIGRATIONS: Migrator = sqlx::migrate!("./migrations/analytics/postgres");

/// Table of applied analytics migrations.
const MIGRATIONS_TABLE: &str = "_analytics_migrations";

/// Hours the coordinator accepts a report for, behind its clock.
pub const ACCEPT_HOURS_BEHIND: u32 = 7 * 24;
/// Hours a report may run ahead of the coordinator's clock.
pub const ACCEPT_HOURS_AHEAD: u32 = 1;
/// Largest counter one device may report for one hour; a section above
/// it is refused as implausible (about 100 lookups a second all hour).
pub const DEVICE_HOUR_CAP: u32 = 360_000;
/// Hourly rows are kept this many days, then only daily rollups.
pub const HOURLY_DAYS: u32 = acequia_core::control::admin::HOURLY_DAYS;

/// Bucket count of the owner sketch: cells count distinct buckets.
pub(crate) const OWNER_BUCKETS: u8 = 64;

/// The group id of organization totals.
pub(crate) const ORG_TOTAL: [u8; 16] = [0; 16];

/// The analytics store: its own pool and migrations.
#[derive(Debug)]
pub struct AnalyticsStore {
    pool: AnyPool,
    backend: Backend,
    /// Partitions known to exist (Postgres), by table and first bucket.
    partitions: Mutex<HashSet<(&'static str, i64)>>,
}

impl AnalyticsStore {
    /// Connects to `url` (`sqlite:…` or `postgres://…`); an in-memory
    /// SQLite database keeps one connection.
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
        };
        let pool = if backend == Backend::Postgres {
            pool.after_connect(|connection, _| Box::pin(schema::enter(connection)))
        } else {
            pool
        }
        .connect_with(options)
        .await
        .map_err(connect)?;
        Ok(Self {
            pool,
            backend,
            partitions: Mutex::default(),
        })
    }

    /// Applies pending migrations. A new SQLite file is set to vacuum
    /// incrementally first, so retention deletes give space back; on
    /// Postgres the tables get a schema of their own ([`SCHEMA`]).
    ///
    /// # Errors
    ///
    /// [`StoreError::Migrate`] when a migration fails or an applied one was
    /// changed.
    pub async fn migrate(&self) -> Result<(), StoreError> {
        if self.backend == Backend::Sqlite {
            // Takes effect only on an empty file: before the first table.
            sqlx::raw_sql("PRAGMA auto_vacuum = INCREMENTAL")
                .execute(&self.pool)
                .await
                .map_err(StoreError::query("set the analytics file to vacuum"))?;
        }
        if self.backend == Backend::Postgres {
            schema::prepare(&self.pool).await?;
        }
        let shipped = match self.backend {
            Backend::Sqlite => &SQLITE_MIGRATIONS,
            Backend::Postgres => &POSTGRES_MIGRATIONS,
        };
        let mut migrator = Migrator::with_migrations(shipped.iter().cloned().collect());
        migrator.dangerous_set_table_name(MIGRATIONS_TABLE);
        migrator.run(&self.pool).await.map_err(StoreError::Migrate)
    }

    /// Database engine.
    #[must_use]
    pub const fn backend(&self) -> Backend {
        self.backend
    }

    /// How the schema compares with this build's; `None` without tables.
    pub(crate) async fn schema_state(&self) -> Result<Option<SchemaState>, StoreError> {
        let catalog = match self.backend {
            Backend::Sqlite => "SELECT COUNT(*) AS n FROM sqlite_master WHERE name = $1",
            Backend::Postgres => {
                "SELECT COUNT(*) AS n FROM information_schema.tables \
                 WHERE table_schema = current_schema() AND table_name = $1"
            }
        };
        let tables = sqlx::query(catalog)
            .bind(MIGRATIONS_TABLE)
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::query("look for the analytics tables"))?
            .get_int("n")?;
        if tables == 0 {
            return Ok(None);
        }
        let sql = sqlx::AssertSqlSafe(format!(
            "SELECT version, checksum FROM {MIGRATIONS_TABLE} WHERE success ORDER BY version"
        ));
        let applied = sqlx::query(sql)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::query("read the applied migrations"))?
            .iter()
            .map(|row| {
                Ok(MigrationRecord {
                    version: row.get_int("version")?,
                    checksum: row.get_blob("checksum")?,
                })
            })
            .collect::<Result<Vec<_>, StoreError>>()?;
        let shipped = match self.backend {
            Backend::Sqlite => &SQLITE_MIGRATIONS,
            Backend::Postgres => &POSTGRES_MIGRATIONS,
        };
        let known = shipped
            .iter()
            .map(|migration| MigrationRecord {
                version: migration.version,
                checksum: migration.checksum.to_vec(),
            })
            .collect();
        Ok(Some(SchemaState::new(&applied, known)))
    }

    /// Closes every connection.
    pub async fn close(&self) {
        self.pool.close().await;
    }

    async fn write(&self) -> Result<Transaction<'static, Any>, StoreError> {
        let begin = match self.backend {
            Backend::Sqlite => "BEGIN IMMEDIATE",
            Backend::Postgres => "BEGIN",
        };
        self.pool
            .begin_with(begin)
            .await
            .map_err(StoreError::query("begin an analytics write"))
    }

    async fn read(&self) -> Result<Transaction<'static, Any>, StoreError> {
        let begin = match self.backend {
            Backend::Sqlite => "BEGIN",
            Backend::Postgres => "BEGIN ISOLATION LEVEL REPEATABLE READ",
        };
        self.pool
            .begin_with(begin)
            .await
            .map_err(StoreError::query("begin an analytics read"))
    }

    /// Rows per table, for operators and tests.
    ///
    /// # Errors
    ///
    /// [`StoreError::Query`].
    pub async fn table_rows(&self) -> Result<std::collections::BTreeMap<String, i64>, StoreError> {
        let mut rows = std::collections::BTreeMap::new();
        for table in maintain::TABLES
            .iter()
            .map(|table| table.name)
            .chain(schema::OTHER_TABLES)
        {
            let sql = sqlx::AssertSqlSafe(format!("SELECT COUNT(*) AS n FROM {table}"));
            let count = sqlx::query(sql)
                .fetch_one(&self.pool)
                .await
                .map_err(StoreError::query("count analytics rows"))?
                .get_int("n")?;
            rows.insert(table.to_owned(), count);
        }
        Ok(rows)
    }

    /// The sum of `table.column` over organization totals: for tests.
    ///
    /// # Errors
    ///
    /// [`StoreError::Query`].
    pub async fn org_total(&self, table: &str, column: &str) -> Result<i64, StoreError> {
        let valid = |name: &str| name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
        if !valid(table) || !valid(column) {
            return Ok(0);
        }
        let sql = sqlx::AssertSqlSafe(format!(
            "SELECT CAST(COALESCE(SUM({column}), 0) AS BIGINT) AS v FROM {table} WHERE group_id = $1"
        ));
        sqlx::query(sql)
            .bind(ORG_TOTAL.to_vec())
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::query("sum analytics"))?
            .get_int("v")
    }

    /// Every text value stored in `table.column`: for tests that check
    /// nothing but blocked names and list ids is stored.
    ///
    /// # Errors
    ///
    /// [`StoreError::Query`].
    pub async fn texts(&self, table: &str, column: &str) -> Result<Vec<String>, StoreError> {
        let valid = |name: &str| {
            name.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        if !valid(table) || !valid(column) {
            return Ok(Vec::new());
        }
        let sql = sqlx::AssertSqlSafe(format!("SELECT {column} AS v FROM {table}"));
        sqlx::query(sql)
            .fetch_all(&self.pool)
            .await
            .map_err(StoreError::query("read analytics texts"))?
            .iter()
            .map(|row| row.get_text("v"))
            .collect()
    }
}

/// The settings in force and their history, as the coordinator judges
/// reports against them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SettingsHistory {
    rows: Vec<AnalyticsSettingsRow>,
}

impl From<Vec<AnalyticsSettingsRow>> for SettingsHistory {
    fn from(rows: Vec<AnalyticsSettingsRow>) -> Self {
        Self { rows }
    }
}

impl SettingsHistory {
    /// The settings in force now.
    pub(crate) fn current(&self) -> Option<&AnalyticsSettingsRow> {
        self.rows.last()
    }

    /// The DNS level in force at `at` (Unix seconds): the last change
    /// applied by then once its level took effect; before a rise took
    /// effect, the level before it.
    pub(crate) fn dns_at(&self, at: i64) -> DnsLevel {
        let mut level = DnsLevel::Off;
        for row in self.rows.iter().take_while(|row| row.applied_at <= at) {
            if row.dns_from <= at || row.spec.dns <= level {
                level = row.spec.dns;
            }
        }
        level
    }

    /// The DNS level a report may carry for `hour`: the lower of the
    /// levels in force at its start and its end, so neither a rise before
    /// its time nor a lowering during the hour lets more in.
    pub(crate) fn dns_for_hour(&self, hour: HourStamp) -> DnsLevel {
        let start = hour.start_secs();
        self.dns_at(start).min(self.dns_at(start + 3_599))
    }

    /// The level of domain `code` (connectivity, traffic or
    /// policy) in force at `at`, as [`SettingsHistory::dns_at`] decides
    /// DNS's.
    pub(crate) fn level_at(&self, code: u16, at: i64) -> u8 {
        let mut level = 0u8;
        for row in self.rows.iter().take_while(|row| row.applied_at <= at) {
            let (next, from) = domain_of(row, code);
            if from <= at || next <= level {
                level = next;
            }
        }
        level
    }

    /// The level of domain `code` a report may carry for `hour` (the lower
    /// of the levels at its start and end).
    pub(crate) fn level_for_hour(&self, code: u16, hour: HourStamp) -> u8 {
        if code == DOMAIN_DNS {
            return self.dns_for_hour(hour).code();
        }
        let start = hour.start_secs();
        self.level_at(code, start)
            .min(self.level_at(code, start + 3_599))
    }

    /// Whether anything at all may be reported for `hour`.
    pub(crate) fn collects_in(&self, hour: HourStamp) -> bool {
        [
            DOMAIN_DNS,
            DOMAIN_CONNECTIVITY,
            DOMAIN_TRAFFIC,
            DOMAIN_POLICY,
            DOMAIN_EXIT,
            DOMAIN_INVENTORY,
        ]
        .into_iter()
        .any(|code| self.level_for_hour(code, hour) > 0)
    }

    /// Whether per-device data was kept at `at`.
    pub(crate) fn per_device_at(&self, at: i64) -> bool {
        self.rows
            .iter()
            .take_while(|row| row.applied_at <= at)
            .last()
            .is_some_and(|row| row.spec.per_device)
    }
}

/// The policy nodes are pushed for `settings` (version zero, nothing
/// collected, when none were ever set).
pub(crate) fn policy_of(settings: Option<&AnalyticsSettingsRow>) -> AnalyticsPolicy {
    let spec = settings.map_or_else(AnalyticsSettingsSpec::default, |row| row.spec.clone());
    let mut domains = vec![DomainLevel {
        code: DOMAIN_DNS,
        level: spec.dns.code(),
        from: settings.map_or(0, |row| row.dns_from),
    }];
    if let Some(row) = settings {
        // Older nodes ignore the codes they do not know; a domain that was
        // never turned on is left out.
        for code in [
            DOMAIN_CONNECTIVITY,
            DOMAIN_TRAFFIC,
            DOMAIN_POLICY,
            DOMAIN_EXIT,
            DOMAIN_INVENTORY,
        ] {
            let (level, from) = domain_of(row, code);
            if level > 0 || from > 0 {
                domains.push(DomainLevel { code, level, from });
            }
        }
    }
    if spec.shows_few() && domains.iter().any(|domain| domain.level > 0) {
        domains.push(DomainLevel {
            code: SHOWS_FEW,
            level: 1,
            from: 0,
        });
    }
    AnalyticsPolicy {
        version: settings.map_or(0, |row| row.version),
        domains,
        per_device: spec.per_device,
        retention_days: spec.retention_days,
        purpose: spec.purpose,
        readers: READERS_OWNERS | READERS_NETWORK_ADMINS | READERS_AUDITORS,
    }
}

/// When a change from `before` to `after` applied at `now` takes its DNS
/// level: a rise to counts at the next full hour, a rise to blocked names
/// [`DOMAINS_DELAY_HOURS`](acequia_core::control::admin::DOMAINS_DELAY_HOURS)
/// later and then at a full hour, a lowering at once, the same level when
/// it already did.
pub(crate) fn dns_from(before: Option<&AnalyticsSettingsRow>, after: DnsLevel, now: i64) -> i64 {
    let previous = before.map_or(DnsLevel::Off, |row| row.spec.dns);
    let next_hour = |at: i64| HourStamp::of_secs(at).next().start_secs();
    if after < previous {
        return now;
    }
    if after == previous {
        return before.map_or(now, |row| row.dns_from);
    }
    if after.domains() {
        let delay = i64::from(acequia_core::control::admin::DOMAINS_DELAY_HOURS) * 3_600;
        let at = now.saturating_add(delay);
        // Already on a full hour: from then.
        if at % 3_600 == 0 { at } else { next_hour(at) }
    } else {
        next_hour(now)
    }
}

/// The level and start of domain `code` in a settings row.
pub(crate) fn domain_of(row: &AnalyticsSettingsRow, code: u16) -> (u8, i64) {
    match code {
        DOMAIN_DNS => (row.spec.dns.code(), row.dns_from),
        DOMAIN_CONNECTIVITY => (
            u8::from(row.domains.connectivity),
            row.domains_from.connectivity,
        ),
        DOMAIN_TRAFFIC => (row.domains.traffic.code(), row.domains_from.traffic),
        DOMAIN_POLICY => (u8::from(row.domains.policy), row.domains_from.policy),
        DOMAIN_EXIT => (u8::from(row.more.exit), row.more_from.exit),
        DOMAIN_INVENTORY => (u8::from(row.more.inventory), row.more_from.inventory),
        _ => (0, 0),
    }
}

/// When domain `code` takes level `after`, changed from the row before at
/// `now`: a rise at the next full hour (`content`: a day after members
/// were told, then at a full hour), a lowering at once, an unchanged level
/// when it already did.
pub(crate) fn level_from(
    before: Option<&AnalyticsSettingsRow>,
    code: u16,
    after: u8,
    content: bool,
    now: i64,
) -> i64 {
    let (previous, previous_from) = before.map_or((0, now), |row| domain_of(row, code));
    let next_hour = |at: i64| HourStamp::of_secs(at).next().start_secs();
    if after < previous {
        return now;
    }
    if after == previous {
        return before.map_or(now, |_| previous_from);
    }
    if content {
        let delay = i64::from(acequia_core::control::admin::DOMAINS_DELAY_HOURS) * 3_600;
        let at = now.saturating_add(delay);
        if at % 3_600 == 0 { at } else { next_hour(at) }
    } else {
        next_hour(now)
    }
}

/// Days kept of data of `tier`, under the organization's retention.
pub(crate) fn retention_days(spec: &AnalyticsSettingsSpec, sensitive: bool) -> u32 {
    let days = u32::from(spec.retention_days);
    if sensitive {
        days.min(u32::from(SENSITIVE_RETENTION_MAX))
    } else {
        days
    }
}

/// Hashes owners into the sketch's buckets with a key only replicas hold
/// (derived from the organization key), so the stored buckets cannot be
/// mapped back to people by reading the database.
#[derive(Clone)]
pub(crate) struct OwnerBuckets {
    key: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for OwnerBuckets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnerBuckets(<redacted>)")
    }
}

impl OwnerBuckets {
    pub(crate) fn new(org_key: &OrgSigningKey) -> Self {
        let secret = Zeroizing::new(org_key.to_secret());
        Self {
            key: Zeroizing::new(blake3::derive_key(
                "acequia 2026-12-22 analytics owner buckets",
                secret.as_slice(),
            )),
        }
    }

    /// The bucket of `owner` (a device without owner counts as its own
    /// person, by its device id).
    pub(crate) fn bucket(&self, owner: &[u8; 16]) -> u8 {
        let hash = blake3::keyed_hash(&self.key, owner);
        hash.as_bytes()[0] % OWNER_BUCKETS
    }
}

/// The stable id of a blocklist source (its URL and format), as rows and
/// the API name it: 16 hex digits of a hash, so the URL (whose path may
/// hold a token) is never stored.
#[must_use]
pub fn source_id(url: &str, format: BlocklistFormat) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("acequia 2026-12-22 analytics list source");
    hasher.update(url.as_bytes());
    hasher.update(&[0]);
    hasher.update(format_name(format).as_bytes());
    let hash = hasher.finalize();
    let hex = hash.to_hex();
    hex.as_str()[..16].to_owned()
}

/// A source's label: the origin of its URL and its format.
#[must_use]
pub fn source_label(url: &str, format: BlocklistFormat) -> String {
    format!("{} ({})", acequia_dns::UrlOrigin(url), format_name(format))
}

const fn format_name(format: BlocklistFormat) -> &'static str {
    match format {
        BlocklistFormat::Hosts => "hosts",
        BlocklistFormat::Domains => "domains",
        BlocklistFormat::Adblock => "adblock",
    }
}

/// An owner's bytes for [`OwnerBuckets::bucket`].
pub(crate) fn owner_bytes(owner: Option<UserId>, device: acequia_core::DeviceId) -> [u8; 16] {
    owner.map_or_else(
        || *device.local().as_bytes(),
        |user| *user.local().as_bytes(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(version: u32, dns: DnsLevel, applied_at: i64, dns_from: i64) -> AnalyticsSettingsRow {
        AnalyticsSettingsRow {
            version,
            spec: AnalyticsSettingsSpec {
                dns,
                ..AnalyticsSettingsSpec::default()
            },
            applied_at,
            dns_from,
            domains: acequia_core::control::admin::AnalyticsDomainsSpec::default(),
            domains_from: crate::store::DomainsFrom::default(),
            more: acequia_core::control::admin::AnalyticsMoreDomainsSpec::default(),
            more_from: crate::store::MoreFrom::default(),
        }
    }

    #[test]
    fn rises_wait_and_lowerings_apply_at_once() {
        let hour = 3_600;
        let counts = row(
            1,
            DnsLevel::Counts,
            100,
            dns_from(None, DnsLevel::Counts, 100),
        );
        assert_eq!(counts.dns_from, hour);
        let first = SettingsHistory::from(vec![counts.clone()]);
        let domains_from = dns_from(Some(&counts), DnsLevel::CountsAndDomains, 2 * hour + 5);
        assert_eq!(domains_from, 27 * hour);
        let raised = SettingsHistory::from(vec![
            counts.clone(),
            row(2, DnsLevel::CountsAndDomains, 2 * hour + 5, domains_from),
        ]);
        assert_eq!(first.dns_for_hour(HourStamp(0)), DnsLevel::Off);
        assert_eq!(first.dns_for_hour(HourStamp(1)), DnsLevel::Counts);
        assert_eq!(raised.dns_for_hour(HourStamp(5)), DnsLevel::Counts);
        assert_eq!(
            raised.dns_for_hour(HourStamp(27)),
            DnsLevel::CountsAndDomains
        );
        let lowered_at = 30 * hour + 600;
        let lowered = SettingsHistory::from(vec![
            counts,
            row(2, DnsLevel::CountsAndDomains, 2 * hour + 5, domains_from),
            row(3, DnsLevel::Counts, lowered_at, lowered_at),
        ]);
        // The hour of the lowering takes only counts.
        assert_eq!(lowered.dns_for_hour(HourStamp(30)), DnsLevel::Counts);
        assert_eq!(
            lowered.dns_for_hour(HourStamp(29)),
            DnsLevel::CountsAndDomains
        );
    }

    #[test]
    fn sources_never_carry_their_url() {
        let id = source_id(
            "https://lists.example/secret-token/ads.txt",
            BlocklistFormat::Hosts,
        );
        assert_eq!(id.len(), 16);
        assert!(!id.contains("secret"));
        assert_eq!(
            source_label(
                "https://lists.example/secret-token/ads.txt",
                BlocklistFormat::Hosts
            ),
            "https://lists.example (hosts)"
        );
    }
}
