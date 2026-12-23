//! The databases: reachable, at this build's schema, of the configured
//! organization, and with connections for every pool.

use std::time::Duration;

use acequia_core::control::admin::Role;

use super::{Diagnosis, Held, chain};
use crate::analytics::AnalyticsStore;
use crate::config::Settings;
use crate::model::Timestamp;
use crate::store::{Backend, SchemaState, ServerConnections, Store, StoreError, existing};

const AREA: &str = "database";
const ANALYTICS: &str = "analytics store";
const CLOCK: &str = "clock";

/// Longest wait for a database that does not answer.
const PATIENCE: Duration = Duration::from_secs(10);

/// Seconds of difference between clocks worth a warning, and those that
/// break sign-ins and expiries.
const DRIFT_WARNING: u64 = 5;
const DRIFT_ERROR: u64 = 60;

/// Connections besides the pools: two command-line runs at once, a dump and
/// an exporter.
const OTHER_CONNECTIONS: i64 = 7;

pub(super) async fn check(
    settings: &Settings,
    now: Timestamp,
    out: &mut Diagnosis,
) -> Option<Held> {
    let store = connect(&settings.database_url, AREA, out, |url| async move {
        Store::connect(&url, 1).await
    })
    .await?;
    let held = match store.schema_state().await {
        Ok(state) if schema(&state, AREA, out) => {
            match organization(&store, settings, now, out).await {
                Ok(held) => held,
                Err(error) => {
                    unreadable(&error, out);
                    None
                }
            }
        }
        Ok(_) => None,
        Err(error) => {
            out.error(
                AREA,
                chain(&error),
                "it is not a coordinator's database: run `acequia-coordinator init` or correct \
                 database.url",
            );
            None
        }
    };
    if let Err(error) = clocks(&store, now, out).await {
        unreadable(&error, out);
    }
    match store.server_connections().await {
        Ok(Some(server)) => {
            connections(
                settings,
                server,
                held.as_ref().map_or(1, |held| held.replicas),
                out,
            );
        }
        Ok(None) => {}
        Err(error) => unreadable(&error, out),
    }
    store.close().await;
    analytics(settings, out).await;
    held
}

fn unreadable(error: &StoreError, out: &mut Diagnosis) {
    out.error(
        AREA,
        chain(error),
        "check the database server and the rights of the coordinator's role",
    );
}

/// Opens an existing database, or says why not.
async fn connect<S, F>(
    url: &str,
    area: &'static str,
    out: &mut Diagnosis,
    open: impl FnOnce(String) -> F,
) -> Option<S>
where
    F: Future<Output = Result<S, StoreError>>,
{
    let url = match existing(url) {
        Ok(url) => url,
        Err(file) => {
            let what = format!("{} does not exist", file.display());
            if area == ANALYTICS {
                out.skipped(area, format!("{what}: it is created at the next start"));
            } else {
                out.error(
                    area,
                    what,
                    "the first start or `acequia-coordinator init` creates it; for an \
                     installation that had one, restore the backup",
                );
            }
            return None;
        }
    };
    match tokio::time::timeout(PATIENCE, open(url)).await {
        Ok(Ok(store)) => Some(store),
        Ok(Err(error)) => {
            out.error(
                area,
                chain(&error),
                "check that the server runs, its address and the credentials",
            );
            None
        }
        Err(_) => {
            out.error(
                area,
                format!("no answer in {} seconds", PATIENCE.as_secs()),
                "check that the server runs, its address and the firewalls between",
            );
            None
        }
    }
}

/// Whether this build can read the database.
fn schema(state: &SchemaState, area: &'static str, out: &mut Diagnosis) -> bool {
    match state {
        SchemaState::Current(last) => {
            out.ok(area, format!("reachable, at migration {last}"));
            true
        }
        SchemaState::Behind { last, pending } => {
            out.warning(
                area,
                format!("at migration {last}: {pending} more run at the next start"),
                "take a backup before starting this release (docs/ops/upgrade.md)",
            );
            // What this checks may not be there yet.
            false
        }
        SchemaState::Newer(versions) => {
            out.error(
                area,
                format!("migrations {versions:?} are newer than this build"),
                "run the release that applied them or a later one, or restore the backup \
                 taken before (docs/ops/upgrade.md)",
            );
            false
        }
        SchemaState::Changed(versions) => {
            out.error(
                area,
                format!("migrations {versions:?} differ from this build's"),
                "run an official release: this database was made by another one",
            );
            false
        }
    }
}

async fn organization(
    store: &Store,
    settings: &Settings,
    now: Timestamp,
    out: &mut Diagnosis,
) -> Result<Option<Held>, StoreError> {
    let mut tx = store.read().await?;
    let Some(org) = tx.org().await? else {
        out.error(
            AREA,
            "it holds no organization",
            "start the coordinator or run `acequia-coordinator init`",
        );
        return Ok(None);
    };
    if let Some(domain) = &settings.domain
        && *domain != org.domain
    {
        out.error(
            AREA,
            format!(
                "org.domain is {domain} and the database holds {}",
                org.domain
            ),
            "correct org.domain, or point database.url at the right database",
        );
    }
    if !tx
        .role_members(org.id)
        .await?
        .iter()
        .any(|(role, ..)| *role == Role::Owner)
    {
        out.warning(
            AREA,
            "nobody is an owner: changes that need one cannot be approved",
            "`acequia-coordinator setup-link` prints the first owner's invite; \
             `role add <user> owner` makes one",
        );
    }
    if let Some(newest) = tx.newest_record(org.id).await?
        && newest.0.saturating_sub(now.0) > i64::try_from(DRIFT_ERROR).unwrap_or(i64::MAX)
    {
        out.error(
            CLOCK,
            format!("it is {now} here and a record is from {newest}"),
            "synchronize this machine's clock (NTP)",
        );
    }
    let expiry = i64::try_from(settings.serve.replica_expiry.as_secs()).unwrap_or(i64::MAX);
    let replicas = tx
        .replicas_since(org.id, Timestamp(now.0.saturating_sub(expiry)))
        .await?;
    let held = Held {
        org: org.id,
        public_key: org.public_key,
        integrations_check: tx.integrations_key_check(org.id).await?,
        replicas: replicas.len(),
    };
    tx.commit().await?;
    Ok(Some(held))
}

async fn clocks(store: &Store, now: Timestamp, out: &mut Diagnosis) -> Result<(), StoreError> {
    if let Some(server) = store.server_time().await? {
        drift(now, server, "the database server", out);
    }
    Ok(())
}

/// Compares this machine's clock with another's.
pub(super) fn drift(now: Timestamp, other: Timestamp, whose: &str, out: &mut Diagnosis) {
    let apart = now.0.abs_diff(other.0);
    let what = format!("{apart} seconds from {whose}'s");
    let remedy = "synchronize both clocks (NTP): sign-ins, schedules and expiries depend on them";
    if apart > DRIFT_ERROR {
        out.error(CLOCK, what, remedy);
    } else if apart > DRIFT_WARNING {
        out.warning(CLOCK, what, remedy);
    } else {
        out.ok(CLOCK, format!("agrees with {whose}'s"));
    }
}

/// Whether the server has room for every replica's pools.
fn connections(
    settings: &Settings,
    server: ServerConnections,
    replicas: usize,
    out: &mut Diagnosis,
) {
    let mut pools = i64::from(settings.max_connections);
    if same_server(&settings.database_url, &settings.analytics_url) {
        pools += i64::from(settings.analytics_max_connections);
    }
    let replicas = i64::try_from(replicas.max(1)).unwrap_or(i64::MAX);
    let needed = pools.saturating_mul(replicas);
    let free = server.max - server.reserved;
    let counted =
        format!("{replicas} replica(s) may open {needed} connections and the server grants {free}");
    let remedy = "raise max_connections on the server, or lower database.max_connections and \
                  analytics.max_connections (docs/ops/postgres.md)";
    if needed > free {
        out.error(AREA, counted, remedy);
    } else if needed + OTHER_CONNECTIONS > free {
        out.warning(
            AREA,
            format!("{counted}: little is left for backups and the command line"),
            remedy,
        );
    } else {
        out.ok(AREA, counted);
    }
}

fn same_server(one: &str, other: &str) -> bool {
    let server = |url: &str| {
        let url = url::Url::parse(url).ok()?;
        Some((
            url.host_str().map(str::to_owned),
            url.port().unwrap_or(5432),
        ))
    };
    Backend::from_url(other).is_ok_and(|backend| backend == Backend::Postgres)
        && server(one) == server(other)
}

async fn analytics(settings: &Settings, out: &mut Diagnosis) {
    let Some(store) = connect(&settings.analytics_url, ANALYTICS, out, |url| async move {
        AnalyticsStore::connect(&url, 1).await
    })
    .await
    else {
        return;
    };
    match store.schema_state().await {
        Ok(Some(state)) => {
            schema(&state, ANALYTICS, out);
        }
        Ok(None) => out.skipped(
            ANALYTICS,
            "no tables yet: they are created at the next start",
        ),
        Err(error) => out.error(
            ANALYTICS,
            chain(&error),
            "check the database server and the rights of the coordinator's role",
        ),
    }
    store.close().await;
}

#[cfg(test)]
mod tests {
    use super::super::Severity;
    use super::*;

    #[test]
    fn servers_compare_by_host_and_port() {
        let url = "postgres://acequia:secret@db/acequia";
        assert!(same_server(url, "postgresql://other@db:5432/analytics"));
        assert!(!same_server(url, "postgres://acequia@db:5433/acequia"));
        assert!(!same_server(url, "sqlite:///var/lib/acequia/analytics.db"));
    }

    #[test]
    fn clocks_are_judged_by_their_difference() {
        let judged = |other| {
            let mut out = Diagnosis::default();
            drift(Timestamp(1_000), Timestamp(other), "a server", &mut out);
            out.worst()
        };
        assert_eq!(judged(1_003), Severity::Ok);
        assert_eq!(judged(980), Severity::Warning);
        assert_eq!(judged(1_061), Severity::Error);
    }
}
