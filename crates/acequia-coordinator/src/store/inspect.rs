//! Reading a database as it is: without creating, migrating or writing it.

use std::collections::BTreeMap;
use std::path::PathBuf;

use acequia_core::OrgId;

use super::{Backend, MigrationRecord, RowExt as _, Store, StoreError, Tx, org_blob};
use crate::model::Timestamp;

/// How the schema of a database compares with this build's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SchemaState {
    /// Every migration is applied; the last one.
    Current(i64),
    /// At `last`, with `pending` migrations that run at the next start.
    Behind { last: i64, pending: usize },
    /// These are newer than this build.
    Newer(Vec<i64>),
    /// These differ from this build's.
    Changed(Vec<i64>),
}

impl SchemaState {
    pub(crate) fn new(applied: &[MigrationRecord], known: Vec<MigrationRecord>) -> Self {
        let known: BTreeMap<i64, Vec<u8>> = known
            .into_iter()
            .map(|MigrationRecord { version, checksum }| (version, checksum))
            .collect();
        let mut newer = Vec::new();
        let mut changed = Vec::new();
        for migration in applied {
            match known.get(&migration.version) {
                None => newer.push(migration.version),
                Some(checksum) if *checksum != migration.checksum => {
                    changed.push(migration.version);
                }
                Some(_) => {}
            }
        }
        let last = applied.last().map_or(0, |migration| migration.version);
        let pending = known.len().saturating_sub(applied.len() - newer.len());
        if !newer.is_empty() {
            Self::Newer(newer)
        } else if !changed.is_empty() {
            Self::Changed(changed)
        } else if pending > 0 {
            Self::Behind { last, pending }
        } else {
            Self::Current(last)
        }
    }
}

/// The connections a Postgres server grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ServerConnections {
    pub(crate) max: i64,
    /// Of those, kept for superusers and reserved roles.
    pub(crate) reserved: i64,
}

/// `url` changed to open an existing SQLite file and never create one; the
/// path of the file when it does not exist.
pub(crate) fn existing(url: &str) -> Result<String, PathBuf> {
    let Some(file) = crate::backup::sqlite_file(url) else {
        return Ok(url.to_owned());
    };
    if !file.is_file() {
        return Err(file);
    }
    let (path, query) = url.split_once('?').unwrap_or((url, ""));
    let query: Vec<&str> = query
        .split('&')
        .filter(|pair| !pair.is_empty() && !pair.starts_with("mode="))
        .chain(["mode=rw"])
        .collect();
    Ok(format!("{path}?{}", query.join("&")))
}

impl Store {
    pub(crate) async fn schema_state(&self) -> Result<SchemaState, StoreError> {
        Ok(SchemaState::new(
            &self.applied_migrations().await?,
            self.known_migrations(),
        ))
    }

    /// `None` on SQLite.
    pub(crate) async fn server_connections(&self) -> Result<Option<ServerConnections>, StoreError> {
        if self.backend != Backend::Postgres {
            return Ok(None);
        }
        // `reserved_connections` exists from Postgres 16 on.
        let row = sqlx::query(
            "SELECT CAST(current_setting('max_connections') AS BIGINT) AS most, \
             CAST(current_setting('superuser_reserved_connections') AS BIGINT) \
             + CAST(COALESCE(NULLIF(current_setting('reserved_connections', true), ''), '0') \
             AS BIGINT) AS reserved",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(StoreError::query("read the server's connection limit"))?;
        Ok(Some(ServerConnections {
            max: row.get_int("most")?,
            reserved: row.get_int("reserved")?,
        }))
    }

    /// The time of a Postgres server; `None` on SQLite, which has this
    /// machine's.
    pub(crate) async fn server_time(&self) -> Result<Option<Timestamp>, StoreError> {
        if self.backend != Backend::Postgres {
            return Ok(None);
        }
        let row = sqlx::query("SELECT CAST(EXTRACT(EPOCH FROM now()) AS BIGINT) AS now")
            .fetch_one(&self.pool)
            .await
            .map_err(StoreError::query("read the server's clock"))?;
        row.get_time("now").map(Some)
    }
}

impl Tx {
    /// The newest time in the records.
    pub(crate) async fn newest_record(
        &mut self,
        org: OrgId,
    ) -> Result<Option<Timestamp>, StoreError> {
        sqlx::query(
            "SELECT MAX(at) AS newest FROM (SELECT at FROM admin_audit WHERE org = $1 \
             UNION ALL SELECT created_at AS at FROM policies WHERE org = $1 \
             UNION ALL SELECT created_at AS at FROM devices WHERE org = $1) AS times",
        )
        .bind(org_blob(org))
        .fetch_one(&mut *self.inner)
        .await
        .map_err(StoreError::query("read the newest record"))?
        .get_opt_time("newest")
    }

    /// Control addresses of the replicas heard from since `since`.
    pub(crate) async fn replicas_since(
        &mut self,
        org: OrgId,
        since: Timestamp,
    ) -> Result<Vec<String>, StoreError> {
        sqlx::query("SELECT address FROM replicas WHERE org = $1 AND heartbeat_at >= $2")
            .bind(org_blob(org))
            .bind(since.0)
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list live replicas"))?
            .iter()
            .map(|row| row.get_text("address"))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_file_is_never_created() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("coordinator.db");
        let url = format!("sqlite://{}?mode=rwc&cache=shared", file.display());
        assert_eq!(existing(&url), Err(file.clone()));
        std::fs::write(&file, "").unwrap();
        assert_eq!(
            existing(&url),
            Ok(format!("sqlite://{}?cache=shared&mode=rw", file.display()))
        );
        let postgres = "postgres://acequia@db/acequia";
        assert_eq!(existing(postgres), Ok(postgres.to_owned()));
    }

    #[test]
    fn schemas_compare_by_version_and_checksum() {
        let migration = |version, checksum: u8| MigrationRecord {
            version,
            checksum: vec![checksum],
        };
        let known = || vec![migration(1, 1), migration(2, 2)];
        let state = |applied: &[MigrationRecord]| SchemaState::new(applied, known());
        assert_eq!(state(&known()), SchemaState::Current(2));
        assert_eq!(
            state(&[migration(1, 1)]),
            SchemaState::Behind {
                last: 1,
                pending: 1
            }
        );
        assert_eq!(
            state(&[migration(1, 9), migration(2, 2)]),
            SchemaState::Changed(vec![1])
        );
        assert_eq!(
            state(&[migration(1, 1), migration(2, 2), migration(3, 3)]),
            SchemaState::Newer(vec![3])
        );
    }
}
