//! What backups need from the database: an online copy of a SQLite
//! database and the schema migrations a database carries.

use std::path::Path;

use sqlx::Row as _;

use super::{Backend, RowExt as _, Store, StoreError};

/// One migration of the schema.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationRecord {
    /// Its version (the file's number).
    pub version: i64,
    /// The checksum of its SQL.
    pub checksum: Vec<u8>,
}

impl Store {
    /// Writes a consistent copy of a SQLite database to `path` while it
    /// serves (`VACUUM INTO`); the file must not exist.
    ///
    /// # Errors
    ///
    /// [`StoreError::Query`] when the copy fails; on Postgres, always
    /// (dump it with `pg_dump`).
    pub(crate) async fn vacuum_into(&self, path: &Path) -> Result<(), StoreError> {
        if self.backend != Backend::Sqlite {
            return Err(StoreError::Corrupt {
                what: "backup",
                detail: "only SQLite databases are copied by the coordinator".to_owned(),
            });
        }
        // A literal, not a bound parameter: SQLite's `VACUUM INTO` takes
        // an expression, which sqlx's prepared statement does not bind.
        let literal = path.to_string_lossy().replace('\'', "''");
        sqlx::raw_sql(sqlx::AssertSqlSafe(format!("VACUUM INTO '{literal}'")))
            .execute(&self.pool)
            .await
            .map_err(StoreError::query("copy the database"))?;
        // An in-memory database copies into memory: nothing on disk.
        if !path.exists() {
            return Err(StoreError::Corrupt {
                what: "backup",
                detail: "an in-memory database cannot be copied to a file".to_owned(),
            });
        }
        Ok(())
    }

    /// The migrations applied to this database, in order.
    ///
    /// # Errors
    ///
    /// [`StoreError::Query`] when the migrations table cannot be read
    /// (also when it does not exist: not a coordinator database).
    pub(crate) async fn applied_migrations(&self) -> Result<Vec<MigrationRecord>, StoreError> {
        let rows = sqlx::query(
            "SELECT version, checksum FROM _sqlx_migrations WHERE success ORDER BY version",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::query("read the applied migrations"))?;
        rows.iter()
            .map(|row| {
                Ok(MigrationRecord {
                    version: row.get_int("version")?,
                    checksum: row
                        .try_get("checksum")
                        .map_err(|error| StoreError::corrupt("checksum", error))?,
                })
            })
            .collect()
    }

    /// The migrations this build knows for the database's engine.
    #[must_use]
    pub(crate) fn known_migrations(&self) -> Vec<MigrationRecord> {
        self.backend
            .migrator()
            .iter()
            .map(|migration| MigrationRecord {
                version: migration.version,
                checksum: migration.checksum.to_vec(),
            })
            .collect()
    }
}
