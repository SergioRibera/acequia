//! The Postgres schema of the analytics tables.
//!
//! They live apart from the directory's, in [`SCHEMA`], also when both share
//! a database: the role of the analytics store can then be one that reaches
//! nothing of the directory.

use sqlx::{AnyConnection, AnyPool, AssertSqlSafe};

use super::{MIGRATIONS_TABLE, maintain};
use crate::store::{RowExt as _, StoreError};

/// The schema's name.
pub const SCHEMA: &str = "acequia_analytics";

/// Tables that are not in [`maintain::TABLES`].
pub(super) const OTHER_TABLES: [&str; 6] = [
    "analytics_cursor",
    "analytics_activity",
    "analytics_schedule_windows",
    "analytics_rollups",
    "analytics_blocklist_pins",
    "analytics_reads",
];

/// Makes `connection` find and create its tables in [`SCHEMA`] only.
pub(super) async fn enter(connection: &mut AnyConnection) -> Result<(), sqlx::Error> {
    sqlx::raw_sql(AssertSqlSafe(format!("SET search_path TO {SCHEMA}")))
        .execute(connection)
        .await
        .map(drop)
}

/// Creates [`SCHEMA`] unless it exists, and moves into it the tables an
/// earlier version made in the connection's default schema.
///
/// # Errors
///
/// [`StoreError`], also when the role may not create a schema: an
/// administrator then creates it, owned by that role.
pub(super) async fn prepare(pool: &AnyPool) -> Result<(), StoreError> {
    let mut tx = pool
        .begin()
        .await
        .map_err(StoreError::query("begin preparing the analytics schema"))?;
    // Replicas start together: one prepares, the others wait and find it.
    sqlx::raw_sql("SELECT pg_advisory_xact_lock(4919308107)")
        .execute(&mut *tx)
        .await
        .map_err(StoreError::query("lock the analytics schema"))?;
    let exists = sqlx::query("SELECT COUNT(*) AS n FROM pg_namespace WHERE nspname = $1")
        .bind(SCHEMA)
        .fetch_one(&mut *tx)
        .await
        .map_err(StoreError::query("look for the analytics schema"))?
        .get_int("n")?;
    // `CREATE SCHEMA IF NOT EXISTS` needs the right to create one even when
    // it is there.
    if exists == 0 {
        sqlx::raw_sql(AssertSqlSafe(format!("CREATE SCHEMA {SCHEMA}")))
            .execute(&mut *tx)
            .await
            .map_err(StoreError::query("create the analytics schema"))?;
    }
    sqlx::raw_sql("SET LOCAL search_path TO DEFAULT")
        .execute(&mut *tx)
        .await
        .map_err(StoreError::query("look at the default schema"))?;
    let mut moved = 0;
    for table in maintain::TABLES
        .iter()
        .map(|table| table.name)
        .chain(OTHER_TABLES)
        .chain([MIGRATIONS_TABLE])
    {
        // The table and its partitions, which do not follow it.
        let found = sqlx::query(
            "SELECT CAST(quote_ident(n.nspname) || '.' || quote_ident(c.relname) AS TEXT) AS name \
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
             WHERE n.nspname = current_schema() AND n.nspname <> $2 AND c.relkind IN ('r', 'p') \
             AND (c.relname = $1 OR EXISTS (SELECT 1 FROM pg_inherits i \
                 JOIN pg_class p ON p.oid = i.inhparent \
                 WHERE i.inhrelid = c.oid AND p.relname = $1 \
                 AND p.relnamespace = c.relnamespace)) \
             ORDER BY c.relname",
        )
        .bind(table)
        .bind(SCHEMA)
        .fetch_all(&mut *tx)
        .await
        .map_err(StoreError::query("look for analytics tables to move"))?;
        for row in found {
            let name = row.get_text("name")?;
            sqlx::raw_sql(AssertSqlSafe(format!(
                "ALTER TABLE {name} SET SCHEMA {SCHEMA}"
            )))
            .execute(&mut *tx)
            .await
            .map_err(StoreError::query("move an analytics table"))?;
            moved += 1;
        }
    }
    tx.commit()
        .await
        .map_err(StoreError::query("commit the analytics schema"))?;
    if moved > 0 {
        tracing::info!(tables = moved, schema = SCHEMA, "analytics tables moved");
    }
    Ok(())
}
