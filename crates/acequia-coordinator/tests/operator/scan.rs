//! Reading every column of every table, whatever the schema is.

use std::collections::{BTreeMap, BTreeSet};

use sqlx::{AnyConnection, AssertSqlSafe, Connection as _, Row as _};

/// A connection that sees the directory's tables and, on Postgres, those of
/// the analytics schema.
async fn connect(url: &str) -> AnyConnection {
    let mut db = AnyConnection::connect(url).await.unwrap();
    if !url.starts_with("sqlite") {
        let schema = acequia_coordinator::analytics::SCHEMA;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "SET search_path TO public, {schema}"
        )))
        .execute(&mut db)
        .await
        .unwrap();
    }
    db
}

/// The columns of every table, by table.
pub(crate) async fn columns(url: &str) -> BTreeMap<String, BTreeSet<String>> {
    sqlx::any::install_default_drivers();
    let mut db = connect(url).await;
    let catalog = if url.starts_with("sqlite") {
        "SELECT m.name AS t, c.name AS c FROM sqlite_master m, pragma_table_info(m.name) c \
         WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%'"
    } else {
        "SELECT CAST(table_name AS TEXT) AS t, CAST(column_name AS TEXT) AS c \
         FROM information_schema.columns WHERE table_schema = ANY(current_schemas(false))"
    };
    let mut out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for row in sqlx::query(catalog).fetch_all(&mut db).await.unwrap() {
        out.entry(row.get("t")).or_default().insert(row.get("c"));
    }
    db.close().await.unwrap();
    out
}

/// Where any of `needles` is stored, in any letter case, as text or inside
/// a binary value: `table.column` for each.
pub(crate) async fn holding(url: &str, needles: &[&str]) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let sqlite = url.starts_with("sqlite");
    let columns = columns(url).await;
    let mut db = connect(url).await;
    for (table, columns) in columns {
        for column in columns {
            // Binary values come out as hex digits on both.
            let value = if sqlite {
                format!("quote(\"{column}\")")
            } else {
                format!("CAST(\"{column}\" AS TEXT)")
            };
            let sql = AssertSqlSafe(format!(
                "SELECT {value} AS v FROM \"{table}\" WHERE \"{column}\" IS NOT NULL"
            ));
            for row in sqlx::query(sql).fetch_all(&mut db).await.unwrap() {
                let value: String = row.get("v");
                let binary = value.strip_prefix("X'").or(value.strip_prefix("\\x"));
                let text = match binary {
                    Some(hex) => String::from_utf8_lossy(&unhex(hex)).to_lowercase(),
                    None => value.to_lowercase(),
                };
                if needles
                    .iter()
                    .any(|needle| text.contains(&needle.to_lowercase()))
                {
                    found.insert(format!("{table}.{column}"));
                }
            }
        }
    }
    db.close().await.unwrap();
    found
}

fn unhex(digits: &str) -> Vec<u8> {
    digits
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map_while(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect()
}

/// Runs `sql` with blobs and texts bound in order.
pub(crate) async fn run(url: &str, sql: &str, blobs: &[&[u8]], texts: &[&str]) {
    let mut db = connect(url).await;
    let mut query = sqlx::query(AssertSqlSafe(sql.to_owned()));
    for blob in blobs {
        query = query.bind(blob.to_vec());
    }
    for text in texts {
        query = query.bind((*text).to_owned());
    }
    query.execute(&mut db).await.unwrap();
    db.close().await.unwrap();
}

/// `table.column` of every column of a SQLite database that is neither a
/// number nor the organization's id.
pub(crate) async fn text_columns(url: &str) -> BTreeSet<String> {
    let mut db = connect(url).await;
    let rows = sqlx::query(
        "SELECT m.name AS t, c.name AS c FROM sqlite_master m, pragma_table_info(m.name) c \
         WHERE m.type = 'table' AND m.name NOT LIKE 'sqlite_%' AND m.name NOT LIKE '%_migrations' \
         AND c.type <> 'INTEGER' AND c.name <> 'org'",
    )
    .fetch_all(&mut db)
    .await
    .unwrap();
    db.close().await.unwrap();
    rows.iter()
        .map(|row| {
            format!(
                "{}.{}",
                row.get::<String, _>("t"),
                row.get::<String, _>("c")
            )
        })
        .collect()
}
