//! Deleting what the analytics store holds about devices and actors that
//! are gone.
//!
//! Group and organization totals and the owner sketch stay until their
//! retention: totals say nothing about whose activity they add up, and a
//! bucket of the sketch is shared by one in 64 people.

use std::collections::{BTreeMap, BTreeSet};

use acequia_core::{DeviceId, OrgId, TokenId, UserId};
use sqlx::any::AnyRow;
use sqlx::{Any, Column as _, Row as _, Transaction};

use super::AnalyticsStore;
use super::query::hex;
use super::snapshot::EXIT_WINDOW;
use crate::store::{RowExt as _, StoreError, org_blob};

/// Tables with one row per device, by its id.
const BY_DEVICE: [(&str, &str); 4] = [
    ("analytics_cursor", "device"),
    ("analytics_activity", "device"),
    ("analytics_dns_device_daily", "device"),
    // The per-device datasets keep the device in the group's place.
    ("analytics_metric_sensitive_daily", "group_id"),
];

/// Tables whose dataset keys may be a device: exit nodes.
const BY_KEY: [&str; 3] = [
    "analytics_metric_hourly",
    "analytics_metric_daily",
    "analytics_metric_sensitive_daily",
];

/// A row as column names and values: ids in hexadecimal.
pub(crate) type Row = serde_json::Map<String, serde_json::Value>;

/// How `analytics_reads` names a person and their tokens.
fn actors(user: UserId, tokens: &[TokenId]) -> impl Iterator<Item = String> {
    std::iter::once(format!("user:{}", user.local())).chain(
        tokens
            .iter()
            .map(|token| format!("token:{}", token.local())),
    )
}

/// What a column is compared with.
enum Match {
    Id(Vec<u8>),
    /// `%` matches anything.
    Text(String),
}

/// The rows of `table` whose `column` is `value`. Both names come from the
/// constants above, never from input.
async fn matching(
    tx: &mut Transaction<'static, Any>,
    org: OrgId,
    table: &str,
    column: &str,
    value: Match,
) -> Result<Vec<Row>, StoreError> {
    let operator = match value {
        Match::Id(_) => "=",
        Match::Text(_) => "LIKE",
    };
    let sql = sqlx::AssertSqlSafe(format!(
        "SELECT * FROM {table} WHERE org = $1 AND {column} {operator} $2"
    ));
    let query = sqlx::query(sql).bind(org_blob(org));
    let rows = match value {
        Match::Id(id) => query.bind(id),
        Match::Text(text) => query.bind(text),
    }
    .fetch_all(&mut **tx)
    .await
    .map_err(StoreError::query("read a person's analytics"))?;
    rows.iter().map(as_json).collect()
}

fn as_json(row: &AnyRow) -> Result<Row, StoreError> {
    let failed = || StoreError::query("read a person's analytics");
    row.columns()
        .iter()
        .filter(|column| column.name() != "org")
        .map(|column| {
            let at = column.ordinal();
            let value = if let Ok(number) = row.try_get::<Option<i64>, _>(at) {
                number.into()
            } else if let Ok(text) = row.try_get::<Option<String>, _>(at) {
                text.into()
            } else {
                row.try_get::<Option<Vec<u8>>, _>(at)
                    .map_err(failed())?
                    .map(|bytes| hex(&bytes))
                    .into()
            };
            Ok((column.name().to_owned(), value))
        })
        .collect()
}

impl AnalyticsStore {
    /// Deletes every row about `devices`, and who read analytics when it
    /// was `user` or one of `tokens`; how many rows.
    pub(crate) async fn erase_person(
        &self,
        user: UserId,
        devices: &BTreeSet<DeviceId>,
        tokens: &[TokenId],
    ) -> Result<u64, StoreError> {
        let mut deleted = self.erase_devices(user.org(), devices).await?;
        let mut tx = self.write().await?;
        for actor in actors(user, tokens) {
            deleted += sqlx::query("DELETE FROM analytics_reads WHERE org = $1 AND actor = $2")
                .bind(org_blob(user.org()))
                .bind(actor)
                .execute(&mut *tx)
                .await
                .map_err(StoreError::query("delete who read analytics"))?
                .rows_affected();
        }
        tx.commit()
            .await
            .map_err(StoreError::query("commit analytics"))?;
        Ok(deleted)
    }

    /// Deletes every row about `devices`; how many.
    pub(crate) async fn erase_devices(
        &self,
        org: OrgId,
        devices: &BTreeSet<DeviceId>,
    ) -> Result<u64, StoreError> {
        let mut deleted = 0;
        for device in devices {
            let id = device.local().as_bytes().to_vec();
            let key = hex(device.local().as_bytes());
            let mut tx = self.write().await?;
            let failed = || StoreError::query("delete a device's analytics");
            for (table, column) in BY_DEVICE {
                let sql = sqlx::AssertSqlSafe(format!(
                    "DELETE FROM {table} WHERE org = $1 AND {column} = $2"
                ));
                deleted += sqlx::query(sql)
                    .bind(org_blob(org))
                    .bind(id.clone())
                    .execute(&mut *tx)
                    .await
                    .map_err(failed())?
                    .rows_affected();
            }
            for table in BY_KEY {
                let sql = sqlx::AssertSqlSafe(format!(
                    "DELETE FROM {table} WHERE org = $1 AND (k1 = $2 OR k2 = $2)"
                ));
                deleted += sqlx::query(sql)
                    .bind(org_blob(org))
                    .bind(key.clone())
                    .execute(&mut *tx)
                    .await
                    .map_err(failed())?
                    .rows_affected();
            }
            // The key is 32 random hex digits: nothing else contains it.
            for (sql, value) in [
                (
                    "DELETE FROM analytics_owners_daily WHERE org = $1 AND key LIKE $2",
                    format!("%{key}%"),
                ),
                (
                    "DELETE FROM analytics_schedule_windows WHERE org = $1 AND rule = $2",
                    format!("{EXIT_WINDOW}{key}"),
                ),
            ] {
                deleted += sqlx::query(sql)
                    .bind(org_blob(org))
                    .bind(value)
                    .execute(&mut *tx)
                    .await
                    .map_err(failed())?
                    .rows_affected();
            }
            tx.commit()
                .await
                .map_err(StoreError::query("commit analytics"))?;
        }
        Ok(deleted)
    }

    /// Every row [`Self::erase_person`] would delete, by table.
    pub(crate) async fn person_rows(
        &self,
        user: UserId,
        devices: &BTreeSet<DeviceId>,
        tokens: &[TokenId],
    ) -> Result<BTreeMap<&'static str, Vec<Row>>, StoreError> {
        let mut found: BTreeMap<&'static str, Vec<Row>> = BTreeMap::new();
        let mut tx = self.read().await?;
        for device in devices {
            let id = device.local().as_bytes().to_vec();
            let key = hex(device.local().as_bytes());
            for (table, column) in BY_DEVICE {
                let rows = matching(&mut tx, user.org(), table, column, Match::Id(id.clone()));
                found.entry(table).or_default().extend(rows.await?);
            }
            for table in BY_KEY {
                for column in ["k1", "k2"] {
                    let rows =
                        matching(&mut tx, user.org(), table, column, Match::Text(key.clone()));
                    found.entry(table).or_default().extend(rows.await?);
                }
            }
            for (table, column, text) in [
                ("analytics_owners_daily", "key", format!("%{key}%")),
                (
                    "analytics_schedule_windows",
                    "rule",
                    format!("{EXIT_WINDOW}{key}"),
                ),
            ] {
                let rows = matching(&mut tx, user.org(), table, column, Match::Text(text));
                found.entry(table).or_default().extend(rows.await?);
            }
        }
        for actor in actors(user, tokens) {
            let table = "analytics_reads";
            let rows = matching(&mut tx, user.org(), table, "actor", Match::Text(actor));
            found.entry(table).or_default().extend(rows.await?);
        }
        found.retain(|_, rows| !rows.is_empty());
        Ok(found)
    }

    /// The devices that ever reported.
    pub(crate) async fn devices(&self, org: OrgId) -> Result<BTreeSet<DeviceId>, StoreError> {
        let mut tx = self.read().await?;
        let rows = sqlx::query(
            "SELECT device FROM analytics_cursor WHERE org = $1 \
             UNION SELECT device FROM analytics_activity WHERE org = $1",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *tx)
        .await
        .map_err(StoreError::query("list the devices with analytics"))?;
        rows.iter().map(|row| row.get_id(org, "device")).collect()
    }

    /// As [`crate::store::Store::compact`].
    ///
    /// # Errors
    ///
    /// [`StoreError::Query`].
    pub async fn compact(&self) -> Result<(), StoreError> {
        crate::store::erase::compact(&self.pool, self.backend).await
    }
}
