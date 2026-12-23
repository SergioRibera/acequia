//! Deleting what the analytics store holds about devices and actors that
//! are gone.
//!
//! Group and organization totals and the owner sketch stay until their
//! retention: totals say nothing about whose activity they add up, and a
//! bucket of the sketch is shared by one in 64 people.

use std::collections::BTreeSet;

use acequia_core::{DeviceId, OrgId, TokenId, UserId};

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
        let actors = std::iter::once(format!("user:{}", user.local())).chain(
            tokens
                .iter()
                .map(|token| format!("token:{}", token.local())),
        );
        let mut tx = self.write().await?;
        for actor in actors {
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
