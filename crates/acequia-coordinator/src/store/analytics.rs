//! The organization's analytics settings and their history (the rows
//! nodes' reports are judged against live in the analytics store).

use acequia_core::OrgId;
use acequia_core::control::admin::AnalyticsSettingsSpec;
use acequia_core::control::analytics::DnsLevel;
use sqlx::any::AnyRow;

use super::{RowExt as _, StoreError, Tx, flag, org_blob};

/// One applied analytics settings change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AnalyticsSettingsRow {
    /// History index, from 1.
    pub(crate) version: u32,
    pub(crate) spec: AnalyticsSettingsSpec,
    /// When it was applied, Unix seconds.
    pub(crate) applied_at: i64,
    /// From when its DNS level applies, Unix seconds.
    pub(crate) dns_from: i64,
}

const COLUMNS: &str = "version, dns, per_device, retention_days, k, purpose, applied_at, dns_from";

fn row(row: &AnyRow) -> Result<AnalyticsSettingsRow, StoreError> {
    let level = match row.get_int("dns")? {
        0 => DnsLevel::Off,
        1 => DnsLevel::Counts,
        2 => DnsLevel::CountsAndDomains,
        other => return Err(StoreError::corrupt("analytics level", other)),
    };
    let small = |column: &'static str| -> Result<i64, StoreError> { row.get_int(column) };
    Ok(AnalyticsSettingsRow {
        version: u32::try_from(small("version")?)
            .map_err(|error| StoreError::corrupt("analytics version", error))?,
        spec: AnalyticsSettingsSpec {
            dns: level,
            per_device: row.get_flag("per_device")?,
            retention_days: u16::try_from(small("retention_days")?)
                .map_err(|error| StoreError::corrupt("analytics retention", error))?,
            k: u8::try_from(small("k")?)
                .map_err(|error| StoreError::corrupt("analytics k", error))?,
            purpose: row.get_text("purpose")?,
        },
        applied_at: small("applied_at")?,
        dns_from: small("dns_from")?,
    })
}

impl Tx {
    /// Every analytics settings change, oldest first.
    pub(crate) async fn analytics_settings_history(
        &mut self,
        org: OrgId,
    ) -> Result<Vec<AnalyticsSettingsRow>, StoreError> {
        let sql = sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM analytics_settings WHERE org = $1 ORDER BY version"
        ));
        sqlx::query(sql)
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("read the analytics settings"))?
            .iter()
            .map(row)
            .collect()
    }

    /// The analytics settings in force, if any were ever set.
    pub(crate) async fn analytics_settings(
        &mut self,
        org: OrgId,
    ) -> Result<Option<AnalyticsSettingsRow>, StoreError> {
        let sql = sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM analytics_settings WHERE org = $1 \
             ORDER BY version DESC LIMIT 1"
        ));
        sqlx::query(sql)
            .bind(org_blob(org))
            .fetch_optional(&mut *self.inner)
            .await
            .map_err(StoreError::query("read the analytics settings"))?
            .as_ref()
            .map(row)
            .transpose()
    }

    /// Audit rows whose action starts with `prefix` since `since`.
    pub(crate) async fn count_audit(
        &mut self,
        org: OrgId,
        prefix: &str,
        since: i64,
    ) -> Result<u32, StoreError> {
        let count = sqlx::query(
            "SELECT COUNT(*) AS n FROM admin_audit WHERE org = $1 AND at >= $2 \
             AND action LIKE $3",
        )
        .bind(org_blob(org))
        .bind(since)
        .bind(format!("{prefix}%"))
        .fetch_one(&mut *self.inner)
        .await
        .map_err(StoreError::query("count audit rows"))?
        .get_int("n")?;
        Ok(u32::try_from(count).unwrap_or(u32::MAX))
    }

    /// Makes every settings change apply from `from` (tests).
    #[cfg(feature = "testing")]
    pub(crate) async fn backdate_analytics_settings(
        &mut self,
        org: OrgId,
        from: i64,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE analytics_settings SET applied_at = $2, dns_from = $2 WHERE org = $1")
            .bind(org_blob(org))
            .bind(from)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("backdate the analytics settings"))?;
        Ok(())
    }

    /// Appends a settings change.
    pub(crate) async fn insert_analytics_settings(
        &mut self,
        org: OrgId,
        settings: &AnalyticsSettingsRow,
    ) -> Result<(), StoreError> {
        let sql = sqlx::AssertSqlSafe(format!(
            "INSERT INTO analytics_settings (org, {COLUMNS}) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)"
        ));
        sqlx::query(sql)
            .bind(org_blob(org))
            .bind(i64::from(settings.version))
            .bind(i64::from(settings.spec.dns.code()))
            .bind(flag(settings.spec.per_device))
            .bind(i64::from(settings.spec.retention_days))
            .bind(i64::from(settings.spec.k))
            .bind(settings.spec.purpose.as_str())
            .bind(settings.applied_at)
            .bind(settings.dns_from)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("save the analytics settings"))?;
        Ok(())
    }
}
