//! The organization's analytics settings and their history (the rows
//! nodes' reports are judged against live in the analytics store), and
//! its analytics alerts.

use acequia_core::control::admin::{
    AlertSpec, AlertView, AnalyticsDomainsSpec, AnalyticsMoreDomainsSpec, AnalyticsSettingsSpec,
    Comparison, Dataset,
};
use acequia_core::control::analytics::{DnsLevel, TrafficLevel};
use acequia_core::{AlertId, GroupId, OrgId};
use sqlx::any::AnyRow;

use super::{RowExt as _, StoreError, Tx, flag, local_blob, org_blob};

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
    /// The connectivity, traffic and policy levels.
    pub(crate) domains: AnalyticsDomainsSpec,
    /// From when each of them applies, Unix seconds.
    pub(crate) domains_from: DomainsFrom,
    /// The exit-node and inventory levels.
    pub(crate) more: AnalyticsMoreDomainsSpec,
    /// From when each of them applies, Unix seconds.
    pub(crate) more_from: MoreFrom,
}

/// From when the exit-node and inventory levels of a settings row apply,
/// Unix seconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct MoreFrom {
    pub(crate) exit: i64,
    pub(crate) inventory: i64,
}

/// From when the connectivity, traffic and policy levels of a settings
/// row apply, Unix seconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DomainsFrom {
    pub(crate) connectivity: i64,
    pub(crate) traffic: i64,
    pub(crate) policy: i64,
}

const COLUMNS: &str = "version, dns, per_device, retention_days, k, purpose, applied_at, \
                       dns_from, connectivity, traffic, policy, connectivity_from, \
                       traffic_from, policy_from, exit, inventory, exit_from, inventory_from";

fn row(row: &AnyRow) -> Result<AnalyticsSettingsRow, StoreError> {
    let level = match row.get_int("dns")? {
        0 => DnsLevel::Off,
        1 => DnsLevel::Counts,
        2 => DnsLevel::CountsAndDomains,
        other => return Err(StoreError::corrupt("analytics level", other)),
    };
    let traffic = match row.get_int("traffic")? {
        0 => TrafficLevel::Off,
        1 => TrafficLevel::Counts,
        2 => TrafficLevel::CountsAndGroupPairs,
        other => return Err(StoreError::corrupt("analytics traffic level", other)),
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
        domains: AnalyticsDomainsSpec {
            connectivity: row.get_flag("connectivity")?,
            traffic,
            policy: row.get_flag("policy")?,
        },
        domains_from: DomainsFrom {
            connectivity: small("connectivity_from")?,
            traffic: small("traffic_from")?,
            policy: small("policy_from")?,
        },
        more: AnalyticsMoreDomainsSpec {
            exit: row.get_flag("exit")?,
            inventory: row.get_flag("inventory")?,
        },
        more_from: MoreFrom {
            exit: small("exit_from")?,
            inventory: small("inventory_from")?,
        },
    })
}

const ALERT_COLUMNS: &str = "id, name, dataset, metric, group_id, comparison, threshold, \
                             window_hours, cooldown_hours, enabled, fired_at, last_value, \
                             evaluated_at";

fn alert(org: OrgId, row: &AnyRow) -> Result<AlertView, StoreError> {
    let dataset: Dataset = row
        .get_text("dataset")?
        .parse()
        .map_err(|error: String| StoreError::corrupt("alert dataset", error))?;
    let hours = |column: &'static str| -> Result<u16, StoreError> {
        u16::try_from(row.get_int(column)?)
            .map_err(|error| StoreError::corrupt("alert hours", error))
    };
    let group = row
        .get_opt_blob("group_id")?
        .map(|bytes| {
            <[u8; 16]>::try_from(bytes.as_slice())
                .map(|local| GroupId::new(org, acequia_core::LocalId::from(local)))
                .map_err(|_| StoreError::corrupt("alert group", bytes.len()))
        })
        .transpose()?;
    Ok(AlertView {
        id: row.get_id(org, "id")?,
        spec: AlertSpec {
            name: row.get_text("name")?,
            dataset,
            metric: row.get_text("metric")?,
            group,
            comparison: if row.get_int("comparison")? == 0 {
                Comparison::Above
            } else {
                Comparison::Below
            },
            threshold: row.get_int("threshold")?,
            window_hours: hours("window_hours")?,
            cooldown_hours: hours("cooldown_hours")?,
            enabled: row.get_flag("enabled")?,
        },
        fired_at: row.get_opt_int("fired_at")?,
        last_value: row.get_opt_int("last_value")?,
        evaluated_at: row.get_opt_int("evaluated_at")?,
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
        sqlx::query(
            "UPDATE analytics_settings SET applied_at = $2, dns_from = $2, \
             connectivity_from = $2, traffic_from = $2, policy_from = $2, exit_from = $2, \
             inventory_from = $2 WHERE org = $1",
        )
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
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, \
             $17, $18, $19)"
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
            .bind(flag(settings.domains.connectivity))
            .bind(i64::from(settings.domains.traffic.code()))
            .bind(flag(settings.domains.policy))
            .bind(settings.domains_from.connectivity)
            .bind(settings.domains_from.traffic)
            .bind(settings.domains_from.policy)
            .bind(flag(settings.more.exit))
            .bind(flag(settings.more.inventory))
            .bind(settings.more_from.exit)
            .bind(settings.more_from.inventory)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("save the analytics settings"))?;
        Ok(())
    }

    /// The organization's alerts, by name.
    pub(crate) async fn analytics_alerts(
        &mut self,
        org: OrgId,
    ) -> Result<Vec<AlertView>, StoreError> {
        let sql = sqlx::AssertSqlSafe(format!(
            "SELECT {ALERT_COLUMNS} FROM analytics_alerts WHERE org = $1 ORDER BY name"
        ));
        sqlx::query(sql)
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("read analytics alerts"))?
            .iter()
            .map(|found| alert(org, found))
            .collect()
    }

    /// Inserts or replaces an alert's settings; `false` when another alert
    /// holds the name.
    pub(crate) async fn save_analytics_alert(
        &mut self,
        id: AlertId,
        spec: &AlertSpec,
        now: i64,
        replace: bool,
    ) -> Result<bool, StoreError> {
        let taken = sqlx::query(
            "SELECT COUNT(*) AS n FROM analytics_alerts WHERE org = $1 AND name = $2 AND id <> $3",
        )
        .bind(org_blob(id.org()))
        .bind(spec.name.trim())
        .bind(local_blob(id))
        .fetch_one(&mut *self.inner)
        .await
        .map_err(StoreError::query("check an alert's name"))?
        .get_int("n")?;
        if taken > 0 {
            return Ok(false);
        }
        let comparison = match spec.comparison {
            Comparison::Above => 0,
            Comparison::Below => 1,
        };
        let group = spec.group.map(local_blob);
        let query = if replace {
            "UPDATE analytics_alerts SET name = $3, dataset = $4, metric = $5, group_id = $6, \
             comparison = $7, threshold = $8, window_hours = $9, cooldown_hours = $10, \
             enabled = $11, created_at = CASE WHEN created_at > $12 THEN $12 ELSE created_at END \
             WHERE org = $1 AND id = $2"
        } else {
            "INSERT INTO analytics_alerts (org, id, name, dataset, metric, group_id, \
             comparison, threshold, window_hours, cooldown_hours, enabled, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)"
        };
        let written = sqlx::query(query)
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .bind(spec.name.trim())
            .bind(spec.dataset.as_str())
            .bind(spec.metric.as_str())
            .bind(group)
            .bind(comparison)
            .bind(spec.threshold)
            .bind(i64::from(spec.window_hours))
            .bind(i64::from(spec.cooldown_hours))
            .bind(flag(spec.enabled))
            .bind(now)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("save an alert"))?
            .rows_affected();
        Ok(written > 0)
    }

    /// Deletes an alert; `false` when it did not exist.
    pub(crate) async fn delete_analytics_alert(&mut self, id: AlertId) -> Result<bool, StoreError> {
        let deleted = sqlx::query("DELETE FROM analytics_alerts WHERE org = $1 AND id = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("delete an alert"))?
            .rows_affected();
        Ok(deleted > 0)
    }

    /// Records an evaluation of an alert; with `fired`, also that it fired
    /// then, only when its cooldown had passed (`false` otherwise: another
    /// replica fired it first).
    pub(crate) async fn alert_evaluated(
        &mut self,
        id: AlertId,
        value: Option<i64>,
        now: i64,
        fired: Option<i64>,
    ) -> Result<bool, StoreError> {
        let org = org_blob(id.org());
        let local = local_blob(id);
        if let Some(cooldown_secs) = fired {
            let fired = sqlx::query(
                "UPDATE analytics_alerts SET fired_at = $3, last_value = $4, evaluated_at = $3 \
                 WHERE org = $1 AND id = $2 AND (fired_at IS NULL OR fired_at <= $5)",
            )
            .bind(&org)
            .bind(&local)
            .bind(now)
            .bind(value)
            .bind(now - cooldown_secs)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("record an alert firing"))?
            .rows_affected();
            if fired > 0 {
                return Ok(true);
            }
        }
        sqlx::query(
            "UPDATE analytics_alerts SET last_value = $3, evaluated_at = $4 \
             WHERE org = $1 AND id = $2",
        )
        .bind(&org)
        .bind(&local)
        .bind(value)
        .bind(now)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("record an alert evaluation"))?;
        Ok(false)
    }
}
