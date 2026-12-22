//! Daily rows the coordinator writes from what it holds (docs/analytics.md
//! §3.5 to §3.9): snapshots of posture, the directory and the connection
//! lock, and rollups of invitations, registrations, requests, audit rows,
//! API calls, webhook deliveries, tokens and policy versions. A day's rows
//! of a dataset are replaced whole each time they are written, owner
//! buckets included, so a rerun (or another replica) writes the same day,
//! and a person who left a cell no longer counts for it.
//!
//! Exit-node availability (EXI-1) is kept as intervals, like schedule
//! windows, under the window key `exit:<device>`.

use std::collections::{BTreeMap, BTreeSet};

use acequia_core::OrgId;
use acequia_core::control::admin::{Dataset, Dimension};
use acequia_core::control::analytics::HourStamp;

use super::AnalyticsStore;
use super::metric::{Values, source};
use super::query::{Cell, Computed, OutRow, Plan, hex};
use crate::store::{RowExt as _, StoreError};

/// The window key prefix of exit-node availability.
pub(crate) const EXIT_WINDOW: &str = "exit:";

/// One row of a day's snapshot: its group (or device, for per-device
/// datasets), keys, values and the owner buckets behind it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SnapshotRow {
    pub(crate) group: [u8; 16],
    pub(crate) k1: String,
    pub(crate) k2: String,
    pub(crate) values: Values,
    /// Owner buckets of the people behind the row (judged datasets only).
    pub(crate) buckets: BTreeSet<u8>,
}

/// Sums rows with the same group and keys, buckets joined.
pub(crate) fn merge(rows: Vec<SnapshotRow>) -> Vec<SnapshotRow> {
    let mut merged: BTreeMap<([u8; 16], String, String), SnapshotRow> = BTreeMap::new();
    for row in rows {
        let entry = merged
            .entry((row.group, row.k1.clone(), row.k2.clone()))
            .or_insert_with(|| SnapshotRow {
                group: row.group,
                k1: row.k1.clone(),
                k2: row.k2.clone(),
                ..SnapshotRow::default()
            });
        for (total, value) in entry.values.v.iter_mut().zip(row.values.v) {
            *total = total.saturating_add(value);
        }
        entry.values.devices = entry.values.devices.saturating_add(row.values.devices);
        entry.values.peak = entry.values.peak.max(row.values.peak);
        entry.buckets.extend(row.buckets);
    }
    merged.into_values().collect()
}

/// The owner keys a row's buckets stand behind.
fn owner_keys(k1: &str, k2: &str) -> Vec<String> {
    let mut keys = vec![String::new()];
    if !k1.is_empty() {
        keys.push(format!("1:{k1}"));
    }
    if !k2.is_empty() {
        keys.push(format!("2:{k2}"));
    }
    if !k1.is_empty() && !k2.is_empty() {
        keys.push(format!("12:{k1}|{k2}"));
    }
    keys
}

impl AnalyticsStore {
    /// Replaces `dataset`'s rows of `day` with `rows`, and the owner
    /// buckets behind them. Rows are merged by group and keys first.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn replace_day(
        &self,
        org: OrgId,
        day: u32,
        dataset: Dataset,
        rows: Vec<SnapshotRow>,
    ) -> Result<u32, StoreError> {
        let Some(source) = source(dataset) else {
            return Ok(0);
        };
        let table = source.table.daily();
        let rows = merge(rows);
        let org_bytes = org.as_bytes().to_vec();
        let mut tx = self.write().await?;
        let hours = BTreeSet::from([HourStamp(day.saturating_mul(24))]);
        self.ensure_partitions(&mut tx, &hours).await?;
        let delete = format!("DELETE FROM {table} WHERE org = $1 AND day = $2 AND dataset = $3");
        sqlx::query(sqlx::AssertSqlSafe(delete))
            .bind(&org_bytes)
            .bind(i64::from(day))
            .bind(dataset.as_str())
            .execute(&mut *tx)
            .await
            .map_err(StoreError::query("replace a day of analytics"))?;
        sqlx::query(
            "DELETE FROM analytics_owners_daily WHERE org = $1 AND day = $2 AND dimension = $3",
        )
        .bind(&org_bytes)
        .bind(i64::from(day))
        .bind(dataset.as_str())
        .execute(&mut *tx)
        .await
        .map_err(StoreError::query("replace a day's owner buckets"))?;
        let insert = format!(
            "INSERT INTO {table} (org, day, group_id, dataset, k1, k2, v0, v1, v2, v3, v4, v5, \
             devices, peak) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)"
        );
        let mut written = 0u32;
        let mut owners: BTreeSet<([u8; 16], String, u8)> = BTreeSet::new();
        for row in &rows {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(insert.clone()))
                .bind(&org_bytes)
                .bind(i64::from(day))
                .bind(row.group.to_vec())
                .bind(dataset.as_str())
                .bind(row.k1.as_str())
                .bind(row.k2.as_str());
            for value in row.values.v {
                query = query.bind(value);
            }
            query
                .bind(row.values.devices)
                .bind(row.values.peak)
                .execute(&mut *tx)
                .await
                .map_err(StoreError::query("write a day of analytics"))?;
            written += 1;
            for key in owner_keys(&row.k1, &row.k2) {
                for bucket in &row.buckets {
                    owners.insert((row.group, key.clone(), *bucket));
                }
            }
        }
        for (group, key, bucket) in owners {
            sqlx::query(
                "INSERT INTO analytics_owners_daily (org, day, group_id, dimension, key, bucket) \
                 VALUES ($1, $2, $3, $4, $5, $6) \
                 ON CONFLICT (org, day, group_id, dimension, key, bucket) DO NOTHING",
            )
            .bind(&org_bytes)
            .bind(i64::from(day))
            .bind(group.to_vec())
            .bind(dataset.as_str())
            .bind(key)
            .bind(i64::from(bucket))
            .execute(&mut *tx)
            .await
            .map_err(StoreError::query("write a day's owner buckets"))?;
            written += 1;
        }
        tx.commit()
            .await
            .map_err(StoreError::query("commit a day of analytics"))?;
        Ok(written)
    }

    /// The days of `[from, to]` holding rows of a dataset of the shared
    /// layout (or the replica, schedule-window and exit-node tables), and
    /// how many rows each.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn metric_export_days(
        &self,
        org: OrgId,
        dataset: Dataset,
        from: u32,
        to: u32,
    ) -> Result<Vec<(u32, u32)>, StoreError> {
        let (first, last) = (i64::from(from), i64::from(to));
        // (statement, its bounds, whether it names the dataset)
        let statements: Vec<(String, i64, i64, bool)> = match dataset {
            Dataset::ControlHealth => vec![(
                "SELECT day, COUNT(*) AS n FROM analytics_control_daily \
                 WHERE org = $1 AND day >= $2 AND day <= $3 GROUP BY day"
                    .to_owned(),
                first,
                last,
                false,
            )],
            Dataset::ScheduleWindows | Dataset::ExitAvailability => {
                let which = if dataset == Dataset::ExitAvailability {
                    "LIKE"
                } else {
                    "NOT LIKE"
                };
                vec![(
                    format!(
                        "SELECT opened_at / 86400 AS day, COUNT(*) AS n \
                         FROM analytics_schedule_windows WHERE org = $1 AND opened_at >= $2 \
                         AND opened_at < $3 AND rule {which} 'exit:%' GROUP BY opened_at / 86400"
                    ),
                    first * 86_400,
                    (last + 1) * 86_400,
                    false,
                )]
            }
            _ => {
                let Some(source) = source(dataset) else {
                    return Ok(Vec::new());
                };
                let mut statements = vec![(
                    format!(
                        "SELECT day, COUNT(*) AS n FROM {} WHERE org = $1 AND dataset = $4 \
                         AND day >= $2 AND day <= $3 GROUP BY day",
                        source.table.daily()
                    ),
                    first,
                    last,
                    true,
                )];
                if source.table == super::metric::Table::Hourly {
                    statements.push((
                        "SELECT hour / 24 AS day, COUNT(*) AS n FROM analytics_metric_hourly \
                         WHERE org = $1 AND dataset = $4 AND hour >= $2 AND hour < $3 \
                         AND hour / 24 NOT IN (SELECT day FROM analytics_rollups WHERE org = $1) \
                         GROUP BY hour / 24"
                            .to_owned(),
                        first * 24,
                        (last + 1) * 24,
                        true,
                    ));
                }
                statements
            }
        };
        let mut days: BTreeMap<u32, u32> = BTreeMap::new();
        let mut tx = self.read().await?;
        for (sql, low, high, named) in statements {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(org.as_bytes().to_vec())
                .bind(low)
                .bind(high);
            if named {
                query = query.bind(dataset.as_str());
            }
            for row in query
                .fetch_all(&mut *tx)
                .await
                .map_err(StoreError::query("list export days"))?
            {
                let day = u32::try_from(row.get_int("day")?).unwrap_or(0);
                let n = u32::try_from(row.get_int("n")?).unwrap_or(0);
                *days.entry(day).or_default() += n;
            }
        }
        tx.commit()
            .await
            .map_err(StoreError::query("end an analytics read"))?;
        Ok(days.into_iter().collect())
    }

    /// An exit node got a session (`up`) or lost its last one, at `at`.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn exit_presence(
        &self,
        org: OrgId,
        exit: [u8; 16],
        up: bool,
        at: i64,
    ) -> Result<(), StoreError> {
        let key = format!("{EXIT_WINDOW}{}", hex(&exit));
        if up {
            self.open_window(org, &key, at, 0).await
        } else {
            self.close_window(org, &key, at).await
        }
    }

    /// EXI-1: per exit node and bucket, the seconds it held a session and
    /// how many times it came up.
    pub(crate) async fn exit_availability(
        &self,
        org: OrgId,
        plan: &Plan,
    ) -> Result<Computed, StoreError> {
        let mut tx = self.read().await?;
        let rows = sqlx::query(
            "SELECT rule, opened_at, closed_at FROM analytics_schedule_windows \
             WHERE org = $1 AND rule LIKE 'exit:%' AND opened_at < $2 \
             AND (closed_at IS NULL OR closed_at >= $3)",
        )
        .bind(org.as_bytes().to_vec())
        .bind(plan.to)
        .bind(plan.from)
        .fetch_all(&mut *tx)
        .await
        .map_err(StoreError::query("read exit-node availability"))?;
        tx.commit()
            .await
            .map_err(StoreError::query("end an analytics read"))?;
        let bucket_secs: i64 = match plan.granularity {
            acequia_core::control::admin::Granularity::Hour => 3_600,
            acequia_core::control::admin::Granularity::Day => 86_400,
        };
        let now = plan.to.min(i64::from(plan.today + 1) * 86_400);
        let by_time = plan.group_by.contains(&Dimension::Time);
        let by_exit = plan.group_by.contains(&Dimension::ExitNode);
        let mut sums: BTreeMap<Vec<String>, [i64; 2]> = BTreeMap::new();
        let mut exits = Vec::new();
        for row in &rows {
            let key = row.get_text("rule")?;
            let exit = key.trim_start_matches(EXIT_WINDOW).to_owned();
            let opened = row.get_int("opened_at")?;
            let closed = row.get_opt_int("closed_at")?.unwrap_or(now);
            let mut at = opened.max(plan.from);
            let end = closed.min(plan.to);
            let mut first = opened >= plan.from;
            while at < end {
                let bucket = at.div_euclid(bucket_secs) * bucket_secs;
                let until = (bucket + bucket_secs).min(end);
                let mut keys = Vec::new();
                if by_time {
                    keys.push(crate::model::Timestamp(bucket).to_string());
                }
                if by_exit {
                    keys.push(exit.clone());
                }
                let entry = sums.entry(keys).or_insert([0; 2]);
                entry[0] += until - at;
                if first {
                    entry[1] += 1;
                    first = false;
                }
                at = until;
            }
            if let Ok(bytes) = <[u8; 16]>::try_from(super::metric::unhex(&exit).as_slice()) {
                exits.push(bytes);
            }
        }
        let mut columns = Vec::new();
        if by_time {
            columns.push(("time".to_owned(), "timestamp"));
        }
        if by_exit {
            columns.push(("exit_node".to_owned(), "id"));
        }
        columns.push(("up_seconds".to_owned(), "count"));
        columns.push(("ups".to_owned(), "count"));
        Ok(Computed {
            columns,
            rows: sums
                .into_iter()
                .map(|(keys, values)| OutRow {
                    keys,
                    cell: Cell {
                        group: super::ORG_TOTAL,
                        dimension: Dataset::ExitAvailability.as_str(),
                        key: String::new(),
                    },
                    also: None,
                    values: values.to_vec(),
                })
                .collect(),
            devices: exits,
            ..Computed::default()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rows_merge_by_group_and_keys() {
        let row = |k1: &str, v: i64, bucket: u8| SnapshotRow {
            group: [1; 16],
            k1: k1.to_owned(),
            values: Values::of(&[v]),
            buckets: BTreeSet::from([bucket]),
            ..SnapshotRow::default()
        };
        let merged = merge(vec![row("a", 1, 3), row("a", 2, 4), row("b", 5, 3)]);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].values.v[0], 3);
        assert_eq!(merged[0].buckets, BTreeSet::from([3, 4]));
        assert_eq!(owner_keys("a", ""), vec![String::new(), "1:a".to_owned()]);
    }
}
