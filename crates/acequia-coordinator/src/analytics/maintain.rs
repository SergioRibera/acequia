//! Upkeep of the analytics store (docs/analytics.md §6.3, §6.4): daily
//! rollups of hourly rows, retention, Postgres partitions and the history
//! of pinned list content.
//!
//! Everything here is idempotent and safe on several replicas at once: a
//! rollup replaces a day's rows, partitions are created with `IF NOT
//! EXISTS` and dropped with `IF EXISTS`, retention deletes what is
//! expired.

use std::collections::{BTreeSet, HashMap};

use acequia_core::OrgId;
use acequia_core::control::analytics::HourStamp;
use sqlx::{Any, Transaction};

use super::ingest::DNS_COLUMNS;
use super::{AnalyticsStore, HOURLY_DAYS};
use crate::store::{Backend, RowExt as _, StoreError};

/// How a table grows with time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Grain {
    /// Rows per hour, partitioned per day (24 hours).
    Hour,
    /// Rows per day, partitioned per 32 days.
    Day,
}

/// What retention applies to a table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Keep {
    /// Hourly rows: [`HOURLY_DAYS`] (or less under a shorter retention).
    Hourly,
    /// Aggregates: the organization's retention.
    Aggregate,
    /// Per-device and content rows: at most 90 days.
    Sensitive,
}

/// A table that grows with time.
#[derive(Clone, Copy, Debug)]
pub(super) struct Table {
    pub(super) name: &'static str,
    pub(super) grain: Grain,
    pub(super) keep: Keep,
}

pub(super) const TABLES: [Table; 13] = [
    Table {
        name: "analytics_metric_hourly",
        grain: Grain::Hour,
        keep: Keep::Hourly,
    },
    Table {
        name: "analytics_metric_daily",
        grain: Grain::Day,
        keep: Keep::Aggregate,
    },
    Table {
        name: "analytics_metric_sensitive_daily",
        grain: Grain::Day,
        keep: Keep::Sensitive,
    },
    Table {
        name: "analytics_control_daily",
        grain: Grain::Day,
        keep: Keep::Aggregate,
    },
    Table {
        name: "analytics_dns_hourly",
        grain: Grain::Hour,
        keep: Keep::Hourly,
    },
    Table {
        name: "analytics_dns_list_hourly",
        grain: Grain::Hour,
        keep: Keep::Hourly,
    },
    Table {
        name: "analytics_dns_override_hourly",
        grain: Grain::Hour,
        keep: Keep::Hourly,
    },
    Table {
        name: "analytics_dns_daily",
        grain: Grain::Day,
        keep: Keep::Aggregate,
    },
    Table {
        name: "analytics_dns_list_daily",
        grain: Grain::Day,
        keep: Keep::Aggregate,
    },
    Table {
        name: "analytics_dns_override_daily",
        grain: Grain::Day,
        keep: Keep::Aggregate,
    },
    Table {
        name: "analytics_owners_daily",
        grain: Grain::Day,
        keep: Keep::Aggregate,
    },
    Table {
        name: "analytics_dns_device_daily",
        grain: Grain::Day,
        keep: Keep::Sensitive,
    },
    Table {
        name: "analytics_dns_domain_daily",
        grain: Grain::Day,
        keep: Keep::Sensitive,
    },
];

/// Days one daily partition spans.
const DAY_PARTITION: i64 = 32;

impl Grain {
    /// The first bucket of the partition holding `bucket`, and the bucket
    /// after its last.
    const fn partition(self, bucket: i64) -> (i64, i64) {
        let span = match self {
            Self::Hour => 24,
            Self::Day => DAY_PARTITION,
        };
        let start = bucket - bucket.rem_euclid(span);
        (start, start + span)
    }

    const fn column(self) -> &'static str {
        match self {
            Self::Hour => "hour",
            Self::Day => "day",
        }
    }
}

/// What one maintenance pass did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MaintenanceReport {
    /// Days rolled up.
    pub rolled_up: u32,
    /// Rows deleted (SQLite) for retention.
    pub deleted: u64,
    /// Partitions dropped (Postgres) for retention.
    pub dropped_partitions: u32,
    /// Rows deleted because their device left the directory.
    pub orphaned: u64,
}

impl AnalyticsStore {
    /// Creates the partitions `hours` (and their days) fall in, on Postgres.
    pub(super) async fn ensure_partitions(
        &self,
        tx: &mut Transaction<'static, Any>,
        hours: &BTreeSet<HourStamp>,
    ) -> Result<(), StoreError> {
        if self.backend != Backend::Postgres {
            return Ok(());
        }
        let mut wanted = BTreeSet::new();
        for hour in hours {
            for table in TABLES {
                let bucket = match table.grain {
                    Grain::Hour => i64::from(hour.0),
                    Grain::Day => i64::from(hour.day()),
                };
                wanted.insert((table.name, table.grain, table.grain.partition(bucket)));
            }
        }
        for (name, grain, (start, end)) in wanted {
            if self
                .partitions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .contains(&(name, start))
            {
                continue;
            }
            let _ = grain;
            // Names and bounds are ours: no input reaches this text. A
            // savepoint keeps a lost race (another replica created it)
            // from aborting the transaction.
            let sql = format!(
                "SAVEPOINT partition; \
                 CREATE TABLE IF NOT EXISTS {name}_p{start} PARTITION OF {name} \
                 FOR VALUES FROM ({start}) TO ({end}); RELEASE SAVEPOINT partition"
            );
            if let Err(error) = sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(&mut **tx)
                .await
            {
                tracing::debug!(%error, table = name, "partition raced; using the other replica's");
                sqlx::raw_sql("ROLLBACK TO SAVEPOINT partition")
                    .execute(&mut **tx)
                    .await
                    .map_err(StoreError::query("recover from a partition race"))?;
            }
            self.partitions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert((name, start));
        }
        Ok(())
    }

    /// Rolls every closed day with hourly rows into the daily tables, once
    /// (a rerun replaces a day).
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub async fn roll_up(&self, org: OrgId, today: u32) -> Result<u32, StoreError> {
        let org = org.as_bytes().to_vec();
        let mut tx = self.write().await?;
        let days: Vec<i64> = sqlx::query(
            "SELECT DISTINCT hour / 24 AS day FROM analytics_dns_hourly \
             WHERE org = $1 AND hour < $2 \
             UNION SELECT DISTINCT hour / 24 AS day FROM analytics_metric_hourly \
             WHERE org = $1 AND hour < $2",
        )
        .bind(&org)
        .bind(i64::from(today) * 24)
        .fetch_all(&mut *tx)
        .await
        .map_err(StoreError::query("list days to roll up"))?
        .iter()
        .map(|row| row.get_int("day"))
        .collect::<Result<_, _>>()?;
        let done: BTreeSet<i64> = sqlx::query("SELECT day FROM analytics_rollups WHERE org = $1")
            .bind(&org)
            .fetch_all(&mut *tx)
            .await
            .map_err(StoreError::query("list rolled-up days"))?
            .iter()
            .map(|row| row.get_int("day"))
            .collect::<Result<_, _>>()?;
        let mut rolled = 0;
        let mut partitions = BTreeSet::new();
        for &day in days.iter().filter(|day| !done.contains(day)) {
            partitions.insert(HourStamp(u32::try_from(day * 24).unwrap_or(0)));
        }
        self.ensure_partitions(&mut tx, &partitions).await?;
        for day in days.into_iter().filter(|day| !done.contains(day)) {
            roll_up_day(&mut tx, &org, day).await?;
            sqlx::query("INSERT INTO analytics_rollups (org, day) VALUES ($1, $2)")
                .bind(&org)
                .bind(day)
                .execute(&mut *tx)
                .await
                .map_err(StoreError::query("record a rollup"))?;
            rolled += 1;
        }
        tx.commit()
            .await
            .map_err(StoreError::query("commit rollups"))?;
        Ok(rolled)
    }

    /// Deletes (SQLite) or drops (Postgres) what retention no longer keeps:
    /// hourly rows past [`HOURLY_DAYS`] once rolled up, aggregates past
    /// `retention_days`, per-device and content rows past `sensitive_days`.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub async fn expire(
        &self,
        org: OrgId,
        today: u32,
        retention_days: u32,
        sensitive_days: u32,
    ) -> Result<MaintenanceReport, StoreError> {
        let mut report = MaintenanceReport::default();
        let today = i64::from(today);
        let hourly_days = i64::from(HOURLY_DAYS.min(retention_days));
        let cutoff = |table: &Table| -> i64 {
            let days = match table.keep {
                Keep::Hourly => hourly_days,
                Keep::Aggregate => i64::from(retention_days),
                Keep::Sensitive => i64::from(sensitive_days),
            };
            let first_day = today - days;
            match table.grain {
                Grain::Hour => first_day * 24,
                Grain::Day => first_day,
            }
        };
        // Hourly rows of days not rolled up yet stay.
        let rolled_through: i64 = {
            let mut tx = self.read().await?;
            let day = sqlx::query(
                "SELECT COALESCE(MAX(day), -1) AS day FROM analytics_rollups WHERE org = $1",
            )
            .bind(org.as_bytes().to_vec())
            .fetch_one(&mut *tx)
            .await
            .map_err(StoreError::query("read rollups"))?
            .get_int("day")?;
            tx.commit().await.map_err(StoreError::query("end a read"))?;
            day
        };
        match self.backend {
            Backend::Sqlite => {
                for table in TABLES {
                    let mut first_kept = cutoff(&table);
                    if table.keep == Keep::Hourly {
                        first_kept = first_kept.min((rolled_through + 1) * 24);
                    }
                    report.deleted += self.delete_before(table, first_kept).await?;
                }
                sqlx::raw_sql("PRAGMA incremental_vacuum")
                    .execute(&self.pool)
                    .await
                    .map_err(StoreError::query("give space back"))?;
            }
            Backend::Postgres => {
                for table in TABLES {
                    let mut first_kept = cutoff(&table);
                    if table.keep == Keep::Hourly {
                        first_kept = first_kept.min((rolled_through + 1) * 24);
                    }
                    report.dropped_partitions += self.drop_partitions(table, first_kept).await?;
                }
            }
        }
        // Schedule windows are kept like aggregates.
        let first_kept = (today - i64::from(retention_days)) * 86_400;
        report.deleted += sqlx::query(
            "DELETE FROM analytics_schedule_windows WHERE org = $1 AND opened_at < $2 \
             AND closed_at IS NOT NULL",
        )
        .bind(org.as_bytes().to_vec())
        .bind(first_kept)
        .execute(&self.pool)
        .await
        .map_err(StoreError::query("expire schedule windows"))?
        .rows_affected();
        Ok(report)
    }

    /// Deletes rows before `first_kept`, 10 000 per transaction.
    async fn delete_before(&self, table: Table, first_kept: i64) -> Result<u64, StoreError> {
        let column = table.grain.column();
        let sql = format!(
            "DELETE FROM {name} WHERE rowid IN \
             (SELECT rowid FROM {name} WHERE {column} < $1 LIMIT 10000)",
            name = table.name
        );
        let mut deleted = 0;
        loop {
            let done = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
                .bind(first_kept)
                .execute(&self.pool)
                .await
                .map_err(StoreError::query("expire analytics rows"))?
                .rows_affected();
            deleted += done;
            if done < 10_000 {
                return Ok(deleted);
            }
        }
    }

    /// Drops whole partitions ending at or before `first_kept`.
    async fn drop_partitions(&self, table: Table, first_kept: i64) -> Result<u32, StoreError> {
        let rows = sqlx::query(
            "SELECT CAST(c.relname AS TEXT) AS name FROM pg_inherits i \
             JOIN pg_class c ON c.oid = i.inhrelid JOIN pg_class p ON p.oid = i.inhparent \
             WHERE p.relname = $1 AND pg_table_is_visible(p.oid)",
        )
        .bind(table.name)
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::query("list partitions"))?;
        let prefix = format!("{}_p", table.name);
        let mut dropped = 0;
        for row in rows {
            let name = row.get_text("name")?;
            let Some(start) = name
                .strip_prefix(&prefix)
                .and_then(|start| start.parse::<i64>().ok())
            else {
                continue;
            };
            let (_, end) = table.grain.partition(start);
            if end > first_kept {
                continue;
            }
            // The name was checked to be ours: prefix and a number.
            let sql = format!("DROP TABLE IF EXISTS {prefix}{start}");
            sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
                .execute(&self.pool)
                .await
                .map_err(StoreError::query("drop an expired partition"))?;
            self.partitions
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&(table.name, start));
            dropped += 1;
        }
        Ok(dropped)
    }

    /// Brings the pin history up to the pins the directory holds now:
    /// `current` maps (group, source) to (label, hash, `pinned_at`). A pin no
    /// longer current gets its `unpinned_at`.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn sync_pins(
        &self,
        org: OrgId,
        current: &CurrentPins,
        now: i64,
    ) -> Result<(), StoreError> {
        let org = org.as_bytes().to_vec();
        let mut tx = self.write().await?;
        let open: Vec<([u8; 16], String, Vec<u8>, i64)> = sqlx::query(
            "SELECT group_id, source, hash, pinned_at FROM analytics_blocklist_pins \
             WHERE org = $1 AND unpinned_at IS NULL",
        )
        .bind(&org)
        .fetch_all(&mut *tx)
        .await
        .map_err(StoreError::query("read pin history"))?
        .iter()
        .map(|row| {
            Ok((
                row.get_bytes::<16>("group_id")?,
                row.get_text("source")?,
                row.get_blob("hash")?,
                row.get_int("pinned_at")?,
            ))
        })
        .collect::<Result<_, StoreError>>()?;
        for (group, source, hash, pinned_at) in &open {
            let still = current
                .get(&(*group, source.clone()))
                .is_some_and(|(_, current, _)| current.as_slice() == hash.as_slice());
            if !still {
                sqlx::query(
                    "UPDATE analytics_blocklist_pins SET unpinned_at = $5 \
                     WHERE org = $1 AND group_id = $2 AND source = $3 AND pinned_at = $4",
                )
                .bind(&org)
                .bind(group.to_vec())
                .bind(source.as_str())
                .bind(*pinned_at)
                .bind(now)
                .execute(&mut *tx)
                .await
                .map_err(StoreError::query("close a pin"))?;
            }
        }
        for ((group, source), (label, hash, pinned_at)) in current {
            let known = open
                .iter()
                .any(|(g, s, h, _)| g == group && s == source && h.as_slice() == hash.as_slice());
            if known {
                continue;
            }
            sqlx::query(
                "INSERT INTO analytics_blocklist_pins \
                 (org, group_id, source, label, hash, pinned_at, unpinned_at) \
                 VALUES ($1, $2, $3, $4, $5, $6, NULL) \
                 ON CONFLICT (org, group_id, source, pinned_at) DO NOTHING",
            )
            .bind(&org)
            .bind(group.to_vec())
            .bind(source.as_str())
            .bind(label.as_str())
            .bind(hash.to_vec())
            .bind(*pinned_at)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::query("record a pin"))?;
        }
        tx.commit()
            .await
            .map_err(StoreError::query("commit pin history"))
    }

    /// Every pinned hash ever recorded, with its source id and label.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn pins(&self, org: OrgId) -> Result<Vec<PinRow>, StoreError> {
        let mut tx = self.read().await?;
        let rows = sqlx::query(
            "SELECT group_id, source, label, hash, pinned_at, unpinned_at \
             FROM analytics_blocklist_pins WHERE org = $1 ORDER BY pinned_at",
        )
        .bind(org.as_bytes().to_vec())
        .fetch_all(&mut *tx)
        .await
        .map_err(StoreError::query("read pin history"))?
        .iter()
        .map(|row| {
            Ok(PinRow {
                group: row.get_bytes::<16>("group_id")?,
                source: row.get_text("source")?,
                label: row.get_text("label")?,
                hash: row.get_bytes::<32>("hash")?,
                pinned_at: row.get_int("pinned_at")?,
                unpinned_at: row.get_opt_int("unpinned_at")?,
            })
        })
        .collect::<Result<_, StoreError>>()?;
        tx.commit().await.map_err(StoreError::query("end a read"))?;
        Ok(rows)
    }
}

/// The pins the directory holds now, by (group, source): label, hash and
/// when it was pinned.
pub(crate) type CurrentPins = HashMap<([u8; 16], String), (String, [u8; 32], i64)>;

/// One pin of the history (DNS-5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PinRow {
    pub(crate) group: [u8; 16],
    pub(crate) source: String,
    pub(crate) label: String,
    pub(crate) hash: [u8; 32],
    pub(crate) pinned_at: i64,
    pub(crate) unpinned_at: Option<i64>,
}

/// Replaces `day`'s daily rows with the sums of its hourly rows (devices:
/// the busiest hour's).
async fn roll_up_day(
    tx: &mut Transaction<'static, Any>,
    org: &[u8],
    day: i64,
) -> Result<(), StoreError> {
    let (first, after) = (day * 24, day * 24 + 24);
    let sums: Vec<String> = DNS_COLUMNS
        .iter()
        .map(|column| {
            if *column == "devices" {
                format!("MAX({column})")
            } else {
                format!("SUM({column})")
            }
        })
        .collect();
    let columns = DNS_COLUMNS.join(", ");
    // Datasets the coordinator writes to the daily table itself are left
    // alone by the rollup.
    let direct: Vec<String> = acequia_core::control::admin::Dataset::ALL
        .iter()
        .filter(|dataset| {
            super::metric::source(**dataset)
                .is_some_and(|source| source.table == super::metric::Table::Daily)
        })
        .map(|dataset| format!("'{}'", dataset.as_str()))
        .collect();
    let direct = direct.join(", ");
    let statements = [
        "DELETE FROM analytics_dns_daily WHERE org = $1 AND day = $2".to_owned(),
        format!(
            "INSERT INTO analytics_dns_daily (org, day, group_id, {columns}) \
             SELECT org, $2, group_id, {} FROM analytics_dns_hourly \
             WHERE org = $1 AND hour >= $3 AND hour < $4 GROUP BY org, group_id",
            sums.join(", ")
        ),
        "DELETE FROM analytics_dns_list_daily WHERE org = $1 AND day = $2".to_owned(),
        "INSERT INTO analytics_dns_list_daily (org, day, group_id, source, blocked, devices) \
         SELECT org, $2, group_id, source, SUM(blocked), MAX(devices) \
         FROM analytics_dns_list_hourly WHERE org = $1 AND hour >= $3 AND hour < $4 \
         GROUP BY org, group_id, source"
            .to_owned(),
        format!(
            "DELETE FROM analytics_metric_daily WHERE org = $1 AND day = $2 \
             AND dataset NOT IN ({direct}) AND $3 <= $4"
        ),
        format!(
            "INSERT INTO analytics_metric_daily (org, day, group_id, dataset, k1, k2, \
             v0, v1, v2, v3, v4, v5, devices, peak) \
             SELECT org, $2, group_id, dataset, k1, k2, SUM(v0), SUM(v1), SUM(v2), SUM(v3), \
             SUM(v4), SUM(v5), MAX(devices), MAX(peak) FROM analytics_metric_hourly \
             WHERE org = $1 AND hour >= $3 AND hour < $4 AND dataset NOT IN ({direct}) \
             GROUP BY org, group_id, dataset, k1, k2"
        ),
        "DELETE FROM analytics_dns_override_daily WHERE org = $1 AND day = $2".to_owned(),
        "INSERT INTO analytics_dns_override_daily (org, day, group_id, entry, hits, devices) \
         SELECT org, $2, group_id, entry, SUM(hits), MAX(devices) \
         FROM analytics_dns_override_hourly WHERE org = $1 AND hour >= $3 AND hour < $4 \
         GROUP BY org, group_id, entry"
            .to_owned(),
    ];
    for sql in statements {
        // Every statement binds the same four values; unused ones are
        // still accepted by both engines only when referenced, so each
        // binds what it uses.
        let uses_hours = sql.contains("$3");
        let mut query = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(org.to_vec())
            .bind(day);
        if uses_hours {
            query = query.bind(first).bind(after);
        }
        query
            .execute(&mut **tx)
            .await
            .map_err(StoreError::query("roll up a day"))?;
    }
    Ok(())
}
