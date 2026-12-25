//! Queries over the analytics store (docs/analytics.md §7.1) and the `k`
//! threshold (§4.4).
//!
//! Rows are read at the stored grain (hourly rows inside the hourly
//! window, daily rollups before it), summed into the requested buckets
//! and dimensions in memory, then every cell (a group, a list, an entry or
//! a name within its group, or the group itself when no such dimension is
//! asked for) is kept only when the owner buckets seen in the range
//! number at least the threshold. The organization's total, split by
//! nothing but time, is always shown. Cells under it fold into one `other`
//! cell, returned only when its own owners reach the threshold.
//! [`suppress`] is that rule alone, tested as a property. Before it, a
//! group that differs from another by a few people is taken out
//! ([`overlap`]).

pub(crate) mod overlap;

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use acequia_core::OrgId;
use acequia_core::control::admin::{Dataset, Dimension, Granularity};
use sqlx::{Any, Transaction};

use super::{AnalyticsStore, HOURLY_DAYS, ORG_TOTAL};
use crate::store::{RowExt as _, StoreError};

/// The key of a folded cell.
pub(crate) const OTHER: &str = "other";

/// A k-test cell: a group (or the organization) and, within it, a
/// dimension and key (`group` and `""` for the group itself).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) struct Cell {
    /// Group local id, [`ORG_TOTAL`] for the organization.
    pub group: [u8; 16],
    /// `group`, `list`, `entry` or `domain`.
    pub dimension: &'static str,
    /// The list source, entry or name; empty for the group itself.
    pub key: String,
}

/// One stored row, at its stored grain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Base {
    /// Start of its bucket, Unix seconds.
    pub(crate) time: i64,
    /// Group (or device, for per-device rows).
    pub(crate) group: [u8; 16],
    /// Dataset keys: list source, entry, or name and source.
    pub(crate) keys: [String; 2],
    pub(crate) values: Vec<i64>,
}

/// A second cell a row must pass and the owners it needs.
pub(crate) type SecondCell = Option<(Cell, u8)>;

/// One result row before formatting: its dimension values, the cell the
/// threshold is decided on, and its metrics.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct OutRow {
    /// Dimension values, in `group_by` order.
    pub keys: Vec<String>,
    /// The cell judged.
    pub cell: Cell,
    /// A second cell the row must also pass, with its own threshold (the
    /// list of a domain row split by list).
    pub also: SecondCell,
    /// Metric values.
    pub values: Vec<i64>,
}

/// How metrics combine across buckets and folded cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Combine {
    /// Added.
    Sum,
    /// The largest (devices reporting in the busiest bucket).
    Max,
}

/// Keeps the rows whose cell has at least `threshold` owners and folds the
/// rest into `other` rows (their key dimensions replaced by [`OTHER`],
/// summed per remaining key), dropping each `other` row whose own owners
/// (the union of the folded cells') stay under `threshold`. Returns the
/// rows and how many distinct cells were folded.
#[must_use]
pub(crate) fn suppress(
    rows: Vec<OutRow>,
    owners: &HashMap<Cell, u64>,
    threshold: u8,
    key_columns: &[usize],
    combine: &[Combine],
) -> (Vec<OutRow>, u32) {
    let count = |cell: &Cell| owners.get(cell).map_or(0, |bits| bits.count_ones());
    let mut kept = Vec::new();
    let mut folded: BTreeMap<Vec<String>, (Vec<i64>, u64)> = BTreeMap::new();
    let mut suppressed = std::collections::BTreeSet::new();
    for row in rows {
        let also_passes = row
            .also
            .as_ref()
            .is_none_or(|(cell, k)| count(cell) >= u32::from(*k));
        if also_passes && count(&row.cell) >= u32::from(threshold) {
            kept.push(row);
            continue;
        }
        suppressed.insert(row.cell.clone());
        let mut keys = row.keys.clone();
        for &column in key_columns {
            if let Some(key) = keys.get_mut(column) {
                OTHER.clone_into(key);
            }
        }
        let bits = owners.get(&row.cell).copied().unwrap_or(0);
        let entry = folded
            .entry(keys)
            .or_insert_with(|| (vec![0; row.values.len()], 0));
        for ((total, value), how) in entry.0.iter_mut().zip(&row.values).zip(combine) {
            *total = match how {
                Combine::Sum => total.saturating_add(*value),
                Combine::Max => (*total).max(*value),
            };
        }
        entry.1 |= bits;
    }
    for (keys, (values, bits)) in folded {
        if bits.count_ones() >= u32::from(threshold) {
            kept.push(OutRow {
                keys,
                cell: Cell {
                    group: ORG_TOTAL,
                    dimension: "other",
                    key: OTHER.to_owned(),
                },
                also: None,
                values,
            });
        }
    }
    (kept, u32::try_from(suppressed.len()).unwrap_or(u32::MAX))
}

/// What a dataset reads.
struct Source {
    hourly: Option<&'static str>,
    daily: &'static str,
    keys: [&'static str; 2],
    metrics: &'static [&'static str],
    combine: &'static [Combine],
    /// The k-test dimension of `keys[0]`.
    dimension: &'static str,
}

fn source(dataset: Dataset) -> Option<Source> {
    Some(match dataset {
        Dataset::DnsQueries => Source {
            hourly: Some("analytics_dns_hourly"),
            daily: "analytics_dns_daily",
            keys: ["''", "''"],
            metrics: &[
                "queries",
                "blocked",
                "forwarded",
                "cache_hits",
                "mesh",
                "doh_blocked",
                "upstream_failures",
                "devices",
            ],
            combine: &[
                Combine::Sum,
                Combine::Sum,
                Combine::Sum,
                Combine::Sum,
                Combine::Sum,
                Combine::Sum,
                Combine::Sum,
                Combine::Max,
            ],
            dimension: "group",
        },
        Dataset::DnsBlocksByList => Source {
            hourly: Some("analytics_dns_list_hourly"),
            daily: "analytics_dns_list_daily",
            keys: ["source", "''"],
            metrics: &["blocked", "devices"],
            combine: &[Combine::Sum, Combine::Max],
            dimension: "list",
        },
        Dataset::DnsAllowOverrides => Source {
            hourly: Some("analytics_dns_override_hourly"),
            daily: "analytics_dns_override_daily",
            keys: ["entry", "''"],
            metrics: &["hits", "devices"],
            combine: &[Combine::Sum, Combine::Max],
            dimension: "entry",
        },
        Dataset::DnsBlockedDomains => Source {
            hourly: None,
            daily: "analytics_dns_domain_daily",
            keys: ["domain", "source"],
            metrics: &["hits"],
            combine: &[Combine::Sum],
            dimension: "domain",
        },
        Dataset::DnsDevice => Source {
            hourly: None,
            daily: "analytics_dns_device_daily",
            keys: ["''", "''"],
            metrics: &["queries", "blocked", "forwarded", "cache_hits"],
            combine: &[Combine::Sum, Combine::Sum, Combine::Sum, Combine::Sum],
            dimension: "device",
        },
        _ => return None,
    })
}

/// A validated query, in buckets.
#[derive(Clone, Debug)]
pub(crate) struct Plan {
    pub(crate) dataset: Dataset,
    pub(crate) granularity: Granularity,
    pub(crate) group_by: Vec<Dimension>,
    pub(crate) group: Option<[u8; 16]>,
    /// Unix seconds, inclusive.
    pub(crate) from: i64,
    /// Unix seconds, exclusive.
    pub(crate) to: i64,
    /// Today, as days since the epoch.
    pub(crate) today: u32,
    /// Owners the cell of each row must reach (`k_domain` for rows split
    /// by domain, `k` otherwise).
    pub(crate) threshold: u8,
    /// `k`: what the organization (or the filtered group) must reach first,
    /// and the list cell of a domain row split by list.
    pub(crate) org_threshold: u8,
    /// Who is in each group, for telling groups a few people apart.
    pub(crate) people: Arc<overlap::People>,
}

impl Plan {
    /// Whether it asks for the organization's total, split by nothing but
    /// time: what no threshold hides.
    pub(crate) fn asks_total(&self) -> bool {
        self.group.is_none() && self.group_by.iter().all(|by| *by == Dimension::Time)
    }
}

/// The result before labels: column names, rows, cells folded.
#[derive(Clone, Debug, Default)]
pub(crate) struct Computed {
    pub(crate) columns: Vec<(String, &'static str)>,
    pub(crate) rows: Vec<OutRow>,
    pub(crate) suppressed: u32,
    /// Groups and lists named, for labels.
    pub(crate) groups: Vec<[u8; 16]>,
    pub(crate) sources: Vec<String>,
    pub(crate) devices: Vec<[u8; 16]>,
    /// Rules named (their local ids, hex).
    pub(crate) rules: Vec<String>,
    /// Tokens named (their local ids, hex).
    pub(crate) tokens: Vec<String>,
    /// Webhooks named (their local ids, hex).
    pub(crate) webhooks: Vec<String>,
}

impl AnalyticsStore {
    /// Answers `plan`.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn compute(&self, org: OrgId, plan: &Plan) -> Result<Computed, StoreError> {
        if super::metric::is_metric(plan.dataset) {
            return self.compute_metric(org, plan).await;
        }
        let Some(source) = source(plan.dataset) else {
            return self.timeline(org, plan).await;
        };
        let mut tx = self.read().await?;
        let mut base = fetch(&mut tx, org, plan, &source).await?;
        let owners = if plan.dataset == Dataset::DnsDevice {
            HashMap::new()
        } else {
            fetch_owners(&mut tx, org, plan).await?
        };
        tx.commit()
            .await
            .map_err(StoreError::query("end an analytics read"))?;
        if plan.dataset == Dataset::DnsDevice {
            return Ok(shape(plan, &source, base, &owners));
        }
        let hidden = overlap::hidden(&plan.people, &owners, "group", plan.org_threshold);
        let withheld = overlap::withhold(plan, &mut base, |row| (row.group, &row.keys[0]), &hidden);
        let mut computed = shape(plan, &source, base, &owners);
        computed.suppressed = computed.suppressed.saturating_add(withheld);
        Ok(computed)
    }

    async fn timeline(&self, org: OrgId, plan: &Plan) -> Result<Computed, StoreError> {
        let pins = self.pins(org).await?;
        let mut computed = Computed {
            columns: vec![
                ("time".to_owned(), "timestamp"),
                ("group".to_owned(), "id"),
                ("list".to_owned(), "id"),
                ("pinned_at".to_owned(), "timestamp"),
                ("unpinned_at".to_owned(), "timestamp"),
            ],
            ..Computed::default()
        };
        for pin in pins {
            let ends = pin.unpinned_at.unwrap_or(i64::MAX);
            if pin.pinned_at >= plan.to || ends < plan.from {
                continue;
            }
            if plan.group.is_some_and(|group| group != pin.group) {
                continue;
            }
            computed.groups.push(pin.group);
            computed.sources.push(pin.source.clone());
            computed.rows.push(OutRow {
                keys: vec![
                    crate::model::Timestamp(pin.pinned_at.max(plan.from)).to_string(),
                    hex(&pin.group),
                    pin.source,
                ],
                cell: Cell {
                    group: pin.group,
                    dimension: "list",
                    key: String::new(),
                },
                also: None,
                values: vec![pin.pinned_at, pin.unpinned_at.unwrap_or(0)],
            });
        }
        Ok(computed)
    }
}

impl AnalyticsStore {
    /// Devices whose cursor is in `[from, to)` or later (they reported in
    /// or after the range), and the hours nodes said they lost in it.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn coverage(
        &self,
        org: OrgId,
        from: acequia_core::control::analytics::HourStamp,
        to: acequia_core::control::analytics::HourStamp,
    ) -> Result<(u32, u32), StoreError> {
        let org = org.as_bytes().to_vec();
        let mut tx = self.read().await?;
        let reporting = sqlx::query(
            "SELECT COUNT(*) AS n FROM analytics_cursor WHERE org = $1 AND last_hour >= $2",
        )
        .bind(&org)
        .bind(i64::from(from.0))
        .fetch_one(&mut *tx)
        .await
        .map_err(StoreError::query("count reporting devices"))?
        .get_int("n")?;
        let dropped = sqlx::query(
            "SELECT CAST(COALESCE(SUM(dropped), 0) AS BIGINT) AS n FROM analytics_dns_hourly \
             WHERE org = $1 AND group_id = $2 AND hour >= $3 AND hour < $4",
        )
        .bind(&org)
        .bind(ORG_TOTAL.to_vec())
        .bind(i64::from(from.0))
        .bind(i64::from(to.0))
        .fetch_one(&mut *tx)
        .await
        .map_err(StoreError::query("count dropped hours"))?
        .get_int("n")?;
        tx.commit()
            .await
            .map_err(StoreError::query("end an analytics read"))?;
        Ok((
            u32::try_from(reporting).unwrap_or(u32::MAX),
            u32::try_from(dropped).unwrap_or(u32::MAX),
        ))
    }

    /// Whether a read by `actor` of `subject` at `now` is a new audit
    /// entry (none within `window` seconds); counts it either way.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn collapse_read(
        &self,
        org: OrgId,
        actor: &str,
        subject: &str,
        now: i64,
        window: i64,
    ) -> Result<bool, StoreError> {
        let org = org.as_bytes().to_vec();
        let mut tx = self.write().await?;
        let last = sqlx::query(
            "SELECT at FROM analytics_reads WHERE org = $1 AND actor = $2 AND subject = $3",
        )
        .bind(&org)
        .bind(actor)
        .bind(subject)
        .fetch_optional(&mut *tx)
        .await
        .map_err(StoreError::query("read collapsed reads"))?
        .map(|row| row.get_int("at"))
        .transpose()?;
        let fresh = last.is_none_or(|at| now - at >= window);
        if fresh {
            sqlx::query(
                "INSERT INTO analytics_reads (org, actor, subject, at, count) \
                 VALUES ($1, $2, $3, $4, 1) ON CONFLICT (org, actor, subject) DO UPDATE \
                 SET at = excluded.at, count = 1",
            )
            .bind(&org)
            .bind(actor)
            .bind(subject)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::query("record a read"))?;
        } else {
            sqlx::query(
                "UPDATE analytics_reads SET count = count + 1 \
                 WHERE org = $1 AND actor = $2 AND subject = $3",
            )
            .bind(&org)
            .bind(actor)
            .bind(subject)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::query("count a read"))?;
        }
        tx.commit()
            .await
            .map_err(StoreError::query("commit a read"))?;
        Ok(fresh)
    }

    /// Days in `[from, to]` holding rows of `dataset`, with their rows.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn export_days(
        &self,
        org: OrgId,
        dataset: Dataset,
        from: u32,
        to: u32,
    ) -> Result<Vec<(u32, u32)>, StoreError> {
        let Some(source) = source(dataset) else {
            return self.metric_export_days(org, dataset, from, to).await;
        };
        let org = org.as_bytes().to_vec();
        let mut tx = self.read().await?;
        let mut days: BTreeMap<u32, u32> = BTreeMap::new();
        let mut count = async |sql: String, from: i64, to: i64| -> Result<(), StoreError> {
            let rows = sqlx::query(sqlx::AssertSqlSafe(sql))
                .bind(org.clone())
                .bind(from)
                .bind(to)
                .fetch_all(&mut *tx)
                .await
                .map_err(StoreError::query("list export days"))?;
            for row in rows {
                let day = u32::try_from(row.get_int("day")?).unwrap_or(0);
                let n = u32::try_from(row.get_int("n")?).unwrap_or(0);
                *days.entry(day).or_default() += n;
            }
            Ok(())
        };
        count(
            format!(
                "SELECT day, COUNT(*) AS n FROM {} WHERE org = $1 AND day >= $2 AND day <= $3 \
                 GROUP BY day",
                source.daily
            ),
            i64::from(from),
            i64::from(to),
        )
        .await?;
        if let Some(hourly) = source.hourly {
            count(
                format!(
                    "SELECT hour / 24 AS day, COUNT(*) AS n FROM {hourly} \
                     WHERE org = $1 AND hour >= $2 AND hour < $3 \
                     AND hour / 24 NOT IN (SELECT day FROM analytics_rollups WHERE org = $1) \
                     GROUP BY hour / 24"
                ),
                i64::from(from) * 24,
                (i64::from(to) + 1) * 24,
            )
            .await?;
        }
        tx.commit()
            .await
            .map_err(StoreError::query("end an analytics read"))?;
        Ok(days.into_iter().collect())
    }
}

/// Lowercase hex of an id's bytes.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn window_start_day(plan: &Plan) -> i64 {
    i64::from(plan.today) - i64::from(HOURLY_DAYS) + 1
}

async fn fetch(
    tx: &mut Transaction<'static, Any>,
    org: OrgId,
    plan: &Plan,
    source: &Source,
) -> Result<Vec<Base>, StoreError> {
    let org = org.as_bytes().to_vec();
    let from_day = plan.from.div_euclid(86_400);
    let to_day = (plan.to + 86_399).div_euclid(86_400);
    let window = window_start_day(plan);
    let group_column = if plan.dataset == Dataset::DnsDevice {
        "device"
    } else {
        "group_id"
    };
    let metrics = source.metrics.join(", ");
    let mut rows = Vec::new();
    let select = |table: &str, bucket: &str| {
        format!(
            "SELECT {bucket} AS bucket, {group_column} AS cell, \
             CAST({k0} AS TEXT) AS k0, CAST({k1} AS TEXT) AS k1, {metrics} FROM {table} \
             WHERE org = $1 AND {bucket} >= $2 AND {bucket} < $3",
            k0 = source.keys[0],
            k1 = source.keys[1],
        )
    };
    match (plan.granularity, source.hourly) {
        (Granularity::Hour, Some(hourly)) => {
            let from = plan.from.div_euclid(3_600);
            let to = (plan.to + 3_599).div_euclid(3_600);
            rows.extend(read(tx, select(hourly, "hour"), &org, from, to, true, source).await?);
        }
        (Granularity::Day, Some(hourly)) => {
            // Daily rollups before the hourly window, hourly rows in it.
            if from_day < window {
                rows.extend(
                    read(
                        tx,
                        select(source.daily, "day"),
                        &org,
                        from_day,
                        to_day.min(window),
                        false,
                        source,
                    )
                    .await?,
                );
            }
            let start = from_day.max(window);
            if start < to_day {
                rows.extend(
                    read(
                        tx,
                        select(hourly, "hour"),
                        &org,
                        start * 24,
                        to_day * 24,
                        true,
                        source,
                    )
                    .await?,
                );
            }
        }
        (_, None) => {
            rows.extend(
                read(
                    tx,
                    select(source.daily, "day"),
                    &org,
                    from_day,
                    to_day,
                    false,
                    source,
                )
                .await?,
            );
        }
    }
    Ok(rows)
}

async fn read(
    tx: &mut Transaction<'static, Any>,
    sql: String,
    org: &[u8],
    from: i64,
    to: i64,
    per_hour: bool,
    source: &Source,
) -> Result<Vec<Base>, StoreError> {
    let fetched = sqlx::query(sqlx::AssertSqlSafe(sql))
        .bind(org.to_vec())
        .bind(from)
        .bind(to)
        .fetch_all(&mut **tx)
        .await
        .map_err(StoreError::query("read analytics"))?;
    fetched
        .iter()
        .map(|row| {
            let bucket = row.get_int("bucket")?;
            let values = source
                .metrics
                .iter()
                .map(|metric| row.get_int(metric))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(Base {
                time: if per_hour {
                    bucket * 3_600
                } else {
                    bucket * 86_400
                },
                group: row.get_bytes::<16>("cell")?,
                keys: [row.get_text("k0")?, row.get_text("k1")?],
                values,
            })
        })
        .collect()
}

pub(crate) async fn fetch_owners(
    tx: &mut Transaction<'static, Any>,
    org: OrgId,
    plan: &Plan,
) -> Result<HashMap<Cell, u64>, StoreError> {
    let from_day = plan.from.div_euclid(86_400);
    let to_day = (plan.to + 86_399).div_euclid(86_400);
    let rows = sqlx::query(
        "SELECT group_id, dimension, key, bucket FROM analytics_owners_daily \
         WHERE org = $1 AND day >= $2 AND day < $3",
    )
    .bind(org.as_bytes().to_vec())
    .bind(from_day)
    .bind(to_day)
    .fetch_all(&mut **tx)
    .await
    .map_err(StoreError::query("read owner buckets"))?;
    let mut owners: HashMap<Cell, u64> = HashMap::new();
    for row in rows {
        let dimension = match row.get_text("dimension")?.as_str() {
            "group" => "group",
            "list" => "list",
            "entry" => "entry",
            "domain" => "domain",
            other => match super::metric::owner_dimension(other) {
                Some(dimension) => dimension,
                None => continue,
            },
        };
        let bucket = row.get_int("bucket")?;
        let Ok(bucket) = u32::try_from(bucket) else {
            continue;
        };
        *owners
            .entry(Cell {
                group: row.get_bytes::<16>("group_id")?,
                dimension,
                key: row.get_text("key")?,
            })
            .or_default() |= 1u64.checked_shl(bucket).unwrap_or(0);
    }
    Ok(owners)
}

/// Sums `base` into the requested buckets and dimensions and applies the
/// threshold.
#[expect(
    clippy::too_many_lines,
    reason = "bucketing, dimensions and the threshold read best in one pass"
)]
fn shape(plan: &Plan, source: &Source, base: Vec<Base>, owners: &HashMap<Cell, u64>) -> Computed {
    let by_group = plan.group_by.contains(&Dimension::Group);
    let by_device = plan.group_by.contains(&Dimension::Device);
    let key_dimension = match plan.dataset {
        Dataset::DnsBlocksByList => Some(Dimension::List),
        Dataset::DnsAllowOverrides => Some(Dimension::Entry),
        Dataset::DnsBlockedDomains => Some(Dimension::Domain),
        _ => None,
    };
    let by_key = key_dimension.is_some_and(|dimension| plan.group_by.contains(&dimension));
    let by_second =
        plan.dataset == Dataset::DnsBlockedDomains && plan.group_by.contains(&Dimension::List);
    let wanted_group = plan.group.unwrap_or(ORG_TOTAL);
    let bucket_secs = match plan.granularity {
        Granularity::Hour => 3_600,
        Granularity::Day => 86_400,
    };
    let mut sums: BTreeMap<(Vec<String>, Cell, SecondCell), Vec<i64>> = BTreeMap::new();
    let mut computed = Computed::default();
    for row in base {
        if row.time < plan.from.div_euclid(bucket_secs) * bucket_secs || row.time >= plan.to {
            continue;
        }
        if plan.dataset != Dataset::DnsDevice {
            let is_total = row.group == ORG_TOTAL;
            if by_group {
                if is_total || plan.group.is_some_and(|group| group != row.group) {
                    continue;
                }
            } else if row.group != wanted_group {
                continue;
            }
        }
        let mut keys = Vec::new();
        for dimension in &plan.group_by {
            keys.push(match dimension {
                Dimension::Time => {
                    let bucket = row.time.div_euclid(bucket_secs) * bucket_secs;
                    crate::model::Timestamp(bucket).to_string()
                }
                Dimension::Group | Dimension::Device => hex(&row.group),
                Dimension::List if plan.dataset == Dataset::DnsBlockedDomains => {
                    row.keys[1].clone()
                }
                Dimension::List | Dimension::Entry | Dimension::Domain => row.keys[0].clone(),
                _ => String::new(),
            });
        }
        let cell_group = if by_group || plan.dataset == Dataset::DnsDevice {
            row.group
        } else {
            wanted_group
        };
        // A row is judged by the people behind its own key: the domain (or
        // list, entry) when split by it, the list when a domain row is split
        // by list only, the whole group otherwise; split by both, the list
        // must pass too.
        let list_cell = by_second.then(|| Cell {
            group: cell_group,
            dimension: "list",
            key: row.keys[1].clone(),
        });
        let (cell, also) = match (by_key, list_cell) {
            (true, list) => (
                Cell {
                    group: cell_group,
                    dimension: source.dimension,
                    key: row.keys[0].clone(),
                },
                list.map(|list| (list, plan.org_threshold)),
            ),
            (false, Some(list)) => (list, None),
            (false, None) => (
                Cell {
                    group: cell_group,
                    dimension: "group",
                    key: String::new(),
                },
                None,
            ),
        };
        if by_group {
            computed.groups.push(row.group);
        }
        if by_device {
            computed.devices.push(row.group);
        }
        if (by_key && plan.dataset == Dataset::DnsBlocksByList) || by_second {
            computed.sources.push(if by_second {
                row.keys[1].clone()
            } else {
                row.keys[0].clone()
            });
        }
        let total = sums
            .entry((keys, cell, also))
            .or_insert_with(|| vec![0; row.values.len()]);
        for ((sum, value), how) in total.iter_mut().zip(&row.values).zip(source.combine) {
            *sum = match how {
                Combine::Sum => sum.saturating_add(*value),
                Combine::Max => (*sum).max(*value),
            };
        }
    }
    let mut columns: Vec<(String, &'static str)> = plan
        .group_by
        .iter()
        .map(|dimension| {
            let kind = match dimension {
                Dimension::Time => "timestamp",
                Dimension::Group | Dimension::Device | Dimension::List => "id",
                _ => "text",
            };
            (dimension.as_str().to_owned(), kind)
        })
        .collect();
    columns.extend(
        source
            .metrics
            .iter()
            .map(|metric| ((*metric).to_owned(), "count")),
    );
    let mut combine = source.combine.to_vec();
    let mut rows: Vec<OutRow> = sums
        .into_iter()
        .map(|((keys, cell, also), values)| OutRow {
            keys,
            cell,
            also,
            values,
        })
        .collect();
    if plan.dataset == Dataset::DnsBlockedDomains {
        columns.push(("people".to_owned(), "count"));
        combine.push(Combine::Max);
        for row in &mut rows {
            let people = owners.get(&row.cell).map_or(0, |bits| bits.count_ones());
            row.values.push(i64::from(people));
        }
    }
    computed.columns = columns;
    if plan.dataset == Dataset::DnsDevice || plan.asks_total() {
        computed.rows = rows;
        return computed;
    }
    // The organization (or the filtered group) itself must reach the
    // organization threshold before anything is shown.
    let scope = Cell {
        group: wanted_group,
        dimension: "group",
        key: String::new(),
    };
    let scope_owners = owners.get(&scope).map_or(0, |bits| bits.count_ones());
    if scope_owners < u32::from(plan.org_threshold) {
        computed.suppressed = u32::from(!rows.is_empty());
        computed.rows.clear();
        return computed;
    }
    let key_columns: Vec<usize> = plan
        .group_by
        .iter()
        .enumerate()
        .filter(|(_, dimension)| {
            matches!(
                dimension,
                Dimension::Group | Dimension::List | Dimension::Entry | Dimension::Domain
            )
        })
        .map(|(index, _)| index)
        .collect();
    let (kept, suppressed) = suppress(rows, owners, plan.threshold, &key_columns, &combine);
    computed.rows = kept;
    computed.rows.sort_by(|a, b| a.keys.cmp(&b.keys));
    computed.suppressed = suppressed;
    computed
}

/// The CSV of `columns` and `rows`, with a `<column>_label` column after
/// each id column whose label is known.
#[must_use]
pub(crate) fn csv(
    columns: &[acequia_core::control::admin::Column],
    rows: &[acequia_core::control::admin::AnalyticsRow],
    labels: &HashMap<String, String>,
) -> String {
    fn field(text: &str) -> String {
        if text.contains([',', '"', '\n', '\r']) {
            format!("\"{}\"", text.replace('"', "\"\""))
        } else {
            text.to_owned()
        }
    }
    let ids: Vec<bool> = columns.iter().map(|column| column.kind == "id").collect();
    let mut header = Vec::new();
    for column in columns {
        header.push(field(&column.name));
        if column.kind == "id" {
            header.push(field(&format!("{}_label", column.name)));
        }
    }
    let mut out = header.join(",");
    out.push('\n');
    for row in rows {
        let mut line = Vec::new();
        let dimensions = row.keys.iter().map(String::as_str);
        let metrics = row.values.iter().map(ToString::to_string);
        let values: Vec<String> = dimensions.map(str::to_owned).chain(metrics).collect();
        for (value, is_id) in values.iter().zip(&ids) {
            line.push(field(value));
            if *is_id {
                line.push(field(labels.get(value).map_or("", String::as_str)));
            }
        }
        out.push_str(&line.join(","));
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests;
