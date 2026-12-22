//! Ingestion of node reports (docs/analytics.md §5.3, §5.4): reports wait
//! in a per-replica queue and are written by one flush transaction, which
//! decides per (device, hour) through the device's cursor whether the
//! hour is new (`UPDATE … WHERE last_hour < $hour`), adds only new hours,
//! and commits before any of them is acknowledged. A resend after a lost
//! acknowledgement, or the same hour reaching another replica, finds the
//! cursor past it and adds nothing; a replica dying before its commit
//! acknowledged nothing, so its nodes send again.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, PoisonError};

use acequia_core::DeviceId;
use acequia_core::control::analytics::{AnalyticsReport, DnsLevel, HourReport, HourStamp};
use sqlx::{Any, Transaction};
use tokio::sync::oneshot;

use acequia_core::control::analytics::{
    DOMAIN_CONNECTIVITY, DOMAIN_EXIT, DOMAIN_INVENTORY, DOMAIN_POLICY, DOMAIN_TRAFFIC,
    TrafficLevel,
};

use super::metric::{Denial, Levels, Metrics};
use super::{
    ACCEPT_HOURS_AHEAD, ACCEPT_HOURS_BEHIND, AnalyticsStore, DEVICE_HOUR_CAP, ORG_TOTAL,
    SettingsHistory,
};
use crate::store::StoreError;

/// What a report's flush answered.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnalyticsAckOutcome {
    /// Every hour up to this one is stored or refused for good: the node
    /// drops them.
    Through(HourStamp),
}

/// One report waiting for the flush.
#[derive(Debug)]
pub(crate) struct Pending {
    pub(crate) device: DeviceId,
    /// The bucket of the device's owner.
    pub(crate) bucket: u8,
    /// The groups the device belongs to (their local ids), at ingestion.
    pub(crate) groups: Vec<[u8; 16]>,
    /// Hours before this were before the device existed.
    pub(crate) registered: HourStamp,
    pub(crate) report: AnalyticsReport,
    pub(crate) reply: oneshot::Sender<AnalyticsAckOutcome>,
    /// The drops of each hour's policy section, attributed in memory;
    /// the senders were taken out of the report.
    pub(crate) denials: BTreeMap<HourStamp, Vec<Denial>>,
}

/// What a flush needs besides the reports: the members of each group (as
/// owner buckets, for the peers' side of group pairs) and what the
/// coordinator itself saw since the last flush.
#[derive(Debug, Default)]
pub(crate) struct FlushContext {
    pub(crate) peers: HashMap<[u8; 16], Vec<u8>>,
    pub(crate) coordinator: Metrics,
}

/// The replica's queue of reports.
#[derive(Debug, Default)]
pub(crate) struct Ingest {
    queue: Mutex<Vec<Pending>>,
}

impl Ingest {
    pub(crate) fn push(&self, pending: Pending) {
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(pending);
    }

    pub(crate) fn take(&self) -> Vec<Pending> {
        std::mem::take(&mut *self.queue.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub(crate) fn len(&self) -> usize {
        self.queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// What one flush did, for metrics and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlushReport {
    /// Reports written (each acknowledged after the commit).
    pub reports: u32,
    /// Hours added.
    pub accepted: u32,
    /// Hours already counted (a resend, or another replica first).
    pub duplicates: u32,
    /// Hours outside what is accepted (too old, ahead of the clock,
    /// before the device existed, or collected while nothing was).
    pub out_of_range: u32,
    /// Sections above the level in force for their hour.
    pub refused: u32,
    /// Sections over the per-device caps.
    pub implausible: u32,
    /// Rows upserted.
    pub rows: u32,
}

/// A flush's report and the organization totals it added, for the
/// per-list counters of the metrics endpoint.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Flushed {
    /// What the flush did.
    pub report: FlushReport,
    /// Queries added.
    pub queries: u64,
    /// Blocked lookups added, per list source.
    pub blocked: Vec<(String, u64)>,
}

/// DNS counters of one hourly cell, in column order.
pub(super) const DNS_COLUMNS: [&str; 12] = [
    "queries",
    "mesh",
    "forwarded",
    "cache_hits",
    "blocked",
    "doh_blocked",
    "canary",
    "upstream_failures",
    "rate_limited",
    "exit_forwarded",
    "devices",
    "dropped",
];

/// What a flush adds, before it is written.
#[derive(Debug, Default)]
struct Aggregate {
    dns: BTreeMap<(u32, [u8; 16]), [i64; 12]>,
    lists: BTreeMap<(u32, [u8; 16], String), [i64; 2]>,
    overrides: BTreeMap<(u32, [u8; 16], String), [i64; 2]>,
    devices: BTreeMap<(u32, [u8; 16]), [i64; 4]>,
    domains: BTreeMap<(u32, [u8; 16], String, String), i64>,
    owners: BTreeSet<(u32, [u8; 16], &'static str, String, u8)>,
}

fn i(value: u32) -> i64 {
    i64::from(value)
}

impl Aggregate {
    /// Adds one accepted hour of one device.
    fn add(
        &mut self,
        pending: &Pending,
        hour: &HourReport,
        level: DnsLevel,
        per_device: bool,
        pins: &HashMap<[u8; 32], String>,
    ) {
        let day = hour.hour.day();
        let cells: Vec<[u8; 16]> = std::iter::once(ORG_TOTAL)
            .chain(pending.groups.iter().copied())
            .collect();
        let source = |pin: &[u8; 32]| pins.get(pin).cloned().unwrap_or_else(|| "other".to_owned());
        if level.counts()
            && let Some(dns) = hour.dns()
        {
            for &group in &cells {
                let row = self.dns.entry((hour.hour.0, group)).or_default();
                let values = [
                    dns.queries,
                    dns.mesh,
                    dns.forwarded,
                    dns.cache_hits,
                    dns.blocked,
                    dns.doh_blocked,
                    dns.canary,
                    dns.upstream_failures,
                    dns.rate_limited,
                    dns.exit_forwarded,
                    1,
                    u32::from(hour.dropped_hours),
                ];
                for (total, value) in row.iter_mut().zip(values) {
                    *total += i(value);
                }
                self.owners
                    .insert((day, group, "group", String::new(), pending.bucket));
                let mut seen = BTreeSet::new();
                for list in &dns.lists {
                    let source = source(&list.pin);
                    let row = self
                        .lists
                        .entry((hour.hour.0, group, source.clone()))
                        .or_default();
                    row[0] += i(list.blocked);
                    if seen.insert(source.clone()) {
                        row[1] += 1;
                    }
                    self.owners
                        .insert((day, group, "list", source, pending.bucket));
                }
                for entry in &dns.overrides {
                    let row = self
                        .overrides
                        .entry((hour.hour.0, group, entry.domain.clone()))
                        .or_default();
                    row[0] += i(entry.hits);
                    row[1] += 1;
                    self.owners
                        .insert((day, group, "entry", entry.domain.clone(), pending.bucket));
                }
            }
            if per_device {
                let row = self
                    .devices
                    .entry((day, *pending.device.local().as_bytes()))
                    .or_default();
                for (total, value) in
                    row.iter_mut()
                        .zip([dns.queries, dns.blocked, dns.forwarded, dns.cache_hits])
                {
                    *total += i(value);
                }
            }
        }
        if level.domains()
            && let Some(domains) = hour.dns_domains()
        {
            for &group in &cells {
                for domain in &domains.domains {
                    *self
                        .domains
                        .entry((day, group, domain.name.clone(), source(&domain.pin)))
                        .or_default() += i(domain.hits);
                    self.owners
                        .insert((day, group, "domain", domain.name.clone(), pending.bucket));
                }
            }
        }
    }
}

/// Whether a section of `hour` exceeds what one device can produce.
fn implausible(hour: &HourReport) -> bool {
    let over = |value: u32| value > DEVICE_HOUR_CAP;
    super::metric::implausible(hour)
        || hour.dns().is_some_and(|dns| {
            [
                dns.queries,
                dns.mesh,
                dns.forwarded,
                dns.cache_hits,
                dns.blocked,
                dns.doh_blocked,
                dns.canary,
                dns.upstream_failures,
                dns.rate_limited,
                dns.exit_forwarded,
            ]
            .into_iter()
            .any(over)
                || dns.lists.iter().any(|list| over(list.blocked))
                || dns.overrides.iter().any(|entry| over(entry.hits))
        })
        || hour
            .dns_domains()
            .is_some_and(|domains| domains.domains.iter().any(|domain| over(domain.hits)))
}

impl AnalyticsStore {
    /// Writes `pending` in one transaction; answers each report once it
    /// committed. On failure nothing is answered: the senders are dropped
    /// and the nodes send again.
    #[expect(
        clippy::too_many_lines,
        reason = "one pass over the queued reports, then one write and the answers"
    )]
    pub(crate) async fn flush(
        &self,
        org: acequia_core::OrgId,
        pending: Vec<Pending>,
        settings: &SettingsHistory,
        pins: &HashMap<[u8; 32], String>,
        now: HourStamp,
        mut context: FlushContext,
    ) -> Result<Flushed, StoreError> {
        let mut report = FlushReport::default();
        if pending.is_empty() && context.coordinator.is_empty() {
            return Ok(Flushed::default());
        }
        let mut aggregate = Aggregate::default();
        let mut metrics = std::mem::take(&mut context.coordinator);
        let mut hours = BTreeSet::new();
        for key in metrics.hourly.keys() {
            hours.insert(HourStamp(key.0));
        }
        for key in metrics.sensitive.keys() {
            hours.insert(HourStamp(key.0.saturating_mul(24)));
        }
        for activity in &metrics.activity {
            hours.insert(activity.hour);
        }
        let oldest = now.0.saturating_sub(ACCEPT_HOURS_BEHIND);
        let newest = now.0.saturating_add(ACCEPT_HOURS_AHEAD);
        let mut tx = self.write().await?;
        for item in &pending {
            for hour in &item.report.hours {
                let level = settings.dns_for_hour(hour.hour);
                if hour.hour.0 < oldest
                    || hour.hour.0 > newest
                    || hour.hour < item.registered
                    || !settings.collects_in(hour.hour)
                {
                    report.out_of_range += 1;
                    continue;
                }
                if implausible(hour) {
                    report.implausible += 1;
                    continue;
                }
                if !advance_cursor(&mut tx, org, item.device, hour.hour).await? {
                    report.duplicates += 1;
                    continue;
                }
                let levels = Levels {
                    connectivity: settings.level_for_hour(DOMAIN_CONNECTIVITY, hour.hour) > 0,
                    traffic: TrafficLevel::from_code(
                        settings.level_for_hour(DOMAIN_TRAFFIC, hour.hour),
                    ),
                    policy: settings.level_for_hour(DOMAIN_POLICY, hour.hour) > 0,
                    exit: settings.level_for_hour(DOMAIN_EXIT, hour.hour) > 0,
                    inventory: settings.level_for_hour(DOMAIN_INVENTORY, hour.hour) > 0,
                    per_device: settings.per_device_at(hour.hour.start_secs()),
                };
                if refused_sections(hour, level, levels) {
                    report.refused += 1;
                }
                let per_device = levels.per_device;
                aggregate.add(item, hour, level, per_device, pins);
                let cells: Vec<[u8; 16]> = std::iter::once(ORG_TOTAL)
                    .chain(item.groups.iter().copied())
                    .collect();
                super::metric::add_report(
                    &mut metrics,
                    org,
                    *item.device.local().as_bytes(),
                    &cells,
                    item.bucket,
                    hour,
                    levels,
                    &context.peers,
                    item.denials.get(&hour.hour).map_or(&[], Vec::as_slice),
                );
                hours.insert(hour.hour);
                report.accepted += 1;
            }
        }
        self.ensure_partitions(&mut tx, &hours).await?;
        report.rows = write_aggregate(&mut tx, org, &aggregate).await?;
        report.rows += super::metric::write(&mut tx, org, &mut metrics).await?;
        tx.commit()
            .await
            .map_err(StoreError::query("commit analytics"))?;
        for item in pending {
            if let Some(through) = item.report.through() {
                report.reports += 1;
                let _gone = item.reply.send(AnalyticsAckOutcome::Through(through));
            }
        }
        let queries = aggregate
            .dns
            .iter()
            .filter(|((_, group), _)| *group == ORG_TOTAL)
            .map(|(_, values)| u64::try_from(values[0]).unwrap_or(0))
            .sum();
        let mut blocked: BTreeMap<String, u64> = BTreeMap::new();
        for ((_, group, source), [count, _]) in &aggregate.lists {
            if *group == ORG_TOTAL {
                *blocked.entry(source.clone()).or_default() += u64::try_from(*count).unwrap_or(0);
            }
        }
        Ok(Flushed {
            report,
            queries,
            blocked: blocked.into_iter().collect(),
        })
    }
}

/// Moves the device's cursor to `hour` when it is past the cursor; `false`
/// when the hour was already counted.
async fn advance_cursor(
    tx: &mut Transaction<'static, Any>,
    org: acequia_core::OrgId,
    device: DeviceId,
    hour: HourStamp,
) -> Result<bool, StoreError> {
    let org = org.as_bytes().to_vec();
    let device = device.local().as_bytes().to_vec();
    let hour = i64::from(hour.0);
    let moved = sqlx::query(
        "UPDATE analytics_cursor SET last_hour = $3 \
         WHERE org = $1 AND device = $2 AND last_hour < $3",
    )
    .bind(&org)
    .bind(&device)
    .bind(hour)
    .execute(&mut **tx)
    .await
    .map_err(StoreError::query("advance an analytics cursor"))?
    .rows_affected();
    if moved > 0 {
        return Ok(true);
    }
    let inserted = sqlx::query(
        "INSERT INTO analytics_cursor (org, device, last_hour) VALUES ($1, $2, $3) \
         ON CONFLICT (org, device) DO NOTHING",
    )
    .bind(&org)
    .bind(&device)
    .bind(hour)
    .execute(&mut **tx)
    .await
    .map_err(StoreError::query("start an analytics cursor"))?
    .rows_affected();
    Ok(inserted > 0)
}

#[expect(
    clippy::too_many_lines,
    reason = "one upsert per table, written once for both engines"
)]
async fn write_aggregate(
    tx: &mut Transaction<'static, Any>,
    org: acequia_core::OrgId,
    aggregate: &Aggregate,
) -> Result<u32, StoreError> {
    let org = org.as_bytes().to_vec();
    let mut rows = 0u32;
    let columns = &DNS_COLUMNS;
    let list = columns.join(", ");
    let placeholders: Vec<String> = (4..4 + columns.len()).map(|n| format!("${n}")).collect();
    let updates: Vec<String> = columns
        .iter()
        .map(|column| format!("{column} = analytics_dns_hourly.{column} + excluded.{column}"))
        .collect();
    let dns_sql = format!(
        "INSERT INTO analytics_dns_hourly (org, hour, group_id, {list}) \
         VALUES ($1, $2, $3, {}) ON CONFLICT (org, hour, group_id) DO UPDATE SET {}",
        placeholders.join(", "),
        updates.join(", ")
    );
    for ((hour, group), values) in &aggregate.dns {
        let mut query = sqlx::query(sqlx::AssertSqlSafe(dns_sql.clone()))
            .bind(&org)
            .bind(i64::from(*hour))
            .bind(group.to_vec());
        for value in values {
            query = query.bind(*value);
        }
        query
            .execute(&mut **tx)
            .await
            .map_err(StoreError::query("add DNS counters"))?;
        rows += 1;
    }
    for ((hour, group, source), [blocked, devices]) in &aggregate.lists {
        sqlx::query(
            "INSERT INTO analytics_dns_list_hourly (org, hour, group_id, source, blocked, devices) \
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (org, hour, group_id, source) DO UPDATE \
             SET blocked = analytics_dns_list_hourly.blocked + excluded.blocked, \
             devices = analytics_dns_list_hourly.devices + excluded.devices",
        )
        .bind(&org)
        .bind(i64::from(*hour))
        .bind(group.to_vec())
        .bind(source.as_str())
        .bind(*blocked)
        .bind(*devices)
        .execute(&mut **tx)
        .await
        .map_err(StoreError::query("add list counters"))?;
        rows += 1;
    }
    for ((hour, group, entry), [hits, devices]) in &aggregate.overrides {
        sqlx::query(
            "INSERT INTO analytics_dns_override_hourly (org, hour, group_id, entry, hits, devices) \
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (org, hour, group_id, entry) DO UPDATE \
             SET hits = analytics_dns_override_hourly.hits + excluded.hits, \
             devices = analytics_dns_override_hourly.devices + excluded.devices",
        )
        .bind(&org)
        .bind(i64::from(*hour))
        .bind(group.to_vec())
        .bind(entry.as_str())
        .bind(*hits)
        .bind(*devices)
        .execute(&mut **tx)
        .await
        .map_err(StoreError::query("add allowed-domain counters"))?;
        rows += 1;
    }
    for ((day, device), [queries, blocked, forwarded, cache_hits]) in &aggregate.devices {
        sqlx::query(
            "INSERT INTO analytics_dns_device_daily \
             (org, day, device, queries, blocked, forwarded, cache_hits) \
             VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (org, day, device) DO UPDATE \
             SET queries = analytics_dns_device_daily.queries + excluded.queries, \
             blocked = analytics_dns_device_daily.blocked + excluded.blocked, \
             forwarded = analytics_dns_device_daily.forwarded + excluded.forwarded, \
             cache_hits = analytics_dns_device_daily.cache_hits + excluded.cache_hits",
        )
        .bind(&org)
        .bind(i64::from(*day))
        .bind(device.to_vec())
        .bind(*queries)
        .bind(*blocked)
        .bind(*forwarded)
        .bind(*cache_hits)
        .execute(&mut **tx)
        .await
        .map_err(StoreError::query("add per-device counters"))?;
        rows += 1;
    }
    for ((day, group, domain, source), hits) in &aggregate.domains {
        sqlx::query(
            "INSERT INTO analytics_dns_domain_daily (org, day, group_id, domain, source, hits) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (org, day, group_id, domain, source) DO UPDATE \
             SET hits = analytics_dns_domain_daily.hits + excluded.hits",
        )
        .bind(&org)
        .bind(i64::from(*day))
        .bind(group.to_vec())
        .bind(domain.as_str())
        .bind(source.as_str())
        .bind(*hits)
        .execute(&mut **tx)
        .await
        .map_err(StoreError::query("add blocked names"))?;
        rows += 1;
    }
    for (day, group, dimension, key, bucket) in &aggregate.owners {
        sqlx::query(
            "INSERT INTO analytics_owners_daily (org, day, group_id, dimension, key, bucket) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (org, day, group_id, dimension, key, bucket) DO NOTHING",
        )
        .bind(&org)
        .bind(i64::from(*day))
        .bind(group.to_vec())
        .bind(*dimension)
        .bind(key.as_str())
        .bind(i64::from(*bucket))
        .execute(&mut **tx)
        .await
        .map_err(StoreError::query("add owner buckets"))?;
        rows += 1;
    }
    Ok(rows)
}

/// Whether `hour` carries a section the levels in force did not allow (it
/// is not stored).
fn refused_sections(hour: &HourReport, dns: DnsLevel, levels: Levels) -> bool {
    use acequia_core::control::analytics::Section;
    hour.sections.iter().any(|section| match section {
        Section::Dns(_) => !dns.counts(),
        Section::DnsDomains(_) => !dns.domains(),
        Section::Connectivity(_) => !levels.connectivity,
        Section::Traffic(_) | Section::ServedPorts(_) => !levels.traffic.counts(),
        Section::GroupPairs(_) => !levels.traffic.group_pairs(),
        Section::Policy(_) => !levels.policy,
        Section::ExitServing(_) | Section::ExitUse(_) => !levels.exit,
        Section::Inventory(_) | Section::Stability(_) => !levels.inventory,
    })
}
