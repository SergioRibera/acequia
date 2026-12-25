//! Connectivity, traffic and policy datasets (docs/analytics.md §3.2 to
//! §3.4) in the store's shared layout: one row per dataset cell (a group
//! and up to two keys) with six summed counters, a count of devices and a
//! peak (`migrations/analytics/*/0002_metrics.sql`). What each counter
//! means is defined here, once for ingestion and queries.
//!
//! Every cell also records the owner buckets of whoever contributed to it,
//! per key it can be split by (`1:<k1>`, `2:<k2>`, `12:<k1>|<k2>`, and `""`
//! for the dataset in the group), so a row is judged on the people behind
//! each dimension it reveals: the peers' side of a group pair and the
//! senders of a denial are recorded as owner dimensions of their own.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use acequia_core::OrgId;
use acequia_core::control::admin::{Dataset, Dimension, Granularity};
use acequia_core::control::analytics::{
    HourReport, HourStamp, OFFLINE_BUCKETS, PROTOCOL_ICMP, PROTOCOL_TCP, PROTOCOL_UDP, RTT_BUCKETS,
    SCOPE_EXIT_SERVE, SCOPE_EXIT_USE, TrafficLevel,
};
use sqlx::{Any, Transaction};

use super::query::{Cell, Combine, Computed, OutRow, Plan, hex, overlap, suppress};
use super::{AnalyticsStore, DEVICE_HOUR_CAP, HOURLY_DAYS, ORG_TOTAL};
use crate::store::{RowExt as _, StoreError};

/// Owner dimension of the peers' side of a group pair: the members of the
/// group traffic went to.
pub(crate) const PAIR_PEER: &str = "traffic.group_pairs#peer";
/// Owner dimension of the senders of a denial.
pub(crate) const DENIAL_SENDER: &str = "rules.denials#sender";

/// The owner dimension named `name`, when it is one of ours.
pub(crate) fn owner_dimension(name: &str) -> Option<&'static str> {
    Dataset::ALL
        .iter()
        .map(|dataset| dataset.as_str())
        .chain([PAIR_PEER, DENIAL_SENDER])
        .find(|known| *known == name)
}

/// One cell's counters.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Values {
    /// Summed counters.
    pub(crate) v: [i64; 6],
    /// Devices behind the cell (one per report).
    pub(crate) devices: i64,
    /// The largest value seen.
    pub(crate) peak: i64,
}

impl Values {
    /// Counters `v`, the rest zero.
    pub(crate) fn of(v: &[i64]) -> Self {
        let mut values = Self::default();
        for (slot, value) in values.v.iter_mut().zip(v) {
            *slot = *value;
        }
        values
    }

    /// The same, from one device.
    pub(crate) fn device(v: &[i64]) -> Self {
        Self {
            devices: 1,
            ..Self::of(v)
        }
    }

    fn add(&mut self, other: &Self) {
        for (total, value) in self.v.iter_mut().zip(other.v) {
            *total = total.saturating_add(value);
        }
        self.devices = self.devices.saturating_add(other.devices);
        self.peak = self.peak.max(other.peak);
    }

    fn is_empty(&self) -> bool {
        self.v.iter().all(|value| *value == 0) && self.peak == 0 && self.devices == 0
    }
}

/// A cell: bucket (hour or day), group (or device), dataset, keys.
pub(crate) type CellKey = (u32, [u8; 16], &'static str, String, String);

/// A device's first identified session of a day (CON-1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Activity {
    pub(crate) device: [u8; 16],
    pub(crate) hour: HourStamp,
    pub(crate) groups: Vec<[u8; 16]>,
    pub(crate) bucket: u8,
    /// The device was registered that day.
    pub(crate) new: bool,
}

/// What a flush adds to the shared layout.
#[derive(Debug, Default)]
pub(crate) struct Metrics {
    /// Cells by hour.
    pub(crate) hourly: BTreeMap<CellKey, Values>,
    /// Content and per-device cells, by day.
    pub(crate) sensitive: BTreeMap<CellKey, Values>,
    /// Owner buckets: day, group, dimension, key, bucket.
    pub(crate) owners: BTreeSet<(u32, [u8; 16], &'static str, String, u8)>,
    /// First sessions of the day.
    pub(crate) activity: Vec<Activity>,
}

/// The owner keys of a cell with keys `k1` and `k2`.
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

impl Metrics {
    /// Whether nothing is held.
    pub(crate) fn is_empty(&self) -> bool {
        self.hourly.is_empty() && self.sensitive.is_empty() && self.activity.is_empty()
    }

    /// Adds `values` to the cell in each of `groups` (the organization
    /// total among them) and `bucket` to its owners.
    pub(crate) fn add(
        &mut self,
        hour: HourStamp,
        groups: &[[u8; 16]],
        dataset: Dataset,
        keys: (&str, &str),
        values: Values,
        bucket: Option<u8>,
    ) {
        if values.is_empty() {
            return;
        }
        let name = dataset.as_str();
        for &group in groups {
            self.hourly
                .entry((hour.0, group, name, keys.0.to_owned(), keys.1.to_owned()))
                .or_default()
                .add(&values);
            if let Some(bucket) = bucket {
                self.owner(hour.day(), group, name, keys, bucket);
            }
        }
    }

    /// Adds `values` to a daily content or per-device cell.
    pub(crate) fn add_sensitive(
        &mut self,
        day: u32,
        group: [u8; 16],
        dataset: Dataset,
        keys: (&str, &str),
        values: Values,
        bucket: Option<u8>,
    ) {
        if values.is_empty() {
            return;
        }
        let name = dataset.as_str();
        self.sensitive
            .entry((day, group, name, keys.0.to_owned(), keys.1.to_owned()))
            .or_default()
            .add(&values);
        if let Some(bucket) = bucket {
            self.owner(day, group, name, keys, bucket);
        }
    }

    /// Records `bucket` behind every key of a cell of `dimension`.
    pub(crate) fn owner(
        &mut self,
        day: u32,
        group: [u8; 16],
        dimension: &'static str,
        keys: (&str, &str),
        bucket: u8,
    ) {
        for key in owner_keys(keys.0, keys.1) {
            self.owners.insert((day, group, dimension, key, bucket));
        }
    }
}

/// The levels a report is judged against for one hour.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one switch per collection domain, as the settings name them"
)]
pub(crate) struct Levels {
    pub(crate) connectivity: bool,
    pub(crate) traffic: TrafficLevel,
    pub(crate) policy: bool,
    pub(crate) exit: bool,
    pub(crate) inventory: bool,
    pub(crate) per_device: bool,
}

/// A denial attributed by the coordinator: the reason and rule a sender's
/// dropped packets came to, and the sender's owner bucket. The sender
/// itself is not kept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Denial {
    pub(crate) reason: &'static str,
    /// The rule's id (local, hex), empty when none decided it.
    pub(crate) rule: String,
    pub(crate) packets: u32,
    pub(crate) sender: u8,
}

/// The name of a traffic scope code.
const fn scope_name(scope: u8) -> &'static str {
    match scope {
        SCOPE_EXIT_USE => "exit_use",
        SCOPE_EXIT_SERVE => "exit_serve",
        _ => "mesh",
    }
}

/// The name of a protocol class code.
pub(crate) const fn protocol_name(protocol: u8) -> &'static str {
    match protocol {
        PROTOCOL_TCP => "tcp",
        PROTOCOL_UDP => "udp",
        PROTOCOL_ICMP => "icmp",
        _ => "other",
    }
}

fn i(value: u32) -> i64 {
    i64::from(value)
}

fn u(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Whether a section of `hour` exceeds what one device can produce in an
/// hour (packets and bytes by their own caps).
pub(crate) fn implausible(hour: &HourReport) -> bool {
    /// Seconds in an hour, with a minute's slack for clocks.
    const SECS: u32 = 3_660;
    /// Packets one device may move in an hour (about 2.8 Mpackets/s).
    const PACKETS: u64 = 10_000_000_000;
    /// Bytes one device may move in an hour (about 22 Gb/s).
    const BYTES: u64 = 10_000_000_000_000;
    let over = |value: u32| value > DEVICE_HOUR_CAP;
    let connectivity = hour.connectivity().is_some_and(|c| {
        [c.up_secs, c.session_secs, c.locked_secs, c.locked_down_secs]
            .into_iter()
            .any(|secs| secs > SECS)
            || [
                c.reconnects,
                c.replica_changes,
                c.peer_minutes_direct,
                c.peer_minutes_relayed,
                c.dials_direct,
                c.dials_relayed,
                c.dials_failed,
                c.switched_in,
                c.switched_out,
            ]
            .into_iter()
            .chain(c.rtt.iter().copied())
            .chain(c.offline.iter().copied())
            .any(over)
    });
    let traffic = hour.traffic().is_some_and(|t| {
        t.volumes
            .iter()
            .any(|volume| volume.bytes > BYTES || volume.packets > PACKETS)
            || [
                t.admitted_rule,
                t.admitted_reply,
                t.admitted_exit,
                t.dropped_no_rule,
                t.dropped_rejected,
                t.dropped_malformed,
                t.dropped_unroutable,
                t.dropped_exit_refused,
                t.dropped_gate,
            ]
            .into_iter()
            .any(|packets| packets > PACKETS)
            || t.gate_peak_bytes > BYTES
    });
    let ports = hour
        .served_ports()
        .is_some_and(|s| s.ports.iter().any(|port| over(port.flows)));
    let pairs = hour.group_pairs().is_some_and(|g| {
        g.groups
            .iter()
            .any(|group| group.bytes > BYTES || over(group.flows))
    });
    let policy = hour.policy().is_some_and(|p| {
        over(p.untagged)
            || p.hits.iter().any(|hit| over(hit.flows))
            || p.dropped.iter().any(|sender| over(sender.packets))
    });
    let exit = hour.exit_serving().is_some_and(|e| {
        e.serving_secs > SECS
            || over(e.users_peak)
            || [e.bytes_in, e.bytes_out]
                .into_iter()
                .any(|bytes| bytes > BYTES)
            || [e.packets, e.refused]
                .into_iter()
                .any(|packets| packets > PACKETS)
    }) || hour.exit_use().is_some_and(|u| {
        u.held_secs > SECS
            || over(u.fallbacks)
            || u.exits
                .iter()
                .any(|used| used.secs > SECS || used.bytes_in > BYTES || used.bytes_out > BYTES)
    });
    let stability = hour.stability().is_some_and(|s| {
        over(s.starts) || s.crashes.iter().any(|component| over(component.crashes))
    });
    connectivity || traffic || ports || pairs || policy || exit || stability
}

/// What one accepted hour of one device adds, at the levels in force.
/// `cells` are the device's groups and the organization total; `peers`
/// the owner buckets of each group's members (the peers' side of pairs);
/// `denials` the attributed drops of the hour.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "every input of the mapping, computed once per flush, mapped section by section"
)]
pub(crate) fn add_report(
    metrics: &mut Metrics,
    org: OrgId,
    device: [u8; 16],
    cells: &[[u8; 16]],
    bucket: u8,
    hour: &HourReport,
    levels: Levels,
    peers: &HashMap<[u8; 16], Vec<u8>>,
    denials: &[Denial],
) {
    let at = hour.hour;
    let owner = Some(bucket);
    if levels.connectivity
        && let Some(c) = hour.connectivity()
    {
        metrics.add(
            at,
            cells,
            Dataset::ConnectivitySessions,
            ("", ""),
            Values::device(&[
                i(c.up_secs),
                i(c.session_secs),
                i(c.reconnects),
                i(c.replica_changes),
            ]),
            owner,
        );
        metrics.add(
            at,
            cells,
            Dataset::ConnectivityPaths,
            ("", ""),
            Values::device(&[
                i(c.peer_minutes_direct),
                i(c.peer_minutes_relayed),
                i(c.dials_direct),
                i(c.dials_relayed),
                i(c.dials_failed),
            ]),
            owner,
        );
        for (index, samples) in c.rtt.iter().enumerate().take(RTT_BUCKETS) {
            let key = format!("rtt/{index:02}");
            metrics.add(
                at,
                cells,
                Dataset::ConnectivityLatency,
                (&key, ""),
                Values::of(&[i(*samples)]),
                owner,
            );
        }
        for (index, samples) in c.offline.iter().enumerate().take(OFFLINE_BUCKETS) {
            let key = format!("offline/{index:02}");
            metrics.add(
                at,
                cells,
                Dataset::ConnectivityLatency,
                (&key, ""),
                Values::of(&[i(*samples)]),
                owner,
            );
        }
        if c.locked_secs > 0 {
            metrics.add(
                at,
                cells,
                Dataset::LockCompliance,
                ("", ""),
                Values::device(&[i(c.locked_secs), i(c.locked_down_secs)]),
                owner,
            );
        }
        if c.switched_in > 0 || c.switched_out > 0 {
            metrics.add(
                at,
                cells,
                Dataset::NetworksSwitching,
                ("", ""),
                Values::device(&[i(c.switched_in), i(c.switched_out)]),
                owner,
            );
        }
    }
    if levels.traffic.counts() {
        add_traffic(metrics, at, cells, owner, hour);
    }
    if levels.exit {
        add_exit(
            metrics,
            org,
            device,
            at,
            cells,
            owner,
            hour,
            levels.per_device,
        );
    }
    if levels.inventory {
        add_inventory(metrics, device, at, cells, owner, hour, levels.per_device);
    }
    if levels.traffic.group_pairs()
        && let Some(pairs) = hour.group_pairs()
    {
        for traffic in &pairs.groups {
            if traffic.group.org() != org {
                continue;
            }
            let peer = *traffic.group.local().as_bytes();
            let Some(members) = peers.get(&peer) else {
                continue;
            };
            let key = hex(&peer);
            for &group in cells {
                metrics.add_sensitive(
                    at.day(),
                    group,
                    Dataset::TrafficGroupPairs,
                    (&key, ""),
                    Values::of(&[u(traffic.bytes), i(traffic.flows)]),
                    owner,
                );
            }
            for &member in members {
                metrics.owner(at.day(), ORG_TOTAL, PAIR_PEER, (&key, ""), member);
            }
        }
    }
    if levels.policy
        && let Some(policy) = hour.policy()
    {
        for hit in &policy.hits {
            if hit.rule.org() != org {
                continue;
            }
            let key = hex(hit.rule.local().as_bytes());
            metrics.add(
                at,
                cells,
                Dataset::RuleHits,
                (&key, ""),
                Values::of(&[i(hit.flows)]),
                owner,
            );
        }
        metrics.add(
            at,
            cells,
            Dataset::RuleHits,
            ("untagged", ""),
            Values::of(&[i(policy.untagged)]),
            owner,
        );
        for denial in denials {
            metrics.add(
                at,
                cells,
                Dataset::RuleDenials,
                (denial.reason, &denial.rule),
                Values::of(&[i(denial.packets)]),
                owner,
            );
            for &group in cells {
                metrics.owner(
                    at.day(),
                    group,
                    DENIAL_SENDER,
                    (denial.reason, &denial.rule),
                    denial.sender,
                );
            }
        }
    }
}

/// The exit-node sections: what an exit node served (organization cell
/// only, by exit node), what a device used (per group, by exit node).
#[expect(
    clippy::too_many_arguments,
    reason = "the report's cells, owner and levels, as add_report has them"
)]
fn add_exit(
    metrics: &mut Metrics,
    org: OrgId,
    device: [u8; 16],
    at: HourStamp,
    cells: &[[u8; 16]],
    owner: Option<u8>,
    hour: &HourReport,
    per_device: bool,
) {
    if let Some(serving) = hour.exit_serving() {
        let key = hex(&device);
        metrics.add(
            at,
            &[ORG_TOTAL],
            Dataset::ExitServing,
            (&key, ""),
            Values {
                peak: i(serving.users_peak),
                ..Values::device(&[
                    i(serving.serving_secs),
                    u(serving.bytes_out),
                    u(serving.bytes_in),
                    u(serving.packets),
                    u(serving.refused),
                ])
            },
            None,
        );
    }
    if let Some(used) = hour.exit_use() {
        let mut total = [0i64; 4];
        for exit in used.exits.iter().filter(|exit| exit.exit.org() == org) {
            let key = hex(exit.exit.local().as_bytes());
            metrics.add(
                at,
                cells,
                Dataset::ExitUse,
                (&key, ""),
                Values::device(&[i(exit.secs), u(exit.bytes_out), u(exit.bytes_in)]),
                owner,
            );
            total[0] += i(exit.secs);
            total[1] = total[1].saturating_add(u(exit.bytes_out));
            total[2] = total[2].saturating_add(u(exit.bytes_in));
        }
        if used.held_secs > 0 || used.fallbacks > 0 {
            metrics.add(
                at,
                cells,
                Dataset::ExitUse,
                ("none", ""),
                Values::device(&[0, 0, 0, i(used.held_secs), i(used.fallbacks)]),
                owner,
            );
        }
        total[3] = i(used.held_secs);
        if per_device {
            metrics.add_sensitive(
                at.day(),
                device,
                Dataset::ExitUseDevice,
                ("", ""),
                Values::of(&total),
                None,
            );
        }
    }
}

/// The inventory sections: one device per facet and hour (a day's count
/// is its busiest hour's), starts and crashes by component and version.
fn add_inventory(
    metrics: &mut Metrics,
    device: [u8; 16],
    at: HourStamp,
    cells: &[[u8; 16]],
    owner: Option<u8>,
    hour: &HourReport,
    per_device: bool,
) {
    if let Some(facts) = hour.inventory() {
        for facet in inventory_facets(facts) {
            metrics.add(
                at,
                cells,
                Dataset::Inventory,
                (&facet, ""),
                Values::device(&[]),
                owner,
            );
            if per_device {
                metrics.add_sensitive(
                    at.day(),
                    device,
                    Dataset::InventoryDevice,
                    (&facet, ""),
                    Values::of(&[1]),
                    None,
                );
            }
        }
    }
    if let Some(stability) = hour.stability() {
        let version = if stability.client_version.is_empty() {
            "unknown".to_owned()
        } else {
            stability.client_version.clone()
        };
        let component_name = |code: u8| match code {
            acequia_core::control::analytics::COMPONENT_SERVICE => "service",
            acequia_core::control::analytics::COMPONENT_TUNNEL => "tunnel",
            acequia_core::control::analytics::COMPONENT_APP => "app",
            _ => "other",
        };
        let starts_of = |component: &str| {
            if component == "service" || component == "tunnel" {
                stability.starts
            } else {
                0
            }
        };
        let mut seen = false;
        for crashes in &stability.crashes {
            let name = component_name(crashes.component);
            seen |= name == "service" || name == "tunnel";
            metrics.add(
                at,
                cells,
                Dataset::Stability,
                (name, &version),
                Values::device(&[i(starts_of(name)), i(crashes.crashes)]),
                owner,
            );
        }
        if !seen && stability.starts > 0 {
            metrics.add(
                at,
                cells,
                Dataset::Stability,
                ("service", &version),
                Values::device(&[i(stability.starts), 0]),
                owner,
            );
        }
    }
}

/// The facets of a device's facts, as `os/linux`, `os_version/linux 6`,
/// `form/desktop`, `arch/x86_64`, `version/0.1.0`, `product/client`.
pub(crate) fn inventory_facets(
    facts: &acequia_core::control::analytics::InventoryFacts,
) -> Vec<String> {
    use acequia_core::control::analytics::{
        FORM_PHONE, FORM_SERVER, OS_ANDROID, OS_IOS, OS_LINUX, OS_MACOS, OS_WINDOWS,
        PRODUCT_MOBILE, PRODUCT_NODE,
    };
    let os = match facts.os {
        OS_LINUX => "linux",
        OS_MACOS => "macos",
        OS_WINDOWS => "windows",
        OS_ANDROID => "android",
        OS_IOS => "ios",
        _ => "other",
    };
    let form = match facts.form {
        FORM_PHONE => "phone",
        FORM_SERVER => "server",
        _ => "desktop",
    };
    let product = match facts.product {
        PRODUCT_NODE => "node",
        PRODUCT_MOBILE => "mobile",
        _ => "client",
    };
    let text = |value: &str| {
        if value.is_empty() {
            "unknown".to_owned()
        } else {
            value.to_owned()
        }
    };
    vec![
        format!("os/{os}"),
        format!("os_version/{os} {}", facts.os_major),
        format!("form/{form}"),
        format!("arch/{}", text(&facts.arch)),
        format!("version/{}", text(&facts.client_version)),
        format!("product/{product}"),
    ]
}

fn add_traffic(
    metrics: &mut Metrics,
    at: HourStamp,
    cells: &[[u8; 16]],
    owner: Option<u8>,
    hour: &HourReport,
) {
    if let Some(t) = hour.traffic() {
        for volume in &t.volumes {
            let key = format!(
                "{}/{}/{}",
                scope_name(volume.scope),
                protocol_name(volume.protocol),
                if volume.inbound { "in" } else { "out" }
            );
            metrics.add(
                at,
                cells,
                Dataset::TrafficVolume,
                (&key, ""),
                Values::of(&[u(volume.bytes), u(volume.packets)]),
                owner,
            );
        }
        let verdicts = [
            ("admitted_rule", t.admitted_rule),
            ("admitted_reply", t.admitted_reply),
            ("admitted_exit", t.admitted_exit),
            ("dropped_no_rule", t.dropped_no_rule),
            ("dropped_rejected", t.dropped_rejected),
            ("dropped_malformed", t.dropped_malformed),
            ("dropped_unroutable", t.dropped_unroutable),
            ("dropped_exit_refused", t.dropped_exit_refused),
            ("dropped_gate", t.dropped_gate),
        ];
        for (kind, packets) in verdicts {
            metrics.add(
                at,
                cells,
                Dataset::FilterVerdicts,
                (kind, ""),
                Values::of(&[u(packets)]),
                owner,
            );
        }
        if t.gate_peak_bytes > 0 {
            metrics.add(
                at,
                cells,
                Dataset::FilterVerdicts,
                ("gate_held", ""),
                Values {
                    peak: u(t.gate_peak_bytes),
                    ..Values::default()
                },
                owner,
            );
        }
    }
    if let Some(ports) = hour.served_ports() {
        for port in &ports.ports {
            let key = if port.port == 0 {
                format!("{}/other", protocol_name(port.protocol))
            } else {
                format!("{}/{}", protocol_name(port.protocol), port.port)
            };
            metrics.add(
                at,
                cells,
                Dataset::TrafficServedPorts,
                (&key, ""),
                Values::of(&[i(port.flows)]),
                owner,
            );
        }
    }
}

/// Columns of the shared layout, by name.
const COLUMNS: [&str; 8] = ["v0", "v1", "v2", "v3", "v4", "v5", "devices", "peak"];

/// Writes `metrics` (upserts that add), and the first sessions of the day
/// whose device was not counted active that day yet.
pub(crate) async fn write(
    tx: &mut Transaction<'static, Any>,
    org: OrgId,
    metrics: &mut Metrics,
) -> Result<u32, StoreError> {
    let org_bytes = org.as_bytes().to_vec();
    for activity in std::mem::take(&mut metrics.activity) {
        if !first_of_day(tx, &org_bytes, activity.device, activity.hour.day()).await? {
            continue;
        }
        let cells: Vec<[u8; 16]> = std::iter::once(ORG_TOTAL)
            .chain(activity.groups.iter().copied())
            .collect();
        metrics.add(
            activity.hour,
            &cells,
            Dataset::ConnectivityActivity,
            ("", ""),
            Values::of(&[1, i64::from(activity.new)]),
            Some(activity.bucket),
        );
    }
    let mut rows = 0u32;
    for (table, cells, bucket) in [
        ("analytics_metric_hourly", &metrics.hourly, "hour"),
        (
            "analytics_metric_sensitive_daily",
            &metrics.sensitive,
            "day",
        ),
    ] {
        let sql = format!(
            "INSERT INTO {table} (org, {bucket}, group_id, dataset, k1, k2, {cols}) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) \
             ON CONFLICT (org, {bucket}, group_id, dataset, k1, k2) DO UPDATE SET \
             v0 = {table}.v0 + excluded.v0, v1 = {table}.v1 + excluded.v1, \
             v2 = {table}.v2 + excluded.v2, v3 = {table}.v3 + excluded.v3, \
             v4 = {table}.v4 + excluded.v4, v5 = {table}.v5 + excluded.v5, \
             devices = {table}.devices + excluded.devices, \
             peak = CASE WHEN excluded.peak > {table}.peak THEN excluded.peak \
             ELSE {table}.peak END",
            cols = COLUMNS.join(", ")
        );
        for ((at, group, dataset, k1, k2), values) in cells {
            let mut query = sqlx::query(sqlx::AssertSqlSafe(sql.clone()))
                .bind(&org_bytes)
                .bind(i64::from(*at))
                .bind(group.to_vec())
                .bind(*dataset)
                .bind(k1.as_str())
                .bind(k2.as_str());
            for value in values.v {
                query = query.bind(value);
            }
            query
                .bind(values.devices)
                .bind(values.peak)
                .execute(&mut **tx)
                .await
                .map_err(StoreError::query("add analytics counters"))?;
            rows += 1;
        }
    }
    for (day, group, dimension, key, bucket) in &metrics.owners {
        sqlx::query(
            "INSERT INTO analytics_owners_daily (org, day, group_id, dimension, key, bucket) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (org, day, group_id, dimension, key, bucket) DO NOTHING",
        )
        .bind(&org_bytes)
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

/// Moves the device's activity cursor to `day`; `false` when it was
/// already counted that day.
async fn first_of_day(
    tx: &mut Transaction<'static, Any>,
    org: &[u8],
    device: [u8; 16],
    day: u32,
) -> Result<bool, StoreError> {
    let moved = sqlx::query(
        "UPDATE analytics_activity SET last_day = $3 \
         WHERE org = $1 AND device = $2 AND last_day < $3",
    )
    .bind(org.to_vec())
    .bind(device.to_vec())
    .bind(i64::from(day))
    .execute(&mut **tx)
    .await
    .map_err(StoreError::query("advance an activity cursor"))?
    .rows_affected();
    if moved > 0 {
        return Ok(true);
    }
    let inserted = sqlx::query(
        "INSERT INTO analytics_activity (org, device, last_day) VALUES ($1, $2, $3) \
         ON CONFLICT (org, device) DO NOTHING",
    )
    .bind(org.to_vec())
    .bind(device.to_vec())
    .bind(i64::from(day))
    .execute(&mut **tx)
    .await
    .map_err(StoreError::query("start an activity cursor"))?
    .rows_affected();
    Ok(inserted > 0)
}

/// Which table of the shared layout holds a dataset.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Table {
    /// Hourly rows, rolled up into daily ones past the hourly window.
    Hourly,
    /// Daily rows only: snapshots and rollups the coordinator writes.
    Daily,
    /// Daily content or per-device rows.
    Sensitive,
}

impl Table {
    /// The daily table rows of this kind live in.
    pub(crate) const fn daily(self) -> &'static str {
        match self {
            Self::Hourly | Self::Daily => "analytics_metric_daily",
            Self::Sensitive => "analytics_metric_sensitive_daily",
        }
    }
}

/// Where a metric dataset is stored and how its metrics read.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Source {
    /// Its table.
    pub(crate) table: Table,
    /// Per metric: the column, or `people` for the owners of the cell.
    pub(crate) columns: &'static [&'static str],
}

pub(crate) fn source(dataset: Dataset) -> Option<Source> {
    use Table::{Daily, Hourly, Sensitive};
    let (table, columns): (Table, &'static [&'static str]) = match dataset {
        Dataset::ConnectivityActivity => (Hourly, &["v0", "v1", "people"]),
        Dataset::ConnectivityPresence => (Hourly, &["v0", "v1", "v2", "v3", "v4"]),
        Dataset::ConnectivityPresenceDevice | Dataset::TrafficGroupPairs => {
            (Sensitive, &["v0", "v1"])
        }
        Dataset::ConnectivitySessions => (Hourly, &["v0", "v1", "v2", "v3", "devices"]),
        Dataset::ConnectivityPaths => (Hourly, &["v0", "v1", "v2", "v3", "v4", "devices"]),
        Dataset::ConnectivityLatency
        | Dataset::ConnectOutcomes
        | Dataset::ExplainUsage
        | Dataset::RuleDenials
        | Dataset::AdminCalls
        | Dataset::DnsListHealth => (Hourly, &["v0"]),
        Dataset::TrafficVolume | Dataset::AdminNotices => (Hourly, &["v0", "v1"]),
        Dataset::TrafficServedPorts | Dataset::RuleHits => (Hourly, &["v0", "people"]),
        Dataset::FilterVerdicts => (Hourly, &["v0", "peak"]),
        Dataset::RuleCoverage | Dataset::EnrollmentInvites => {
            (Daily, &["v0", "v1", "v2", "v3", "v4", "v5"])
        }
        Dataset::LockCompliance | Dataset::NetworksSwitching => (Hourly, &["v0", "v1", "devices"]),
        Dataset::ExitServing => (Hourly, &["v0", "v1", "v2", "v3", "v4", "peak"]),
        Dataset::ExitUse => (Hourly, &["v0", "v1", "v2", "v3", "v4", "people"]),
        Dataset::ExitUseDevice | Dataset::RelayDevice => (Sensitive, &["v0", "v1", "v2", "v3"]),
        Dataset::PostureCompliance => (Daily, &["v0", "v1", "v2", "v3", "v4", "people"]),
        Dataset::PostureDevice => (Sensitive, &["v0", "v1"]),
        Dataset::PostureTransitions | Dataset::InventoryDevice => (Sensitive, &["v0"]),
        Dataset::EnrollmentRegistrations | Dataset::WebhookDeliveries => {
            (Daily, &["v0", "v1", "v2", "v3", "v4"])
        }
        Dataset::IdentitySignIns | Dataset::ImpactPreviews => (Hourly, &["v0", "v1", "v2"]),
        Dataset::DirectoryCounts => (Daily, &["v0", "v1", "v2", "v3", "v4", "v5", "peak"]),
        Dataset::Inventory => (Hourly, &["devices", "people"]),
        Dataset::Stability => (Hourly, &["v0", "v1", "devices", "people"]),
        Dataset::AdminRequests | Dataset::PolicyVersions => (Daily, &["v0", "v1", "v2"]),
        Dataset::AdminAudit | Dataset::ApiTokens => (Daily, &["v0"]),
        Dataset::ApiUsage => (Daily, &["v0", "v1", "v2", "v3"]),
        Dataset::LockCoverage => (Daily, &["v0", "people"]),
        Dataset::RelayUsage => (Hourly, &["v0", "v1", "peak", "v2", "v3"]),
        _ => return None,
    };
    Some(Source { table, columns })
}

/// Whether `dataset` is held in the shared layout.
pub(crate) fn is_metric(dataset: Dataset) -> bool {
    source(dataset).is_some()
        || matches!(
            dataset,
            Dataset::ControlHealth | Dataset::ScheduleWindows | Dataset::ExitAvailability
        )
}

/// Whether cells of `dataset` stand for people and pass the `k` test
/// (coordinator-held facts about rules, replicas, exit nodes, integrations
/// and admins' actions do not; per-device rows are per device by
/// definition).
pub(crate) fn judged(dataset: Dataset) -> bool {
    use acequia_core::control::admin::Tier;
    dataset.tier() != Tier::B
        && !matches!(
            dataset,
            Dataset::RuleCoverage
                | Dataset::ExplainUsage
                | Dataset::ControlHealth
                | Dataset::ScheduleWindows
                | Dataset::ExitAvailability
                | Dataset::ExitServing
                | Dataset::EnrollmentInvites
                | Dataset::EnrollmentRegistrations
                | Dataset::IdentitySignIns
                | Dataset::AdminRequests
                | Dataset::AdminAudit
                | Dataset::AdminCalls
                | Dataset::AdminNotices
                | Dataset::ApiUsage
                | Dataset::WebhookDeliveries
                | Dataset::ApiTokens
                | Dataset::PolicyVersions
                | Dataset::ImpactPreviews
                | Dataset::RelayUsage
                | Dataset::DnsListHealth
        )
}

/// Which key a dimension reads: 1 (`k1`), 2 (`k2`), or none.
fn key_of(dataset: Dataset, dimension: Dimension) -> Option<usize> {
    match (dataset, dimension) {
        (Dataset::RuleDenials, Dimension::Rule)
        | (Dataset::Stability, Dimension::Version)
        | (
            Dataset::ApiUsage | Dataset::WebhookDeliveries | Dataset::DnsListHealth,
            Dimension::Kind,
        ) => Some(2),
        (
            _,
            Dimension::Kind
            | Dimension::Port
            | Dimension::PeerGroup
            | Dimension::Rule
            | Dimension::ExitNode
            | Dimension::Check
            | Dimension::Provider
            | Dimension::Token
            | Dimension::Webhook
            | Dimension::List
            | Dimension::Replica,
        ) => Some(1),
        _ => None,
    }
}

/// One row read at its stored grain.
struct Base {
    time: i64,
    group: [u8; 16],
    keys: [String; 2],
    columns: [i64; 8],
}

impl AnalyticsStore {
    /// Answers `plan` for a dataset of the shared layout.
    pub(crate) async fn compute_metric(
        &self,
        org: OrgId,
        plan: &Plan,
    ) -> Result<Computed, StoreError> {
        match plan.dataset {
            Dataset::ControlHealth => return self.control_health(org, plan).await,
            Dataset::ScheduleWindows => return self.schedule_windows(org, plan).await,
            Dataset::ExitAvailability => return self.exit_availability(org, plan).await,
            _ => {}
        }
        let Some(source) = source(plan.dataset) else {
            return Ok(Computed::default());
        };
        let mut tx = self.read().await?;
        let mut base = fetch(&mut tx, org, plan, source).await?;
        let owners = if judged(plan.dataset) || source.columns.contains(&"people") {
            super::query::fetch_owners(&mut tx, org, plan).await?
        } else {
            HashMap::new()
        };
        tx.commit()
            .await
            .map_err(StoreError::query("end an analytics read"))?;
        if !judged(plan.dataset) {
            return Ok(shape(plan, source, base, &owners));
        }
        let hidden = overlap::hidden(
            &plan.people,
            &owners,
            plan.dataset.as_str(),
            plan.org_threshold,
        );
        let withheld = overlap::withhold(plan, &mut base, |row| (row.group, &row.keys[0]), &hidden);
        let mut computed = shape(plan, source, base, &owners);
        computed.suppressed = computed.suppressed.saturating_add(withheld);
        Ok(computed)
    }

    async fn control_health(&self, org: OrgId, plan: &Plan) -> Result<Computed, StoreError> {
        let from_day = plan.from.div_euclid(86_400);
        let to_day = (plan.to + 86_399).div_euclid(86_400);
        let mut tx = self.read().await?;
        let rows = sqlx::query(
            "SELECT day, replica, peak_sessions, netmap_updates, netmap_bytes, sync_p50_ms, \
             sync_p95_ms, revision_lag_max, db_tx_p95_ms, admin_calls \
             FROM analytics_control_daily WHERE org = $1 AND day >= $2 AND day < $3",
        )
        .bind(org.as_bytes().to_vec())
        .bind(from_day)
        .bind(to_day)
        .fetch_all(&mut *tx)
        .await
        .map_err(StoreError::query("read control health"))?;
        tx.commit()
            .await
            .map_err(StoreError::query("end an analytics read"))?;
        let by_time = plan.group_by.contains(&Dimension::Time);
        let by_replica = plan.group_by.contains(&Dimension::Replica);
        let names = Dataset::ControlHealth.metrics();
        let mut sums: BTreeMap<Vec<String>, Vec<i64>> = BTreeMap::new();
        for row in &rows {
            let day = row.get_int("day")?;
            let replica = row.get_blob("replica")?;
            let mut keys = Vec::new();
            for dimension in &plan.group_by {
                match dimension {
                    Dimension::Time if by_time => {
                        keys.push(crate::model::Timestamp(day * 86_400).to_string());
                    }
                    Dimension::Replica if by_replica => keys.push(hex(&replica)),
                    _ => {}
                }
            }
            let values = names
                .iter()
                .map(|name| row.get_int(name))
                .collect::<Result<Vec<_>, _>>()?;
            let entry = sums.entry(keys).or_insert_with(|| vec![0; names.len()]);
            for (index, (total, value)) in entry.iter_mut().zip(values).enumerate() {
                // Counters add; peaks, percentiles and lags take the worst.
                *total = if matches!(index, 1 | 2 | 7) {
                    total.saturating_add(value)
                } else {
                    (*total).max(value)
                };
            }
        }
        Ok(Computed {
            columns: columns_of(plan, names.iter().copied()),
            rows: sums
                .into_iter()
                .map(|(keys, values)| OutRow {
                    keys,
                    cell: org_cell(Dataset::ControlHealth),
                    also: None,
                    values,
                })
                .collect(),
            ..Computed::default()
        })
    }

    async fn schedule_windows(&self, org: OrgId, plan: &Plan) -> Result<Computed, StoreError> {
        let mut tx = self.read().await?;
        let rows = sqlx::query(
            "SELECT rule, opened_at, closed_at, devices FROM analytics_schedule_windows \
             WHERE org = $1 AND rule NOT LIKE 'exit:%' AND opened_at < $2 \
             AND (closed_at IS NULL OR closed_at >= $3) ORDER BY opened_at, rule",
        )
        .bind(org.as_bytes().to_vec())
        .bind(plan.to)
        .bind(plan.from)
        .fetch_all(&mut *tx)
        .await
        .map_err(StoreError::query("read schedule windows"))?;
        tx.commit()
            .await
            .map_err(StoreError::query("end an analytics read"))?;
        let mut computed = Computed {
            columns: vec![
                ("time".to_owned(), "timestamp"),
                ("rule".to_owned(), "id"),
                ("opened_at".to_owned(), "timestamp"),
                ("closed_at".to_owned(), "timestamp"),
                ("devices".to_owned(), "count"),
            ],
            ..Computed::default()
        };
        for row in &rows {
            let rule = row.get_text("rule")?;
            let opened = row.get_int("opened_at")?;
            let closed = row.get_opt_int("closed_at")?;
            computed.rules.push(rule.clone());
            computed.rows.push(OutRow {
                keys: vec![
                    crate::model::Timestamp(opened.max(plan.from)).to_string(),
                    rule,
                ],
                cell: org_cell(Dataset::ScheduleWindows),
                also: None,
                values: vec![opened, closed.unwrap_or(0), row.get_int("devices")?],
            });
        }
        Ok(computed)
    }

    /// Opens a window of a scheduled rule at `at`, unless one is open.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn open_window(
        &self,
        org: OrgId,
        rule: &str,
        at: i64,
        devices: i64,
    ) -> Result<(), StoreError> {
        let mut tx = self.write().await?;
        let open = sqlx::query(
            "SELECT COUNT(*) AS n FROM analytics_schedule_windows \
             WHERE org = $1 AND rule = $2 AND closed_at IS NULL",
        )
        .bind(org.as_bytes().to_vec())
        .bind(rule)
        .fetch_one(&mut *tx)
        .await
        .map_err(StoreError::query("read open windows"))?
        .get_int("n")?;
        if open == 0 {
            sqlx::query(
                "INSERT INTO analytics_schedule_windows (org, rule, opened_at, closed_at, devices) \
                 VALUES ($1, $2, $3, NULL, $4) ON CONFLICT (org, rule, opened_at) DO NOTHING",
            )
            .bind(org.as_bytes().to_vec())
            .bind(rule)
            .bind(at)
            .bind(devices)
            .execute(&mut *tx)
            .await
            .map_err(StoreError::query("open a schedule window"))?;
        }
        tx.commit()
            .await
            .map_err(StoreError::query("commit a schedule window"))
    }

    /// Closes the open window of a scheduled rule at `at`.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn close_window(
        &self,
        org: OrgId,
        rule: &str,
        at: i64,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE analytics_schedule_windows SET closed_at = $3 \
             WHERE org = $1 AND rule = $2 AND closed_at IS NULL",
        )
        .bind(org.as_bytes().to_vec())
        .bind(rule)
        .bind(at)
        .execute(&self.pool)
        .await
        .map_err(StoreError::query("close a schedule window"))?;
        Ok(())
    }

    /// The rules with an open window.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn open_windows(&self, org: OrgId) -> Result<BTreeSet<String>, StoreError> {
        sqlx::query(
            "SELECT rule FROM analytics_schedule_windows WHERE org = $1 AND closed_at IS NULL \
             AND rule NOT LIKE 'exit:%'",
        )
        .bind(org.as_bytes().to_vec())
        .fetch_all(&self.pool)
        .await
        .map_err(StoreError::query("read open windows"))?
        .iter()
        .map(|row| row.get_text("rule"))
        .collect()
    }

    /// Replaces `replica`'s row of `day` (CON-6).
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn write_control_day(
        &self,
        org: OrgId,
        day: u32,
        replica: [u8; 16],
        values: &[i64; 8],
    ) -> Result<(), StoreError> {
        let mut tx = self.write().await?;
        let hours = BTreeSet::from([HourStamp(day.saturating_mul(24))]);
        self.ensure_partitions(&mut tx, &hours).await?;
        let mut query = sqlx::query(
            "INSERT INTO analytics_control_daily (org, day, replica, peak_sessions, \
             netmap_updates, netmap_bytes, sync_p50_ms, sync_p95_ms, revision_lag_max, \
             db_tx_p95_ms, admin_calls) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) \
             ON CONFLICT (org, day, replica) DO UPDATE SET \
             peak_sessions = excluded.peak_sessions, netmap_updates = excluded.netmap_updates, \
             netmap_bytes = excluded.netmap_bytes, sync_p50_ms = excluded.sync_p50_ms, \
             sync_p95_ms = excluded.sync_p95_ms, revision_lag_max = excluded.revision_lag_max, \
             db_tx_p95_ms = excluded.db_tx_p95_ms, admin_calls = excluded.admin_calls",
        )
        .bind(org.as_bytes().to_vec())
        .bind(i64::from(day))
        .bind(replica.to_vec());
        for value in values {
            query = query.bind(*value);
        }
        query
            .execute(&mut *tx)
            .await
            .map_err(StoreError::query("write control health"))?;
        tx.commit()
            .await
            .map_err(StoreError::query("commit control health"))
    }

    /// Replaces the rule coverage snapshot of `day` (POL-3): per rule id
    /// (local, hex), senders, receivers, pairs, exit users, enabled and
    /// scheduled.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn write_coverage(
        &self,
        org: OrgId,
        day: u32,
        rules: &[(String, [i64; 6])],
    ) -> Result<(), StoreError> {
        let org = org.as_bytes().to_vec();
        let mut tx = self.write().await?;
        let hours = BTreeSet::from([HourStamp(day.saturating_mul(24))]);
        self.ensure_partitions(&mut tx, &hours).await?;
        sqlx::query(
            "DELETE FROM analytics_metric_daily WHERE org = $1 AND day = $2 AND dataset = $3",
        )
        .bind(&org)
        .bind(i64::from(day))
        .bind(Dataset::RuleCoverage.as_str())
        .execute(&mut *tx)
        .await
        .map_err(StoreError::query("replace rule coverage"))?;
        for (rule, values) in rules {
            let mut query = sqlx::query(
                "INSERT INTO analytics_metric_daily (org, day, group_id, dataset, k1, k2, \
                 v0, v1, v2, v3, v4, v5, devices, peak) \
                 VALUES ($1, $2, $3, $4, $5, '', $6, $7, $8, $9, $10, $11, 0, 0)",
            )
            .bind(&org)
            .bind(i64::from(day))
            .bind(ORG_TOTAL.to_vec())
            .bind(Dataset::RuleCoverage.as_str())
            .bind(rule.as_str());
            for value in values {
                query = query.bind(*value);
            }
            query
                .execute(&mut *tx)
                .await
                .map_err(StoreError::query("write rule coverage"))?;
        }
        tx.commit()
            .await
            .map_err(StoreError::query("commit rule coverage"))
    }

    /// The sum of `metric` of `dataset` over `[from, to)` within `group`
    /// (the organization when `None`), with the `k` rule of queries: `None`
    /// when the cell does not reach `k` people. For alerts.
    ///
    /// # Errors
    ///
    /// [`StoreError`].
    pub(crate) async fn metric_total(
        &self,
        org: OrgId,
        plan: &Plan,
        metric: &str,
    ) -> Result<Option<i64>, StoreError> {
        let computed = if is_metric(plan.dataset) {
            self.compute_metric(org, plan).await?
        } else {
            self.compute(org, plan).await?
        };
        let Some(index) = computed.columns.iter().position(|(name, _)| name == metric) else {
            return Ok(None);
        };
        if computed.rows.is_empty() && computed.suppressed > 0 {
            return Ok(None);
        }
        let Some(index) = index.checked_sub(plan.group_by.len()) else {
            return Ok(None);
        };
        Ok(Some(
            computed
                .rows
                .iter()
                .filter_map(|row| row.values.get(index))
                .sum(),
        ))
    }
}

fn org_cell(dataset: Dataset) -> Cell {
    Cell {
        group: ORG_TOTAL,
        dimension: dataset.as_str(),
        key: String::new(),
    }
}

fn columns_of<'a>(
    plan: &Plan,
    metrics: impl Iterator<Item = &'a str>,
) -> Vec<(String, &'static str)> {
    let mut columns: Vec<(String, &'static str)> = plan
        .group_by
        .iter()
        .map(|dimension| {
            let kind = match dimension {
                Dimension::Time => "timestamp",
                Dimension::Group
                | Dimension::Device
                | Dimension::List
                | Dimension::Rule
                | Dimension::PeerGroup
                | Dimension::Replica
                | Dimension::ExitNode
                | Dimension::Token
                | Dimension::Webhook => "id",
                Dimension::Entry
                | Dimension::Domain
                | Dimension::Port
                | Dimension::Kind
                | Dimension::Check
                | Dimension::Provider
                | Dimension::Version => "text",
            };
            (dimension.as_str().to_owned(), kind)
        })
        .collect();
    columns.extend(metrics.map(|metric| (metric.to_owned(), "count")));
    columns
}

fn window_start_day(plan: &Plan) -> i64 {
    i64::from(plan.today) - i64::from(HOURLY_DAYS) + 1
}

async fn fetch(
    tx: &mut Transaction<'static, Any>,
    org: OrgId,
    plan: &Plan,
    source: Source,
) -> Result<Vec<Base>, StoreError> {
    let org = org.as_bytes().to_vec();
    let from_day = plan.from.div_euclid(86_400);
    let to_day = (plan.to + 86_399).div_euclid(86_400);
    let window = window_start_day(plan);
    let dataset = plan.dataset.as_str();
    let select = |table: &str, bucket: &str| {
        format!(
            "SELECT {bucket} AS bucket, group_id, k1, k2, {cols} FROM {table} \
             WHERE org = $1 AND dataset = $4 AND {bucket} >= $2 AND {bucket} < $3",
            cols = COLUMNS.join(", ")
        )
    };
    let mut rows = Vec::new();
    let mut read = async |sql: String, from: i64, to: i64, per_hour: bool| {
        let fetched = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(org.clone())
            .bind(from)
            .bind(to)
            .bind(dataset)
            .fetch_all(&mut **tx)
            .await
            .map_err(StoreError::query("read analytics"))?;
        for row in &fetched {
            let bucket = row.get_int("bucket")?;
            let mut columns = [0i64; 8];
            for (slot, name) in columns.iter_mut().zip(COLUMNS) {
                *slot = row.get_int(name)?;
            }
            rows.push(Base {
                time: if per_hour {
                    bucket * 3_600
                } else {
                    bucket * 86_400
                },
                group: row.get_bytes::<16>("group_id")?,
                keys: [row.get_text("k1")?, row.get_text("k2")?],
                columns,
            });
        }
        Ok::<(), StoreError>(())
    };
    if source.table != Table::Hourly {
        read(select(source.table.daily(), "day"), from_day, to_day, false).await?;
    } else if plan.granularity == Granularity::Hour {
        let from = plan.from.div_euclid(3_600);
        let to = (plan.to + 3_599).div_euclid(3_600);
        read(select("analytics_metric_hourly", "hour"), from, to, true).await?;
    } else {
        if from_day < window {
            read(
                select("analytics_metric_daily", "day"),
                from_day,
                to_day.min(window),
                false,
            )
            .await?;
        }
        let start = from_day.max(window);
        if start < to_day {
            read(
                select("analytics_metric_hourly", "hour"),
                start * 24,
                to_day * 24,
                true,
            )
            .await?;
        }
    }
    Ok(rows)
}

/// The owner cells a row of `dataset` in `group` with keys `keys` must
/// pass, given which keys the query splits by.
fn cells_of(
    dataset: Dataset,
    group: [u8; 16],
    keys: &[String; 2],
    split: (bool, bool),
) -> Vec<Cell> {
    let key = match split {
        (true, true) => format!("12:{}|{}", keys[0], keys[1]),
        (true, false) if !keys[0].is_empty() => format!("1:{}", keys[0]),
        (false, true) if !keys[1].is_empty() => format!("2:{}", keys[1]),
        _ => String::new(),
    };
    let mut cells = vec![Cell {
        group,
        dimension: dataset.as_str(),
        key: key.clone(),
    }];
    match dataset {
        Dataset::TrafficGroupPairs if split.0 => cells.push(Cell {
            group: ORG_TOTAL,
            dimension: PAIR_PEER,
            key: format!("1:{}", keys[0]),
        }),
        Dataset::RuleDenials => cells.push(Cell {
            group,
            dimension: DENIAL_SENDER,
            key,
        }),
        _ => {}
    }
    cells
}

/// Sums `base` into the requested buckets and dimensions and applies the
/// threshold to every cell each row reveals.
#[expect(
    clippy::too_many_lines,
    reason = "one pass: bucket, sum, judge each cell, fold what is under k"
)]
fn shape(plan: &Plan, source: Source, base: Vec<Base>, owners: &HashMap<Cell, u64>) -> Computed {
    let dataset = plan.dataset;
    let by_group = plan.group_by.contains(&Dimension::Group);
    let by_device = plan.group_by.contains(&Dimension::Device);
    let per_device = dataset.dimensions().contains(&Dimension::Device);
    let wanted_group = plan.group.unwrap_or(ORG_TOTAL);
    let split = (
        plan.group_by
            .iter()
            .any(|dimension| key_of(dataset, *dimension) == Some(1)),
        plan.group_by
            .iter()
            .any(|dimension| key_of(dataset, *dimension) == Some(2)),
    );
    let bucket_secs = match plan.granularity {
        Granularity::Hour => 3_600,
        Granularity::Day => 86_400,
    };
    let count = |cell: &Cell| owners.get(cell).map_or(0, |bits| bits.count_ones());
    let mut computed = Computed::default();
    // Per row: summed columns, and the cells it must pass.
    let mut sums: BTreeMap<(Vec<String>, Vec<Cell>), [i64; 8]> = BTreeMap::new();
    for row in base {
        if row.time < plan.from.div_euclid(bucket_secs) * bucket_secs || row.time >= plan.to {
            continue;
        }
        if !per_device {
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
                    let at = row.time.div_euclid(bucket_secs) * bucket_secs;
                    crate::model::Timestamp(at).to_string()
                }
                Dimension::Group | Dimension::Device => hex(&row.group),
                other => match key_of(dataset, *other) {
                    Some(2) => row.keys[1].clone(),
                    _ => row.keys[0].clone(),
                },
            });
        }
        if by_group {
            computed.groups.push(row.group);
        }
        if by_device {
            computed.devices.push(row.group);
        }
        if plan.group_by.contains(&Dimension::PeerGroup)
            && let Ok(bytes) = <[u8; 16]>::try_from(unhex(&row.keys[0]).as_slice())
        {
            computed.groups.push(bytes);
        }
        if plan.group_by.contains(&Dimension::ExitNode)
            && let Ok(bytes) = <[u8; 16]>::try_from(unhex(&row.keys[0]).as_slice())
        {
            computed.devices.push(bytes);
        }
        if plan.group_by.contains(&Dimension::Token) {
            computed.tokens.push(row.keys[0].clone());
        }
        if plan.group_by.contains(&Dimension::Webhook) {
            computed.webhooks.push(row.keys[0].clone());
        }
        if plan.group_by.contains(&Dimension::List) && !row.keys[0].is_empty() {
            computed.sources.push(row.keys[0].clone());
        }
        if plan.group_by.contains(&Dimension::Rule) {
            let rule = if dataset == Dataset::RuleDenials {
                &row.keys[1]
            } else {
                &row.keys[0]
            };
            if !rule.is_empty() {
                computed.rules.push(rule.clone());
            }
        }
        let cell_group = if by_group || per_device {
            row.group
        } else {
            wanted_group
        };
        let cells = cells_of(dataset, cell_group, &row.keys, split);
        let total = sums.entry((keys, cells)).or_insert([0; 8]);
        // Within a bucket: counters add, devices are the busiest hour's,
        // peaks the largest.
        for (index, (sum, value)) in total.iter_mut().zip(row.columns).enumerate() {
            *sum = match index {
                6 | 7 => (*sum).max(value),
                _ => sum.saturating_add(value),
            };
        }
    }
    let combine: Vec<Combine> = source
        .columns
        .iter()
        .map(|column| match *column {
            "devices" | "peak" | "people" => Combine::Max,
            _ => Combine::Sum,
        })
        .collect();
    let rows: Vec<OutRow> = sums
        .into_iter()
        .map(|((keys, cells), columns)| {
            // The cell with the fewest people decides: passing it passes
            // the others.
            let cell = cells
                .iter()
                .min_by_key(|cell| count(cell))
                .cloned()
                .unwrap_or_else(|| org_cell(dataset));
            let values = source
                .columns
                .iter()
                .map(|column| match *column {
                    "people" => i64::from(count(&cells[0])),
                    name => COLUMNS
                        .iter()
                        .position(|known| *known == name)
                        .map_or(0, |index| columns[index]),
                })
                .collect();
            OutRow {
                keys,
                cell,
                also: None,
                values,
            }
        })
        .collect();
    computed.columns = columns_of(plan, dataset.metrics().iter().copied());
    if plan.asks_total() && !per_device {
        computed.rows = rows;
        computed.rows.sort_by(|a, b| a.keys.cmp(&b.keys));
        return computed;
    }
    if dataset == Dataset::ExitServing {
        // An exit node's volumes stand for its users: shown only when it
        // served at least `k` of them at once in the bucket.
        let users = source.columns.len() - 1;
        let before = rows.len();
        computed.rows = rows
            .into_iter()
            .filter(|row| {
                row.values
                    .get(users)
                    .is_some_and(|peak| *peak >= i64::from(plan.org_threshold))
            })
            .collect();
        computed.suppressed = u32::try_from(before - computed.rows.len()).unwrap_or(u32::MAX);
        computed.rows.sort_by(|a, b| a.keys.cmp(&b.keys));
        return computed;
    }
    if !judged(dataset) {
        computed.rows = rows;
        computed.rows.sort_by(|a, b| a.keys.cmp(&b.keys));
        return computed;
    }
    // The organization (or the filtered group) itself must reach `k`.
    let scope = Cell {
        group: wanted_group,
        dimension: dataset.as_str(),
        key: String::new(),
    };
    if count(&scope) < u32::from(plan.org_threshold) {
        computed.suppressed = u32::from(!rows.is_empty());
        return computed;
    }
    let key_columns: Vec<usize> = plan
        .group_by
        .iter()
        .enumerate()
        .filter(|(_, dimension)| {
            matches!(dimension, Dimension::Group) || key_of(dataset, **dimension).is_some()
        })
        .map(|(index, _)| index)
        .collect();
    let (kept, suppressed) = suppress(rows, owners, plan.threshold, &key_columns, &combine);
    computed.rows = kept;
    computed.rows.sort_by(|a, b| a.keys.cmp(&b.keys));
    computed.suppressed = suppressed;
    computed
}

/// Bytes of lowercase hex (invalid digits read as zero).
pub(crate) fn unhex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            let digit = |byte: u8| char::from(byte).to_digit(16).unwrap_or(0);
            let value = pair.iter().fold(0u32, |acc, byte| acc * 16 + digit(*byte));
            u8::try_from(value).unwrap_or(0)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use acequia_core::control::analytics::{
        ConnectivityHour, GroupPairsHour, GroupTraffic, PolicyHour, RuleHit, Section, ServedPort,
        ServedPortsHour, TrafficHour, Volume,
    };
    use acequia_core::{GroupId, LocalId, RuleId};

    use super::*;

    fn org() -> OrgId {
        OrgId::from([7; 32])
    }

    fn report(sections: Vec<Section>) -> HourReport {
        HourReport {
            hour: HourStamp(100),
            policy_version: 1,
            dropped_hours: 0,
            sections,
        }
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "every level of every domain in one table"
    )]
    fn levels_decide_what_a_report_adds() {
        let group = GroupId::new(org(), LocalId::from([3; 16]));
        let hour = report(vec![
            Section::Connectivity(ConnectivityHour {
                up_secs: 3_600,
                rtt: vec![0, 4],
                ..ConnectivityHour::default()
            }),
            Section::Traffic(TrafficHour {
                volumes: vec![Volume {
                    scope: 0,
                    protocol: PROTOCOL_TCP,
                    inbound: true,
                    bytes: 10,
                    packets: 2,
                }],
                ..TrafficHour::default()
            }),
            Section::ServedPorts(ServedPortsHour {
                ports: vec![ServedPort {
                    protocol: PROTOCOL_TCP,
                    port: 443,
                    flows: 3,
                }],
            }),
            Section::GroupPairs(GroupPairsHour {
                groups: vec![GroupTraffic {
                    group,
                    bytes: 99,
                    flows: 1,
                }],
            }),
            Section::Policy(PolicyHour {
                hits: vec![RuleHit {
                    rule: RuleId::new(org(), LocalId::from([9; 16])),
                    flows: 5,
                }],
                untagged: 0,
                dropped: Vec::new(),
            }),
        ]);
        let peers = HashMap::from([([3; 16], vec![1, 2])]);
        let cells = [ORG_TOTAL];
        let mut nothing = Metrics::default();
        add_report(
            &mut nothing,
            org(),
            [1; 16],
            &cells,
            4,
            &hour,
            Levels::default(),
            &peers,
            &[],
        );
        assert!(nothing.is_empty());
        let mut counts = Metrics::default();
        let levels = Levels {
            connectivity: true,
            traffic: TrafficLevel::Counts,
            policy: true,
            exit: true,
            inventory: true,
            per_device: false,
        };
        add_report(
            &mut counts,
            org(),
            [1; 16],
            &cells,
            4,
            &hour,
            levels,
            &peers,
            &[],
        );
        let datasets: BTreeSet<&str> = counts.hourly.keys().map(|key| key.2).collect();
        assert!(datasets.contains("connectivity.latency"));
        assert!(datasets.contains("traffic.served_ports"));
        assert!(datasets.contains("rules.hits"));
        // Pairs only at their own level.
        assert!(counts.sensitive.is_empty());
        let mut pairs = Metrics::default();
        let with_pairs = Levels {
            traffic: TrafficLevel::CountsAndGroupPairs,
            ..levels
        };
        add_report(
            &mut pairs,
            org(),
            [1; 16],
            &cells,
            4,
            &hour,
            with_pairs,
            &peers,
            &[],
        );
        assert_eq!(pairs.sensitive.len(), 1);
        let peer_side: Vec<_> = pairs
            .owners
            .iter()
            .filter(|owner| owner.2 == PAIR_PEER && owner.3.starts_with("1:"))
            .map(|owner| owner.4)
            .collect();
        assert_eq!(peer_side, vec![1, 2]);
    }

    #[test]
    fn hex_round_trips() {
        assert_eq!(unhex(&hex(&[0, 15, 255])), vec![0, 15, 255]);
    }
}
