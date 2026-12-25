//! Organization analytics of the mock (Penpot page 12): settings, a week
//! of DNS counters per list and group with a diurnal shape, blocked names,
//! list versions, and what this device sends.

use super::{MockWorld, reported};
use crate::backend::BackendError;
use crate::backend::types::{
    AnalyticsDomainsView, AnalyticsMoreDomainsView, AnalyticsPolicy, AnalyticsPreview,
    AnalyticsQuery, AnalyticsResult, AnalyticsRow, AnalyticsSettingsSpec, AnalyticsSettingsView,
    Column, Coverage, Dataset, Dimension, DnsLevel, ExportDay, Granularity, HourReport, Submitted,
    TrafficLevel,
};
use acequia_core::control::analytics::{
    DOMAIN_CONNECTIVITY, DOMAIN_DNS, DOMAIN_EXIT, DOMAIN_INVENTORY, DOMAIN_POLICY, DOMAIN_TRAFFIC,
    DnsDomainsHour, DnsHour, DomainCount, DomainLevel, HourStamp, ListCount, SHOWS_FEW, Section,
};

/// The boards' "now": 22 de dic. de 2026, 10:00 UTC.
pub(super) const NOW: i64 = 1_797_933_600;

/// Lists of the boards: id, label, share of the blocks.
const LISTS: [(&str, &str, i64); 4] = [
    ("a1f04c2e9b7d3e10", "https://big.oisd.nl (domains)", 52),
    ("b7c2d91e40aa6f21", "https://hagezi.example (adblock)", 27),
    ("c3e8f0a17d52b943", "https://lists.acme.example (hosts)", 14),
    ("d90b6e3c21f48a77", "https://easylist.example (adblock)", 7),
];

/// Groups: id, name, share of the devices (the last one has fewer than
/// five people and folds into "other").
const GROUPS: [(&str, &str, i64); 3] = [
    ("4f6a1c0d9e2b47a8b1c3d5e7f9a0b2c4", "ventas", 46),
    ("7b9d2e4f6a8c4e1b9d3f5a7c9e1b3d5f", "devs", 40),
    ("9e1c3a5b7d9f4b2d8f0a2c4e6a8c0e2a", "soporte", 4),
];

/// Blocked names with the people who blocked them.
const DOMAINS: [(&str, usize, i64, i64); 8] = [
    ("doubleclick.net", 0, 4_210, 61),
    ("googlesyndication.com", 0, 3_120, 58),
    ("app-measurement.com", 1, 2_480, 44),
    ("graph.facebook.com", 1, 1_930, 39),
    ("adservice.google.com", 0, 1_450, 33),
    ("tracking.example.org", 2, 820, 12),
    ("telemetry.vendor.example", 2, 610, 9),
    ("pixel.ads.example", 3, 340, 6),
];

/// Analytics of the mock organization.
#[derive(Debug)]
pub(super) struct Analytics {
    pub(super) view: AnalyticsSettingsView,
    /// Nothing reported yet (the first hour).
    pub(super) empty: bool,
    /// What this device holds and will send.
    pub(super) preview: AnalyticsPreview,
    /// The connectivity, traffic and policy levels.
    pub(super) domains: crate::backend::types::AnalyticsDomainsView,
    /// The exit-node and inventory levels.
    pub(super) more: crate::backend::types::AnalyticsMoreDomainsView,
    /// The organization's alerts.
    pub(super) alerts: Vec<crate::backend::types::AlertView>,
}

fn spec(dns: DnsLevel) -> AnalyticsSettingsSpec {
    AnalyticsSettingsSpec {
        dns,
        per_device: false,
        retention_days: 90,
        k: 5,
        purpose: "Ver qué bloquea el filtro DNS y ajustar las listas de cada grupo.".to_owned(),
    }
}

fn policy(
    view: &AnalyticsSettingsView,
    domains: &AnalyticsDomainsView,
    more: &AnalyticsMoreDomainsView,
) -> AnalyticsPolicy {
    let entry = |code, level, from| DomainLevel { code, level, from };
    let (net, fleet) = (domains.spec, more.spec);
    let mut policy = AnalyticsPolicy {
        version: view.version,
        domains: vec![
            entry(DOMAIN_DNS, view.spec.dns.code(), view.dns_from),
            entry(
                DOMAIN_CONNECTIVITY,
                u8::from(net.connectivity),
                domains.connectivity_from,
            ),
            entry(DOMAIN_TRAFFIC, net.traffic.code(), domains.traffic_from),
            entry(DOMAIN_POLICY, u8::from(net.policy), domains.policy_from),
            entry(DOMAIN_EXIT, u8::from(fleet.exit), more.exit_from),
            entry(
                DOMAIN_INVENTORY,
                u8::from(fleet.inventory),
                more.inventory_from,
            ),
        ],
        per_device: view.spec.per_device,
        retention_days: view.spec.retention_days,
        purpose: view.spec.purpose.clone(),
        readers: 0b1011,
    };
    if view.spec.shows_few() && policy.collects() {
        policy.domains.push(entry(SHOWS_FEW, 1, 0));
    }
    policy
}

const fn pin(n: u8) -> [u8; 32] {
    [n; 32]
}

/// The hour this device would report under `policy`.
fn hour_report(hour: u32, policy: &AnalyticsPolicy) -> HourReport {
    let level = |code| policy.domain(code).map_or(0, |domain| domain.level);
    let mut sections = Vec::new();
    let dns = DnsLevel::from_code(level(DOMAIN_DNS));
    if dns.counts() {
        sections.push(Section::Dns(DnsHour {
            queries: 412,
            mesh: 38,
            forwarded: 301,
            cache_hits: 73,
            blocked: 41,
            doh_blocked: 2,
            lists: vec![
                ListCount {
                    pin: pin(1),
                    blocked: 27,
                },
                ListCount {
                    pin: pin(2),
                    blocked: 12,
                },
            ],
            ..DnsHour::default()
        }));
    }
    if dns.domains() {
        sections.push(Section::DnsDomains(DnsDomainsHour {
            domains: vec![
                DomainCount {
                    name: "doubleclick.net".to_owned(),
                    pin: pin(1),
                    hits: 9,
                },
                DomainCount {
                    name: "app-measurement.com".to_owned(),
                    pin: pin(2),
                    hits: 4,
                },
            ],
        }));
    }
    if level(DOMAIN_CONNECTIVITY) > 0 {
        sections.push(reported::connectivity());
    }
    sections.extend(reported::traffic(TrafficLevel::from_code(level(
        DOMAIN_TRAFFIC,
    ))));
    if level(DOMAIN_POLICY) > 0 {
        sections.push(reported::policy());
    }
    if level(DOMAIN_EXIT) > 0 {
        sections.push(reported::exit());
    }
    if level(DOMAIN_INVENTORY) > 0 {
        sections.extend(reported::inventory());
    }
    HourReport {
        hour: HourStamp(hour),
        policy_version: policy.version,
        dropped_hours: 0,
        sections,
    }
}

impl Analytics {
    pub(super) fn seed() -> Self {
        let view = AnalyticsSettingsView {
            version: 2,
            spec: spec(DnsLevel::Counts),
            dns_from: NOW - 30 * 86_400,
            applied_at: NOW - 30 * 86_400 - 1_800,
            reads_30d: 14,
        };
        let mut analytics = Self {
            view,
            empty: false,
            preview: AnalyticsPreview::default(),
            domains: Self::seed_domains(),
            more: Self::seed_more(),
            alerts: Self::seed_alerts(),
        };
        analytics.refresh_preview();
        analytics
    }

    /// The preview follows the settings, as the node's would.
    pub(super) fn refresh_preview(&mut self) {
        let policy = policy(&self.view, &self.domains, &self.more);
        let hour = u32::try_from(NOW / 3_600).unwrap_or(0);
        self.preview = if policy.collects() {
            AnalyticsPreview {
                open: Some(hour_report(hour, &policy)),
                buffered: vec![hour_report(hour - 1, &policy)],
                policy: Some(policy),
                dropped_hours: 0,
            }
        } else {
            AnalyticsPreview {
                policy: Some(policy),
                ..AnalyticsPreview::default()
            }
        };
    }

    /// Applies owners' settings: at once when only lowering or a sole
    /// owner; a request otherwise.
    pub(super) fn set(
        &mut self,
        spec: AnalyticsSettingsSpec,
        owners: u32,
        request: crate::backend::types::RequestId,
    ) -> Result<Submitted, BackendError> {
        if spec.purpose.trim().is_empty() && spec.dns.counts() {
            return Err(BackendError::Refused(
                acequia_i18n::t!("analytics-error-purpose").to_owned(),
            ));
        }
        if spec == self.view.spec {
            return Err(BackendError::Refused(
                acequia_i18n::t!("analytics-error-no-change").to_owned(),
            ));
        }
        if spec.raises(&self.view.spec) && owners > 1 {
            return Ok(Submitted::Requested {
                id: request,
                approver: "ana".to_owned(),
            });
        }
        let rise = spec.dns > self.view.spec.dns;
        self.view.dns_from = if spec.dns.domains() && rise {
            NOW + 24 * 3_600
        } else if rise {
            NOW + 3_600
        } else {
            NOW
        };
        self.view.version += 1;
        self.view.applied_at = NOW;
        self.view.spec = spec;
        self.refresh_preview();
        Ok(Submitted::Applied {
            version: u64::from(self.view.version) + 40,
        })
    }

    pub(super) fn exports(&self, dataset: Dataset, from_day: u32, to_day: u32) -> Vec<ExportDay> {
        if self.empty || !self.view.spec.dns.counts() {
            return Vec::new();
        }
        let current = u32::try_from(NOW / 86_400).unwrap_or(0);
        (from_day..=to_day.min(current - 1))
            .rev()
            .take(30)
            .map(|day| ExportDay {
                dataset,
                day,
                rows: 24 * 3 * 4,
            })
            .collect()
    }

    /// A synthetic answer to `query` in the coordinator's shape.
    pub(super) fn query(&self, query: &AnalyticsQuery) -> Result<AnalyticsResult, BackendError> {
        if query.dataset.domain() != acequia_core::control::admin::DatasetDomain::Dns {
            return Ok(self.net_query(query));
        }
        let level = self.view.spec.dns;
        if query.dataset == Dataset::DnsBlockedDomains && !level.domains() {
            return Err(BackendError::Refused(
                acequia_i18n::t!("analytics-error-domains-off").to_owned(),
            ));
        }
        let bucket = match query.granularity {
            Granularity::Hour => 3_600,
            Granularity::Day => 86_400,
        };
        let metrics: &[&str] = query.dataset.metrics();
        let mut columns: Vec<Column> = query
            .group_by
            .iter()
            .map(|dimension| Column {
                name: dimension.as_str().to_owned(),
                kind: match dimension {
                    Dimension::Time => "timestamp",
                    Dimension::Group | Dimension::List | Dimension::Device => "id",
                    _ => "text",
                }
                .to_owned(),
            })
            .collect();
        columns.extend(metrics.iter().map(|metric| Column {
            name: (*metric).to_owned(),
            kind: "count".to_owned(),
        }));
        let mut labels: Vec<(String, String)> = Vec::new();
        let mut rows = Vec::new();
        let mut suppressed = 0;
        if !self.empty && level.counts() {
            let by = |d: Dimension| query.group_by.contains(&d);
            let groups: Vec<(String, i64)> = if by(Dimension::Group) {
                suppressed = 1;
                labels.extend(
                    GROUPS[..2]
                        .iter()
                        .map(|(id, name, _)| ((*id).to_owned(), (*name).to_owned())),
                );
                GROUPS[..2]
                    .iter()
                    .map(|(id, _, share)| ((*id).to_owned(), *share))
                    .collect()
            } else {
                vec![(String::new(), 100)]
            };
            let times: Vec<i64> = if by(Dimension::Time) {
                let first = query.from.div_euclid(bucket) * bucket;
                let end = query.to.min(NOW + 1);
                let count = ((end - first).max(0) + bucket - 1) / bucket;
                (0..count).map(|n| first + n * bucket).collect()
            } else {
                vec![query.from]
            };
            let span_hours = ((query.to.min(NOW) - query.from) / 3_600).max(1);
            for &time in &times {
                let hours = if by(Dimension::Time) {
                    bucket / 3_600
                } else {
                    span_hours
                };
                // Busy working hours, quiet nights, a lull on weekends.
                let hour = time.rem_euclid(86_400) / 3_600;
                let weekday = (time.div_euclid(86_400) + 3).rem_euclid(7);
                let shape = if bucket == 3_600 && by(Dimension::Time) {
                    let day = if (8..19).contains(&hour) { 100 } else { 25 };
                    if weekday >= 5 { day / 3 } else { day }
                } else {
                    60
                };
                for (group, share) in &groups {
                    let queries = 1_800 * hours * shape * share / 10_000;
                    let blocked = queries * 11 / 100;
                    let keys_of = |extra: Vec<String>| {
                        let mut keys = Vec::new();
                        for dimension in &query.group_by {
                            keys.push(match dimension {
                                Dimension::Time => crate::backend::types::iso(time),
                                Dimension::Group => group.clone(),
                                _ => extra.first().cloned().unwrap_or_default(),
                            });
                        }
                        keys
                    };
                    match query.dataset {
                        Dataset::DnsQueries => rows.push(AnalyticsRow {
                            keys: keys_of(Vec::new()),
                            values: vec![
                                queries,
                                blocked,
                                queries * 70 / 100,
                                queries * 18 / 100,
                                queries / 10,
                                blocked / 30,
                                queries / 500,
                                (share * 2).max(1),
                            ],
                        }),
                        Dataset::DnsBlocksByList => {
                            for (id, name, part) in LISTS {
                                if by(Dimension::List) {
                                    labels.push((id.to_owned(), name.to_owned()));
                                }
                                rows.push(AnalyticsRow {
                                    keys: keys_of(vec![id.to_owned()]),
                                    values: vec![blocked * part / 100, (share * 2).max(1)],
                                });
                                if !by(Dimension::List) {
                                    break;
                                }
                            }
                        }
                        Dataset::DnsAllowOverrides => {
                            for (entry, part) in
                                [("cdn.partner.example", 70), ("login.vendor.example", 30)]
                            {
                                rows.push(AnalyticsRow {
                                    keys: keys_of(vec![entry.to_owned()]),
                                    values: vec![blocked * part / 1_000, share / 4 + 1],
                                });
                            }
                        }
                        Dataset::DnsBlockedDomains => {
                            for (name, _, hits, people) in DOMAINS {
                                rows.push(AnalyticsRow {
                                    keys: keys_of(vec![name.to_owned()]),
                                    values: vec![hits * share / 100, people],
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            if query.dataset == Dataset::DnsBlockedDomains {
                suppressed = 3;
            }
            if query.dataset == Dataset::DnsFilterTimeline {
                for (n, (id, name, _)) in LISTS.iter().enumerate() {
                    labels.push(((*id).to_owned(), (*name).to_owned()));
                    for (group, gname, _) in &GROUPS[..2] {
                        labels.push(((*group).to_owned(), (*gname).to_owned()));
                        let step = i64::try_from(n).unwrap_or(0);
                        for version in 0..3 {
                            let pinned = query.from + (version * 3 + step) * 86_400;
                            if pinned >= query.to {
                                continue;
                            }
                            rows.push(AnalyticsRow {
                                keys: vec![
                                    crate::backend::types::iso(pinned),
                                    (*group).to_owned(),
                                    (*id).to_owned(),
                                ],
                                values: vec![pinned, pinned + 3 * 86_400],
                            });
                        }
                    }
                }
            }
        }
        labels.sort();
        labels.dedup();
        Ok(AnalyticsResult {
            dataset: query.dataset,
            granularity: query.granularity,
            columns,
            rows,
            labels,
            suppressed,
            k: if query.dataset == Dataset::DnsBlockedDomains {
                self.view.spec.k_domain()
            } else {
                self.view.spec.k
            },
            coverage: Coverage {
                devices_expected: 1_200,
                devices_reporting: if self.empty { 0 } else { 1_146 },
                hours_dropped: if self.empty { 0 } else { 2 },
            },
        })
    }

    /// The CSV of one day, every dimension of the dataset.
    pub(super) fn csv(&self, dataset: Dataset, day: u32) -> Result<String, BackendError> {
        let from = i64::from(day) * 86_400;
        let result = self.query(&AnalyticsQuery {
            dataset,
            from,
            to: from + 86_400,
            granularity: Granularity::Day,
            group_by: dataset.dimensions().to_vec(),
            group: None,
        })?;
        let mut out = result
            .columns
            .iter()
            .map(|column| column.name.clone())
            .collect::<Vec<_>>()
            .join(",");
        out.push('\n');
        for row in &result.rows {
            let mut cells = row.keys.clone();
            cells.extend(row.values.iter().map(ToString::to_string));
            out.push_str(&cells.join(","));
            out.push('\n');
        }
        Ok(out)
    }
}

impl MockWorld<'_> {
    /// Nothing reported yet: the first hour after turning analytics on.
    pub const fn analytics_empty(&mut self) {
        self.0.analytics.empty = true;
    }

    /// What the organization turned on starts a day from now.
    pub const fn analytics_starts_tomorrow(&mut self) {
        self.0.analytics.view.dns_from = NOW + 24 * 3_600;
    }

    /// The organization collects DNS at `level` (its delay already past);
    /// `Off` turns the other domains off too.
    pub fn analytics_level(&mut self, level: DnsLevel) {
        self.0.analytics.view.spec.dns = level;
        if level == DnsLevel::Off {
            self.0.analytics.domains.spec = crate::backend::types::AnalyticsDomainsSpec::default();
            self.0.analytics.more.spec = crate::backend::types::AnalyticsMoreDomainsSpec::default();
        }
        self.0.analytics.refresh_preview();
    }

    /// The organization collects connectivity, traffic and policy as
    /// `spec` says (their delays already past).
    pub fn analytics_domains(&mut self, spec: crate::backend::types::AnalyticsDomainsSpec) {
        self.0.analytics.domains.spec = spec;
        self.0.analytics.refresh_preview();
    }

    /// The organization collects exit-node and inventory data as `spec`
    /// says (their delays already past).
    pub fn analytics_more_domains(
        &mut self,
        spec: crate::backend::types::AnalyticsMoreDomainsSpec,
    ) {
        self.0.analytics.more.spec = spec;
        self.0.analytics.refresh_preview();
    }

    /// The traffic level starts `ahead` seconds from now.
    pub fn analytics_traffic_from(&mut self, ahead: i64) {
        self.0.analytics.domains.traffic_from = NOW + ahead;
        self.0.analytics.refresh_preview();
    }

    /// The organization has no alerts.
    pub fn analytics_no_alerts(&mut self) {
        self.0.analytics.alerts.clear();
    }
}
