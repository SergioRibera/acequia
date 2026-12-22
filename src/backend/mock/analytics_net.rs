//! Connectivity, traffic and policy analytics of the mock (Q01, Q04, Q05
//! to Q07, Q15): the domains' levels, alerts, and synthetic answers in the
//! coordinator's shape with a diurnal rhythm.

use acequia_core::control::admin::{Comparison, DatasetDomain};
use acequia_core::control::analytics::TrafficLevel;
use acequia_core::{LocalId, OrgId};

use super::analytics::{Analytics, NOW};
use crate::backend::BackendError;
use crate::backend::types::{
    AlertId, AlertSpec, AlertView, AnalyticsDomainsSpec, AnalyticsDomainsView, AnalyticsQuery,
    AnalyticsResult, AnalyticsRow, Column, Coverage, Dataset, Dimension, Granularity, Submitted,
};

/// Groups of the boards: id, name, share of the devices.
const GROUPS: [(&str, &str, i64); 2] = [
    ("4f6a1c0d9e2b47a8b1c3d5e7f9a0b2c4", "ventas", 46),
    ("7b9d2e4f6a8c4e1b9d3f5a7c9e1b3d5f", "devs", 40),
];

/// Rules of the boards: id, name, share of the admissions, scheduled.
pub(super) const RULES: [(&str, &str, i64, bool); 5] = [
    (
        "0a1b2c3d4e5f60718293a4b5c6d7e8f9",
        "Ventas al ERP",
        41,
        false,
    ),
    (
        "1b2c3d4e5f60718293a4b5c6d7e8f90a",
        "Devs a staging",
        27,
        false,
    ),
    (
        "2c3d4e5f60718293a4b5c6d7e8f90a1b",
        "Soporte en horario",
        18,
        true,
    ),
    (
        "3d4e5f60718293a4b5c6d7e8f90a1b2c",
        "Todos a la impresora",
        9,
        false,
    ),
    (
        "4e5f60718293a4b5c6d7e8f90a1b2c3d",
        "Backups nocturnos",
        0,
        true,
    ),
];

/// The id of the mock organization's alerts.
fn alert_id(n: u8) -> AlertId {
    AlertId::new(OrgId::from([5; 32]), LocalId::from([n; 16]))
}

/// The keys a dataset is split by when its key dimension is asked, and
/// each key's share.
fn keys_of(dataset: Dataset) -> Vec<(&'static str, i64)> {
    match dataset {
        Dataset::ConnectivityLatency => vec![
            ("rtt/03", 8),
            ("rtt/04", 21),
            ("rtt/05", 30),
            ("rtt/06", 22),
            ("rtt/07", 11),
            ("rtt/09", 5),
            ("rtt/11", 3),
            ("offline/02", 60),
            ("offline/05", 30),
            ("offline/09", 10),
        ],
        Dataset::ConnectOutcomes => vec![
            ("connect_delivered", 81),
            ("connect_offline", 9),
            ("connect_denied", 3),
            ("lookup_found", 6),
            ("lookup_not_found", 1),
        ],
        Dataset::TrafficVolume => vec![
            ("mesh/tcp/in", 38),
            ("mesh/tcp/out", 31),
            ("mesh/udp/in", 9),
            ("mesh/udp/out", 8),
            ("exit_use/tcp/out", 10),
            ("exit_use/tcp/in", 4),
        ],
        Dataset::FilterVerdicts => vec![
            ("admitted_reply", 71),
            ("admitted_rule", 22),
            ("dropped_no_rule", 4),
            ("dropped_gate", 2),
            ("dropped_rejected", 1),
        ],
        Dataset::TrafficServedPorts => vec![
            ("tcp/443", 48),
            ("tcp/22", 21),
            ("tcp/5432", 14),
            ("udp/53", 11),
            ("tcp/other", 6),
        ],
        Dataset::TrafficGroupPairs => GROUPS.iter().map(|(id, _, share)| (*id, *share)).collect(),
        Dataset::RuleHits | Dataset::RuleCoverage | Dataset::ScheduleWindows => RULES
            .iter()
            .filter(|rule| dataset != Dataset::ScheduleWindows || rule.3)
            .map(|(id, _, share, _)| (*id, *share))
            .collect(),
        Dataset::RuleDenials => vec![
            ("no_rule", 62),
            ("blocked", 21),
            ("not_now", 11),
            ("other_port", 6),
        ],
        Dataset::ExplainUsage => vec![
            ("allowed", 58),
            ("no_rule", 30),
            ("not_now", 8),
            ("blocked", 4),
        ],
        _ => Vec::new(),
    }
}

/// Base value per hour of each metric of `dataset` for the whole
/// organization.
fn base(dataset: Dataset) -> Vec<i64> {
    match dataset {
        Dataset::ConnectivityActivity => vec![48, 1, 41],
        Dataset::ConnectivityPresence => vec![180_000, 22, 20, 1, 0],
        Dataset::ConnectivitySessions => vec![176_000, 172_000, 3, 1, 52],
        Dataset::ConnectivityPaths => vec![2_400, 310, 24, 4, 1, 52],
        Dataset::ConnectivityLatency => vec![220],
        Dataset::ControlHealth => vec![61, 840, 2_100_000, 3, 18, 1, 9, 120],
        Dataset::ConnectOutcomes | Dataset::ExplainUsage => vec![160],
        Dataset::TrafficVolume => vec![9_000_000_000, 7_200_000],
        Dataset::TrafficServedPorts => vec![4_200, 38],
        Dataset::FilterVerdicts => vec![6_900_000, 92_000],
        Dataset::TrafficGroupPairs => vec![1_800_000_000, 14_000],
        Dataset::RuleHits => vec![3_100, 36],
        Dataset::RuleDenials => vec![410],
        Dataset::RuleCoverage => vec![64, 12, 768, 0, 1, 0],
        Dataset::LockCompliance => vec![150_000, 1_200, 42],
        Dataset::NetworksSwitching => vec![2, 2, 3],
        _ => Vec::new(),
    }
}

/// Whether a dataset's metric is a count of devices or people (not
/// scaled by the length of a bucket).
fn level_metric(name: &str) -> bool {
    matches!(
        name,
        "devices"
            | "people"
            | "active_devices"
            | "peak_sessions"
            | "senders"
            | "receivers"
            | "pairs"
            | "exit_users"
            | "enabled"
            | "scheduled"
            | "sync_p50_ms"
            | "sync_p95_ms"
            | "db_tx_p95_ms"
            | "revision_lag_max"
            | "peak_bytes"
    )
}

impl Analytics {
    /// The levels of the boards: connectivity on, traffic counts, policy
    /// on, for a month.
    pub(super) const fn seed_domains() -> AnalyticsDomainsView {
        AnalyticsDomainsView {
            version: 2,
            spec: AnalyticsDomainsSpec {
                connectivity: true,
                traffic: TrafficLevel::Counts,
                policy: true,
            },
            connectivity_from: NOW - 30 * 86_400,
            traffic_from: NOW - 30 * 86_400,
            policy_from: NOW - 30 * 86_400,
        }
    }

    /// One alert of the boards: the relay share of ventas.
    pub(super) fn seed_alerts() -> Vec<AlertView> {
        vec![
            AlertView {
                id: alert_id(1),
                spec: AlertSpec {
                    name: "Relay alto en ventas".to_owned(),
                    dataset: Dataset::ConnectivityPaths,
                    metric: "peer_minutes_relayed/peer_minutes_direct".to_owned(),
                    group: None,
                    comparison: Comparison::Above,
                    threshold: 30,
                    window_hours: 24,
                    cooldown_hours: 24,
                    enabled: true,
                },
                fired_at: Some(NOW - 5 * 3_600),
                last_value: Some(11),
                evaluated_at: Some(NOW - 300),
            },
            AlertView {
                id: alert_id(2),
                spec: AlertSpec {
                    name: "Muchos bloqueos".to_owned(),
                    dataset: Dataset::DnsQueries,
                    metric: "blocked".to_owned(),
                    group: None,
                    comparison: Comparison::Above,
                    threshold: 50_000,
                    window_hours: 1,
                    cooldown_hours: 6,
                    enabled: false,
                },
                fired_at: None,
                last_value: Some(3_210),
                evaluated_at: Some(NOW - 300),
            },
        ]
    }

    /// Applies the domains' levels: at once when only lowering or a sole
    /// owner; a request otherwise.
    pub(super) fn set_domains(
        &mut self,
        spec: AnalyticsDomainsSpec,
        owners: u32,
        request: crate::backend::types::RequestId,
    ) -> Result<Submitted, BackendError> {
        if spec == self.domains.spec {
            return Err(BackendError::Refused(
                acequia_i18n::t!("analytics-error-no-change").to_owned(),
            ));
        }
        if spec.collects() && self.view.spec.purpose.trim().is_empty() {
            return Err(BackendError::Refused(
                acequia_i18n::t!("analytics-error-purpose").to_owned(),
            ));
        }
        if spec.raises(&self.domains.spec) && owners > 1 {
            return Ok(Submitted::Requested {
                id: request,
                approver: "ana".to_owned(),
            });
        }
        let before = self.domains.spec;
        let from = |rise: bool, content: bool| {
            if content && rise {
                NOW + 24 * 3_600
            } else if rise {
                NOW + 3_600
            } else {
                NOW
            }
        };
        self.domains = AnalyticsDomainsView {
            version: self.domains.version + 1,
            spec,
            connectivity_from: from(spec.connectivity && !before.connectivity, false),
            traffic_from: from(spec.traffic > before.traffic, spec.traffic.group_pairs()),
            policy_from: from(spec.policy && !before.policy, false),
        };
        Ok(Submitted::Applied {
            version: u64::from(self.domains.version) + 40,
        })
    }

    pub(super) fn save_alert(
        &mut self,
        id: Option<AlertId>,
        spec: AlertSpec,
    ) -> Result<AlertView, BackendError> {
        spec.validate().map_err(|_| {
            BackendError::Refused(acequia_i18n::t!("analytics-alert-invalid").to_owned())
        })?;
        if self
            .alerts
            .iter()
            .any(|alert| Some(alert.id) != id && alert.spec.name.trim() == spec.name.trim())
        {
            return Err(BackendError::Refused(
                acequia_i18n::t!("analytics-alert-name-taken").to_owned(),
            ));
        }
        let id =
            id.unwrap_or_else(|| alert_id(u8::try_from(self.alerts.len() + 10).unwrap_or(u8::MAX)));
        let view = AlertView {
            id,
            spec,
            fired_at: None,
            last_value: None,
            evaluated_at: None,
        };
        match self.alerts.iter_mut().find(|alert| alert.id == id) {
            Some(alert) => {
                alert.spec = view.spec.clone();
            }
            None => self.alerts.push(view.clone()),
        }
        Ok(self
            .alerts
            .iter()
            .find(|alert| alert.id == id)
            .cloned()
            .unwrap_or(view))
    }

    pub(super) fn delete_alert(&mut self, id: AlertId) -> Result<(), BackendError> {
        let before = self.alerts.len();
        self.alerts.retain(|alert| alert.id != id);
        if self.alerts.len() == before {
            return Err(BackendError::Unavailable);
        }
        Ok(())
    }

    /// A synthetic answer to a connectivity, traffic or policy query.
    pub(super) fn net_query(&self, query: &AnalyticsQuery) -> AnalyticsResult {
        let dataset = query.dataset;
        let on = match dataset.domain() {
            DatasetDomain::Connectivity => self.domains.spec.connectivity,
            DatasetDomain::Traffic if dataset == Dataset::TrafficGroupPairs => {
                self.domains.spec.traffic.group_pairs()
            }
            DatasetDomain::Traffic => self.domains.spec.traffic.counts(),
            DatasetDomain::Policy => self.domains.spec.policy,
            DatasetDomain::Always
            | DatasetDomain::Dns
            | DatasetDomain::Exit
            | DatasetDomain::Inventory => true,
        };
        let metrics = dataset.metrics();
        let mut columns: Vec<Column> = query
            .group_by
            .iter()
            .map(|dimension| Column {
                name: dimension.as_str().to_owned(),
                kind: match dimension {
                    Dimension::Time => "timestamp",
                    Dimension::Group
                    | Dimension::List
                    | Dimension::Device
                    | Dimension::Rule
                    | Dimension::PeerGroup
                    | Dimension::Replica => "id",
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
        let by = |dimension: Dimension| query.group_by.contains(&dimension);
        let bucket = match query.granularity {
            Granularity::Hour => 3_600,
            Granularity::Day => 86_400,
        };
        if on && !self.empty {
            let groups: Vec<(String, i64)> = if by(Dimension::Group) {
                for (id, name, _) in GROUPS {
                    labels.push((id.to_owned(), name.to_owned()));
                }
                GROUPS
                    .iter()
                    .map(|(id, _, share)| ((*id).to_owned(), *share))
                    .collect()
            } else {
                vec![(String::new(), 100)]
            };
            let key_dimension = [
                Dimension::Kind,
                Dimension::Port,
                Dimension::PeerGroup,
                Dimension::Rule,
                Dimension::Replica,
            ]
            .into_iter()
            .find(|dimension| by(*dimension));
            let keys: Vec<(String, i64)> = match key_dimension {
                Some(Dimension::Replica) => vec![
                    ("5d1f00aa21c34e9b".to_owned(), 55),
                    ("9e0c11bb32d45f0a".to_owned(), 45),
                ],
                Some(_) => keys_of(dataset)
                    .into_iter()
                    .map(|(key, share)| (key.to_owned(), share))
                    .collect(),
                None => vec![(String::new(), 100)],
            };
            if matches!(key_dimension, Some(Dimension::Rule)) || dataset == Dataset::ScheduleWindows
            {
                for (id, name, _, _) in RULES {
                    labels.push((id.to_owned(), name.to_owned()));
                }
            }
            if matches!(key_dimension, Some(Dimension::PeerGroup)) {
                for (id, name, _) in GROUPS {
                    labels.push((id.to_owned(), name.to_owned()));
                }
            }
            if dataset == Dataset::ScheduleWindows {
                for (id, _, _, _) in RULES.iter().filter(|rule| rule.3) {
                    for day in 0..7 {
                        let opened = NOW - (day + 1) * 86_400 + 8 * 3_600;
                        if opened < query.from {
                            continue;
                        }
                        rows.push(AnalyticsRow {
                            keys: vec![crate::backend::types::iso(opened), (*id).to_owned()],
                            values: vec![opened, opened + 10 * 3_600, 12],
                        });
                    }
                }
            } else {
                let times: Vec<i64> = if by(Dimension::Time) {
                    let first = query.from.div_euclid(bucket) * bucket;
                    let end = query.to.min(NOW + 1);
                    let count = ((end - first).max(0) + bucket - 1) / bucket;
                    (0..count).map(|n| first + n * bucket).collect()
                } else {
                    vec![query.from]
                };
                let span_hours = ((query.to.min(NOW) - query.from) / 3_600).max(1);
                let base = base(dataset);
                for &time in &times {
                    let hours = if by(Dimension::Time) {
                        bucket / 3_600
                    } else {
                        span_hours
                    };
                    let hour = time.rem_euclid(86_400) / 3_600;
                    let weekday = (time.div_euclid(86_400) + 3).rem_euclid(7);
                    let wiggle = (time / bucket).rem_euclid(7) * 3;
                    let shape = if bucket == 3_600 && by(Dimension::Time) {
                        let day = if (8..19).contains(&hour) { 100 } else { 30 };
                        if weekday >= 5 { day / 3 } else { day }
                    } else {
                        70 + wiggle
                    };
                    for (group, share) in &groups {
                        for (key, part) in &keys {
                            let row_keys = query
                                .group_by
                                .iter()
                                .map(|dimension| match dimension {
                                    Dimension::Time => crate::backend::types::iso(time),
                                    Dimension::Group => group.clone(),
                                    _ => key.clone(),
                                })
                                .collect();
                            let values = metrics
                                .iter()
                                .zip(&base)
                                .map(|(name, value)| {
                                    if level_metric(name) {
                                        value * share / 100
                                    } else {
                                        value * hours * shape * share / 10_000 * part / 100
                                    }
                                })
                                .collect();
                            rows.push(AnalyticsRow {
                                keys: row_keys,
                                values,
                            });
                        }
                    }
                }
            }
        }
        AnalyticsResult {
            dataset,
            granularity: query.granularity,
            columns,
            rows,
            labels,
            suppressed: u32::from(by(Dimension::Group)),
            k: 5,
            coverage: Coverage {
                devices_expected: 58,
                devices_reporting: if self.empty { 0 } else { 52 },
                hours_dropped: 2,
            },
        }
    }
}
