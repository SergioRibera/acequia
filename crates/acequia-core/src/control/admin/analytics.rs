//! Organization analytics for administrators (docs/analytics.md §7): the
//! settings owners change ([`AnalyticsSettingsSpec`], through
//! [`super::Change::AnalyticsSettings`]), the queries readers run
//! ([`AnalyticsQuery`] → [`AnalyticsResult`]) and the daily exports.
//!
//! Results name groups, lists and devices by id in their rows and carry
//! the names in `labels`, so a rename never rewrites history. Cells whose
//! distinct owners fall under the organization's `k` are folded into one
//! "other" row, returned only when it reaches `k` too.

use serde::{Deserialize, Serialize};

use crate::GroupId;
use crate::control::analytics::{DnsLevel, TrafficLevel};

/// Smallest and largest retention, days.
pub const RETENTION_DAYS: std::ops::RangeInclusive<u16> = 7..=400;
/// Retention of per-device and content data at most, days.
pub const SENSITIVE_RETENTION_MAX: u16 = 90;
/// Smallest and largest `k`.
pub const K_RANGE: std::ops::RangeInclusive<u8> = 1..=50;
/// Under this `k` a figure can point at one person: lowering it so far is a
/// rise ([`AnalyticsSettingsSpec::raises`]).
pub const K_FEW: u8 = 3;
/// Default `k`.
pub const K_DEFAULT: u8 = 5;
/// Default retention, days.
pub const RETENTION_DEFAULT: u16 = 90;
/// Hours between a rise to content collection and its start.
pub const DOMAINS_DELAY_HOURS: u32 = 24;
/// Rows one [`AnalyticsResult`] holds at most.
pub const RESULT_ROWS_MAX: usize = 10_000;
/// Days one query or export listing spans at most.
pub const QUERY_DAYS_MAX: u32 = 400;
/// Days hourly rows are kept, and so the widest hourly query.
pub const HOURLY_DAYS: u32 = 14;

/// What owners set ([`super::Change::AnalyticsSettings`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyticsSettingsSpec {
    /// DNS collection.
    pub dns: DnsLevel,
    /// Per-device data (tier B).
    pub per_device: bool,
    /// Days data is kept ([`RETENTION_DAYS`]; per-device and content
    /// data at most [`SENSITIVE_RETENTION_MAX`]).
    pub retention_days: u16,
    /// Distinct people a breakdown cell needs ([`K_RANGE`]).
    pub k: u8,
    /// Why the organization collects, shown to members; required before
    /// anything is collected, at most
    /// [`PURPOSE_MAX`](crate::control::analytics::PURPOSE_MAX) characters.
    pub purpose: String,
}

impl Default for AnalyticsSettingsSpec {
    /// Nothing collected.
    fn default() -> Self {
        Self {
            dns: DnsLevel::Off,
            per_device: false,
            retention_days: RETENTION_DEFAULT,
            k: K_DEFAULT,
            purpose: String::new(),
        }
    }
}

impl AnalyticsSettingsSpec {
    /// Whether `self` tells more than `before` in any respect (a level or
    /// the per-device switch rises, or `k` falls under [`K_FEW`]): such a
    /// change needs a second owner and tells members.
    #[must_use]
    pub fn raises(&self, before: &Self) -> bool {
        self.dns > before.dns
            || (self.per_device && !before.per_device)
            || (self.shows_few() && self.k < before.k)
    }

    /// Whether figures of fewer than [`K_FEW`] people are shown.
    #[must_use]
    pub const fn shows_few(&self) -> bool {
        self.k < K_FEW
    }

    /// The distinct people a blocked name needs before it is shown at all.
    #[must_use]
    pub fn k_domain(&self) -> u8 {
        (self.k / 2).max(K_FEW.min(self.k))
    }
}

/// The settings in force ([`super::AdminCall::AnalyticsSettings`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyticsSettingsView {
    /// Version (history index); zero before anything was set.
    pub version: u32,
    /// The settings.
    pub spec: AnalyticsSettingsSpec,
    /// Unix seconds from which the DNS level applies (later than
    /// `applied_at` for a rise).
    pub dns_from: i64,
    /// When the settings were applied, Unix seconds.
    pub applied_at: i64,
    /// Analytics reads in the last 30 days.
    pub reads_30d: u32,
}

/// A dataset ([`AnalyticsQuery::dataset`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Dataset {
    /// `dns.queries`: DNS counters per hour and group (DNS-1).
    DnsQueries,
    /// `dns.blocks_by_list`: blocked lookups per list (DNS-2).
    DnsBlocksByList,
    /// `dns.allow_overrides`: lookups allowed domains let through (DNS-3).
    DnsAllowOverrides,
    /// `dns.blocked_domains`: blocked names (DNS-4, content).
    DnsBlockedDomains,
    /// `dns.device`: DNS counters per device and day (tier B).
    DnsDevice,
    /// `dns.filter_timeline`: list versions pinned per group (DNS-5).
    DnsFilterTimeline,
    /// `connectivity.activity`: devices and people active per day (CON-1).
    ConnectivityActivity,
    /// `connectivity.presence`: control sessions per hour and group
    /// (CON-2).
    ConnectivityPresence,
    /// `connectivity.presence_device`: control sessions per device and day
    /// (CON-2, tier B).
    ConnectivityPresenceDevice,
    /// `connectivity.sessions`: tunnel and session time, reconnects and
    /// replica changes as devices saw them (CON-5).
    ConnectivitySessions,
    /// `connectivity.paths`: peer-minutes by path and dials by outcome
    /// (CON-3).
    ConnectivityPaths,
    /// `connectivity.latency`: round-trip and offline-time histograms
    /// (CON-4, CON-5).
    ConnectivityLatency,
    /// `control.health`: each coordinator replica's day (CON-6).
    ControlHealth,
    /// `connect.outcomes`: answers to connects and lookups (CON-7).
    ConnectOutcomes,
    /// `traffic.volume`: bytes and packets by scope, protocol and
    /// direction (TRF-1).
    TrafficVolume,
    /// `traffic.served_ports`: flows served per port (TRF-2).
    TrafficServedPorts,
    /// `filter.verdicts`: inbound admissions and drops by reason (TRF-3,
    /// TRF-5).
    FilterVerdicts,
    /// `traffic.group_pairs`: bytes from one group to the peers of another
    /// (TRF-4, content).
    TrafficGroupPairs,
    /// `rules.hits`: flows each rule admitted (POL-1).
    RuleHits,
    /// `rules.denials`: first packets dropped, by reason and rule (POL-2).
    RuleDenials,
    /// `rules.coverage`: devices and pairs each rule grants, per day
    /// (POL-3).
    RuleCoverage,
    /// `explain.usage`: access explanations asked for, by verdict (POL-5).
    ExplainUsage,
    /// `schedule.windows`: when each scheduled rule opened and closed
    /// (POL-6).
    ScheduleWindows,
    /// `lock.compliance`: time the connection lock held and was broken
    /// (LCK-2).
    LockCompliance,
    /// `networks.switching`: switches into and out of this organization
    /// (NET-1).
    NetworksSwitching,
    /// `exit.availability`: when each exit node held a session (EXI-1).
    ExitAvailability,
    /// `exit.serving`: what each exit node forwarded for its users (EXI-2).
    ExitServing,
    /// `exit.use`: time and bytes through each exit node, per group (EXI-3).
    ExitUse,
    /// `exit.use_device`: time and bytes through exit nodes per device and day (EXI-3, tier B).
    ExitUseDevice,
    /// `posture.compliance`: devices meeting, failing and not reporting each check, per day (PST-1).
    PostureCompliance,
    /// `posture.device`: each device's checks at the end of the day (PST-2, tier B).
    PostureDevice,
    /// `posture.transitions`: devices that went failing or back (PST-3, tier B).
    PostureTransitions,
    /// `enrollment.invites`: invitations created, used and revoked (ENR-1).
    EnrollmentInvites,
    /// `enrollment.registrations`: devices registered, by how, and approval decisions (ENR-2).
    EnrollmentRegistrations,
    /// `identity.sign_ins`: provider sign-ins started, finished and failed (ENR-3).
    IdentitySignIns,
    /// `directory.counts`: devices and people per group, per day (ENR-4).
    DirectoryCounts,
    /// `inventory`: devices by operating system, form, architecture, version and product (ENR-5).
    Inventory,
    /// `inventory.device`: what each device is, per day (ENR-5, tier B).
    InventoryDevice,
    /// `stability`: process starts and crashes by component and client version (STB-1).
    Stability,
    /// `admin.requests`: change requests by outcome and time to decision (ADM-1).
    AdminRequests,
    /// `admin.audit`: direct admin actions by action (ADM-2).
    AdminAudit,
    /// `admin.calls`: admin calls by call and result (ADM-3).
    AdminCalls,
    /// `admin.notices`: notices delivered and missed by kind (ADM-4).
    AdminNotices,
    /// `api.usage`: API calls per token, route and status class (INT-1).
    ApiUsage,
    /// `webhooks.deliveries`: webhook deliveries per webhook and event type (INT-2).
    WebhookDeliveries,
    /// `api.tokens`: tokens created, claimed, revoked and expired (INT-3).
    ApiTokens,
    /// `policy.versions`: policy versions by kind of change (POL-4).
    PolicyVersions,
    /// `policy.impact_previews`: impact previews by kind of change, nodes affected and compile time (POL-7).
    ImpactPreviews,
    /// `lock.coverage`: devices the connection lock holds and exempts, per day (LCK-1).
    LockCoverage,
    /// `relay.usage`: each replica's relay, per day (RLY-1).
    RelayUsage,
    /// `relay.device`: relayed bytes per device and day (RLY-2, tier B).
    RelayDevice,
    /// `dns.list_health`: blocklist refreshes by outcome (DNS-6).
    DnsListHealth,
}

/// Collection domain a dataset belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DatasetDomain {
    /// DNS.
    Dns,
    /// Connectivity (presence, paths, latency, lock, networks).
    Connectivity,
    /// Traffic.
    Traffic,
    /// Policy (node-attributed hits and denials).
    Policy,
    /// Held by the coordinator, always on.
    Always,
    /// Exit nodes serving and used (node-reported).
    Exit,
    /// What devices are and how stable the client runs.
    Inventory,
}

impl Dataset {
    /// Every dataset.
    pub const ALL: [Self; 52] = [
        Self::DnsQueries,
        Self::DnsBlocksByList,
        Self::DnsAllowOverrides,
        Self::DnsBlockedDomains,
        Self::DnsDevice,
        Self::DnsFilterTimeline,
        Self::ConnectivityActivity,
        Self::ConnectivityPresence,
        Self::ConnectivityPresenceDevice,
        Self::ConnectivitySessions,
        Self::ConnectivityPaths,
        Self::ConnectivityLatency,
        Self::ControlHealth,
        Self::ConnectOutcomes,
        Self::TrafficVolume,
        Self::TrafficServedPorts,
        Self::FilterVerdicts,
        Self::TrafficGroupPairs,
        Self::RuleHits,
        Self::RuleDenials,
        Self::RuleCoverage,
        Self::ExplainUsage,
        Self::ScheduleWindows,
        Self::LockCompliance,
        Self::NetworksSwitching,
        Self::ExitAvailability,
        Self::ExitServing,
        Self::ExitUse,
        Self::ExitUseDevice,
        Self::PostureCompliance,
        Self::PostureDevice,
        Self::PostureTransitions,
        Self::EnrollmentInvites,
        Self::EnrollmentRegistrations,
        Self::IdentitySignIns,
        Self::DirectoryCounts,
        Self::Inventory,
        Self::InventoryDevice,
        Self::Stability,
        Self::AdminRequests,
        Self::AdminAudit,
        Self::AdminCalls,
        Self::AdminNotices,
        Self::ApiUsage,
        Self::WebhookDeliveries,
        Self::ApiTokens,
        Self::PolicyVersions,
        Self::ImpactPreviews,
        Self::LockCoverage,
        Self::RelayUsage,
        Self::RelayDevice,
        Self::DnsListHealth,
    ];

    /// The dataset's id.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DnsQueries => "dns.queries",
            Self::DnsBlocksByList => "dns.blocks_by_list",
            Self::DnsAllowOverrides => "dns.allow_overrides",
            Self::DnsBlockedDomains => "dns.blocked_domains",
            Self::DnsDevice => "dns.device",
            Self::DnsFilterTimeline => "dns.filter_timeline",
            Self::ConnectivityActivity => "connectivity.activity",
            Self::ConnectivityPresence => "connectivity.presence",
            Self::ConnectivityPresenceDevice => "connectivity.presence_device",
            Self::ConnectivitySessions => "connectivity.sessions",
            Self::ConnectivityPaths => "connectivity.paths",
            Self::ConnectivityLatency => "connectivity.latency",
            Self::ControlHealth => "control.health",
            Self::ConnectOutcomes => "connect.outcomes",
            Self::TrafficVolume => "traffic.volume",
            Self::TrafficServedPorts => "traffic.served_ports",
            Self::FilterVerdicts => "filter.verdicts",
            Self::TrafficGroupPairs => "traffic.group_pairs",
            Self::RuleHits => "rules.hits",
            Self::RuleDenials => "rules.denials",
            Self::RuleCoverage => "rules.coverage",
            Self::ExplainUsage => "explain.usage",
            Self::ScheduleWindows => "schedule.windows",
            Self::LockCompliance => "lock.compliance",
            Self::NetworksSwitching => "networks.switching",
            Self::ExitAvailability => "exit.availability",
            Self::ExitServing => "exit.serving",
            Self::ExitUse => "exit.use",
            Self::ExitUseDevice => "exit.use_device",
            Self::PostureCompliance => "posture.compliance",
            Self::PostureDevice => "posture.device",
            Self::PostureTransitions => "posture.transitions",
            Self::EnrollmentInvites => "enrollment.invites",
            Self::EnrollmentRegistrations => "enrollment.registrations",
            Self::IdentitySignIns => "identity.sign_ins",
            Self::DirectoryCounts => "directory.counts",
            Self::Inventory => "inventory",
            Self::InventoryDevice => "inventory.device",
            Self::Stability => "stability",
            Self::AdminRequests => "admin.requests",
            Self::AdminAudit => "admin.audit",
            Self::AdminCalls => "admin.calls",
            Self::AdminNotices => "admin.notices",
            Self::ApiUsage => "api.usage",
            Self::WebhookDeliveries => "webhooks.deliveries",
            Self::ApiTokens => "api.tokens",
            Self::PolicyVersions => "policy.versions",
            Self::ImpactPreviews => "policy.impact_previews",
            Self::LockCoverage => "lock.coverage",
            Self::RelayUsage => "relay.usage",
            Self::RelayDevice => "relay.device",
            Self::DnsListHealth => "dns.list_health",
        }
    }

    /// Its sensitivity tier.
    #[must_use]
    pub const fn tier(self) -> Tier {
        match self {
            Self::DnsDevice
            | Self::ConnectivityPresenceDevice
            | Self::ExitUseDevice
            | Self::PostureDevice
            | Self::PostureTransitions
            | Self::InventoryDevice
            | Self::RelayDevice => Tier::B,
            Self::DnsBlockedDomains | Self::TrafficGroupPairs => Tier::C,
            _ => Tier::A,
        }
    }

    /// The collection domain it belongs to.
    #[must_use]
    pub const fn domain(self) -> DatasetDomain {
        match self {
            Self::DnsQueries
            | Self::DnsBlocksByList
            | Self::DnsAllowOverrides
            | Self::DnsBlockedDomains
            | Self::DnsDevice
            | Self::DnsFilterTimeline => DatasetDomain::Dns,
            Self::ConnectivityPresence
            | Self::ConnectivityPresenceDevice
            | Self::ConnectivitySessions
            | Self::ConnectivityPaths
            | Self::ConnectivityLatency
            | Self::ConnectOutcomes
            | Self::LockCompliance
            | Self::NetworksSwitching => DatasetDomain::Connectivity,
            Self::TrafficVolume
            | Self::TrafficServedPorts
            | Self::FilterVerdicts
            | Self::TrafficGroupPairs => DatasetDomain::Traffic,
            Self::RuleHits | Self::RuleDenials => DatasetDomain::Policy,
            Self::ConnectivityActivity
            | Self::ControlHealth
            | Self::RuleCoverage
            | Self::ExplainUsage
            | Self::ScheduleWindows
            | Self::ExitAvailability
            | Self::PostureCompliance
            | Self::PostureDevice
            | Self::PostureTransitions
            | Self::EnrollmentInvites
            | Self::EnrollmentRegistrations
            | Self::IdentitySignIns
            | Self::DirectoryCounts
            | Self::AdminRequests
            | Self::AdminAudit
            | Self::AdminCalls
            | Self::AdminNotices
            | Self::ApiUsage
            | Self::WebhookDeliveries
            | Self::ApiTokens
            | Self::PolicyVersions
            | Self::ImpactPreviews
            | Self::LockCoverage
            | Self::RelayUsage
            | Self::RelayDevice
            | Self::DnsListHealth => DatasetDomain::Always,
            Self::ExitServing | Self::ExitUse | Self::ExitUseDevice => DatasetDomain::Exit,
            Self::Inventory | Self::InventoryDevice | Self::Stability => DatasetDomain::Inventory,
        }
    }

    /// Dimensions a query may group it by.
    #[must_use]
    pub const fn dimensions(self) -> &'static [Dimension] {
        match self {
            Self::DnsQueries
            | Self::ConnectivityActivity
            | Self::ConnectivityPresence
            | Self::ConnectivitySessions
            | Self::ConnectivityPaths
            | Self::LockCompliance
            | Self::NetworksSwitching
            | Self::DirectoryCounts => &[Dimension::Time, Dimension::Group],
            Self::DnsBlocksByList | Self::DnsFilterTimeline => {
                &[Dimension::Time, Dimension::Group, Dimension::List]
            }
            Self::DnsAllowOverrides => &[Dimension::Time, Dimension::Group, Dimension::Entry],
            Self::DnsBlockedDomains => &[
                Dimension::Time,
                Dimension::Group,
                Dimension::Domain,
                Dimension::List,
            ],
            Self::DnsDevice | Self::ConnectivityPresenceDevice => {
                &[Dimension::Time, Dimension::Device]
            }
            Self::ConnectivityLatency
            | Self::ConnectOutcomes
            | Self::TrafficVolume
            | Self::FilterVerdicts
            | Self::Inventory => &[Dimension::Time, Dimension::Group, Dimension::Kind],
            Self::ControlHealth | Self::RelayUsage => &[Dimension::Time, Dimension::Replica],
            Self::TrafficServedPorts => &[Dimension::Time, Dimension::Group, Dimension::Port],
            Self::TrafficGroupPairs => &[Dimension::Time, Dimension::Group, Dimension::PeerGroup],
            Self::RuleHits => &[Dimension::Time, Dimension::Group, Dimension::Rule],
            Self::RuleDenials => &[
                Dimension::Time,
                Dimension::Group,
                Dimension::Kind,
                Dimension::Rule,
            ],
            Self::RuleCoverage | Self::ScheduleWindows => &[Dimension::Time, Dimension::Rule],
            Self::ExplainUsage
            | Self::EnrollmentInvites
            | Self::EnrollmentRegistrations
            | Self::AdminRequests
            | Self::AdminAudit
            | Self::AdminCalls
            | Self::AdminNotices
            | Self::ApiTokens
            | Self::PolicyVersions
            | Self::ImpactPreviews
            | Self::LockCoverage => &[Dimension::Time, Dimension::Kind],
            Self::ExitAvailability | Self::ExitServing => &[Dimension::Time, Dimension::ExitNode],
            Self::ExitUse => &[Dimension::Time, Dimension::Group, Dimension::ExitNode],
            Self::ExitUseDevice | Self::RelayDevice => &[Dimension::Time, Dimension::Device],
            Self::PostureCompliance => &[Dimension::Time, Dimension::Group, Dimension::Check],
            Self::PostureDevice => &[Dimension::Time, Dimension::Device, Dimension::Check],
            Self::PostureTransitions | Self::InventoryDevice => {
                &[Dimension::Time, Dimension::Device, Dimension::Kind]
            }
            Self::IdentitySignIns => &[Dimension::Time, Dimension::Provider],
            Self::Stability => &[Dimension::Time, Dimension::Kind, Dimension::Version],
            Self::ApiUsage => &[Dimension::Time, Dimension::Token, Dimension::Kind],
            Self::WebhookDeliveries => &[Dimension::Time, Dimension::Webhook, Dimension::Kind],
            Self::DnsListHealth => &[Dimension::Time, Dimension::List, Dimension::Kind],
        }
    }

    /// Its metrics, in column order.
    #[must_use]
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per dataset, the catalog's metric columns in one place"
    )]
    pub const fn metrics(self) -> &'static [&'static str] {
        match self {
            Self::DnsQueries => &[
                "queries",
                "blocked",
                "forwarded",
                "cache_hits",
                "mesh",
                "doh_blocked",
                "upstream_failures",
                "devices",
            ],
            Self::DnsBlocksByList => &["blocked", "devices"],
            Self::DnsAllowOverrides => &["hits", "devices"],
            Self::DnsBlockedDomains => &["hits", "people"],
            Self::DnsDevice => &["queries", "blocked", "forwarded", "cache_hits"],
            Self::DnsFilterTimeline => &["pinned_at", "unpinned_at"],
            Self::ConnectivityActivity => &["active_devices", "new_devices", "people"],
            Self::ConnectivityPresence => &[
                "online_seconds",
                "sessions_started",
                "sessions_ended",
                "sessions_superseded",
                "sessions_revoked",
            ],
            Self::ConnectivityPresenceDevice => &["online_seconds", "sessions_started"],
            Self::ConnectivitySessions => &[
                "up_seconds",
                "session_seconds",
                "reconnects",
                "replica_changes",
                "devices",
            ],
            Self::ConnectivityPaths => &[
                "peer_minutes_direct",
                "peer_minutes_relayed",
                "dials_direct",
                "dials_relayed",
                "dials_failed",
                "devices",
            ],
            Self::ConnectivityLatency => &["samples"],
            Self::ControlHealth => &[
                "peak_sessions",
                "netmap_updates",
                "netmap_bytes",
                "sync_p50_ms",
                "sync_p95_ms",
                "revision_lag_max",
                "db_tx_p95_ms",
                "admin_calls",
            ],
            Self::ConnectOutcomes
            | Self::ExplainUsage
            | Self::PostureTransitions
            | Self::AdminAudit
            | Self::AdminCalls
            | Self::ApiTokens
            | Self::DnsListHealth => &["count"],
            Self::TrafficVolume => &["bytes", "packets"],
            Self::TrafficServedPorts | Self::RuleHits => &["flows", "people"],
            Self::FilterVerdicts => &["packets", "peak_bytes"],
            Self::TrafficGroupPairs => &["bytes", "flows"],
            Self::RuleDenials => &["packets"],
            Self::RuleCoverage => &[
                "senders",
                "receivers",
                "pairs",
                "exit_users",
                "enabled",
                "scheduled",
            ],
            Self::ScheduleWindows => &["opened_at", "closed_at", "devices"],
            Self::LockCompliance => &["locked_seconds", "locked_down_seconds", "devices"],
            Self::NetworksSwitching => &["switched_in", "switched_out", "devices"],
            Self::ExitAvailability => &["up_seconds", "ups"],
            Self::ExitServing => &[
                "serving_seconds",
                "bytes_out",
                "bytes_in",
                "packets",
                "refused",
                "users_peak",
            ],
            Self::ExitUse => &[
                "seconds",
                "bytes_out",
                "bytes_in",
                "held_seconds",
                "fallbacks",
                "people",
            ],
            Self::ExitUseDevice => &["seconds", "bytes_out", "bytes_in", "held_seconds"],
            Self::PostureCompliance => &[
                "meeting",
                "failing",
                "not_reporting",
                "stale",
                "required",
                "people",
            ],
            Self::PostureDevice => &["meeting", "report_age_hours"],
            Self::EnrollmentInvites => &[
                "created",
                "used",
                "revoked",
                "with_groups",
                "approval",
                "by_token",
            ],
            Self::EnrollmentRegistrations => &[
                "registered",
                "pending",
                "approved",
                "rejected",
                "decision_seconds",
            ],
            Self::IdentitySignIns => &["started", "finished", "failed"],
            Self::DirectoryCounts => &[
                "devices",
                "pending",
                "revoked",
                "people",
                "placeholders",
                "linked",
                "role_holders",
            ],
            Self::Inventory | Self::LockCoverage => &["devices", "people"],
            Self::InventoryDevice => &["reported"],
            Self::Stability => &["starts", "crashes", "devices", "people"],
            Self::AdminRequests => &["count", "decided", "decision_seconds"],
            Self::AdminNotices => &["delivered", "missed"],
            Self::ApiUsage => &["calls", "ok", "client_errors", "server_errors"],
            Self::WebhookDeliveries => {
                &["delivered", "retried", "failed", "dropped", "duration_ms"]
            }
            Self::PolicyVersions => &["versions", "approved", "by_token"],
            Self::ImpactPreviews => &["previews", "nodes", "compile_ms"],
            Self::RelayUsage => &[
                "frames",
                "bytes",
                "clients_peak",
                "introductions",
                "refused",
            ],
            Self::RelayDevice => &[
                "sent_bytes",
                "received_bytes",
                "sent_frames",
                "received_frames",
            ],
        }
    }
}

impl std::str::FromStr for Dataset {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|dataset| dataset.as_str() == text)
            .ok_or_else(|| format!("unknown dataset `{text}`"))
    }
}

/// Sensitivity tier of a dataset (docs/analytics.md §2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Tier {
    /// Organization or group aggregates.
    A,
    /// Per device or person.
    B,
    /// Content (blocked names).
    C,
}

/// A breakdown dimension.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Dimension {
    /// The hour or day.
    Time,
    /// A group (the organization when not grouped).
    Group,
    /// A blocklist source.
    List,
    /// An allowed-domain entry.
    Entry,
    /// A blocked name.
    Domain,
    /// A device.
    Device,
    /// An access rule.
    Rule,
    /// A served port, as `tcp/443` (`tcp/other` for the rest).
    Port,
    /// A dataset-specific kind: a path, scope, outcome, reason, verdict or
    /// histogram bucket.
    Kind,
    /// The group of the peers traffic went to.
    PeerGroup,
    /// A coordinator replica.
    Replica,
    /// An exit node.
    ExitNode,
    /// A posture check.
    Check,
    /// An identity provider.
    Provider,
    /// A client version.
    Version,
    /// An API token.
    Token,
    /// A webhook.
    Webhook,
}

impl Dimension {
    /// Every dimension.
    pub const ALL: [Self; 17] = [
        Self::Time,
        Self::Group,
        Self::List,
        Self::Entry,
        Self::Domain,
        Self::Device,
        Self::Rule,
        Self::Port,
        Self::Kind,
        Self::PeerGroup,
        Self::Replica,
        Self::ExitNode,
        Self::Check,
        Self::Provider,
        Self::Version,
        Self::Token,
        Self::Webhook,
    ];

    /// The column name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Time => "time",
            Self::Group => "group",
            Self::List => "list",
            Self::Entry => "entry",
            Self::Domain => "domain",
            Self::Device => "device",
            Self::Rule => "rule",
            Self::Port => "port",
            Self::Kind => "kind",
            Self::PeerGroup => "peer_group",
            Self::Replica => "replica",
            Self::ExitNode => "exit_node",
            Self::Check => "check",
            Self::Provider => "provider",
            Self::Version => "version",
            Self::Token => "token",
            Self::Webhook => "webhook",
        }
    }
}

impl std::str::FromStr for Dimension {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|dimension| dimension.as_str() == text)
            .ok_or_else(|| format!("unknown dimension `{text}`"))
    }
}

/// Time buckets of a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum Granularity {
    /// Hours, within the last [`HOURLY_DAYS`] days.
    Hour,
    /// UTC days.
    #[default]
    Day,
}

/// One query ([`super::AdminCall::AnalyticsQuery`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyticsQuery {
    /// The dataset.
    pub dataset: Dataset,
    /// Start, Unix seconds, inclusive.
    pub from: i64,
    /// End, Unix seconds, exclusive.
    pub to: i64,
    /// Time buckets.
    pub granularity: Granularity,
    /// At most three dimensions of the dataset.
    pub group_by: Vec<Dimension>,
    /// Only this group's cells.
    pub group: Option<GroupId>,
}

/// A column of an [`AnalyticsResult`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Column {
    /// Name: a dimension's or a metric's.
    pub name: String,
    /// `timestamp`, `id`, `text` or `count`.
    pub kind: String,
}

/// One row: the dimension values (time as Unix seconds in text, ids as
/// text, `other` for folded cells) then the metrics.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyticsRow {
    /// Dimension values, in `group_by` order.
    pub keys: Vec<String>,
    /// Metric values, in [`Dataset::metrics`] order.
    pub values: Vec<i64>,
}

/// Devices that reported in a range.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Coverage {
    /// Devices of the organization that were not revoked.
    pub devices_expected: u32,
    /// Devices that reported at least one hour.
    pub devices_reporting: u32,
    /// Hours nodes said they lost to their buffer's bounds.
    pub hours_dropped: u32,
}

/// What a query answered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyticsResult {
    /// The dataset.
    pub dataset: Dataset,
    /// Time buckets.
    pub granularity: Granularity,
    /// Columns.
    pub columns: Vec<Column>,
    /// Rows, ordered by their keys.
    pub rows: Vec<AnalyticsRow>,
    /// Names of the ids in rows (`id`, `name`).
    pub labels: Vec<(String, String)>,
    /// Cells folded for having fewer than `k` people.
    pub suppressed: u32,
    /// The `k` in force.
    pub k: u8,
    /// Devices that reported.
    pub coverage: Coverage,
}

/// One day file of a dataset ([`super::AdminCall::AnalyticsExports`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportDay {
    /// The dataset.
    pub dataset: Dataset,
    /// The UTC day, as days since the epoch.
    pub day: u32,
    /// Rows the file holds.
    pub rows: u32,
}

/// What owners set for the connectivity, traffic and policy domains
/// ([`super::Change::AnalyticsDomains`]). The DNS level, per-device data,
/// retention, `k` and purpose stay in [`AnalyticsSettingsSpec`]; nothing
/// here is collected while the purpose is empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AnalyticsDomainsSpec {
    /// Presence, paths, latency, connects and lookups, the connection lock
    /// and network switches.
    pub connectivity: bool,
    /// Traffic volumes, verdicts and served ports; group pairs at the
    /// content level.
    pub traffic: TrafficLevel,
    /// Admissions per rule and denials attributed to rules.
    pub policy: bool,
}

impl AnalyticsDomainsSpec {
    /// Whether `self` collects more than `before` in any domain.
    #[must_use]
    pub fn raises(&self, before: &Self) -> bool {
        (self.connectivity && !before.connectivity)
            || self.traffic > before.traffic
            || (self.policy && !before.policy)
    }

    /// Whether anything is collected.
    #[must_use]
    pub const fn collects(&self) -> bool {
        self.connectivity || self.traffic.counts() || self.policy
    }
}

/// The domains in force ([`super::AdminCall::AnalyticsDomains`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyticsDomainsView {
    /// Version of the settings (shared with [`AnalyticsSettingsView`]).
    pub version: u32,
    /// The levels.
    pub spec: AnalyticsDomainsSpec,
    /// Unix seconds from which the connectivity level applies.
    pub connectivity_from: i64,
    /// Unix seconds from which the traffic level applies (a rise to group
    /// pairs a day after members were told).
    pub traffic_from: i64,
    /// Unix seconds from which the policy level applies.
    pub policy_from: i64,
}

/// What owners set for the exit-node and inventory domains
/// ([`super::Change::AnalyticsMoreDomains`]); nothing here is collected
/// while the purpose is empty.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AnalyticsMoreDomainsSpec {
    /// What exit nodes forward and which exit nodes devices use.
    pub exit: bool,
    /// What devices are (operating system, form, architecture, client
    /// version) and how often the client starts and crashes.
    pub inventory: bool,
}

impl AnalyticsMoreDomainsSpec {
    /// Whether `self` collects more than `before` in any domain.
    #[must_use]
    pub const fn raises(&self, before: &Self) -> bool {
        (self.exit && !before.exit) || (self.inventory && !before.inventory)
    }

    /// Whether anything is collected.
    #[must_use]
    pub const fn collects(&self) -> bool {
        self.exit || self.inventory
    }
}

/// The exit-node and inventory domains in force
/// ([`super::AdminCall::AnalyticsMoreDomains`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyticsMoreDomainsView {
    /// Version of the settings (shared with [`AnalyticsSettingsView`]).
    pub version: u32,
    /// The levels.
    pub spec: AnalyticsMoreDomainsSpec,
    /// Unix seconds from which the exit level applies.
    pub exit_from: i64,
    /// Unix seconds from which the inventory level applies.
    pub inventory_from: i64,
}

/// Alerts one organization holds at most.
pub const ALERTS_MAX: usize = 50;
/// Characters of an alert's name.
pub const ALERT_NAME_MAX: usize = 64;
/// Longest window and cooldown of an alert, hours.
pub const ALERT_HOURS_MAX: u16 = 7 * 24;

/// How an alert compares its value with the threshold.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Comparison {
    /// Fires when the value is above the threshold.
    Above,
    /// Fires when the value is below the threshold.
    Below,
}

/// An analytics alert ([`super::AdminCall::AnalyticsAlertCreate`]): when
/// the sum of a dataset's metric over the window, within the organization
/// or one group and after the `k` threshold, crosses the threshold, a
/// webhook event `analytics.alert` is sent, at most once per cooldown.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertSpec {
    /// Name, 1 to [`ALERT_NAME_MAX`] characters.
    pub name: String,
    /// The dataset (tier A only).
    pub dataset: Dataset,
    /// One of the dataset's metrics, or `<metric>/<metric>` for the first
    /// as a percentage of the sum of both
    /// (`peer_minutes_relayed/peer_minutes_direct`: the relay share).
    pub metric: String,
    /// Only this group's cells; the organization otherwise.
    pub group: Option<GroupId>,
    /// Above or below.
    pub comparison: Comparison,
    /// The threshold.
    pub threshold: i64,
    /// Hours summed, 1 to [`ALERT_HOURS_MAX`].
    pub window_hours: u16,
    /// Hours between two firings, 1 to [`ALERT_HOURS_MAX`].
    pub cooldown_hours: u16,
    /// Evaluated at all.
    pub enabled: bool,
}

/// Why an [`AlertSpec`] is not one owners may set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AlertSpecError {
    /// The name is empty or too long.
    #[error("the name must have 1 to {ALERT_NAME_MAX} characters")]
    Name,
    /// The dataset is not a tier A dataset alerts may watch.
    #[error("alerts watch tier A datasets only")]
    Dataset,
    /// The metric is not one of the dataset's.
    #[error("unknown metric")]
    Metric,
    /// The window or cooldown is out of range.
    #[error("windows and cooldowns are 1 to {ALERT_HOURS_MAX} hours")]
    Hours,
}

impl AlertSpec {
    /// The metrics the alert reads: one, or the two of a ratio.
    #[must_use]
    pub fn metrics(&self) -> (&str, Option<&str>) {
        match self.metric.split_once('/') {
            Some((part, whole)) => (part, Some(whole)),
            None => (self.metric.as_str(), None),
        }
    }

    /// Checks the bounds.
    ///
    /// # Errors
    ///
    /// The first [`AlertSpecError`] found.
    pub fn validate(&self) -> Result<(), AlertSpecError> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().count() > ALERT_NAME_MAX {
            return Err(AlertSpecError::Name);
        }
        if self.dataset.tier() != Tier::A
            || matches!(
                self.dataset,
                Dataset::DnsFilterTimeline
                    | Dataset::ScheduleWindows
                    | Dataset::RuleCoverage
                    | Dataset::ExitAvailability
            )
        {
            return Err(AlertSpecError::Dataset);
        }
        let known = |metric: &str| self.dataset.metrics().contains(&metric);
        let (part, whole) = self.metrics();
        if !known(part) || whole.is_some_and(|whole| !known(whole)) {
            return Err(AlertSpecError::Metric);
        }
        let hours = 1..=ALERT_HOURS_MAX;
        if !hours.contains(&self.window_hours) || !hours.contains(&self.cooldown_hours) {
            return Err(AlertSpecError::Hours);
        }
        Ok(())
    }

    /// Whether `value` crosses the threshold.
    #[must_use]
    pub const fn fires(&self, value: i64) -> bool {
        match self.comparison {
            Comparison::Above => value > self.threshold,
            Comparison::Below => value < self.threshold,
        }
    }
}

/// An alert as stored ([`super::AdminCall::AnalyticsAlerts`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AlertView {
    /// The alert.
    pub id: crate::AlertId,
    /// What it watches.
    pub spec: AlertSpec,
    /// When it last fired, Unix seconds.
    pub fired_at: Option<i64>,
    /// The value it last evaluated, when the cell passed `k`.
    pub last_value: Option<i64>,
    /// When it was last evaluated, Unix seconds.
    pub evaluated_at: Option<i64>,
}
