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
use crate::control::analytics::DnsLevel;

/// Smallest and largest retention, days.
pub const RETENTION_DAYS: std::ops::RangeInclusive<u16> = 7..=400;
/// Retention of per-device and content data at most, days.
pub const SENSITIVE_RETENTION_MAX: u16 = 90;
/// Smallest and largest `k`.
pub const K_RANGE: std::ops::RangeInclusive<u8> = 3..=50;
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
    /// Whether `self` collects more than `before` in any respect (a level
    /// or the per-device switch rises): such a change needs a second owner
    /// and tells members.
    #[must_use]
    pub fn raises(&self, before: &Self) -> bool {
        self.dns > before.dns || (self.per_device && !before.per_device)
    }

    /// The distinct people a blocked name needs before it is shown at all.
    #[must_use]
    pub fn k_domain(&self) -> u8 {
        (self.k / 2).max(3)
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
}

impl Dataset {
    /// Every dataset.
    pub const ALL: [Self; 6] = [
        Self::DnsQueries,
        Self::DnsBlocksByList,
        Self::DnsAllowOverrides,
        Self::DnsBlockedDomains,
        Self::DnsDevice,
        Self::DnsFilterTimeline,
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
        }
    }

    /// Its sensitivity tier.
    #[must_use]
    pub const fn tier(self) -> Tier {
        match self {
            Self::DnsQueries
            | Self::DnsBlocksByList
            | Self::DnsAllowOverrides
            | Self::DnsFilterTimeline => Tier::A,
            Self::DnsDevice => Tier::B,
            Self::DnsBlockedDomains => Tier::C,
        }
    }

    /// Dimensions a query may group it by.
    #[must_use]
    pub const fn dimensions(self) -> &'static [Dimension] {
        match self {
            Self::DnsQueries => &[Dimension::Time, Dimension::Group],
            Self::DnsBlocksByList => &[Dimension::Time, Dimension::Group, Dimension::List],
            Self::DnsAllowOverrides => &[Dimension::Time, Dimension::Group, Dimension::Entry],
            Self::DnsBlockedDomains => &[
                Dimension::Time,
                Dimension::Group,
                Dimension::Domain,
                Dimension::List,
            ],
            Self::DnsDevice => &[Dimension::Time, Dimension::Device],
            Self::DnsFilterTimeline => &[Dimension::Time, Dimension::Group, Dimension::List],
        }
    }

    /// Its metrics, in column order.
    #[must_use]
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
            Self::DnsBlockedDomains => &["hits", "devices", "people"],
            Self::DnsDevice => &["queries", "blocked", "forwarded", "cache_hits"],
            Self::DnsFilterTimeline => &["pinned_at", "unpinned_at"],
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
}

impl Dimension {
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
        }
    }
}

impl std::str::FromStr for Dimension {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        [
            Self::Time,
            Self::Group,
            Self::List,
            Self::Entry,
            Self::Domain,
            Self::Device,
        ]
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
