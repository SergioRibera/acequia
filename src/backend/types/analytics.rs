//! Organization analytics (docs/analytics.md, phase 1): what owners set,
//! what readers query and export, and what this device sends. The
//! settings, queries and results are the coordinator's own types; the
//! preview is the service's.

pub use acequia_core::AlertId;
pub use acequia_core::control::admin::{
    AlertSpec, AlertView, AnalyticsDomainsSpec, AnalyticsDomainsView, AnalyticsMoreDomainsSpec,
    AnalyticsMoreDomainsView, AnalyticsQuery, AnalyticsResult, AnalyticsRow, AnalyticsSettingsSpec,
    AnalyticsSettingsView, Column, Comparison, Coverage, Dataset, Dimension, ExportDay,
    Granularity,
};
pub use acequia_core::control::analytics::{AnalyticsPolicy, DnsLevel, HourReport, TrafficLevel};
pub use acequia_ipc::analytics::AnalyticsPreview;

use acequia_i18n::t;

/// Bucket start (Unix seconds) and value of one series of a result, in
/// time order: the rows grouped by `time` alone.
#[must_use]
pub fn series(result: &AnalyticsResult, metric: &str) -> Vec<(i64, i64)> {
    let Some(at) = metric_index(result, metric) else {
        return Vec::new();
    };
    let mut points: Vec<(i64, i64)> = result
        .rows
        .iter()
        .filter_map(|row| {
            let time = row.keys.first().and_then(|key| parse_time(key))?;
            Some((time, row.values.get(at).copied().unwrap_or(0)))
        })
        .collect();
    points.sort_unstable();
    points
}

/// Where `metric` sits among a result's values.
#[must_use]
pub fn metric_index(result: &AnalyticsResult, metric: &str) -> Option<usize> {
    let dimensions = result
        .columns
        .iter()
        .filter(|column| column.kind != "count")
        .count();
    result
        .columns
        .iter()
        .position(|column| column.name == metric)
        .and_then(|at| at.checked_sub(dimensions))
}

/// The name a result gives an id, or the id.
#[must_use]
pub fn result_label(result: &AnalyticsResult, id: &str) -> String {
    result
        .labels
        .iter()
        .find(|(key, _)| key == id)
        .map_or_else(|| id.to_owned(), |(_, name)| name.clone())
}

/// Unix seconds of an RFC 3339 UTC time (`2026-12-21T10:00:00Z`).
#[must_use]
pub fn parse_time(text: &str) -> Option<i64> {
    let (date, time) = text.split_once('T')?;
    let mut d = date.split('-').map(str::parse::<i64>);
    let (Some(Ok(year)), Some(Ok(month)), Some(Ok(day))) = (d.next(), d.next(), d.next()) else {
        return None;
    };
    let time = time.strip_suffix('Z')?;
    let mut t = time.split(':').map(str::parse::<i64>);
    let (Some(Ok(hour)), Some(Ok(minute)), Some(Ok(second))) = (t.next(), t.next(), t.next())
    else {
        return None;
    };
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some((era * 146_097 + doe - 719_468) * 86_400 + hour * 3_600 + minute * 60 + second)
}

/// The range a dashboard shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum AnalyticsRange {
    /// Last 24 hours, by hour.
    Day,
    /// Last 7 days, by hour.
    #[default]
    Week,
    /// Last 30 days, by day.
    Month,
    /// Last 90 days, by day.
    Quarter,
}

impl AnalyticsRange {
    /// Every range, in the filter row's order.
    pub const ALL: [Self; 4] = [Self::Day, Self::Week, Self::Month, Self::Quarter];

    /// Seconds it spans.
    #[must_use]
    pub const fn secs(self) -> i64 {
        match self {
            Self::Day => 86_400,
            Self::Week => 7 * 86_400,
            Self::Month => 30 * 86_400,
            Self::Quarter => 90 * 86_400,
        }
    }

    /// Buckets: hours up to a week, days beyond.
    #[must_use]
    pub const fn granularity(self) -> Granularity {
        match self {
            Self::Day | Self::Week => Granularity::Hour,
            Self::Month | Self::Quarter => Granularity::Day,
        }
    }

    /// A query of `dataset` over this range ending at `now`.
    #[must_use]
    pub const fn query(
        self,
        dataset: Dataset,
        group_by: Vec<Dimension>,
        now: i64,
    ) -> AnalyticsQuery {
        let to = (now / 3_600 + 1) * 3_600;
        let granularity = match dataset {
            // Daily rows only: snapshots, rollups and per-device data.
            Dataset::DnsBlockedDomains
            | Dataset::DnsDevice
            | Dataset::ConnectivityPresenceDevice
            | Dataset::TrafficGroupPairs
            | Dataset::RuleCoverage
            | Dataset::ControlHealth
            | Dataset::ExitUseDevice
            | Dataset::PostureCompliance
            | Dataset::PostureDevice
            | Dataset::PostureTransitions
            | Dataset::EnrollmentInvites
            | Dataset::EnrollmentRegistrations
            | Dataset::DirectoryCounts
            | Dataset::InventoryDevice
            | Dataset::AdminRequests
            | Dataset::AdminAudit
            | Dataset::ApiUsage
            | Dataset::WebhookDeliveries
            | Dataset::ApiTokens
            | Dataset::PolicyVersions
            | Dataset::LockCoverage
            | Dataset::RelayDevice => Granularity::Day,
            _ => self.granularity(),
        };
        AnalyticsQuery {
            dataset,
            from: to - self.secs(),
            to,
            granularity,
            group_by,
            group: None,
        }
    }
}

/// Gregorian date of a day count since 1970-01-01.
const fn civil(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

/// "22 de dic." of Unix seconds (UTC).
#[must_use]
pub fn day_text(secs: i64) -> String {
    let (_, month, day) = civil(secs.div_euclid(86_400));
    t!(
        "date-day-month",
        day = day,
        month = t!("month-short", month = month)
    )
}

/// "22 de dic. a las 10:00 UTC" of Unix seconds.
#[must_use]
pub fn date_hour(secs: i64) -> String {
    let hour = secs.rem_euclid(86_400) / 3_600;
    t!(
        "analytics-date-hour",
        date = day_text(secs),
        time = format!("{hour:02}:00")
    )
}

/// The DNS level a policy names.
#[must_use]
pub fn policy_level(policy: &AnalyticsPolicy) -> DnsLevel {
    policy
        .dns()
        .map_or(DnsLevel::Off, |domain| DnsLevel::from_code(domain.level))
}

/// What a policy collects, in words.
#[must_use]
pub fn collected_text(policy: &AnalyticsPolicy) -> String {
    level_text(policy_level(policy)).to_owned()
}

/// A DNS level in words.
#[must_use]
pub fn level_text(level: DnsLevel) -> &'static str {
    match level {
        DnsLevel::Off => t!("analytics-level-off"),
        DnsLevel::Counts => t!("analytics-level-counts"),
        DnsLevel::CountsAndDomains => t!("analytics-level-domains"),
    }
}

/// RFC 3339 of Unix seconds (UTC), as results write times.
#[must_use]
pub fn iso(secs: i64) -> String {
    let (year, month, day) = civil(secs.div_euclid(86_400));
    let rest = secs.rem_euclid(86_400);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3_600,
        rest % 3_600 / 60,
        rest % 60
    )
}
