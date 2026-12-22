//! Organization analytics between a node and the coordinator
//! (docs/analytics.md §5): the collection policy the coordinator pushes
//! ([`AnalyticsPolicy`]), the hourly aggregates a node reports
//! ([`AnalyticsReport`]) and their acknowledgement ([`AnalyticsAck`]).
//!
//! Only aggregates travel: counters per hour, per blocklist (by its pinned
//! hash) and, at the content level, the names the filter blocked. Nothing
//! here can carry an address, a name that was not blocked, or a pair of
//! devices: the types have no field for them.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Domain code of DNS analytics in [`DomainLevel::code`].
pub const DOMAIN_DNS: u16 = 1;

/// Hours one [`AnalyticsReport`] carries at most.
pub const REPORT_HOURS_MAX: usize = 24;
/// Lists one [`DnsHour`] names at most; more fold into the last entry's
/// absence (they are dropped, counted in [`DnsHour::blocked`] only).
pub const LISTS_MAX: usize = 64;
/// Allowed-domain entries one [`DnsHour`] names at most.
pub const OVERRIDES_MAX: usize = 64;
/// Domains one [`DnsDomainsHour`] names at most.
pub const DOMAINS_MAX: usize = 64;
/// Characters of a domain name in a report.
pub const DOMAIN_LEN_MAX: usize = 253;
/// Characters of [`AnalyticsPolicy::purpose`].
pub const PURPOSE_MAX: usize = 280;

/// An hour, as hours since the Unix epoch (UTC).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub struct HourStamp(pub u32);

impl HourStamp {
    /// The hour holding `secs` (Unix seconds); hours before the epoch are
    /// the epoch's.
    #[must_use]
    pub fn of_secs(secs: i64) -> Self {
        Self(u32::try_from(secs.max(0) / 3_600).unwrap_or(u32::MAX))
    }

    /// The hour holding `at`.
    #[must_use]
    pub fn of(at: SystemTime) -> Self {
        let secs = at.duration_since(UNIX_EPOCH).map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        });
        Self::of_secs(secs)
    }

    /// The hour now.
    #[must_use]
    pub fn now() -> Self {
        Self::of(SystemTime::now())
    }

    /// Unix seconds at the start of the hour.
    #[must_use]
    pub fn start_secs(self) -> i64 {
        i64::from(self.0) * 3_600
    }

    /// The UTC day holding the hour, as days since the epoch.
    #[must_use]
    pub const fn day(self) -> u32 {
        self.0 / 24
    }

    /// The next hour.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl fmt::Display for HourStamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "h{}", self.0)
    }
}

/// How much of the DNS domain is collected. On the wire a policy carries
/// it as a number ([`DomainLevel::level`]) so older nodes can read
/// policies naming levels they do not know.
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum DnsLevel {
    /// Nothing is collected.
    #[default]
    Off,
    /// Counters per hour and per list (tier A).
    Counts,
    /// Counters and the names the filter blocked (tier C).
    CountsAndDomains,
}

impl DnsLevel {
    /// The wire code.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Counts => 1,
            Self::CountsAndDomains => 2,
        }
    }

    /// The level of a wire code; an unknown code is the highest known
    /// level below it (a newer level is never less than what is known).
    #[must_use]
    pub const fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Off,
            1 => Self::Counts,
            _ => Self::CountsAndDomains,
        }
    }

    /// Whether counters are collected.
    #[must_use]
    pub const fn counts(self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Whether blocked names are collected.
    #[must_use]
    pub const fn domains(self) -> bool {
        matches!(self, Self::CountsAndDomains)
    }
}

/// The level of one collection domain and when it took effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DomainLevel {
    /// The domain ([`DOMAIN_DNS`], …); a node ignores codes it does not
    /// know.
    pub code: u16,
    /// The level, domain-specific ([`DnsLevel::code`] for DNS).
    pub level: u8,
    /// Unix seconds from which the level applies: a rise applies from the
    /// next full hour, or a day after members were told for content.
    pub from: i64,
}

/// What the organization collects, pushed after identification and
/// whenever it changes ([`super::ServerMessage::AnalyticsPolicy`]).
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AnalyticsPolicy {
    /// Version of the settings (their history index); reports name the
    /// version they were collected under.
    pub version: u32,
    /// Level per domain. A domain missing is off.
    pub domains: Vec<DomainLevel>,
    /// Whether per-device data is kept (tier B).
    pub per_device: bool,
    /// Days the organization keeps what is reported.
    pub retention_days: u16,
    /// Why the organization collects, shown to members, at most
    /// [`PURPOSE_MAX`] characters.
    pub purpose: String,
    /// Roles that read the data, as a bitmask (bit 0 owners, 1 network
    /// admins, 2 people admins, 3 auditors), for the disclosure text.
    pub readers: u8,
}

/// Reader bit of owners in [`AnalyticsPolicy::readers`].
pub const READERS_OWNERS: u8 = 1;
/// Reader bit of network admins.
pub const READERS_NETWORK_ADMINS: u8 = 1 << 1;
/// Reader bit of people admins.
pub const READERS_PEOPLE_ADMINS: u8 = 1 << 2;
/// Reader bit of auditors.
pub const READERS_AUDITORS: u8 = 1 << 3;

impl AnalyticsPolicy {
    /// The DNS level in force at `at` (Unix seconds): the policy's level
    /// once its `from` passed, off before (a rise that has not taken
    /// effect yet collects nothing above what was there; callers keep the
    /// previous policy for that).
    #[must_use]
    pub fn dns_at(&self, at: i64) -> DnsLevel {
        self.domains
            .iter()
            .find(|domain| domain.code == DOMAIN_DNS)
            .filter(|domain| domain.from <= at)
            .map_or(DnsLevel::Off, |domain| DnsLevel::from_code(domain.level))
    }

    /// The DNS level the policy names, whenever it applies.
    #[must_use]
    pub fn dns(&self) -> Option<&DomainLevel> {
        self.domains.iter().find(|domain| domain.code == DOMAIN_DNS)
    }

    /// Whether anything is collected.
    #[must_use]
    pub fn collects(&self) -> bool {
        self.domains.iter().any(|domain| domain.level > 0)
    }
}

/// Closed hours a node reports, oldest first, at most
/// [`REPORT_HOURS_MAX`] ([`super::ClientMessage::AnalyticsReport`]).
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AnalyticsReport {
    /// The hours.
    pub hours: Vec<HourReport>,
}

/// What a node collected in one hour.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HourReport {
    /// The hour.
    pub hour: HourStamp,
    /// The policy version the node collected under.
    pub policy_version: u32,
    /// Hours lost to the buffer's bounds since the last report.
    pub dropped_hours: u16,
    /// One per domain collected.
    pub sections: Vec<Section>,
}

/// One domain's aggregates. Grows at the end; a node sends only sections
/// its coordinator's policy asked for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Section {
    /// DNS counters (tier A).
    Dns(DnsHour),
    /// Names the filter blocked (tier C).
    DnsDomains(DnsDomainsHour),
}

/// DNS counters of one hour.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DnsHour {
    /// Queries handled.
    pub queries: u32,
    /// Answered from the mesh zones.
    pub mesh: u32,
    /// Sent to an upstream resolver.
    pub forwarded: u32,
    /// Answered from the cache.
    pub cache_hits: u32,
    /// Answered with the blocked response, every source.
    pub blocked: u32,
    /// Of `blocked`, public DNS-over-HTTPS endpoints and local rules.
    pub doh_blocked: u32,
    /// Firefox canary queries.
    pub canary: u32,
    /// Forwarded queries no upstream answered.
    pub upstream_failures: u32,
    /// Requests refused by the per-client rate limit.
    pub rate_limited: u32,
    /// Blocked lookups per pinned list.
    pub lists: Vec<ListCount>,
    /// Lookups a list would have blocked that an allowed domain let
    /// through, per allowed-domain entry.
    pub overrides: Vec<OverrideCount>,
    /// Queries this node's exit forwarder answered for its users.
    pub exit_forwarded: u32,
}

/// Blocked lookups attributed to one pinned list.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListCount {
    /// The list's pinned BLAKE3 hash.
    #[serde(with = "crate::bytes")]
    pub pin: [u8; 32],
    /// Lookups blocked.
    pub blocked: u32,
}

/// Lookups one allowed-domain entry let through.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverrideCount {
    /// The entry, as the organization configured it.
    pub domain: String,
    /// Lookups.
    pub hits: u32,
}

/// Names the filter blocked in one hour, the most blocked first, at most
/// [`DOMAINS_MAX`].
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DnsDomainsHour {
    /// The names.
    pub domains: Vec<DomainCount>,
}

/// One blocked name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainCount {
    /// The name asked, lowercase, without the trailing dot.
    pub name: String,
    /// The list that blocked it.
    #[serde(with = "crate::bytes")]
    pub pin: [u8; 32],
    /// Lookups blocked.
    pub hits: u32,
}

/// Hours received up to `through` are stored (or were already); the node
/// drops them ([`super::ServerMessage::AnalyticsAck`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalyticsAck {
    /// The last hour of the acknowledged report.
    pub through: HourStamp,
}

/// Why a report is not what a node may send.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReportError {
    /// More hours than one report carries.
    #[error("a report carries at most {REPORT_HOURS_MAX} hours")]
    TooManyHours,
    /// Hours not strictly increasing.
    #[error("hours out of order")]
    OutOfOrder,
    /// A section repeated in one hour.
    #[error("a section repeats in one hour")]
    RepeatedSection,
    /// A list of a section is too long.
    #[error("too many entries in a section")]
    TooManyEntries,
    /// A domain name that is not a lowercase DNS name.
    #[error("malformed domain name")]
    MalformedName,
}

impl AnalyticsReport {
    /// Checks the bounds every report must keep.
    ///
    /// # Errors
    ///
    /// The first [`ReportError`] found.
    pub fn validate(&self) -> Result<(), ReportError> {
        if self.hours.len() > REPORT_HOURS_MAX {
            return Err(ReportError::TooManyHours);
        }
        if self.hours.windows(2).any(|pair| match pair {
            [a, b] => a.hour >= b.hour,
            _ => false,
        }) {
            return Err(ReportError::OutOfOrder);
        }
        self.hours.iter().try_for_each(HourReport::validate)
    }

    /// The last hour carried.
    #[must_use]
    pub fn through(&self) -> Option<HourStamp> {
        self.hours.last().map(|hour| hour.hour)
    }
}

impl HourReport {
    fn validate(&self) -> Result<(), ReportError> {
        let (mut dns, mut domains) = (false, false);
        for section in &self.sections {
            let seen = match section {
                Section::Dns(hour) => {
                    if hour.lists.len() > LISTS_MAX || hour.overrides.len() > OVERRIDES_MAX {
                        return Err(ReportError::TooManyEntries);
                    }
                    if !hour.overrides.iter().all(|entry| valid_name(&entry.domain)) {
                        return Err(ReportError::MalformedName);
                    }
                    &mut dns
                }
                Section::DnsDomains(hour) => {
                    if hour.domains.len() > DOMAINS_MAX {
                        return Err(ReportError::TooManyEntries);
                    }
                    if !hour.domains.iter().all(|entry| valid_name(&entry.name)) {
                        return Err(ReportError::MalformedName);
                    }
                    &mut domains
                }
            };
            if std::mem::replace(seen, true) {
                return Err(ReportError::RepeatedSection);
            }
        }
        Ok(())
    }

    /// The DNS counters, if reported.
    #[must_use]
    pub fn dns(&self) -> Option<&DnsHour> {
        self.sections.iter().find_map(|section| match section {
            Section::Dns(hour) => Some(hour),
            Section::DnsDomains(_) => None,
        })
    }

    /// The blocked names, if reported.
    #[must_use]
    pub fn dns_domains(&self) -> Option<&DnsDomainsHour> {
        self.sections.iter().find_map(|section| match section {
            Section::DnsDomains(hour) => Some(hour),
            Section::Dns(_) => None,
        })
    }
}

/// Whether `name` is a lowercase DNS name without the trailing dot.
#[must_use]
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= DOMAIN_LEN_MAX
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || byte == b'-'
                        || byte == b'_'
                })
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hour(at: u32) -> HourReport {
        HourReport {
            hour: HourStamp(at),
            policy_version: 1,
            dropped_hours: 0,
            sections: vec![Section::Dns(DnsHour::default())],
        }
    }

    #[test]
    fn reports_keep_their_bounds() {
        let ok = AnalyticsReport {
            hours: vec![hour(1), hour(2)],
        };
        assert_eq!(ok.validate(), Ok(()));
        let backwards = AnalyticsReport {
            hours: vec![hour(2), hour(2)],
        };
        assert_eq!(backwards.validate(), Err(ReportError::OutOfOrder));
        let mut twice = hour(3);
        twice.sections.push(Section::Dns(DnsHour::default()));
        assert_eq!(
            AnalyticsReport { hours: vec![twice] }.validate(),
            Err(ReportError::RepeatedSection)
        );
        let mut bad = hour(4);
        bad.sections.push(Section::DnsDomains(DnsDomainsHour {
            domains: vec![DomainCount {
                name: "Ads.Example".into(),
                pin: [0; 32],
                hits: 1,
            }],
        }));
        assert_eq!(
            AnalyticsReport { hours: vec![bad] }.validate(),
            Err(ReportError::MalformedName)
        );
    }

    #[test]
    fn unknown_levels_are_the_highest_known() {
        assert_eq!(DnsLevel::from_code(9), DnsLevel::CountsAndDomains);
        for level in [DnsLevel::Off, DnsLevel::Counts, DnsLevel::CountsAndDomains] {
            assert_eq!(DnsLevel::from_code(level.code()), level);
        }
    }

    #[test]
    fn levels_apply_from_their_time() {
        let policy = AnalyticsPolicy {
            version: 2,
            domains: vec![DomainLevel {
                code: DOMAIN_DNS,
                level: 2,
                from: 7_200,
            }],
            ..AnalyticsPolicy::default()
        };
        assert_eq!(policy.dns_at(7_199), DnsLevel::Off);
        assert_eq!(policy.dns_at(7_200), DnsLevel::CountsAndDomains);
        assert_eq!(HourStamp::of_secs(7_199), HourStamp(1));
    }
}
