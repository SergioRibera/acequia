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
/// Domain code of connectivity analytics (level 0 off, 1 on).
pub const DOMAIN_CONNECTIVITY: u16 = 2;
/// Domain code of traffic analytics ([`TrafficLevel::code`]).
pub const DOMAIN_TRAFFIC: u16 = 3;
/// Domain code of policy analytics (level 0 off, 1 on).
pub const DOMAIN_POLICY: u16 = 4;
/// Domain code of exit-node analytics (level 0 off, 1 on).
pub const DOMAIN_EXIT: u16 = 5;
/// Domain code of inventory and stability analytics (level 0 off, 1 on).
pub const DOMAIN_INVENTORY: u16 = 6;
/// Not a domain: level 1 says that figures of one or two people are shown,
/// pushed only next to a domain that is collected.
pub const SHOWS_FEW: u16 = 7;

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

/// How much of the traffic domain is collected. On the wire a policy
/// carries it as a number ([`DomainLevel::level`]).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
pub enum TrafficLevel {
    /// Nothing is collected.
    #[default]
    Off,
    /// Volumes, verdicts, served ports and the gate (tier A).
    Counts,
    /// Also bytes between the reporting device's groups and its peers'
    /// groups (tier C).
    CountsAndGroupPairs,
}

impl TrafficLevel {
    /// The wire code.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::Off => 0,
            Self::Counts => 1,
            Self::CountsAndGroupPairs => 2,
        }
    }

    /// The level of a wire code; an unknown code is the highest known.
    #[must_use]
    pub const fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Off,
            1 => Self::Counts,
            _ => Self::CountsAndGroupPairs,
        }
    }

    /// Whether counters are collected.
    #[must_use]
    pub const fn counts(self) -> bool {
        !matches!(self, Self::Off)
    }

    /// Whether group pairs are collected.
    #[must_use]
    pub const fn group_pairs(self) -> bool {
        matches!(self, Self::CountsAndGroupPairs)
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

    /// The entry of domain `code`, whenever it applies.
    #[must_use]
    pub fn domain(&self, code: u16) -> Option<&DomainLevel> {
        self.domains.iter().find(|domain| domain.code == code)
    }

    /// The level of domain `code` in force at `at` (Unix seconds); zero
    /// (off) before its `from` or when the policy does not name it.
    #[must_use]
    pub fn level_at(&self, code: u16, at: i64) -> u8 {
        self.domain(code)
            .filter(|domain| domain.from <= at)
            .map_or(0, |domain| domain.level)
    }

    /// Whether anything is collected.
    #[must_use]
    pub fn collects(&self) -> bool {
        self.domains
            .iter()
            .any(|domain| domain.level > 0 && domain.code != SHOWS_FEW)
    }

    /// Whether figures of one or two people are shown.
    #[must_use]
    pub fn shows_few(&self) -> bool {
        self.domain(SHOWS_FEW).is_some_and(|entry| entry.level > 0)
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
    /// Sessions, paths, latency, the connection lock and network switches
    /// (connectivity domain).
    Connectivity(ConnectivityHour),
    /// Volumes, inbound verdicts and the gate (traffic domain, counts).
    Traffic(TrafficHour),
    /// Ports this device served (traffic domain, counts).
    ServedPorts(ServedPortsHour),
    /// Bytes to the peers of each group (traffic domain, group pairs).
    GroupPairs(GroupPairsHour),
    /// Admissions per rule and the senders the filter dropped (policy
    /// domain).
    Policy(PolicyHour),
    /// What this exit node forwarded for its users (exit domain).
    ExitServing(ExitServingHour),
    /// The exit nodes this device used (exit domain).
    ExitUse(ExitUseHour),
    /// What the device is (inventory domain).
    Inventory(InventoryFacts),
    /// Process starts and crashes (inventory domain).
    Stability(StabilityHour),
}

/// Buckets of the round-trip histogram ([`ConnectivityHour::rtt`]): bucket
/// `i` holds samples under `0.1 ms × 2^i` (the last, everything above).
pub const RTT_BUCKETS: usize = 16;
/// Buckets of the offline-time histogram ([`ConnectivityHour::offline`]):
/// bucket `i` holds gaps under `2^i` seconds (the last, everything above).
pub const OFFLINE_BUCKETS: usize = 12;
/// Volume rows one [`TrafficHour`] carries at most.
pub const VOLUMES_MAX: usize = 32;
/// Ports one [`ServedPortsHour`] names at most.
pub const SERVED_PORTS_MAX: usize = 32;
/// Groups one [`GroupPairsHour`] names at most.
pub const GROUP_PAIRS_MAX: usize = 64;
/// Rules one [`PolicyHour`] names at most.
pub const RULE_HITS_MAX: usize = 64;
/// Dropped senders one [`PolicyHour`] names at most.
pub const DROPPED_SENDERS_MAX: usize = 16;

/// Traffic scope code: between devices of the mesh.
pub const SCOPE_MESH: u8 = 0;
/// Traffic scope code: this device's internet traffic through an exit node.
pub const SCOPE_EXIT_USE: u8 = 1;
/// Traffic scope code: internet traffic this exit node forwards for users.
pub const SCOPE_EXIT_SERVE: u8 = 2;

/// Protocol class code: anything not below.
pub const PROTOCOL_OTHER: u8 = 0;
/// Protocol class code: TCP.
pub const PROTOCOL_TCP: u8 = 1;
/// Protocol class code: UDP.
pub const PROTOCOL_UDP: u8 = 2;
/// Protocol class code: ICMP and `ICMPv6`.
pub const PROTOCOL_ICMP: u8 = 3;

/// The bucket of a round trip in [`ConnectivityHour::rtt`].
#[must_use]
pub fn rtt_bucket(rtt: std::time::Duration) -> usize {
    let tenths = rtt.as_micros() / 100;
    let mut bucket = 0;
    while bucket + 1 < RTT_BUCKETS && tenths >= (1u128 << bucket) {
        bucket += 1;
    }
    bucket
}

/// The bucket of an offline gap in [`ConnectivityHour::offline`].
#[must_use]
pub fn offline_bucket(gap: std::time::Duration) -> usize {
    let secs = gap.as_secs();
    let mut bucket = 0;
    while bucket + 1 < OFFLINE_BUCKETS && secs >= (1u64 << bucket) {
        bucket += 1;
    }
    bucket
}

/// Connectivity of one hour, as the device saw it.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ConnectivityHour {
    /// Seconds the tunnel was up.
    pub up_secs: u32,
    /// Seconds the control session was identified.
    pub session_secs: u32,
    /// Times an identified session was lost and came back.
    pub reconnects: u32,
    /// Times the session came back through another coordinator replica.
    pub replica_changes: u32,
    /// Peer-minutes over a direct path (each peer with a data-plane
    /// session counts once per minute).
    pub peer_minutes_direct: u32,
    /// Peer-minutes through a relay.
    pub peer_minutes_relayed: u32,
    /// Dials that reached a peer directly.
    pub dials_direct: u32,
    /// Dials that reached a peer through the relay.
    pub dials_relayed: u32,
    /// Dials that failed.
    pub dials_failed: u32,
    /// Smoothed round trips of data-plane sessions, one sample per peer
    /// per minute, in [`RTT_BUCKETS`] buckets.
    pub rtt: Vec<u32>,
    /// Time without an identified session, one sample per reconnect, in
    /// [`OFFLINE_BUCKETS`] buckets.
    pub offline: Vec<u32>,
    /// Seconds the organization held the connection locked on.
    pub locked_secs: u32,
    /// Of those, seconds the tunnel was down anyway.
    pub locked_down_secs: u32,
    /// Times this organization became the device's active network.
    pub switched_in: u32,
    /// Times it stopped being the active network.
    pub switched_out: u32,
}

/// Bytes and packets of one scope, protocol class and direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Volume {
    /// [`SCOPE_MESH`], [`SCOPE_EXIT_USE`] or [`SCOPE_EXIT_SERVE`].
    pub scope: u8,
    /// [`PROTOCOL_TCP`], [`PROTOCOL_UDP`], [`PROTOCOL_ICMP`] or
    /// [`PROTOCOL_OTHER`].
    pub protocol: u8,
    /// Whether received (else sent).
    pub inbound: bool,
    /// IP bytes.
    pub bytes: u64,
    /// Packets.
    pub packets: u64,
}

/// Traffic of one hour.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TrafficHour {
    /// Volumes, at most [`VOLUMES_MAX`].
    pub volumes: Vec<Volume>,
    /// Inbound packets a rule admitted.
    pub admitted_rule: u64,
    /// Inbound replies to flows the device opened.
    pub admitted_reply: u64,
    /// Inbound replies from the internet through the exit node.
    pub admitted_exit: u64,
    /// Inbound packets no rule admitted.
    pub dropped_no_rule: u64,
    /// Inbound packets with addresses that are not their sender's.
    pub dropped_rejected: u64,
    /// Packets that could not be parsed.
    pub dropped_malformed: u64,
    /// Outbound packets to nobody.
    pub dropped_unroutable: u64,
    /// Exit traffic refused (destination not public, flow cap).
    pub dropped_exit_refused: u64,
    /// Outbound packets the gate dropped.
    pub dropped_gate: u64,
    /// Most bytes the gate held at once (sampled).
    pub gate_peak_bytes: u64,
}

/// One port this device served.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServedPort {
    /// [`PROTOCOL_TCP`] or [`PROTOCOL_UDP`].
    pub protocol: u8,
    /// The port; zero for every port neither below 1024 nor named by one
    /// of the organization's rules.
    pub port: u16,
    /// Flows admitted (TCP connections, UDP datagrams).
    pub flows: u32,
}

/// Ports served in one hour, the most used first.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ServedPortsHour {
    /// At most [`SERVED_PORTS_MAX`].
    pub ports: Vec<ServedPort>,
}

/// Traffic to the peers of one group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupTraffic {
    /// The peers' group.
    pub group: crate::GroupId,
    /// Bytes sent to its devices.
    pub bytes: u64,
    /// Flows opened to its devices (TCP connections, UDP datagrams).
    pub flows: u32,
}

/// Traffic to peers by their groups in one hour.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct GroupPairsHour {
    /// At most [`GROUP_PAIRS_MAX`].
    pub groups: Vec<GroupTraffic>,
}

/// First packets one rule admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleHit {
    /// The rule.
    pub rule: crate::RuleId,
    /// Flows admitted.
    pub flows: u32,
}

/// First packets the filter dropped from one sender. The coordinator
/// explains the pair in memory and keeps only the reason and the rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DroppedSender {
    /// Who sent them.
    pub device: crate::DeviceId,
    /// [`PROTOCOL_TCP`], [`PROTOCOL_UDP`], [`PROTOCOL_ICMP`] or
    /// [`PROTOCOL_OTHER`].
    pub protocol: u8,
    /// The destination port of the last one (TCP and UDP).
    pub port: u16,
    /// Packets dropped.
    pub packets: u32,
}

/// Policy of one hour.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct PolicyHour {
    /// Admissions per rule, at most [`RULE_HITS_MAX`].
    pub hits: Vec<RuleHit>,
    /// Admissions no tag named.
    pub untagged: u32,
    /// The senders dropped most, at most [`DROPPED_SENDERS_MAX`].
    pub dropped: Vec<DroppedSender>,
}

/// Exit nodes one [`ExitUseHour`] names at most.
pub const EXITS_USED_MAX: usize = 8;
/// Characters of [`InventoryFacts::arch`].
pub const ARCH_LEN_MAX: usize = 16;
/// Characters of [`InventoryFacts::client_version`].
pub const VERSION_LEN_MAX: usize = 32;
/// Components one [`StabilityHour`] names at most.
pub const COMPONENTS_MAX: usize = 4;

/// What an exit node forwarded for its users in one hour. Only totals: no
/// user, destination or flow is named.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExitServingHour {
    /// Seconds the device served as an exit node.
    pub serving_secs: u32,
    /// The most users holding flows through it at once (sampled).
    pub users_peak: u32,
    /// Bytes forwarded from users to the internet.
    pub bytes_out: u64,
    /// Bytes forwarded from the internet back to users.
    pub bytes_in: u64,
    /// Packets forwarded, both ways.
    pub packets: u64,
    /// Packets refused (destination not public, flow caps).
    pub refused: u64,
}

/// One exit node a device used in one hour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitUsed {
    /// The exit node.
    pub exit: crate::DeviceId,
    /// Seconds it carried this device's internet traffic.
    pub secs: u32,
    /// Bytes sent through it.
    pub bytes_out: u64,
    /// Bytes received through it.
    pub bytes_in: u64,
}

/// The exit nodes a device used in one hour.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ExitUseHour {
    /// At most [`EXITS_USED_MAX`], the longest used first.
    pub exits: Vec<ExitUsed>,
    /// Seconds the kill switch held internet traffic while the chosen exit
    /// node was away.
    pub held_secs: u32,
    /// Times the chosen exit node went away and traffic went direct.
    pub fallbacks: u32,
}

/// Operating system family code: anything not below.
pub const OS_OTHER: u8 = 0;
/// Operating system family code: Linux.
pub const OS_LINUX: u8 = 1;
/// Operating system family code: macOS.
pub const OS_MACOS: u8 = 2;
/// Operating system family code: Windows.
pub const OS_WINDOWS: u8 = 3;
/// Operating system family code: Android.
pub const OS_ANDROID: u8 = 4;
/// Operating system family code: iOS.
pub const OS_IOS: u8 = 5;

/// Form factor code: a desktop or laptop.
pub const FORM_DESKTOP: u8 = 0;
/// Form factor code: a phone or tablet.
pub const FORM_PHONE: u8 = 1;
/// Form factor code: a server (the headless node product).
pub const FORM_SERVER: u8 = 2;

/// Product code: the client (app and service).
pub const PRODUCT_CLIENT: u8 = 0;
/// Product code: the headless node.
pub const PRODUCT_NODE: u8 = 1;
/// Product code: the phone app.
pub const PRODUCT_MOBILE: u8 = 2;

/// What a device is (ENR-5): coarse facts only, no model, name, serial or
/// hardware identifier.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct InventoryFacts {
    /// [`OS_LINUX`], [`OS_MACOS`], … or [`OS_OTHER`].
    pub os: u8,
    /// The operating system's major version, zero when unknown.
    pub os_major: u16,
    /// [`FORM_DESKTOP`], [`FORM_PHONE`] or [`FORM_SERVER`].
    pub form: u8,
    /// The CPU architecture (`x86_64`, `aarch64`), at most
    /// [`ARCH_LEN_MAX`] characters.
    pub arch: String,
    /// The client's version, at most [`VERSION_LEN_MAX`] characters.
    pub client_version: String,
    /// [`PRODUCT_CLIENT`], [`PRODUCT_NODE`] or [`PRODUCT_MOBILE`].
    pub product: u8,
}

/// Component code: the desktop client service or the headless node.
pub const COMPONENT_SERVICE: u8 = 0;
/// Component code: the phone tunnel.
pub const COMPONENT_TUNNEL: u8 = 1;
/// Component code: the app.
pub const COMPONENT_APP: u8 = 2;

/// Crashes of one component.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComponentCrashes {
    /// [`COMPONENT_SERVICE`], [`COMPONENT_TUNNEL`] or [`COMPONENT_APP`].
    pub component: u8,
    /// Crashes.
    pub crashes: u32,
}

/// Process starts and crashes in one hour (STB-1).
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StabilityHour {
    /// The client's version, as in [`InventoryFacts::client_version`].
    pub client_version: String,
    /// Times the reporting process started.
    pub starts: u32,
    /// Crashes per component, at most [`COMPONENTS_MAX`].
    pub crashes: Vec<ComponentCrashes>,
}

/// Tags one [`RuleTags`] carries at most.
pub const RULE_TAGS_MAX: usize = 8_192;

/// The access rule each inbound rule of the node came from
/// ([`super::ServerMessage::RuleTags`]): those of the netmap and of its
/// on-demand pairs. Sent while the organization collects policy
/// analytics, after each change of them.
#[derive(Clone, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct RuleTags {
    /// The tags; an inbound rule several rules grant appears once per
    /// rule, and admissions count for the first.
    pub tags: Vec<RuleTag>,
}

/// One inbound rule and the access rule it came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleTag {
    /// The access rule.
    pub rule: crate::RuleId,
    /// The inbound rule.
    pub inbound: crate::InboundRule,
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
        let mut seen = [false; 9];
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
                Section::Connectivity(hour) => {
                    if hour.rtt.len() > RTT_BUCKETS || hour.offline.len() > OFFLINE_BUCKETS {
                        return Err(ReportError::TooManyEntries);
                    }
                    &mut seen[0]
                }
                Section::Traffic(hour) => {
                    if hour.volumes.len() > VOLUMES_MAX {
                        return Err(ReportError::TooManyEntries);
                    }
                    &mut seen[1]
                }
                Section::ServedPorts(hour) => {
                    if hour.ports.len() > SERVED_PORTS_MAX {
                        return Err(ReportError::TooManyEntries);
                    }
                    &mut seen[2]
                }
                Section::GroupPairs(hour) => {
                    if hour.groups.len() > GROUP_PAIRS_MAX {
                        return Err(ReportError::TooManyEntries);
                    }
                    &mut seen[3]
                }
                Section::Policy(hour) => {
                    if hour.hits.len() > RULE_HITS_MAX || hour.dropped.len() > DROPPED_SENDERS_MAX {
                        return Err(ReportError::TooManyEntries);
                    }
                    &mut seen[4]
                }
                Section::ExitServing(_) => &mut seen[5],
                Section::ExitUse(hour) => {
                    if hour.exits.len() > EXITS_USED_MAX {
                        return Err(ReportError::TooManyEntries);
                    }
                    &mut seen[6]
                }
                Section::Inventory(facts) => {
                    if facts.arch.chars().count() > ARCH_LEN_MAX
                        || facts.client_version.chars().count() > VERSION_LEN_MAX
                        || !facts.arch.chars().all(token_char)
                        || !facts.client_version.chars().all(token_char)
                    {
                        return Err(ReportError::MalformedName);
                    }
                    &mut seen[7]
                }
                Section::Stability(hour) => {
                    if hour.crashes.len() > COMPONENTS_MAX {
                        return Err(ReportError::TooManyEntries);
                    }
                    if hour.client_version.chars().count() > VERSION_LEN_MAX
                        || !hour.client_version.chars().all(token_char)
                    {
                        return Err(ReportError::MalformedName);
                    }
                    &mut seen[8]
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
            _ => None,
        })
    }

    /// The blocked names, if reported.
    #[must_use]
    pub fn dns_domains(&self) -> Option<&DnsDomainsHour> {
        self.sections.iter().find_map(|section| match section {
            Section::DnsDomains(hour) => Some(hour),
            _ => None,
        })
    }

    /// The connectivity section, if reported.
    #[must_use]
    pub fn connectivity(&self) -> Option<&ConnectivityHour> {
        self.sections.iter().find_map(|section| match section {
            Section::Connectivity(hour) => Some(hour),
            _ => None,
        })
    }

    /// The traffic section, if reported.
    #[must_use]
    pub fn traffic(&self) -> Option<&TrafficHour> {
        self.sections.iter().find_map(|section| match section {
            Section::Traffic(hour) => Some(hour),
            _ => None,
        })
    }

    /// The served ports, if reported.
    #[must_use]
    pub fn served_ports(&self) -> Option<&ServedPortsHour> {
        self.sections.iter().find_map(|section| match section {
            Section::ServedPorts(hour) => Some(hour),
            _ => None,
        })
    }

    /// The group pairs, if reported.
    #[must_use]
    pub fn group_pairs(&self) -> Option<&GroupPairsHour> {
        self.sections.iter().find_map(|section| match section {
            Section::GroupPairs(hour) => Some(hour),
            _ => None,
        })
    }

    /// The policy section, if reported.
    #[must_use]
    pub fn policy(&self) -> Option<&PolicyHour> {
        self.sections.iter().find_map(|section| match section {
            Section::Policy(hour) => Some(hour),
            _ => None,
        })
    }

    /// What this exit node forwarded, if reported.
    #[must_use]
    pub fn exit_serving(&self) -> Option<&ExitServingHour> {
        self.sections.iter().find_map(|section| match section {
            Section::ExitServing(hour) => Some(hour),
            _ => None,
        })
    }

    /// The exit nodes used, if reported.
    #[must_use]
    pub fn exit_use(&self) -> Option<&ExitUseHour> {
        self.sections.iter().find_map(|section| match section {
            Section::ExitUse(hour) => Some(hour),
            _ => None,
        })
    }

    /// The device's facts, if reported.
    #[must_use]
    pub fn inventory(&self) -> Option<&InventoryFacts> {
        self.sections.iter().find_map(|section| match section {
            Section::Inventory(facts) => Some(facts),
            _ => None,
        })
    }

    /// Starts and crashes, if reported.
    #[must_use]
    pub fn stability(&self) -> Option<&StabilityHour> {
        self.sections.iter().find_map(|section| match section {
            Section::Stability(hour) => Some(hour),
            _ => None,
        })
    }
}

/// Whether `c` may appear in an architecture or version reported: ASCII
/// letters, digits, `.`, `-`, `_` and `+`.
const fn token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | '+')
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
