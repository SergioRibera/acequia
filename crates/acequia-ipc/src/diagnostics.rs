//! The diagnostics report a person sends to their administrator or to
//! support ([`Request::Diagnostics`](crate::Request::Diagnostics)).
//!
//! What it holds is chosen field by field: versions, the platform, the
//! node's state, DNS, counters, peers by path, recent log lines and errors,
//! crash reports. It never carries keys, invite codes or links, underlay
//! endpoints or internet addresses (every address in free text becomes
//! `[address]`), DNS query names (they are never logged at `INFO`), and
//! names the person did not choose to include: without
//! [`DiagnosticsRequest::include_names`] the device's, the peers', their
//! owners' and groups' names and the organization's domain are left out of
//! the fields and become `[name]` in free text ([`Redactor`]).

use std::fmt::{self, Write as _};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::types::{
    BlocklistStatus, DnsStats, ExitServing, ExitStatus, ExitUse, NetmapInfo, PathCounts, PeerPath,
    SessionState, SystemDns, Traffic, TunnelMetrics, TunnelState,
};

pub mod crash;

/// Most peers listed by name in one report.
pub const MAX_NAMED_PEERS: usize = 500;
/// Most error and warning lines in one report.
pub const MAX_ERROR_LINES: usize = 50;

/// What to include in a [`Diagnostics`] report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsRequest {
    /// Include the names of this device, its peers, their owners and groups
    /// and the organization's domain. Without it they are left out.
    pub include_names: bool,
    /// Recent log lines to include, at most [`crate::MAX_LOG_LINES`].
    pub log_lines: u16,
}

/// A diagnostics report of the service or the phone tunnel.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Diagnostics {
    /// When it was made, in seconds since the Unix epoch.
    pub created_at: u64,
    /// What made it.
    pub build: BuildInfo,
    /// Where it runs.
    pub platform: PlatformInfo,
    /// Whether names were included.
    pub names_included: bool,
    /// The node's state.
    pub state: StateSummary,
    /// DNS.
    pub dns: DnsSummary,
    /// The tunnel's counters; `None` while it is down.
    pub metrics: Option<TunnelMetrics>,
    /// Peers.
    pub peers: PeerSummary,
    /// Recent log lines (`INFO` and above), oldest first, redacted.
    pub logs: Vec<String>,
    /// Recent warnings and errors among the kept log lines, redacted.
    pub errors: Vec<String>,
    /// The last crashes, newest first, redacted.
    pub crashes: Vec<CrashReport>,
    /// How earlier runs of the process ended, as the OS tells (Android),
    /// newest first.
    pub exits: Vec<ProcessExit>,
}

/// The program a report or a crash comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildInfo {
    /// `acequia-service`, `acequia-tunnel`, `acequia-app`.
    pub component: String,
    /// Its version.
    pub version: String,
    /// `<os>-<arch>` it was built for.
    pub target: String,
    /// Whether it is a debug build.
    pub debug: bool,
}

impl BuildInfo {
    /// The build of `component` at `version`, for the running target.
    #[must_use]
    pub fn current(component: &str, version: &str) -> Self {
        Self {
            component: component.to_owned(),
            version: version.to_owned(),
            target: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
            debug: cfg!(debug_assertions),
        }
    }
}

/// The platform the report comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformInfo {
    /// The OS (`linux`, `android`, ...).
    pub os: String,
    /// Its version, when known.
    pub os_version: Option<String>,
    /// The CPU architecture.
    pub arch: String,
    /// Further facts (model, manufacturer, CPU cores, memory, security
    /// patch level), never a name or an identifier of the device.
    pub details: Vec<Detail>,
}

impl Default for PlatformInfo {
    fn default() -> Self {
        Self {
            os: std::env::consts::OS.to_owned(),
            os_version: None,
            arch: std::env::consts::ARCH.to_owned(),
            details: Vec::new(),
        }
    }
}

/// One fact of [`PlatformInfo::details`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Detail {
    /// What.
    pub key: String,
    /// Its value.
    pub value: String,
}

impl Detail {
    /// `key: value`.
    #[must_use]
    pub fn new(key: &str, value: impl Into<String>) -> Self {
        Self {
            key: key.to_owned(),
            value: value.into(),
        }
    }
}

/// The node's state in a report.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts of the node's state"
)]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateSummary {
    /// Whether the device is registered with a network.
    pub registered: bool,
    /// This device's name (with names only).
    pub device: Option<String>,
    /// The organization's domain (with names only).
    pub domain: Option<String>,
    /// Whether the node should be connected.
    pub want_up: bool,
    /// The control session (reasons redacted).
    pub session: SessionState,
    /// The tunnel interface (reasons redacted).
    pub tunnel: TunnelState,
    /// The netmap held.
    pub netmap: Option<NetmapInfo>,
    /// Saved networks.
    pub networks: u32,
    /// Whether a network switch is under way.
    pub switching: bool,
    /// Whether the organization keeps the connection on.
    pub locked: bool,
    /// Whether the system resolver uses the stub.
    pub accept_dns: bool,
    /// Whether an operator account is set (never which).
    pub operator: bool,
    /// Exit nodes (reasons redacted).
    pub exit: ExitStatus,
    /// The last error worth showing, redacted.
    pub last_error: Option<String>,
    /// Why the last registration with an invite failed, redacted.
    pub join_error: Option<String>,
    /// Why the last registration without an invite was refused, redacted.
    pub enroll_error: Option<String>,
    /// Packet counters.
    pub traffic: Traffic,
}

/// DNS in a report: counts and backends, never upstream addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsSummary {
    /// Whether the stub listens.
    pub stub: bool,
    /// The system resolver integration (reasons redacted).
    pub system: SystemDns,
    /// Mesh names served.
    pub names: u32,
    /// Upstream resolvers known.
    pub upstreams: u32,
    /// Pinned blocklists by origin (errors redacted).
    pub blocklists: Vec<BlocklistStatus>,
    /// Stub counters.
    pub stats: DnsStats,
}

/// Peers in a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerSummary {
    /// Peers in the view.
    pub total: u32,
    /// Online.
    pub online: u32,
    /// Known through an on-demand pair.
    pub on_demand: u32,
    /// By the path packets take now.
    pub paths: PathCounts,
    /// Each peer by name, at most [`MAX_NAMED_PEERS`] (with names only).
    pub named: Vec<NamedPeer>,
}

/// One peer by name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NamedPeer {
    /// Its name.
    pub name: String,
    /// Whether it has a session with the coordinator.
    pub online: bool,
    /// Whether it is known through an on-demand pair.
    pub on_demand: bool,
    /// The path packets take now.
    pub path: PeerPath,
    /// The data plane's round trip, once measured.
    pub rtt: Option<Duration>,
}

/// A panic a process of acequia recorded before it ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrashReport {
    /// What crashed (`acequia-service`, `acequia-tunnel`, `acequia-app`).
    pub component: String,
    /// Its version.
    pub version: String,
    /// When, in seconds since the Unix epoch.
    pub time: u64,
    /// The thread that panicked, if named.
    pub thread: Option<String>,
    /// `file:line:column` of the panic.
    pub location: Option<String>,
    /// The panic message.
    pub message: String,
    /// The backtrace, cut to [`crash::MAX_BACKTRACE`] bytes.
    pub backtrace: String,
}

/// How an earlier run of a process ended, as the OS recorded it
/// (Android's `ApplicationExitInfo`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessExit {
    /// When, in seconds since the Unix epoch.
    pub time: u64,
    /// The process (`rs.sergioribera.acequia:tunnel`).
    pub process: String,
    /// Why (`crash`, `anr`, `low memory`, `user requested`, ...).
    pub reason: String,
    /// The OS's description, if any, redacted.
    pub description: Option<String>,
}

/// Removes what a report must not carry from free text: addresses,
/// secrets, links and (unless names are included) known names.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    names: Vec<String>,
}

impl Redactor {
    /// A redactor that hides `names` (compared without case) where they
    /// stand as whole words or labels; names shorter than two characters
    /// are ignored.
    #[must_use]
    pub fn hiding<I, S>(names: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut names: Vec<String> = names
            .into_iter()
            .map(|name| name.as_ref().trim().to_lowercase())
            .filter(|name| name.chars().count() >= 2)
            .collect();
        names.sort();
        names.dedup();
        Self { names }
    }

    /// `text` without addresses, secrets, links or hidden names.
    #[must_use]
    pub fn scrub(&self, text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut word = String::new();
        for c in text.chars() {
            if is_separator(c) {
                self.push_word(&mut out, &word);
                word.clear();
                out.push(c);
            } else {
                word.push(c);
            }
        }
        self.push_word(&mut out, &word);
        out
    }

    /// [`Redactor::scrub`] of an optional text.
    #[must_use]
    pub fn scrub_opt(&self, text: Option<&str>) -> Option<String> {
        text.map(|text| self.scrub(text))
    }

    fn push_word(&self, out: &mut String, word: &str) {
        if word.is_empty() {
            return;
        }
        // `key=value` fields: the key stays, the value is judged.
        if let Some((key, value)) = word.split_once('=')
            && !key.is_empty()
            && !key.contains("://")
        {
            out.push_str(key);
            out.push('=');
            self.push_word(out, value);
            return;
        }
        let (core, trailing) = split_trailing(word);
        match self.classify(core) {
            Some(replacement) => out.push_str(replacement),
            None => out.push_str(core),
        }
        out.push_str(trailing);
    }

    fn classify(&self, word: &str) -> Option<&'static str> {
        if word.is_empty() {
            return None;
        }
        let lower = word.to_lowercase();
        if lower.contains("://")
            || lower.starts_with("aq-")
            || lower.starts_with("aqt_")
            || lower.starts_with("aqs_")
            || lower.starts_with("whsec_")
            || lower.contains("#v=")
        {
            return Some("[redacted]");
        }
        if is_address(word) {
            return Some("[address]");
        }
        if word.len() >= 32 && word.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Some("[redacted]");
        }
        if self.is_name(&lower) {
            return Some("[name]");
        }
        None
    }

    fn is_name(&self, lower: &str) -> bool {
        if self.names.is_empty() {
            return false;
        }
        if self.names.iter().any(|name| name == lower) {
            return true;
        }
        // `alpha.acme.example`: any label, or the tail, being a name.
        lower.contains('.')
            && (lower
                .split('.')
                .any(|label| self.names.iter().any(|n| n == label))
                || self
                    .names
                    .iter()
                    .any(|name| lower.ends_with(&format!(".{name}"))))
    }
}

/// Characters that end a word: whitespace and quoting or list punctuation.
const fn is_separator(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\'' | '(' | ')' | ',' | ';' | '<' | '>' | '{' | '}' | '`'
        )
}

/// Punctuation that may close a word without being part of it.
fn split_trailing(word: &str) -> (&str, &str) {
    let core = word.trim_end_matches(['.', ':', '!', '?']);
    // `[::1]:53` and `fd00::` keep their colons.
    if core.is_empty() || is_address(word) {
        return (word, "");
    }
    word.split_at(core.len())
}

fn is_address(word: &str) -> bool {
    use std::net::{IpAddr, SocketAddr};
    let candidates = [
        word,
        word.trim_start_matches('[').trim_end_matches(']'),
        word.split_once('/').map_or(word, |(address, _)| address),
        word.split_once('%').map_or(word, |(address, _)| address),
    ];
    candidates.iter().any(|candidate| {
        candidate.parse::<IpAddr>().is_ok() || candidate.parse::<SocketAddr>().is_ok()
    })
}

impl SessionState {
    /// The state with its reason scrubbed.
    #[must_use]
    pub fn redacted(&self, redactor: &Redactor) -> Self {
        match self {
            Self::Disconnected { reason } => Self::Disconnected {
                reason: redactor.scrub(reason),
            },
            Self::Stopped { reason } => Self::Stopped {
                reason: redactor.scrub(reason),
            },
            Self::Idle => Self::Idle,
            Self::Connecting => Self::Connecting,
            Self::Connected => Self::Connected,
            Self::PendingApproval => Self::PendingApproval,
        }
    }
}

impl TunnelState {
    /// The state with its reason scrubbed.
    #[must_use]
    pub fn redacted(&self, redactor: &Redactor) -> Self {
        match self {
            Self::Failed { reason } => Self::Failed {
                reason: redactor.scrub(reason),
            },
            Self::Down => Self::Down,
            Self::Up { interface } => Self::Up {
                interface: interface.clone(),
            },
        }
    }
}

impl SystemDns {
    /// The integration with its reason scrubbed.
    #[must_use]
    pub fn redacted(&self, redactor: &Redactor) -> Self {
        match self {
            Self::Unavailable { reason } => Self::Unavailable {
                reason: redactor.scrub(reason),
            },
            Self::Off => Self::Off,
            Self::Configured { backend } => Self::Configured {
                backend: backend.clone(),
            },
        }
    }
}

impl ExitStatus {
    /// The status with the forwarding failure scrubbed.
    #[must_use]
    pub fn redacted(&self, redactor: &Redactor) -> Self {
        let serving = match &self.serving {
            ExitServing::Failed { reason } => ExitServing::Failed {
                reason: redactor.scrub(reason),
            },
            ExitServing::Off => ExitServing::Off,
            ExitServing::Forwarding { users, backend } => ExitServing::Forwarding {
                users: *users,
                backend: backend.clone(),
            },
        };
        Self {
            using: self.using.clone(),
            serving,
        }
    }
}

impl CrashReport {
    /// The report with its message and backtrace scrubbed.
    #[must_use]
    pub fn redacted(&self, redactor: &Redactor) -> Self {
        Self {
            message: redactor.scrub(&self.message),
            backtrace: redactor.scrub(&self.backtrace),
            location: self.location.clone(),
            thread: self.thread.clone(),
            ..self.clone()
        }
    }
}

impl Diagnostics {
    /// Whether a log line of the ring (`<secs> <LEVEL> <target>: ...`) is a
    /// warning or an error.
    #[must_use]
    pub fn is_error_line(line: &str) -> bool {
        let mut words = line.split_whitespace();
        let _time = words.next();
        matches!(words.next(), Some("WARN" | "ERROR"))
    }

    /// The report as plain text, for a file a person sends.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut text = String::new();
        // Writing to a `String` cannot fail.
        let _ = self.write_text(&mut text);
        text
    }

    fn write_text(&self, out: &mut String) -> fmt::Result {
        self.write_build(out)?;
        self.state.write_text(out)?;
        self.dns.write_text(out)?;
        writeln!(out, "\n== metrics ==")?;
        match &self.metrics {
            Some(metrics) => writeln!(out, "{metrics:#?}")?,
            None => writeln!(out, "tunnel down")?,
        }
        self.peers.write_text(out)?;
        writeln!(out, "\n== errors ({}) ==", self.errors.len())?;
        for line in &self.errors {
            writeln!(out, "{line}")?;
        }
        writeln!(out, "\n== crashes ({}) ==", self.crashes.len())?;
        for crash in &self.crashes {
            write_crash(out, crash)?;
        }
        if !self.exits.is_empty() {
            writeln!(out, "\n== process exits ==")?;
            for exit in &self.exits {
                writeln!(
                    out,
                    "{} {}: {}{}",
                    exit.time,
                    exit.process,
                    exit.reason,
                    exit.description
                        .as_deref()
                        .map(|description| format!(" ({description})"))
                        .unwrap_or_default()
                )?;
            }
        }
        writeln!(out, "\n== log ({} lines) ==", self.logs.len())?;
        for line in &self.logs {
            writeln!(out, "{line}")?;
        }
        Ok(())
    }

    fn write_build(&self, out: &mut String) -> fmt::Result {
        let build = &self.build;
        writeln!(out, "== {} ==", build.component)?;
        writeln!(out, "version: {}", build.version)?;
        writeln!(
            out,
            "build: {}{}",
            build.target,
            if build.debug { " (debug)" } else { "" }
        )?;
        writeln!(out, "created: {}", self.created_at)?;
        let platform = &self.platform;
        writeln!(
            out,
            "platform: {} {} {}",
            platform.os,
            platform.os_version.as_deref().unwrap_or("?"),
            platform.arch
        )?;
        for detail in &platform.details {
            writeln!(out, "  {}: {}", detail.key, detail.value)?;
        }
        writeln!(out, "names included: {}", yes(self.names_included))
    }
}

impl StateSummary {
    fn write_text(&self, out: &mut String) -> fmt::Result {
        writeln!(out, "\n== state ==")?;
        writeln!(out, "registered: {}", yes(self.registered))?;
        if let Some(device) = &self.device {
            writeln!(out, "device: {device}")?;
        }
        if let Some(domain) = &self.domain {
            writeln!(out, "domain: {domain}")?;
        }
        writeln!(out, "want up: {}", yes(self.want_up))?;
        writeln!(out, "session: {}", session_text(&self.session))?;
        writeln!(out, "tunnel: {}", tunnel_text(&self.tunnel))?;
        match &self.netmap {
            Some(netmap) => writeln!(
                out,
                "netmap: v{}, {} peers ({} on demand, {} online), {} rules, outbound {:?}",
                netmap.version,
                netmap.peers,
                netmap.on_demand,
                netmap.online,
                netmap.rules,
                netmap.outbound
            )?,
            None => writeln!(out, "netmap: none")?,
        }
        writeln!(out, "saved networks: {}", self.networks)?;
        writeln!(out, "switching: {}", yes(self.switching))?;
        writeln!(out, "connection locked: {}", yes(self.locked))?;
        writeln!(out, "system DNS through the stub: {}", yes(self.accept_dns))?;
        writeln!(out, "operator set: {}", yes(self.operator))?;
        writeln!(out, "exit: {}", exit_text(&self.exit))?;
        for (label, value) in [
            ("last error", &self.last_error),
            ("join error", &self.join_error),
            ("enroll error", &self.enroll_error),
        ] {
            if let Some(value) = value {
                writeln!(out, "{label}: {value}")?;
            }
        }
        let traffic = &self.traffic;
        writeln!(
            out,
            "traffic: sent {}, received {}, unroutable {}, filtered {}, rejected {}, malformed {}, held dropped {}, forwarded {}, exit refused {}",
            traffic.sent,
            traffic.received,
            traffic.unroutable,
            traffic.filtered,
            traffic.rejected,
            traffic.malformed,
            traffic.held_dropped,
            traffic.forwarded,
            traffic.exit_refused
        )
    }
}

impl DnsSummary {
    fn write_text(&self, out: &mut String) -> fmt::Result {
        writeln!(out, "\n== dns ==")?;
        writeln!(out, "stub: {}", yes(self.stub))?;
        writeln!(out, "system: {}", system_dns_text(&self.system))?;
        writeln!(
            out,
            "mesh names: {}, upstreams: {}",
            self.names, self.upstreams
        )?;
        for list in &self.blocklists {
            writeln!(
                out,
                "blocklist {}: {}, {} rules{}",
                list.origin,
                if list.loaded { "loaded" } else { "not loaded" },
                list.rules,
                list.error
                    .as_deref()
                    .map(|error| format!(" ({error})"))
                    .unwrap_or_default()
            )?;
        }
        let stats = &self.stats;
        writeln!(
            out,
            "queries {}, mesh {}, blocked {} ({} in 24 h), cache hits {}, forwarded {}, upstream failures {}",
            stats.queries,
            stats.mesh,
            stats.blocked,
            stats.blocked_last_day,
            stats.cache_hits,
            stats.forwarded,
            stats.upstream_failures
        )
    }
}

impl PeerSummary {
    fn write_text(&self, out: &mut String) -> fmt::Result {
        writeln!(out, "\n== peers ==")?;
        writeln!(
            out,
            "total {}, online {}, on demand {}, direct {}, relayed {}, no session {}",
            self.total,
            self.online,
            self.on_demand,
            self.paths.direct,
            self.paths.relayed,
            self.paths.none
        )?;
        for peer in &self.named {
            writeln!(
                out,
                "  {}: {}, {:?}{}{}",
                peer.name,
                if peer.online { "online" } else { "offline" },
                peer.path,
                peer.rtt
                    .map(|rtt| format!(", {} ms", rtt.as_millis()))
                    .unwrap_or_default(),
                if peer.on_demand { ", on demand" } else { "" }
            )?;
        }
        Ok(())
    }
}

/// Writes one crash report as text.
///
/// # Errors
///
/// Only those of `out`.
pub fn write_crash(out: &mut impl fmt::Write, crash: &CrashReport) -> fmt::Result {
    writeln!(
        out,
        "{} {} {} panicked{}{}: {}",
        crash.time,
        crash.component,
        crash.version,
        crash
            .thread
            .as_deref()
            .map(|t| format!(" in thread {t}"))
            .unwrap_or_default(),
        crash
            .location
            .as_deref()
            .map(|l| format!(" at {l}"))
            .unwrap_or_default(),
        crash.message
    )?;
    if !crash.backtrace.is_empty() {
        writeln!(out, "{}", crash.backtrace.trim_end())?;
    }
    Ok(())
}

const fn yes(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn session_text(session: &SessionState) -> String {
    match session {
        SessionState::Idle => "idle".to_owned(),
        SessionState::Connecting => "connecting".to_owned(),
        SessionState::Connected => "connected".to_owned(),
        SessionState::PendingApproval => "waiting for approval".to_owned(),
        SessionState::Disconnected { reason } => format!("reconnecting ({reason})"),
        SessionState::Stopped { reason } => format!("stopped ({reason})"),
    }
}

fn tunnel_text(tunnel: &TunnelState) -> String {
    match tunnel {
        TunnelState::Down => "down".to_owned(),
        TunnelState::Up { interface } => format!("up ({interface})"),
        TunnelState::Failed { reason } => format!("failed ({reason})"),
    }
}

fn system_dns_text(system: &SystemDns) -> String {
    match system {
        SystemDns::Off => "off".to_owned(),
        SystemDns::Configured { backend } => format!("configured ({backend})"),
        SystemDns::Unavailable { reason } => format!("unavailable ({reason})"),
    }
}

fn exit_text(exit: &ExitStatus) -> String {
    let using = match &exit.using {
        ExitUse::Direct => "direct".to_owned(),
        ExitUse::Active { .. } => "through an exit node".to_owned(),
        ExitUse::Unavailable { blocked, .. } => format!(
            "exit node unavailable, {}",
            if *blocked { "blocked" } else { "direct" }
        ),
    };
    let serving = match &exit.serving {
        ExitServing::Off => "not serving".to_owned(),
        ExitServing::Forwarding { users, backend } => {
            format!("serving {users} users ({backend})")
        }
        ExitServing::Failed { reason } => format!("serving failed ({reason})"),
    };
    format!("{using}; {serving}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_secrets_and_links_are_scrubbed() {
        let r = Redactor::default();
        let line = "1766 INFO acequia_tunnel::node: dial 203.0.113.7:7447 via [2001:db8::1]:7448 \
                    peer=10.1.0.2 fd12:3456::1 code aq-ABCD-EFGH link acequia://join?v=1&i=x \
                    https://join.example/invite#v=1 token aqt_abcdefgh aqs_abcdefgh key \
                    0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef.";
        let scrubbed = r.scrub(line);
        for leak in [
            "203.0.113.7",
            "2001:db8",
            "10.1.0.2",
            "fd12",
            "aq-ABCD",
            "acequia://",
            "join.example",
            "aqt_",
            "aqs_",
            "0123456789abcdef",
        ] {
            assert!(!scrubbed.contains(leak), "{leak} in {scrubbed}");
        }
        assert!(scrubbed.contains("acequia_tunnel::node: dial [address] via [address]"));
        assert!(scrubbed.contains("peer=[address]"));
        assert!(scrubbed.ends_with("[redacted]."), "{scrubbed}");
    }

    #[test]
    fn names_are_hidden_as_whole_words_only() {
        let r = Redactor::hiding(["alpha", "acme.example", "Devs", "x"]);
        assert_eq!(
            r.scrub("connected to alpha (alpha.acme.example) of devs; alphabet x"),
            "connected to [name] ([name]) of [name]; alphabet x"
        );
        assert_eq!(r.scrub("peer \"Alpha\": up."), "peer \"[name]\": up.");
    }
}
