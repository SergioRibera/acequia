//! Plain-text output of the commands.

use std::fmt::Write as _;

use acequia_core::OutboundMode;
use acequia_core::control::Reauthentication;
use acequia_ipc::{
    DnsStatus, ExitNodeInfo, ExitServing, ExitUse, LoginState, PeerInfo, PeerPath, Pong,
    SessionState, Status, SystemDns, TunnelMetrics, TunnelState,
};

/// `dns history` output: one line per name, last blocked first.
#[must_use]
pub fn dns_history_table(page: &acequia_ipc::dns_history::DnsHistoryPage, now: u64) -> String {
    use acequia_ipc::dns_history::DnsBlockSource;

    let mut out = String::new();
    if !page.recording {
        out.push_str("not recording blocked names (`acequia dns history --record true`)\n");
        return out;
    }
    if page.names.is_empty() {
        out.push_str("nothing blocked yet\n");
        return out;
    }
    let width = page
        .names
        .iter()
        .map(|name| name.name.len())
        .max()
        .unwrap_or(0);
    for name in &page.names {
        let by = match &name.blocked_by {
            DnsBlockSource::List { origin } => origin.as_str(),
            DnsBlockSource::Local => "local rule",
        };
        let times = if name.count == 1 {
            "1 time".to_owned()
        } else {
            format!("{} times", name.count)
        };
        let _ = writeln!(
            out,
            "{:<width$}  {:>9}  {:>10}  {by}",
            name.name,
            ago(now.saturating_sub(name.last_at)),
            times,
        );
    }
    if page.total as usize > page.names.len() {
        let _ = writeln!(out, "({} of {} names)", page.names.len(), page.total);
    }
    out
}

/// "3 min ago", from seconds.
fn ago(secs: u64) -> String {
    match secs {
        0..=59 => "just now".to_owned(),
        60..=3_599 => format!("{} min ago", secs / 60),
        3_600..=86_399 => format!("{} h ago", secs / 3_600),
        _ => format!("{} d ago", secs / 86_400),
    }
}

/// `status --metrics` output after the status.
#[must_use]
pub fn metrics_report(metrics: Option<&TunnelMetrics>) -> String {
    let Some(m) = metrics else {
        return "metrics:     the tunnel is down\n".to_owned();
    };
    let d = &m.drops;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "traffic:     sent {} packets ({} bytes), received {} packets ({} bytes)",
        m.packets_sent, m.bytes_sent, m.packets_received, m.bytes_received
    );
    let _ = writeln!(
        out,
        "offloads:    {} super-packets split, {} forwarded for exit users, {} DNS queries in the tunnel",
        m.segmented, m.forwarded, m.local_dns
    );
    let _ = writeln!(
        out,
        "drops:       unroutable {}, malformed {}, rejected {}, filtered {}, device {}, held {}, exit {}, dns {}",
        d.unroutable,
        d.malformed,
        d.rejected,
        d.filtered,
        d.write_errors,
        d.held,
        d.exit_refused,
        d.local_dns
    );
    let _ = writeln!(
        out,
        "data plane:  unknown sender {}, not allowed {}, waiting {}, send {}",
        d.unknown_sender, d.not_allowed, d.pending, d.send
    );
    let _ = writeln!(
        out,
        "held:        {} bytes waiting for peers; {} tracked flows",
        m.gate_held_bytes, m.conntrack_flows
    );
    let _ = writeln!(
        out,
        "dials:       direct {}, relayed {}, failed {}",
        m.dials.direct, m.dials.relayed, m.dials.failed
    );
    let _ = writeln!(
        out,
        "paths:       direct {}, relayed {}, none {}",
        m.paths.direct, m.paths.relayed, m.paths.none
    );
    out
}

/// A switch's step, as `status` words it.
fn switch_step(step: acequia_ipc::SwitchStep) -> String {
    match step {
        acequia_ipc::SwitchStep::Leaving => "leaving the previous network".to_owned(),
        acequia_ipc::SwitchStep::Verifying => "checking the held netmap".to_owned(),
        acequia_ipc::SwitchStep::Applying => "connecting".to_owned(),
        acequia_ipc::SwitchStep::Up => "up".to_owned(),
        acequia_ipc::SwitchStep::Unreachable { next_attempt } => {
            format!("no answer from the coordinator, next try in {next_attempt} s")
        }
    }
}

/// The `status` line about proving again whose device this is.
pub(super) fn reauthentication(state: Reauthentication, now: i64) -> String {
    let how = if state.sign_in {
        "`acequia sign-in` renews it"
    } else {
        "an administrator renews it"
    };
    match state.due {
        _ if state.expired => format!("access:      expired; {how}\n"),
        Some(due) => {
            let days = due.saturating_sub(now).max(0) / 86_400;
            format!("access:      expires in {days} days; {how}\n")
        }
        None => String::new(),
    }
}

/// `status` output.
#[must_use]
pub fn status_report(status: &Status) -> String {
    let mut out = String::new();
    match &status.login {
        LoginState::LoggedOut => out.push_str("device:      not logged in\n"),
        LoginState::Registering => out.push_str("device:      registering\n"),
        LoginState::LoggedIn(device) => {
            let _ = writeln!(out, "device:      {}.{}", device.name, device.domain);
            let _ = writeln!(out, "id:          {}", device.id);
            let ipv4 = device
                .ipv4
                .map_or_else(|| "-".to_owned(), |v4| v4.to_string());
            let _ = writeln!(out, "addresses:   {} {ipv4}", device.ipv6);
            let _ = writeln!(out, "coordinator: {}", device.coordinator);
        }
    }
    let state = if status.want_up { "up" } else { "down" };
    let _ = writeln!(out, "state:       {state}");
    if let Some(switch) = &status.switch {
        let _ = writeln!(out, "switching:   {}", switch_step(switch.step));
    }
    let session = session_text(&status.session);
    let _ = writeln!(out, "session:     {session}");
    let tunnel = match &status.tunnel {
        TunnelState::Down => "down".to_owned(),
        TunnelState::Up { interface } => format!("up on {interface}"),
        TunnelState::Failed { reason } => format!("failed ({reason})"),
    };
    let _ = writeln!(out, "tunnel:      {tunnel}");
    if let Some(netmap) = &status.netmap {
        let _ = writeln!(
            out,
            "netmap:      version {}, {} peers ({} online, {} on demand), {} rules",
            netmap.version, netmap.peers, netmap.online, netmap.on_demand, netmap.rules
        );
        let outbound = match netmap.outbound {
            OutboundMode::Ahead => "ahead (the netmap holds every peer)",
            OutboundMode::Lazy => "lazy (peers looked up on demand)",
        };
        let _ = writeln!(out, "outbound:    {outbound}");
    }
    let t = &status.traffic;
    let _ = writeln!(
        out,
        "traffic:     {} sent, {} received, {} filtered, {} unroutable",
        t.sent, t.received, t.filtered, t.unroutable
    );
    let accept = if status.preferences.accept_dns {
        "yes"
    } else {
        "no"
    };
    let _ = writeln!(out, "accept dns:  {accept}");
    match &status.exit.using {
        ExitUse::Direct => {}
        ExitUse::Active { exit } => {
            let _ = writeln!(
                out,
                "exit node:   {exit} (internet traffic goes through it)"
            );
        }
        ExitUse::Unavailable {
            exit,
            blocked: true,
        } => {
            let _ = writeln!(
                out,
                "exit node:   {exit} unavailable; internet traffic blocked until it is back"
            );
        }
        ExitUse::Unavailable {
            exit,
            blocked: false,
        } => {
            let _ = writeln!(
                out,
                "exit node:   {exit} unavailable; internet traffic goes directly"
            );
        }
    }
    match &status.exit.serving {
        ExitServing::Off => {}
        ExitServing::Forwarding { users, backend } => {
            let _ = writeln!(
                out,
                "exit node for: {users} devices ({backend}; {} packets forwarded, {} refused)",
                t.forwarded, t.exit_refused
            );
        }
        ExitServing::Failed { reason } => {
            let _ = writeln!(out, "exit node for: failed ({reason})");
        }
    }
    let operator = status.operator.as_deref().unwrap_or("-");
    let _ = writeln!(out, "operator:    {operator}");
    if let Some(error) = &status.last_error {
        let _ = writeln!(out, "last error:  {error}");
    }
    out
}

/// The control session as `status` words it.
fn session_text(session: &SessionState) -> String {
    match session {
        SessionState::Idle => "idle".to_owned(),
        SessionState::Connecting => "connecting".to_owned(),
        SessionState::Connected => "connected".to_owned(),
        SessionState::PendingApproval => {
            "waiting for approval (an admin of the network approves this device)".to_owned()
        }
        SessionState::Disconnected { reason } => format!("reconnecting ({reason})"),
        SessionState::Stopped { reason } => format!("stopped ({reason})"),
    }
}

/// `exit list` output: one line per exit node the device may use.
#[must_use]
pub fn exit_nodes_table(exits: &[ExitNodeInfo]) -> String {
    if exits.is_empty() {
        return "no exit nodes: no rule lets this device use one\n".to_owned();
    }
    let width = exits
        .iter()
        .map(|exit| exit.name.as_str().len())
        .max()
        .unwrap_or(0)
        .max(4);
    let mut out = format!("{:<width$}  STATE\n", "NAME");
    for exit in exits {
        let state = match (exit.online, exit.selected) {
            (true, true) => "online, in use",
            (false, true) => "offline, selected",
            (true, false) => "online",
            (false, false) => "offline",
        };
        let _ = writeln!(out, "{:<width$}  {state}", exit.name.as_str());
    }
    out
}

/// `peers` output: one line per peer.
#[must_use]
pub fn peers_table(peers: &[PeerInfo]) -> String {
    if peers.is_empty() {
        return "no peers\n".to_owned();
    }
    let name_width = peers
        .iter()
        .map(|peer| peer.fqdn.as_deref().unwrap_or(peer.name.as_str()).len())
        .max()
        .unwrap_or(0)
        .max(4);
    let mut out = format!(
        "{:<name_width$}  {:<15}  {:<39}  STATE\n",
        "NAME", "IPV4", "IPV6"
    );
    for peer in peers {
        let name = peer.fqdn.as_deref().unwrap_or(peer.name.as_str());
        let ipv4 = peer
            .ipv4
            .map_or_else(|| "-".to_owned(), |v4| v4.to_string());
        let mut state = match (peer.online, peer.on_demand) {
            (true, false) => "online",
            (false, false) => "offline",
            (true, true) => "online, on demand",
            (false, true) => "offline, on demand",
        }
        .to_owned();
        if peer.path != PeerPath::None {
            state.push_str(", ");
            state.push_str(path_word(peer.path));
            if let Some(rtt) = peer.rtt {
                let _ = write!(state, " {:.1} ms", rtt.as_secs_f64() * 1_000.0);
            }
        }
        let _ = writeln!(
            out,
            "{name:<name_width$}  {ipv4:<15}  {:<39}  {state}",
            peer.ipv6.to_string()
        );
    }
    out
}

/// How a path reads in the command line's output.
const fn path_word(path: PeerPath) -> &'static str {
    match path {
        PeerPath::None => "no session",
        PeerPath::Direct => "direct",
        PeerPath::Relayed => "relayed",
    }
}

/// `ping` output: the round trip, or that no answer came.
#[must_use]
pub(super) fn pong_line(name: &str, pong: &Pong) -> String {
    match pong.rtt {
        Some(rtt) => format!(
            "{name}: answered in {:.1} ms, {}\n",
            rtt.as_secs_f64() * 1_000.0,
            path_word(pong.path)
        ),
        None => format!(
            "{name}: no answer within {} s\n",
            acequia_ipc::PING_WAIT.as_secs()
        ),
    }
}

/// `dns status` output.
#[must_use]
pub fn dns_status(dns: &DnsStatus) -> String {
    let mut out = String::new();
    let stub = dns
        .stub
        .map_or_else(|| "not running (tunnel down)".to_owned(), |s| s.to_string());
    let _ = writeln!(out, "stub:        {stub}");
    let system = match &dns.system {
        SystemDns::Off => "not configured".to_owned(),
        SystemDns::Configured { backend } => format!("configured ({backend})"),
        SystemDns::Unavailable { reason } => format!("unavailable ({reason})"),
    };
    let _ = writeln!(out, "system:      {system}");
    if let Some(domain) = &dns.domain {
        let _ = writeln!(out, "domain:      {domain}");
    }
    let _ = writeln!(out, "mesh names:  {}", dns.names);
    let upstreams = if dns.upstreams.is_empty() {
        "-".to_owned()
    } else {
        dns.upstreams
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let _ = writeln!(out, "upstreams:   {upstreams}");
    for list in &dns.blocklists {
        let state = match (&list.error, list.loaded) {
            (_, true) => format!("{} rules", list.rules),
            (Some(error), false) => format!("not loaded ({error})"),
            (None, false) => "loading".to_owned(),
        };
        let _ = writeln!(out, "blocklist:   {} {state}", list.origin);
    }
    let s = &dns.stats;
    let _ = writeln!(
        out,
        "queries:     {} ({} mesh, {} blocked, {} cached, {} forwarded, {} failed upstream)",
        s.queries, s.mesh, s.blocked, s.cache_hits, s.forwarded, s.upstream_failures
    );
    out
}

#[cfg(test)]
mod tests {
    use acequia_core::{DeviceId, DeviceName, LocalId, OrgId};
    use acequia_ipc::{NetmapInfo, Preferences, Traffic};

    use super::*;

    fn peer(name: &str, online: bool) -> PeerInfo {
        PeerInfo {
            id: DeviceId::new(OrgId::from([1; 32]), LocalId::from([2; 16])),
            name: DeviceName::try_from(name).unwrap(),
            fqdn: Some(format!("{name}.acme.example")),
            ipv6: "fd00::1".parse().unwrap(),
            ipv4: Some("100.64.0.7".parse().unwrap()),
            online,
            on_demand: false,
            owner: None,
            groups: Vec::new(),
            path: PeerPath::None,
            rtt: None,
        }
    }

    #[test]
    fn peers_are_one_line_each() {
        let table = peers_table(&[peer("db", true), peer("laptop", false)]);
        let lines: Vec<&str> = table.lines().collect();
        assert_eq!(lines.len(), 3);
        assert!(lines[1].starts_with("db.acme.example "));
        assert!(lines[1].contains("100.64.0.7") && lines[1].ends_with("online"));
        assert!(lines[2].ends_with("offline"));
        assert_eq!(peers_table(&[]), "no peers\n");
        let looked_up = PeerInfo {
            on_demand: true,
            ..peer("web", true)
        };
        assert!(peers_table(&[looked_up]).contains("online, on demand"));
        let relayed = PeerInfo {
            path: PeerPath::Relayed,
            rtt: Some(std::time::Duration::from_micros(2_500)),
            ..peer("web", true)
        };
        assert!(peers_table(&[relayed]).contains("online, relayed 2.5 ms"));
    }

    #[test]
    fn pings_read_as_a_round_trip_or_no_answer() {
        let answered = Pong {
            rtt: Some(std::time::Duration::from_micros(1_200)),
            path: PeerPath::Direct,
        };
        assert_eq!(
            pong_line("db.acme.example", &answered),
            "db.acme.example: answered in 1.2 ms, direct\n"
        );
        let silent = Pong {
            rtt: None,
            path: PeerPath::None,
        };
        assert_eq!(pong_line("db", &silent), "db: no answer within 3 s\n");
    }

    #[test]
    fn status_shows_the_essentials() {
        let status = Status {
            version: "0.1.0".to_owned(),
            login: LoginState::LoggedOut,
            want_up: false,
            session: SessionState::Idle,
            tunnel: TunnelState::Down,
            netmap: Some(NetmapInfo {
                version: 4,
                peers: 2,
                on_demand: 1,
                online: 1,
                rules: 3,
                outbound: OutboundMode::Lazy,
            }),
            traffic: Traffic::default(),
            preferences: Preferences {
                accept_dns: true,
                exit_node: None,
            },
            operator: Some("alice".to_owned()),
            last_error: Some("boom".to_owned()),
            join_error: None,
            enroll_error: None,
            exit: acequia_ipc::ExitStatus::default(),
            network: None,
            switch: None,
            locked: false,
        };
        let report = status_report(&status);
        assert!(report.contains("not logged in"));
        assert!(report.contains("version 4, 2 peers (1 online, 1 on demand), 3 rules"));
        assert!(report.contains("outbound:    lazy"));
        assert!(report.contains("operator:    alice"));
        assert!(report.contains("last error:  boom"));
    }
}
