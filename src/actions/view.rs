//! What the actions show, as JSON: names instead of ids, and no secret.

use serde_json::{Value, json};

use crate::backend::{
    AdminRoles, Ago, BlockedBy, BlockedDomain, Connection, DeviceKind, Effect, Enrollment, Peer,
    PeerPath, PortRange, PostureCheck, Protocol, Role, Rule, Schedule, Selector, Status, Target,
};

pub(super) const DAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

pub(super) const fn role(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::NetworkAdmin => "network-admin",
        Role::PeopleAdmin => "people-admin",
        Role::Auditor => "auditor",
    }
}

fn roles(roles: AdminRoles) -> Vec<&'static str> {
    [
        (roles.owner, Role::Owner),
        (roles.network, Role::NetworkAdmin),
        (roles.people, Role::PeopleAdmin),
        (roles.auditor, Role::Auditor),
    ]
    .into_iter()
    .filter(|(held, _)| *held)
    .map(|(_, held)| role(held))
    .collect()
}

pub(super) const fn kind(kind: DeviceKind) -> &'static str {
    match kind {
        DeviceKind::Laptop => "computer",
        DeviceKind::Server => "server",
        DeviceKind::Phone => "phone",
    }
}

pub(super) const fn check(check: PostureCheck) -> &'static str {
    match check {
        PostureCheck::OsCurrent => "system-up-to-date",
        PostureCheck::DiskEncrypted => "disk-encrypted",
        PostureCheck::ScreenLock => "screen-lock",
        PostureCheck::Firewall => "firewall",
        PostureCheck::ClientVersion => "acequia-version",
    }
}

pub(super) fn seconds(ago: Option<Ago>) -> Value {
    json!(ago.map(|ago| ago.0))
}

pub(super) const fn path_word(path: &PeerPath) -> &'static str {
    match path {
        PeerPath::Direct { .. } => "direct",
        PeerPath::Relay { .. } => "relayed",
        PeerPath::Online => "online",
        PeerPath::Connecting => "connecting",
        PeerPath::Offline { .. } => "offline",
        PeerPath::Blocked => "blocked",
        PeerPath::Unknown => "unknown",
    }
}

/// A line that says how a device is reached: "nas (Direct, 3 ms)".
pub(super) fn with_path(name: &str, path: &PeerPath) -> String {
    let parts = crate::ui::kit::path_parts(path);
    if parts.is_empty() {
        name.to_owned()
    } else {
        format!("{name} ({})", parts.join(", "))
    }
}

const fn latency(path: &PeerPath) -> Option<u32> {
    match path {
        PeerPath::Direct { latency_ms } | PeerPath::Relay { latency_ms, .. } => *latency_ms,
        PeerPath::Online
        | PeerPath::Connecting
        | PeerPath::Offline { .. }
        | PeerPath::Blocked
        | PeerPath::Unknown => None,
    }
}

pub(super) fn peer(peer: &Peer) -> Value {
    json!({
        "name": peer.name,
        "owner": peer.owner,
        "kind": kind(peer.kind),
        "groups": peer.groups,
        "this_device": peer.this_device,
        "state": path_word(&peer.path),
        "latency_ms": latency(&peer.path),
    })
}

const fn connection(connection: &Connection) -> &'static str {
    match connection {
        Connection::Connected => "connected",
        Connection::Connecting { .. } => "connecting",
        Connection::Degraded => "coordinator-unreachable",
        Connection::Disconnected => "disconnected",
        Connection::ServiceDown { .. } => "service-down",
        Connection::SessionEnded(_) => "session-ended",
    }
}

pub(super) fn status(status: &Status) -> Value {
    let registration = match &status.enrollment {
        Enrollment::None => "none",
        Enrollment::Pending { .. } => "waiting-for-approval",
        Enrollment::Enrolled => "registered",
        Enrollment::ServiceMissing => "service-missing",
    };
    json!({
        "connection": connection(&status.connection),
        "registration": registration,
        "network": status.org,
        "device": status.device,
        "address": status.ipv6,
        "exit_node": status.exit_node.as_ref().map(|exit| &exit.name),
        "internet_blocked": status.internet_blocked,
        "dns_filter": status.dns_active,
        "dns_blocked_last_day": status.dns_blocked_day,
        "connection_locked": status.locked,
        "dns_filter_locked": status.dns_filter_locked,
        "suspended": status.suspended,
        "roles": status.admin.map(roles).unwrap_or_default(),
        "pending_approvals": status.pending_approvals,
        "problem": status.registration_problem,
        "version": status.version,
    })
}

pub(super) fn blocked(name: &BlockedDomain) -> Value {
    let by = match &name.blocked_by {
        BlockedBy::List(list) => list.as_str(),
        BlockedBy::Local => "this device",
    };
    json!({
        "name": name.domain,
        "blocked_by": by,
        "reason": name.reason,
        "can_ask": name.asks,
        "until": name.until.map(crate::backend::iso),
        "seconds_ago": name.when.0,
        "times": name.count,
    })
}

pub(super) const fn effect(effect: Effect) -> &'static str {
    match effect {
        Effect::Allow => "allow",
        Effect::Block => "block",
    }
}

/// A target as the arguments of the actions name it.
pub(super) fn target(target: &Target) -> String {
    match target {
        Target::Org { .. } => "everyone".to_owned(),
        Target::OwnDevices => "own-devices".to_owned(),
        Target::Group { name, .. } => format!("group:{name}"),
        Target::User { name, .. } => format!("person:{name}"),
        Target::Device { name, .. } => format!("device:{name}"),
        Target::Internet { name, .. } => format!("internet:{name}"),
        Target::Shared { name, partner, .. } => format!("shared:{name} ({partner})"),
        Target::Missing { name } => format!("deleted:{name}"),
    }
}

pub(super) fn targets(targets: &[Target]) -> Vec<String> {
    targets.iter().map(target).collect()
}

pub(super) fn port(port: &PortRange) -> String {
    let protocol = match port.protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
        Protocol::Icmp => return "icmp".to_owned(),
    };
    if port.from == port.to {
        format!("{protocol}/{}", port.from)
    } else {
        format!("{protocol}/{}-{}", port.from, port.to)
    }
}

pub(super) fn schedule(schedule: &Schedule) -> Value {
    let days: Vec<&str> = DAYS
        .iter()
        .zip(schedule.days)
        .filter(|(_, on)| *on)
        .map(|(day, _)| *day)
        .collect();
    let time = |(hour, minute): (u8, u8)| format!("{hour:02}:{minute:02}");
    json!({
        "days": days,
        "from": time(schedule.from),
        "to": time(schedule.to),
        "zone": schedule.zone,
    })
}

fn selector_sentence(selector: &Selector) -> String {
    let mut text = targets(&selector.any_of).join(", ");
    if !selector.except.is_empty() {
        text.push_str(" except ");
        text.push_str(&targets(&selector.except).join(", "));
    }
    text
}

/// What a rule says, for those without a name.
pub(super) fn rule_sentence(rule: &Rule) -> String {
    let ports: Vec<String> = rule.ports.iter().map(port).collect();
    let mut text = format!(
        "{} {} to {}",
        effect(rule.effect),
        selector_sentence(&rule.who),
        selector_sentence(&rule.reaches),
    );
    if !ports.is_empty() {
        text.push_str(" on ");
        text.push_str(&ports.join(", "));
    }
    text
}

pub(super) fn rule(rule: &Rule) -> Value {
    let requires: Vec<&str> = rule.requires.iter().map(|&item| check(item)).collect();
    json!({
        "name": super::find::rule_label(rule),
        "description": rule.description,
        "effect": effect(rule.effect),
        "enabled": rule.enabled,
        "who": targets(&rule.who.any_of),
        "who_except": targets(&rule.who.except),
        "reaches": targets(&rule.reaches.any_of),
        "reaches_except": targets(&rule.reaches.except),
        "ports": rule.ports.iter().map(port).collect::<Vec<_>>(),
        "schedule": rule.schedule.as_ref().map(schedule),
        "requires": requires,
        "advanced": rule.source,
        "devices": rule.devices,
        "waits_for_approval": rule.pending.is_some(),
        "problem": rule.error,
    })
}
