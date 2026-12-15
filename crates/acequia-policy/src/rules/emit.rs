//! Canonical Cedar of a rule: one policy per subject, target and protocol,
//! all sharing the rule's annotations, scopes only except for the native
//! clauses (exceptions and "own devices").

use std::fmt::Write as _;

use acequia_core::{OrgId, PortRange};

use super::model::{Effect, PortRule, Rule, Target};

impl Rule {
    /// The rule as canonical Cedar policies. The text parses and validates
    /// when the rule is valid ([`Rule::validate`]); recognising it gives the
    /// [normalized](Rule::normalized) rule back.
    #[must_use]
    pub fn to_cedar(&self) -> String {
        let org = self.id.org();
        let mut out = String::new();
        let mut common = String::new();
        let _ = writeln!(common, "@rule(\"{}\")", self.id);
        let _ = writeln!(common, "@name(\"{}\")", escape(&self.name));
        if !self.description.is_empty() {
            let _ = writeln!(common, "@description(\"{}\")", escape(&self.description));
        }
        if !self.enabled {
            common.push_str("@enabled(\"false\")\n");
        }
        if let Some(schedule) = &self.schedule {
            let _ = writeln!(common, "@schedule(\"{schedule}\")");
        }
        if self.effect == Effect::Allow && !self.requires.is_empty() {
            let checks: Vec<String> = self.requires.iter().map(ToString::to_string).collect();
            let _ = writeln!(common, "@requires(\"{}\")", checks.join(", "));
        }
        let unless = if self.who.except.is_empty() {
            String::new()
        } else {
            let tests: Vec<String> = self
                .who
                .except
                .iter()
                .filter_map(|target| uid(*target))
                .map(|uid| format!("principal in {uid}"))
                .collect();
            format!(" unless {{ {} }}", tests.join(" || "))
        };
        let grants = grant_annotations(&self.ports);
        for &subject in &self.who.any_of {
            let principal = scope("principal", org, subject);
            for &target in &self.reaches.any_of {
                let (resource, action, mark, when) = match target {
                    Target::OwnDevices => (
                        "resource".to_owned(),
                        "connect",
                        Some("own-devices"),
                        " when { principal has owner && resource has owner && resource.owner == principal.owner }",
                    ),
                    Target::Internet { exit } => (
                        format!("resource == {}", device_uid(exit)),
                        "use_exit",
                        None,
                        "",
                    ),
                    Target::Shared { share } => (
                        format!("resource in Acequia::Group::\"{}\"", share.group()),
                        "connect",
                        Some("shared"),
                        "",
                    ),
                    Target::Org(_) | Target::Group(_) | Target::User(_) | Target::Device(_) => {
                        (scope("resource", org, target), "connect", None, "")
                    }
                };
                let effect = match self.effect {
                    Effect::Allow => "permit",
                    Effect::Block => "forbid",
                };
                let per_protocol: &[String] =
                    if self.effect == Effect::Block || action == "use_exit" {
                        &[String::new()]
                    } else {
                        &grants
                    };
                for grant in per_protocol {
                    out.push_str(&common);
                    if let Some(mark) = mark {
                        let _ = writeln!(out, "@target(\"{mark}\")");
                    }
                    out.push_str(grant);
                    let _ = writeln!(
                        out,
                        "{effect} ({principal}, action == Acequia::Action::\"{action}\", {resource}){when}{unless};"
                    );
                }
            }
        }
        out
    }
}

/// Protocol and port annotations, one entry per policy: nothing for all
/// traffic, otherwise TCP, UDP and ICMP apart.
fn grant_annotations(ports: &[PortRule]) -> Vec<String> {
    if ports.is_empty() {
        return vec![String::new()];
    }
    let list = |ranges: Vec<PortRange>| -> String {
        ranges
            .into_iter()
            .map(|range| {
                let (first, last): (u16, u16) = range.into();
                if first == last {
                    first.to_string()
                } else {
                    format!("{first}-{last}")
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    let tcp: Vec<PortRange> = ports
        .iter()
        .filter_map(|port| match port {
            PortRule::Tcp(range) => Some(*range),
            PortRule::Udp(_) | PortRule::Icmp => None,
        })
        .collect();
    let udp: Vec<PortRange> = ports
        .iter()
        .filter_map(|port| match port {
            PortRule::Udp(range) => Some(*range),
            PortRule::Tcp(_) | PortRule::Icmp => None,
        })
        .collect();
    let mut out = Vec::new();
    if !tcp.is_empty() {
        out.push(format!("@protocol(\"tcp\")\n@ports(\"{}\")\n", list(tcp)));
    }
    if !udp.is_empty() {
        out.push(format!("@protocol(\"udp\")\n@ports(\"{}\")\n", list(udp)));
    }
    if ports.contains(&PortRule::Icmp) {
        out.push("@protocol(\"icmp\")\n".to_owned());
    }
    out
}

/// The scope clause of `var` for a subject or plain target.
fn scope(var: &str, org: OrgId, target: Target) -> String {
    match target {
        Target::Org(id) if id == org => var.to_owned(),
        Target::Device(device) => format!("{var} == {}", device_uid(device)),
        Target::Org(_)
        | Target::Group(_)
        | Target::User(_)
        | Target::OwnDevices
        | Target::Internet { .. }
        | Target::Shared { .. } => match uid(target) {
            Some(uid) => format!("{var} in {uid}"),
            // Validation keeps these out of scopes; nothing matches.
            None => format!("{var} in Acequia::Group::\"\""),
        },
    }
}

fn device_uid(device: acequia_core::DeviceId) -> String {
    format!("Acequia::Device::\"{device}\"")
}

/// The Cedar uid a directory target names.
fn uid(target: Target) -> Option<String> {
    match target {
        Target::Org(id) => Some(format!("Acequia::Org::\"{id}\"")),
        Target::Group(id) => Some(format!("Acequia::Group::\"{id}\"")),
        Target::User(id) => Some(format!("Acequia::User::\"{id}\"")),
        Target::Device(id) => Some(device_uid(id)),
        Target::OwnDevices | Target::Internet { .. } | Target::Shared { .. } => None,
    }
}

/// `text` as the body of a Cedar string literal.
pub(super) fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\0' => out.push_str("\\0"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out
}
