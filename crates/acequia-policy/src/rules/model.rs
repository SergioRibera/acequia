//! The admin-facing rule and its parts.

use std::fmt::Write as _;

use acequia_core::{DeviceId, GroupId, OrgId, PortRange, UserId};

use super::{RuleId, ShareId};
use crate::posture::{PostureCheck, Requirements};
use crate::schedule::{Schedule, Timestamp};

/// Whether a rule opens or closes a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Effect {
    /// Allows the pairs it matches (`permit`).
    Allow,
    /// Blocks the pairs it matches whatever allows them (`forbid`).
    Block,
}

/// One chip of a rule's "who" or "can access".
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Target {
    /// Every device of an organization. The rule's own organization
    /// compiles to an unconstrained scope.
    Org(OrgId),
    /// Devices in a group (directly or through users and nested groups).
    Group(GroupId),
    /// Devices a user owns.
    User(UserId),
    /// One device.
    Device(DeviceId),
    /// The other devices of the connecting device's owner ("can access"
    /// only).
    OwnDevices,
    /// The internet through an exit node ("can access" of an allow only,
    /// with no ports).
    Internet {
        /// The exit node.
        exit: DeviceId,
    },
    /// A partner's resource imported through a share ("can access" only).
    Shared {
        /// The share.
        share: ShareId,
    },
}

/// Who or what a rule covers: any of `any_of`, minus `except`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Selector {
    /// At least one target; order is display order.
    pub any_of: Vec<Target>,
    /// Exceptions; only on "who".
    pub except: Vec<Target>,
}

impl Selector {
    /// Any of `targets`, with no exceptions.
    #[must_use]
    pub fn any_of(targets: impl IntoIterator<Item = Target>) -> Self {
        Self {
            any_of: targets.into_iter().collect(),
            except: Vec::new(),
        }
    }

    /// The selector with `targets` excepted.
    #[must_use]
    pub fn except(mut self, targets: impl IntoIterator<Item = Target>) -> Self {
        self.except.extend(targets);
        self
    }
}

/// One entry of a rule's ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum PortRule {
    /// TCP to these ports.
    Tcp(PortRange),
    /// UDP to these ports.
    Udp(PortRange),
    /// ICMP (ping and errors); no ports.
    Icmp,
}

/// An access rule, as the editor shows and edits it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Stable identity, shared by every policy it compiles to.
    pub id: RuleId,
    /// 1 to 80 characters, unique in the organization (case-insensitive).
    pub name: String,
    /// 0 to 280 characters.
    pub description: String,
    /// Allow or block.
    pub effect: Effect,
    /// Off rules stay stored and shown but grant or block nothing.
    pub enabled: bool,
    /// Devices that open the connection.
    pub who: Selector,
    /// What they may (or may not) reach.
    pub reaches: Selector,
    /// Empty means all traffic; allows only.
    pub ports: Vec<PortRule>,
    /// When the rule applies; always when `None`.
    pub schedule: Option<Schedule>,
    /// Posture the connecting device must meet; allows only.
    pub requires: Vec<PostureCheck>,
}

impl Rule {
    /// The rule in canonical form: ports and requirements sorted and
    /// deduplicated. Targets keep their order. What recognising the rule's
    /// Cedar gives back.
    #[must_use]
    pub fn normalized(mut self) -> Self {
        self.ports.sort_unstable();
        self.ports.dedup();
        self.requires.sort_unstable();
        self.requires.dedup();
        if let Ok(requirements) = Requirements::try_from_checks(self.requires.iter().copied()) {
            self.requires = requirements.checks();
        }
        self
    }

    /// The rule in plain words (English), naming targets with `name`: the
    /// "In plain words" line and the summary of history entries.
    #[must_use]
    pub fn sentence(&self, name: impl Fn(&Target) -> String) -> String {
        let list = |targets: &[Target]| -> String {
            let names: Vec<String> = targets.iter().map(&name).collect();
            match names.as_slice() {
                [] => String::new(),
                [one] => one.clone(),
                [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
            }
        };
        let mut text = list(&self.who.any_of);
        if !self.who.except.is_empty() {
            let _ = write!(text, ", except {},", list(&self.who.except));
        }
        text.push_str(match self.effect {
            Effect::Allow => " can access ",
            Effect::Block => " can never access ",
        });
        text.push_str(&list(&self.reaches.any_of));
        if self.effect == Effect::Allow {
            text.push_str(&ports_phrase(&self.ports));
        }
        if let Some(schedule) = &self.schedule {
            let _ = write!(
                text,
                ", on {} from {} to {} ({})",
                schedule.days(),
                schedule.from(),
                schedule.to(),
                schedule.zone().name()
            );
        }
        if !self.requires.is_empty() && self.effect == Effect::Allow {
            let checks: Vec<String> = self.requires.iter().map(ToString::to_string).collect();
            let _ = write!(text, ", only with {}", checks.join(", "));
        }
        if !self.enabled {
            text.push_str(" (off)");
        }
        text.push('.');
        text
    }
}

fn ports_phrase(ports: &[PortRule]) -> String {
    if ports.is_empty() {
        return ", all traffic".to_owned();
    }
    let range = |range: PortRange| {
        let (first, last): (u16, u16) = range.into();
        if first == last {
            first.to_string()
        } else {
            format!("{first}-{last}")
        }
    };
    let mut tcp = Vec::new();
    let mut udp = Vec::new();
    let mut icmp = false;
    for &port in ports {
        match port {
            PortRule::Tcp(ports) => tcp.push(range(ports)),
            PortRule::Udp(ports) => udp.push(range(ports)),
            PortRule::Icmp => icmp = true,
        }
    }
    let mut phrases = Vec::new();
    if !tcp.is_empty() {
        phrases.push(format!("TCP {}", tcp.join(", ")));
    }
    if !udp.is_empty() {
        phrases.push(format!("UDP {}", udp.join(", ")));
    }
    if icmp {
        phrases.push("ping".to_owned());
    }
    format!(" on {}", phrases.join(" and "))
}

/// One sentence describing a change between two versions of a rule
/// (`None` for a rule that does not exist on that side): the generated
/// summary of a policy version.
#[must_use]
pub fn summarize_change(before: Option<&Rule>, after: Option<&Rule>) -> String {
    match (before, after) {
        (None, None) => "No change.".to_owned(),
        (None, Some(rule)) => format!("Created rule {}.", rule.name),
        (Some(rule), None) => format!("Deleted rule {}.", rule.name),
        (Some(old), Some(new)) => {
            if old.enabled != new.enabled
                && (Rule {
                    enabled: new.enabled,
                    ..old.clone()
                }) == *new
            {
                let state = if new.enabled { "on" } else { "off" };
                return format!("Turned {state} rule {}.", new.name);
            }
            let mut fields = Vec::new();
            for (changed, field) in [
                (old.name != new.name, "name"),
                (old.description != new.description, "description"),
                (old.effect != new.effect, "effect"),
                (old.enabled != new.enabled, "on/off"),
                (old.who != new.who, "who"),
                (old.reaches != new.reaches, "can access"),
                (old.ports != new.ports, "ports"),
                (old.schedule != new.schedule, "schedule"),
                (old.requires != new.requires, "requirements"),
            ] {
                if changed {
                    fields.push(field);
                }
            }
            if fields.is_empty() {
                format!("No change to rule {}.", new.name)
            } else {
                format!("Edited {} of rule {}.", fields.join(", "), new.name)
            }
        }
    }
}

/// Who changed a rule and when: kept by the coordinator next to the Cedar
/// text, not in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuleMeta {
    /// Who created the rule.
    pub created_by: Option<UserId>,
    /// When it last changed.
    pub updated_at: Option<Timestamp>,
    /// The last policy version that changed it.
    pub version: Option<u64>,
}

/// Policies outside the canonical subset: shown read-only with their text;
/// only turning them on or off and deleting them is offered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdvancedRule {
    /// The `@rule` its policies share; `None` for a policy without one,
    /// until [`RuleSet::assign_ids`](super::RuleSet::assign_ids) gives it
    /// one.
    pub id: Option<RuleId>,
    /// `@name`, when present.
    pub name: Option<String>,
    /// Off when every policy carries `@enabled("false")`.
    pub enabled: bool,
    /// The policies' Cedar text, in order.
    pub source: String,
}

/// A rule as listed: one the editor can edit, or an advanced one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RuleEntry {
    /// Canonical: editable.
    Visual(Rule),
    /// Hand-written: read-only text.
    Advanced(AdvancedRule),
}

impl RuleEntry {
    /// The rule's id, if it has one.
    #[must_use]
    pub const fn id(&self) -> Option<RuleId> {
        match self {
            Self::Visual(rule) => Some(rule.id),
            Self::Advanced(rule) => rule.id,
        }
    }

    /// The rule's name, if it has one.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Visual(rule) => Some(&rule.name),
            Self::Advanced(rule) => rule.name.as_deref(),
        }
    }

    /// Whether it is on.
    #[must_use]
    pub const fn enabled(&self) -> bool {
        match self {
            Self::Visual(rule) => rule.enabled,
            Self::Advanced(rule) => rule.enabled,
        }
    }

    /// Whether the rule names `target` in its "who", "can access" or
    /// exceptions. An advanced rule names a group, user or device when its
    /// text holds that entity's id literal; other targets are only named by
    /// visual rules.
    #[must_use]
    pub fn names(&self, target: Target) -> bool {
        match self {
            Self::Visual(rule) => [&rule.who, &rule.reaches]
                .into_iter()
                .flat_map(|selector| selector.any_of.iter().chain(&selector.except))
                .any(|named| *named == target),
            Self::Advanced(rule) => {
                let literal = match target {
                    Target::Group(id) => id.to_string(),
                    Target::User(id) => id.to_string(),
                    Target::Device(id) => id.to_string(),
                    Target::Org(_)
                    | Target::OwnDevices
                    | Target::Internet { .. }
                    | Target::Shared { .. } => return false,
                };
                rule.source.contains(&format!("\"{literal}\""))
            }
        }
    }
}
