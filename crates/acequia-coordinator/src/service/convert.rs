//! Conversions between the wire types nodes see (`acequia_core`) and the
//! policy model the coordinator compiles (`acequia_policy`). Clients never
//! link the policy crate, so the admin API carries its own rule, posture
//! and explanation types; these functions are the only bridge.

use acequia_core::control::admin::{
    self as wire, EntityRef, Field, ImpactWarning, Problem, RuleKey, RuleSpec, ScheduleSpec,
};
use acequia_core::{PostureCheck, PostureValue, RuleId};
use acequia_policy::rules::{
    self, Effect, PortRule, Rule, RuleError, Selector, ShareId, Target, Warning,
};
use acequia_policy::{
    Compliance, Entity, Explanation, Finding, Impact, Schedule, TimeOfDay, Weekday, WeekdaySet,
};

/// The policy's id of a rule.
pub(super) const fn rule_id(id: RuleId) -> rules::RuleId {
    rules::RuleId::new(id.org(), id.local())
}

/// The wire id of a rule.
pub(super) const fn wire_rule_id(id: rules::RuleId) -> RuleId {
    RuleId::new(id.org(), id.local())
}

/// A wire posture check as the policy model knows it.
pub(super) fn check(check: PostureCheck) -> acequia_policy::PostureCheck {
    check
        .to_string()
        .parse()
        .expect("invariant: both crates write posture checks in the same text form")
}

/// A policy posture check on the wire.
pub(super) fn wire_check(check: acequia_policy::PostureCheck) -> PostureCheck {
    check
        .to_string()
        .parse()
        .expect("invariant: both crates write posture checks in the same text form")
}

/// The compliance of a device that satisfies `checks`.
pub(super) fn compliance(checks: &[PostureCheck]) -> Compliance {
    checks
        .iter()
        .fold(Compliance::default(), |compliance, &one| {
            compliance.with(check(one))
        })
}

/// The checks a stored class names; unknown items (never written) are
/// skipped.
pub(crate) fn parse_class(class: &str) -> Vec<PostureCheck> {
    class
        .split(',')
        .filter(|item| !item.trim().is_empty())
        .filter_map(|item| item.trim().parse().ok())
        .collect()
}

/// The class a report gives: the satisfied checks, sorted, as text.
pub(crate) fn class_of(values: &[PostureValue]) -> (String, Vec<PostureCheck>) {
    let mut checks: Vec<PostureCheck> = values
        .iter()
        .filter_map(|value| value.satisfied())
        .collect();
    checks.sort_unstable();
    checks.dedup();
    let text = checks
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    (text, checks)
}

fn target(target: wire::Target) -> Target {
    match target {
        wire::Target::Org(org) => Target::Org(org),
        wire::Target::Group(group) => Target::Group(group),
        wire::Target::User(user) => Target::User(user),
        wire::Target::Device(device) => Target::Device(device),
        wire::Target::OwnDevices => Target::OwnDevices,
        wire::Target::Internet { exit } => Target::Internet { exit },
        wire::Target::Shared { group } => Target::Shared {
            share: ShareId::new(group),
        },
    }
}

pub(super) const fn wire_target(target: Target) -> wire::Target {
    match target {
        Target::Org(org) => wire::Target::Org(org),
        Target::Group(group) => wire::Target::Group(group),
        Target::User(user) => wire::Target::User(user),
        Target::Device(device) => wire::Target::Device(device),
        Target::OwnDevices => wire::Target::OwnDevices,
        Target::Internet { exit } => wire::Target::Internet { exit },
        Target::Shared { share } => wire::Target::Shared {
            group: share.group(),
        },
    }
}

fn selector(selector: &wire::Selector) -> Selector {
    Selector {
        any_of: selector.any_of.iter().copied().map(target).collect(),
        except: selector.except.iter().copied().map(target).collect(),
    }
}

fn wire_selector(selector: &Selector) -> wire::Selector {
    wire::Selector {
        any_of: selector.any_of.iter().copied().map(wire_target).collect(),
        except: selector.except.iter().copied().map(wire_target).collect(),
    }
}

pub(super) const fn port(rule: wire::PortRule) -> PortRule {
    match rule {
        wire::PortRule::Tcp(range) => PortRule::Tcp(range),
        wire::PortRule::Udp(range) => PortRule::Udp(range),
        wire::PortRule::Icmp => PortRule::Icmp,
    }
}

const fn wire_port(rule: PortRule) -> wire::PortRule {
    match rule {
        PortRule::Tcp(range) => wire::PortRule::Tcp(range),
        PortRule::Udp(range) => wire::PortRule::Udp(range),
        PortRule::Icmp => wire::PortRule::Icmp,
    }
}

fn schedule(spec: &ScheduleSpec) -> Result<Schedule, Problem> {
    let problem = |message: &str| Problem {
        field: Field::Schedule,
        message: message.to_owned(),
    };
    let days: WeekdaySet = Weekday::ALL
        .into_iter()
        .enumerate()
        .filter(|(bit, _)| spec.days & (1 << bit) != 0)
        .map(|(_, day)| day)
        .collect();
    let time = |minutes: u16| {
        u8::try_from(minutes / 60)
            .ok()
            .zip(u8::try_from(minutes % 60).ok())
            .and_then(|pair| TimeOfDay::try_from(pair).ok())
            .ok_or_else(|| problem("times go from 00:00 to 23:59"))
    };
    let (from, to) = (time(spec.from)?, time(spec.to)?);
    let zone = spec
        .zone
        .parse()
        .map_err(|_| problem("unknown time zone"))?;
    Schedule::new(days, from, to, zone).map_err(|error| problem(error.reason()))
}

fn wire_schedule(schedule: &Schedule) -> ScheduleSpec {
    let days = Weekday::ALL
        .into_iter()
        .enumerate()
        .filter(|(_, day)| schedule.days().contains(*day))
        .fold(0u8, |bits, (bit, _)| bits | (1 << bit));
    ScheduleSpec {
        days,
        from: schedule.from().minutes(),
        to: schedule.to().minutes(),
        zone: schedule.zone().name().to_owned(),
    }
}

/// The policy form of a rule; schedule problems found while converting.
pub(super) fn rule(id: RuleId, spec: &RuleSpec) -> Result<Rule, Problem> {
    Ok(Rule {
        id: rule_id(id),
        name: spec.name.clone(),
        description: spec.description.clone(),
        effect: match spec.effect {
            wire::Effect::Allow => Effect::Allow,
            wire::Effect::Block => Effect::Block,
        },
        enabled: spec.enabled,
        who: selector(&spec.who),
        reaches: selector(&spec.reaches),
        ports: spec.ports.iter().copied().map(port).collect(),
        schedule: spec.schedule.as_ref().map(schedule).transpose()?,
        requires: spec.requires.iter().copied().map(check).collect(),
    })
}

/// The wire form of a rule.
pub(super) fn wire_rule(rule: &Rule) -> RuleSpec {
    RuleSpec {
        name: rule.name.clone(),
        description: rule.description.clone(),
        effect: match rule.effect {
            Effect::Allow => wire::Effect::Allow,
            Effect::Block => wire::Effect::Block,
        },
        enabled: rule.enabled,
        who: wire_selector(&rule.who),
        reaches: wire_selector(&rule.reaches),
        ports: rule.ports.iter().copied().map(wire_port).collect(),
        schedule: rule.schedule.as_ref().map(wire_schedule),
        requires: rule.requires.iter().copied().map(wire_check).collect(),
    }
}

/// A validation error as the editor shows it.
pub(super) fn problem(error: &RuleError) -> Problem {
    let field = match error {
        RuleError::NameEmpty | RuleError::NameTooLong { .. } | RuleError::NameTaken { .. } => {
            Field::Name
        }
        RuleError::DescriptionTooLong { .. } => Field::Description,
        RuleError::ControlCharacter { field }
        | RuleError::TooManyTargets { field, .. }
        | RuleError::DuplicateTarget { field, .. }
        | RuleError::UnknownTarget { field, .. }
        | RuleError::TargetNotAllowed { field, .. } => match field {
            rules::Field::Name => Field::Name,
            rules::Field::Description => Field::Description,
            rules::Field::Who => Field::Who,
            rules::Field::Except => Field::Except,
            rules::Field::Reaches => Field::Reaches,
            rules::Field::Ports => Field::Ports,
            rules::Field::Requires => Field::Requires,
        },
        RuleError::WhoEmpty => Field::Who,
        RuleError::ExceptOnReaches => Field::Except,
        RuleError::ReachesEmpty | RuleError::InternetOnBlock | RuleError::NotAnExitNode { .. } => {
            Field::Reaches
        }
        RuleError::PortsWithInternet
        | RuleError::PortsOnBlock
        | RuleError::TooManyPorts { .. }
        | RuleError::PortOutOfRange { .. }
        | RuleError::PortRangeReversed { .. }
        | RuleError::IcmpWithPorts
        | RuleError::MalformedPorts => Field::Ports,
        RuleError::RequirementsOnBlock | RuleError::DuplicateRequirement { .. } => Field::Requires,
        RuleError::AdvancedReadOnly { .. } => Field::Request,
    };
    Problem {
        field,
        message: error.to_string(),
    }
}

pub(super) fn rule_key(key: &rules::RuleKey) -> RuleKey {
    match key {
        rules::RuleKey::Rule(id) => RuleKey::Rule(wire_rule_id(*id)),
        rules::RuleKey::Policy(id) => RuleKey::Policy(id.clone()),
    }
}

fn saturating_u32(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

pub(super) fn warning(warning: &Warning) -> ImpactWarning {
    match warning {
        Warning::NoEffect { covered_by } => ImpactWarning::NoEffect {
            covered_by: covered_by.iter().map(rule_key).collect(),
        },
        Warning::Overridden { rule, by } => ImpactWarning::Overridden {
            rule: rule_key(rule),
            by: by.iter().map(rule_key).collect(),
        },
        Warning::NoDeviceMeetsRequirements { rule } => ImpactWarning::NoDeviceMeetsRequirements {
            rule: rule_key(rule),
        },
        Warning::PeerBudget { device, peers, cap } => ImpactWarning::PeerBudget {
            device: *device,
            peers: saturating_u32(*peers),
            cap: saturating_u32(*cap),
        },
        Warning::TooManyExceptions { len, max } => ImpactWarning::TooManyExceptions {
            len: saturating_u32(*len),
            max: saturating_u32(*max),
        },
    }
}

/// The impact as the review screens show it.
pub(super) fn impact(impact: &Impact) -> wire::Impact {
    wire::Impact {
        gain_devices: saturating_u32(impact.gains.len()),
        lose_devices: saturating_u32(impact.losses.len()),
        gained_pairs: impact.gained_pairs,
        lost_pairs: impact.lost_pairs,
        connected_losing: saturating_u32(impact.connected_losing.len()),
        exit_gains: saturating_u32(impact.exit_gains.len()),
        exit_losses: saturating_u32(impact.exit_losses.len()),
        updated_nodes: saturating_u32(impact.updated.len()),
        max_outbound: impact.largest_outbound.map(|largest| wire::OutboundPeak {
            device: largest.device,
            peers: saturating_u32(largest.peers),
            delta: largest.delta,
        }),
        examples: impact
            .examples
            .iter()
            .take(5)
            .map(|pair| wire::PairExample {
                from: pair.from,
                to: pair.to,
                gained: pair.gained,
            })
            .collect(),
        warnings: impact.warnings.iter().map(warning).collect(),
    }
}

const fn entity(entity: Entity) -> EntityRef {
    match entity {
        Entity::Org(org) => EntityRef::Org(org),
        Entity::Group(group) => EntityRef::Group(group),
        Entity::User(user) => EntityRef::User(user),
        Entity::Device(device) => EntityRef::Device(device),
    }
}

fn finding(finding: &Finding, name: &impl Fn(&rules::RuleKey) -> Option<String>) -> wire::Finding {
    wire::Finding {
        rule: rule_key(&finding.rule),
        name: name(&finding.rule),
        block: finding.block,
        grant: finding.grant.clone(),
        principal_path: finding.principal_path.iter().copied().map(entity).collect(),
        resource_path: finding.resource_path.iter().copied().map(entity).collect(),
        owner: finding.owner,
        schedule: finding.schedule.map(|state| wire::ScheduleState {
            active: state.active,
            next_change: state
                .next_change
                .map(acequia_policy::Timestamp::as_unix_seconds),
        }),
        requirements: finding
            .requirements
            .iter()
            .map(|&(check, met)| (wire_check(check), met))
            .collect(),
    }
}

/// An explanation as the check-access screen shows it.
pub(super) fn explanation(
    explanation: &Explanation,
    name: &impl Fn(&rules::RuleKey) -> Option<String>,
    posture_age: Option<i64>,
) -> wire::Explanation {
    let all = |findings: &[Finding]| findings.iter().map(|one| finding(one, name)).collect();
    wire::Explanation {
        verdict: match explanation.verdict {
            acequia_policy::Verdict::Allowed => wire::Verdict::Allowed,
            acequia_policy::Verdict::BlockedByRule => wire::Verdict::BlockedByRule,
            acequia_policy::Verdict::NoRule => wire::Verdict::NoRule,
            acequia_policy::Verdict::NotNow => wire::Verdict::NotNow,
        },
        deciding: all(&explanation.deciding),
        overridden: all(&explanation.overridden),
        unmet: all(&explanation.unmet),
        other_ports: all(&explanation.other_ports),
        posture_age,
    }
}

/// What a member may learn: the unmet checks and schedule of the first
/// rule that would give access, or nothing.
pub(super) fn self_access(explanation: &Explanation) -> wire::SelfAccess {
    match explanation.verdict {
        acequia_policy::Verdict::Allowed => wire::SelfAccess::Allowed,
        acequia_policy::Verdict::BlockedByRule | acequia_policy::Verdict::NoRule => {
            wire::SelfAccess::NoAccess
        }
        acequia_policy::Verdict::NotNow => {
            explanation
                .unmet
                .first()
                .map_or(wire::SelfAccess::NoAccess, |unmet| {
                    wire::SelfAccess::Unmet {
                        checks: unmet
                            .requirements
                            .iter()
                            .filter(|(_, met)| !met)
                            .map(|&(check, _)| wire_check(check))
                            .collect(),
                        schedule: unmet.schedule.filter(|state| !state.active).map(|state| {
                            wire::ScheduleState {
                                active: false,
                                next_change: state
                                    .next_change
                                    .map(acequia_policy::Timestamp::as_unix_seconds),
                            }
                        }),
                    }
                })
        }
    }
}
