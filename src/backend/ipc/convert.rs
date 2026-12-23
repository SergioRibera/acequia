//! The coordinator's admin types (`acequia_core::control::admin`) as the
//! screens show them, and back.

use crate::backend::types::{InviteInfo, InviteMembership, JoinProblem, PinnedKey};
use acequia_i18n::t;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

use acequia_core::control::admin as core;
use acequia_core::{ClientVersion, OrgId};

use super::state::{Directory, Ids, RuleSlot, short};
use crate::backend::BackendError;
use crate::backend::mock::{describe_ports, describe_rule, describe_schedule};
use crate::backend::types::{
    self as app, Ago, Condition, DiffRow, Effect, Field, FieldError, Impact, PortRange,
    PostureCheck, Protocol, Rule, RuleKind, Schedule, Selector, Target, Verdict, Warning,
};

/// Seconds since the Unix epoch now.
#[must_use]
pub(super) fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// The code a waiting device shows (O6) and the admin compares before
/// approving it (A03): the last 32 bits of its overlay address, which both
/// sides derive from the device id alone.
#[must_use]
pub(super) fn approval_code(address: std::net::Ipv6Addr) -> String {
    let segments = address.segments();
    format!("{:04X} {:04X}", segments[6], segments[7])
}

/// Time since `at` (Unix seconds).
#[must_use]
pub(super) fn ago(at: i64) -> Ago {
    Ago(u64::try_from(now().saturating_sub(at)).unwrap_or(0))
}

/// "SR" for "Sergio Ribera".
#[must_use]
pub(super) fn initials(name: &str) -> String {
    let words: String = name
        .split(|c: char| c.is_whitespace() || c == '-' || c == '.' || c == '@')
        .filter_map(|w| w.chars().next())
        .take(2)
        .collect();
    words.to_uppercase()
}

/// Names and small ids while converting.
pub(super) struct Names<'a> {
    pub(super) dir: &'a Directory,
    pub(super) ids: &'a mut Ids,
    pub(super) domain: &'a str,
    pub(super) org: Option<OrgId>,
}

impl Names<'_> {
    pub(super) fn target(&mut self, target: &core::Target) -> Target {
        match *target {
            core::Target::Org(_) => Target::Org {
                name: self.domain.to_owned(),
                devices: self.dir.counts.devices,
            },
            core::Target::Group(group) => match self.dir.group(group) {
                None if self.dir.lacks_group(group) => Target::Missing {
                    name: short(&group.to_string()),
                },
                found => Target::Group {
                    id: self.ids.group(group),
                    name: self.dir.group_name(group),
                    people: self.dir.people_in(group),
                    devices: found.map_or(0, |g| g.devices),
                },
            },
            core::Target::User(user) => match self.dir.user(user) {
                None if self.dir.lacks_user(user) => Target::Missing {
                    name: short(&user.to_string()),
                },
                found => Target::User {
                    id: self.ids.user(user),
                    name: self.dir.user_name(user),
                    devices: found.map_or(0, |u| u.devices),
                },
            },
            core::Target::Device(device) => match self.dir.device(device) {
                None if self.dir.lacks_device(device) => Target::Missing {
                    name: short(&device.to_string()),
                },
                found => Target::Device {
                    id: self.ids.device(device),
                    name: self.dir.device_name(device),
                    owner: found.map_or_else(String::new, |d| self.dir.user_name(d.owner)),
                },
            },
            core::Target::OwnDevices => Target::OwnDevices,
            core::Target::Internet { exit } => {
                let view = self.dir.exits.get(&exit);
                Target::Internet {
                    exit: self.ids.device(exit),
                    name: self.dir.device_name(exit),
                    online: view.is_some_and(|v| v.online),
                    place: view.map_or_else(String::new, |v| v.region.clone()),
                }
            }
            core::Target::Shared { group } => Target::Shared {
                share: self
                    .ids
                    .share(acequia_core::ShareId::new(group.org(), group.local())),
                name: self.dir.group_name(group),
                partner: String::new(),
                ports: String::new(),
            },
        }
    }

    /// The coordinator's target for a chip; `None` for one that names
    /// nothing (deleted, or never seen).
    pub(super) fn target_back(&self, target: &Target) -> Option<core::Target> {
        Some(match target {
            Target::Org { .. } => core::Target::Org(self.org?),
            Target::Group { id, .. } => core::Target::Group(self.ids.groups.remote(id.0)?),
            Target::User { id, .. } => core::Target::User(self.ids.users.remote(id.0)?),
            Target::Device { id, .. } => core::Target::Device(self.ids.devices.remote(id.0)?),
            Target::OwnDevices => core::Target::OwnDevices,
            Target::Internet { exit, .. } => core::Target::Internet {
                exit: self.ids.devices.remote(exit.0)?,
            },
            Target::Shared { share, .. } => {
                let share = self.ids.shares.remote(share.0)?;
                core::Target::Shared {
                    group: acequia_core::GroupId::new(share.org(), share.local()),
                }
            }
            Target::Missing { .. } => return None,
        })
    }

    fn selector(&mut self, selector: &core::Selector) -> Selector {
        Selector {
            any_of: selector.any_of.iter().map(|t| self.target(t)).collect(),
            except: selector.except.iter().map(|t| self.target(t)).collect(),
        }
    }

    fn selector_back(&self, selector: &Selector) -> core::Selector {
        core::Selector {
            any_of: selector
                .any_of
                .iter()
                .filter_map(|t| self.target_back(t))
                .collect(),
            except: selector
                .except
                .iter()
                .filter_map(|t| self.target_back(t))
                .collect(),
        }
    }

    /// A rule of the list or a change as the screens show it.
    pub(super) fn rule(&mut self, summary: &core::RuleSummary) -> Rule {
        let pending = summary
            .pending
            .map(|id| (self.ids.request(id), app::PendingAction::Edit));
        match &summary.rule {
            core::RuleView::Visual { id, rule } => {
                let mut shown = self.spec(Some(*id), rule);
                shown.version = summary.version.unwrap_or(0);
                shown.devices = summary.who_devices;
                shown.pending = pending;
                shown.error = summary
                    .broken
                    .then(|| t!("backend-it-names-something-that-no-longer").to_owned());
                shown
            }
            core::RuleView::Advanced {
                id,
                name,
                enabled,
                source,
            } => {
                let slot = id.map_or_else(
                    || {
                        let mut hasher = DefaultHasher::new();
                        source.hash(&mut hasher);
                        RuleSlot::Unassigned(hasher.finish())
                    },
                    RuleSlot::Id,
                );
                Rule {
                    id: self.ids.rule(slot),
                    name: name
                        .clone()
                        .unwrap_or_else(|| t!("backend-advanced-rule").to_owned()),
                    description: summary.sentence.clone(),
                    effect: if source.trim_start().starts_with("forbid") {
                        Effect::Block
                    } else {
                        Effect::Allow
                    },
                    enabled: *enabled,
                    who: Selector::default(),
                    reaches: Selector::default(),
                    ports: Vec::new(),
                    schedule: None,
                    requires: Vec::new(),
                    kind: RuleKind::Advanced,
                    source: Some(source.clone()),
                    version: summary.version.unwrap_or(0),
                    devices: summary.who_devices,
                    pending,
                    error: None,
                    dns_profile: None,
                }
            }
        }
    }

    /// A rule as written, with the id it has (or will have).
    pub(super) fn spec(&mut self, id: Option<acequia_core::RuleId>, rule: &core::RuleSpec) -> Rule {
        let id = id.map_or(app::RuleId(0), |id| self.ids.rule(RuleSlot::Id(id)));
        let mut requires = Vec::new();
        for check in &rule.requires {
            requires.push(match check {
                acequia_core::PostureCheck::OsCurrent => PostureCheck::OsCurrent,
                acequia_core::PostureCheck::DiskEncrypted => PostureCheck::DiskEncrypted,
                acequia_core::PostureCheck::ScreenLock => PostureCheck::ScreenLock,
                acequia_core::PostureCheck::Firewall => PostureCheck::Firewall,
                acequia_core::PostureCheck::ClientVersion(min) => {
                    self.ids.client_versions.insert(id, *min);
                    PostureCheck::ClientVersion
                }
            });
        }
        Rule {
            id,
            name: rule.name.clone(),
            description: rule.description.clone(),
            effect: match rule.effect {
                core::Effect::Allow => Effect::Allow,
                core::Effect::Block => Effect::Block,
            },
            enabled: rule.enabled,
            who: self.selector(&rule.who),
            reaches: self.selector(&rule.reaches),
            ports: rule.ports.iter().copied().map(port).collect(),
            schedule: rule.schedule.as_ref().map(schedule),
            requires,
            kind: RuleKind::Visual,
            source: None,
            version: 0,
            devices: 0,
            pending: None,
            error: None,
            dns_profile: None,
        }
    }

    /// The coordinator's form of a rule the editor built. Ports and the
    /// schedule must have passed [`validate`].
    pub(super) fn spec_back(&self, rule: &Rule) -> core::RuleSpec {
        let version = self
            .ids
            .client_versions
            .get(&rule.id)
            .copied()
            .unwrap_or_else(app_version);
        core::RuleSpec {
            name: rule.name.clone(),
            description: rule.description.clone(),
            effect: match rule.effect {
                Effect::Allow => core::Effect::Allow,
                Effect::Block => core::Effect::Block,
            },
            enabled: rule.enabled,
            who: self.selector_back(&rule.who),
            reaches: self.selector_back(&rule.reaches),
            ports: rule.ports.iter().filter_map(port_back).collect(),
            schedule: rule.schedule.as_ref().map(schedule_back),
            requires: rule
                .requires
                .iter()
                .map(|check| match check {
                    PostureCheck::OsCurrent => acequia_core::PostureCheck::OsCurrent,
                    PostureCheck::DiskEncrypted => acequia_core::PostureCheck::DiskEncrypted,
                    PostureCheck::ScreenLock => acequia_core::PostureCheck::ScreenLock,
                    PostureCheck::Firewall => acequia_core::PostureCheck::Firewall,
                    PostureCheck::ClientVersion => {
                        acequia_core::PostureCheck::ClientVersion(version)
                    }
                })
                .collect(),
        }
    }

    /// The coordinator's form of a change; `None` when it names a rule
    /// the coordinator never listed.
    pub(super) fn change_back(&self, change: &app::Change) -> Option<core::Change> {
        let rule_id = |rule: &Rule| match self.ids.rules.remote(rule.id.0)? {
            RuleSlot::Id(id) => Some(id),
            RuleSlot::Unassigned(_) => None,
        };
        Some(match change {
            app::Change::RuleCreate(rule) => core::Change::RuleCreate(self.spec_back(rule)),
            app::Change::RuleUpdate { after, .. } => core::Change::RuleUpdate {
                id: rule_id(after)?,
                rule: self.spec_back(after),
            },
            app::Change::RuleDelete(rule) => core::Change::RuleDelete { id: rule_id(rule)? },
            app::Change::RuleEnable { rule, enabled } => core::Change::RuleEnable {
                id: rule_id(rule)?,
                enabled: *enabled,
            },
            app::Change::Undo { version } => core::Change::Undo { version: *version },
            app::Change::Restore { version } => core::Change::Restore { version: *version },
        })
    }

    /// What a preview, request or version measured.
    pub(super) fn impact(&self, impact: &core::Impact) -> Impact {
        Impact {
            gain: impact.gain_devices,
            lose: impact.lose_devices,
            connected_losing: impact.connected_losing,
            updated: impact.updated_nodes,
            max_outbound: impact.max_outbound.map(|peak| {
                (
                    self.dir.device_name(peak.device),
                    peak.peers,
                    i32::try_from(peak.delta).unwrap_or(i32::MAX),
                )
            }),
            examples: impact
                .examples
                .iter()
                .map(|example| {
                    (
                        t!(
                            "backend-from-to",
                            from = self.dir.device_name(example.from),
                            to = self.dir.device_name(example.to)
                        ),
                        if example.gained {
                            t!("backend-can-access-now").to_owned()
                        } else {
                            t!("backend-loses-access").to_owned()
                        },
                        if example.gained {
                            t!("backend-new")
                        } else {
                            t!("backend-removed")
                        }
                        .to_owned(),
                    )
                })
                .collect(),
            warnings: impact
                .warnings
                .iter()
                .map(|warning| self.warning(warning))
                .collect(),
            wins_over: Vec::new(),
        }
    }

    fn rule_key(key: &core::RuleKey) -> String {
        match key {
            core::RuleKey::Rule(id) => short(&id.to_string()),
            core::RuleKey::Policy(id) => id.clone(),
        }
    }

    fn warning(&self, warning: &core::ImpactWarning) -> Warning {
        match warning {
            core::ImpactWarning::NoEffect { covered_by } => Warning::NoEffect {
                covered_by: covered_by
                    .iter()
                    .map(Self::rule_key)
                    .collect::<Vec<_>>()
                    .join(", "),
            },
            core::ImpactWarning::Overridden { by, .. } => Warning::Overridden {
                by: by.iter().map(Self::rule_key).collect::<Vec<_>>().join(", "),
            },
            core::ImpactWarning::NoDeviceMeetsRequirements { .. } => {
                Warning::NoDeviceMeetsRequirements
            }
            core::ImpactWarning::PeerBudget { device, peers, cap } => Warning::PeerBudget {
                device: self.dir.device_name(*device),
                peers: *peers,
                cap: *cap,
            },
            core::ImpactWarning::TooManyExceptions { .. } => Warning::TooManyExceptions,
        }
    }

    /// The path of entities a finding went through, in words.
    fn path(&self, path: &[core::EntityRef]) -> Option<String> {
        let names: Vec<String> = path
            .iter()
            .map(|entity| match *entity {
                core::EntityRef::Org(_) => self.domain.to_owned(),
                core::EntityRef::Group(g) => self.dir.group_name(g),
                core::EntityRef::User(u) => self.dir.user_name(u),
                core::EntityRef::Device(d) => self.dir.device_name(d),
            })
            .collect();
        match names.as_slice() {
            [] | [_] => None,
            [first, rest @ ..] => Some(t!(
                "backend-is-in",
                first = first,
                value = rest.join(t!("backend-in"))
            )),
        }
    }

    /// An access check as the explain screen shows it. `rules` turns a
    /// finding into the rule it names.
    pub(super) fn explanation(
        &mut self,
        explanation: &core::Explanation,
        mut rules: impl FnMut(&mut Self, &core::Finding) -> Rule,
        moment_label: String,
    ) -> app::Explanation {
        let verdict = match explanation.verdict {
            core::Verdict::Allowed => Verdict::Allowed,
            core::Verdict::BlockedByRule => Verdict::BlockedByRule,
            core::Verdict::NoRule => Verdict::NoRule,
            core::Verdict::NotNow => Verdict::NotNow,
        };
        let summary = match verdict {
            Verdict::Allowed => match explanation.deciding.len() {
                1 => t!("backend-1-rule-opens-it-and-no").to_owned(),
                n => t!("backend-rules-open-it-and-no-block", n = n),
            },
            Verdict::BlockedByRule => t!("backend-block-always-wins-even-if-another").to_owned(),
            Verdict::NoRule => t!("backend-no-rule-allows-it-everything-not").to_owned(),
            Verdict::NotNow => t!("backend-rule-that-would-allow-it-has").to_owned(),
        };
        let mut path = Vec::new();
        let mut conditions = Vec::new();
        for finding in explanation.deciding.iter().chain(&explanation.unmet) {
            path.extend(self.path(&finding.principal_path));
            path.extend(self.path(&finding.resource_path));
            if let Some(state) = &finding.schedule {
                conditions.push(if state.active {
                    Condition::Met(t!("backend-inside-rule-s-schedule").to_owned())
                } else {
                    Condition::OutsideSchedule(t!("backend-outside-rule-s-schedule").to_owned())
                });
            }
            for (check, met) in &finding.requirements {
                let label = check_label(*check);
                conditions.push(if *met {
                    Condition::Met(t!("backend-meets", label = label))
                } else {
                    Condition::Unmet(t!("backend-doesn-t-meet", label = label))
                });
            }
        }
        path.dedup();
        conditions.dedup();
        let deciding = explanation
            .deciding
            .iter()
            .map(|finding| rules(self, finding))
            .collect();
        let overridden = explanation
            .overridden
            .iter()
            .map(|finding| rules(self, finding))
            .collect();
        app::Explanation {
            verdict,
            summary,
            deciding,
            overridden,
            path,
            conditions,
            moment_label,
        }
    }
}

/// A finding's rule when the rule list does not hold it.
#[must_use]
pub(super) fn finding_rule(finding: &core::Finding) -> Rule {
    Rule {
        id: app::RuleId(0),
        name: finding.name.clone().unwrap_or_else(|| match &finding.rule {
            core::RuleKey::Rule(id) => short(&id.to_string()),
            core::RuleKey::Policy(id) => id.clone(),
        }),
        description: String::new(),
        effect: if finding.block {
            Effect::Block
        } else {
            Effect::Allow
        },
        enabled: true,
        who: Selector::default(),
        reaches: Selector::default(),
        ports: finding
            .grant
            .iter()
            .filter_map(|(protocol, range)| {
                let (from, to) = <(u16, u16)>::from(*range);
                let protocol = match protocol {
                    acequia_core::Protocol::Tcp => Protocol::Tcp,
                    acequia_core::Protocol::Udp => Protocol::Udp,
                    acequia_core::Protocol::Icmp => Protocol::Icmp,
                    acequia_core::Protocol::Any => return None,
                };
                Some(PortRange {
                    protocol,
                    from: u32::from(from),
                    to: u32::from(to),
                })
            })
            .collect(),
        schedule: None,
        requires: Vec::new(),
        kind: RuleKind::Advanced,
        source: None,
        version: 0,
        devices: 0,
        pending: None,
        error: None,
        dns_profile: None,
    }
}

/// This app's version, the minimum a new `client-version` check asks for.
#[must_use]
pub(super) fn app_version() -> ClientVersion {
    env!("CARGO_PKG_VERSION").parse().unwrap_or_default()
}

fn check_label(check: acequia_core::PostureCheck) -> String {
    match check {
        acequia_core::PostureCheck::ClientVersion(min) => t!("backend-acequia-or-newer", min = min),
        other => app_check(other).phrase().to_owned(),
    }
}

/// A posture check as the screens name it.
#[must_use]
pub(super) const fn app_check(check: acequia_core::PostureCheck) -> PostureCheck {
    match check {
        acequia_core::PostureCheck::OsCurrent => PostureCheck::OsCurrent,
        acequia_core::PostureCheck::DiskEncrypted => PostureCheck::DiskEncrypted,
        acequia_core::PostureCheck::ScreenLock => PostureCheck::ScreenLock,
        acequia_core::PostureCheck::Firewall => PostureCheck::Firewall,
        acequia_core::PostureCheck::ClientVersion(_) => PostureCheck::ClientVersion,
    }
}

/// A posture check kind as the screens name it.
#[must_use]
pub(super) const fn app_kind(kind: acequia_core::CheckKind) -> PostureCheck {
    match kind {
        acequia_core::CheckKind::OsCurrent => PostureCheck::OsCurrent,
        acequia_core::CheckKind::DiskEncrypted => PostureCheck::DiskEncrypted,
        acequia_core::CheckKind::ScreenLock => PostureCheck::ScreenLock,
        acequia_core::CheckKind::Firewall => PostureCheck::Firewall,
        acequia_core::CheckKind::ClientVersion => PostureCheck::ClientVersion,
    }
}

fn port(rule: core::PortRule) -> PortRange {
    let (protocol, (from, to)) = match rule {
        core::PortRule::Tcp(range) => (Protocol::Tcp, <(u16, u16)>::from(range)),
        core::PortRule::Udp(range) => (Protocol::Udp, <(u16, u16)>::from(range)),
        core::PortRule::Icmp => (Protocol::Icmp, (0, 0)),
    };
    PortRange {
        protocol,
        from: u32::from(from),
        to: u32::from(to),
    }
}

fn port_back(range: &PortRange) -> Option<core::PortRule> {
    let bounds = || {
        let from = u16::try_from(range.from).ok()?;
        let to = u16::try_from(range.to).ok()?;
        acequia_core::PortRange::try_from((from, to)).ok()
    };
    Some(match range.protocol {
        Protocol::Icmp => core::PortRule::Icmp,
        Protocol::Tcp => core::PortRule::Tcp(bounds()?),
        Protocol::Udp => core::PortRule::Udp(bounds()?),
    })
}

fn schedule(spec: &core::ScheduleSpec) -> Schedule {
    let mut days = [false; 7];
    for (bit, day) in days.iter_mut().enumerate() {
        *day = spec.days & (1 << bit) != 0;
    }
    let time = |minutes: u16| {
        (
            u8::try_from(minutes / 60).unwrap_or(0),
            u8::try_from(minutes % 60).unwrap_or(0),
        )
    };
    Schedule {
        days,
        from: time(spec.from),
        to: time(spec.to),
        zone: spec.zone.clone(),
    }
}

fn schedule_back(schedule: &Schedule) -> core::ScheduleSpec {
    let days = schedule
        .days
        .iter()
        .enumerate()
        .filter(|(_, on)| **on)
        .fold(0u8, |bits, (bit, _)| bits | (1 << bit));
    let minutes = |(h, m): (u8, u8)| u16::from(h) * 60 + u16::from(m);
    core::ScheduleSpec {
        days,
        from: minutes(schedule.from),
        to: minutes(schedule.to),
        zone: schedule.zone.clone(),
    }
}

/// What the editor checks before asking the coordinator, with the
/// messages of design/policy-editor.md 4.5 (the coordinator checks again).
#[must_use]
pub(super) fn validate(rule: &Rule) -> Vec<FieldError> {
    let mut errors = Vec::new();
    if rule.who.any_of.is_empty() {
        errors.push(FieldError {
            field: Field::Who,
            message: t!("backend-choose-at-least-one-group-person").into(),
        });
    }
    if rule.reaches.any_of.is_empty() {
        errors.push(FieldError {
            field: Field::Reaches,
            message: t!("backend-choose-at-least-one-destination").into(),
        });
    }
    for target in rule.who.any_of.iter().chain(&rule.reaches.any_of) {
        if let Target::Missing { name } = target {
            errors.push(FieldError {
                field: Field::Reaches,
                message: t!("backend-no-longer-exists-remove-it-or", name = name),
            });
        }
    }
    for port in &rule.ports {
        if port.protocol == Protocol::Icmp {
            continue;
        }
        if port.to > 65_535 || port.from > 65_535 || port.from == 0 {
            errors.push(FieldError {
                field: Field::Ports,
                message: t!(
                    "backend-isn-t-port-they-go-from",
                    value = port.to.max(port.from)
                ),
            });
        } else if port.from > port.to {
            errors.push(FieldError {
                field: Field::Ports,
                message: t!("backend-range-goes-from-low-to-high").into(),
            });
        }
    }
    if let Some(schedule) = &rule.schedule
        && !schedule.days.iter().any(|d| *d)
    {
        errors.push(FieldError {
            field: Field::Schedule,
            message: t!("backend-choose-at-least-one-day").into(),
        });
    }
    errors
}

/// The coordinator's validation problems, on the editor's fields.
#[must_use]
pub(super) fn problems(problems: &[core::Problem]) -> Vec<FieldError> {
    problems
        .iter()
        .map(|problem| FieldError {
            field: match problem.field {
                core::Field::Who | core::Field::Except | core::Field::Requires => Field::Who,
                core::Field::Reaches => Field::Reaches,
                core::Field::Ports => Field::Ports,
                core::Field::Schedule => Field::Schedule,
                core::Field::Name
                | core::Field::Description
                | core::Field::Note
                | core::Field::Request => Field::Name,
                core::Field::Url => Field::Url,
                core::Field::Events => Field::Events,
            },
            message: problem.message.clone(),
        })
        .collect()
}

/// The coordinator's refusal in the interface's words.
#[must_use]
pub(super) fn refusal(error: &core::AdminError) -> BackendError {
    let refused = |text: &str| BackendError::Refused(text.to_owned());
    match error {
        core::AdminError::Forbidden => BackendError::Denied,
        core::AdminError::Invalid(found) => BackendError::Invalid(problems(found)),
        core::AdminError::StaleBase { current } => BackendError::StaleBase { current: *current },
        core::AdminError::Stale { changed_in } => BackendError::StaleBase {
            current: *changed_in,
        },
        core::AdminError::NotFound => refused(t!("backend-it-no-longer-exists")),
        core::AdminError::SelfApproval => refused(t!("backend-you-can-t-approve-your-own")),
        core::AdminError::NotPending(_) => refused(t!("backend-request-is-no-longer-pending")),
        core::AdminError::TooManyPending { max } => BackendError::Refused(t!(
            "backend-you-already-have-pending-requests-wait",
            max = max
        )),
        core::AdminError::NameTaken => refused(t!("backend-that-name-is-already-in-use")),
        core::AdminError::LastOwner => refused(t!("backend-there-always-has-to-be-owner")),
        core::AdminError::ManagedByDirectory => refused(t!("backend-managed-by-the-directory")),
        core::AdminError::NoChange => refused(t!("backend-there-s-nothing-to-change")),
        core::AdminError::Limited => refused(t!("backend-too-many-requests-in-row-try")),
        core::AdminError::Internal => refused(t!("backend-coordinator-had-error-try-again")),
        core::AdminError::NamedByRules { rules } => BackendError::Refused(t!(
            "backend-these-rules-name-it-edit-them",
            value = rules.join(", ")
        )),
    }
}

/// What a change does, field by field, for the review card.
#[must_use]
pub(super) fn diff(change: &app::Change, current_version: u64) -> Vec<DiffRow> {
    let join = |selector: &Selector| {
        selector
            .any_of
            .iter()
            .map(Target::label)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let when = |rule: &Rule| {
        rule.schedule
            .as_ref()
            .map_or_else(|| t!("backend-always").to_owned(), describe_schedule)
    };
    let effect = |effect: Effect| match effect {
        Effect::Allow => t!("backend-allows"),
        Effect::Block => t!("backend-blocks"),
    };
    let row = |field: &str, before: String, after: String| DiffRow {
        field: field.to_owned(),
        before,
        after,
    };
    match change {
        app::Change::RuleCreate(rule) => {
            vec![row(
                t!("backend-rule"),
                t!("backend-didn-t-exist").into(),
                describe_rule(rule),
            )]
        }
        app::Change::RuleUpdate { before, after } => {
            let mut rows = Vec::new();
            if before.name != after.name {
                rows.push(row(
                    t!("backend-name"),
                    before.name.clone(),
                    after.name.clone(),
                ));
            }
            if before.ports != after.ports {
                rows.push(row(
                    t!("backend-ports"),
                    describe_ports(&before.ports),
                    describe_ports(&after.ports),
                ));
            }
            if before.who != after.who {
                rows.push(row(t!("backend-who"), join(&before.who), join(&after.who)));
            }
            if before.reaches != after.reaches {
                rows.push(row(
                    t!("backend-can-reach"),
                    join(&before.reaches),
                    join(&after.reaches),
                ));
            }
            if before.schedule != after.schedule {
                rows.push(row(t!("backend-when"), when(before), when(after)));
            }
            if before.effect != after.effect {
                rows.push(row(
                    t!("backend-effect"),
                    effect(before.effect).into(),
                    effect(after.effect).into(),
                ));
            }
            rows
        }
        app::Change::RuleDelete(rule) => {
            vec![row(
                t!("backend-rule"),
                describe_rule(rule),
                t!("backend-deleted-2").into(),
            )]
        }
        app::Change::RuleEnable { enabled, .. } => vec![row(
            t!("backend-state"),
            if *enabled {
                t!("backend-off")
            } else {
                t!("backend-on")
            }
            .into(),
            if *enabled {
                t!("backend-on")
            } else {
                t!("backend-off")
            }
            .into(),
        )],
        app::Change::Undo { version } | app::Change::Restore { version } => vec![row(
            t!("backend-version"),
            format!("v{current_version}"),
            t!("backend-as-in-v", version = version),
        )],
    }
}

/// The first 16 hex digits of `hex` in groups of four, as people compare
/// them.
fn fingerprint(hex: &str) -> String {
    hex.as_bytes()
        .chunks(4)
        .take(4)
        .map(|group| String::from_utf8_lossy(group).into_owned())
        .collect::<Vec<_>>()
        .join(" ")
}

impl InviteInfo {
    /// What `link` joins, as `preview` (the service's reading of it) says.
    pub(crate) fn new(
        link: &acequia_core::InviteLink,
        preview: &acequia_ipc::InvitePreview,
    ) -> Self {
        let code = link.code().to_string();
        Self {
            name: preview.name.as_ref().map(ToString::to_string),
            domain: preview.domain.to_string(),
            fingerprint: fingerprint(&preview.org.to_string()),
            coordinators: preview
                .coordinators
                .iter()
                .map(ToString::to_string)
                .collect(),
            coordinator_fingerprint: fingerprint(&preview.coordinator_key.to_string()),
            // `aq-` and the first group: the selector, never the secret.
            invite: code.get(..11).unwrap_or_default().to_owned(),
            membership: match &preview.membership {
                acequia_ipc::Membership::None => InviteMembership::None,
                acequia_ipc::Membership::Registering => InviteMembership::Registering,
                acequia_ipc::Membership::Member { name } => InviteMembership::Member {
                    device: name.to_string(),
                },
                acequia_ipc::Membership::Other { domain } => InviteMembership::Other {
                    domain: domain.to_string(),
                },
                acequia_ipc::Membership::TooManyNetworks { saved, limit } => {
                    InviteMembership::TooMany {
                        saved: u32::from(*saved),
                        limit: u32::from(*limit),
                    }
                }
            },
        }
    }
}

impl From<&acequia_ipc::JoinError> for JoinProblem {
    fn from(error: &acequia_ipc::JoinError) -> Self {
        use acequia_ipc::{JoinError, PinMismatch};
        match error {
            JoinError::Expired => Self::Expired,
            JoinError::UsedUp => Self::UsedUp,
            JoinError::Revoked => Self::Revoked,
            JoinError::KeyMismatch(mismatch) => match **mismatch {
                PinMismatch::Coordinator { expected } => Self::KeyMismatch {
                    key: PinnedKey::Coordinator,
                    expected: fingerprint(&expected.to_string()),
                    received: None,
                },
                PinMismatch::Organization { expected, received } => Self::KeyMismatch {
                    key: PinnedKey::Organization,
                    expected: fingerprint(&expected.to_string()),
                    received: Some(fingerprint(&received.to_string())),
                },
            },
            JoinError::OtherNetwork { domain } => Self::OtherNetwork {
                domain: domain.to_string(),
            },
            JoinError::AlreadyMember { name } => Self::AlreadyMember {
                device: name.to_string(),
            },
            JoinError::Damaged => Self::Damaged,
            JoinError::NewerVersion => Self::NewerVersion,
            JoinError::TooManyNetworks { saved, limit } => Self::TooManyNetworks {
                saved: u32::from(*saved),
                limit: u32::from(*limit),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schedules_and_ports_round_trip() {
        let spec = core::ScheduleSpec {
            days: 0b001_1111,
            from: 8 * 60,
            to: 20 * 60 + 30,
            zone: "America/Argentina/Buenos_Aires".to_owned(),
        };
        let shown = schedule(&spec);
        assert_eq!(shown.days, [true, true, true, true, true, false, false]);
        assert_eq!(shown.to, (20, 30));
        assert_eq!(schedule_back(&shown), spec);
        for rule in [
            core::PortRule::Tcp(acequia_core::PortRange::single(22)),
            core::PortRule::Udp(acequia_core::PortRange::try_from((8000, 8100)).unwrap()),
            core::PortRule::Icmp,
        ] {
            assert_eq!(port_back(&port(rule)), Some(rule));
        }
        assert_eq!(
            port_back(&PortRange {
                protocol: Protocol::Tcp,
                from: 70_000,
                to: 70_000
            }),
            None
        );
    }

    #[test]
    fn the_editor_checks_what_it_can_before_asking() {
        let rule = Rule {
            ports: vec![PortRange {
                protocol: Protocol::Tcp,
                from: 9,
                to: 1,
            }],
            ..finding_rule(&core::Finding {
                rule: core::RuleKey::Policy("p".to_owned()),
                name: None,
                block: false,
                grant: Vec::new(),
                principal_path: Vec::new(),
                resource_path: Vec::new(),
                owner: None,
                schedule: None,
                requirements: Vec::new(),
            })
        };
        let fields: Vec<Field> = validate(&rule).iter().map(|e| e.field).collect();
        assert_eq!(fields, vec![Field::Who, Field::Reaches, Field::Ports]);
    }

    #[test]
    fn initials_take_two_words() {
        assert_eq!(initials("Sergio Ribera"), "SR");
        assert_eq!(initials("bob"), "B");
    }
}
