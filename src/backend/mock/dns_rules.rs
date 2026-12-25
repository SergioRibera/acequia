//! The mock organization's DNS rules, and which one decides for a name.

use acequia_core::{LocalId, OrgId};

use super::{MockWorld, World};
use crate::backend::BackendError;
use crate::backend::clock::Clock;
use crate::backend::types::{
    AllowedName, DnsExplained, DnsExplainedRule, DnsFilterLockForm, DnsFilterLockInfo, DnsKeptBy,
    DnsList, DnsListId, DnsOutcome, DnsRule, DnsRuleForm, DnsRuleId, DnsRuleReach, DnsRuleRole,
    Effect, GroupId, Schedule, Selector, Target, UserId,
};

/// Wednesday 23 December 2026, 15:00 in La Paz.
const NOW: i64 = 1_798_052_400;
const HOUR: i64 = 3_600;
const ZONE: &str = "America/La_Paz";

/// Names some of the lists hold.
const HELD: [(&str, &[&str]); 3] = [
    (
        "Redes sociales",
        &["instagram.com", "facebook.com", "tiktok.com", "youtube.com"],
    ),
    ("Amenazas", &["malware-cdn.example"]),
    (
        "Publicidad y rastreo",
        &["ads.tracker.example", "cdn.segment.example"],
    ),
];

/// Who is in the groups the rules name.
const MEMBERS: [(&str, &[&str]); 2] = [
    ("oficina", &["diego", "lucia", "lucia-mbp"]),
    ("devs", &["ana", "lucia"]),
];

/// The clock of the boards.
pub(super) fn clock() -> Clock {
    Clock::at(NOW, ZONE)
}

fn id(n: u8) -> DnsRuleId {
    DnsRuleId::new(OrgId::from([1; 32]), LocalId::from([n; 16]))
}

fn list(n: u8) -> DnsListId {
    DnsListId::new(OrgId::from([1; 32]), LocalId::from([n; 16]))
}

fn group(id: u32, name: &str, people: u32, devices: u32) -> Target {
    Target::Group {
        id: GroupId(id),
        name: name.into(),
        people,
        devices,
    }
}

/// The rules, in the order they were made.
#[derive(Debug)]
pub(super) struct DnsRules {
    rules: Vec<DnsRule>,
    next: u8,
    lock: DnsFilterLockForm,
}

impl Default for DnsRules {
    fn default() -> Self {
        let who = |any_of: Target, except: Vec<Target>| Selector {
            any_of: vec![any_of],
            except,
        };
        let office = group(19, "oficina", 23, 31);
        let org = Target::Org {
            name: "acme.example".into(),
            devices: 312,
        };
        let lucia = Target::User {
            id: UserId(2),
            name: "lucia".into(),
            devices: 2,
        };
        let seeds = [
            DnsRuleForm {
                name: "Redes en horario".into(),
                who: who(office.clone(), vec![group(21, "marketing", 6, 8)]),
                lists: vec![list(3)],
                schedule: Some(Schedule {
                    days: [true, true, true, true, true, false, false],
                    from: (9, 0),
                    to: (18, 0),
                    zone: ZONE.into(),
                }),
                ..DnsRuleForm::default()
            },
            DnsRuleForm {
                name: "Lucía, YouTube".into(),
                effect: Effect::Allow,
                who: who(lucia, Vec::new()),
                names: vec!["youtube.com".into()],
                until: Some(NOW + 51 * HOUR),
                ..DnsRuleForm::default()
            },
            DnsRuleForm {
                name: "Amenazas".into(),
                who: who(org, Vec::new()),
                lists: vec![list(2)],
                ..DnsRuleForm::default()
            },
            DnsRuleForm {
                name: "Sin anuncios".into(),
                who: who(group(10, "devs", 8, 14), Vec::new()),
                lists: vec![list(1)],
                block_doh: true,
                ..DnsRuleForm::default()
            },
            DnsRuleForm {
                name: "Instagram para ventas".into(),
                effect: Effect::Allow,
                who: who(group(20, "ventas", 9, 12), Vec::new()),
                names: vec!["instagram.com".into()],
                ..DnsRuleForm::default()
            },
            DnsRuleForm {
                name: "Prueba de anuncios".into(),
                effect: Effect::Allow,
                enabled: false,
                who: who(office, Vec::new()),
                lists: vec![list(1)],
                until: Some(NOW - 20 * HOUR),
                ..DnsRuleForm::default()
            },
        ];
        let rules: Vec<DnsRule> = (1..)
            .zip(seeds)
            .map(|(n, form)| seen(id(n), form))
            .collect();
        Self {
            rules,
            next: 7,
            lock: DnsFilterLockForm::default(),
        }
    }
}

/// A rule with the state its form has now.
fn seen(id: DnsRuleId, form: DnsRuleForm) -> DnsRule {
    let clock = clock();
    let count = |of: fn(&Target) -> u32| form.who.any_of.iter().map(of).sum();
    let expired = !form.enabled && form.until.is_some_and(|until| until <= clock.now());
    let opening = form
        .schedule
        .as_ref()
        .and_then(|hours| clock.opening(hours));
    let active = form.enabled && opening.is_none_or(|opening| opening.open);
    DnsRule {
        id,
        expired,
        active,
        changes_at: opening
            .map(|opening| opening.changes_at)
            .into_iter()
            .chain(form.until)
            .filter(|_| form.enabled)
            .min(),
        people: count(|target| match target {
            Target::Group { people, .. } => *people,
            Target::Org { .. } => 148,
            Target::User { .. } => 1,
            _ => 0,
        }),
        devices: count(|target| match target {
            Target::Group { devices, .. }
            | Target::Org { devices, .. }
            | Target::User { devices, .. } => *devices,
            _ => 1,
        }),
        broken: form
            .who
            .any_of
            .iter()
            .chain(&form.who.except)
            .any(|target| matches!(target, Target::Missing { .. })),
        form,
    }
}

fn under(name: &str, domain: &str) -> bool {
    name.strip_suffix(domain)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

/// How close `form` is to `who`: 2 for them, 1 for a group of theirs, 0
/// for everyone.
fn level(form: &DnsRuleForm, who: &Target) -> Option<u8> {
    let of = |target: &Target| match target {
        Target::Org { .. } => Some(0),
        Target::Group { name, .. } => MEMBERS
            .iter()
            .any(|(group, members)| group == name && members.contains(&who.label().as_str()))
            .then_some(1),
        other => (other.label() == who.label()).then_some(2),
    };
    if form.who.except.iter().any(|target| of(target).is_some()) {
        return None;
    }
    form.who.any_of.iter().filter_map(of).max()
}

impl World {
    pub(super) fn dns_rules(&self) -> Vec<DnsRule> {
        self.dns_rules.rules.clone()
    }

    /// The rules that name `list`.
    pub(super) fn rules_of_list(&self, list: DnsListId) -> Vec<(DnsRuleId, String)> {
        self.dns_rules
            .rules
            .iter()
            .filter(|rule| rule.form.lists.contains(&list))
            .map(|rule| (rule.id, rule.form.name.clone()))
            .collect()
    }

    pub(super) fn dns_filter_lock(&self) -> DnsFilterLockInfo {
        let form = self.dns_rules.lock.clone();
        let count = |of: fn(&Target) -> u32| form.who.any_of.iter().map(of).sum();
        DnsFilterLockInfo {
            people: count(|target| match target {
                Target::Group { people, .. } => *people,
                Target::User { .. } => 1,
                _ => 0,
            }),
            devices: count(|target| match target {
                Target::Org { devices, .. }
                | Target::Group { devices, .. }
                | Target::User { devices, .. } => *devices,
                _ => 1,
            }),
            form,
        }
    }

    /// The viewer is only reached through the whole organization.
    pub(super) fn set_dns_filter_lock(&mut self, form: DnsFilterLockForm) -> DnsFilterLockInfo {
        let locked = form.enabled
            && form
                .who
                .any_of
                .iter()
                .any(|target| matches!(target, Target::Org { .. }));
        self.dns_rules.lock = form;
        self.status.dns_filter_locked = locked;
        self.dns.enabled |= locked;
        self.status.dns_active = self.dns.enabled;
        self.dns.kept_on = locked.then_some(DnsKeptBy::Filter);
        self.dns_filter_lock()
    }

    pub(super) fn dns_rule_reach(&self, form: DnsRuleForm) -> DnsRuleReach {
        DnsRuleReach {
            devices: seen(id(0), form).devices,
            needs_approval: self.integrations.owners > 1,
        }
    }

    pub(super) fn save_dns_rule(
        &mut self,
        at: Option<DnsRuleId>,
        form: DnsRuleForm,
    ) -> Result<(), BackendError> {
        match at {
            None => {
                let new = id(self.dns_rules.next);
                self.dns_rules.next += 1;
                self.dns_rules.rules.push(seen(new, form));
            }
            Some(at) => {
                let rule = self.dns_rule_mut(at)?;
                *rule = seen(at, form);
            }
        }
        Ok(())
    }

    pub(super) fn turn_dns_rule(&mut self, at: DnsRuleId, on: bool) -> Result<(), BackendError> {
        let rule = self.dns_rule_mut(at)?;
        *rule = seen(
            at,
            DnsRuleForm {
                enabled: on,
                ..rule.form.clone()
            },
        );
        Ok(())
    }

    pub(super) fn delete_dns_rule(&mut self, at: DnsRuleId) -> Result<(), BackendError> {
        self.dns_rule_mut(at)?;
        self.dns_rules.rules.retain(|rule| rule.id != at);
        Ok(())
    }

    fn dns_rule_mut(&mut self, at: DnsRuleId) -> Result<&mut DnsRule, BackendError> {
        self.dns_rules
            .rules
            .iter_mut()
            .find(|rule| rule.id == at)
            .ok_or_else(|| BackendError::Refused("esa regla ya no existe".into()))
    }

    pub(super) fn explain_dns(&self, who: Target, name: String) -> DnsExplained {
        let lists = self.dns_lists();
        let holding = |list: &DnsList| {
            HELD.iter().any(|(title, held)| {
                *title == list.spec.name && held.iter().any(|domain| under(&name, domain))
            })
        };
        let mut found: Vec<(u8, DnsExplainedRule)> = self
            .dns_rules
            .rules
            .iter()
            .filter_map(|rule| {
                let own = rule.form.names.iter().any(|domain| under(&name, domain));
                let list = lists
                    .iter()
                    .filter(|list| rule.form.lists.contains(&list.id))
                    .find(|list| holding(list))
                    .map(|list| list.spec.name.clone());
                if !own && list.is_none() {
                    return None;
                }
                let level = level(&rule.form, &who);
                let (rank, role) = match level {
                    None => (0, DnsRuleRole::NotForThem),
                    Some(_) if !rule.active => (1, DnsRuleRole::Closed),
                    Some(level) => (
                        2 + level * 2 + u8::from(rule.form.effect == Effect::Allow),
                        DnsRuleRole::Beaten,
                    ),
                };
                Some((
                    rank,
                    DnsExplainedRule {
                        rule: rule.clone(),
                        role,
                        list: if own { None } else { list },
                    },
                ))
            })
            .collect();
        found.sort_by_key(|(rank, _)| std::cmp::Reverse(*rank));
        let mut rules: Vec<DnsExplainedRule> = found.into_iter().map(|(_, rule)| rule).collect();
        let mut outcome = DnsOutcome::Open;
        let mut until = None;
        if let Some(first) = rules.first_mut()
            && first.role == DnsRuleRole::Beaten
        {
            first.role = DnsRuleRole::Wins;
            until = first.rule.changes_at;
            outcome = match first.rule.form.effect {
                Effect::Allow => DnsOutcome::Allowed,
                Effect::Block => DnsOutcome::Blocked,
            };
        }
        DnsExplained {
            who,
            name,
            outcome,
            until,
            rules,
            unread: Vec::new(),
        }
    }
}

/// What the rules let the viewer of the boards through to.
pub(super) fn allowed() -> Vec<AllowedName> {
    vec![AllowedName {
        name: "youtube.com".into(),
        is_list: false,
        until: Some(NOW + 51 * HOUR),
    }]
}

/// When the working hours end.
pub(super) const OFFICE_ENDS: i64 = NOW + 3 * HOUR;

impl MockWorld<'_> {
    #[must_use]
    pub fn dns_rules(&self) -> Vec<DnsRule> {
        self.0.dns_rules()
    }

    #[must_use]
    pub fn dns_filter_lock(&self) -> DnsFilterLockInfo {
        self.0.dns_filter_lock()
    }

    /// No rules yet.
    pub fn dns_rules_empty(&mut self) {
        self.0.dns_rules.rules.clear();
    }

    /// The rule called `name`.
    #[must_use]
    pub fn dns_rule_named(&self, name: &str) -> Option<DnsRule> {
        self.0
            .dns_rules
            .rules
            .iter()
            .find(|rule| rule.form.name == name)
            .cloned()
    }
}
