//! Reading a policy set back as rules, and editing it rule by rule.
//!
//! Policies sharing a `@rule` are rebuilt into a [`Rule`]; the rule is
//! visual when emitting it gives exactly those policies back (compared on
//! Cedar's JSON form, so text layout does not matter), advanced otherwise.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::str::FromStr as _;

use acequia_core::{OrgId, PortRange, Protocol};
use cedar_policy::{Effect as CedarEffect, PolicySet};

use super::model::{AdvancedRule, Effect, PortRule, Rule, RuleEntry, Selector, Target};
use super::validate::{Catalog, InvalidRule, RuleError};
use super::{RuleId, ShareId, Warning};
use crate::directory::{Entity, Types};
use crate::policy::{Policy, ScopeConstraint, Shape, TargetMark};

/// The rules of one organization's policy, in order of first appearance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSet {
    org: OrgId,
    entries: Vec<RuleEntry>,
}

impl RuleSet {
    /// No rules.
    #[must_use]
    pub const fn new(org: OrgId) -> Self {
        Self {
            org,
            entries: Vec::new(),
        }
    }

    /// Reads `policy` as the rules of `org`: policies sharing a `@rule`
    /// form one rule, visual when they are exactly that rule's canonical
    /// Cedar; a policy without `@rule` is an advanced rule of its own.
    #[must_use]
    pub fn recognise(policy: &Policy, org: OrgId) -> Self {
        let rules = policy.rules();
        let mut groups: Vec<(Option<RuleId>, Vec<usize>)> = Vec::new();
        let mut by_rule: BTreeMap<RuleId, usize> = BTreeMap::new();
        for (position, shape) in rules.shapes.iter().enumerate() {
            if let Some(rule) = shape.meta.rule {
                if let Some(&group) = by_rule.get(&rule) {
                    groups[group].1.push(position);
                } else {
                    by_rule.insert(rule, groups.len());
                    groups.push((Some(rule), vec![position]));
                }
            } else {
                groups.push((None, vec![position]));
            }
        }
        let policies: Vec<&cedar_policy::Policy> = rules.set.policies().collect();
        let entries = groups
            .into_iter()
            .map(|(id, members)| {
                let shapes: Vec<&Shape> = members.iter().map(|&at| &rules.shapes[at]).collect();
                let texts: Vec<&cedar_policy::Policy> =
                    members.iter().map(|&at| policies[at]).collect();
                id.and_then(|id| rebuild(id, org, &rules.types, &shapes))
                    .filter(|rule| emits_exactly(rule, &texts))
                    .map_or_else(
                        || RuleEntry::Advanced(advanced(id, &shapes, &texts)),
                        RuleEntry::Visual,
                    )
            })
            .collect();
        Self { org, entries }
    }

    /// The organization.
    #[must_use]
    pub const fn org(&self) -> OrgId {
        self.org
    }

    /// Every rule, in order.
    #[must_use]
    pub fn entries(&self) -> &[RuleEntry] {
        &self.entries
    }

    /// The rule with `id`.
    #[must_use]
    pub fn get(&self, id: RuleId) -> Option<&RuleEntry> {
        self.entries.iter().find(|entry| entry.id() == Some(id))
    }

    /// The whole set as Cedar text: canonical Cedar for visual rules, the
    /// kept text for advanced ones.
    #[must_use]
    pub fn to_cedar(&self) -> String {
        self.entries
            .iter()
            .map(|entry| match entry {
                RuleEntry::Visual(rule) => rule.to_cedar(),
                RuleEntry::Advanced(rule) => rule.source.clone(),
            })
            .collect()
    }

    /// [`Rule::validate`], plus a name unique among the other rules
    /// (ignoring case) and the rule not being an advanced one.
    ///
    /// # Errors
    ///
    /// [`InvalidRule`] with every problem found.
    pub fn validate(
        &self,
        rule: &Rule,
        catalog: &impl Catalog,
    ) -> Result<Vec<Warning>, InvalidRule> {
        let mut errors = match rule.validate(catalog) {
            Ok(warnings) => return self.check_set(rule).map(|()| warnings),
            Err(invalid) => invalid.errors,
        };
        if let Err(more) = self.check_set(rule) {
            errors.extend(more.errors);
        }
        Err(InvalidRule { errors })
    }

    fn check_set(&self, rule: &Rule) -> Result<(), InvalidRule> {
        let mut errors = Vec::new();
        if let Some(RuleEntry::Advanced(_)) = self.get(rule.id) {
            errors.push(RuleError::AdvancedReadOnly { id: rule.id });
        }
        let name = rule.name.to_lowercase();
        let taken = self.entries.iter().any(|entry| {
            entry.id() != Some(rule.id)
                && entry
                    .name()
                    .is_some_and(|other| other.to_lowercase() == name)
        });
        if taken {
            errors.push(RuleError::NameTaken {
                name: rule.name.clone(),
            });
        }
        if errors.is_empty() {
            Ok(())
        } else {
            Err(InvalidRule { errors })
        }
    }

    /// Adds `rule`, or replaces the visual rule with its id, after
    /// [`RuleSet::validate`].
    ///
    /// # Errors
    ///
    /// [`InvalidRule`] when validation fails; the set is unchanged.
    pub fn upsert(
        &mut self,
        rule: Rule,
        catalog: &impl Catalog,
    ) -> Result<Vec<Warning>, InvalidRule> {
        let warnings = self.validate(&rule, catalog)?;
        let rule = rule.normalized();
        match self
            .entries
            .iter_mut()
            .find(|entry| entry.id() == Some(rule.id))
        {
            Some(entry) => *entry = RuleEntry::Visual(rule),
            None => self.entries.push(RuleEntry::Visual(rule)),
        }
        Ok(warnings)
    }

    /// Removes the rule with `id`; whether it was there.
    pub fn remove(&mut self, id: RuleId) -> bool {
        let len = self.entries.len();
        self.entries.retain(|entry| entry.id() != Some(id));
        self.entries.len() != len
    }

    /// Turns the rule with `id` on or off, visual or advanced; whether it
    /// was there.
    pub fn set_enabled(&mut self, id: RuleId, enabled: bool) -> bool {
        let Some(entry) = self.entries.iter_mut().find(|entry| entry.id() == Some(id)) else {
            return false;
        };
        match entry {
            RuleEntry::Visual(rule) => rule.enabled = enabled,
            RuleEntry::Advanced(rule) => {
                if let Some(source) = rewrite(&rule.source, |annotations| {
                    if enabled {
                        annotations.remove("enabled");
                    } else {
                        annotations.insert("enabled".to_owned(), "false".into());
                    }
                }) {
                    rule.source = source;
                    rule.enabled = enabled;
                }
            }
        }
        true
    }

    /// Gives every advanced rule without an id one from `fresh`, written
    /// into its text as `@rule`.
    pub fn assign_ids(&mut self, mut fresh: impl FnMut() -> RuleId) {
        for entry in &mut self.entries {
            if let RuleEntry::Advanced(rule) = entry
                && rule.id.is_none()
            {
                let id = fresh();
                if let Some(source) = rewrite(&rule.source, |annotations| {
                    annotations.insert("rule".to_owned(), id.to_string().into());
                }) {
                    rule.source = source;
                    rule.id = Some(id);
                }
            }
        }
    }
}

/// `source` with every policy's annotations edited by `edit`, through
/// Cedar's JSON form; `None` when the text does not round-trip.
fn rewrite(
    source: &str,
    edit: impl Fn(&mut serde_json::Map<String, serde_json::Value>),
) -> Option<String> {
    let set = PolicySet::from_str(source).ok()?;
    let mut out = String::new();
    for policy in set.policies() {
        let mut json = policy.to_json().ok()?;
        let object = json.as_object_mut()?;
        let annotations = object
            .entry("annotations")
            .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()))
            .as_object_mut()?;
        edit(annotations);
        let policy = cedar_policy::Policy::from_json(None, json).ok()?;
        let _ = writeln!(out, "{policy}");
    }
    Some(out)
}

fn advanced(
    id: Option<RuleId>,
    shapes: &[&Shape],
    texts: &[&cedar_policy::Policy],
) -> AdvancedRule {
    AdvancedRule {
        id,
        name: shapes.iter().find_map(|shape| shape.meta.name.clone()),
        enabled: shapes.iter().any(|shape| shape.meta.enabled),
        source: texts.iter().fold(String::new(), |mut out, policy| {
            let _ = writeln!(out, "{policy}");
            out
        }),
    }
}

/// Whether `rule`'s canonical Cedar is exactly `policies`, compared on
/// Cedar's JSON form.
fn emits_exactly(rule: &Rule, policies: &[&cedar_policy::Policy]) -> bool {
    let Ok(emitted) = PolicySet::from_str(&rule.to_cedar()) else {
        return false;
    };
    let forms = |policies: &mut dyn Iterator<Item = &cedar_policy::Policy>| -> Option<Vec<String>> {
        let mut forms = policies
            .map(|policy| policy.to_json().ok().map(|json| json.to_string()))
            .collect::<Option<Vec<_>>>()?;
        forms.sort_unstable();
        Some(forms)
    };
    let (Some(emitted), Some(given)) = (
        forms(&mut emitted.policies()),
        forms(&mut policies.iter().copied()),
    ) else {
        return false;
    };
    emitted == given
}

/// The rule `shapes` would be the canonical Cedar of, if any.
fn rebuild(id: RuleId, org: OrgId, types: &Types, shapes: &[&Shape]) -> Option<Rule> {
    let first = shapes.first()?;
    let effect = match first.effect {
        CedarEffect::Permit => Effect::Allow,
        CedarEffect::Forbid => Effect::Block,
    };
    let mut who = Vec::new();
    let mut reaches = Vec::new();
    for shape in shapes {
        let subject = subject(org, types, &shape.principal)?;
        let target = target(org, types, shape)?;
        if !who.contains(&subject) {
            who.push(subject);
        }
        if !reaches.contains(&target) {
            reaches.push(target);
        }
    }
    let except = first
        .exceptions
        .iter()
        .map(|uid| types.entity(uid).map(directory_target))
        .collect::<Option<Vec<_>>>()?;
    // Ports from the policies of the first subject and target.
    let first_target = target(org, types, first)?;
    let mut ports = Vec::new();
    if effect == Effect::Allow && !matches!(first_target, Target::Internet { .. }) {
        for shape in shapes.iter().filter(|shape| {
            shape.principal == first.principal && target(org, types, shape) == Some(first_target)
        }) {
            for &(protocol, range) in &shape.grant {
                match protocol {
                    Protocol::Any if range == PortRange::ALL => {}
                    Protocol::Tcp => ports.push(PortRule::Tcp(range)),
                    Protocol::Udp => ports.push(PortRule::Udp(range)),
                    Protocol::Icmp => ports.push(PortRule::Icmp),
                    Protocol::Any => return None,
                }
            }
        }
    }
    let meta = &first.meta;
    Some(
        Rule {
            id,
            name: meta.name.clone()?,
            description: meta.description.clone().unwrap_or_default(),
            effect,
            enabled: meta.enabled,
            who: Selector {
                any_of: who,
                except,
            },
            reaches: Selector::any_of(reaches),
            ports,
            schedule: meta.schedule.clone(),
            requires: meta.requires.checks(),
        }
        .normalized(),
    )
}

const fn directory_target(entity: Entity) -> Target {
    match entity {
        Entity::Org(id) => Target::Org(id),
        Entity::Group(id) => Target::Group(id),
        Entity::User(id) => Target::User(id),
        Entity::Device(id) => Target::Device(id),
    }
}

fn subject(org: OrgId, types: &Types, scope: &ScopeConstraint) -> Option<Target> {
    match scope {
        ScopeConstraint::Any => Some(Target::Org(org)),
        ScopeConstraint::Eq(uid) | ScopeConstraint::In(uid) => {
            types.entity(uid).map(directory_target)
        }
        ScopeConstraint::Is(_) | ScopeConstraint::IsIn(..) => None,
    }
}

fn target(org: OrgId, types: &Types, shape: &Shape) -> Option<Target> {
    if shape.actions.use_exit && !shape.actions.connect {
        return match &shape.resource {
            ScopeConstraint::Eq(uid) => match types.entity(uid)? {
                Entity::Device(exit) => Some(Target::Internet { exit }),
                Entity::Org(_) | Entity::Group(_) | Entity::User(_) => None,
            },
            ScopeConstraint::Any
            | ScopeConstraint::In(_)
            | ScopeConstraint::Is(_)
            | ScopeConstraint::IsIn(..) => None,
        };
    }
    match (shape.meta.target, &shape.resource) {
        (Some(TargetMark::OwnDevices), _) => Some(Target::OwnDevices),
        (Some(TargetMark::Shared), ScopeConstraint::In(uid)) => match types.entity(uid)? {
            Entity::Group(group) => Some(Target::Shared {
                share: ShareId::new(group),
            }),
            Entity::Org(_) | Entity::User(_) | Entity::Device(_) => None,
        },
        (Some(TargetMark::Shared), _) => None,
        (None, resource) => subject(org, types, resource),
    }
}
