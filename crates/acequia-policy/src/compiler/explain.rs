//! Why one device may or may not reach another: the verdict, the policies
//! that decide it and how each one matched (what the "check access"
//! screens show).
//!
//! The deciding policies are exactly Cedar's determining policies over the
//! policies active at the instant, with the permits whose posture the
//! principal fails left out: the satisfied forbids when the pair is
//! blocked, otherwise the satisfied permits. Enabled policies inactive at
//! the instant, or whose posture the principal fails, are reported apart
//! with each condition's state.

use std::collections::HashSet;

use acequia_core::{DeviceId, PortRange, Protocol, Transport, UserId};
use cedar_policy::{Effect, PolicySet};

use super::scope::{Scope, Scoped};
use super::{Action, Compiler};
use crate::directory::Entity;
use crate::policy::CompileError;
use crate::posture::PostureCheck;
use crate::rules::RuleKey;
use crate::schedule::Timestamp;

/// The outcome of an explanation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// A rule allows the pair now.
    Allowed,
    /// A block rule matches the pair; it wins over every allow.
    BlockedByRule,
    /// No rule allows the pair (closed by default).
    NoRule,
    /// A rule would allow the pair but is outside its schedule, or the
    /// device does not meet its posture requirements.
    NotNow,
}

/// A rule's schedule at the explained instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ScheduleState {
    /// Whether the window is open.
    pub active: bool,
    /// When that changes next.
    pub next_change: Option<Timestamp>,
}

/// One policy that matches the pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The rule the policy belongs to, or the policy itself.
    pub rule: RuleKey,
    /// Cedar id of the policy.
    pub policy: String,
    /// A block (`forbid`) rather than an allow.
    pub block: bool,
    /// Protocols and ports it allows; empty for a block.
    pub grant: Vec<(Protocol, PortRange)>,
    /// From the connecting device up to the entity its principal scope
    /// names; just the device when the scope is unconstrained.
    pub principal_path: Vec<Entity>,
    /// From the target device up to the entity its resource scope names.
    pub resource_path: Vec<Entity>,
    /// For "own devices", the owner both devices share.
    pub owner: Option<UserId>,
    /// The schedule's state, when the policy has one.
    pub schedule: Option<ScheduleState>,
    /// Each required posture check and whether the connecting device meets
    /// it.
    pub requirements: Vec<(PostureCheck, bool)>,
}

/// Why `from` may or may not reach `to`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Explanation {
    /// The outcome.
    pub verdict: Verdict,
    /// The policies that decide it: the matching blocks when blocked,
    /// otherwise the matching allows; empty for [`Verdict::NoRule`] and
    /// [`Verdict::NotNow`].
    pub deciding: Vec<Finding>,
    /// Allows that match now but lose to a block.
    pub overridden: Vec<Finding>,
    /// Allows that match but whose schedule is closed or whose posture the
    /// device fails.
    pub unmet: Vec<Finding>,
    /// Allows that match now but not the asked protocol and port.
    pub other_ports: Vec<Finding>,
}

impl Compiler {
    /// Explains whether `from` may connect to `to`, over `transport` when
    /// given (any traffic otherwise), at `at` (the compiler's instant when
    /// `None`). Posture is the devices' current compliance.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks either device.
    pub fn explain(
        &self,
        from: DeviceId,
        to: DeviceId,
        transport: Option<Transport>,
        at: Option<Timestamp>,
    ) -> Result<Explanation, CompileError> {
        self.explain_action(Action::Connect, from, to, transport, at)
    }

    /// Explains whether `from` may use `exit` as exit node, at `at` (the
    /// compiler's instant when `None`).
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks either device.
    pub fn explain_exit(
        &self,
        from: DeviceId,
        exit: DeviceId,
        at: Option<Timestamp>,
    ) -> Result<Explanation, CompileError> {
        self.explain_action(Action::UseExit, from, exit, None, at)
    }

    fn explain_action(
        &self,
        action: Action,
        from: DeviceId,
        to: DeviceId,
        transport: Option<Transport>,
        at: Option<Timestamp>,
    ) -> Result<Explanation, CompileError> {
        let (source, target) = (self.position(from)?, self.position(to)?);
        let at = at.or(self.at);
        let mut explanation = Explanation {
            verdict: Verdict::NoRule,
            deciding: Vec::new(),
            overridden: Vec::new(),
            unmet: Vec::new(),
            other_ports: Vec::new(),
        };
        if source == target {
            return Ok(explanation);
        }
        let index = &*self.index;
        let rules = self.rules();
        let admits_action = |position: usize| {
            let actions = rules.shapes[position].actions;
            match action {
                Action::Connect => actions.connect,
                Action::UseExit => actions.use_exit,
            }
        };
        // Policies whose scopes and native clauses match, ignoring schedule
        // and posture.
        let candidates: Vec<&Scoped> = self
            .enabled
            .iter()
            .flatten()
            .filter(|scoped| admits_action(scoped.shape))
            .filter(|scoped| {
                scoped.principal.contains(index, source)
                    && !scoped.excepted(index, source)
                    && scoped.resource.contains(index, target)
                    && (!scoped.same_owner || index.same_owner(source, target))
            })
            .collect();
        let satisfied = self.satisfied_conditions(action, source, target, &candidates);
        let compliance = index.compliance(source);

        let mut forbids = Vec::new();
        let mut permits_now = Vec::new();
        for scoped in candidates {
            let shape = &rules.shapes[scoped.shape];
            if scoped.conditional && !satisfied.contains(&scoped.shape) {
                continue;
            }
            let active = shape.meta.active_at(at);
            let finding = self.finding(scoped, source, target, at);
            if shape.effect == Effect::Forbid {
                if active {
                    forbids.push(finding);
                }
                continue;
            }
            let grants = transport.is_none_or(|transport| {
                shape
                    .grant
                    .iter()
                    .any(|&(protocol, ports)| admits(protocol, ports, transport))
            });
            if !active || !scoped.requires.satisfied_by(compliance) {
                if grants {
                    explanation.unmet.push(finding);
                }
            } else if grants {
                permits_now.push(finding);
            } else {
                explanation.other_ports.push(finding);
            }
        }
        if !forbids.is_empty() {
            explanation.verdict = Verdict::BlockedByRule;
            explanation.deciding = forbids;
            explanation.overridden = permits_now;
        } else if !permits_now.is_empty() {
            explanation.verdict = Verdict::Allowed;
            explanation.deciding = permits_now;
        } else if !explanation.unmet.is_empty() {
            explanation.verdict = Verdict::NotNow;
        }
        Ok(explanation)
    }

    /// Shape positions of the conditional `candidates` whose clauses Cedar
    /// finds satisfied for the pair, each evaluated on its own.
    fn satisfied_conditions(
        &self,
        action: Action,
        from: u32,
        to: u32,
        candidates: &[&Scoped],
    ) -> HashSet<usize> {
        let rules = self.rules();
        let conditional: Vec<usize> = candidates
            .iter()
            .filter(|scoped| scoped.conditional)
            .map(|scoped| scoped.shape)
            .collect();
        if conditional.is_empty() {
            return HashSet::new();
        }
        let policies: Vec<&cedar_policy::Policy> = rules.set.policies().collect();
        let mut literals: Vec<u32> = conditional
            .iter()
            .flat_map(|&shape| &rules.shapes[shape].literals)
            .filter_map(|literal| self.index.resolve(&rules.types, literal))
            .collect();
        let owner_keys = conditional
            .iter()
            .any(|&shape| rules.shapes[shape].reads_owner);
        if owner_keys {
            let owners: Vec<u32> = literals
                .iter()
                .filter(|&&literal| self.index.is_device(literal))
                .filter_map(|&device| self.index.owner(device))
                .collect();
            literals.extend(owners);
        }
        literals.sort_unstable();
        literals.dedup();
        let mut satisfied = HashSet::new();
        // Permits and forbids apart: Cedar reports only the forbids when
        // one is satisfied.
        for effect in [Effect::Permit, Effect::Forbid] {
            let of_effect: Vec<usize> = conditional
                .iter()
                .copied()
                .filter(|&shape| rules.shapes[shape].effect == effect)
                .collect();
            if of_effect.is_empty() {
                continue;
            }
            let set =
                PolicySet::from_policies(of_effect.iter().map(|&shape| policies[shape].clone()))
                    .expect("invariant: policies of one set have distinct ids");
            let Some(response) = self.ask_with(action, from, to, &set, &literals, owner_keys)
            else {
                continue;
            };
            satisfied.extend(response.diagnostics().reason().filter_map(|id| {
                of_effect
                    .iter()
                    .copied()
                    .find(|&shape| rules.shapes[shape].id == *id)
            }));
        }
        satisfied
    }

    fn finding(&self, scoped: &Scoped, from: u32, to: u32, at: Option<Timestamp>) -> Finding {
        let index = &*self.index;
        let shape = &self.rules().shapes[scoped.shape];
        let path = |device: u32, scope: Scope| -> Vec<Entity> {
            let positions = match scope {
                Scope::Members(entity) => index.path(device, entity).unwrap_or_default(),
                Scope::All | Scope::Empty => vec![device],
            };
            positions
                .into_iter()
                .map(|at| Entity::from(index.entity(at)))
                .collect()
        };
        let owner = if scoped.same_owner {
            index
                .owner(from)
                .and_then(|owner| match index.entity(owner) {
                    crate::directory::EntityRef::User(user) => Some(user),
                    _ => None,
                })
        } else {
            None
        };
        let compliance = index.compliance(from);
        Finding {
            rule: RuleKey::of(shape),
            policy: shape.id.to_string(),
            block: shape.effect == Effect::Forbid,
            grant: shape.grant.clone(),
            principal_path: path(from, scoped.principal),
            resource_path: path(to, scoped.resource),
            owner,
            schedule: shape.meta.schedule.as_ref().map(|schedule| ScheduleState {
                active: at.is_some_and(|at| schedule.is_active(at)),
                next_change: at.and_then(|at| schedule.next_change(at)),
            }),
            requirements: scoped
                .requires
                .checks()
                .into_iter()
                .map(|check| (check, compliance.satisfies(check)))
                .collect(),
        }
    }
}

/// Whether a grant of `protocol` on `ports` admits `transport`.
pub(super) fn admits(protocol: Protocol, ports: PortRange, transport: Transport) -> bool {
    match (protocol, transport) {
        (Protocol::Any, _) | (Protocol::Icmp, Transport::Icmp) => true,
        (Protocol::Tcp, Transport::Tcp(port)) | (Protocol::Udp, Transport::Udp(port)) => {
            ports.contains(port)
        }
        (Protocol::Tcp | Protocol::Udp | Protocol::Icmp, _) => false,
    }
}
