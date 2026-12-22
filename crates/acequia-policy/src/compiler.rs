//! A policy evaluated against a directory, kept current in place.
//!
//! Each `permit` and `forbid` is resolved to the device sets its principal
//! and resource scopes admit ([`Scope`]), using the directory's membership
//! index. A node's candidates are then only the devices some
//! applicable `permit` could pair it with; every other device is denied by
//! default without evaluation. A candidate pair is decided from the scopes
//! alone when every policy in scope for it is unconditional, and by Cedar
//! when a `when` / `unless` clause could change the outcome, so the result
//! is exactly Cedar's.
//!
//! The clauses the rule editor emits are evaluated natively, not by Cedar:
//! exceptions (`unless { principal in E || ... }`) test the principal's
//! ancestors, and "own devices" compares the owners the index keeps, with
//! the owner's other devices as candidates. Disabled policies and policies
//! outside their `@schedule` at the compiler's instant are left out; a
//! policy's `@requires` narrows its principals to the devices whose
//! [`Compliance`](crate::Compliance) meets it.
//!
//! Inbound rules name a group or organization instead of each device when a
//! permit's principal is a whole group or organization (with no members from
//! other organizations), it has no conditions, owner relation, posture
//! requirements or exception holding one of its members (an exception
//! without such members excepts nothing), and every member it would admit
//! wrongly is absent from the node's peers. A node only admits packets from
//! its peers, so a member denied by a `forbid` only breaks the group rule
//! when the node may still reach it.
//!
//! Cedar is given, per request, only the entities a conditional policy can
//! look at: the two devices and the entities the policies name, each with
//! its transitive ancestors from the index as parents (and, when a clause
//! reads `owner`, the devices' owners). Cedar's own entity store recomputes
//! its transitive closure over every entity on each change (100 to 200 ms
//! per changed entity at 100k devices), which would undo the in-place
//! updates.

mod affected;
mod directed;
mod exit;
mod explain;
mod impact;
mod scope;

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::{Arc, PoisonError, RwLock};

use acequia_core::{DeviceId, InboundRule, Subject};
use cedar_policy::{
    Authorizer, Context, Effect, Entities, EntityUid, PolicyId, PolicySet, Request, Response,
};
use rayon::prelude::*;

use affected::edited_policies;
pub use affected::{Affected, Change};
pub use directed::{DirectedView, NetmapView, TaggedRule};
pub use explain::{Explanation, Finding, ScheduleState, Verdict};
pub use impact::{Impact, ImpactOptions, OutboundSize, PairChange};
use scope::{Scope, Scoped};

use crate::directory::{Directory, EntityRef, Index, device_entity};
use crate::policy::{CompileError, Grant, NodeView, Policy, Rules};
use crate::schedule::Timestamp;

/// What a policy lets the principal do to the resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Action {
    /// Open connections (`connect`).
    Connect,
    /// Send internet traffic through the resource as exit node
    /// (`use_exit`).
    UseExit,
}

/// Source a group-subject inbound rule can name.
#[derive(Clone, Copy, Debug)]
enum GroupSubject {
    /// A group or organization whose members all belong to its organization.
    Whole(Subject),
    /// Every device: one rule per organization.
    AllOrgs,
}

#[derive(Debug)]
struct Permit {
    scoped: Scoped,
    subject: Option<GroupSubject>,
}

/// The active policies of one action.
#[derive(Debug, Default)]
struct Layer {
    permits: Vec<Permit>,
    forbids: Vec<Scoped>,
    permit_by_id: HashMap<PolicyId, usize>,
}

impl Layer {
    fn push(&mut self, scoped: Scoped, effect: Effect, index: &Index) {
        match effect {
            Effect::Permit => self.permits.push(Permit {
                subject: group_subject(&scoped, index),
                scoped,
            }),
            Effect::Forbid => self.forbids.push(scoped),
        }
    }
}

/// How a view names the sources of its inbound rules.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RuleForm {
    /// One rule per peer device.
    PerDevice,
    /// Group and organization rules where they are exact.
    Grouped,
}

/// Which side of a pair the node under compilation is.
#[derive(Clone, Copy, Debug)]
enum Direction {
    /// The other device connects to the node: it is the principal.
    Inbound,
    /// The node connects to the other device: it is the resource.
    Outbound,
}

/// A [`Policy`] bound to a [`Directory`] at an instant, with the index
/// every node's compilation shares. Build it with [`Policy::compiler`] or
/// [`Policy::compiler_at`] and keep it current with [`Compiler::update`]
/// and [`Compiler::set_instant`].
pub struct Compiler {
    policy: Policy,
    /// Shared with the compilers [`Compiler::with_policy`] makes; copied on
    /// the first update while one is alive.
    index: Arc<Index>,
    at: Option<Timestamp>,
    authorizer: Authorizer,
    connect: Layer,
    exit: Layer,
    /// Every enabled policy, active or not, by shape position: what
    /// explanations look at.
    enabled: Vec<Option<Scoped>>,
    /// Active policies whose clauses Cedar evaluates.
    conditional: PolicySet,
    /// Entities the active conditional policies name, sorted: every Cedar
    /// request carries them.
    literals: Vec<u32>,
    /// A Cedar-evaluated clause reads `owner`: answers also depend on the
    /// owners of the two devices.
    owner_keys: bool,
    /// Cedar's answers on the conditional `connect` policies by pair key,
    /// shared by the single-pair queries ([`Compiler::allows`]); cleared on
    /// every update, since literal memberships may have moved.
    answers: RwLock<HashMap<PairKey, Answer>>,
}

impl std::fmt::Debug for Compiler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Compiler")
            .field("devices", &self.index.devices().len())
            .field("at", &self.at)
            .field("connect", &self.connect)
            .field("exit", &self.exit)
            .finish_non_exhaustive()
    }
}

impl Compiler {
    pub(crate) fn new(
        policy: Policy,
        directory: &Directory,
        at: Option<Timestamp>,
    ) -> Result<Self, CompileError> {
        let index = Index::new(directory, &policy.rules().types)?;
        Ok(Self::bind(policy, Arc::new(index), at))
    }

    fn bind(policy: Policy, index: Arc<Index>, at: Option<Timestamp>) -> Self {
        let mut compiler = Self {
            policy,
            index,
            at,
            authorizer: Authorizer::new(),
            connect: Layer::default(),
            exit: Layer::default(),
            enabled: Vec::new(),
            conditional: PolicySet::new(),
            literals: Vec::new(),
            owner_keys: false,
            answers: RwLock::default(),
        };
        compiler.resolve_policies();
        compiler
    }

    /// A compiler of `policy` over the same directory and instant, sharing
    /// this one's index: what a candidate policy would give, for
    /// [`Compiler::impact`] and previews. Costs as much as resolving the
    /// policies, not the directory.
    #[must_use]
    pub fn with_policy(&self, policy: &Policy) -> Self {
        Self::bind(policy.clone(), Arc::clone(&self.index), self.at)
    }

    /// Brings the compiler to `policy` over `directory` in place and returns
    /// the devices whose view may have changed: exactly what
    /// [`Compiler::affected_since`] lists between a compiler of the previous
    /// state and a fresh compiler of the new one, which this compiler then
    /// equals.
    ///
    /// `changes` must list every entity whose entry was added, removed or
    /// edited (a device's posture compliance included), and
    /// [`Change::Policy`] when `policy` differs from the current one. Work
    /// is proportional to the changed entities, their descendants and the
    /// member rows they touch, not to the directory.
    ///
    /// # Errors
    ///
    /// [`CompileError::Directory`] when the changed entries name unknown
    /// entities, a removed entity is still named by an entry `changes` does
    /// not list, or groups would be nested in a cycle. The compiler is left
    /// as it was.
    pub fn update(
        &mut self,
        policy: &Policy,
        directory: &Directory,
        changes: &[Change],
    ) -> Result<BTreeSet<DeviceId>, CompileError> {
        Ok(self
            .update_by_direction(policy, directory, changes)?
            .into_keys()
            .collect())
    }

    /// [`Compiler::update`], telling for each affected device which side of
    /// its view may have changed: exactly what
    /// [`Compiler::affected_by_direction_since`] reports between a compiler
    /// of the previous state and a fresh compiler of the new one.
    ///
    /// # Errors
    ///
    /// As [`Compiler::update`].
    pub fn update_by_direction(
        &mut self,
        policy: &Policy,
        directory: &Directory,
        changes: &[Change],
    ) -> Result<BTreeMap<DeviceId, Affected>, CompileError> {
        let edited = edited_policies(
            (self.rules(), self.at),
            (policy.rules(), self.at),
            changes.contains(&Change::Policy),
        );
        let entities = changes
            .iter()
            .filter_map(|&change| match change {
                Change::Device(id) => Some(EntityRef::Device(id)),
                Change::User(id) => Some(EntityRef::User(id)),
                Change::Group(id) => Some(EntityRef::Group(id)),
                Change::Policy => None,
            })
            .collect();
        let mut affected = BTreeMap::new();
        self.collect_affected(changes, &edited, &mut affected);
        Arc::make_mut(&mut self.index).update(directory, &policy.rules().types, entities)?;
        self.policy = policy.clone();
        Ok(self.rebound(changes, &edited, affected))
    }

    /// Moves the compiler to instant `at`: policies whose schedule opens or
    /// closes in between change, as if edited. Returns the devices whose
    /// view may have changed, as [`Compiler::update_by_direction`] does.
    pub fn set_instant(&mut self, at: Timestamp) -> BTreeMap<DeviceId, Affected> {
        let edited = edited_policies((self.rules(), self.at), (self.rules(), Some(at)), false);
        let mut affected = BTreeMap::new();
        self.collect_affected(&[], &edited, &mut affected);
        self.at = Some(at);
        self.rebound(&[], &edited, affected)
    }

    /// Resolves the policies again after the index, policy or instant
    /// moved, and completes the affected set with the new state.
    fn rebound(
        &mut self,
        changes: &[Change],
        edited: &HashSet<PolicyId>,
        mut affected: BTreeMap<DeviceId, Affected>,
    ) -> BTreeMap<DeviceId, Affected> {
        self.resolve_policies();
        self.answers
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.collect_affected(changes, edited, &mut affected);
        affected.retain(|&device, _| self.index.device_position(device).is_some());
        affected
    }

    /// The policy this compiler evaluates.
    #[must_use]
    pub const fn policy(&self) -> &Policy {
        &self.policy
    }

    /// The instant schedules are evaluated at; `None` leaves every
    /// scheduled policy inactive.
    #[must_use]
    pub const fn instant(&self) -> Option<Timestamp> {
        self.at
    }

    /// The first instant after `after` at which an enabled policy's
    /// schedule opens or closes ([`Policy::next_boundary`]).
    #[must_use]
    pub fn next_boundary(&self, after: Timestamp) -> Option<Timestamp> {
        self.policy.next_boundary(after)
    }

    /// Devices transitively in `group`; none when the directory lacks it.
    #[must_use]
    pub fn devices_in(&self, group: acequia_core::GroupId) -> BTreeSet<DeviceId> {
        self.index
            .group_position(group)
            .map(|at| {
                self.index
                    .members(at)
                    .iter()
                    .map(|&device| self.index.device(device))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn rules(&self) -> &Rules {
        self.policy.rules()
    }

    const fn layer(&self, action: Action) -> &Layer {
        match action {
            Action::Connect => &self.connect,
            Action::UseExit => &self.exit,
        }
    }

    fn action_uid(&self, action: Action) -> &EntityUid {
        match action {
            Action::Connect => &self.rules().connect,
            Action::UseExit => &self.rules().use_exit,
        }
    }

    /// Resolves every enabled policy's scopes against the current index and
    /// sorts the active ones into layers. Cheap (one lookup per scope), so
    /// it runs after every update instead of tracking which scopes a change
    /// could move.
    fn resolve_policies(&mut self) {
        let rules = self.policy.rules();
        let index = &*self.index;
        let mut connect = Layer::default();
        let mut exit = Layer::default();
        let mut enabled = Vec::with_capacity(rules.shapes.len());
        let mut conditional = Vec::new();
        let mut literals = Vec::new();
        let mut owner_keys = false;
        for ((position, shape), policy) in rules.shapes.iter().enumerate().zip(rules.set.policies())
        {
            if !shape.meta.enabled {
                enabled.push(None);
                continue;
            }
            let scoped = Scoped::resolve(position, shape, index, &rules.types);
            if shape.meta.active_at(self.at) {
                if shape.actions.connect {
                    connect.push(scoped.clone(), shape.effect, index);
                }
                if shape.actions.use_exit {
                    exit.push(scoped.clone(), shape.effect, index);
                }
                if shape.conditional && (shape.actions.connect || shape.actions.use_exit) {
                    conditional.push(policy.clone());
                    owner_keys |= shape.reads_owner;
                    literals.extend(
                        shape
                            .literals
                            .iter()
                            .filter_map(|literal| index.resolve(&rules.types, literal)),
                    );
                }
            }
            enabled.push(Some(scoped));
        }
        for layer in [&mut connect, &mut exit] {
            layer.permit_by_id = (0..)
                .zip(&layer.permits)
                .map(|(position, permit)| (rules.shapes[permit.scoped.shape].id.clone(), position))
                .collect();
        }
        if owner_keys {
            // A clause may compare an owner with a named device's owner.
            let owners: Vec<u32> = literals
                .iter()
                .filter(|&&literal| index.is_device(literal))
                .filter_map(|&device| index.owner(device))
                .collect();
            literals.extend(owners);
        }
        literals.sort_unstable();
        literals.dedup();
        self.conditional = PolicySet::from_policies(conditional)
            .expect("invariant: policies of one set have distinct ids");
        self.literals = literals;
        self.owner_keys = owner_keys;
        self.enabled = enabled;
        self.connect = connect;
        self.exit = exit;
    }

    /// The view of every device, computed in parallel.
    #[must_use]
    pub fn views(&self) -> BTreeMap<DeviceId, NodeView> {
        self.views_at(self.index.devices().to_vec())
    }

    /// The views of `nodes`, computed in parallel; what the coordinator
    /// recomputes after [`Compiler::affected_since`].
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] for the first node the directory lacks.
    pub fn views_of(
        &self,
        nodes: impl IntoIterator<Item = DeviceId>,
    ) -> Result<BTreeMap<DeviceId, NodeView>, CompileError> {
        let positions = self.positions(nodes)?;
        Ok(self.views_at(positions))
    }

    fn positions(
        &self,
        nodes: impl IntoIterator<Item = DeviceId>,
    ) -> Result<Vec<u32>, CompileError> {
        nodes.into_iter().map(|node| self.position(node)).collect()
    }

    fn views_at(&self, positions: Vec<u32>) -> BTreeMap<DeviceId, NodeView> {
        self.par_map(positions, |node, scratch| {
            self.view_at(node, RuleForm::Grouped, scratch)
        })
    }

    /// `compute` for every node of `positions`, in parallel.
    fn par_map<T: Send>(
        &self,
        positions: Vec<u32>,
        compute: impl Fn(u32, &mut Scratch) -> T + Sync,
    ) -> BTreeMap<DeviceId, T> {
        // Each split of the work allocates per-device marks; bound the
        // number of splits so that cost stays below the views themselves.
        let min_len = positions.len() / (rayon::current_num_threads() * 64);
        let views: Vec<(DeviceId, T)> = positions
            .into_par_iter()
            .with_min_len(min_len.max(1))
            .map_init(Scratch::default, |scratch, node| {
                (self.index.device(node), compute(node, scratch))
            })
            .collect();
        views.into_iter().collect()
    }

    /// The view of `node`.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks `node`.
    pub fn view(&self, node: DeviceId) -> Result<NodeView, CompileError> {
        let at = self.position(node)?;
        Ok(self.view_at(at, RuleForm::Grouped, &mut Scratch::default()))
    }

    /// The view of `node` with one inbound rule per peer device, never naming
    /// groups or organizations: for nodes that cannot trust the owner and
    /// groups of their peer entries.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks `node`.
    pub fn view_per_device(&self, node: DeviceId) -> Result<NodeView, CompileError> {
        let at = self.position(node)?;
        Ok(self.view_at(at, RuleForm::PerDevice, &mut Scratch::default()))
    }

    fn position(&self, node: DeviceId) -> Result<u32, CompileError> {
        self.index
            .device_position(node)
            .ok_or(CompileError::UnknownNode(node))
    }

    fn grant(&self, permit: usize) -> &Grant {
        &self.rules().shapes[self.connect.permits[permit].scoped.shape].grant
    }

    /// The access rule a `connect` permit belongs to.
    fn permit_rule(&self, permit: usize) -> Option<crate::rules::RuleId> {
        self.rules().shapes[self.connect.permits[permit].scoped.shape]
            .meta
            .rule
    }

    fn view_at(&self, node: u32, form: RuleForm, scratch: &mut Scratch) -> NodeView {
        let index = &*self.index;
        let epoch = scratch.begin(index.slot_count());
        self.select_policies(node, scratch);
        let Scratch {
            seen_inbound,
            seen_outbound,
            peer,
            candidates,
            peers,
            decision,
            admitted,
            denied,
            inbound_permits,
            outbound_permits,
            inbound_forbids,
            outbound_forbids,
            grouped,
            ..
        } = scratch;

        for &permit in inbound_permits.iter() {
            let others =
                self.connect.permits[permit]
                    .scoped
                    .others(index, node, Direction::Inbound);
            for &sender in others {
                if sender != node && seen_inbound[sender as usize] != epoch {
                    seen_inbound[sender as usize] = epoch;
                    candidates.push(sender);
                }
            }
        }
        for &sender in candidates.iter() {
            self.decide(
                sender,
                node,
                Direction::Inbound,
                inbound_permits,
                inbound_forbids,
                decision,
            );
            if decision.matched.is_empty() {
                denied.push(sender);
                continue;
            }
            peer[sender as usize] = epoch;
            peers.push(sender);
            admitted.extend(decision.matched.iter().map(|&permit| (sender, permit)));
        }

        candidates.clear();
        for &permit in outbound_permits.iter() {
            let others =
                self.connect.permits[permit]
                    .scoped
                    .others(index, node, Direction::Outbound);
            for &target in others {
                let at = target as usize;
                if target != node && peer[at] != epoch && seen_outbound[at] != epoch {
                    seen_outbound[at] = epoch;
                    candidates.push(target);
                }
            }
        }
        for &target in candidates.iter() {
            self.decide(
                node,
                target,
                Direction::Outbound,
                outbound_permits,
                outbound_forbids,
                decision,
            );
            if !decision.matched.is_empty() {
                peer[target as usize] = epoch;
                peers.push(target);
            }
        }

        if form == RuleForm::Grouped {
            let is_peer = |device: u32| peer[device as usize] == epoch;
            grouped.extend(
                inbound_permits
                    .iter()
                    .copied()
                    .filter(|&permit| self.groupable(permit, admitted, denied, is_peer)),
            );
        }
        let mut rules_out = BTreeSet::new();
        for &(sender, permit) in admitted.iter() {
            if !grouped.contains(&permit) {
                let from = Subject::Device(index.device(sender));
                rules_out.extend(rules(from, self.grant(permit)));
            }
        }
        for &permit in grouped.iter() {
            self.add_group_rules(permit, node, &mut rules_out);
        }

        peers.sort_unstable();
        NodeView {
            peers: peers.iter().map(|&device| index.device(device)).collect(),
            rules: rules_out,
        }
    }

    /// Lists the `connect` permits and forbids whose scope admits `node` on
    /// either side.
    fn select_policies(&self, node: u32, scratch: &mut Scratch) {
        let index = &*self.index;
        for (position, permit) in (0..).zip(&self.connect.permits) {
            if permit.scoped.holds(index, node, Direction::Inbound) {
                scratch.inbound_permits.push(position);
            }
            if permit.scoped.holds(index, node, Direction::Outbound) {
                scratch.outbound_permits.push(position);
            }
        }
        for (position, forbid) in (0..).zip(&self.connect.forbids) {
            if forbid.holds(index, node, Direction::Inbound) {
                scratch.inbound_forbids.push(position);
            }
            if forbid.holds(index, node, Direction::Outbound) {
                scratch.outbound_forbids.push(position);
            }
        }
    }

    /// `connect` permits (positions) that let `from` connect to `to`, into
    /// `decision.matched`; empty when the pair is denied. `permits` and
    /// `forbids` are the policies whose scope already holds the node's side
    /// of the pair.
    fn decide(
        &self,
        from: u32,
        to: u32,
        direction: Direction,
        permits: &[usize],
        forbids: &[usize],
        decision: &mut Decision,
    ) {
        let Decision { matched, cache, .. } = decision;
        self.decide_with(
            Action::Connect,
            from,
            to,
            direction,
            permits,
            forbids,
            matched,
            cache,
        );
    }

    /// [`Compiler::decide`] for any action, with any store of Cedar's
    /// answers.
    #[expect(
        clippy::too_many_arguments,
        reason = "the action, the pair, its side, its policies and the answer store are all inputs of one decision"
    )]
    fn decide_with(
        &self,
        action: Action,
        from: u32,
        to: u32,
        direction: Direction,
        permits: &[usize],
        forbids: &[usize],
        matched: &mut Vec<usize>,
        answers: &mut impl Answers,
    ) {
        matched.clear();
        let index = &*self.index;
        let layer = self.layer(action);
        let in_scope = |scoped: &Scoped| scoped.admits_other(index, from, to, direction);

        let mut conditional_forbid = false;
        for forbid in forbids.iter().map(|&forbid| &layer.forbids[forbid]) {
            if in_scope(forbid) {
                if !forbid.conditional {
                    return;
                }
                conditional_forbid = true;
            }
        }
        let mut conditional_permit = false;
        for &position in permits {
            let permit = &layer.permits[position].scoped;
            if in_scope(permit) {
                if permit.conditional {
                    conditional_permit = true;
                } else {
                    matched.push(position);
                }
            }
        }
        if (conditional_permit || (conditional_forbid && !matched.is_empty()))
            && !self.conditional(action, from, to, answers, matched)
        {
            matched.clear();
        }
    }

    /// The permits and forbids of `action` that admit `from` as principal:
    /// what [`Compiler::decide_with`] takes for a pair seen from `from`.
    fn principal_policies(&self, action: Action, from: u32) -> (Vec<usize>, Vec<usize>) {
        let index = &*self.index;
        let layer = self.layer(action);
        let permits = (0..)
            .zip(&layer.permits)
            .filter(|(_, permit)| permit.scoped.holds(index, from, Direction::Outbound))
            .map(|(position, _)| position)
            .collect();
        let forbids = (0..)
            .zip(&layer.forbids)
            .filter(|(_, forbid)| forbid.holds(index, from, Direction::Outbound))
            .map(|(position, _)| position)
            .collect();
        (permits, forbids)
    }

    /// Cedar's answer on the conditional policies for `from` doing `action`
    /// to `to`: adds the satisfied conditional permits whose posture `from`
    /// meets to `matched`, or returns `false` when a conditional forbid is
    /// satisfied.
    ///
    /// Policies can only tell two devices apart by which entities they name
    /// each device is equal to or `in` (devices are never ancestors and a
    /// pair never joins a device with itself) and, when a clause reads
    /// `owner`, by which named entities their owners are or are in and
    /// whether the owners are the same; so the answer is a function of the
    /// [`PairKey`] and is asked once per key.
    fn conditional(
        &self,
        action: Action,
        from: u32,
        to: u32,
        answers: &mut impl Answers,
        matched: &mut Vec<usize>,
    ) -> bool {
        let answer = if let Some(key) = self.pair_key(from, to) {
            answers.answer(key, || self.authorize_conditional(action, from, to))
        } else {
            Cow::Owned(self.authorize_conditional(action, from, to))
        };
        match answer.as_ref() {
            Some(permits) => {
                let compliance = self.index.compliance(from);
                let layer = self.layer(action);
                matched.extend(permits.iter().copied().filter(|&permit| {
                    layer.permits[permit]
                        .scoped
                        .requires
                        .satisfied_by(compliance)
                }));
                true
            }
            None => false,
        }
    }

    /// Which entities the conditional policies name `entity` is equal to or
    /// `in` (bit `n` for the `n`th literal); `None` past 128 literals, when
    /// every pair is asked on its own.
    fn signature(&self, entity: u32) -> Option<u128> {
        if self.literals.len() > 128 {
            return None;
        }
        Some(
            self.index
                .ancestors(entity)
                .iter()
                .filter_map(|ancestor| self.literals.binary_search(ancestor).ok())
                .fold(0, |signature, bit| signature | (1 << bit)),
        )
    }

    fn pair_key(&self, from: u32, to: u32) -> Option<PairKey> {
        let mut key = PairKey {
            from: self.signature(from)?,
            to: self.signature(to)?,
            owners: OwnerKey::default(),
        };
        if self.owner_keys {
            let owner = |device: u32| -> Option<Option<u128>> {
                self.index
                    .owner(device)
                    .map(|owner| self.signature(owner))
                    .map_or(Some(None), |signature| signature.map(Some))
            };
            key.owners = OwnerKey {
                from: owner(from)?,
                to: owner(to)?,
                same: self.index.same_owner(from, to),
            };
        }
        Some(key)
    }

    /// Asks Cedar about the active conditional policies alone: the
    /// satisfied conditional permits of `action` (positions), or `None` when
    /// a conditional forbid is satisfied. Each policy is evaluated on its
    /// own, so combining this with the natively decided policies gives
    /// Cedar's answer for the whole set.
    fn authorize_conditional(&self, action: Action, from: u32, to: u32) -> Answer {
        let response = self.ask(action, from, to, &self.conditional)?;
        let layer = self.layer(action);
        response
            .diagnostics()
            .reason()
            .map(|id| layer.permit_by_id.get(id).copied())
            .collect()
    }

    fn ask(&self, action: Action, from: u32, to: u32, set: &PolicySet) -> Option<Response> {
        self.ask_with(action, from, to, set, &self.literals, self.owner_keys)
    }

    /// [`Compiler::ask`] with the request carrying `literals` (sorted), and
    /// owners when `owner_keys`.
    fn ask_with(
        &self,
        action: Action,
        from: u32,
        to: u32,
        set: &PolicySet,
        literals: &[u32],
        owner_keys: bool,
    ) -> Option<Response> {
        let (from_id, to_id) = (self.index.device(from), self.index.device(to));
        let rules = self.rules();
        let request = Request::new(
            rules.types.device(from_id),
            self.action_uid(action).clone(),
            rules.types.device(to_id),
            Context::empty(),
            Some(&rules.schema),
        );
        let request = match request {
            Ok(request) => request,
            Err(error) => {
                tracing::error!(from = %from_id, to = %to_id, %error, "policy request rejected by the schema");
                return None;
            }
        };
        let entities = self.request_entities(from, to, literals, owner_keys)?;
        let response = self.authorizer.is_authorized(&request, set, &entities);
        for error in response.diagnostics().errors() {
            tracing::warn!(from = %from_id, to = %to_id, %error, "policy evaluation error; policy skipped");
        }
        Some(response)
    }

    /// What Cedar needs to evaluate a request from `from` to `to`: both
    /// devices and the entities the policies name, each with its transitive
    /// ancestors as parents, and when a clause reads `owner` the devices'
    /// `owner` attributes and the owners themselves. Conditions can only
    /// reach entities through the principal, the resource, literals and
    /// owners, so evaluation over these equals evaluation over the whole
    /// directory.
    fn request_entities(
        &self,
        from: u32,
        to: u32,
        literals: &[u32],
        owner_keys: bool,
    ) -> Option<Entities> {
        let index = &*self.index;
        let entity = |at: u32| -> Option<cedar_policy::Entity> {
            let parents = index
                .ancestors(at)
                .iter()
                .filter(|&&ancestor| ancestor != at)
                .map(|&ancestor| index.uid(ancestor).cloned())
                .collect::<Option<HashSet<_>>>()?;
            let uid = index.uid(at)?.clone();
            if owner_keys && index.is_device(at) {
                let owner = index.owner(at).and_then(|owner| index.uid(owner)).cloned();
                Some(device_entity(uid, owner, parents))
            } else {
                Some(cedar_policy::Entity::new_no_attrs(uid, parents))
            }
        };
        let mut positions = Vec::with_capacity(4 + literals.len());
        positions.extend([from, to]);
        positions.extend_from_slice(literals);
        if owner_keys {
            positions.extend(index.owner(from));
            positions.extend(index.owner(to));
        }
        positions.sort_unstable();
        positions.dedup();
        let entities = positions
            .into_iter()
            .map(entity)
            .collect::<Option<Vec<_>>>()?;
        match Entities::from_entities(entities, None) {
            Ok(entities) => Some(entities),
            Err(error) => {
                tracing::error!(%error, "cannot assemble the entities of a policy request");
                None
            }
        }
    }

    /// Whether `permit`'s inbound rules can name its whole principal group
    /// or organization: it admits some sender, and no member it does not
    /// admit (denied by a forbid) is a peer of the node anyway.
    fn groupable(
        &self,
        permit: usize,
        admitted: &[(u32, usize)],
        denied: &[u32],
        is_peer: impl Fn(u32) -> bool,
    ) -> bool {
        let principal = self.connect.permits[permit].scoped.principal;
        self.connect.permits[permit].subject.is_some()
            && admitted.iter().any(|&(_, admits)| admits == permit)
            && !denied
                .iter()
                .any(|&sender| is_peer(sender) && principal.contains(&self.index, sender))
    }

    fn add_group_rules(&self, permit: usize, node: u32, out: &mut BTreeSet<InboundRule>) {
        let grant = self.grant(permit);
        match self.connect.permits[permit].subject {
            Some(GroupSubject::Whole(subject)) => out.extend(rules(subject, grant)),
            Some(GroupSubject::AllOrgs) => {
                let node_org = self.index.device(node).org();
                for (org, devices) in self.index.orgs_with_devices() {
                    if org != node_org || devices > 1 {
                        out.extend(rules(Subject::Org(org), grant));
                    }
                }
            }
            None => {}
        }
    }
}

/// The group subject a permit's principal scope allows, if any.
fn group_subject(scoped: &Scoped, index: &Index) -> Option<GroupSubject> {
    if scoped.conditional || !scoped.admits_whole_principal(index) {
        return None;
    }
    match scoped.principal {
        Scope::All => Some(GroupSubject::AllOrgs),
        Scope::Members(entity) => {
            let subject = match index.entity(entity) {
                EntityRef::Group(group) => Subject::Group(group),
                EntityRef::Org(org) => Subject::Org(org),
                EntityRef::Device(_) | EntityRef::User(_) => return None,
            };
            index
                .is_pure(entity)
                .then_some(GroupSubject::Whole(subject))
        }
        Scope::Empty => None,
    }
}

fn rules(from: Subject, grant: &Grant) -> impl Iterator<Item = InboundRule> + '_ {
    grant.iter().map(move |&(protocol, ports)| InboundRule {
        from,
        protocol,
        ports,
    })
}

/// What Cedar's answer on the conditional policies for a pair depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct PairKey {
    from: u128,
    to: u128,
    owners: OwnerKey,
}

/// The owners' part of a [`PairKey`]; constant unless a clause reads
/// `owner`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
struct OwnerKey {
    from: Option<u128>,
    to: Option<u128>,
    same: bool,
}

/// Cedar's answer on the conditional policies for one pair: the satisfied
/// conditional permits (positions), or `None` when a conditional forbid is
/// satisfied.
type Answer = Option<Vec<usize>>;

/// Where answers on the conditional policies are kept, by pair key.
trait Answers {
    /// The answer for `key`, asking Cedar through `ask` when it is unknown.
    fn answer(&mut self, key: PairKey, ask: impl FnOnce() -> Answer) -> Cow<'_, Answer>;
}

impl Answers for HashMap<PairKey, Answer> {
    fn answer(&mut self, key: PairKey, ask: impl FnOnce() -> Answer) -> Cow<'_, Answer> {
        Cow::Borrowed(self.entry(key).or_insert_with(ask))
    }
}

/// The compiler's shared answers, locked only to read or insert one entry,
/// never while Cedar evaluates.
struct SharedAnswers<'a>(&'a RwLock<HashMap<PairKey, Answer>>);

impl SharedAnswers<'_> {
    /// Pair keys kept at most; the map starts over past it. Keys are few
    /// in practice (one per combination of named entities), so this only
    /// bounds a pathological policy.
    const LIMIT: usize = 1 << 16;
}

impl Answers for SharedAnswers<'_> {
    fn answer(&mut self, key: PairKey, ask: impl FnOnce() -> Answer) -> Cow<'_, Answer> {
        let known = self
            .0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&key)
            .cloned();
        if let Some(answer) = known {
            return Cow::Owned(answer);
        }
        let answer = ask();
        let mut answers = self.0.write().unwrap_or_else(PoisonError::into_inner);
        if answers.len() >= Self::LIMIT {
            answers.clear();
        }
        answers.insert(key, answer.clone());
        Cow::Owned(answer)
    }
}

/// The permits that matched a pair, and Cedar's answers on the conditional
/// policies by pair key. The caches live as long as the [`Scratch`], within
/// one computation over one compiler state.
#[derive(Debug, Default)]
struct Decision {
    matched: Vec<usize>,
    cache: HashMap<PairKey, Answer>,
    /// Answers on `use_exit` requests.
    exit_cache: HashMap<PairKey, Answer>,
}

/// Per-thread buffers reused across nodes. Per-device marks compare against
/// the current epoch, so they need no clearing between nodes.
#[derive(Debug, Default)]
struct Scratch {
    epoch: u32,
    seen_inbound: Vec<u32>,
    seen_outbound: Vec<u32>,
    peer: Vec<u32>,
    candidates: Vec<u32>,
    peers: Vec<u32>,
    decision: Decision,
    /// Inbound senders and each permit that admitted them.
    admitted: Vec<(u32, usize)>,
    /// Inbound candidates a forbid (or Cedar) denied.
    denied: Vec<u32>,
    /// Denied inbound candidates the node may connect to.
    known_denied: Vec<u32>,
    /// Principal scopes holding every sender a decision could deny.
    suspects: Vec<Scope>,
    inbound_permits: Vec<usize>,
    outbound_permits: Vec<usize>,
    inbound_forbids: Vec<usize>,
    outbound_forbids: Vec<usize>,
    grouped: Vec<usize>,
}

impl Scratch {
    /// Starts a node: clears the lists and returns a fresh epoch.
    fn begin(&mut self, devices: u32) -> u32 {
        self.clear_lists();
        self.next_epoch(devices)
    }

    /// A fresh epoch for the per-device marks, sized for `devices` slots.
    fn next_epoch(&mut self, devices: u32) -> u32 {
        let devices = devices as usize;
        self.epoch = self.epoch.wrapping_add(1);
        if self.epoch == 0 || self.peer.len() != devices {
            for marks in [
                &mut self.seen_inbound,
                &mut self.seen_outbound,
                &mut self.peer,
            ] {
                marks.clear();
                marks.resize(devices, 0);
            }
            self.epoch = 1;
        }
        self.epoch
    }

    fn clear_lists(&mut self) {
        for list in [
            &mut self.inbound_permits,
            &mut self.outbound_permits,
            &mut self.inbound_forbids,
            &mut self.outbound_forbids,
            &mut self.grouped,
        ] {
            list.clear();
        }
        for list in [
            &mut self.candidates,
            &mut self.peers,
            &mut self.denied,
            &mut self.known_denied,
        ] {
            list.clear();
        }
        self.admitted.clear();
        self.suspects.clear();
    }
}
