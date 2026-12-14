//! A policy evaluated against one directory snapshot.
//!
//! Each `permit` and `forbid` is resolved once to the device sets its
//! principal and resource scopes admit ([`Scope`]), using the directory's
//! membership index. A node's candidates are then only the devices some
//! applicable `permit` could pair it with; every other device is denied by
//! default without evaluation. A candidate pair is decided from the scopes
//! alone when every policy in scope for it is unconditional, and by Cedar
//! when a `when` / `unless` clause could change the outcome, so the result
//! is exactly Cedar's.
//!
//! Inbound rules name a group or organization instead of each device when a
//! permit's principal is a whole group or organization, it has no
//! conditions, and no `forbid` that applies to the node could exclude any of
//! its members.

mod affected;
mod scope;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use acequia_core::{DeviceId, InboundRule, Subject};
use cedar_policy::{Authorizer, Context, Decision, Effect, Entities, PolicyId, Request};
use rayon::prelude::*;

pub use affected::Change;
use scope::{Overlap, Scope};

use crate::directory::{Directory, EntityRef, Index};
use crate::policy::{CompileError, Grant, NodeView, Policy};

/// A policy resolved against the directory.
#[derive(Debug)]
struct Scoped {
    /// Position in [`Policy::shapes`].
    shape: usize,
    conditional: bool,
    principal: Scope,
    resource: Scope,
}

/// Source a group-subject inbound rule can name.
#[derive(Clone, Copy, Debug)]
enum GroupSubject {
    /// A group or organization (at `entity`) whose members all belong to its
    /// organization.
    Whole { entity: u32, subject: Subject },
    /// Every device: one rule per organization.
    AllOrgs,
}

#[derive(Debug)]
struct Permit {
    scoped: Scoped,
    subject: Option<GroupSubject>,
    /// Per forbid (in `Compiler::forbids` order), the devices the forbid's
    /// principal shares with this permit's. Empty without a subject.
    overlaps: Vec<Overlap>,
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

impl Direction {
    fn scope(self, scoped: &Scoped) -> Scope {
        match self {
            Self::Inbound => scoped.principal,
            Self::Outbound => scoped.resource,
        }
    }
}

/// A [`Policy`] bound to one [`Directory`] snapshot, with the entities and
/// indexes every node's compilation shares. Build it once per snapshot with
/// [`Policy::compiler`].
pub struct Compiler<'a> {
    policy: &'a Policy,
    index: Index,
    entities: Entities,
    authorizer: Authorizer,
    permits: Vec<Permit>,
    forbids: Vec<Scoped>,
    permit_by_id: HashMap<PolicyId, usize>,
}

impl std::fmt::Debug for Compiler<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Compiler")
            .field("devices", &self.index.device_count())
            .field("permits", &self.permits)
            .field("forbids", &self.forbids)
            .finish_non_exhaustive()
    }
}

impl<'a> Compiler<'a> {
    pub(crate) fn new(policy: &'a Policy, directory: &Directory) -> Result<Self, CompileError> {
        let entities = directory.entities(&policy.types, &policy.schema)?;
        let index = Index::new(directory);
        let mut permits = Vec::new();
        let mut forbids = Vec::new();
        for (position, shape) in policy.shapes.iter().enumerate() {
            if !shape.connects {
                continue;
            }
            let scoped = Scoped {
                shape: position,
                conditional: shape.conditional,
                principal: Scope::resolve(&shape.principal, &index, &policy.types),
                resource: Scope::resolve(&shape.resource, &index, &policy.types),
            };
            match shape.effect {
                Effect::Permit => permits.push(Permit {
                    subject: group_subject(&scoped, &index),
                    scoped,
                    overlaps: Vec::new(),
                }),
                Effect::Forbid => forbids.push(scoped),
            }
        }
        for permit in permits.iter_mut().filter(|permit| permit.subject.is_some()) {
            permit.overlaps = forbids
                .iter()
                .map(|forbid| permit.scoped.principal.overlap(forbid.principal, &index))
                .collect();
        }
        let permit_by_id = (0..)
            .zip(&permits)
            .map(|(position, permit)| (policy.shapes[permit.scoped.shape].id.clone(), position))
            .collect();
        Ok(Self {
            policy,
            index,
            entities,
            authorizer: Authorizer::new(),
            permits,
            forbids,
            permit_by_id,
        })
    }

    /// The view of every device, computed in parallel.
    #[must_use]
    pub fn views(&self) -> BTreeMap<DeviceId, NodeView> {
        let views: Vec<NodeView> = (0..self.index.device_count())
            .into_par_iter()
            .map_init(Scratch::default, |scratch, node| {
                self.view_at(node, RuleForm::Grouped, scratch)
            })
            .collect();
        (0..self.index.device_count())
            .map(|node| self.index.device(node))
            .zip(views)
            .collect()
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

    /// The view of `node` by asking Cedar about every pair of devices, with
    /// one inbound rule per peer device. Quadratic over the whole directory:
    /// the reference [`Compiler::view`] is checked against, not for serving.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks `node`.
    pub fn reference_view(&self, node: DeviceId) -> Result<NodeView, CompileError> {
        let at = self.position(node)?;
        let mut view = NodeView::default();
        let mut inbound = Vec::new();
        let mut outbound = Vec::new();
        for peer in (0..self.index.device_count()).filter(|&peer| peer != at) {
            self.authorize(peer, at, &mut inbound);
            self.authorize(at, peer, &mut outbound);
            if inbound.is_empty() && outbound.is_empty() {
                continue;
            }
            let peer = self.index.device(peer);
            view.peers.insert(peer);
            for &permit in &inbound {
                view.rules
                    .extend(rules(Subject::Device(peer), self.grant(permit)));
            }
        }
        Ok(view)
    }

    fn position(&self, node: DeviceId) -> Result<u32, CompileError> {
        self.index
            .device_position(node)
            .ok_or(CompileError::UnknownNode(node))
    }

    fn grant(&self, permit: usize) -> &Grant {
        &self.policy.shapes[self.permits[permit].scoped.shape].grant
    }

    fn view_at(&self, node: u32, form: RuleForm, scratch: &mut Scratch) -> NodeView {
        let index = &self.index;
        let epoch = scratch.begin(index.device_count());
        let Scratch {
            seen_inbound,
            seen_outbound,
            peer,
            candidates,
            peers,
            matched,
            inbound_permits,
            outbound_permits,
            inbound_forbids,
            outbound_forbids,
            grouped,
            ..
        } = scratch;

        for (position, permit) in (0..).zip(&self.permits) {
            if permit.scoped.resource.contains(index, node) {
                inbound_permits.push(position);
            }
            if permit.scoped.principal.contains(index, node) {
                outbound_permits.push(position);
            }
        }
        for (position, forbid) in (0..).zip(&self.forbids) {
            if forbid.resource.contains(index, node) {
                inbound_forbids.push(position);
            }
            if forbid.principal.contains(index, node) {
                outbound_forbids.push(position);
            }
        }
        if form == RuleForm::Grouped {
            grouped.extend(
                inbound_permits
                    .iter()
                    .copied()
                    .filter(|&permit| self.groupable(permit, node, inbound_forbids)),
            );
        }

        let mut rules_out = BTreeSet::new();
        for &permit in inbound_permits.iter() {
            for sender in self.permits[permit].scoped.principal.members(index) {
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
                matched,
            );
            if matched.is_empty() {
                continue;
            }
            peer[sender as usize] = epoch;
            peers.push(sender);
            let from = Subject::Device(index.device(sender));
            for &permit in matched.iter().filter(|permit| !grouped.contains(permit)) {
                rules_out.extend(rules(from, self.grant(permit)));
            }
        }

        candidates.clear();
        for &permit in outbound_permits.iter() {
            for target in self.permits[permit].scoped.resource.members(index) {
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
                matched,
            );
            if !matched.is_empty() {
                peers.push(target);
            }
        }

        for &permit in grouped.iter() {
            self.group_rules(permit, node, &mut rules_out);
        }

        peers.sort_unstable();
        NodeView {
            peers: peers.iter().map(|&device| index.device(device)).collect(),
            rules: rules_out,
        }
    }

    /// Permits (positions) that let `from` connect to `to`, into `matched`;
    /// empty when the pair is denied. `permits` and `forbids` are the
    /// policies whose scope already admits the node's side of the pair.
    fn decide(
        &self,
        from: u32,
        to: u32,
        direction: Direction,
        permits: &[usize],
        forbids: &[usize],
        matched: &mut Vec<usize>,
    ) {
        matched.clear();
        let other = match direction {
            Direction::Inbound => from,
            Direction::Outbound => to,
        };
        let in_scope = |scoped: &Scoped| direction.scope(scoped).contains(&self.index, other);

        let mut conditional_forbid = false;
        for forbid in forbids.iter().map(|&forbid| &self.forbids[forbid]) {
            if in_scope(forbid) {
                if !forbid.conditional {
                    return;
                }
                conditional_forbid = true;
            }
        }
        let mut conditional_permit = false;
        for &position in permits {
            let permit = &self.permits[position].scoped;
            if in_scope(permit) {
                if permit.conditional {
                    conditional_permit = true;
                } else {
                    matched.push(position);
                }
            }
        }
        if conditional_permit || (conditional_forbid && !matched.is_empty()) {
            self.authorize(from, to, matched);
        }
    }

    /// Permits (positions) Cedar finds satisfied for `from` connecting to
    /// `to`, into `matched`; empty when Cedar denies.
    fn authorize(&self, from: u32, to: u32, matched: &mut Vec<usize>) {
        matched.clear();
        let (from, to) = (self.index.device(from), self.index.device(to));
        let types = &self.policy.types;
        let request = Request::new(
            types.device(from),
            self.policy.connect.clone(),
            types.device(to),
            Context::empty(),
            Some(&self.policy.schema),
        );
        let request = match request {
            Ok(request) => request,
            Err(error) => {
                tracing::error!(%from, %to, %error, "policy request rejected by the schema");
                return;
            }
        };
        let response = self
            .authorizer
            .is_authorized(&request, &self.policy.set, &self.entities);
        for error in response.diagnostics().errors() {
            tracing::warn!(%from, %to, %error, "policy evaluation error; policy skipped");
        }
        if response.decision() == Decision::Deny {
            return;
        }
        matched.extend(
            response
                .diagnostics()
                .reason()
                .filter_map(|id| self.permit_by_id.get(id).copied()),
        );
    }

    /// Whether `permit` can become group-subject rules on `node`: it admits
    /// whole groups or organizations unconditionally, some member besides
    /// the node exists, and no forbid applying to the node shares a member
    /// with it (besides the node itself, which is never its own peer).
    fn groupable(&self, permit: usize, node: u32, forbids: &[usize]) -> bool {
        let permit = &self.permits[permit];
        let Some(subject) = permit.subject else {
            return false;
        };
        let has_member = match subject {
            GroupSubject::Whole { entity, .. } => self
                .index
                .members(entity)
                .iter()
                .any(|&member| member != node),
            GroupSubject::AllOrgs => self.index.device_count() > 1,
        };
        has_member
            && forbids
                .iter()
                .all(|&forbid| !permit.overlaps[forbid].besides(node))
    }

    fn group_rules(&self, permit: usize, node: u32, out: &mut BTreeSet<InboundRule>) {
        let grant = self.grant(permit);
        match self.permits[permit].subject {
            Some(GroupSubject::Whole { subject, .. }) => out.extend(rules(subject, grant)),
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
    if scoped.conditional {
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
                .then_some(GroupSubject::Whole { entity, subject })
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
    matched: Vec<usize>,
    inbound_permits: Vec<usize>,
    outbound_permits: Vec<usize>,
    inbound_forbids: Vec<usize>,
    outbound_forbids: Vec<usize>,
    grouped: Vec<usize>,
}

impl Scratch {
    /// Starts a node: clears the lists and returns a fresh epoch.
    fn begin(&mut self, devices: u32) -> u32 {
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
        for list in [
            &mut self.inbound_permits,
            &mut self.outbound_permits,
            &mut self.inbound_forbids,
            &mut self.outbound_forbids,
            &mut self.grouped,
        ] {
            list.clear();
        }
        self.candidates.clear();
        self.peers.clear();
        self.epoch
    }
}
