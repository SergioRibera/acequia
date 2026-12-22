//! Views split by direction and single-pair queries, for peers on demand.
//!
//! A node's netmap carries ahead of time only the devices it may connect
//! to ([`NetmapView::outbound`]) and the inbound rules that name a whole
//! group or organization ([`NetmapView::group_rules`]). A device that may
//! connect to the node is admitted when it connects, with the rules
//! [`Compiler::allows`] gives for that pair.
//!
//! The group rules are exactly those of the undirected view
//! ([`Compiler::view`]). A group rule is exact when no member of its group
//! that the policy denies is a device the node knows: the node knows its
//! outbound peers and the devices that connected to it, and a denied member
//! never connects, so the condition is the undirected one ("no denied
//! member is an outbound peer"). Deciding it needs only the senders some
//! `forbid` or conditional permit could deny, not every device that may
//! connect, so a netmap view costs the outbound side plus those scopes.

use std::collections::{BTreeMap, BTreeSet};

use acequia_core::{DeviceId, InboundRule, Subject};

use crate::rules::RuleId;

use super::{Action, Compiler, Direction, Scratch, SharedAnswers, rules};
use crate::policy::CompileError;

/// An inbound rule with the access rule it comes from, when it has one.
pub type TaggedRule = (Option<RuleId>, InboundRule);

/// What a node's netmap carries ahead of time.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetmapView {
    /// Devices the node may connect to.
    pub outbound: BTreeSet<DeviceId>,
    /// Inbound rules naming a whole group or organization; they admit
    /// matching devices the node knows (outbound peers and devices that
    /// connected to it).
    pub group_rules: BTreeSet<InboundRule>,
    /// Exit nodes the node may send its internet traffic through.
    pub exits: BTreeSet<DeviceId>,
}

/// A node's view split by direction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectedView {
    /// What the netmap carries.
    pub netmap: NetmapView,
    /// Every device that may connect to the node, with one rule per permit
    /// that admits it, naming the device: what [`Compiler::allows`] gives
    /// for each pair, served when the device connects.
    pub inbound: BTreeMap<DeviceId, BTreeSet<InboundRule>>,
    /// Devices that may use the node as exit node.
    pub exit_users: BTreeSet<DeviceId>,
}

/// Whether the outbound pass ran for the node and marked its peers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OutboundPeers {
    Marked,
    Unknown,
}

impl Compiler {
    /// Whether `from` may connect to `to`, and if so the inbound rules on
    /// `to` that admit it: one rule naming `from` per grant of every permit
    /// that matches the pair. `None` when the policy denies the pair or the
    /// two are the same device.
    ///
    /// Equals what the per-device view of `to`
    /// ([`Compiler::view_per_device`]) holds for `from`. Together with the
    /// group rules of `to` it admits exactly what the undirected view
    /// admits from `from`. Costs one scope test per policy; Cedar is asked
    /// only when a conditional policy applies, once per pair of entity
    /// signatures for the life of this compiler state.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks either device.
    pub fn allows(
        &self,
        from: DeviceId,
        to: DeviceId,
    ) -> Result<Option<BTreeSet<InboundRule>>, CompileError> {
        let (source, target) = (self.position(from)?, self.position(to)?);
        if source == target {
            return Ok(None);
        }
        let (permits, forbids) = self.principal_policies(Action::Connect, source);
        let mut matched = Vec::new();
        self.decide_with(
            Action::Connect,
            source,
            target,
            Direction::Outbound,
            &permits,
            &forbids,
            &mut matched,
            &mut SharedAnswers(&self.answers),
        );
        if matched.is_empty() {
            return Ok(None);
        }
        let sender = Subject::Device(from);
        Ok(Some(
            matched
                .iter()
                .flat_map(|&permit| rules(sender, self.grant(permit)))
                .collect(),
        ))
    }

    /// How many devices `node` may connect to, counting at most `cap`: the
    /// size of [`NetmapView::outbound`], or `cap` when it holds at least
    /// `cap` devices. Nothing is collected; one unconditional permit and no
    /// `forbid` applying to the node is answered from the scope's size.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks `node`.
    pub fn outbound_len(&self, node: DeviceId, cap: usize) -> Result<usize, CompileError> {
        let at = self.position(node)?;
        Ok(self.outbound_len_at(at, cap, &mut Scratch::default()))
    }

    /// The netmap part of `node`'s view: its outbound peers and group rules.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks `node`.
    pub fn netmap_view(&self, node: DeviceId) -> Result<NetmapView, CompileError> {
        let at = self.position(node)?;
        Ok(self.netmap_view_at(at, &mut Scratch::default()))
    }

    /// The netmap view of every device, computed in parallel.
    #[must_use]
    pub fn netmap_views(&self) -> BTreeMap<DeviceId, NetmapView> {
        self.par_map(self.index.devices().to_vec(), |node, scratch| {
            self.netmap_view_at(node, scratch)
        })
    }

    /// The netmap views of `nodes`, computed in parallel.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] for the first node the directory lacks.
    pub fn netmap_views_of(
        &self,
        nodes: impl IntoIterator<Item = DeviceId>,
    ) -> Result<BTreeMap<DeviceId, NetmapView>, CompileError> {
        let positions = nodes
            .into_iter()
            .map(|node| self.position(node))
            .collect::<Result<_, _>>()?;
        Ok(self.par_map(positions, |node, scratch| {
            self.netmap_view_at(node, scratch)
        }))
    }

    /// The group and organization rules of `node` alone, without its
    /// outbound peers: what to recompute when only the inbound side of the
    /// node changed ([`Affected::Inbound`](crate::Affected::Inbound)).
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks `node`.
    pub fn group_rules(&self, node: DeviceId) -> Result<BTreeSet<InboundRule>, CompileError> {
        let at = self.position(node)?;
        let scratch = &mut Scratch::default();
        scratch.begin(self.index.slot_count());
        self.select_policies(at, scratch);
        let mut permits = Vec::new();
        self.group_rules_at(at, scratch, OutboundPeers::Unknown, &mut permits);
        let mut out = BTreeSet::new();
        for permit in permits {
            self.add_group_rules(permit, at, &mut out);
        }
        Ok(out)
    }

    /// The group and organization rules of `node`, each with the access
    /// rule it came from (`None` for a policy without `@rule`): what
    /// [`Compiler::group_rules`] returns, once per granting rule.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks `node`.
    pub fn group_rule_tags(&self, node: DeviceId) -> Result<Vec<TaggedRule>, CompileError> {
        let at = self.position(node)?;
        let scratch = &mut Scratch::default();
        scratch.begin(self.index.slot_count());
        self.select_policies(at, scratch);
        let mut permits = Vec::new();
        self.group_rules_at(at, scratch, OutboundPeers::Unknown, &mut permits);
        let mut out = Vec::new();
        for permit in permits {
            let mut rules = BTreeSet::new();
            self.add_group_rules(permit, at, &mut rules);
            let rule = self.permit_rule(permit);
            out.extend(rules.into_iter().map(|inbound| (rule, inbound)));
        }
        Ok(out)
    }

    /// What [`Compiler::allows`] answers, each rule with the access rule it
    /// came from (`None` for a policy without `@rule`).
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks either device.
    pub fn allows_tagged(
        &self,
        from: DeviceId,
        to: DeviceId,
    ) -> Result<Option<Vec<TaggedRule>>, CompileError> {
        let (source, target) = (self.position(from)?, self.position(to)?);
        if source == target {
            return Ok(None);
        }
        let (permits, forbids) = self.principal_policies(Action::Connect, source);
        let mut matched = Vec::new();
        self.decide_with(
            Action::Connect,
            source,
            target,
            Direction::Outbound,
            &permits,
            &forbids,
            &mut matched,
            &mut SharedAnswers(&self.answers),
        );
        if matched.is_empty() {
            return Ok(None);
        }
        let sender = Subject::Device(from);
        Ok(Some(
            matched
                .iter()
                .flat_map(|&permit| {
                    let rule = self.permit_rule(permit);
                    rules(sender, self.grant(permit)).map(move |inbound| (rule, inbound))
                })
                .collect(),
        ))
    }

    /// The whole view of `node` split by direction, inbound devices
    /// included. Costs as much as [`Compiler::view`]; the coordinator needs
    /// [`Compiler::netmap_view`] and [`Compiler::allows`] instead.
    ///
    /// # Errors
    ///
    /// [`CompileError::UnknownNode`] when the directory lacks `node`.
    pub fn directed_view(&self, node: DeviceId) -> Result<DirectedView, CompileError> {
        let at = self.position(node)?;
        Ok(self.directed_view_at(at, &mut Scratch::default()))
    }

    /// Marks and lists in `scratch.peers` the devices `node` may connect to.
    /// The node's policies must be selected in the current epoch.
    pub(super) fn outbound_at(&self, node: u32, scratch: &mut Scratch) {
        let index = &*self.index;
        let Scratch {
            epoch,
            seen_outbound,
            peer,
            candidates,
            peers,
            decision,
            outbound_permits,
            outbound_forbids,
            ..
        } = scratch;
        let epoch = *epoch;
        candidates.clear();
        for &permit in outbound_permits.iter() {
            let others =
                self.connect.permits[permit]
                    .scoped
                    .others(index, node, Direction::Outbound);
            for &target in others {
                let at = target as usize;
                if target != node && seen_outbound[at] != epoch {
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
    }

    fn outbound_len_at(&self, node: u32, cap: usize, scratch: &mut Scratch) -> usize {
        let index = &*self.index;
        scratch.clear_lists();
        self.select_policies(node, scratch);
        let decides = !scratch.outbound_forbids.is_empty()
            || scratch.outbound_permits.iter().any(|&permit| {
                let scoped = &self.connect.permits[permit].scoped;
                scoped.conditional || scoped.same_owner
            });
        if let [permit] = scratch.outbound_permits[..]
            && !decides
        {
            let members = self.connect.permits[permit].scoped.resource.members(index);
            let len = members.len() - usize::from(members.binary_search(&node).is_ok());
            return len.min(cap);
        }
        let epoch = scratch.next_epoch(index.slot_count());
        let Scratch {
            seen_outbound,
            decision,
            outbound_permits,
            outbound_forbids,
            ..
        } = scratch;
        let mut len = 0;
        for &permit in outbound_permits.iter() {
            let others =
                self.connect.permits[permit]
                    .scoped
                    .others(index, node, Direction::Outbound);
            for &target in others {
                if len >= cap {
                    return cap;
                }
                let at = target as usize;
                if target == node || seen_outbound[at] == epoch {
                    continue;
                }
                seen_outbound[at] = epoch;
                if decides {
                    self.decide(
                        node,
                        target,
                        Direction::Outbound,
                        outbound_permits,
                        outbound_forbids,
                        decision,
                    );
                    if decision.matched.is_empty() {
                        continue;
                    }
                }
                len += 1;
            }
        }
        len.min(cap)
    }

    fn netmap_view_at(&self, node: u32, scratch: &mut Scratch) -> NetmapView {
        scratch.begin(self.index.slot_count());
        self.select_policies(node, scratch);
        self.outbound_at(node, scratch);
        let mut permits = Vec::new();
        self.group_rules_at(node, scratch, OutboundPeers::Marked, &mut permits);
        let mut group_rules = BTreeSet::new();
        for permit in permits {
            self.add_group_rules(permit, node, &mut group_rules);
        }
        NetmapView {
            outbound: scratch
                .peers
                .iter()
                .map(|&device| self.index.device(device))
                .collect(),
            group_rules,
            exits: self.exits_at(node, &mut scratch.decision.exit_cache),
        }
    }

    /// Adds `node`'s group and organization rules to `out`, deciding only
    /// the senders a `forbid` or a conditional permit could deny. The
    /// node's policies must be selected in the current epoch, and its
    /// outbound peers marked when `outbound` says so.
    fn group_rules_at(
        &self,
        node: u32,
        scratch: &mut Scratch,
        outbound: OutboundPeers,
        out: &mut Vec<usize>,
    ) {
        let index = &*self.index;
        scratch.grouped.clear();
        scratch.grouped.extend(
            scratch
                .inbound_permits
                .iter()
                .copied()
                .filter(|&permit| self.connect.permits[permit].subject.is_some()),
        );
        if scratch.grouped.is_empty() {
            return;
        }
        self.collect_suspects(node, scratch);
        let Scratch {
            epoch,
            peer,
            candidates,
            decision,
            denied,
            known_denied,
            inbound_permits,
            outbound_permits,
            inbound_forbids,
            outbound_forbids,
            grouped,
            ..
        } = scratch;
        let epoch = *epoch;
        let principal = |permit: usize| self.connect.permits[permit].scoped.principal;
        denied.clear();
        known_denied.clear();
        for &sender in candidates.iter() {
            self.decide(
                sender,
                node,
                Direction::Inbound,
                inbound_permits,
                inbound_forbids,
                decision,
            );
            if !decision.matched.is_empty() {
                continue;
            }
            denied.push(sender);
            let known = match outbound {
                OutboundPeers::Marked => peer[sender as usize] == epoch,
                OutboundPeers::Unknown => {
                    self.decide(
                        node,
                        sender,
                        Direction::Outbound,
                        outbound_permits,
                        outbound_forbids,
                        decision,
                    );
                    !decision.matched.is_empty()
                }
            };
            if known {
                known_denied.push(sender);
            }
        }

        for &permit in grouped.iter() {
            let scope = principal(permit);
            let members = scope.members(index);
            let senders = members.len() - usize::from(members.binary_search(&node).is_ok());
            let refused = denied
                .iter()
                .filter(|&&sender| scope.contains(index, sender))
                .count();
            let exact = !known_denied
                .iter()
                .any(|&sender| scope.contains(index, sender));
            if senders > refused && exact {
                out.push(permit);
            }
        }
    }

    /// Lists in `scratch.candidates` the senders in a grouped permit's
    /// principal that a decision could deny: those in the principal of a
    /// `forbid`, or of a conditional permit (Cedar may refuse to evaluate).
    /// Walks whichever side is smaller.
    fn collect_suspects(&self, node: u32, scratch: &mut Scratch) {
        let index = &*self.index;
        let Scratch {
            epoch,
            seen_inbound,
            candidates,
            suspects,
            inbound_permits,
            inbound_forbids,
            grouped,
            ..
        } = scratch;
        let epoch = *epoch;
        let principal = |permit: usize| self.connect.permits[permit].scoped.principal;
        suspects.clear();
        suspects.extend(
            inbound_forbids
                .iter()
                .map(|&forbid| self.connect.forbids[forbid].principal),
        );
        suspects.extend(
            inbound_permits
                .iter()
                .filter(|&&permit| self.connect.permits[permit].scoped.conditional)
                .map(|&permit| principal(permit)),
        );
        candidates.clear();
        if !suspects.is_empty() {
            let suspect_len: usize = suspects
                .iter()
                .map(|scope| scope.members(index).len())
                .sum();
            let grouped_len: usize = grouped
                .iter()
                .map(|&permit| principal(permit).members(index).len())
                .sum();
            let mut consider = |sender: u32| {
                let at = sender as usize;
                if sender != node && seen_inbound[at] != epoch {
                    seen_inbound[at] = epoch;
                    candidates.push(sender);
                }
            };
            if suspect_len <= grouped_len {
                for scope in suspects.iter() {
                    for &sender in scope.members(index) {
                        if grouped
                            .iter()
                            .any(|&permit| principal(permit).contains(index, sender))
                        {
                            consider(sender);
                        }
                    }
                }
            } else {
                for &permit in grouped.iter() {
                    for &sender in principal(permit).members(index) {
                        if suspects.iter().any(|scope| scope.contains(index, sender)) {
                            consider(sender);
                        }
                    }
                }
            }
        }
    }

    fn directed_view_at(&self, node: u32, scratch: &mut Scratch) -> DirectedView {
        let index = &*self.index;
        let epoch = scratch.begin(index.slot_count());
        self.select_policies(node, scratch);
        self.outbound_at(node, scratch);
        let Scratch {
            seen_inbound,
            peer,
            candidates,
            peers,
            decision,
            admitted,
            denied,
            inbound_permits,
            inbound_forbids,
            grouped,
            ..
        } = scratch;

        candidates.clear();
        for &permit in inbound_permits.iter() {
            let others =
                self.connect.permits[permit]
                    .scoped
                    .others(index, node, Direction::Inbound);
            for &sender in others {
                let at = sender as usize;
                if sender != node && seen_inbound[at] != epoch {
                    seen_inbound[at] = epoch;
                    candidates.push(sender);
                }
            }
        }
        let mut inbound = BTreeMap::new();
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
            let device = index.device(sender);
            let from = Subject::Device(device);
            let sender_rules = decision
                .matched
                .iter()
                .flat_map(|&permit| rules(from, self.grant(permit)))
                .collect();
            inbound.insert(device, sender_rules);
            admitted.extend(decision.matched.iter().map(|&permit| (sender, permit)));
        }

        let is_outbound = |device: u32| peer[device as usize] == epoch;
        grouped.extend(
            inbound_permits
                .iter()
                .copied()
                .filter(|&permit| self.groupable(permit, admitted, denied, is_outbound)),
        );
        let mut group_rules = BTreeSet::new();
        for &permit in grouped.iter() {
            self.add_group_rules(permit, node, &mut group_rules);
        }
        let outbound = peers.iter().map(|&device| index.device(device)).collect();
        let exits = self.exits_at(node, &mut decision.exit_cache);
        DirectedView {
            netmap: NetmapView {
                outbound,
                group_rules,
                exits,
            },
            inbound,
            exit_users: self.exit_users_at(node, &mut decision.exit_cache),
        }
    }
}
