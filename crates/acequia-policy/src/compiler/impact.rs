//! What a change does to access, for the review screens: who gains and who
//! loses access, how many pairs move, which nodes get an update and the
//! largest outbound view, without diffing every view.
//!
//! Only the nodes [`Compiler::affected_by_direction_since`] reports on the
//! outbound side can change what they may connect to, so only their
//! outbound sets are computed under both states and compared (in the new
//! state's positions, through a translation table, so nothing is sorted).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use acequia_core::{DeviceId, PortRange, Protocol};
use cedar_policy::PolicyId;
use rayon::prelude::*;

use super::affected::edited_policies;
use super::scope::Scoped;
use super::{Action, Affected, Change, Compiler, Scratch};
use crate::rules::{RuleKey, Warning};

/// Inputs of [`Compiler::impact`] besides the two states.
#[derive(Clone, Copy, Default)]
pub struct ImpactOptions<'a> {
    /// Whether a device is connected now; none are when absent.
    pub online: Option<&'a (dyn Fn(DeviceId) -> bool + Sync)>,
    /// Peer budget of a netmap; [`Warning::PeerBudget`] when a node's
    /// outbound view would exceed it.
    pub peer_cap: Option<usize>,
    /// How many example pairs to return.
    pub examples: usize,
}

impl std::fmt::Debug for ImpactOptions<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImpactOptions")
            .field("online", &self.online.is_some())
            .field("peer_cap", &self.peer_cap)
            .field("examples", &self.examples)
            .finish()
    }
}

/// A node's outbound view size after the change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboundSize {
    /// The node.
    pub device: DeviceId,
    /// Devices it may connect to after the change.
    pub peers: usize,
    /// Change against before.
    pub delta: i64,
}

/// One pair whose access changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PairChange {
    /// The connecting device.
    pub from: DeviceId,
    /// The device it connects to.
    pub to: DeviceId,
    /// Gained (otherwise lost).
    pub gained: bool,
}

/// What a change does to access.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Impact {
    /// Devices that may connect to devices they could not before, and to
    /// how many.
    pub gains: BTreeMap<DeviceId, usize>,
    /// Devices that may no longer connect to devices they could before, and
    /// to how many.
    pub losses: BTreeMap<DeviceId, usize>,
    /// Pairs gained in all.
    pub gained_pairs: u64,
    /// Pairs lost in all.
    pub lost_pairs: u64,
    /// Devices that lose access and are connected now.
    pub connected_losing: BTreeSet<DeviceId>,
    /// `(device, exit node)` grants gained.
    pub exit_gains: BTreeSet<(DeviceId, DeviceId)>,
    /// `(device, exit node)` grants lost.
    pub exit_losses: BTreeSet<(DeviceId, DeviceId)>,
    /// Nodes that get a netmap update, and on which side.
    pub updated: BTreeMap<DeviceId, Affected>,
    /// The largest outbound view among the nodes whose outbound side
    /// changes.
    pub largest_outbound: Option<OutboundSize>,
    /// Up to [`ImpactOptions::examples`] changed pairs.
    pub examples: Vec<PairChange>,
    /// Warnings about the changed rules.
    pub warnings: Vec<Warning>,
}

/// One node's outbound comparison.
struct NodeImpact {
    device: DeviceId,
    gained: usize,
    lost: usize,
    before: usize,
    after: usize,
    examples: Vec<PairChange>,
    exit_gains: Vec<DeviceId>,
    exit_losses: Vec<DeviceId>,
}

impl Compiler {
    /// What going from `before` to `after` does to access. `changes` lists
    /// every change between the two states, as for
    /// [`Compiler::affected_since`]; a candidate policy over the same
    /// directory is `[Change::Policy]` with `after` from
    /// [`Compiler::with_policy`].
    #[must_use]
    pub fn impact(
        before: &Self,
        after: &Self,
        changes: &[Change],
        options: ImpactOptions<'_>,
    ) -> Impact {
        let updated = after.affected_by_direction_since(before, changes);
        let nodes: Vec<u32> = updated
            .iter()
            .filter(|(_, side)| side.outbound())
            .filter_map(|(&device, _)| after.index.device_position(device))
            .collect();
        // Before's positions in after's numbering; `u32::MAX` for devices
        // after no longer holds.
        let mut translate = vec![u32::MAX; before.index.slot_count() as usize];
        for &device in before.index.devices() {
            if let Some(at) = after.index.device_position(before.index.device(device)) {
                translate[device as usize] = at;
            }
        }
        let examples = options.examples;
        let per_node: Vec<NodeImpact> = nodes
            .into_par_iter()
            .map_init(
                || {
                    (
                        Scratch::default(),
                        Scratch::default(),
                        Vec::<u32>::new(),
                        0_u32,
                    )
                },
                |(old, new, marks, epoch), node| {
                    after.node_impact(
                        before,
                        node,
                        &translate,
                        (old, new),
                        (marks, epoch),
                        examples,
                    )
                },
            )
            .collect();

        let online = |device| options.online.is_some_and(|online| online(device));
        let mut impact = Impact {
            updated,
            ..Impact::default()
        };
        for node in per_node {
            if node.gained > 0 {
                impact.gains.insert(node.device, node.gained);
            }
            if node.lost > 0 {
                impact.losses.insert(node.device, node.lost);
                if online(node.device) {
                    impact.connected_losing.insert(node.device);
                }
            }
            impact.gained_pairs += node.gained as u64;
            impact.lost_pairs += node.lost as u64;
            impact
                .exit_gains
                .extend(node.exit_gains.iter().map(|&exit| (node.device, exit)));
            impact
                .exit_losses
                .extend(node.exit_losses.iter().map(|&exit| (node.device, exit)));
            let size = OutboundSize {
                device: node.device,
                peers: node.after,
                delta: i64::try_from(node.after).unwrap_or(i64::MAX)
                    - i64::try_from(node.before).unwrap_or(i64::MAX),
            };
            if impact
                .largest_outbound
                .is_none_or(|largest| (size.peers, size.device) > (largest.peers, largest.device))
            {
                impact.largest_outbound = Some(size);
            }
            if impact.examples.len() < examples {
                impact.examples.extend(node.examples);
                impact.examples.truncate(examples);
            }
        }
        impact.warnings = warnings(before, after, changes, &impact, options.peer_cap);
        impact
    }

    /// Compares `node`'s outbound set (and exits) under `before` and `self`.
    fn node_impact(
        &self,
        before: &Self,
        node: u32,
        translate: &[u32],
        (old, new): (&mut Scratch, &mut Scratch),
        (marks, epoch): (&mut Vec<u32>, &mut u32),
        examples: usize,
    ) -> NodeImpact {
        let device = self.index.device(node);
        new.begin(self.index.slot_count());
        self.select_policies(node, new);
        self.outbound_at(node, new);
        let old_node = before.index.device_position(device);
        if let Some(at) = old_node {
            old.begin(before.index.slot_count());
            before.select_policies(at, old);
            before.outbound_at(at, old);
        } else {
            old.clear_lists();
        }

        let slots = self.index.slot_count() as usize;
        if marks.len() != slots {
            marks.clear();
            marks.resize(slots, 0);
            *epoch = 0;
        }
        *epoch = epoch.wrapping_add(1);
        if *epoch == 0 {
            marks.fill(0);
            *epoch = 1;
        }
        let mut lost = 0;
        let mut changes = Vec::new();
        for &target in &old.peers {
            match translate[target as usize] {
                u32::MAX => lost += 1,
                at => marks[at as usize] = *epoch,
            }
        }
        let mut common = 0;
        let mut gained = 0;
        for &target in &new.peers {
            if marks[target as usize] == *epoch {
                common += 1;
            } else {
                gained += 1;
                if changes.len() < examples {
                    changes.push(PairChange {
                        from: device,
                        to: self.index.device(target),
                        gained: true,
                    });
                }
            }
        }
        lost += old.peers.len() - lost - common;
        if changes.len() < examples && lost > 0 {
            // Name a lost target: one before held that after lacks.
            *epoch = epoch.wrapping_add(1).max(1);
            for &target in &new.peers {
                marks[target as usize] = *epoch;
            }
            changes.extend(
                old.peers
                    .iter()
                    .filter(|&&target| {
                        let at = translate[target as usize];
                        at == u32::MAX || marks[at as usize] != *epoch
                    })
                    .take(examples - changes.len())
                    .map(|&target| PairChange {
                        from: device,
                        to: before.index.device(target),
                        gained: false,
                    }),
            );
        }

        let exits_after = self.exits_at(node, &mut new.decision.exit_cache);
        let exits_before = old_node
            .map(|at| before.exits_at(at, &mut old.decision.exit_cache))
            .unwrap_or_default();
        NodeImpact {
            device,
            gained,
            lost,
            before: old.peers.len(),
            after: new.peers.len(),
            examples: changes,
            exit_gains: exits_after.difference(&exits_before).copied().collect(),
            exit_losses: exits_before.difference(&exits_after).copied().collect(),
        }
    }
}

/// Warnings about the policies the change edits, in the new state.
fn warnings(
    before: &Compiler,
    after: &Compiler,
    changes: &[Change],
    impact: &Impact,
    peer_cap: Option<usize>,
) -> Vec<Warning> {
    let mut warnings = Vec::new();
    let edited: HashSet<PolicyId> = edited_policies(
        (before.rules(), before.at),
        (after.rules(), after.at),
        changes.contains(&Change::Policy),
    );
    let rules = after.rules();
    let index = &*after.index;
    let layers = [
        (Action::Connect, &after.connect),
        (Action::UseExit, &after.exit),
    ];
    let changed_permits: Vec<(Action, &Scoped)> = layers
        .iter()
        .flat_map(|&(action, layer)| {
            layer
                .permits
                .iter()
                .map(move |permit| (action, &permit.scoped))
        })
        .filter(|(_, scoped)| edited.contains(&rules.shapes[scoped.shape].id))
        .collect();

    let mut rules_seen = HashSet::new();
    let mut covered_by = BTreeSet::new();
    for &(action, permit) in &changed_permits {
        let key = RuleKey::of(&rules.shapes[permit.shape]);
        let layer = layers
            .iter()
            .find(|(of, _)| *of == action)
            .map(|(_, layer)| *layer)
            .expect("invariant: both actions have a layer");
        if !permit.requires.is_empty()
            && !permit
                .principal
                .members(index)
                .iter()
                .any(|&device| permit.requires.satisfied_by(index.compliance(device)))
            && rules_seen.insert((key.clone(), 0))
        {
            warnings.push(Warning::NoDeviceMeetsRequirements { rule: key.clone() });
        }
        let by: BTreeSet<RuleKey> = layer
            .forbids
            .iter()
            .filter(|forbid| {
                !forbid.conditional
                    && forbid.is_plain()
                    && forbid.principal.covers(permit.principal, index)
                    && forbid.resource.covers(permit.resource, index)
            })
            .map(|forbid| RuleKey::of(&rules.shapes[forbid.shape]))
            .collect();
        if !by.is_empty() && rules_seen.insert((key.clone(), 1)) {
            warnings.push(Warning::Overridden {
                rule: key.clone(),
                by: by.into_iter().collect(),
            });
        }
        covered_by.extend(
            layer
                .permits
                .iter()
                .map(|other| &other.scoped)
                .filter(|other| {
                    let shape = &rules.shapes[other.shape];
                    !edited.contains(&shape.id)
                        && !other.conditional
                        && other.is_plain()
                        && other.principal.covers(permit.principal, index)
                        && other.resource.covers(permit.resource, index)
                        && grant_covers(&shape.grant, &rules.shapes[permit.shape].grant)
                })
                .map(|other| RuleKey::of(&rules.shapes[other.shape])),
        );
    }
    let no_effect = !changed_permits.is_empty()
        && impact.gained_pairs == 0
        && impact.lost_pairs == 0
        && impact.exit_gains.is_empty()
        && impact.exit_losses.is_empty()
        // Pairs are compared, not ports: without a covering rule the change
        // may still open ports on pairs that were already allowed.
        && !covered_by.is_empty();
    if no_effect {
        warnings.push(Warning::NoEffect {
            covered_by: covered_by.into_iter().collect(),
        });
    }
    if let (Some(cap), Some(largest)) = (peer_cap, impact.largest_outbound)
        && largest.peers > cap
    {
        warnings.push(Warning::PeerBudget {
            device: largest.device,
            peers: largest.peers,
            cap,
        });
    }
    warnings
}

/// Whether `outer` allows everything `inner` allows.
fn grant_covers(outer: &[(Protocol, PortRange)], inner: &[(Protocol, PortRange)]) -> bool {
    let covered = |&(protocol, ports): &(Protocol, PortRange)| {
        let (first, last): (u16, u16) = ports.into();
        outer.iter().any(|&(outer_protocol, outer_ports)| {
            outer_protocol == Protocol::Any
                || (outer_protocol == protocol
                    && outer_ports.contains(first)
                    && outer_ports.contains(last))
        })
    };
    inner.iter().all(covered)
}
