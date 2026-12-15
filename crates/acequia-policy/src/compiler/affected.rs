//! Which nodes a change between two snapshots may affect, so the coordinator
//! recomputes only those views.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use acequia_core::{DeviceId, GroupId, UserId};
use cedar_policy::PolicyId;

use super::{Compiler, Scope};
use crate::policy::Rules;
use crate::schedule::Timestamp;

/// One change between two snapshots of the directory or the policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Change {
    /// A device was added or removed, or its owner or direct groups changed.
    Device(DeviceId),
    /// A user was added or removed, or the groups it belongs to changed.
    User(UserId),
    /// A group was added or removed, or the groups it is nested in changed.
    Group(GroupId),
    /// Policies were added, removed or edited.
    Policy,
}

/// Which side of a node's view a change may affect.
///
/// The outbound side is the set of devices the node may connect to and
/// their peer entries; the inbound side is the set of devices that may
/// connect to the node, their peer entries and the rules each one gets.
/// Group and organization rules ([`NetmapView::group_rules`]) are computed
/// from both, so they may change with either.
///
/// [`NetmapView::group_rules`]: crate::NetmapView::group_rules
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Affected {
    /// Only the outbound side.
    Outbound,
    /// Only the inbound side.
    Inbound,
    /// Both sides.
    Both,
}

impl Affected {
    /// The outbound side may have changed.
    #[must_use]
    pub const fn outbound(self) -> bool {
        matches!(self, Self::Outbound | Self::Both)
    }

    /// The inbound side may have changed.
    #[must_use]
    pub const fn inbound(self) -> bool {
        matches!(self, Self::Inbound | Self::Both)
    }

    /// Both sides of `self` and `other`.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        match (self, other) {
            (Self::Outbound, Self::Outbound) => Self::Outbound,
            (Self::Inbound, Self::Inbound) => Self::Inbound,
            (Self::Both, _)
            | (_, Self::Both)
            | (Self::Outbound, Self::Inbound)
            | (Self::Inbound, Self::Outbound) => Self::Both,
        }
    }

    const fn from_bits(bits: u8) -> Option<Self> {
        match bits {
            OUTBOUND => Some(Self::Outbound),
            INBOUND => Some(Self::Inbound),
            BOTH => Some(Self::Both),
            _ => None,
        }
    }
}

const OUTBOUND: u8 = 0b01;
const INBOUND: u8 = 0b10;
const BOTH: u8 = OUTBOUND | INBOUND;

impl Compiler {
    /// Devices of this snapshot whose [`NodeView`](crate::NodeView) may
    /// differ from the view `before` computes, given every change between the
    /// two snapshots. Recomputing only these nodes yields the same views as
    /// recomputing all of them; devices removed since `before` are not
    /// listed.
    ///
    /// The set also covers every node that holds a changed device as a peer
    /// in either snapshot, since such a node's peer entry (owner, groups)
    /// must be refreshed for group-subject rules to keep matching.
    ///
    /// A device is affected when its own memberships changed, when it lies in
    /// the opposite scope of a policy whose scope a changed device lies in
    /// (in either snapshot), when it lies in either scope of a changed policy,
    /// or when it lies in either scope of a conditional policy that names an
    /// entity whose memberships changed.
    #[must_use]
    pub fn affected_since(&self, before: &Self, changes: &[Change]) -> BTreeSet<DeviceId> {
        self.affected_by_direction_since(before, changes)
            .into_keys()
            .collect()
    }

    /// [`Compiler::affected_since`], telling for each device which side of
    /// its view may differ.
    ///
    /// A device is affected on the outbound side when it lies in the
    /// principal scope of a policy whose resource scope a changed device lies
    /// in, and on the inbound side when it lies in the resource scope of a
    /// policy whose principal scope a changed device lies in. A changed
    /// policy, or a conditional policy naming a changed entity, affects its
    /// principal scope on the outbound side and its resource scope on the
    /// inbound side. A device whose own memberships changed is affected on
    /// both.
    #[must_use]
    pub fn affected_by_direction_since(
        &self,
        before: &Self,
        changes: &[Change],
    ) -> BTreeMap<DeviceId, Affected> {
        let edited = edited_policies(
            (before.rules(), before.at),
            (self.rules(), self.at),
            changes.contains(&Change::Policy),
        );
        let mut affected = BTreeMap::new();
        before.collect_affected(changes, &edited, &mut affected);
        self.collect_affected(changes, &edited, &mut affected);
        affected.retain(|&device, _| self.index.device_position(device).is_some());
        affected
    }

    /// Adds the devices of this snapshot that `changes` may affect, merging
    /// the sides with those already in `out`.
    pub(super) fn collect_affected(
        &self,
        changes: &[Change],
        changed_policies: &HashSet<PolicyId>,
        out: &mut BTreeMap<DeviceId, Affected>,
    ) {
        let index = &*self.index;
        let mut touched_entities: Vec<u32> = changes
            .iter()
            .filter_map(|&change| match change {
                Change::Device(id) => index.device_position(id),
                Change::User(id) => index.user_position(id),
                Change::Group(id) => index.group_position(id),
                Change::Policy => None,
            })
            .collect();
        touched_entities.sort_unstable();
        touched_entities.dedup();
        let mut touched: Vec<u32> = touched_entities
            .iter()
            .flat_map(|&entity| index.members(entity).iter().copied())
            .collect();
        touched.sort_unstable();
        touched.dedup();

        let mut hit = vec![0_u8; index.slot_count() as usize];
        let mut all = 0_u8;
        let mark = |hit: &mut [u8], all: &mut u8, scope: Scope, side: u8| match scope {
            Scope::All => *all |= side,
            Scope::Members(_) | Scope::Empty => {
                for &device in scope.members(index) {
                    hit[device as usize] |= side;
                }
            }
        };
        for &device in &touched {
            mark(&mut hit, &mut all, Scope::Members(device), BOTH);
        }

        let rules = self.rules();
        let types = &rules.types;
        let policies = [&self.connect, &self.exit].into_iter().flat_map(|layer| {
            layer
                .permits
                .iter()
                .map(|permit| &permit.scoped)
                .chain(&layer.forbids)
        });
        for scoped in policies {
            let shape = &rules.shapes[scoped.shape];
            let names_touched = || {
                shape.literals.iter().any(|literal| {
                    index.resolve(types, literal).is_some_and(|at| {
                        index
                            .ancestors(at)
                            .iter()
                            .any(|ancestor| touched_entities.binary_search(ancestor).is_ok())
                    })
                })
            };
            let whole = changed_policies.contains(&shape.id) || names_touched();
            if scoped.same_owner && !whole {
                // Pairs only join devices of one owner: a touched device
                // affects the other devices of its owner in this snapshot.
                for &device in &touched {
                    let Some(owner) = index.owner(device) else {
                        continue;
                    };
                    let principal = scoped.principal.contains(index, device);
                    let resource = scoped.resource.contains(index, device);
                    for &other in index.members(owner) {
                        if principal && scoped.resource.contains(index, other) {
                            hit[other as usize] |= INBOUND;
                        }
                        if resource && scoped.principal.contains(index, other) {
                            hit[other as usize] |= OUTBOUND;
                        }
                    }
                }
                continue;
            }
            let reaches =
                |scope: Scope| touched.iter().any(|&device| scope.contains(index, device));
            if whole || reaches(scoped.principal) {
                mark(&mut hit, &mut all, scoped.resource, INBOUND);
            }
            if whole || reaches(scoped.resource) {
                mark(&mut hit, &mut all, scoped.principal, OUTBOUND);
            }
        }

        for &device in index.devices() {
            let Some(side) = Affected::from_bits(all | hit[device as usize]) else {
                continue;
            };
            out.entry(index.device(device))
                .and_modify(|known| *known = known.union(side))
                .or_insert(side);
        }
    }
}

/// Policies that differ between two states: added, removed or edited
/// (when the policy changed), and those whose schedule makes them active in
/// one state and not the other.
pub(super) fn edited_policies(
    (before, before_at): (&Rules, Option<Timestamp>),
    (after, after_at): (&Rules, Option<Timestamp>),
    policy_changed: bool,
) -> HashSet<PolicyId> {
    let mut edited = if policy_changed {
        changed_policies(before, after)
    } else {
        HashSet::new()
    };
    if before_at != after_at {
        let activity = |rules: &Rules, at| -> HashMap<PolicyId, bool> {
            rules
                .shapes
                .iter()
                .map(|shape| (shape.id.clone(), shape.meta.active_at(at)))
                .collect()
        };
        let (was, is) = (activity(before, before_at), activity(after, after_at));
        edited.extend(
            is.into_iter()
                .filter(|(id, active)| was.get(id).is_some_and(|was| was != active))
                .map(|(id, _)| id),
        );
    }
    edited
}

/// Policies added, removed or edited between two policy sets.
fn changed_policies(before: &Rules, after: &Rules) -> HashSet<PolicyId> {
    let texts = |rules: &Rules| -> HashMap<PolicyId, String> {
        rules
            .shapes
            .iter()
            .map(|shape| (shape.id.clone(), shape.text.clone()))
            .collect()
    };
    let (before, after) = (texts(before), texts(after));
    let differs = |id: &PolicyId, text: &String, other: &HashMap<PolicyId, String>| {
        other.get(id) != Some(text)
    };
    before
        .iter()
        .filter(|(id, text)| differs(id, text, &after))
        .chain(after.iter().filter(|(id, text)| differs(id, text, &before)))
        .map(|(id, _)| id.clone())
        .collect()
}
