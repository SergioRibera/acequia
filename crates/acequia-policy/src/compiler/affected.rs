//! Which nodes a change between two snapshots may affect, so the coordinator
//! recomputes only those views.

use std::collections::{BTreeSet, HashMap, HashSet};

use acequia_core::{DeviceId, GroupId, UserId};
use cedar_policy::PolicyId;

use super::{Compiler, Scope};
use crate::policy::Rules;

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
        let edited = if changes.contains(&Change::Policy) {
            changed_policies(before.rules(), self.rules())
        } else {
            HashSet::new()
        };
        let mut affected = BTreeSet::new();
        before.collect_affected(changes, &edited, &mut affected);
        self.collect_affected(changes, &edited, &mut affected);
        affected.retain(|&device| self.index.device_position(device).is_some());
        affected
    }

    /// Adds the devices of this snapshot that `changes` may affect.
    pub(super) fn collect_affected(
        &self,
        changes: &[Change],
        changed_policies: &HashSet<PolicyId>,
        out: &mut BTreeSet<DeviceId>,
    ) {
        let index = &self.index;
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

        let mut hit = vec![false; index.slot_count() as usize];
        let mut all = false;
        let mut mark = |scope: Scope| match scope {
            Scope::All => all = true,
            Scope::Members(_) | Scope::Empty => {
                for &device in scope.members(index) {
                    hit[device as usize] = true;
                }
            }
        };
        for &device in &touched {
            mark(Scope::Members(device));
        }

        let rules = self.rules();
        let types = &rules.types;
        let policies = self
            .permits
            .iter()
            .map(|permit| &permit.scoped)
            .chain(&self.forbids);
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
            let reaches =
                |scope: Scope| touched.iter().any(|&device| scope.contains(index, device));
            if whole || reaches(scoped.principal) {
                mark(scoped.resource);
            }
            if whole || reaches(scoped.resource) {
                mark(scoped.principal);
            }
        }

        let devices = index
            .devices()
            .iter()
            .filter(|&&device| all || hit[device as usize]);
        out.extend(devices.map(|&device| index.device(device)));
    }
}

/// Policies added, removed or edited between two policy sets.
pub(super) fn changed_policies(before: &Rules, after: &Rules) -> HashSet<PolicyId> {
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
