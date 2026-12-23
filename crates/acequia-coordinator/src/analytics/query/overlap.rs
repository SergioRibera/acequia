//! Groups shown next to another that differs from them by a few people.
//!
//! Subtracting one group's figures from the other's gives the figures of
//! the people who are in only one of them. When those are fewer than `k`,
//! one of the two groups is hidden, the smaller. The organization's total
//! counts as a group with everyone in it, and is never the one hidden.
//!
//! Which groups are hidden depends on the groups and the range asked for,
//! never on how the query filters or splits: asking for one group at a time
//! tells no more than asking for all of them.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::{Cell, ORG_TOTAL, Plan};
use acequia_core::control::admin::Dimension;

/// A group's local id.
type Group = [u8; 16];

/// Owner buckets over which two sketches are compared: with more, people
/// share buckets often enough that a small difference says nothing.
const SKETCH_MAX: u32 = 32;

/// Who is in each group now: owners of devices, by id.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct People {
    /// Everyone with a device.
    everyone: BTreeSet<[u8; 16]>,
    groups: BTreeMap<Group, BTreeSet<[u8; 16]>>,
}

impl People {
    /// Counts `owner` in the organization and in `groups`.
    pub(crate) fn add(&mut self, owner: [u8; 16], groups: impl IntoIterator<Item = Group>) {
        self.everyone.insert(owner);
        for group in groups {
            self.groups.entry(group).or_default().insert(owner);
        }
    }

    fn of(&self, group: Group) -> Option<&BTreeSet<[u8; 16]>> {
        if group == ORG_TOTAL {
            Some(&self.everyone)
        } else {
            self.groups.get(&group)
        }
        // A group that lost its members says nothing about its past ones.
        .filter(|people| !people.is_empty())
    }
}

/// The groups of `dimension`'s cells to hide so that no two of those left
/// (the organization included) differ by one to `k - 1` people: neither
/// among who is in them now nor among who contributed in the range.
///
/// Larger groups are kept first. Groups under `k` contributors are not
/// shown anyway and hide nothing.
pub(crate) fn hidden(
    people: &People,
    owners: &HashMap<Cell, u64>,
    dimension: &str,
    k: u8,
) -> BTreeSet<Group> {
    let k = u32::from(k);
    let mut shown: Vec<(Group, u64)> = owners
        .iter()
        .filter(|(cell, bits)| {
            cell.dimension == dimension
                && cell.key.is_empty()
                && cell.group != ORG_TOTAL
                && bits.count_ones() >= k
        })
        .map(|(cell, bits)| (cell.group, *bits))
        .collect();
    shown.sort_by_key(|(group, _)| (Reverse(people.of(*group).map_or(0, BTreeSet::len)), *group));
    let total = owners
        .iter()
        .find(|(cell, _)| {
            cell.dimension == dimension && cell.key.is_empty() && cell.group == ORG_TOTAL
        })
        .map_or(0, |(_, bits)| *bits);
    let mut kept = vec![(ORG_TOTAL, total)];
    let mut hidden = BTreeSet::new();
    for (group, bits) in shown {
        let close = kept.iter().any(|&(other, other_bits)| {
            members_close(people, group, other, k) || contributors_close(bits, other_bits, k)
        });
        if close {
            hidden.insert(group);
        } else {
            kept.push((group, bits));
        }
    }
    hidden
}

fn few(difference: usize, k: u32) -> bool {
    difference > 0 && u32::try_from(difference).is_ok_and(|difference| difference < k)
}

fn members_close(people: &People, a: Group, b: Group, k: u32) -> bool {
    match (people.of(a), people.of(b)) {
        (Some(a), Some(b)) => few(a.symmetric_difference(b).count(), k),
        _ => false,
    }
}

fn contributors_close(a: u64, b: u64, k: u32) -> bool {
    (a | b).count_ones() <= SKETCH_MAX && (1..k).contains(&(a ^ b).count_ones())
}

/// Takes the rows of hidden groups out of `base`: those `plan` would show
/// under the group or, split by the peer's group, about it. `of` gives a
/// row's group and first key. Returns how many groups that hides from the
/// answer.
pub(crate) fn withhold<R>(
    plan: &Plan,
    base: &mut Vec<R>,
    of: impl Fn(&R) -> (Group, &str),
    hidden: &BTreeSet<Group>,
) -> u32 {
    let by_group = plan.group_by.contains(&Dimension::Group);
    let by_peer = plan.group_by.contains(&Dimension::PeerGroup);
    let mut withheld = BTreeSet::new();
    base.retain(|row| {
        let (row_group, key) = of(row);
        let asked = match plan.group {
            Some(group) => row_group == group,
            None if by_group => row_group != ORG_TOTAL,
            None => row_group == ORG_TOTAL,
        };
        if !asked {
            return true;
        }
        let peer = by_peer
            .then(|| super::super::metric::unhex(key))
            .and_then(|bytes| Group::try_from(bytes.as_slice()).ok());
        let mut stays = true;
        for group in [Some(row_group), peer].into_iter().flatten() {
            if hidden.contains(&group) {
                withheld.insert(group);
                stays = false;
            }
        }
        stays
    });
    u32::try_from(withheld.len()).unwrap_or(u32::MAX)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn group(id: u8) -> Group {
        [id; 16]
    }

    fn person(id: u8) -> [u8; 16] {
        [id; 16]
    }

    /// Everyone in `members` (person, their groups) contributes, each in a
    /// bucket of their own.
    fn world(members: &[(u8, Vec<u8>)]) -> (People, HashMap<Cell, u64>) {
        let mut people = People::default();
        let mut owners = HashMap::new();
        for (id, groups) in members {
            people.add(person(*id), groups.iter().map(|id| group(*id)));
            for group in groups.iter().map(|id| group(*id)).chain([ORG_TOTAL]) {
                *owners.entry(cell(group)).or_default() |= 1u64 << id;
            }
        }
        (people, owners)
    }

    fn cell(group: Group) -> Cell {
        Cell {
            group,
            dimension: "group",
            key: String::new(),
        }
    }

    #[test]
    fn the_smaller_of_two_groups_a_person_apart_is_hidden() {
        // Ten people outside both keep the total away from them.
        let mut members: Vec<(u8, Vec<u8>)> = (0..5).map(|id| (id, vec![1, 2])).collect();
        members.push((5, vec![2]));
        members.extend((6..16).map(|id| (id, vec![])));
        let (people, owners) = world(&members);
        assert_eq!(
            hidden(&people, &owners, "group", 5),
            BTreeSet::from([group(1)])
        );
    }

    #[test]
    fn a_group_of_almost_everyone_is_hidden_and_one_of_everyone_is_not() {
        let mut members: Vec<(u8, Vec<u8>)> = (0..9).map(|id| (id, vec![1, 2])).collect();
        members.push((9, vec![2]));
        let (people, owners) = world(&members);
        assert_eq!(
            hidden(&people, &owners, "group", 5),
            BTreeSet::from([group(1)])
        );
    }

    #[test]
    fn groups_apart_by_enough_people_stay() {
        let members: Vec<(u8, Vec<u8>)> = (0..5)
            .map(|id| (id, vec![1, 3]))
            .chain((5..10).map(|id| (id, vec![2, 3])))
            .chain((10..15).map(|id| (id, vec![])))
            .collect();
        let (people, owners) = world(&members);
        assert_eq!(hidden(&people, &owners, "group", 5), BTreeSet::new());
    }

    #[test]
    fn groups_whose_contributors_barely_differ_are_close_whoever_is_in_them() {
        // Six more people are in group 2, one of them with data.
        let mut members: Vec<(u8, Vec<u8>)> = (0..5).map(|id| (id, vec![1, 2])).collect();
        members.extend((5..11).map(|id| (id, vec![2])));
        members.extend((11..25).map(|id| (id, vec![])));
        let (people, mut owners) = world(&members);
        assert_eq!(hidden(&people, &owners, "group", 5), BTreeSet::new());
        owners.insert(cell(group(2)), 0b11_1111);
        assert_eq!(
            hidden(&people, &owners, "group", 5),
            BTreeSet::from([group(1)])
        );
    }

    proptest! {
        /// Whatever the groups, no two shown ones, nor one and the total,
        /// are one to `k - 1` people apart.
        #[test]
        fn no_two_shown_groups_are_a_few_people_apart(
            k in 3u8..=8,
            members in proptest::collection::vec(proptest::collection::btree_set(1u8..7, 0..5), 1..30),
        ) {
            let members: Vec<(u8, Vec<u8>)> = members
                .into_iter()
                .enumerate()
                .map(|(id, groups)| (u8::try_from(id).unwrap(), groups.into_iter().collect()))
                .collect();
            let (people, owners) = world(&members);
            let hidden = hidden(&people, &owners, "group", k);
            let shown: Vec<Group> = owners
                .iter()
                .filter(|(cell, bits)| {
                    cell.group == ORG_TOTAL
                        || (bits.count_ones() >= u32::from(k) && !hidden.contains(&cell.group))
                })
                .map(|(cell, _)| cell.group)
                .collect();
            for a in &shown {
                for b in &shown {
                    let apart = people.of(*a).unwrap().symmetric_difference(people.of(*b).unwrap()).count();
                    prop_assert!(apart == 0 || apart >= usize::from(k));
                }
            }
        }
    }
}
