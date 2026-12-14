//! Dense membership index over a [`Directory`]: the transitive ancestors and
//! the member devices of every entity, so policy scopes resolve to device
//! sets without asking Cedar.
//!
//! Every entity gets a dense position: devices first (`0..devices`, in id
//! order), then users, groups and organizations. A device's position is both
//! its device index and its entity index. Positions are `u32` to halve the
//! memory of the rows at millions of devices.

use std::collections::BTreeSet;

use acequia_core::{DeviceId, GroupId, Id, IdKind, LocalId, OrgId, UserId};
use cedar_policy::EntityUid;

use super::{Directory, Types};

/// Rows of positions packed in one buffer: row `i` is
/// `items[offsets[i]..offsets[i + 1]]`.
#[derive(Debug)]
struct Rows {
    offsets: Vec<usize>,
    items: Vec<u32>,
}

impl Default for Rows {
    fn default() -> Self {
        Self {
            offsets: vec![0],
            items: Vec::new(),
        }
    }
}

impl Rows {
    /// Row `row`. Rows are only addressed by positions the index handed out,
    /// which are always in range.
    fn row(&self, row: u32) -> &[u32] {
        let row = row as usize;
        &self.items[self.offsets[row]..self.offsets[row + 1]]
    }

    fn push_sorted(&mut self, row: &mut Vec<u32>) {
        row.sort_unstable();
        row.dedup();
        self.items.extend_from_slice(row);
        self.offsets.push(self.items.len());
        row.clear();
    }
}

/// What an entity position names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EntityRef {
    Device(DeviceId),
    User(UserId),
    Group(GroupId),
    Org(OrgId),
}

/// Ancestors and members of every entity of a [`Directory`].
#[derive(Debug)]
pub(crate) struct Index {
    devices: Vec<DeviceId>,
    users: Vec<UserId>,
    groups: Vec<GroupId>,
    orgs: Vec<OrgId>,
    /// Per entity: itself and every entity it is transitively `in`, sorted.
    ancestors: Rows,
    /// Per entity: every device transitively `in` it (itself for a device),
    /// sorted.
    members: Rows,
    /// Per entity: whether every member device belongs to the entity's own
    /// organization (no cross-organization membership).
    pure: Vec<bool>,
    /// Per organization (in `orgs` order): devices whose own organization it is.
    own_devices: Vec<u32>,
}

impl Index {
    /// Indexes `directory`. References to users or groups the directory does
    /// not hold are skipped: [`Directory::entities`] rejects them first.
    pub(crate) fn new(directory: &Directory) -> Self {
        let devices: Vec<DeviceId> = directory.devices.keys().copied().collect();
        let users: Vec<UserId> = directory.users.keys().copied().collect();
        let groups: Vec<GroupId> = directory.groups.keys().copied().collect();
        let orgs: Vec<OrgId> = devices
            .iter()
            .map(Id::org)
            .chain(users.iter().map(Id::org))
            .chain(groups.iter().map(Id::org))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut index = Self {
            devices,
            users,
            groups,
            orgs,
            ancestors: Rows::default(),
            members: Rows::default(),
            pure: Vec::new(),
            own_devices: Vec::new(),
        };
        index.ancestors = index.build_ancestors(directory);
        index.members = index.build_members();
        index.pure = index.build_pure();
        index.own_devices = index.build_own_devices();
        index
    }

    pub(crate) fn device_count(&self) -> u32 {
        position(self.devices.len())
    }

    /// Id of the device at `device`.
    pub(crate) fn device(&self, device: u32) -> DeviceId {
        self.devices[device as usize]
    }

    pub(crate) fn ancestors(&self, entity: u32) -> &[u32] {
        self.ancestors.row(entity)
    }

    pub(crate) fn members(&self, entity: u32) -> &[u32] {
        self.members.row(entity)
    }

    /// Whether `device` is transitively `in` `entity` (or is it).
    pub(crate) fn is_in(&self, device: u32, entity: u32) -> bool {
        self.ancestors(device).binary_search(&entity).is_ok()
    }

    pub(crate) fn is_pure(&self, entity: u32) -> bool {
        self.pure[entity as usize]
    }

    /// Organizations with at least one device of their own, and how many.
    pub(crate) fn orgs_with_devices(&self) -> impl Iterator<Item = (OrgId, u32)> + '_ {
        self.orgs
            .iter()
            .copied()
            .zip(self.own_devices.iter().copied())
            .filter(|&(_, count)| count > 0)
    }

    pub(crate) fn device_position(&self, id: DeviceId) -> Option<u32> {
        self.devices.binary_search(&id).ok().map(position)
    }

    pub(crate) fn user_position(&self, id: UserId) -> Option<u32> {
        let found = self.users.binary_search(&id).ok()?;
        Some(self.user_base() + position(found))
    }

    pub(crate) fn group_position(&self, id: GroupId) -> Option<u32> {
        let found = self.groups.binary_search(&id).ok()?;
        Some(self.group_base() + position(found))
    }

    fn org_position(&self, id: OrgId) -> Option<u32> {
        let found = self.orgs.binary_search(&id).ok()?;
        Some(self.org_base() + position(found))
    }

    /// What `entity` names.
    pub(crate) fn entity(&self, entity: u32) -> EntityRef {
        let at = |base: u32| (entity - base) as usize;
        if entity < self.user_base() {
            EntityRef::Device(self.devices[entity as usize])
        } else if entity < self.group_base() {
            EntityRef::User(self.users[at(self.user_base())])
        } else if entity < self.org_base() {
            EntityRef::Group(self.groups[at(self.group_base())])
        } else {
            EntityRef::Org(self.orgs[at(self.org_base())])
        }
    }

    /// Position of the entity `uid` names, if the directory holds it. Only
    /// the exact uids [`Types`] produces resolve, as in Cedar.
    pub(crate) fn resolve(&self, types: &Types, uid: &EntityUid) -> Option<u32> {
        let kind = uid.type_name();
        let id = uid.id().unescaped();
        if *kind == types.org {
            self.org_position(OrgId::from(parse_hex::<32>(id)?))
        } else {
            let (org, local) = id.split_once('/')?;
            let org = OrgId::from(parse_hex::<32>(org)?);
            let local = LocalId::from(parse_hex::<16>(local)?);
            if *kind == types.device {
                self.device_position(Id::new(org, local))
            } else if *kind == types.user {
                self.user_position(Id::new(org, local))
            } else if *kind == types.group {
                self.group_position(Id::new(org, local))
            } else {
                None
            }
        }
    }

    fn user_base(&self) -> u32 {
        position(self.devices.len())
    }

    fn group_base(&self) -> u32 {
        self.user_base() + position(self.users.len())
    }

    fn org_base(&self) -> u32 {
        self.group_base() + position(self.groups.len())
    }

    fn entity_count(&self) -> u32 {
        self.org_base() + position(self.orgs.len())
    }

    fn org_of<K: IdKind>(&self, id: Id<K>) -> u32 {
        self.org_position(id.org())
            .expect("invariant: every entity's organization is indexed")
    }

    /// Organization position of `entity`.
    fn entity_org(&self, entity: u32) -> u32 {
        match self.entity(entity) {
            EntityRef::Device(id) => self.org_of(id),
            EntityRef::User(id) => self.org_of(id),
            EntityRef::Group(id) => self.org_of(id),
            EntityRef::Org(_) => entity,
        }
    }

    fn build_ancestors(&self, directory: &Directory) -> Rows {
        let closures = self.group_closures(directory);
        let groups_closure = |groups: &BTreeSet<GroupId>, row: &mut Vec<u32>| {
            for &group in groups {
                if let Ok(found) = self.groups.binary_search(&group) {
                    row.extend_from_slice(&closures[found]);
                }
            }
        };
        let user_closure = |user: UserId, row: &mut Vec<u32>| {
            if let Some(groups) = directory.users.get(&user)
                && let Some(position) = self.user_position(user)
            {
                row.extend([position, self.org_of(user)]);
                groups_closure(groups, row);
            }
        };

        let mut rows = Rows::default();
        let mut row = Vec::new();
        for (device, (&id, entry)) in (0..).zip(&directory.devices) {
            row.extend([device, self.org_of(id)]);
            if let Some(owner) = entry.owner {
                user_closure(owner, &mut row);
            }
            groups_closure(&entry.groups, &mut row);
            rows.push_sorted(&mut row);
        }
        for &user in &self.users {
            user_closure(user, &mut row);
            rows.push_sorted(&mut row);
        }
        for closure in &closures {
            row.extend_from_slice(closure);
            rows.push_sorted(&mut row);
        }
        for org in self.org_base()..self.entity_count() {
            row.push(org);
            rows.push_sorted(&mut row);
        }
        rows
    }

    /// Per group (in `groups` order): itself, every group it is nested in
    /// and the organizations of all of them. Tolerates cycles.
    fn group_closures(&self, directory: &Directory) -> Vec<Vec<u32>> {
        let mut seen = vec![false; self.groups.len()];
        let mut pending = Vec::new();
        let mut visited = Vec::new();
        self.groups
            .iter()
            .map(|&start| {
                pending.push(start);
                let mut closure = Vec::new();
                while let Some(group) = pending.pop() {
                    let Ok(found) = self.groups.binary_search(&group) else {
                        continue;
                    };
                    if std::mem::replace(&mut seen[found], true) {
                        continue;
                    }
                    visited.push(found);
                    closure.extend([self.group_base() + position(found), self.org_of(group)]);
                    if let Some(parents) = directory.groups.get(&group) {
                        pending.extend(parents.iter().copied());
                    }
                }
                for found in visited.drain(..) {
                    seen[found] = false;
                }
                closure.sort_unstable();
                closure.dedup();
                closure
            })
            .collect()
    }

    fn build_members(&self) -> Rows {
        let mut counts = vec![0usize; self.entity_count() as usize];
        for device in 0..self.device_count() {
            for &ancestor in self.ancestors(device) {
                counts[ancestor as usize] += 1;
            }
        }
        let mut offsets = Vec::with_capacity(counts.len() + 1);
        offsets.push(0);
        let mut total = 0;
        for count in &counts {
            total += count;
            offsets.push(total);
        }
        // Devices are visited in order, so every row comes out sorted.
        let mut next: Vec<usize> = offsets[..counts.len()].to_vec();
        let mut items = vec![0; total];
        for device in 0..self.device_count() {
            for &ancestor in self.ancestors(device) {
                let slot = &mut next[ancestor as usize];
                items[*slot] = device;
                *slot += 1;
            }
        }
        Rows { offsets, items }
    }

    fn build_pure(&self) -> Vec<bool> {
        let mut pure = vec![true; self.entity_count() as usize];
        for device in 0..self.device_count() {
            let org = self.entity_org(device);
            for &ancestor in self.ancestors(device) {
                if self.entity_org(ancestor) != org {
                    pure[ancestor as usize] = false;
                }
            }
        }
        pure
    }

    fn build_own_devices(&self) -> Vec<u32> {
        let mut counts = vec![0; self.orgs.len()];
        for device in &self.devices {
            if let Ok(found) = self.orgs.binary_search(&device.org()) {
                counts[found] += 1;
            }
        }
        counts
    }
}

/// Position of the `n`th element of a list.
fn position(n: usize) -> u32 {
    u32::try_from(n).expect("invariant: a directory holds fewer than 2^32 entities")
}

/// Lowercase hex of exactly `N` bytes, as `Display` of acequia ids writes it.
fn parse_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digits = text.as_bytes();
    if digits.len() != 2 * N {
        return None;
    }
    let nibble = |digit: u8| match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        _ => None,
    };
    let mut bytes = [0; N];
    for (byte, &[high, low]) in bytes.iter_mut().zip(digits.as_chunks::<2>().0) {
        *byte = (nibble(high)? << 4) | nibble(low)?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_display() {
        let org = OrgId::from([0xab; 32]);
        assert_eq!(parse_hex::<32>(&org.to_string()), Some([0xab; 32]));
        assert_eq!(parse_hex::<2>("ABCD"), None);
        assert_eq!(parse_hex::<2>("abc"), None);
    }

    #[test]
    fn ancestors_and_members_follow_nesting_and_owners() {
        let org = OrgId::from([1; 32]);
        let other = OrgId::from([2; 32]);
        let id = |n: u8| LocalId::from([n; 16]);
        let everyone = GroupId::new(org, id(1));
        let devs = GroupId::new(org, id(2));
        let alice = UserId::new(org, id(3));
        let laptop = DeviceId::new(org, id(4));
        let guest = DeviceId::new(other, id(5));
        let mut directory = Directory::default();
        directory.add_group(everyone, []);
        directory.add_group(devs, [everyone]);
        directory.add_user(alice, [devs]);
        directory.add_device(laptop, Some(alice), []);
        directory.add_device(guest, None, [devs]);
        let index = Index::new(&directory);
        let types = Types::default();

        let everyone_at = index.resolve(&types, &types.group(everyone)).unwrap();
        let laptop_at = index.resolve(&types, &types.device(laptop)).unwrap();
        let guest_at = index.resolve(&types, &types.device(guest)).unwrap();
        assert_eq!(index.members(everyone_at), &[laptop_at, guest_at]);
        assert!(index.is_in(laptop_at, index.user_position(alice).unwrap()));
        assert!(!index.is_in(guest_at, index.user_position(alice).unwrap()));
        // The guest device makes the groups cross-organization.
        assert!(!index.is_pure(everyone_at));
        assert!(index.is_pure(laptop_at));
        assert_eq!(
            index.orgs_with_devices().collect::<Vec<_>>(),
            if org < other {
                vec![(org, 1), (other, 1)]
            } else {
                vec![(other, 1), (org, 1)]
            }
        );
        // Ancestors of the guest include the organization of its group.
        let org_at = index.resolve(&types, &types.org(org)).unwrap();
        assert!(index.is_in(guest_at, org_at));
        assert_eq!(
            index.resolve(&types, &types.group(GroupId::new(org, id(9)))),
            None
        );
    }
}
