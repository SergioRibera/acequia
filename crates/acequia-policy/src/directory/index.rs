//! Membership index over a [`Directory`]: the transitive ancestors and the
//! member devices of every entity, so policy scopes resolve to device sets
//! without asking Cedar.
//!
//! Every entity holds a slot at a stable position (`u32`, to halve the
//! memory of the rows at millions of devices). Positions are handed out as
//! entities arrive and reused after they leave, so a change only touches
//! the rows of the changed entities and their descendants instead of
//! renumbering the directory. Organizations get a slot with their first
//! entity and keep it.

use std::collections::{BTreeSet, HashMap, HashSet};

use acequia_core::{DeviceId, GroupId, Id, LocalId, OrgId, UserId};
use cedar_policy::EntityUid;
use rayon::prelude::*;

use super::{Directory, DirectoryError, Types, unknown};
use crate::posture::Compliance;

/// What a position names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum EntityRef {
    Device(DeviceId),
    User(UserId),
    Group(GroupId),
    Org(OrgId),
}

impl EntityRef {
    fn org(self) -> OrgId {
        match self {
            Self::Device(id) => id.org(),
            Self::User(id) => id.org(),
            Self::Group(id) => id.org(),
            Self::Org(org) => org,
        }
    }

    fn uid(self, types: &Types) -> EntityUid {
        match self {
            Self::Device(id) => types.device(id),
            Self::User(id) => types.user(id),
            Self::Group(id) => types.group(id),
            Self::Org(org) => types.org(org),
        }
    }
}

/// One entity and what the index keeps about it, besides its ancestor and
/// member rows.
#[derive(Clone, Debug, Default)]
struct Slot {
    /// For a device: its owner's position.
    owner: Option<u32>,
    /// For a device: the posture checks it satisfies.
    compliance: Compliance,
    /// For a device: an approved exit node.
    exit_node: bool,
    /// Position of the entity's own organization (itself for one).
    org: u32,
    /// Direct parents: the owner and groups of a device, the groups of a
    /// user or group. Never the organization. Sorted.
    parents: Vec<u32>,
    /// Entities whose direct parents include this one, sorted.
    children: Vec<u32>,
    /// Members whose own organization is not this entity's.
    foreign: u32,
    /// For an organization: live devices whose own organization it is.
    own_devices: u32,
    /// For an organization: live devices, users and groups whose own
    /// organization it is. The slot is released with the last of them, so
    /// an index kept up to date holds exactly the organizations a fresh
    /// one would.
    own_entities: u32,
    /// Cedar uid, for the requests that ask Cedar.
    uid: Option<EntityUid>,
}

/// Ancestors and members of every entity of a [`Directory`].
#[derive(Clone, Debug, Default)]
pub(crate) struct Index {
    /// Per position: what it names, `None` while free. Apart from [`Slot`]:
    /// every peer of every view is looked up here.
    entities: Vec<Option<EntityRef>>,
    slots: Vec<Slot>,
    /// Per position: itself and every entity it is transitively `in`,
    /// organizations included, sorted. Apart from [`Slot`]: membership tests
    /// read these rows for every candidate pair.
    ancestors: Vec<Vec<u32>>,
    /// Per position: every device transitively `in` it (itself for a
    /// device), sorted.
    members: Vec<Vec<u32>>,
    free: Vec<u32>,
    /// Live device positions, sorted.
    devices: Vec<u32>,
    /// Approved exit nodes among them, sorted.
    exit_nodes: Vec<u32>,
    device_at: HashMap<DeviceId, u32>,
    user_at: HashMap<UserId, u32>,
    group_at: HashMap<GroupId, u32>,
    org_at: HashMap<OrgId, u32>,
}

impl Index {
    /// Indexes `directory`.
    ///
    /// # Errors
    ///
    /// [`DirectoryError`] when a membership names an entity the directory
    /// lacks or groups are nested in a cycle.
    pub(crate) fn new(directory: &Directory, types: &Types) -> Result<Self, DirectoryError> {
        let everything: Vec<EntityRef> = directory
            .groups
            .keys()
            .map(|&id| EntityRef::Group(id))
            .chain(directory.users.keys().map(|&id| EntityRef::User(id)))
            .chain(directory.devices.keys().map(|&id| EntityRef::Device(id)))
            .collect();
        let mut index = Self::default();
        index.update(directory, types, everything)?;
        Ok(index)
    }

    /// Brings the index to `directory`, given every entity whose entry was
    /// added, removed or edited since the directory the index reflects.
    /// Checks everything before changing anything, so on error the index
    /// still reflects the previous directory.
    ///
    /// # Errors
    ///
    /// [`DirectoryError::UnknownReference`] when a changed entry names an
    /// entity that is neither in `directory` nor indexed or changed, or a
    /// removed entity is still named by an entry not listed as changed;
    /// [`DirectoryError::Cycle`] when a changed group closes a nesting cycle.
    pub(crate) fn update(
        &mut self,
        directory: &Directory,
        types: &Types,
        mut changed: Vec<EntityRef>,
    ) -> Result<(), DirectoryError> {
        changed.sort_unstable();
        changed.dedup();
        self.validate(directory, &changed)?;

        let (present, removed): (Vec<EntityRef>, Vec<EntityRef>) = changed
            .into_iter()
            .partition(|&entity| directory.contains(entity));
        let removed: Vec<u32> = removed
            .into_iter()
            .filter_map(|entity| self.position(entity))
            .collect();

        let present: Vec<u32> = present
            .into_iter()
            .map(|entity| match self.position(entity) {
                Some(at) => at,
                None => self.create(entity, types),
            })
            .collect();
        for &at in &present {
            let parents = self.direct_parents(directory, at);
            self.set_parents(at, parents);
            if let EntityRef::Device(id) = self.entity(at) {
                let owner = directory
                    .owner(id)
                    .and_then(|owner| self.user_position(owner));
                let slot = self.slot_mut(at);
                slot.owner = owner;
                slot.compliance = directory.compliance(id);
                slot.exit_node = directory.is_exit_node(id);
                if directory.is_exit_node(id) {
                    insert_sorted(&mut self.exit_nodes, at);
                } else {
                    remove_sorted(&mut self.exit_nodes, at);
                }
            }
        }
        for &at in &removed {
            self.set_parents(at, Vec::new());
        }

        self.recompute(&self.descendants(&present));
        for &at in &removed {
            self.release(at);
        }
        Ok(())
    }

    /// Positions of every slot, free ones included: the size of per-entity
    /// marks.
    pub(crate) fn slot_count(&self) -> u32 {
        position(self.slots.len())
    }

    /// Live device positions, sorted.
    pub(crate) fn devices(&self) -> &[u32] {
        &self.devices
    }

    /// Id of the device at `device`.
    ///
    /// # Panics
    ///
    /// When `device` does not hold a device: positions come from
    /// [`Index::devices`] and member rows, which hold only devices.
    pub(crate) fn device(&self, device: u32) -> DeviceId {
        match self.entity(device) {
            EntityRef::Device(id) => id,
            other => panic!("invariant: position {device} holds a device, not {other:?}"),
        }
    }

    pub(crate) fn is_device(&self, entity: u32) -> bool {
        matches!(self.entities[entity as usize], Some(EntityRef::Device(_)))
    }

    pub(crate) fn ancestors(&self, entity: u32) -> &[u32] {
        &self.ancestors[entity as usize]
    }

    pub(crate) fn members(&self, entity: u32) -> &[u32] {
        &self.members[entity as usize]
    }

    /// Whether `device` is transitively `in` `entity` (or is it).
    pub(crate) fn is_in(&self, device: u32, entity: u32) -> bool {
        self.ancestors(device).binary_search(&entity).is_ok()
    }

    /// Owner of the device at `device`.
    pub(crate) fn owner(&self, device: u32) -> Option<u32> {
        self.slot(device).owner
    }

    /// Whether two devices have the same owner (and have one).
    pub(crate) fn same_owner(&self, a: u32, b: u32) -> bool {
        let owner = self.owner(a);
        owner.is_some() && owner == self.owner(b)
    }

    /// Approved exit nodes, sorted.
    pub(crate) fn exit_nodes(&self) -> &[u32] {
        &self.exit_nodes
    }

    /// Whether the device at `device` is an approved exit node.
    pub(crate) fn is_exit_node(&self, device: u32) -> bool {
        self.slot(device).exit_node
    }

    /// Posture checks the device at `device` satisfies.
    pub(crate) fn compliance(&self, device: u32) -> &Compliance {
        &self.slot(device).compliance
    }

    /// A chain of direct memberships from `entity` up to `ancestor`, both
    /// included; `None` when `entity` is not in `ancestor`.
    pub(crate) fn path(&self, entity: u32, ancestor: u32) -> Option<Vec<u32>> {
        if self.ancestors(entity).binary_search(&ancestor).is_err() {
            return None;
        }
        let mut path = vec![entity];
        let mut at = entity;
        while at != ancestor {
            let slot = self.slot(at);
            at = slot
                .parents
                .iter()
                .copied()
                .find(|&parent| self.ancestors(parent).binary_search(&ancestor).is_ok())
                .unwrap_or(slot.org);
            path.push(at);
        }
        Some(path)
    }

    /// Whether every member device belongs to the entity's own organization.
    pub(crate) fn is_pure(&self, entity: u32) -> bool {
        self.slot(entity).foreign == 0
    }

    /// Cedar uid of `entity`.
    pub(crate) fn uid(&self, entity: u32) -> Option<&EntityUid> {
        self.slot(entity).uid.as_ref()
    }

    /// Organizations with at least one device of their own, and how many.
    pub(crate) fn orgs_with_devices(&self) -> impl Iterator<Item = (OrgId, u32)> + '_ {
        self.org_at
            .iter()
            .map(|(&org, &at)| (org, self.slot(at).own_devices))
            .filter(|&(_, count)| count > 0)
    }

    pub(crate) fn device_position(&self, id: DeviceId) -> Option<u32> {
        self.device_at.get(&id).copied()
    }

    pub(crate) fn user_position(&self, id: UserId) -> Option<u32> {
        self.user_at.get(&id).copied()
    }

    pub(crate) fn group_position(&self, id: GroupId) -> Option<u32> {
        self.group_at.get(&id).copied()
    }

    fn position(&self, entity: EntityRef) -> Option<u32> {
        match entity {
            EntityRef::Device(id) => self.device_position(id),
            EntityRef::User(id) => self.user_position(id),
            EntityRef::Group(id) => self.group_position(id),
            EntityRef::Org(id) => self.org_at.get(&id).copied(),
        }
    }

    /// What `entity` names.
    ///
    /// # Panics
    ///
    /// When `entity` is a free slot: positions are only taken from the
    /// index's own live rows and lookups.
    pub(crate) fn entity(&self, entity: u32) -> EntityRef {
        self.entities[entity as usize]
            .expect("invariant: positions handed out by the index are live")
    }

    /// Position of the entity `uid` names, if the directory holds it. Only
    /// the exact uids [`Types`] produces resolve, as in Cedar.
    pub(crate) fn resolve(&self, types: &Types, uid: &EntityUid) -> Option<u32> {
        let kind = uid.type_name();
        let id = uid.id().unescaped();
        if *kind == types.org {
            self.position(EntityRef::Org(OrgId::from(parse_hex::<32>(id)?)))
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

    /// Positions are only ever taken from the index itself, so they are in
    /// range.
    fn slot(&self, at: u32) -> &Slot {
        &self.slots[at as usize]
    }

    fn slot_mut(&mut self, at: u32) -> &mut Slot {
        &mut self.slots[at as usize]
    }

    /// Rejects changes the index could not apply exactly: references to
    /// entities that will not be indexed, removed entities still referenced
    /// by entries that were not changed, and nesting cycles.
    fn validate(&self, directory: &Directory, changed: &[EntityRef]) -> Result<(), DirectoryError> {
        let is_changed = |entity: EntityRef| changed.binary_search(&entity).is_ok();
        let known = |entity: EntityRef| {
            directory.contains(entity) && (is_changed(entity) || self.position(entity).is_some())
        };
        for &entity in changed {
            for parent in directory.parents(entity) {
                if !known(parent) {
                    return Err(unknown(entity, parent));
                }
            }
            if !directory.contains(entity)
                && let Some(at) = self.position(entity)
            {
                for &child in &self.slot(at).children {
                    let child = self.entity(child);
                    if !is_changed(child) {
                        return Err(unknown(child, entity));
                    }
                }
            }
        }
        directory.check_acyclic(changed.iter().filter_map(|&entity| match entity {
            EntityRef::Group(id) => Some(id),
            EntityRef::Device(_) | EntityRef::User(_) | EntityRef::Org(_) => None,
        }))
    }

    /// Takes a free slot for `entity` (and one for its organization when it
    /// is the first entity of it).
    fn create(&mut self, entity: EntityRef, types: &Types) -> u32 {
        let org = self.org_slot(entity.org(), types);
        let at = self.alloc(
            entity,
            Slot {
                org,
                uid: Some(entity.uid(types)),
                ..Slot::default()
            },
        );
        match entity {
            EntityRef::Device(id) => {
                self.device_at.insert(id, at);
                insert_sorted(&mut self.devices, at);
                self.slot_mut(org).own_devices += 1;
            }
            EntityRef::User(id) => {
                self.user_at.insert(id, at);
            }
            EntityRef::Group(id) => {
                self.group_at.insert(id, at);
            }
            EntityRef::Org(_) => {}
        }
        self.slot_mut(org).own_entities += 1;
        at
    }

    fn org_slot(&mut self, org: OrgId, types: &Types) -> u32 {
        if let Some(&at) = self.org_at.get(&org) {
            return at;
        }
        let entity = EntityRef::Org(org);
        let at = self.alloc(
            entity,
            Slot {
                uid: Some(entity.uid(types)),
                ..Slot::default()
            },
        );
        self.slot_mut(at).org = at;
        self.ancestors[at as usize].push(at);
        self.org_at.insert(org, at);
        at
    }

    /// A position for `entity`, with empty rows.
    fn alloc(&mut self, entity: EntityRef, slot: Slot) -> u32 {
        if let Some(at) = self.free.pop() {
            self.entities[at as usize] = Some(entity);
            *self.slot_mut(at) = slot;
            at
        } else {
            self.entities.push(Some(entity));
            self.slots.push(slot);
            self.ancestors.push(Vec::new());
            self.members.push(Vec::new());
            position(self.slots.len() - 1)
        }
    }

    /// Frees a removed entity's slot, and its organization's with the last
    /// entity of it. Its members and children are gone by now: they were all
    /// changed and recomputed without it.
    fn release(&mut self, at: u32) {
        let entity = self.entities[at as usize].take();
        let slot = std::mem::take(self.slot_mut(at));
        let ancestors = std::mem::take(&mut self.ancestors[at as usize]);
        self.members[at as usize].clear();
        debug_assert!(slot.children.is_empty() && slot.parents.is_empty());
        match entity {
            Some(EntityRef::Device(id)) => {
                for &ancestor in ancestors.iter().filter(|&&ancestor| ancestor != at) {
                    self.remove_member(ancestor, at, slot.org);
                }
                self.device_at.remove(&id);
                remove_sorted(&mut self.devices, at);
                remove_sorted(&mut self.exit_nodes, at);
                self.slot_mut(slot.org).own_devices -= 1;
            }
            Some(EntityRef::User(id)) => {
                self.user_at.remove(&id);
            }
            Some(EntityRef::Group(id)) => {
                self.group_at.remove(&id);
            }
            Some(EntityRef::Org(id)) => {
                self.org_at.remove(&id);
            }
            None => {}
        }
        self.free.push(at);
        if let Some(EntityRef::Device(_) | EntityRef::User(_) | EntityRef::Group(_)) = entity {
            let org = self.slot_mut(slot.org);
            org.own_entities -= 1;
            if org.own_entities == 0 {
                self.release(slot.org);
            }
        }
    }

    /// Direct parents of the entity at `at` as `directory` lists them.
    /// [`Index::validate`] has checked that every one is indexed.
    fn direct_parents(&self, directory: &Directory, at: u32) -> Vec<u32> {
        let mut parents: Vec<u32> = directory
            .parents(self.entity(at))
            .filter_map(|parent| self.position(parent))
            .collect();
        parents.sort_unstable();
        parents.dedup();
        parents
    }

    fn set_parents(&mut self, at: u32, parents: Vec<u32>) {
        let old = std::mem::replace(&mut self.slot_mut(at).parents, parents);
        let new = self.slot(at).parents.clone();
        for_each_difference(&old, &new, |parent, added| {
            let children = &mut self.slot_mut(parent).children;
            if added {
                insert_sorted(children, at);
            } else {
                remove_sorted(children, at);
            }
        });
    }

    /// `roots` and everything transitively under them.
    fn descendants(&self, roots: &[u32]) -> Vec<u32> {
        let mut seen = vec![false; self.slots.len()];
        let mut pending = roots.to_vec();
        let mut out = Vec::new();
        while let Some(at) = pending.pop() {
            if !std::mem::replace(&mut seen[at as usize], true) {
                out.push(at);
                pending.extend_from_slice(&self.slot(at).children);
            }
        }
        out
    }

    /// Recomputes the ancestors of `stale` (closed under descendants) and
    /// the member rows that depend on them. Entities outside `stale` keep
    /// their rows: none of their ancestry changed.
    fn recompute(&mut self, stale: &[u32]) {
        let mut groups = Vec::new();
        let mut users = Vec::new();
        let mut devices = Vec::new();
        for &at in stale {
            match self.entity(at) {
                EntityRef::Group(_) => groups.push(at),
                EntityRef::User(_) => users.push(at),
                EntityRef::Device(_) => devices.push(at),
                EntityRef::Org(_) => {}
            }
        }
        let mut row = Vec::new();
        for at in self.parents_first(&groups) {
            self.ancestors[at as usize] = self.ancestor_row(at, &mut row);
        }
        // Users only have groups as parents, devices only users and groups:
        // each batch depends on finished rows alone.
        let rows = self.ancestor_rows(&users);
        for (at, ancestors) in users.into_iter().zip(rows) {
            self.ancestors[at as usize] = ancestors;
        }
        devices.sort_unstable();
        let rows = self.ancestor_rows(&devices);
        for (at, ancestors) in devices.into_iter().zip(rows) {
            let old = std::mem::replace(&mut self.ancestors[at as usize], ancestors);
            let new = self.ancestors[at as usize].clone();
            let org = self.slot(at).org;
            for_each_difference(&old, &new, |ancestor, added| {
                if added {
                    self.add_member(ancestor, at, org);
                } else {
                    self.remove_member(ancestor, at, org);
                }
            });
        }
    }

    /// `groups` ordered so every group comes after its parents among them.
    fn parents_first(&self, groups: &[u32]) -> Vec<u32> {
        let wanted: HashSet<u32> = groups.iter().copied().collect();
        let mut placed = HashSet::new();
        let mut out = Vec::with_capacity(groups.len());
        let mut stack: Vec<(u32, usize)> = Vec::new();
        for &start in groups {
            if !placed.insert(start) {
                continue;
            }
            stack.push((start, 0));
            while let Some((group, next)) = stack.pop() {
                let parent = self.slot(group).parents.get(next).copied();
                match parent {
                    Some(parent) => {
                        stack.push((group, next + 1));
                        if wanted.contains(&parent) && placed.insert(parent) {
                            stack.push((parent, 0));
                        }
                    }
                    None => out.push(group),
                }
            }
        }
        out
    }

    /// Ancestor rows of `entities`, whose parents' rows are final, computed
    /// in parallel.
    fn ancestor_rows(&self, entities: &[u32]) -> Vec<Vec<u32>> {
        entities
            .par_iter()
            .with_min_len(1024)
            .map_init(Vec::new, |row, &at| self.ancestor_row(at, row))
            .collect()
    }

    /// Itself, its organization and its parents' ancestors.
    fn ancestor_row(&self, at: u32, row: &mut Vec<u32>) -> Vec<u32> {
        let slot = self.slot(at);
        row.clear();
        row.extend([at, slot.org]);
        for &parent in &slot.parents {
            row.extend_from_slice(self.ancestors(parent));
        }
        row.sort_unstable();
        row.dedup();
        row.clone()
    }

    fn add_member(&mut self, entity: u32, device: u32, device_org: u32) {
        insert_sorted(&mut self.members[entity as usize], device);
        let slot = self.slot_mut(entity);
        if slot.org != device_org {
            slot.foreign += 1;
        }
    }

    fn remove_member(&mut self, entity: u32, device: u32, device_org: u32) {
        remove_sorted(&mut self.members[entity as usize], device);
        let slot = self.slot_mut(entity);
        if slot.org != device_org {
            slot.foreign -= 1;
        }
    }
}

impl Directory {
    fn contains(&self, entity: EntityRef) -> bool {
        match entity {
            EntityRef::Device(id) => self.devices.contains_key(&id),
            EntityRef::User(id) => self.users.contains_key(&id),
            EntityRef::Group(id) => self.groups.contains_key(&id),
            EntityRef::Org(_) => true,
        }
    }

    /// Direct parents of `entity`; nothing when the directory lacks it.
    fn parents(&self, entity: EntityRef) -> impl Iterator<Item = EntityRef> + '_ {
        let groups = match entity {
            EntityRef::Device(id) => self.devices.get(&id).map(|entry| &entry.groups),
            EntityRef::User(id) => self.users.get(&id),
            EntityRef::Group(id) => self.groups.get(&id),
            EntityRef::Org(_) => None,
        };
        let owner = match entity {
            EntityRef::Device(id) => self.devices.get(&id).and_then(|entry| entry.owner),
            EntityRef::User(_) | EntityRef::Group(_) | EntityRef::Org(_) => None,
        };
        owner
            .map(EntityRef::User)
            .into_iter()
            .chain(groups.into_iter().flatten().map(|&id| EntityRef::Group(id)))
    }

    /// Fails when a nesting cycle is reachable from `starts`. A new cycle
    /// always passes through a group whose parents changed, so checking
    /// from the changed groups finds it.
    fn check_acyclic(&self, starts: impl Iterator<Item = GroupId>) -> Result<(), DirectoryError> {
        let mut open = BTreeSet::new();
        let mut done = HashSet::new();
        let mut stack: Vec<(GroupId, std::collections::btree_set::Iter<'_, GroupId>)> = Vec::new();
        for start in starts {
            let Some(parents) = self.groups.get(&start) else {
                continue;
            };
            if done.contains(&start) {
                continue;
            }
            open.insert(start);
            stack.push((start, parents.iter()));
            while let Some((group, parents)) = stack.last_mut() {
                let group = *group;
                let Some(&parent) = parents.next() else {
                    open.remove(&group);
                    done.insert(group);
                    stack.pop();
                    continue;
                };
                if open.contains(&parent) {
                    return Err(DirectoryError::Cycle(parent));
                }
                if !done.contains(&parent)
                    && let Some(grandparents) = self.groups.get(&parent)
                {
                    open.insert(parent);
                    stack.push((parent, grandparents.iter()));
                }
            }
        }
        Ok(())
    }
}

/// Calls `apply(item, true)` for items only in `new` and `apply(item,
/// false)` for items only in `old`; both are sorted.
fn for_each_difference(old: &[u32], new: &[u32], mut apply: impl FnMut(u32, bool)) {
    let (mut old, mut new) = (old.iter().peekable(), new.iter().peekable());
    loop {
        match (old.peek(), new.peek()) {
            (Some(&&a), Some(&&b)) if a == b => {
                old.next();
                new.next();
            }
            (Some(&&a), Some(&&b)) if a < b => {
                apply(a, false);
                old.next();
            }
            (_, Some(&&b)) => {
                apply(b, true);
                new.next();
            }
            (Some(&&a), None) => {
                apply(a, false);
                old.next();
            }
            (None, None) => break,
        }
    }
}

fn insert_sorted(row: &mut Vec<u32>, item: u32) {
    if let Err(at) = row.binary_search(&item) {
        row.insert(at, item);
    }
}

fn remove_sorted(row: &mut Vec<u32>, item: u32) {
    if let Ok(at) = row.binary_search(&item) {
        row.remove(at);
    }
}

/// Position of the `n`th slot.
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
        let types = Types::default();
        let index = Index::new(&directory, &types).unwrap();

        let everyone_at = index.resolve(&types, &types.group(everyone)).unwrap();
        let laptop_at = index.resolve(&types, &types.device(laptop)).unwrap();
        let guest_at = index.resolve(&types, &types.device(guest)).unwrap();
        let mut members = vec![laptop_at, guest_at];
        members.sort_unstable();
        assert_eq!(index.members(everyone_at), members.as_slice());
        assert!(index.is_in(laptop_at, index.user_position(alice).unwrap()));
        assert!(!index.is_in(guest_at, index.user_position(alice).unwrap()));
        // The guest device makes the groups cross-organization.
        assert!(!index.is_pure(everyone_at));
        assert!(index.is_pure(laptop_at));
        let orgs: BTreeSet<_> = index.orgs_with_devices().collect();
        assert_eq!(orgs, BTreeSet::from([(org, 1), (other, 1)]));
        // Ancestors of the guest include the organization of its group.
        let org_at = index.resolve(&types, &types.org(org)).unwrap();
        assert!(index.is_in(guest_at, org_at));
        assert_eq!(
            index.resolve(&types, &types.group(GroupId::new(org, id(9)))),
            None
        );
    }

    #[test]
    fn removal_frees_rows_and_slots() {
        let org = OrgId::from([1; 32]);
        let id = |n: u8| LocalId::from([n; 16]);
        let team = GroupId::new(org, id(1));
        let alice = UserId::new(org, id(2));
        let laptop = DeviceId::new(org, id(3));
        let mut directory = Directory::default();
        directory.add_group(team, []);
        directory.add_user(alice, [team]);
        directory.add_device(laptop, Some(alice), []);
        let types = Types::default();
        let mut index = Index::new(&directory, &types).unwrap();
        let team_at = index.group_position(team).unwrap();
        assert_eq!(index.members(team_at).len(), 1);

        // Removing the group without listing its user would leave a
        // dangling reference.
        directory.remove_group(team);
        directory.add_user(alice, []);
        let error = index
            .update(&directory, &types, vec![EntityRef::Group(team)])
            .unwrap_err();
        assert!(matches!(error, DirectoryError::UnknownReference { .. }));
        assert_eq!(index.members(team_at).len(), 1);

        index
            .update(
                &directory,
                &types,
                vec![EntityRef::Group(team), EntityRef::User(alice)],
            )
            .unwrap();
        assert_eq!(index.group_position(team), None);
        let laptop_at = index.device_position(laptop).unwrap();
        assert_eq!(index.ancestors(laptop_at).len(), 3);

        // A freed slot is reused.
        directory.add_group(team, []);
        index
            .update(&directory, &types, vec![EntityRef::Group(team)])
            .unwrap();
        assert_eq!(index.group_position(team), Some(team_at));
        assert_eq!(index.members(team_at), &[] as &[u32]);
    }

    #[test]
    fn organizations_leave_with_their_last_entity() {
        let org = OrgId::from([1; 32]);
        let other = OrgId::from([2; 32]);
        let laptop = DeviceId::new(org, LocalId::from([1; 16]));
        let guest = UserId::new(other, LocalId::from([2; 16]));
        let mut directory = Directory::default();
        directory.add_device(laptop, None, []);
        directory.add_user(guest, []);
        let types = Types::default();
        let mut index = Index::new(&directory, &types).unwrap();
        assert!(index.resolve(&types, &types.org(other)).is_some());

        directory.remove_user(guest);
        index
            .update(&directory, &types, vec![EntityRef::User(guest)])
            .unwrap();
        // Exactly what a fresh index of the same directory holds.
        assert_eq!(index.resolve(&types, &types.org(other)), None);
        assert!(index.resolve(&types, &types.org(org)).is_some());
        assert_eq!(index.slots.len() - index.free.len(), 2);

        directory.add_user(guest, []);
        index
            .update(&directory, &types, vec![EntityRef::User(guest)])
            .unwrap();
        let other_at = index.resolve(&types, &types.org(other)).unwrap();
        assert!(index.is_in(index.user_position(guest).unwrap(), other_at));
    }

    #[test]
    fn nesting_cycles_are_rejected() {
        let org = OrgId::from([1; 32]);
        let a = GroupId::new(org, LocalId::from([1; 16]));
        let b = GroupId::new(org, LocalId::from([2; 16]));
        let mut directory = Directory::default();
        directory.add_group(a, [b]);
        directory.add_group(b, []);
        let types = Types::default();
        let mut index = Index::new(&directory, &types).unwrap();
        directory.add_group(b, [a]);
        assert!(matches!(
            index.update(&directory, &types, vec![EntityRef::Group(b)]),
            Err(DirectoryError::Cycle(_))
        ));
        directory.add_group(a, [a]);
        assert!(matches!(
            Index::new(&directory, &types),
            Err(DirectoryError::Cycle(_))
        ));
    }
}
