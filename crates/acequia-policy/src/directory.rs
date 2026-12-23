//! The organization's users, groups and devices, as Cedar entities.

mod index;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr as _;

use acequia_core::{DeviceId, GroupId, Id, IdKind, OrgId, UserId};
use cedar_policy::entities_errors::EntitiesError;
use cedar_policy::{Entities, EntityId, EntityTypeName, EntityUid, RestrictedExpression};

pub(crate) use index::{EntityRef, Index};

use crate::posture::Compliance;

/// An entity of the directory: what scopes, exceptions and membership
/// paths name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Entity {
    /// An organization.
    Org(OrgId),
    /// A group.
    Group(GroupId),
    /// A user.
    User(UserId),
    /// A device.
    Device(DeviceId),
}

impl From<EntityRef> for Entity {
    fn from(entity: EntityRef) -> Self {
        match entity {
            EntityRef::Org(id) => Self::Org(id),
            EntityRef::Group(id) => Self::Group(id),
            EntityRef::User(id) => Self::User(id),
            EntityRef::Device(id) => Self::Device(id),
        }
    }
}

/// Entity type names of the schema.
#[derive(Debug)]
pub(crate) struct Types {
    org: EntityTypeName,
    group: EntityTypeName,
    user: EntityTypeName,
    device: EntityTypeName,
}

impl Default for Types {
    fn default() -> Self {
        let name = |name: &str| {
            EntityTypeName::from_str(name)
                .expect("invariant: entity type names of the schema are valid")
        };
        Self {
            org: name("Acequia::Org"),
            group: name("Acequia::Group"),
            user: name("Acequia::User"),
            device: name("Acequia::Device"),
        }
    }
}

impl Types {
    pub(crate) fn org(&self, org: OrgId) -> EntityUid {
        let mut text = String::with_capacity(64);
        push_hex(&mut text, org.as_bytes());
        uid(&self.org, &text)
    }

    pub(crate) fn group(&self, id: GroupId) -> EntityUid {
        uid(&self.group, &id_text(id))
    }

    pub(crate) fn user(&self, id: UserId) -> EntityUid {
        uid(&self.user, &id_text(id))
    }

    pub(crate) fn device(&self, id: DeviceId) -> EntityUid {
        uid(&self.device, &id_text(id))
    }

    pub(crate) fn is_device(&self, kind: &EntityTypeName) -> bool {
        *kind == self.device
    }

    /// The entity `uid` names, if it is one of the schema's entity types
    /// with a well-formed id.
    pub(crate) fn entity(&self, uid: &EntityUid) -> Option<Entity> {
        let kind = uid.type_name();
        let id = uid.id().unescaped();
        if *kind == self.org {
            id.parse().ok().map(Entity::Org)
        } else if *kind == self.group {
            id.parse().ok().map(Entity::Group)
        } else if *kind == self.user {
            id.parse().ok().map(Entity::User)
        } else if *kind == self.device {
            id.parse().ok().map(Entity::Device)
        } else {
            None
        }
    }
}

fn uid(kind: &EntityTypeName, id: &str) -> EntityUid {
    EntityUid::from_type_name_and_id(kind.clone(), EntityId::new(id))
}

/// What `Display` of an [`Id`] writes (`<org hex>/<local hex>`), without the
/// formatter's per-byte cost: compiling a large directory formats every id.
fn id_text<K: IdKind>(id: Id<K>) -> String {
    let mut text = String::with_capacity(97);
    push_hex(&mut text, id.org().as_bytes());
    text.push('/');
    push_hex(&mut text, id.local().as_bytes());
    text
}

fn push_hex(text: &mut String, bytes: &[u8]) {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    for &byte in bytes {
        text.push(char::from(DIGITS[usize::from(byte >> 4)]));
        text.push(char::from(DIGITS[usize::from(byte & 0x0f)]));
    }
}

/// A device as policy sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DeviceEntry {
    owner: Option<UserId>,
    groups: BTreeSet<GroupId>,
    compliance: Compliance,
    /// An approved exit node.
    exit_node: bool,
}

/// Users, groups and devices with their memberships. The coordinator builds
/// it from the database; nothing else is needed to evaluate policy.
#[derive(Clone, Debug, Default)]
pub struct Directory {
    groups: BTreeMap<GroupId, BTreeSet<GroupId>>,
    users: BTreeMap<UserId, BTreeSet<GroupId>>,
    devices: BTreeMap<DeviceId, DeviceEntry>,
}

/// Why a [`Directory`] cannot become Cedar entities.
#[derive(Debug, thiserror::Error)]
pub enum DirectoryError {
    /// A membership names a user or group the directory does not hold.
    #[error("{member} refers to unknown {missing}")]
    UnknownReference {
        /// The entity holding the reference.
        member: String,
        /// The missing entity.
        missing: String,
    },
    /// Groups are nested in a cycle through this group.
    #[error("group {0} is nested in itself")]
    Cycle(GroupId),
    /// Cedar rejected the entities.
    #[error("invalid policy entities")]
    Entities(#[source] Box<EntitiesError>),
}

impl Directory {
    /// Whether the directory holds `group`.
    #[must_use]
    pub fn contains_group(&self, group: GroupId) -> bool {
        self.groups.contains_key(&group)
    }

    /// Whether the directory holds `user`.
    #[must_use]
    pub fn contains_user(&self, user: UserId) -> bool {
        self.users.contains_key(&user)
    }

    /// The groups `device` belongs to directly; none for unknown devices.
    #[must_use]
    pub fn device_groups(&self, device: DeviceId) -> BTreeSet<GroupId> {
        self.devices
            .get(&device)
            .map(|entry| entry.groups.clone())
            .unwrap_or_default()
    }

    /// The groups `user` belongs to directly; none for unknown users.
    #[must_use]
    pub fn user_groups(&self, user: UserId) -> BTreeSet<GroupId> {
        self.users.get(&user).cloned().unwrap_or_default()
    }

    /// The groups `group` is nested in directly; none for unknown groups.
    #[must_use]
    pub fn group_parents(&self, group: GroupId) -> BTreeSet<GroupId> {
        self.groups.get(&group).cloned().unwrap_or_default()
    }

    /// Adds a group nested in `parents`, or replaces its parents.
    pub fn add_group(&mut self, id: GroupId, parents: impl IntoIterator<Item = GroupId>) {
        self.groups.insert(id, parents.into_iter().collect());
    }

    /// Adds a user who belongs to `groups`, or replaces its groups.
    pub fn add_user(&mut self, id: UserId, groups: impl IntoIterator<Item = GroupId>) {
        self.users.insert(id, groups.into_iter().collect());
    }

    /// Adds a device owned by `owner` (`None` for foreign devices) that also
    /// belongs to `groups` directly, or replaces its owner and groups. A new
    /// device satisfies no posture check until [`Directory::set_compliance`]
    /// and is no exit node until [`Directory::set_exit_node`]; a replaced
    /// one keeps both.
    pub fn add_device(
        &mut self,
        id: DeviceId,
        owner: Option<UserId>,
        groups: impl IntoIterator<Item = GroupId>,
    ) {
        let groups = groups.into_iter().collect();
        let (compliance, exit_node) = self
            .devices
            .get(&id)
            .map(|entry| (entry.compliance, entry.exit_node))
            .unwrap_or_default();
        self.devices.insert(
            id,
            DeviceEntry {
                owner,
                groups,
                compliance,
                exit_node,
            },
        );
    }

    /// Marks `device` as an approved exit node or not; returns whether the
    /// directory holds the device. Netmaps list only approved exit nodes
    /// ([`NetmapView::exits`](crate::NetmapView::exits)). A change is
    /// reported to the compiler as [`Change::Device`](crate::Change::Device).
    pub fn set_exit_node(&mut self, device: DeviceId, approved: bool) -> bool {
        self.devices
            .get_mut(&device)
            .map(|entry| entry.exit_node = approved)
            .is_some()
    }

    /// Whether `device` is an approved exit node.
    #[must_use]
    pub fn is_exit_node(&self, device: DeviceId) -> bool {
        self.devices
            .get(&device)
            .is_some_and(|entry| entry.exit_node)
    }

    /// Sets the posture checks `device` currently satisfies; returns whether
    /// the directory holds the device. A change is reported to the compiler
    /// as [`Change::Device`](crate::Change::Device).
    pub fn set_compliance(&mut self, device: DeviceId, compliance: Compliance) -> bool {
        self.devices
            .get_mut(&device)
            .map(|entry| entry.compliance = compliance)
            .is_some()
    }

    /// The posture checks `device` satisfies; nothing for unknown devices.
    #[must_use]
    pub fn compliance(&self, device: DeviceId) -> Compliance {
        self.devices
            .get(&device)
            .map(|entry| entry.compliance)
            .unwrap_or_default()
    }

    /// Removes a group; memberships naming it stay until their entries are
    /// replaced.
    pub fn remove_group(&mut self, id: GroupId) {
        self.groups.remove(&id);
    }

    /// Removes a user; devices it owns keep naming it until replaced.
    pub fn remove_user(&mut self, id: UserId) {
        self.users.remove(&id);
    }

    /// Removes a device.
    pub fn remove_device(&mut self, id: DeviceId) {
        self.devices.remove(&id);
    }

    /// Every device.
    pub fn devices(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.devices.keys().copied()
    }

    /// Whether `device` is in the directory.
    #[must_use]
    pub fn contains_device(&self, device: DeviceId) -> bool {
        self.devices.contains_key(&device)
    }

    /// Owner of `device`.
    #[must_use]
    pub fn owner(&self, device: DeviceId) -> Option<UserId> {
        self.devices.get(&device).and_then(|entry| entry.owner)
    }

    /// Every group `device` belongs to: its own, its owner's, and all their
    /// ancestors.
    #[must_use]
    pub fn groups_of(&self, device: DeviceId) -> BTreeSet<GroupId> {
        let Some(entry) = self.devices.get(&device) else {
            return BTreeSet::new();
        };
        let owner_groups = entry.owner.and_then(|owner| self.users.get(&owner));
        self.with_ancestors(
            entry
                .groups
                .iter()
                .chain(owner_groups.into_iter().flatten())
                .copied(),
        )
    }

    /// `groups` and all their ancestors.
    #[must_use]
    pub fn with_ancestors(&self, groups: impl IntoIterator<Item = GroupId>) -> BTreeSet<GroupId> {
        let mut pending: Vec<GroupId> = groups.into_iter().collect();
        let mut seen = BTreeSet::new();
        while let Some(group) = pending.pop() {
            if seen.insert(group)
                && let Some(parents) = self.groups.get(&group)
            {
                pending.extend(parents.iter().copied());
            }
        }
        seen
    }

    /// The whole directory as Cedar entities, for the reference evaluation.
    /// Built without the schema: the hierarchy conforms to it by
    /// construction (groups in groups and organizations, users in groups and
    /// organizations, devices in users, groups and organizations).
    pub(crate) fn entities(&self, types: &Types) -> Result<Entities, DirectoryError> {
        // Every uid is formatted once and cloned per membership.
        let orgs: BTreeMap<OrgId, EntityUid> = self
            .groups
            .keys()
            .map(Id::org)
            .chain(self.users.keys().map(Id::org))
            .chain(self.devices.keys().map(Id::org))
            .map(|org| (org, types.org(org)))
            .collect();
        let groups: BTreeMap<GroupId, EntityUid> = self
            .groups
            .keys()
            .map(|&id| (id, types.group(id)))
            .collect();
        let users: BTreeMap<UserId, EntityUid> =
            self.users.keys().map(|&id| (id, types.user(id))).collect();
        let uids = Uids {
            orgs: &orgs,
            groups: &groups,
        };

        let mut entities =
            Vec::with_capacity(orgs.len() + groups.len() + users.len() + self.devices.len());
        // `groups` and `users` hold the same keys, in the same order, as
        // the directory's maps.
        for ((&id, parents), uid) in self.groups.iter().zip(groups.values()) {
            entities.push(cedar_policy::Entity::new_no_attrs(
                uid.clone(),
                uids.parents(id, parents)?,
            ));
        }
        for ((&id, member_of), uid) in self.users.iter().zip(users.values()) {
            entities.push(cedar_policy::Entity::new_no_attrs(
                uid.clone(),
                uids.parents(id, member_of)?,
            ));
        }
        for (&id, entry) in &self.devices {
            let mut parents = uids.parents(id, &entry.groups)?;
            let owner = entry
                .owner
                .map(|owner| users.get(&owner).ok_or_else(|| unknown(id, owner)))
                .transpose()?;
            if let Some(owner) = owner {
                parents.insert(owner.clone());
            }
            entities.push(device_entity(types.device(id), owner.cloned(), parents));
        }
        entities.extend(orgs.into_values().map(cedar_policy::Entity::with_uid));

        Entities::from_entities(entities, None)
            .map_err(|error| DirectoryError::Entities(Box::new(error)))
    }
}

/// A device entity, with its `owner` attribute when it has one.
pub(crate) fn device_entity(
    uid: EntityUid,
    owner: Option<EntityUid>,
    parents: HashSet<EntityUid>,
) -> cedar_policy::Entity {
    let attrs: HashMap<String, RestrictedExpression> = owner
        .map(|owner| {
            (
                "owner".to_owned(),
                RestrictedExpression::new_entity_uid(owner),
            )
        })
        .into_iter()
        .collect();
    cedar_policy::Entity::new(uid, attrs, parents)
        .expect("invariant: an entity uid attribute always evaluates")
}

/// Uids of a directory's organizations and groups, formatted once.
struct Uids<'a> {
    orgs: &'a BTreeMap<OrgId, EntityUid>,
    groups: &'a BTreeMap<GroupId, EntityUid>,
}

impl Uids<'_> {
    /// Parents of `member`: `groups` and its own organization.
    fn parents<K: IdKind>(
        &self,
        member: Id<K>,
        groups: &BTreeSet<GroupId>,
    ) -> Result<HashSet<EntityUid>, DirectoryError> {
        let mut parents = groups
            .iter()
            .map(|group| {
                self.groups
                    .get(group)
                    .cloned()
                    .ok_or_else(|| unknown(member, *group))
            })
            .collect::<Result<HashSet<_>, _>>()?;
        let org = self
            .orgs
            .get(&member.org())
            .expect("invariant: every member's organization has a uid");
        parents.insert(org.clone());
        Ok(parents)
    }
}

pub(crate) fn unknown(
    member: impl std::fmt::Debug,
    missing: impl std::fmt::Debug,
) -> DirectoryError {
    DirectoryError::UnknownReference {
        member: format!("{member:?}"),
        missing: format!("{missing:?}"),
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::LocalId;

    use super::*;

    #[test]
    fn uids_match_id_display() {
        let id = DeviceId::new(
            OrgId::from(std::array::from_fn(|n| u8::try_from(n * 7).unwrap())),
            LocalId::from(std::array::from_fn(|n| u8::try_from(255 - n).unwrap())),
        );
        assert_eq!(id_text(id), id.to_string());
        let types = Types::default();
        assert_eq!(types.org(id.org()).id().unescaped(), id.org().to_string());
    }
}
