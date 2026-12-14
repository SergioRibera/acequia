//! The organization's users, groups and devices, as Cedar entities.

mod index;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::str::FromStr as _;

use acequia_core::{DeviceId, GroupId, Id, IdKind, OrgId, UserId};
use cedar_policy::entities_errors::EntitiesError;
use cedar_policy::{Entities, Entity, EntityId, EntityTypeName, EntityUid, Schema};

pub(crate) use index::{EntityRef, Index};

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
        uid(&self.org, &org.to_string())
    }

    pub(crate) fn group(&self, id: GroupId) -> EntityUid {
        uid(&self.group, &id.to_string())
    }

    pub(crate) fn user(&self, id: UserId) -> EntityUid {
        uid(&self.user, &id.to_string())
    }

    pub(crate) fn device(&self, id: DeviceId) -> EntityUid {
        uid(&self.device, &id.to_string())
    }

    pub(crate) fn is_device(&self, kind: &EntityTypeName) -> bool {
        *kind == self.device
    }
}

fn uid(kind: &EntityTypeName, id: &str) -> EntityUid {
    EntityUid::from_type_name_and_id(kind.clone(), EntityId::new(id))
}

/// A device as policy sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DeviceEntry {
    owner: Option<UserId>,
    groups: BTreeSet<GroupId>,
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
    /// Cedar rejected the entities (e.g. a membership cycle).
    #[error("invalid policy entities")]
    Entities(#[source] Box<EntitiesError>),
}

impl Directory {
    /// Adds a group nested in `parents`.
    pub fn add_group(&mut self, id: GroupId, parents: impl IntoIterator<Item = GroupId>) {
        self.groups.insert(id, parents.into_iter().collect());
    }

    /// Adds a user who belongs to `groups`.
    pub fn add_user(&mut self, id: UserId, groups: impl IntoIterator<Item = GroupId>) {
        self.users.insert(id, groups.into_iter().collect());
    }

    /// Adds a device owned by `owner` (`None` for foreign devices) that also
    /// belongs to `groups` directly.
    pub fn add_device(
        &mut self,
        id: DeviceId,
        owner: Option<UserId>,
        groups: impl IntoIterator<Item = GroupId>,
    ) {
        let groups = groups.into_iter().collect();
        self.devices.insert(id, DeviceEntry { owner, groups });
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
        let mut pending: Vec<GroupId> = entry
            .groups
            .iter()
            .chain(owner_groups.into_iter().flatten())
            .copied()
            .collect();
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

    pub(crate) fn entities(
        &self,
        types: &Types,
        schema: &Schema,
    ) -> Result<Entities, DirectoryError> {
        let mut orgs = BTreeSet::new();
        let mut entities = Vec::new();

        for (&id, parents) in &self.groups {
            orgs.insert(id.org());
            let parents = self.group_uids(id, parents, types)?;
            entities.push(Entity::new_no_attrs(
                types.group(id),
                with_org(parents, id, types),
            ));
        }
        for (&id, groups) in &self.users {
            orgs.insert(id.org());
            let parents = self.group_uids(id, groups, types)?;
            entities.push(Entity::new_no_attrs(
                types.user(id),
                with_org(parents, id, types),
            ));
        }
        for (&id, entry) in &self.devices {
            orgs.insert(id.org());
            let mut parents = self.group_uids(id, &entry.groups, types)?;
            if let Some(owner) = entry.owner {
                if !self.users.contains_key(&owner) {
                    return Err(unknown(id, owner));
                }
                parents.insert(types.user(owner));
            }
            entities.push(Entity::new_no_attrs(
                types.device(id),
                with_org(parents, id, types),
            ));
        }
        entities.extend(orgs.into_iter().map(|org| Entity::with_uid(types.org(org))));

        Entities::from_entities(entities, Some(schema))
            .map_err(|error| DirectoryError::Entities(Box::new(error)))
    }

    fn group_uids<K: IdKind>(
        &self,
        member: Id<K>,
        groups: &BTreeSet<GroupId>,
        types: &Types,
    ) -> Result<HashSet<EntityUid>, DirectoryError> {
        groups
            .iter()
            .map(|&group| {
                if self.groups.contains_key(&group) {
                    Ok(types.group(group))
                } else {
                    Err(unknown(member, group))
                }
            })
            .collect()
    }
}

fn with_org<K: IdKind>(
    mut parents: HashSet<EntityUid>,
    id: Id<K>,
    types: &Types,
) -> HashSet<EntityUid> {
    parents.insert(types.org(id.org()));
    parents
}

fn unknown(member: impl std::fmt::Debug, missing: impl std::fmt::Debug) -> DirectoryError {
    DirectoryError::UnknownReference {
        member: format!("{member:?}"),
        missing: format!("{missing:?}"),
    }
}
