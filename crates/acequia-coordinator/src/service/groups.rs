//! Groups, nesting and device memberships.

use std::collections::BTreeSet;

use acequia_core::{DeviceId, GroupId, UserId};

use acequia_policy::rules::Target;

use super::{Coordinator, Reach, is_id};
use crate::error::Error;
use crate::model::{Clock, Group, GroupName};
use crate::store::Tx;

/// Direct members of a group.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupMembers {
    /// Users in the group.
    pub users: BTreeSet<UserId>,
    /// Devices in the group directly.
    pub devices: BTreeSet<DeviceId>,
    /// Groups nested in it.
    pub groups: BTreeSet<GroupId>,
}

impl<C: Clock> Coordinator<C> {
    /// Creates a group nested in `parents`.
    ///
    /// # Errors
    ///
    /// [`Error::GroupNameTaken`], [`Error::UnknownGroup`] for a missing
    /// parent, [`Error::Store`].
    pub async fn create_group(
        &self,
        name: GroupName,
        parents: BTreeSet<GroupId>,
    ) -> Result<Group, Error> {
        let mut tx = self.directory_write().await?;
        self.check_group_name_free(&mut tx, &name).await?;
        for &parent in &parents {
            self.load_group(&mut tx, parent).await?;
        }
        let group = Group {
            id: GroupId::random(self.org).map_err(Error::Randomness)?,
            name,
            parents,
            created_at: self.now(),
        };
        tx.insert_group(&group).await?;
        tx.commit().await?;
        tracing::info!(group = %group.id, name = %group.name, "group created");
        Ok(group)
    }

    /// Every group, by name.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn groups(&self) -> Result<Vec<Group>, Error> {
        let mut tx = self.store.read().await?;
        let groups = tx.groups(self.org).await?;
        tx.commit().await?;
        Ok(groups)
    }

    /// The group named or identified by `text`.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGroup`], [`Error::Store`].
    pub async fn group(&self, text: &str) -> Result<Group, Error> {
        let mut tx = self.store.read().await?;
        let group = self.find_group(&mut tx, text).await?;
        tx.commit().await?;
        Ok(group)
    }

    /// Direct members of `group`.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGroup`], [`Error::Store`].
    pub async fn group_members(&self, group: GroupId) -> Result<GroupMembers, Error> {
        let mut tx = self.store.read().await?;
        self.load_group(&mut tx, group).await?;
        let (users, devices) = tx.group_members(group).await?;
        let groups = tx
            .all_group_parents(self.org)
            .await?
            .into_iter()
            .filter(|(_, parents)| parents.contains(&group))
            .map(|(child, _)| child)
            .collect();
        tx.commit().await?;
        Ok(GroupMembers {
            users,
            devices,
            groups,
        })
    }

    /// Renames a group.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGroup`], [`Error::GroupNameTaken`], [`Error::Store`].
    pub async fn rename_group(&self, group: GroupId, name: GroupName) -> Result<Group, Error> {
        self.rename_group_within(group, name, Reach::Anyone).await
    }

    /// Renames a group within `reach`.
    pub(crate) async fn rename_group_within(
        &self,
        group: GroupId,
        name: GroupName,
        reach: Reach,
    ) -> Result<Group, Error> {
        let mut tx = self.directory_write().await?;
        let mut current = self.load_group(&mut tx, group).await?;
        self.check_group_reach(&mut tx, group, reach).await?;
        if current.name != name {
            self.check_group_name_free(&mut tx, &name).await?;
            tx.rename_group(group, &name).await?;
            current.name = name;
        }
        tx.commit().await?;
        Ok(current)
    }

    /// Deletes a group with its memberships, nesting and blocklists, as
    /// the server operator: whatever rules name it (they then name a group
    /// that does not exist and match nothing through it).
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGroup`], [`Error::Store`].
    pub async fn delete_group(&self, group: GroupId) -> Result<(), Error> {
        self.delete_group_checked(group, None).await
    }

    /// Deletes a group as the admin API does: within `reach` (a people
    /// admin deletes only groups holding no role holder, directly, through
    /// devices or through nested groups) and only when no rule names it,
    /// since deleting it would change whom those rules match without a
    /// reviewed rule change. Decided in the deleting transaction.
    pub(crate) async fn delete_group_within(
        &self,
        group: GroupId,
        reach: Reach,
    ) -> Result<(), Error> {
        self.delete_group_checked(group, Some(reach)).await
    }

    /// `reach` is `None` for the operator, who is not checked.
    async fn delete_group_checked(
        &self,
        group: GroupId,
        reach: Option<Reach>,
    ) -> Result<(), Error> {
        let mut tx = self.directory_write().await?;
        self.load_group(&mut tx, group).await?;
        if let Some(reach) = reach {
            self.check_group_reach(&mut tx, group, reach).await?;
            self.check_unnamed(&mut tx, Target::Group(group)).await?;
        }
        tx.delete_group(group).await?;
        tx.commit().await?;
        tracing::info!(%group, "group deleted");
        Ok(())
    }

    /// Nests `child` in `parent`; `false` when it already was.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGroup`], [`Error::GroupCycle`] when `parent` is
    /// `child` or nested in it, [`Error::Store`].
    pub async fn nest_group(&self, child: GroupId, parent: GroupId) -> Result<bool, Error> {
        let mut tx = self.directory_write().await?;
        self.load_group(&mut tx, child).await?;
        self.load_group(&mut tx, parent).await?;
        let nesting = tx.all_group_parents(self.org).await?;
        let mut pending = vec![parent];
        let mut seen = BTreeSet::new();
        while let Some(group) = pending.pop() {
            if group == child {
                return Err(Error::GroupCycle { child, parent });
            }
            if seen.insert(group)
                && let Some(parents) = nesting.get(&group)
            {
                pending.extend(parents.iter().copied());
            }
        }
        let added = tx.add_group_parent(child, parent).await?;
        tx.commit().await?;
        Ok(added)
    }

    /// Un-nests `child` from `parent`; `false` when it was not nested.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownGroup`], [`Error::Store`].
    pub async fn unnest_group(&self, child: GroupId, parent: GroupId) -> Result<bool, Error> {
        let mut tx = self.directory_write().await?;
        self.load_group(&mut tx, child).await?;
        self.load_group(&mut tx, parent).await?;
        let removed = tx.remove_group_parent(child, parent).await?;
        tx.commit().await?;
        Ok(removed)
    }

    /// Adds `device` to `group` directly; `false` when it already was.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::UnknownGroup`], [`Error::Store`].
    pub async fn add_device_to_group(
        &self,
        device: DeviceId,
        group: GroupId,
    ) -> Result<bool, Error> {
        let mut tx = self.directory_write().await?;
        self.load_device(&mut tx, device).await?;
        self.load_group(&mut tx, group).await?;
        let added = tx.add_device_group(device, group).await?;
        tx.commit().await?;
        Ok(added)
    }

    /// Removes `device` from `group`; `false` when it was not a member.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::UnknownGroup`], [`Error::Store`].
    pub async fn remove_device_from_group(
        &self,
        device: DeviceId,
        group: GroupId,
    ) -> Result<bool, Error> {
        let mut tx = self.directory_write().await?;
        self.load_device(&mut tx, device).await?;
        self.load_group(&mut tx, group).await?;
        let removed = tx.remove_device_group(device, group).await?;
        tx.commit().await?;
        Ok(removed)
    }

    pub(super) async fn find_group(&self, tx: &mut Tx, text: &str) -> Result<Group, Error> {
        let unknown = || Error::UnknownGroup(text.to_owned());
        let group = if is_id(text) {
            let id: GroupId = text.parse().map_err(|_| unknown())?;
            if id.org() == self.org {
                tx.group(id).await?
            } else {
                None
            }
        } else {
            let name = GroupName::try_from(text).map_err(|_| unknown())?;
            tx.group_by_name(self.org, &name).await?
        };
        group.ok_or_else(unknown)
    }

    pub(super) async fn load_group(&self, tx: &mut Tx, id: GroupId) -> Result<Group, Error> {
        if id.org() != self.org {
            return Err(Error::UnknownGroup(id.to_string()));
        }
        tx.group(id)
            .await?
            .ok_or_else(|| Error::UnknownGroup(id.to_string()))
    }

    pub(super) async fn check_group_name_free(
        &self,
        tx: &mut Tx,
        name: &GroupName,
    ) -> Result<(), Error> {
        if tx.group_by_name(self.org, name).await?.is_some() {
            return Err(Error::GroupNameTaken(name.clone()));
        }
        Ok(())
    }
}
