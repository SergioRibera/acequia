//! The directory's groups and what they are mapped to.

use std::collections::BTreeSet;

use acequia_core::{GroupId, LocalId};

use super::people::{check_text, taken};
use super::{
    GROUPS_MAX, SCIM_MAPPED_MAX, SCIM_PAGE_MAX, ScimError, ScimEventKind, ScimGroup, ScimTarget,
};
use crate::error::Error;
use crate::model::{Clock, Group, GroupName};
use crate::service::Coordinator;
use crate::service::webhooks::{Actor, acting};
use crate::store::{ScimKey, Tx};

/// What the operator maps a directory group to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MapTo {
    /// A group that exists; its people become the directory's.
    Existing(GroupId),
    /// A new group with this name.
    New(GroupName),
    /// Nothing: the group it was mapped to keeps its people.
    Nothing,
    /// Nothing, by choice: it is not listed as unassigned.
    Ignore,
}

impl<C: Clock> Coordinator<C> {
    /// The groups `key` selects, after the first `skip`, at most `limit`,
    /// with their members; and how many it selects in all.
    pub(crate) async fn scim_groups(
        &self,
        key: ScimKey<'_>,
        skip: u32,
        limit: u32,
    ) -> Result<(Vec<ScimGroup>, u32), ScimError> {
        let mut tx = self.store.read().await?;
        let total = tx.count_scim_groups(self.org, key).await?;
        let mut groups = tx
            .scim_groups(self.org, key, skip, limit.min(SCIM_PAGE_MAX))
            .await?;
        for group in &mut groups {
            group.members = tx.scim_members(self.org, group.id).await?;
        }
        tx.commit().await?;
        Ok((groups, total))
    }

    /// Every group of the directory with its members, for the operator.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn scim_all_groups(&self) -> Result<Vec<ScimGroup>, Error> {
        let mut tx = self.store.read().await?;
        let groups = self.scim_groups_in(&mut tx).await?;
        tx.commit().await?;
        Ok(groups)
    }

    /// [`Self::scim_all_groups`] inside `tx`.
    pub(in crate::service) async fn scim_groups_in(
        &self,
        tx: &mut Tx,
    ) -> Result<Vec<ScimGroup>, Error> {
        let mut groups = tx
            .scim_groups(self.org, ScimKey::All, 0, GROUPS_MAX)
            .await?;
        for group in &mut groups {
            group.members = tx.scim_members(self.org, group.id).await?;
        }
        Ok(groups)
    }

    /// Adds a group, mapped to nothing.
    pub(crate) async fn scim_create_group(
        &self,
        external_id: Option<String>,
        display_name: String,
        members: BTreeSet<LocalId>,
    ) -> Result<ScimGroup, ScimError> {
        let now = self.now();
        let group = ScimGroup {
            id: LocalId::random().map_err(Error::Randomness)?,
            external_id,
            display_name,
            members,
            target: ScimTarget::Unassigned,
            created_at: now,
            updated_at: now,
        };
        let subject = group.display_name.clone();
        let done = async {
            let mut tx = self.directory_write().await?;
            if tx.count_scim_groups(self.org, ScimKey::All).await? >= GROUPS_MAX {
                return Err(ScimError::TooMany("groups"));
            }
            self.check_group(&mut tx, &group).await?;
            tx.put_scim_group(self.org, &group).await?;
            self.write_members(&mut tx, &BTreeSet::new(), &group)
                .await?;
            let kind = ScimEventKind::GroupUnassigned;
            self.scim_event(&mut tx, kind, &group.display_name, "", 0)
                .await?;
            tx.commit().await?;
            Ok(group)
        }
        .await;
        self.note_refusal(&subject, done).await
    }

    /// Changes a group as `edit` says; the group it is mapped to follows.
    pub(crate) async fn scim_update_group(
        &self,
        id: LocalId,
        edit: impl FnOnce(&mut ScimGroup) -> Result<(), ScimError>,
    ) -> Result<ScimGroup, ScimError> {
        acting(Actor::Directory, async {
            let mut tx = self.directory_write().await?;
            let before = self.live_group(&mut tx, id).await?;
            let mut after = before.clone();
            edit(&mut after)?;
            if after == before {
                return Ok(before);
            }
            self.check_group(&mut tx, &after).await?;
            after.updated_at = self.now();
            tx.put_scim_group(self.org, &after).await?;
            if after.members != before.members {
                self.write_members(&mut tx, &before.members, &after).await?;
                self.follow_members(&mut tx, &after).await?;
            }
            tx.commit().await?;
            Ok(after)
        })
        .await
    }

    /// Deletes a directory group. The group it was mapped to keeps its
    /// people.
    pub(crate) async fn scim_delete_group(&self, id: LocalId) -> Result<(), ScimError> {
        let mut tx = self.directory_write().await?;
        let group = self.live_group(&mut tx, id).await?;
        tx.delete_scim_group(self.org, group.id).await?;
        self.scim_audit(&mut tx, "scim.group-delete", &group.display_name)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// Maps the directory group `text` (its id or name). A group it was
    /// mapped to before keeps its people.
    ///
    /// # Errors
    ///
    /// [`ScimError::NotFound`], [`ScimError::Uniqueness`] when several
    /// groups have that name or another one is mapped to the same group,
    /// [`ScimError::TooMany`], [`ScimError::Other`].
    pub async fn scim_map(&self, text: &str, to: MapTo) -> Result<ScimGroup, ScimError> {
        let mut tx = self.directory_write().await?;
        self.live_connection(&mut tx).await?;
        let all = tx
            .scim_groups(self.org, ScimKey::All, 0, GROUPS_MAX)
            .await?;
        let mut named = all
            .iter()
            .filter(|group| group.id.to_string() == text || group.display_name == text);
        let mut group = named.next().cloned().ok_or(ScimError::NotFound)?;
        if named.next().is_some() {
            return Err(ScimError::Uniqueness(
                "several directory groups have that name; use the id".to_owned(),
            ));
        }
        group.target = match to {
            MapTo::Nothing => ScimTarget::Unassigned,
            MapTo::Ignore => ScimTarget::Ignored,
            MapTo::Existing(id) => ScimTarget::Group(self.load_group(&mut tx, id).await?.id),
            MapTo::New(name) => ScimTarget::Group(self.new_group(&mut tx, name).await?.id),
        };
        if let ScimTarget::Group(target) = group.target {
            let mapped = all
                .iter()
                .filter(|other| {
                    other.id != group.id && matches!(other.target, ScimTarget::Group(_))
                })
                .count();
            if mapped >= SCIM_MAPPED_MAX {
                return Err(ScimError::TooMany("mapped groups"));
            }
            let other = tx.scim_group_of(target).await?;
            if other.is_some_and(|other| other.id != group.id) {
                return Err(taken("group"));
            }
        }
        group.updated_at = self.now();
        tx.put_scim_group(self.org, &group).await?;
        self.follow_members(&mut tx, &group).await?;
        let subject = match group.target {
            ScimTarget::Unassigned => format!("{} unassigned", group.id),
            ScimTarget::Ignored => format!("{} ignored", group.id),
            ScimTarget::Group(target) => format!("{} {target}", group.id),
        };
        self.scim_audit(&mut tx, "scim.map", &subject).await?;
        tx.commit().await?;
        Ok(group)
    }

    async fn new_group(&self, tx: &mut Tx, name: GroupName) -> Result<Group, Error> {
        self.check_group_name_free(tx, &name).await?;
        let group = Group {
            id: GroupId::random(self.org).map_err(Error::Randomness)?,
            name,
            parents: BTreeSet::new(),
            created_at: self.now(),
        };
        tx.insert_group(&group).await?;
        Ok(group)
    }

    /// Makes the people of the group `group` is mapped to those of the
    /// directory. Its devices and nested groups stay.
    async fn follow_members(&self, tx: &mut Tx, group: &ScimGroup) -> Result<(), Error> {
        let ScimTarget::Group(target) = group.target else {
            return Ok(());
        };
        let wanted = tx.scim_member_accounts(self.org, group.id).await?;
        let (current, _) = tx.group_members(target).await?;
        let (mut joined, mut left) = (0, 0);
        for &user in wanted.difference(&current) {
            joined += u32::from(tx.add_user_group(user, target).await?);
        }
        for &user in current.difference(&wanted) {
            left += u32::from(tx.remove_user_group(user, target).await?);
        }
        if joined + left == 0 {
            return Ok(());
        }
        self.scim_audit(tx, "scim.members", &format!("{target} +{joined} -{left}"))
            .await?;
        let detail = format!("{joined} joined, {left} left");
        let kind = ScimEventKind::GroupMembers;
        self.scim_event(tx, kind, &group.display_name, detail, 0)
            .await
    }

    /// Stores who joined and left since `before`; everyone who joins is a
    /// person of the directory.
    async fn write_members(
        &self,
        tx: &mut Tx,
        before: &BTreeSet<LocalId>,
        after: &ScimGroup,
    ) -> Result<(), ScimError> {
        for &member in after.members.difference(before) {
            let known = tx.scim_users(self.org, ScimKey::Id(member), 0, 1).await?;
            if known.is_empty() {
                return Err(ScimError::InvalidValue(format!(
                    "members: there is no user {member}"
                )));
            }
            tx.set_scim_member(self.org, after.id, member, true).await?;
        }
        for &member in before.difference(&after.members) {
            tx.set_scim_member(self.org, after.id, member, false)
                .await?;
        }
        Ok(())
    }

    async fn live_group(&self, tx: &mut Tx, id: LocalId) -> Result<ScimGroup, ScimError> {
        let mut group = tx
            .scim_groups(self.org, ScimKey::Id(id), 0, 1)
            .await?
            .pop()
            .ok_or(ScimError::NotFound)?;
        group.members = tx.scim_members(self.org, id).await?;
        Ok(group)
    }

    /// The group's texts are valid and no other group is the same one:
    /// two may share a name only when external ids tell them apart.
    async fn check_group(&self, tx: &mut Tx, group: &ScimGroup) -> Result<(), ScimError> {
        check_text("displayName", &group.display_name)?;
        if let Some(external) = &group.external_id {
            check_text("externalId", external)?;
            let known = tx
                .scim_groups(self.org, ScimKey::ExternalId(external), 0, 1)
                .await?;
            if known.iter().any(|other| other.id != group.id) {
                return Err(taken("externalId"));
            }
        }
        let named = tx
            .scim_groups(
                self.org,
                ScimKey::DisplayName(&group.display_name),
                0,
                SCIM_PAGE_MAX,
            )
            .await?;
        if named.iter().any(|other| {
            other.id != group.id && (other.external_id.is_none() || group.external_id.is_none())
        }) {
            return Err(taken("displayName"));
        }
        Ok(())
    }
}
