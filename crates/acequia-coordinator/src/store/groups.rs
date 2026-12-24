//! Groups and their nesting.

use std::collections::{BTreeMap, BTreeSet};

use acequia_core::{DeviceId, DnsRuleId, GroupId, OrgId, UserId};
use sqlx::any::AnyRow;

use super::{Changed, RowExt as _, StoreError, Tx, local_blob, org_blob};
use crate::model::{Group, GroupName};

impl Tx {
    pub(crate) async fn insert_group(&mut self, group: &Group) -> Result<(), StoreError> {
        sqlx::query("INSERT INTO groups (org, id, name, created_at) VALUES ($1, $2, $3, $4)")
            .bind(org_blob(group.id.org()))
            .bind(local_blob(group.id))
            .bind(group.name.as_str())
            .bind(group.created_at.0)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("create a group"))?;
        self.record(Changed::Group(group.id));
        for &parent in &group.parents {
            self.add_group_parent(group.id, parent).await?;
        }
        Ok(())
    }

    pub(crate) async fn rename_group(
        &mut self,
        id: GroupId,
        name: &GroupName,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE groups SET name = $3 WHERE org = $1 AND id = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .bind(name.as_str())
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("rename a group"))?;
        // Netmaps carry the names of their peers' groups.
        self.record(Changed::Group(id));
        Ok(())
    }

    /// Deletes a group; its nesting, memberships and own DNS rules go with it,
    /// so every child group, user and device is recorded as changed.
    pub(crate) async fn delete_group(&mut self, id: GroupId) -> Result<(), StoreError> {
        let org = id.org();
        let children: Vec<GroupId> =
            sqlx::query("SELECT child FROM group_parents WHERE org = $1 AND parent = $2")
                .bind(org_blob(org))
                .bind(local_blob(id))
                .fetch_all(&mut *self.inner)
                .await
                .map_err(StoreError::query("list a group's children"))?
                .iter()
                .map(|row| row.get_id(org, "child"))
                .collect::<Result<_, _>>()?;
        let own_rules: Vec<DnsRuleId> = self
            .dns_rules(org)
            .await?
            .into_iter()
            .filter(|row| row.group == Some(id))
            .map(|row| row.id)
            .collect();
        let (users, devices) = self.group_members(id).await?;
        for change in children
            .into_iter()
            .map(Changed::Group)
            .chain(users.into_iter().map(Changed::User))
            .chain(devices.into_iter().map(Changed::Device))
            .chain([Changed::Group(id)])
            .chain(own_rules.into_iter().map(Changed::DnsRule))
        {
            self.record(change);
        }
        sqlx::query("UPDATE scim_groups SET target = NULL WHERE org = $1 AND target = $2")
            .bind(org_blob(org))
            .bind(local_blob(id))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("unmap a deleted group"))?;
        sqlx::query("DELETE FROM groups WHERE org = $1 AND id = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("delete a group"))?;
        Ok(())
    }

    pub(crate) async fn group(&mut self, id: GroupId) -> Result<Option<Group>, StoreError> {
        let row = sqlx::query("SELECT id, name, created_at FROM groups WHERE org = $1 AND id = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .fetch_optional(&mut *self.inner)
            .await
            .map_err(StoreError::query("read a group"))?;
        self.complete_group(id.org(), row).await
    }

    pub(crate) async fn group_by_name(
        &mut self,
        org: OrgId,
        name: &GroupName,
    ) -> Result<Option<Group>, StoreError> {
        let row =
            sqlx::query("SELECT id, name, created_at FROM groups WHERE org = $1 AND name = $2")
                .bind(org_blob(org))
                .bind(name.as_str())
                .fetch_optional(&mut *self.inner)
                .await
                .map_err(StoreError::query("find a group by name"))?;
        self.complete_group(org, row).await
    }

    pub(crate) async fn groups(&mut self, org: OrgId) -> Result<Vec<Group>, StoreError> {
        let rows =
            sqlx::query("SELECT id, name, created_at FROM groups WHERE org = $1 ORDER BY name")
                .bind(org_blob(org))
                .fetch_all(&mut *self.inner)
                .await
                .map_err(StoreError::query("list groups"))?;
        let mut parents = self.all_group_parents(org).await?;
        rows.iter()
            .map(|row| {
                let mut group = group_from_row(org, row)?;
                group.parents = parents.remove(&group.id).unwrap_or_default();
                Ok(group)
            })
            .collect()
    }

    /// Parents of every nested group.
    pub(crate) async fn all_group_parents(
        &mut self,
        org: OrgId,
    ) -> Result<BTreeMap<GroupId, BTreeSet<GroupId>>, StoreError> {
        let rows = sqlx::query("SELECT child, parent FROM group_parents WHERE org = $1")
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list group nesting"))?;
        let mut out: BTreeMap<GroupId, BTreeSet<GroupId>> = BTreeMap::new();
        for row in &rows {
            out.entry(row.get_id(org, "child")?)
                .or_default()
                .insert(row.get_id(org, "parent")?);
        }
        Ok(out)
    }

    /// Nests `child` in `parent`; `false` when it already was.
    pub(crate) async fn add_group_parent(
        &mut self,
        child: GroupId,
        parent: GroupId,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "INSERT INTO group_parents (org, child, parent) VALUES ($1, $2, $3) \
             ON CONFLICT DO NOTHING",
        )
        .bind(org_blob(child.org()))
        .bind(local_blob(child))
        .bind(local_blob(parent))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("nest a group"))?;
        let added = done.rows_affected() > 0;
        if added {
            self.record(Changed::Group(child));
        }
        Ok(added)
    }

    /// Un-nests `child` from `parent`; `false` when it was not nested.
    pub(crate) async fn remove_group_parent(
        &mut self,
        child: GroupId,
        parent: GroupId,
    ) -> Result<bool, StoreError> {
        let done =
            sqlx::query("DELETE FROM group_parents WHERE org = $1 AND child = $2 AND parent = $3")
                .bind(org_blob(child.org()))
                .bind(local_blob(child))
                .bind(local_blob(parent))
                .execute(&mut *self.inner)
                .await
                .map_err(StoreError::query("un-nest a group"))?;
        let removed = done.rows_affected() > 0;
        if removed {
            self.record(Changed::Group(child));
        }
        Ok(removed)
    }

    /// Users and devices that belong to `group` directly.
    pub(crate) async fn group_members(
        &mut self,
        group: GroupId,
    ) -> Result<(BTreeSet<UserId>, BTreeSet<DeviceId>), StoreError> {
        let org = group.org();
        let users = sqlx::query("SELECT user_id FROM user_groups WHERE org = $1 AND group_id = $2")
            .bind(org_blob(org))
            .bind(local_blob(group))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list a group's users"))?
            .iter()
            .map(|row| row.get_id(org, "user_id"))
            .collect::<Result<_, _>>()?;
        let devices =
            sqlx::query("SELECT device_id FROM device_groups WHERE org = $1 AND group_id = $2")
                .bind(org_blob(org))
                .bind(local_blob(group))
                .fetch_all(&mut *self.inner)
                .await
                .map_err(StoreError::query("list a group's devices"))?
                .iter()
                .map(|row| row.get_id(org, "device_id"))
                .collect::<Result<_, _>>()?;
        Ok((users, devices))
    }

    async fn complete_group(
        &mut self,
        org: OrgId,
        row: Option<AnyRow>,
    ) -> Result<Option<Group>, StoreError> {
        let Some(row) = row else {
            return Ok(None);
        };
        let mut group = group_from_row(org, &row)?;
        group.parents =
            sqlx::query("SELECT parent FROM group_parents WHERE org = $1 AND child = $2")
                .bind(org_blob(org))
                .bind(local_blob(group.id))
                .fetch_all(&mut *self.inner)
                .await
                .map_err(StoreError::query("read a group's parents"))?
                .iter()
                .map(|row| row.get_id(org, "parent"))
                .collect::<Result<_, _>>()?;
        Ok(Some(group))
    }
}

pub(super) fn group_from_row(org: OrgId, row: &AnyRow) -> Result<Group, StoreError> {
    let name = GroupName::try_from(row.get_text("name")?)
        .map_err(|error| StoreError::corrupt("group name", error))?;
    Ok(Group {
        id: row.get_id(org, "id")?,
        name,
        parents: BTreeSet::new(),
        created_at: row.get_time("created_at")?,
    })
}
