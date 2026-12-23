//! Users and their group memberships.

use std::collections::{BTreeMap, BTreeSet};

use acequia_core::{DeviceId, GroupId, OrgId, UserId};
use sqlx::any::AnyRow;

use super::{Changed, RowExt as _, StoreError, Tx, count, flag, local_blob, org_blob};
use crate::model::{ExternalIdentity, Suspended, User, UserKind, UserName};

impl Tx {
    pub(crate) async fn insert_user(&mut self, user: &User) -> Result<(), StoreError> {
        let (placeholder, provider, subject) = kind_columns(&user.kind);
        sqlx::query(
            "INSERT INTO users (org, id, name, placeholder, admin, provider, subject, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
        )
        .bind(org_blob(user.id.org()))
        .bind(local_blob(user.id))
        .bind(user.name.as_str())
        .bind(placeholder)
        .bind(flag(user.admin))
        .bind(provider)
        .bind(subject)
        .bind(user.created_at.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("create a user"))?;
        self.record(Changed::User(user.id));
        for &group in &user.groups {
            self.add_user_group(user.id, group).await?;
        }
        Ok(())
    }

    /// Suspends `id` or lifts their suspension, recording their devices too:
    /// each enters or leaves the network with its owner.
    pub(crate) async fn set_suspended(
        &mut self,
        id: UserId,
        suspended: Option<Suspended>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE users SET suspended_at = $3, suspended_by_directory = $4 \
             WHERE org = $1 AND id = $2",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(suspended.map(|suspended| suspended.since.0))
        .bind(flag(
            suspended.is_some_and(|suspended| suspended.by_directory),
        ))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("suspend a user"))?;
        self.record(Changed::User(id));
        for device in self.owned_devices(id).await? {
            self.record(Changed::Device(device));
        }
        Ok(())
    }

    /// Writes name, kind and admin flag (not memberships).
    pub(crate) async fn update_user(&mut self, user: &User) -> Result<(), StoreError> {
        let (placeholder, provider, subject) = kind_columns(&user.kind);
        sqlx::query(
            "UPDATE users SET name = $3, placeholder = $4, admin = $5, provider = $6, subject = $7 \
             WHERE org = $1 AND id = $2",
        )
        .bind(org_blob(user.id.org()))
        .bind(local_blob(user.id))
        .bind(user.name.as_str())
        .bind(placeholder)
        .bind(flag(user.admin))
        .bind(provider)
        .bind(subject)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("update a user"))?;
        Ok(())
    }

    pub(crate) async fn user(&mut self, id: UserId) -> Result<Option<User>, StoreError> {
        let row = sqlx::query(
            "SELECT id, name, placeholder, admin, provider, subject, created_at, \
             suspended_at, suspended_by_directory \
             FROM users WHERE org = $1 AND id = $2",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read a user"))?;
        self.complete_user(id.org(), row).await
    }

    pub(crate) async fn user_by_name(
        &mut self,
        org: OrgId,
        name: &UserName,
    ) -> Result<Option<User>, StoreError> {
        let row = sqlx::query(
            "SELECT id, name, placeholder, admin, provider, subject, created_at, \
             suspended_at, suspended_by_directory \
             FROM users WHERE org = $1 AND name = $2",
        )
        .bind(org_blob(org))
        .bind(name.as_str())
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("find a user by name"))?;
        self.complete_user(org, row).await
    }

    /// People who sign in with `provider`, as accounts name it.
    pub(crate) async fn count_users_of(
        &mut self,
        org: OrgId,
        provider: &str,
    ) -> Result<u32, StoreError> {
        let row = sqlx::query("SELECT COUNT(*) AS n FROM users WHERE org = $1 AND provider = $2")
            .bind(org_blob(org))
            .bind(provider)
            .fetch_one(&mut *self.inner)
            .await
            .map_err(StoreError::query("count the users of a provider"))?;
        count(row.get_int("n")?, "user count")
    }

    pub(crate) async fn user_by_identity(
        &mut self,
        org: OrgId,
        identity: &ExternalIdentity,
    ) -> Result<Option<User>, StoreError> {
        let row = sqlx::query(
            "SELECT id, name, placeholder, admin, provider, subject, created_at, \
             suspended_at, suspended_by_directory \
             FROM users WHERE org = $1 AND provider = $2 AND subject = $3",
        )
        .bind(org_blob(org))
        .bind(identity.provider.as_str())
        .bind(identity.subject.as_str())
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("find a user by identity"))?;
        self.complete_user(org, row).await
    }

    pub(crate) async fn users(&mut self, org: OrgId) -> Result<Vec<User>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, placeholder, admin, provider, subject, created_at, \
             suspended_at, suspended_by_directory \
             FROM users WHERE org = $1 ORDER BY name",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list users"))?;
        let mut memberships = self.all_user_groups(org).await?;
        rows.iter()
            .map(|row| {
                let mut user = user_from_row(org, row)?;
                user.groups = memberships.remove(&user.id).unwrap_or_default();
                Ok(user)
            })
            .collect()
    }

    /// Deletes a user with the devices it owns (revoked ones, as callers
    /// check), recording both.
    pub(crate) async fn delete_user(&mut self, id: UserId) -> Result<(), StoreError> {
        for device in self.owned_devices(id).await? {
            self.record(Changed::Device(device));
        }
        self.record(Changed::User(id));
        sqlx::query("DELETE FROM users WHERE org = $1 AND id = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("delete a user"))?;
        Ok(())
    }

    /// Direct group memberships of every user.
    pub(crate) async fn all_user_groups(
        &mut self,
        org: OrgId,
    ) -> Result<BTreeMap<UserId, BTreeSet<GroupId>>, StoreError> {
        let rows = sqlx::query("SELECT user_id, group_id FROM user_groups WHERE org = $1")
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list user memberships"))?;
        let mut out: BTreeMap<UserId, BTreeSet<GroupId>> = BTreeMap::new();
        for row in &rows {
            out.entry(row.get_id(org, "user_id")?)
                .or_default()
                .insert(row.get_id(org, "group_id")?);
        }
        Ok(out)
    }

    /// Adds `user` to `group`; `false` when it already was a member.
    pub(crate) async fn add_user_group(
        &mut self,
        user: UserId,
        group: GroupId,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "INSERT INTO user_groups (org, user_id, group_id) VALUES ($1, $2, $3) \
             ON CONFLICT DO NOTHING",
        )
        .bind(org_blob(user.org()))
        .bind(local_blob(user))
        .bind(local_blob(group))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("add a user to a group"))?;
        let added = done.rows_affected() > 0;
        if added {
            self.record(Changed::User(user));
        }
        Ok(added)
    }

    /// Removes `user` from `group`; `false` when it was not a member.
    pub(crate) async fn remove_user_group(
        &mut self,
        user: UserId,
        group: GroupId,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "DELETE FROM user_groups WHERE org = $1 AND user_id = $2 AND group_id = $3",
        )
        .bind(org_blob(user.org()))
        .bind(local_blob(user))
        .bind(local_blob(group))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("remove a user from a group"))?;
        let removed = done.rows_affected() > 0;
        if removed {
            self.record(Changed::User(user));
        }
        Ok(removed)
    }

    /// Moves devices, memberships and invites of `from` to `to`.
    pub(crate) async fn reassign_user(
        &mut self,
        from: UserId,
        to: UserId,
    ) -> Result<(), StoreError> {
        for device in self.owned_devices(from).await? {
            self.record(Changed::Device(device));
        }
        self.record(Changed::User(to));
        let org = org_blob(from.org());
        sqlx::query("UPDATE devices SET owner = $3 WHERE org = $1 AND owner = $2")
            .bind(org.clone())
            .bind(local_blob(from))
            .bind(local_blob(to))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("move devices to another user"))?;
        sqlx::query(
            "INSERT INTO user_groups (org, user_id, group_id) \
             SELECT org, $3, group_id FROM user_groups WHERE org = $1 AND user_id = $2 \
             ON CONFLICT DO NOTHING",
        )
        .bind(org.clone())
        .bind(local_blob(from))
        .bind(local_blob(to))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("copy group memberships to another user"))?;
        sqlx::query(
            "UPDATE scim_users SET user_id = $3 WHERE org = $1 AND user_id = $2 \
             AND NOT EXISTS (SELECT 1 FROM scim_users other \
                 WHERE other.org = $1 AND other.user_id = $3)",
        )
        .bind(org.clone())
        .bind(local_blob(from))
        .bind(local_blob(to))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("move a directory person to another user"))?;
        sqlx::query("UPDATE invites SET user_id = $3 WHERE org = $1 AND user_id = $2")
            .bind(org)
            .bind(local_blob(from))
            .bind(local_blob(to))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("move invites to another user"))?;
        Ok(())
    }

    /// Every device owned by `user`, revoked ones included.
    async fn owned_devices(&mut self, user: UserId) -> Result<Vec<DeviceId>, StoreError> {
        let org = user.org();
        sqlx::query("SELECT id FROM devices WHERE org = $1 AND owner = $2")
            .bind(org_blob(org))
            .bind(local_blob(user))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list a user's devices"))?
            .iter()
            .map(|row| row.get_id(org, "id"))
            .collect()
    }

    /// Live devices owned by `user`.
    pub(crate) async fn live_device_count(&mut self, user: UserId) -> Result<u32, StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM devices \
             WHERE org = $1 AND owner = $2 AND revoked_at IS NULL",
        )
        .bind(org_blob(user.org()))
        .bind(local_blob(user))
        .fetch_one(&mut *self.inner)
        .await
        .map_err(StoreError::query("count a user's devices"))?;
        count(row.get_int("n")?, "device count")
    }

    async fn complete_user(
        &mut self,
        org: OrgId,
        row: Option<AnyRow>,
    ) -> Result<Option<User>, StoreError> {
        let Some(row) = row else {
            return Ok(None);
        };
        let mut user = user_from_row(org, &row)?;
        let rows = sqlx::query("SELECT group_id FROM user_groups WHERE org = $1 AND user_id = $2")
            .bind(org_blob(org))
            .bind(local_blob(user.id))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("read a user's groups"))?;
        user.groups = rows
            .iter()
            .map(|row| row.get_id(org, "group_id"))
            .collect::<Result<_, _>>()?;
        Ok(Some(user))
    }
}

fn kind_columns(kind: &UserKind) -> (i64, Option<&str>, Option<&str>) {
    match kind {
        UserKind::Placeholder => (1, None, None),
        UserKind::Member { identity: None } => (0, None, None),
        UserKind::Member {
            identity: Some(identity),
        } => (
            0,
            Some(identity.provider.as_str()),
            Some(identity.subject.as_str()),
        ),
    }
}

pub(super) fn user_from_row(org: OrgId, row: &AnyRow) -> Result<User, StoreError> {
    let name = UserName::try_from(row.get_text("name")?)
        .map_err(|error| StoreError::corrupt("user name", error))?;
    let provider: Option<String> = row.get_opt_text("provider")?;
    let subject: Option<String> = row.get_opt_text("subject")?;
    let kind = match (row.get_flag("placeholder")?, provider, subject) {
        (true, None, None) => UserKind::Placeholder,
        (false, None, None) => UserKind::Member { identity: None },
        (false, Some(provider), Some(subject)) => UserKind::Member {
            identity: Some(ExternalIdentity { provider, subject }),
        },
        _ => {
            return Err(StoreError::corrupt(
                "user kind",
                "inconsistent identity columns",
            ));
        }
    };
    Ok(User {
        id: row.get_id(org, "id")?,
        name,
        kind,
        admin: row.get_flag("admin")?,
        groups: BTreeSet::new(),
        created_at: row.get_time("created_at")?,
        suspended: match row.get_opt_time("suspended_at")? {
            Some(since) => Some(Suspended {
                since,
                by_directory: row.get_flag("suspended_by_directory")?,
            }),
            None => None,
        },
    })
}
