//! The organization's directory: the SCIM connection, the people and
//! groups the identity provider told about, and what happened.

use std::collections::BTreeSet;

use acequia_core::{GroupId, LocalId, OrgId, TokenVerifier, UserId};
use sqlx::any::AnyRow;

use super::admin::opt_id;
use super::{RowExt as _, StoreError, Tx, count, flag, local_blob, org_blob};
use crate::model::Timestamp;
use crate::service::scim::{
    OnDeactivate, ScimEvent, ScimEventKind, ScimGroup, ScimPerson, ScimProvider, ScimTarget,
    ScimUser,
};

/// The stored connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ConnectionRow {
    pub(crate) id: LocalId,
    pub(crate) provider: ScimProvider,
    pub(crate) verifier: TokenVerifier,
    /// The token before the last rotation, and until when it works.
    pub(crate) previous: Option<(TokenVerifier, Timestamp)>,
    pub(crate) on_deactivate: OnDeactivate,
    pub(crate) created_at: Timestamp,
    pub(crate) last_success_at: Option<Timestamp>,
    /// Refused tokens since the last good call.
    pub(crate) failures: u32,
    pub(crate) failing_since: Option<Timestamp>,
    /// `scim.failing` went out for these failures.
    pub(crate) failing_told: bool,
    pub(crate) disconnected_at: Option<Timestamp>,
}

/// What selects stored people or groups.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScimKey<'a> {
    All,
    Id(LocalId),
    ExternalId(&'a str),
    /// A person's user name in lower case.
    UserName(&'a str),
    DisplayName(&'a str),
}

const USER_COLUMNS: &str = "id, user_id, candidate, external_id, user_name, display_name, \
    given_name, family_name, email, active, created_at, updated_at, deleted_at";
const GROUP_COLUMNS: &str =
    "id, external_id, display_name, target, ignored, created_at, updated_at";

fn blob(id: LocalId) -> Vec<u8> {
    id.as_bytes().to_vec()
}

impl ScimKey<'_> {
    /// The condition on `$2`, true for everything without a key.
    const fn condition(self) -> &'static str {
        match self {
            Self::All => "$2 = 0",
            Self::Id(_) => "id = $2",
            Self::ExternalId(_) => "external_id = $2",
            Self::UserName(_) => "user_name_key = $2",
            Self::DisplayName(_) => "display_name = $2",
        }
    }
}

macro_rules! bind_key {
    ($query:expr, $key:expr) => {
        match $key {
            ScimKey::All => $query.bind(0_i64),
            ScimKey::Id(id) => $query.bind(blob(id)),
            ScimKey::ExternalId(text) | ScimKey::UserName(text) | ScimKey::DisplayName(text) => {
                $query.bind(text.to_owned())
            }
        }
    };
}

impl Tx {
    pub(crate) async fn scim_connection(
        &mut self,
        org: OrgId,
    ) -> Result<Option<ConnectionRow>, StoreError> {
        sqlx::query(
            "SELECT id, provider, verifier, previous_verifier, previous_until, on_deactivate, \
             created_at, last_success_at, failures, failing_since, failing_told, disconnected_at \
             FROM scim_connections WHERE org = $1",
        )
        .bind(org_blob(org))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read the directory connection"))?
        .map(|row| connection_from_row(&row))
        .transpose()
    }

    /// Writes the organization's connection, replacing the one there.
    pub(crate) async fn put_scim_connection(
        &mut self,
        org: OrgId,
        row: &ConnectionRow,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO scim_connections (org, id, provider, verifier, previous_verifier, \
             previous_until, on_deactivate, created_at, last_success_at, failures, \
             failing_since, failing_told, disconnected_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
             ON CONFLICT (org) DO UPDATE SET id = excluded.id, provider = excluded.provider, \
             verifier = excluded.verifier, previous_verifier = excluded.previous_verifier, \
             previous_until = excluded.previous_until, on_deactivate = excluded.on_deactivate, \
             created_at = excluded.created_at, last_success_at = excluded.last_success_at, \
             failures = excluded.failures, failing_since = excluded.failing_since, \
             failing_told = excluded.failing_told, disconnected_at = excluded.disconnected_at",
        )
        .bind(org_blob(org))
        .bind(blob(row.id))
        .bind(row.provider.as_str())
        .bind(row.verifier.as_bytes().to_vec())
        .bind(
            row.previous
                .map(|(verifier, _)| verifier.as_bytes().to_vec()),
        )
        .bind(row.previous.map(|(_, until)| until.0))
        .bind(row.on_deactivate.as_str())
        .bind(row.created_at.0)
        .bind(row.last_success_at.map(|at| at.0))
        .bind(i64::from(row.failures))
        .bind(row.failing_since.map(|at| at.0))
        .bind(flag(row.failing_told))
        .bind(row.disconnected_at.map(|at| at.0))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("write the directory connection"))?;
        Ok(())
    }

    /// Forgets every person and group the directory told about. Accounts
    /// and groups stay.
    pub(crate) async fn forget_scim_records(&mut self, org: OrgId) -> Result<(), StoreError> {
        for sql in [
            "DELETE FROM scim_groups WHERE org = $1",
            "DELETE FROM scim_users WHERE org = $1",
        ] {
            sqlx::query(sql)
                .bind(org_blob(org))
                .execute(&mut *self.inner)
                .await
                .map_err(StoreError::query("forget the directory's records"))?;
        }
        Ok(())
    }

    /// The people `key` selects that the directory has not deleted, oldest
    /// first: `limit` of them after the first `skip`.
    pub(crate) async fn scim_users(
        &mut self,
        org: OrgId,
        key: ScimKey<'_>,
        skip: u32,
        limit: u32,
    ) -> Result<Vec<ScimUser>, StoreError> {
        let condition = key.condition();
        let query = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {USER_COLUMNS} FROM scim_users WHERE org = $1 AND {condition} \
             AND deleted_at IS NULL ORDER BY created_at, id LIMIT $3 OFFSET $4"
        )))
        .bind(org_blob(org));
        bind_key!(query, key)
            .bind(i64::from(limit))
            .bind(i64::from(skip))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list the directory's people"))?
            .iter()
            .map(|row| user_from_row(org, row))
            .collect()
    }

    pub(crate) async fn count_scim_users(
        &mut self,
        org: OrgId,
        key: ScimKey<'_>,
    ) -> Result<u32, StoreError> {
        let condition = key.condition();
        let query = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) AS n FROM scim_users WHERE org = $1 AND {condition} \
             AND deleted_at IS NULL"
        )))
        .bind(org_blob(org));
        let row = bind_key!(query, key)
            .fetch_one(&mut *self.inner)
            .await
            .map_err(StoreError::query("count the directory's people"))?;
        count(row.get_int("n")?, "directory people")
    }

    /// The person with `external_id`, also one the directory deleted.
    pub(crate) async fn scim_user_by_external_id(
        &mut self,
        org: OrgId,
        external_id: &str,
    ) -> Result<Option<ScimUser>, StoreError> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {USER_COLUMNS} FROM scim_users WHERE org = $1 AND external_id = $2"
        )))
        .bind(org_blob(org))
        .bind(external_id)
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("find a directory person"))?
        .map(|row| user_from_row(org, &row))
        .transpose()
    }

    /// What the directory told about the account `user`, also when it
    /// deleted it since.
    pub(crate) async fn scim_user_of(
        &mut self,
        user: UserId,
    ) -> Result<Option<ScimUser>, StoreError> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {USER_COLUMNS} FROM scim_users WHERE org = $1 AND user_id = $2"
        )))
        .bind(org_blob(user.org()))
        .bind(local_blob(user))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("find an account's directory person"))?
        .map(|row| user_from_row(user.org(), &row))
        .transpose()
    }

    /// People waiting for an administrator to say whose account they are.
    pub(crate) async fn unlinked_scim_users(
        &mut self,
        org: OrgId,
    ) -> Result<Vec<ScimUser>, StoreError> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {USER_COLUMNS} FROM scim_users WHERE org = $1 AND user_id IS NULL \
             AND deleted_at IS NULL ORDER BY created_at, id"
        )))
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list unlinked directory people"))?
        .iter()
        .map(|row| user_from_row(org, row))
        .collect()
    }

    /// Writes a person, replacing the one with its id.
    pub(crate) async fn put_scim_user(
        &mut self,
        org: OrgId,
        user: &ScimUser,
    ) -> Result<(), StoreError> {
        let person = &user.person;
        sqlx::query(
            "INSERT INTO scim_users (org, id, user_id, candidate, external_id, user_name, \
             user_name_key, display_name, given_name, family_name, email, active, created_at, \
             updated_at, deleted_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
             ON CONFLICT (org, id) DO UPDATE SET user_id = excluded.user_id, \
             candidate = excluded.candidate, external_id = excluded.external_id, \
             user_name = excluded.user_name, user_name_key = excluded.user_name_key, \
             display_name = excluded.display_name, given_name = excluded.given_name, \
             family_name = excluded.family_name, email = excluded.email, \
             active = excluded.active, updated_at = excluded.updated_at, \
             deleted_at = excluded.deleted_at",
        )
        .bind(org_blob(org))
        .bind(blob(user.id))
        .bind(user.account.map(local_blob))
        .bind(user.candidate.map(local_blob))
        .bind(person.external_id.as_deref())
        .bind(person.user_name.as_str())
        .bind(person.name_key())
        .bind(person.display_name.as_deref())
        .bind(person.given_name.as_deref())
        .bind(person.family_name.as_deref())
        .bind(person.email.as_deref())
        .bind(flag(person.active))
        .bind(user.created_at.0)
        .bind(user.updated_at.0)
        .bind(user.deleted_at.map(|at| at.0))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("write a directory person"))?;
        Ok(())
    }

    pub(crate) async fn delete_scim_user(
        &mut self,
        org: OrgId,
        id: LocalId,
    ) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM scim_users WHERE org = $1 AND id = $2")
            .bind(org_blob(org))
            .bind(blob(id))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("delete a directory person"))?;
        Ok(())
    }

    /// Everyone the directory told about, deleted ones included.
    pub(crate) async fn all_scim_users(&mut self, org: OrgId) -> Result<Vec<ScimUser>, StoreError> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {USER_COLUMNS} FROM scim_users WHERE org = $1 ORDER BY created_at, id"
        )))
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list everyone the directory told about"))?
        .iter()
        .map(|row| user_from_row(org, row))
        .collect()
    }

    /// What the directory told about `user` or about somebody who may be
    /// them.
    pub(crate) async fn scim_people_about(
        &mut self,
        user: UserId,
    ) -> Result<Vec<ScimUser>, StoreError> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {USER_COLUMNS} FROM scim_users WHERE org = $1 \
             AND (user_id = $2 OR candidate = $2) ORDER BY created_at, id"
        )))
        .bind(org_blob(user.org()))
        .bind(local_blob(user))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query(
            "find what the directory told about a person",
        ))?
        .iter()
        .map(|row| user_from_row(user.org(), row))
        .collect()
    }

    /// Deletes the people waiting for an administrator to say whether they
    /// are `user`.
    pub(crate) async fn delete_scim_lookalikes(&mut self, user: UserId) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM scim_users WHERE org = $1 AND candidate = $2")
            .bind(org_blob(user.org()))
            .bind(local_blob(user))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("delete unlinked directory people"))?;
        Ok(())
    }

    /// The groups `key` selects, oldest first, without their members.
    pub(crate) async fn scim_groups(
        &mut self,
        org: OrgId,
        key: ScimKey<'_>,
        skip: u32,
        limit: u32,
    ) -> Result<Vec<ScimGroup>, StoreError> {
        let condition = key.condition();
        let query = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {GROUP_COLUMNS} FROM scim_groups WHERE org = $1 AND {condition} \
             ORDER BY created_at, id LIMIT $3 OFFSET $4"
        )))
        .bind(org_blob(org));
        bind_key!(query, key)
            .bind(i64::from(limit))
            .bind(i64::from(skip))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list the directory's groups"))?
            .iter()
            .map(|row| group_from_row(org, row))
            .collect()
    }

    pub(crate) async fn count_scim_groups(
        &mut self,
        org: OrgId,
        key: ScimKey<'_>,
    ) -> Result<u32, StoreError> {
        let condition = key.condition();
        let query = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) AS n FROM scim_groups WHERE org = $1 AND {condition}"
        )))
        .bind(org_blob(org));
        let row = bind_key!(query, key)
            .fetch_one(&mut *self.inner)
            .await
            .map_err(StoreError::query("count the directory's groups"))?;
        count(row.get_int("n")?, "directory groups")
    }

    /// The directory group whose people are those of `group`.
    pub(crate) async fn scim_group_of(
        &mut self,
        group: GroupId,
    ) -> Result<Option<ScimGroup>, StoreError> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {GROUP_COLUMNS} FROM scim_groups WHERE org = $1 AND target = $2"
        )))
        .bind(org_blob(group.org()))
        .bind(local_blob(group))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("find a group's directory group"))?
        .map(|row| group_from_row(group.org(), &row))
        .transpose()
    }

    /// Writes a group, replacing the one with its id. Members are written
    /// apart.
    pub(crate) async fn put_scim_group(
        &mut self,
        org: OrgId,
        group: &ScimGroup,
    ) -> Result<(), StoreError> {
        let (target, ignored) = match group.target {
            ScimTarget::Unassigned => (None, false),
            ScimTarget::Ignored => (None, true),
            ScimTarget::Group(id) => (Some(local_blob(id)), false),
        };
        sqlx::query(
            "INSERT INTO scim_groups (org, id, external_id, display_name, target, ignored, \
             created_at, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) \
             ON CONFLICT (org, id) DO UPDATE SET external_id = excluded.external_id, \
             display_name = excluded.display_name, target = excluded.target, \
             ignored = excluded.ignored, updated_at = excluded.updated_at",
        )
        .bind(org_blob(org))
        .bind(blob(group.id))
        .bind(group.external_id.as_deref())
        .bind(group.display_name.as_str())
        .bind(target)
        .bind(flag(ignored))
        .bind(group.created_at.0)
        .bind(group.updated_at.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("write a directory group"))?;
        Ok(())
    }

    pub(crate) async fn delete_scim_group(
        &mut self,
        org: OrgId,
        id: LocalId,
    ) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM scim_groups WHERE org = $1 AND id = $2")
            .bind(org_blob(org))
            .bind(blob(id))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("delete a directory group"))?;
        Ok(())
    }

    /// The members of a directory group.
    pub(crate) async fn scim_members(
        &mut self,
        org: OrgId,
        group: LocalId,
    ) -> Result<BTreeSet<LocalId>, StoreError> {
        sqlx::query("SELECT member FROM scim_group_members WHERE org = $1 AND group_id = $2")
            .bind(org_blob(org))
            .bind(blob(group))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list a directory group's members"))?
            .iter()
            .map(|row| row.get_local("member"))
            .collect()
    }

    /// The accounts of a directory group's members.
    pub(crate) async fn scim_member_accounts(
        &mut self,
        org: OrgId,
        group: LocalId,
    ) -> Result<BTreeSet<UserId>, StoreError> {
        sqlx::query(
            "SELECT p.user_id FROM scim_group_members m \
             JOIN scim_users p ON p.org = m.org AND p.id = m.member \
             WHERE m.org = $1 AND m.group_id = $2 AND p.user_id IS NOT NULL",
        )
        .bind(org_blob(org))
        .bind(blob(group))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list a directory group's accounts"))?
        .iter()
        .map(|row| row.get_id(org, "user_id"))
        .collect()
    }

    /// The directory groups `member` is in.
    pub(crate) async fn scim_groups_with(
        &mut self,
        org: OrgId,
        member: LocalId,
    ) -> Result<Vec<ScimGroup>, StoreError> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {GROUP_COLUMNS} FROM scim_groups WHERE org = $1 AND id IN \
             (SELECT group_id FROM scim_group_members WHERE org = $1 AND member = $2) \
             ORDER BY created_at, id"
        )))
        .bind(org_blob(org))
        .bind(blob(member))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list a directory person's groups"))?
        .iter()
        .map(|row| group_from_row(org, row))
        .collect()
    }

    /// Adds `member` to a directory group or takes it out.
    pub(crate) async fn set_scim_member(
        &mut self,
        org: OrgId,
        group: LocalId,
        member: LocalId,
        belongs: bool,
    ) -> Result<(), StoreError> {
        sqlx::query(if belongs {
            "INSERT INTO scim_group_members (org, group_id, member) VALUES ($1, $2, $3) \
             ON CONFLICT DO NOTHING"
        } else {
            "DELETE FROM scim_group_members WHERE org = $1 AND group_id = $2 AND member = $3"
        })
        .bind(org_blob(org))
        .bind(blob(group))
        .bind(blob(member))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("write a directory group's members"))?;
        Ok(())
    }

    pub(crate) async fn insert_scim_event(
        &mut self,
        org: OrgId,
        id: LocalId,
        event: &ScimEvent,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO scim_events (org, id, at, kind, subject, detail, devices) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(org_blob(org))
        .bind(blob(id))
        .bind(event.at.0)
        .bind(event.kind.as_str())
        .bind(event.subject.as_str())
        .bind(event.detail.as_str())
        .bind(i64::from(event.devices))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("record a directory event"))?;
        Ok(())
    }

    /// The newest `limit` directory events.
    pub(crate) async fn scim_events(
        &mut self,
        org: OrgId,
        limit: u32,
    ) -> Result<Vec<ScimEvent>, StoreError> {
        sqlx::query(
            "SELECT at, kind, subject, detail, devices FROM scim_events WHERE org = $1 \
             ORDER BY at DESC, id DESC LIMIT $2",
        )
        .bind(org_blob(org))
        .bind(i64::from(limit))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list directory events"))?
        .iter()
        .map(|row| {
            let kind = row.get_text("kind")?;
            Ok(ScimEvent {
                at: row.get_time("at")?,
                kind: ScimEventKind::from_stored(&kind)
                    .ok_or_else(|| StoreError::corrupt("directory event kind", kind))?,
                subject: row.get_text("subject")?,
                detail: row.get_text("detail")?,
                devices: count(row.get_int("devices")?, "directory event devices")?,
            })
        })
        .collect()
    }

    /// Deletes directory events older than `before`.
    pub(crate) async fn prune_scim_events(
        &mut self,
        org: OrgId,
        before: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM scim_events WHERE org = $1 AND at < $2")
            .bind(org_blob(org))
            .bind(before.0)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("prune directory events"))?;
        Ok(())
    }

    /// Accounts whose contact address is one of `emails` or whose name is
    /// one of them, without regard to case, that the directory has no
    /// record of.
    pub(crate) async fn accounts_like(
        &mut self,
        org: OrgId,
        emails: &BTreeSet<String>,
    ) -> Result<Vec<UserId>, StoreError> {
        let mut found = BTreeSet::new();
        for email in emails {
            let rows = sqlx::query(
                "SELECT id FROM users WHERE org = $1 \
                 AND (LOWER(contact_email) = $2 OR LOWER(name) = $2) \
                 AND NOT EXISTS (SELECT 1 FROM scim_users p WHERE p.org = users.org \
                     AND p.user_id = users.id AND p.deleted_at IS NULL) \
                 ORDER BY created_at, id",
            )
            .bind(org_blob(org))
            .bind(email.as_str())
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("find accounts by address"))?;
            for row in &rows {
                found.insert(row.get_id(org, "id")?);
            }
        }
        Ok(found.into_iter().collect())
    }

    /// People the directory suspended.
    pub(crate) async fn suspended_by_directory(
        &mut self,
        org: OrgId,
    ) -> Result<Vec<UserId>, StoreError> {
        sqlx::query(
            "SELECT id FROM users WHERE org = $1 AND suspended_at IS NOT NULL \
             AND suspended_by_directory = 1",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list who the directory suspended"))?
        .iter()
        .map(|row| row.get_id(org, "id"))
        .collect()
    }
}

fn connection_from_row(row: &AnyRow) -> Result<ConnectionRow, StoreError> {
    let verifier = |blob: Vec<u8>| {
        <[u8; 32]>::try_from(blob.as_slice())
            .map(TokenVerifier::from)
            .map_err(|_| StoreError::corrupt("directory token verifier", blob.len()))
    };
    let provider = row.get_text("provider")?;
    let on_deactivate = row.get_text("on_deactivate")?;
    let previous = match (
        row.get_opt_blob("previous_verifier")?,
        row.get_opt_time("previous_until")?,
    ) {
        (Some(blob), Some(until)) => Some((verifier(blob)?, until)),
        _ => None,
    };
    Ok(ConnectionRow {
        id: row.get_local("id")?,
        provider: provider
            .parse()
            .map_err(|_| StoreError::corrupt("directory provider", provider))?,
        verifier: verifier(row.get_blob("verifier")?)?,
        previous,
        on_deactivate: on_deactivate
            .parse()
            .map_err(|_| StoreError::corrupt("directory deactivation", on_deactivate))?,
        created_at: row.get_time("created_at")?,
        last_success_at: row.get_opt_time("last_success_at")?,
        failures: count(row.get_int("failures")?, "directory failures")?,
        failing_since: row.get_opt_time("failing_since")?,
        failing_told: row.get_flag("failing_told")?,
        disconnected_at: row.get_opt_time("disconnected_at")?,
    })
}

fn user_from_row(org: OrgId, row: &AnyRow) -> Result<ScimUser, StoreError> {
    Ok(ScimUser {
        id: row.get_local("id")?,
        account: opt_id(row, org, "user_id")?,
        candidate: opt_id(row, org, "candidate")?,
        person: ScimPerson {
            external_id: row.get_opt_text("external_id")?,
            user_name: row.get_text("user_name")?,
            display_name: row.get_opt_text("display_name")?,
            given_name: row.get_opt_text("given_name")?,
            family_name: row.get_opt_text("family_name")?,
            email: row.get_opt_text("email")?,
            active: row.get_flag("active")?,
        },
        created_at: row.get_time("created_at")?,
        updated_at: row.get_time("updated_at")?,
        deleted_at: row.get_opt_time("deleted_at")?,
    })
}

fn group_from_row(org: OrgId, row: &AnyRow) -> Result<ScimGroup, StoreError> {
    let target = match (opt_id(row, org, "target")?, row.get_flag("ignored")?) {
        (Some(group), _) => ScimTarget::Group(group),
        (None, true) => ScimTarget::Ignored,
        (None, false) => ScimTarget::Unassigned,
    };
    Ok(ScimGroup {
        id: row.get_local("id")?,
        external_id: row.get_opt_text("external_id")?,
        display_name: row.get_text("display_name")?,
        members: BTreeSet::new(),
        target,
        created_at: row.get_time("created_at")?,
        updated_at: row.get_time("updated_at")?,
    })
}
