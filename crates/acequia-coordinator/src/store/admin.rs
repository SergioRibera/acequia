//! Tables of the administration layer: roles, change requests, policy
//! version metadata, schedules, posture, exit nodes, DNS profiles, shares
//! and organization settings.

use std::collections::{BTreeMap, BTreeSet};

use acequia_core::control::admin::{
    Change, ExitState, Impact, PortRule, RequestStatus, Role, ShareDirection,
};
use acequia_core::control::{decode_value, encode_value};
use acequia_core::{
    BlocklistFormat, ChangeRequestId, DeviceId, DnsProfileId, GroupId, Id, IdKind, LocalId, OrgId,
    PostureValue, RuleId, ShareId, TokenId, UserId,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sqlx::any::AnyRow;

use super::{Changed, RowExt as _, StoreError, Tx, flag, local_blob, org_blob};
use crate::model::Timestamp;

/// Organization settings an owner may change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Settings {
    pub(crate) posture_stale_secs: i64,
    pub(crate) request_expiry_secs: i64,
    pub(crate) people_admins_create_tokens: bool,
    pub(crate) lock: StoredLock,
}

/// The connection lock as stored: whether it applies and who is exempt.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct StoredLock {
    pub(crate) enabled: bool,
    pub(crate) exempt_roles: BTreeSet<Role>,
    pub(crate) exempt_users: BTreeSet<UserId>,
}

/// The connection lock as netmaps apply it: the people it does not hold,
/// role holders resolved.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct LockPolicy {
    pub(crate) enabled: bool,
    pub(crate) exempt: BTreeSet<UserId>,
}

impl LockPolicy {
    /// Whether a device owned by `owner` is locked.
    pub(crate) fn holds(&self, owner: Option<UserId>) -> bool {
        self.enabled && owner.is_none_or(|owner| !self.exempt.contains(&owner))
    }
}

/// What a policy version records besides its text.
#[derive(Clone, Debug, Default)]
pub(crate) struct VersionMeta {
    pub(crate) author: Option<UserId>,
    pub(crate) approver: Option<UserId>,
    pub(crate) request: Option<ChangeRequestId>,
    pub(crate) note: String,
    pub(crate) summary: String,
    pub(crate) subject: Option<String>,
    pub(crate) rule: Option<RuleId>,
    pub(crate) change: Option<Change>,
    pub(crate) inverse: Option<Change>,
    pub(crate) impact: Option<Impact>,
    /// The API token the author made it with.
    pub(crate) author_token: Option<TokenId>,
}

/// A stored policy version.
#[derive(Clone, Debug)]
pub(crate) struct VersionRow {
    pub(crate) version: u64,
    pub(crate) source: String,
    pub(crate) created_at: Timestamp,
    pub(crate) meta: VersionMeta,
}

/// A stored change request.
#[derive(Clone, Debug)]
pub(crate) struct RequestRow {
    pub(crate) id: ChangeRequestId,
    pub(crate) author: UserId,
    pub(crate) role: Role,
    pub(crate) base_version: u64,
    pub(crate) subject: String,
    pub(crate) change: Change,
    pub(crate) summary: String,
    pub(crate) note: String,
    /// As stored: `stale` is never stored, it is evaluated on read.
    pub(crate) status: RequestStatus,
    pub(crate) impact: Impact,
    pub(crate) created_at: Timestamp,
    pub(crate) expires_at: Timestamp,
    pub(crate) decided_by: Option<UserId>,
    pub(crate) decided_at: Option<Timestamp>,
    pub(crate) reason: String,
    pub(crate) applied_version: Option<u64>,
    /// Moves with every update of the change by its author.
    pub(crate) revision: u64,
    /// The API token the author made it with.
    pub(crate) author_token: Option<TokenId>,
}

/// The last posture report of a device.
#[derive(Clone, Debug)]
pub(crate) struct PostureRow {
    pub(crate) device: DeviceId,
    pub(crate) values: Vec<PostureValue>,
    pub(crate) collected_at: Timestamp,
    pub(crate) received_at: Timestamp,
    /// The compliance class netmaps use, as `@requires` text.
    pub(crate) class: String,
}

/// An exit-node advertisement.
#[derive(Clone, Debug)]
pub(crate) struct ExitRow {
    pub(crate) device: DeviceId,
    pub(crate) region: String,
    pub(crate) state: ExitState,
    pub(crate) advertised_at: Timestamp,
    pub(crate) approved_by: Option<UserId>,
    pub(crate) approved_at: Option<Timestamp>,
}

/// A DNS profile.
#[derive(Clone, Debug)]
pub(crate) struct ProfileRow {
    pub(crate) id: DnsProfileId,
    pub(crate) name: String,
    pub(crate) block_doh: bool,
    pub(crate) builtin: bool,
    pub(crate) lists: Vec<(String, BlocklistFormat)>,
}

/// A share.
#[derive(Clone, Debug)]
pub(crate) struct ShareRow {
    pub(crate) id: ShareId,
    pub(crate) direction: ShareDirection,
    pub(crate) group: GroupId,
    pub(crate) partner: OrgId,
    pub(crate) partner_domain: String,
    pub(crate) ports: Vec<PortRule>,
    pub(crate) enabled: bool,
    pub(crate) created_at: Timestamp,
}

pub(super) fn encode<T: Serialize>(
    value: &T,
    org: OrgId,
    what: &'static str,
) -> Result<Vec<u8>, StoreError> {
    encode_value(value, Some(org)).map_err(|error| StoreError::corrupt(what, error))
}

pub(super) fn decode<T: DeserializeOwned>(
    bytes: &[u8],
    org: OrgId,
    what: &'static str,
) -> Result<T, StoreError> {
    decode_value(bytes, Some(org)).map_err(|error| StoreError::corrupt(what, error))
}

pub(super) fn opt_id<K: IdKind>(
    row: &AnyRow,
    org: OrgId,
    column: &'static str,
) -> Result<Option<Id<K>>, StoreError> {
    row.get_opt_blob(column)?
        .map(|blob| {
            <[u8; 16]>::try_from(blob.as_slice())
                .map(|bytes| Id::new(org, LocalId::from(bytes)))
                .map_err(|_| StoreError::corrupt(column, format!("{} bytes", blob.len())))
        })
        .transpose()
}

fn version(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::corrupt("policy version", value))
}

fn signed(value: u64, what: &'static str) -> Result<i64, StoreError> {
    i64::try_from(value).map_err(|_| StoreError::corrupt(what, value))
}

pub(super) fn role_from(text: &str) -> Result<Role, StoreError> {
    text.parse().map_err(|_| StoreError::corrupt("role", text))
}

const fn status_name(status: RequestStatus) -> &'static str {
    match status {
        RequestStatus::Pending | RequestStatus::Stale => "pending",
        RequestStatus::Approved => "approved",
        RequestStatus::Rejected => "rejected",
        RequestStatus::Withdrawn => "withdrawn",
        RequestStatus::Expired => "expired",
    }
}

fn status_from(text: &str) -> Result<RequestStatus, StoreError> {
    Ok(match text {
        "pending" => RequestStatus::Pending,
        "approved" => RequestStatus::Approved,
        "rejected" => RequestStatus::Rejected,
        "withdrawn" => RequestStatus::Withdrawn,
        "expired" => RequestStatus::Expired,
        other => return Err(StoreError::corrupt("request status", other)),
    })
}

const fn exit_state_name(state: ExitState) -> &'static str {
    match state {
        ExitState::Pending => "pending",
        ExitState::Approved => "approved",
        ExitState::Rejected => "rejected",
    }
}

fn exit_state_from(text: &str) -> Result<ExitState, StoreError> {
    Ok(match text {
        "pending" => ExitState::Pending,
        "approved" => ExitState::Approved,
        "rejected" => ExitState::Rejected,
        other => return Err(StoreError::corrupt("exit node state", other)),
    })
}

pub(crate) const fn format_name(format: BlocklistFormat) -> &'static str {
    match format {
        BlocklistFormat::Hosts => "hosts",
        BlocklistFormat::Domains => "domains",
        BlocklistFormat::Adblock => "adblock",
    }
}

fn format_from(text: &str) -> Result<BlocklistFormat, StoreError> {
    Ok(match text {
        "hosts" => BlocklistFormat::Hosts,
        "domains" => BlocklistFormat::Domains,
        "adblock" => BlocklistFormat::Adblock,
        other => return Err(StoreError::corrupt("blocklist format", other)),
    })
}

impl Tx {
    // --- Organization ---

    pub(crate) async fn settings(&mut self, org: OrgId) -> Result<Settings, StoreError> {
        let row = sqlx::query(
            "SELECT posture_stale_secs, request_expiry_secs, people_admins_create_tokens \
                 FROM orgs WHERE id = $1",
        )
        .bind(org_blob(org))
        .fetch_one(&mut *self.inner)
        .await
        .map_err(StoreError::query("read the organization settings"))?;
        Ok(Settings {
            posture_stale_secs: row.get_int("posture_stale_secs")?,
            request_expiry_secs: row.get_int("request_expiry_secs")?,
            people_admins_create_tokens: row.get_flag("people_admins_create_tokens")?,
            lock: self.stored_lock(org).await?,
        })
    }

    /// The connection lock as stored.
    pub(crate) async fn stored_lock(&mut self, org: OrgId) -> Result<StoredLock, StoreError> {
        let row = sqlx::query("SELECT lock_connection, lock_exempt_roles FROM orgs WHERE id = $1")
            .bind(org_blob(org))
            .fetch_one(&mut *self.inner)
            .await
            .map_err(StoreError::query("read the connection lock"))?;
        let exempt_roles = row
            .get_text("lock_exempt_roles")?
            .split_whitespace()
            .map(role_from)
            .collect::<Result<_, _>>()?;
        let rows = sqlx::query("SELECT user_id FROM lock_exempt_users WHERE org = $1")
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query(
                "read the people the connection lock exempts",
            ))?;
        let exempt_users = rows
            .iter()
            .map(|row| row.get_id(org, "user_id"))
            .collect::<Result<_, _>>()?;
        Ok(StoredLock {
            enabled: row.get_flag("lock_connection")?,
            exempt_roles,
            exempt_users,
        })
    }

    /// The connection lock with the holders of exempt roles resolved.
    pub(crate) async fn lock_policy(&mut self, org: OrgId) -> Result<LockPolicy, StoreError> {
        let stored = self.stored_lock(org).await?;
        if !stored.enabled {
            return Ok(LockPolicy::default());
        }
        let mut exempt = stored.exempt_users;
        if !stored.exempt_roles.is_empty() {
            exempt.extend(
                self.role_members(org)
                    .await?
                    .into_iter()
                    .filter(|(role, _, _)| stored.exempt_roles.contains(role))
                    .map(|(_, user, _)| user),
            );
        }
        Ok(LockPolicy {
            enabled: true,
            exempt,
        })
    }

    pub(crate) async fn set_settings(
        &mut self,
        org: OrgId,
        settings: Settings,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE orgs SET posture_stale_secs = $2, request_expiry_secs = $3, \
             people_admins_create_tokens = $4 WHERE id = $1",
        )
        .bind(org_blob(org))
        .bind(settings.posture_stale_secs)
        .bind(settings.request_expiry_secs)
        .bind(flag(settings.people_admins_create_tokens))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("change the organization settings"))?;
        let roles: Vec<&str> = settings
            .lock
            .exempt_roles
            .iter()
            .map(|role| role.as_str())
            .collect();
        sqlx::query("UPDATE orgs SET lock_connection = $2, lock_exempt_roles = $3 WHERE id = $1")
            .bind(org_blob(org))
            .bind(flag(settings.lock.enabled))
            .bind(roles.join(" "))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("change the connection lock"))?;
        sqlx::query("DELETE FROM lock_exempt_users WHERE org = $1")
            .bind(org_blob(org))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query(
                "change the people the connection lock exempts",
            ))?;
        for user in &settings.lock.exempt_users {
            sqlx::query("INSERT INTO lock_exempt_users (org, user_id) VALUES ($1, $2)")
                .bind(org_blob(org))
                .bind(local_blob(*user))
                .execute(&mut *self.inner)
                .await
                .map_err(StoreError::query(
                    "change the people the connection lock exempts",
                ))?;
        }
        Ok(())
    }

    /// The instant schedules are evaluated at for the current revision.
    pub(crate) async fn schedule_epoch(&mut self, org: OrgId) -> Result<i64, StoreError> {
        let row = sqlx::query("SELECT schedule_epoch FROM orgs WHERE id = $1")
            .bind(org_blob(org))
            .fetch_one(&mut *self.inner)
            .await
            .map_err(StoreError::query("read the schedule epoch"))?;
        row.get_int("schedule_epoch")
    }

    /// Moves the schedule epoch in a transaction that bumped the revision.
    pub(crate) async fn set_schedule_epoch(
        &mut self,
        org: OrgId,
        epoch: i64,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE orgs SET schedule_epoch = $2 WHERE id = $1")
            .bind(org_blob(org))
            .bind(epoch)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("move the schedule epoch"))?;
        Ok(())
    }

    /// Bumps the revision and moves the epoch to `to`, only when the epoch
    /// is still before `boundary`: of the replicas that reach a boundary,
    /// exactly one wins. The new revision for the winner.
    pub(crate) async fn advance_schedule(
        &mut self,
        org: OrgId,
        boundary: i64,
        to: i64,
    ) -> Result<Option<u64>, StoreError> {
        let row = sqlx::query(
            "UPDATE orgs SET revision = revision + 1, schedule_epoch = $3 \
             WHERE id = $1 AND schedule_epoch < $2 RETURNING revision",
        )
        .bind(org_blob(org))
        .bind(boundary)
        .bind(to)
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("advance the schedule epoch"))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let revision = version(row.get_int("revision")?)?;
        self.bumped = Some((org, revision));
        Ok(Some(revision))
    }

    // --- Policy versions ---

    /// Every version newer than `base`, with its subject.
    pub(crate) async fn subjects_since(
        &mut self,
        org: OrgId,
        base: u64,
    ) -> Result<Vec<(u64, Option<String>)>, StoreError> {
        let rows = sqlx::query(
            "SELECT version, subject FROM policies WHERE org = $1 AND version > $2 \
             ORDER BY version",
        )
        .bind(org_blob(org))
        .bind(signed(base, "policy version")?)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read newer policy versions"))?;
        rows.iter()
            .map(|row| {
                Ok((
                    version(row.get_int("version")?)?,
                    row.get_opt_text("subject")?,
                ))
            })
            .collect()
    }

    fn version_row(row: &AnyRow, org: OrgId, with_source: bool) -> Result<VersionRow, StoreError> {
        let blob = |column| -> Result<Option<Vec<u8>>, StoreError> { row.get_opt_blob(column) };
        Ok(VersionRow {
            version: version(row.get_int("version")?)?,
            source: if with_source {
                row.get_text("source")?
            } else {
                String::new()
            },
            created_at: row.get_time("created_at")?,
            meta: VersionMeta {
                author: opt_id(row, org, "author")?,
                approver: opt_id(row, org, "approver")?,
                request: opt_id(row, org, "request")?,
                note: row.get_text("note")?,
                summary: row.get_text("summary")?,
                subject: row.get_opt_text("subject")?,
                rule: opt_id(row, org, "rule")?,
                change: blob("change")?
                    .map(|bytes| decode(&bytes, org, "stored change"))
                    .transpose()?,
                inverse: blob("inverse")?
                    .map(|bytes| decode(&bytes, org, "stored change"))
                    .transpose()?,
                impact: blob("impact")?
                    .map(|bytes| decode(&bytes, org, "stored impact"))
                    .transpose()?,
                author_token: opt_id(row, org, "author_token")?,
            },
        })
    }

    /// Versions newest first, older than `before`, filtered.
    pub(crate) async fn policy_versions(
        &mut self,
        org: OrgId,
        before: Option<u64>,
        rule: Option<RuleId>,
        author: Option<UserId>,
        limit: usize,
    ) -> Result<Vec<VersionRow>, StoreError> {
        let before = signed(before.unwrap_or(u64::MAX >> 1), "policy version")?;
        let rows = sqlx::query(
            "SELECT version, created_at, author, approver, request, note, summary, subject, \
             rule, change, inverse, impact, author_token FROM policies \
             WHERE org = $1 AND version < $2 AND ($3 = 0 OR rule = $4) \
             AND ($5 = 0 OR author = $6) ORDER BY version DESC LIMIT $7",
        )
        .bind(org_blob(org))
        .bind(before)
        .bind(i64::from(rule.is_some()))
        .bind(rule.map_or_else(Vec::new, local_blob))
        .bind(i64::from(author.is_some()))
        .bind(author.map_or_else(Vec::new, local_blob))
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list policy versions"))?;
        rows.iter()
            .map(|row| Self::version_row(row, org, false))
            .collect()
    }

    /// One version with its text.
    pub(crate) async fn policy_version(
        &mut self,
        org: OrgId,
        number: u64,
    ) -> Result<Option<VersionRow>, StoreError> {
        let row = sqlx::query(
            "SELECT version, source, created_at, author, approver, request, note, summary, \
             subject, rule, change, inverse, impact, author_token FROM policies \
             WHERE org = $1 AND version = $2",
        )
        .bind(org_blob(org))
        .bind(signed(number, "policy version")?)
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read a policy version"))?;
        row.map(|row| Self::version_row(&row, org, true))
            .transpose()
    }

    /// Per rule: who created it, when it last changed and in which version.
    pub(crate) async fn rule_history(
        &mut self,
        org: OrgId,
    ) -> Result<BTreeMap<RuleId, (Option<UserId>, Timestamp, u64)>, StoreError> {
        let rows = sqlx::query(
            "SELECT rule, version, author, created_at FROM policies \
             WHERE org = $1 AND rule IS NOT NULL ORDER BY version",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read rule history"))?;
        let mut history: BTreeMap<RuleId, (Option<UserId>, Timestamp, u64)> = BTreeMap::new();
        for row in &rows {
            let Some(rule) = opt_id::<acequia_core::Rule>(row, org, "rule")? else {
                continue;
            };
            let author = opt_id(row, org, "author")?;
            let at = row.get_time("created_at")?;
            let number = version(row.get_int("version")?)?;
            history
                .entry(rule)
                .and_modify(|entry| {
                    entry.1 = at;
                    entry.2 = number;
                })
                .or_insert((author, at, number));
        }
        Ok(history)
    }

    pub(crate) async fn insert_version_meta(
        &mut self,
        org: OrgId,
        number: u64,
        meta: &VersionMeta,
    ) -> Result<(), StoreError> {
        let blob = |value: Option<Vec<u8>>| value;
        sqlx::query(
            "UPDATE policies SET author = $3, approver = $4, request = $5, note = $6, \
             summary = $7, subject = $8, rule = $9, change = $10, inverse = $11, impact = $12, \
             author_token = $13 WHERE org = $1 AND version = $2",
        )
        .bind(org_blob(org))
        .bind(signed(number, "policy version")?)
        .bind(meta.author.map(local_blob))
        .bind(meta.approver.map(local_blob))
        .bind(meta.request.map(local_blob))
        .bind(meta.note.as_str())
        .bind(meta.summary.as_str())
        .bind(meta.subject.as_deref())
        .bind(meta.rule.map(local_blob))
        .bind(blob(
            meta.change
                .as_ref()
                .map(|change| encode(change, org, "change"))
                .transpose()?,
        ))
        .bind(blob(
            meta.inverse
                .as_ref()
                .map(|change| encode(change, org, "change"))
                .transpose()?,
        ))
        .bind(blob(
            meta.impact
                .as_ref()
                .map(|impact| encode(impact, org, "impact"))
                .transpose()?,
        ))
        .bind(meta.author_token.map(local_blob))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("describe a policy version"))?;
        Ok(())
    }

    // --- Roles ---

    pub(crate) async fn role_members(
        &mut self,
        org: OrgId,
    ) -> Result<Vec<(Role, UserId, Timestamp)>, StoreError> {
        let rows = sqlx::query(
            "SELECT role, user_id, since FROM role_members WHERE org = $1 ORDER BY role, since",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list role members"))?;
        rows.iter()
            .map(|row| {
                Ok((
                    role_from(&row.get_text("role")?)?,
                    row.get_id(org, "user_id")?,
                    row.get_time("since")?,
                ))
            })
            .collect()
    }

    /// Owners who are not suspended.
    pub(crate) async fn active_owners(
        &mut self,
        org: OrgId,
    ) -> Result<BTreeSet<UserId>, StoreError> {
        sqlx::query(
            "SELECT m.user_id FROM role_members m \
             JOIN users u ON u.org = m.org AND u.id = m.user_id \
             WHERE m.org = $1 AND m.role = $2 AND u.suspended_at IS NULL",
        )
        .bind(org_blob(org))
        .bind(Role::Owner.as_str())
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list the owners"))?
        .iter()
        .map(|row| row.get_id(org, "user_id"))
        .collect()
    }

    pub(crate) async fn roles_of(&mut self, user: UserId) -> Result<BTreeSet<Role>, StoreError> {
        let rows = sqlx::query("SELECT role FROM role_members WHERE org = $1 AND user_id = $2")
            .bind(org_blob(user.org()))
            .bind(local_blob(user))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("read a user's roles"))?;
        rows.iter()
            .map(|row| role_from(&row.get_text("role")?))
            .collect()
    }

    /// Grants or takes away a role; whether anything changed.
    pub(crate) async fn set_role(
        &mut self,
        role: Role,
        user: UserId,
        member: bool,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let result = if member {
            sqlx::query(
                "INSERT INTO role_members (org, role, user_id, since) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(org_blob(user.org()))
            .bind(role.as_str())
            .bind(local_blob(user))
            .bind(now.0)
            .execute(&mut *self.inner)
            .await
        } else {
            sqlx::query("DELETE FROM role_members WHERE org = $1 AND role = $2 AND user_id = $3")
                .bind(org_blob(user.org()))
                .bind(role.as_str())
                .bind(local_blob(user))
                .execute(&mut *self.inner)
                .await
        }
        .map_err(StoreError::query("change a role"))?;
        Ok(result.rows_affected() > 0)
    }

    // --- Change requests ---

    pub(crate) async fn insert_request(&mut self, row: &RequestRow) -> Result<(), StoreError> {
        let org = row.id.org();
        sqlx::query(
            "INSERT INTO change_requests (org, id, author, role, base_version, subject, change, \
             summary, note, status, impact, created_at, expires_at, author_token) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        )
        .bind(org_blob(org))
        .bind(local_blob(row.id))
        .bind(local_blob(row.author))
        .bind(row.role.as_str())
        .bind(signed(row.base_version, "base version")?)
        .bind(row.subject.as_str())
        .bind(encode(&row.change, org, "change")?)
        .bind(row.summary.as_str())
        .bind(row.note.as_str())
        .bind(status_name(row.status))
        .bind(encode(&row.impact, org, "impact")?)
        .bind(row.created_at.0)
        .bind(row.expires_at.0)
        .bind(row.author_token.map(local_blob))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("create a change request"))?;
        Ok(())
    }

    fn request_row(row: &AnyRow, org: OrgId) -> Result<RequestRow, StoreError> {
        Ok(RequestRow {
            id: row.get_id(org, "id")?,
            author: row.get_id(org, "author")?,
            role: role_from(&row.get_text("role")?)?,
            base_version: version(row.get_int("base_version")?)?,
            subject: row.get_text("subject")?,
            change: decode(&row.get_blob("change")?, org, "stored change")?,
            summary: row.get_text("summary")?,
            note: row.get_text("note")?,
            status: status_from(&row.get_text("status")?)?,
            impact: decode(&row.get_blob("impact")?, org, "stored impact")?,
            created_at: row.get_time("created_at")?,
            expires_at: row.get_time("expires_at")?,
            decided_by: opt_id(row, org, "decided_by")?,
            decided_at: row.get_opt_time("decided_at")?,
            reason: row.get_text("reason")?,
            applied_version: row
                .get_opt_int("applied_version")?
                .map(version)
                .transpose()?,
            revision: version(row.get_int("revision")?)?,
            author_token: opt_id(row, org, "author_token")?,
        })
    }

    const REQUEST_COLUMNS: &'static str = "id, author, role, base_version, subject, change, \
        summary, note, status, impact, created_at, expires_at, decided_by, decided_at, reason, \
        applied_version, revision, author_token";

    pub(crate) async fn request(
        &mut self,
        id: ChangeRequestId,
    ) -> Result<Option<RequestRow>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {} FROM change_requests WHERE org = $1 AND id = $2",
            Self::REQUEST_COLUMNS
        )))
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read a change request"))?;
        row.map(|row| Self::request_row(&row, id.org())).transpose()
    }

    /// Pending requests (`pending = true`) or the latest closed ones.
    pub(crate) async fn requests(
        &mut self,
        org: OrgId,
        pending: bool,
        limit: usize,
    ) -> Result<Vec<RequestRow>, StoreError> {
        let filter = if pending {
            "status = 'pending'"
        } else {
            "status <> 'pending'"
        };
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {} FROM change_requests WHERE org = $1 AND {filter} \
             ORDER BY created_at DESC LIMIT $2",
            Self::REQUEST_COLUMNS
        )))
        .bind(org_blob(org))
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list change requests"))?;
        rows.iter().map(|row| Self::request_row(row, org)).collect()
    }

    pub(crate) async fn pending_by(&mut self, author: UserId) -> Result<u32, StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM change_requests \
             WHERE org = $1 AND author = $2 AND status = 'pending'",
        )
        .bind(org_blob(author.org()))
        .bind(local_blob(author))
        .fetch_one(&mut *self.inner)
        .await
        .map_err(StoreError::query("count pending requests"))?;
        super::count(row.get_int("n")?, "pending requests")
    }

    /// Closes a request.
    pub(crate) async fn decide_request(
        &mut self,
        id: ChangeRequestId,
        status: RequestStatus,
        by: Option<UserId>,
        at: Timestamp,
        reason: &str,
        applied: Option<u64>,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE change_requests SET status = $3, decided_by = $4, decided_at = $5, \
             reason = $6, applied_version = $7 WHERE org = $1 AND id = $2 AND status = 'pending'",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(status_name(status))
        .bind(by.map(local_blob))
        .bind(at.0)
        .bind(reason)
        .bind(applied.map(|v| signed(v, "policy version")).transpose()?)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("decide a change request"))?;
        Ok(result.rows_affected() == 1)
    }

    /// Replaces the change and base of a pending request, restarting its
    /// expiry and moving its revision; `false` when it is no longer
    /// pending (decided, withdrawn or expired meanwhile).
    pub(crate) async fn replace_request(&mut self, row: &RequestRow) -> Result<bool, StoreError> {
        let org = row.id.org();
        let result = sqlx::query(
            "UPDATE change_requests SET base_version = $3, subject = $4, change = $5, \
             summary = $6, impact = $7, expires_at = $8, revision = revision + 1 \
             WHERE org = $1 AND id = $2 AND status = 'pending'",
        )
        .bind(org_blob(org))
        .bind(local_blob(row.id))
        .bind(signed(row.base_version, "base version")?)
        .bind(row.subject.as_str())
        .bind(encode(&row.change, org, "change")?)
        .bind(row.summary.as_str())
        .bind(encode(&row.impact, org, "impact")?)
        .bind(row.expires_at.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("update a change request"))?;
        Ok(result.rows_affected() == 1)
    }

    /// Rejects a pending request at `revision`; `false` when it is no
    /// longer pending or was updated since.
    pub(crate) async fn reject_request(
        &mut self,
        id: ChangeRequestId,
        by: UserId,
        at: Timestamp,
        reason: &str,
        revision: u64,
    ) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "UPDATE change_requests SET status = 'rejected', decided_by = $3, decided_at = $4, \
             reason = $5 WHERE org = $1 AND id = $2 AND status = 'pending' AND revision = $6",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(local_blob(by))
        .bind(at.0)
        .bind(reason)
        .bind(signed(revision, "request revision")?)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("reject a change request"))?;
        Ok(result.rows_affected() == 1)
    }

    /// Serializes writers of the organization's change requests until the
    /// transaction ends (the organization row lock on Postgres; SQLite
    /// writers are serialized already), without moving the revision.
    pub(crate) async fn lock_requests(&mut self, org: OrgId) -> Result<(), StoreError> {
        sqlx::query("UPDATE orgs SET request_expiry_secs = request_expiry_secs WHERE id = $1")
            .bind(org_blob(org))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("lock change requests"))?;
        Ok(())
    }

    // --- Posture ---

    fn posture_row(row: &AnyRow, org: OrgId) -> Result<PostureRow, StoreError> {
        Ok(PostureRow {
            device: row.get_id(org, "device_id")?,
            values: decode(&row.get_blob("report")?, org, "posture report")?,
            collected_at: row.get_time("collected_at")?,
            received_at: row.get_time("received_at")?,
            class: row.get_text("class")?,
        })
    }

    pub(crate) async fn posture(
        &mut self,
        device: DeviceId,
    ) -> Result<Option<PostureRow>, StoreError> {
        let row = sqlx::query(
            "SELECT device_id, report, collected_at, received_at, class FROM device_posture \
             WHERE org = $1 AND device_id = $2",
        )
        .bind(org_blob(device.org()))
        .bind(local_blob(device))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read a posture report"))?;
        row.map(|row| Self::posture_row(&row, device.org()))
            .transpose()
    }

    /// The compliance class of every device with a report.
    pub(crate) async fn posture_classes(
        &mut self,
        org: OrgId,
    ) -> Result<Vec<(DeviceId, String)>, StoreError> {
        let rows = sqlx::query(
            "SELECT device_id, class FROM device_posture WHERE org = $1 AND class <> ''",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read posture classes"))?;
        rows.iter()
            .map(|row| Ok((row.get_id(org, "device_id")?, row.get_text("class")?)))
            .collect()
    }

    /// Stores a report; `class` moves only when `class_changed` (the caller
    /// bumped the revision and recorded the device then).
    pub(crate) async fn upsert_posture(
        &mut self,
        row: &PostureRow,
        class_changed: bool,
    ) -> Result<(), StoreError> {
        let org = row.device.org();
        sqlx::query(
            "INSERT INTO device_posture (org, device_id, report, collected_at, received_at, class) \
             VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (org, device_id) DO UPDATE SET report = $3, collected_at = $4, \
             received_at = $5, class = CASE WHEN $7 = 1 THEN $6 ELSE device_posture.class END",
        )
        .bind(org_blob(org))
        .bind(local_blob(row.device))
        .bind(encode(&row.values, org, "posture report")?)
        .bind(row.collected_at.0)
        .bind(row.received_at.0)
        .bind(row.class.as_str())
        .bind(flag(class_changed))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("store a posture report"))?;
        if class_changed {
            self.record(Changed::Device(row.device));
        }
        Ok(())
    }

    /// Devices whose class is not empty and whose report was received
    /// before `before`.
    pub(crate) async fn stale_postures(
        &mut self,
        org: OrgId,
        before: Timestamp,
    ) -> Result<Vec<DeviceId>, StoreError> {
        let rows = sqlx::query(
            "SELECT device_id FROM device_posture \
             WHERE org = $1 AND class <> '' AND received_at < $2",
        )
        .bind(org_blob(org))
        .bind(before.0)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("find stale posture reports"))?;
        rows.iter()
            .map(|row| row.get_id(org, "device_id"))
            .collect()
    }

    /// Clears the class of `device` (stale report); records the device.
    pub(crate) async fn clear_posture_class(&mut self, device: DeviceId) -> Result<(), StoreError> {
        sqlx::query("UPDATE device_posture SET class = '' WHERE org = $1 AND device_id = $2")
            .bind(org_blob(device.org()))
            .bind(local_blob(device))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("clear a posture class"))?;
        self.record(Changed::Device(device));
        Ok(())
    }

    // --- Exit nodes ---

    fn exit_row(row: &AnyRow, org: OrgId) -> Result<ExitRow, StoreError> {
        Ok(ExitRow {
            device: row.get_id(org, "device_id")?,
            region: row.get_text("region")?,
            state: exit_state_from(&row.get_text("state")?)?,
            advertised_at: row.get_time("advertised_at")?,
            approved_by: opt_id(row, org, "approved_by")?,
            approved_at: row.get_opt_time("approved_at")?,
        })
    }

    pub(crate) async fn exit_nodes(&mut self, org: OrgId) -> Result<Vec<ExitRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT device_id, region, state, advertised_at, approved_by, approved_at \
             FROM exit_nodes WHERE org = $1 ORDER BY advertised_at",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list exit nodes"))?;
        rows.iter().map(|row| Self::exit_row(row, org)).collect()
    }

    pub(crate) async fn exit_node(
        &mut self,
        device: DeviceId,
    ) -> Result<Option<ExitRow>, StoreError> {
        let row = sqlx::query(
            "SELECT device_id, region, state, advertised_at, approved_by, approved_at \
             FROM exit_nodes WHERE org = $1 AND device_id = $2",
        )
        .bind(org_blob(device.org()))
        .bind(local_blob(device))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read an exit node"))?;
        row.map(|row| Self::exit_row(&row, device.org()))
            .transpose()
    }

    /// Stores an advertisement in `state` (the caller decides: a rejection
    /// sticks, an approval holds for the region it was given for).
    pub(crate) async fn advertise_exit(
        &mut self,
        device: DeviceId,
        region: &str,
        state: ExitState,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO exit_nodes (org, device_id, region, state, advertised_at) \
             VALUES ($1, $2, $3, $5, $4) \
             ON CONFLICT (org, device_id) DO UPDATE SET region = $3, advertised_at = $4, \
             state = $5",
        )
        .bind(org_blob(device.org()))
        .bind(local_blob(device))
        .bind(region)
        .bind(now.0)
        .bind(exit_state_name(state))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("advertise an exit node"))?;
        Ok(())
    }

    pub(crate) async fn set_exit_state(
        &mut self,
        device: DeviceId,
        state: ExitState,
        by: Option<UserId>,
        at: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE exit_nodes SET state = $3, approved_by = $4, approved_at = $5 \
             WHERE org = $1 AND device_id = $2",
        )
        .bind(org_blob(device.org()))
        .bind(local_blob(device))
        .bind(exit_state_name(state))
        .bind(by.map(local_blob))
        .bind(at.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("decide an exit node"))?;
        self.record(Changed::Device(device));
        Ok(())
    }

    /// Forgets an advertisement, but not a rejection: a rejected node stays
    /// rejected however often it withdraws and advertises again.
    pub(crate) async fn delete_exit_node(&mut self, device: DeviceId) -> Result<bool, StoreError> {
        let result = sqlx::query(
            "DELETE FROM exit_nodes WHERE org = $1 AND device_id = $2 AND state <> 'rejected'",
        )
        .bind(org_blob(device.org()))
        .bind(local_blob(device))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("withdraw an exit node"))?;
        Ok(result.rows_affected() > 0)
    }

    // --- DNS ---

    pub(crate) async fn dns_profiles(&mut self, org: OrgId) -> Result<Vec<ProfileRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, block_doh, builtin FROM dns_profiles WHERE org = $1 ORDER BY name",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list DNS profiles"))?;
        let lists =
            sqlx::query("SELECT profile, url, format FROM dns_profile_lists WHERE org = $1")
                .bind(org_blob(org))
                .fetch_all(&mut *self.inner)
                .await
                .map_err(StoreError::query("list DNS profile lists"))?;
        let mut by_profile: BTreeMap<DnsProfileId, Vec<(String, BlocklistFormat)>> =
            BTreeMap::new();
        for row in &lists {
            by_profile
                .entry(row.get_id(org, "profile")?)
                .or_default()
                .push((row.get_text("url")?, format_from(&row.get_text("format")?)?));
        }
        rows.iter()
            .map(|row| {
                let id = row.get_id(org, "id")?;
                Ok(ProfileRow {
                    id,
                    name: row.get_text("name")?,
                    block_doh: row.get_flag("block_doh")?,
                    builtin: row.get_flag("builtin")?,
                    lists: by_profile.remove(&id).unwrap_or_default(),
                })
            })
            .collect()
    }

    pub(crate) async fn insert_dns_profile(
        &mut self,
        profile: &ProfileRow,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let org = profile.id.org();
        sqlx::query(
            "INSERT INTO dns_profiles (org, id, name, block_doh, builtin, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(org_blob(org))
        .bind(local_blob(profile.id))
        .bind(profile.name.as_str())
        .bind(flag(profile.block_doh))
        .bind(flag(profile.builtin))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("create a DNS profile"))?;
        for (url, format) in &profile.lists {
            sqlx::query(
                "INSERT INTO dns_profile_lists (org, profile, url, format) VALUES ($1, $2, $3, $4) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(org_blob(org))
            .bind(local_blob(profile.id))
            .bind(url.as_str())
            .bind(format_name(*format))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("add a DNS profile list"))?;
        }
        Ok(())
    }

    pub(crate) async fn group_dns_profile(
        &mut self,
        group: GroupId,
    ) -> Result<Option<DnsProfileId>, StoreError> {
        let row =
            sqlx::query("SELECT profile FROM group_dns_profile WHERE org = $1 AND group_id = $2")
                .bind(org_blob(group.org()))
                .bind(local_blob(group))
                .fetch_optional(&mut *self.inner)
                .await
                .map_err(StoreError::query("read a group's DNS profile"))?;
        row.map(|row| row.get_id(group.org(), "profile"))
            .transpose()
    }

    pub(crate) async fn set_group_dns_profile(
        &mut self,
        group: GroupId,
        profile: Option<DnsProfileId>,
    ) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM group_dns_profile WHERE org = $1 AND group_id = $2")
            .bind(org_blob(group.org()))
            .bind(local_blob(group))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("clear a group's DNS profile"))?;
        if let Some(profile) = profile {
            sqlx::query(
                "INSERT INTO group_dns_profile (org, group_id, profile) VALUES ($1, $2, $3)",
            )
            .bind(org_blob(group.org()))
            .bind(local_blob(group))
            .bind(local_blob(profile))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("set a group's DNS profile"))?;
        }
        Ok(())
    }

    /// Allowed domains of every group that has some.
    pub(crate) async fn allowed_domains(
        &mut self,
        org: OrgId,
        group: Option<GroupId>,
    ) -> Result<BTreeMap<GroupId, BTreeSet<String>>, StoreError> {
        let rows = sqlx::query(
            "SELECT group_id, domain FROM group_allowed_domains \
             WHERE org = $1 AND ($2 = 0 OR group_id = $3)",
        )
        .bind(org_blob(org))
        .bind(i64::from(group.is_some()))
        .bind(group.map_or_else(Vec::new, local_blob))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read allowed domains"))?;
        let mut domains: BTreeMap<GroupId, BTreeSet<String>> = BTreeMap::new();
        for row in &rows {
            domains
                .entry(row.get_id(org, "group_id")?)
                .or_default()
                .insert(row.get_text("domain")?);
        }
        Ok(domains)
    }

    /// Replaces a group's allowed domains; records the group for netmaps.
    pub(crate) async fn set_allowed_domains(
        &mut self,
        group: GroupId,
        domains: &BTreeSet<String>,
    ) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM group_allowed_domains WHERE org = $1 AND group_id = $2")
            .bind(org_blob(group.org()))
            .bind(local_blob(group))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("clear allowed domains"))?;
        for domain in domains {
            sqlx::query(
                "INSERT INTO group_allowed_domains (org, group_id, domain) VALUES ($1, $2, $3)",
            )
            .bind(org_blob(group.org()))
            .bind(local_blob(group))
            .bind(domain.as_str())
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("add an allowed domain"))?;
        }
        self.record(Changed::Blocklist(group));
        Ok(())
    }

    // --- Shares ---

    pub(crate) async fn shares(&mut self, org: OrgId) -> Result<Vec<ShareRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, direction, group_org, group_id, partner, partner_domain, ports, enabled, \
             created_at FROM shares WHERE org = $1 ORDER BY created_at",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list shares"))?;
        rows.iter()
            .map(|row| {
                let group_org = OrgId::from(row.get_bytes::<32>("group_org")?);
                Ok(ShareRow {
                    id: row.get_id(org, "id")?,
                    direction: match row.get_text("direction")?.as_str() {
                        "offered" => ShareDirection::Offered,
                        "received" => ShareDirection::Received,
                        other => return Err(StoreError::corrupt("share direction", other)),
                    },
                    group: row.get_id(group_org, "group_id")?,
                    partner: OrgId::from(row.get_bytes::<32>("partner")?),
                    partner_domain: row.get_text("partner_domain")?,
                    ports: decode(&row.get_blob("ports")?, org, "share ports")?,
                    enabled: row.get_flag("enabled")?,
                    created_at: row.get_time("created_at")?,
                })
            })
            .collect()
    }

    pub(crate) async fn upsert_share(&mut self, share: &ShareRow) -> Result<(), StoreError> {
        let org = share.id.org();
        sqlx::query(
            "INSERT INTO shares (org, id, direction, group_org, group_id, partner, partner_domain, \
             ports, enabled, created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) \
             ON CONFLICT (org, id) DO UPDATE SET group_org = $4, group_id = $5, partner = $6, \
             partner_domain = $7, ports = $8, enabled = $9",
        )
        .bind(org_blob(org))
        .bind(local_blob(share.id))
        .bind(match share.direction {
            ShareDirection::Offered => "offered",
            ShareDirection::Received => "received",
        })
        .bind(org_blob(share.group.org()))
        .bind(local_blob(share.group))
        .bind(org_blob(share.partner))
        .bind(share.partner_domain.as_str())
        .bind(encode(&share.ports, org, "share ports")?)
        .bind(flag(share.enabled))
        .bind(share.created_at.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("store a share"))?;
        Ok(())
    }

    pub(crate) async fn delete_share(&mut self, id: ShareId) -> Result<bool, StoreError> {
        let result = sqlx::query("DELETE FROM shares WHERE org = $1 AND id = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("delete a share"))?;
        Ok(result.rows_affected() > 0)
    }

    /// Records an admin action that is not a policy version.
    pub(crate) async fn audit(
        &mut self,
        actor: UserId,
        action: &str,
        subject: &str,
        at: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO admin_audit (org, at, actor, action, subject) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(org_blob(actor.org()))
        .bind(at.0)
        .bind(local_blob(actor))
        .bind(action)
        .bind(subject)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("record an admin action"))?;
        Ok(())
    }

    /// The latest admin actions, newest first.
    pub(crate) async fn audit_log(
        &mut self,
        org: OrgId,
        limit: usize,
    ) -> Result<Vec<(Timestamp, UserId, String, String)>, StoreError> {
        let rows = sqlx::query(
            "SELECT at, actor, action, subject FROM admin_audit WHERE org = $1 \
             ORDER BY at DESC LIMIT $2",
        )
        .bind(org_blob(org))
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read the admin audit log"))?;
        rows.iter()
            .map(|row| {
                Ok((
                    row.get_time("at")?,
                    row.get_id(org, "actor")?,
                    row.get_text("action")?,
                    row.get_text("subject")?,
                ))
            })
            .collect()
    }

    /// Admitted devices of those of `users` who are not suspended (live and
    /// not waiting for approval).
    pub(crate) async fn live_devices_of(
        &mut self,
        org: OrgId,
        users: &BTreeSet<UserId>,
    ) -> Result<Vec<DeviceId>, StoreError> {
        let mut devices = Vec::new();
        for &user in users {
            let rows = sqlx::query(
                "SELECT id FROM devices \
                 WHERE org = $1 AND owner = $2 AND revoked_at IS NULL AND pending = 0 \
                 AND NOT EXISTS (SELECT 1 FROM users \
                 WHERE users.org = $1 AND users.id = $2 AND suspended_at IS NOT NULL)",
            )
            .bind(org_blob(org))
            .bind(local_blob(user))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list a user's live devices"))?;
            for row in &rows {
                devices.push(row.get_id(org, "id")?);
            }
        }
        Ok(devices)
    }
}
