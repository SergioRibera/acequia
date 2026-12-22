//! API tokens, their activity and idempotency keys. Only the verifier of a
//! token's secret is stored.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use acequia_core::control::admin::{Role, Scope, TokenLifetime};
use acequia_core::{ChangeRequestId, InviteId, IpNetwork, OrgId, TokenId, TokenVerifier, UserId};
use sqlx::any::AnyRow;

use super::admin::{opt_id, role_from};
use super::{RowExt as _, StoreError, Tx, local_blob, org_blob};
use crate::model::Timestamp;

/// A stored API token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TokenRow {
    pub(crate) id: TokenId,
    pub(crate) name: String,
    pub(crate) role: Role,
    pub(crate) scopes: BTreeSet<Scope>,
    pub(crate) ip_allow: Vec<IpNetwork>,
    pub(crate) lifetime: TokenLifetime,
    pub(crate) created_by: UserId,
    pub(crate) created_at: Timestamp,
    pub(crate) request: Option<ChangeRequestId>,
    pub(crate) approved_by: Option<UserId>,
    pub(crate) approved_at: Option<Timestamp>,
    pub(crate) claim_deadline: Timestamp,
    /// Set when claimed.
    pub(crate) verifier: Option<TokenVerifier>,
    /// Set when claimed.
    pub(crate) claimed_at: Option<Timestamp>,
    /// Set when claimed, unless it never expires.
    pub(crate) expires_at: Option<Timestamp>,
    pub(crate) revoked_by: Option<UserId>,
    pub(crate) revoked_at: Option<Timestamp>,
    pub(crate) reason: String,
    pub(crate) last_used_at: Option<Timestamp>,
    pub(crate) last_used_from: Option<IpAddr>,
}

/// One call made with a token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ActivityRow {
    pub(crate) token: TokenId,
    pub(crate) at: Timestamp,
    pub(crate) method: String,
    pub(crate) route: String,
    pub(crate) status: u16,
    pub(crate) error_code: Option<String>,
    pub(crate) object: Option<String>,
    pub(crate) client: IpAddr,
    pub(crate) request_id: String,
}

/// What a stored idempotency key says about a write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum KeyUse {
    /// First use: the caller runs the write and records its outcome.
    Fresh,
    /// Used before with the same route and body; what it created, if the
    /// first call finished.
    Replay {
        /// The object the first call created.
        object: Option<String>,
    },
    /// Used before with another route or body.
    Mismatch,
}

const TOKEN_COLUMNS: &str = "id, name, role, scopes, ip_allow, lifetime_days, created_by, \
    created_at, request, approved_by, approved_at, claim_deadline, verifier, claimed_at, \
    expires_at, \
    revoked_by, revoked_at, reason, last_used_at, last_used_from";

impl Tx {
    pub(crate) async fn insert_token(&mut self, row: &TokenRow) -> Result<(), StoreError> {
        let org = row.id.org();
        sqlx::query(
            "INSERT INTO api_tokens (org, id, name, role, scopes, ip_allow, lifetime_days, \
             created_by, created_at, request, approved_by, approved_at, claim_deadline) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)",
        )
        .bind(org_blob(org))
        .bind(local_blob(row.id))
        .bind(row.name.as_str())
        .bind(row.role.as_str())
        .bind(join(row.scopes.iter()))
        .bind(join(row.ip_allow.iter()))
        .bind(i64::from(row.lifetime.days().unwrap_or(0)))
        .bind(local_blob(row.created_by))
        .bind(row.created_at.0)
        .bind(row.request.map(local_blob))
        .bind(row.approved_by.map(local_blob))
        .bind(row.approved_at.map(|at| at.0))
        .bind(row.claim_deadline.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("create an API token"))?;
        Ok(())
    }

    pub(crate) async fn token(&mut self, id: TokenId) -> Result<Option<TokenRow>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {TOKEN_COLUMNS} FROM api_tokens WHERE org = $1 AND id = $2"
        )))
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read an API token"))?;
        row.map(|row| token_from_row(id.org(), &row)).transpose()
    }

    pub(crate) async fn token_by_name(
        &mut self,
        org: OrgId,
        name: &str,
    ) -> Result<Option<TokenRow>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {TOKEN_COLUMNS} FROM api_tokens WHERE org = $1 AND name = $2"
        )))
        .bind(org_blob(org))
        .bind(name)
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read an API token by name"))?;
        row.map(|row| token_from_row(org, &row)).transpose()
    }

    /// Every token, newest first.
    pub(crate) async fn tokens(&mut self, org: OrgId) -> Result<Vec<TokenRow>, StoreError> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {TOKEN_COLUMNS} FROM api_tokens WHERE org = $1 ORDER BY created_at DESC, id"
        )))
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list API tokens"))?;
        rows.iter().map(|row| token_from_row(org, row)).collect()
    }

    /// Tokens neither revoked nor expired at `now` (unclaimed ones
    /// included).
    pub(crate) async fn live_tokens(
        &mut self,
        org: OrgId,
        now: Timestamp,
    ) -> Result<u32, StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM api_tokens WHERE org = $1 AND revoked_at IS NULL \
             AND (expires_at IS NULL OR expires_at > $2)",
        )
        .bind(org_blob(org))
        .bind(now.0)
        .fetch_one(&mut *self.inner)
        .await
        .map_err(StoreError::query("count live API tokens"))?;
        super::count(row.get_int("n")?, "live API tokens")
    }

    /// Stores `verifier` and the expiry (`None`: never) of an unclaimed,
    /// unrevoked token whose claim deadline is after `now`; `false`
    /// otherwise.
    pub(crate) async fn claim_token(
        &mut self,
        id: TokenId,
        verifier: &TokenVerifier,
        expires_at: Option<Timestamp>,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE api_tokens SET verifier = $3, expires_at = $4, claimed_at = $5 \
             WHERE org = $1 AND id = $2 AND verifier IS NULL AND revoked_at IS NULL \
             AND claim_deadline > $5",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(verifier.as_bytes().as_slice())
        .bind(expires_at.map(|at| at.0))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("claim an API token"))?;
        Ok(done.rows_affected() == 1)
    }

    /// Revokes a token not revoked yet; `false` when it already was.
    pub(crate) async fn revoke_token(
        &mut self,
        id: TokenId,
        by: Option<UserId>,
        reason: &str,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE api_tokens SET revoked_at = $3, revoked_by = $4, reason = $5 \
             WHERE org = $1 AND id = $2 AND revoked_at IS NULL",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(now.0)
        .bind(by.map(local_blob))
        .bind(reason)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("revoke an API token"))?;
        Ok(done.rows_affected() == 1)
    }

    /// Revokes the tokens nobody claimed before their deadline.
    pub(crate) async fn revoke_unclaimed(
        &mut self,
        org: OrgId,
        now: Timestamp,
    ) -> Result<u64, StoreError> {
        let done = sqlx::query(
            "UPDATE api_tokens SET revoked_at = claim_deadline, reason = 'not claimed in time' \
             WHERE org = $1 AND verifier IS NULL AND revoked_at IS NULL AND claim_deadline <= $2",
        )
        .bind(org_blob(org))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("revoke unclaimed API tokens"))?;
        Ok(done.rows_affected())
    }

    /// Deletes tokens revoked or expired before `before`, which frees
    /// their names.
    pub(crate) async fn purge_tokens(
        &mut self,
        org: OrgId,
        before: Timestamp,
    ) -> Result<u64, StoreError> {
        let done = sqlx::query(
            "DELETE FROM api_tokens WHERE org = $1 \
             AND (revoked_at < $2 OR (revoked_at IS NULL AND expires_at < $2))",
        )
        .bind(org_blob(org))
        .bind(before.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("delete old API tokens"))?;
        Ok(done.rows_affected())
    }

    /// Records the latest use of a token, at most once per `interval`
    /// seconds.
    pub(crate) async fn touch_token(
        &mut self,
        id: TokenId,
        now: Timestamp,
        from: IpAddr,
        interval: i64,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE api_tokens SET last_used_at = $3, last_used_from = $4 \
             WHERE org = $1 AND id = $2 AND (last_used_at IS NULL OR last_used_at <= $5)",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(now.0)
        .bind(from.to_string())
        .bind(now.0.saturating_sub(interval))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("record an API token's use"))?;
        Ok(())
    }

    // --- Activity ---

    pub(crate) async fn insert_activity(&mut self, row: &ActivityRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO api_token_activity \
             (org, token, at, method, route, status, error_code, object, client, request_id) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
        )
        .bind(org_blob(row.token.org()))
        .bind(local_blob(row.token))
        .bind(row.at.0)
        .bind(row.method.as_str())
        .bind(row.route.as_str())
        .bind(i64::from(row.status))
        .bind(row.error_code.as_deref())
        .bind(row.object.as_deref())
        .bind(row.client.to_string())
        .bind(row.request_id.as_str())
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("record an API call"))?;
        Ok(())
    }

    /// Calls before `before`, newest first: of one token, or of every
    /// token when `token` is `None`.
    pub(crate) async fn activity(
        &mut self,
        org: OrgId,
        token: Option<TokenId>,
        before: Option<Timestamp>,
        limit: usize,
    ) -> Result<Vec<ActivityRow>, StoreError> {
        let filter = if token.is_some() {
            "AND token = $4"
        } else {
            ""
        };
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT token, at, method, route, status, error_code, object, client, request_id \
             FROM api_token_activity WHERE org = $1 AND at < $2 {filter} \
             ORDER BY at DESC, request_id DESC LIMIT $3"
        )))
        .bind(org_blob(org))
        .bind(before.map_or(i64::MAX, |at| at.0))
        .bind(i64::try_from(limit).unwrap_or(i64::MAX));
        let rows = match token {
            Some(token) => rows.bind(local_blob(token)),
            None => rows,
        };
        let rows = rows
            .bind(i64::try_from(limit).unwrap_or(i64::MAX))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("read API calls"))?;
        rows.iter()
            .map(|row| {
                let status = row.get_int("status")?;
                let client = row.get_text("client")?;
                Ok(ActivityRow {
                    token: row.get_id(org, "token")?,
                    at: row.get_time("at")?,
                    method: row.get_text("method")?,
                    route: row.get_text("route")?,
                    status: u16::try_from(status)
                        .map_err(|_| StoreError::corrupt("API call status", status))?,
                    error_code: row.get_opt_text("error_code")?,
                    object: row.get_opt_text("object")?,
                    client: client
                        .parse()
                        .map_err(|_| StoreError::corrupt("API call client", client))?,
                    request_id: row.get_text("request_id")?,
                })
            })
            .collect()
    }

    pub(crate) async fn prune_activity(
        &mut self,
        org: OrgId,
        before: Timestamp,
    ) -> Result<u64, StoreError> {
        let done = sqlx::query("DELETE FROM api_token_activity WHERE org = $1 AND at < $2")
            .bind(org_blob(org))
            .bind(before.0)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("prune API calls"))?;
        Ok(done.rows_affected())
    }

    // --- Idempotency keys ---

    /// Takes `key` for a write of `token` on `route` with `body` (both
    /// hashed by the caller), or says how it was used before. Keys older
    /// than `fresh_after` count as unused.
    pub(crate) async fn take_key(
        &mut self,
        token: TokenId,
        key: &[u8; 32],
        route: &str,
        body: &[u8; 32],
        now: Timestamp,
        fresh_after: Timestamp,
    ) -> Result<KeyUse, StoreError> {
        let org = token.org();
        let existing = sqlx::query(
            "SELECT route, body, object, created_at FROM api_idempotency \
             WHERE org = $1 AND token = $2 AND key = $3",
        )
        .bind(org_blob(org))
        .bind(local_blob(token))
        .bind(key.as_slice())
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read an idempotency key"))?;
        if let Some(row) = existing {
            if row.get_time("created_at")? > fresh_after {
                return Ok(
                    if row.get_text("route")? == route && row.get_blob("body")? == body {
                        KeyUse::Replay {
                            object: row.get_opt_text("object")?,
                        }
                    } else {
                        KeyUse::Mismatch
                    },
                );
            }
            self.release_key(token, key).await?;
        }
        sqlx::query(
            "INSERT INTO api_idempotency (org, token, key, route, body, created_at) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(org_blob(org))
        .bind(local_blob(token))
        .bind(key.as_slice())
        .bind(route)
        .bind(body.as_slice())
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("take an idempotency key"))?;
        Ok(KeyUse::Fresh)
    }

    /// Records what the write holding `key` created.
    pub(crate) async fn finish_key(
        &mut self,
        token: TokenId,
        key: &[u8; 32],
        status: u16,
        object: Option<&str>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE api_idempotency SET status = $4, object = $5 \
             WHERE org = $1 AND token = $2 AND key = $3",
        )
        .bind(org_blob(token.org()))
        .bind(local_blob(token))
        .bind(key.as_slice())
        .bind(i64::from(status))
        .bind(object)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("finish an idempotency key"))?;
        Ok(())
    }

    /// Frees `key`: the write holding it failed and may be sent again.
    pub(crate) async fn release_key(
        &mut self,
        token: TokenId,
        key: &[u8; 32],
    ) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM api_idempotency WHERE org = $1 AND token = $2 AND key = $3")
            .bind(org_blob(token.org()))
            .bind(local_blob(token))
            .bind(key.as_slice())
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("free an idempotency key"))?;
        Ok(())
    }

    pub(crate) async fn prune_keys(
        &mut self,
        org: OrgId,
        before: Timestamp,
    ) -> Result<u64, StoreError> {
        let done = sqlx::query("DELETE FROM api_idempotency WHERE org = $1 AND created_at < $2")
            .bind(org_blob(org))
            .bind(before.0)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("prune idempotency keys"))?;
        Ok(done.rows_affected())
    }

    // --- Where invitations and placeholders came from ---

    /// Marks an invite as made with `token`, with its system's reference.
    pub(crate) async fn set_invite_origin(
        &mut self,
        invite: InviteId,
        token: Option<TokenId>,
        external_ref: Option<&str>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE invites SET created_by_token = $3, external_ref = $4 \
             WHERE org = $1 AND id = $2",
        )
        .bind(org_blob(invite.org()))
        .bind(local_blob(invite))
        .bind(token.map(local_blob))
        .bind(external_ref)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("record where an invite came from"))?;
        Ok(())
    }

    /// The token (by name) and reference of every invite that has either.
    pub(crate) async fn invite_origins(
        &mut self,
        org: OrgId,
    ) -> Result<BTreeMap<InviteId, Origin>, StoreError> {
        let rows = sqlx::query(
            "SELECT i.id, t.name AS token_name, i.created_by_token, i.external_ref \
             FROM invites i LEFT JOIN api_tokens t ON t.org = i.org AND t.id = i.created_by_token \
             WHERE i.org = $1 AND (i.created_by_token IS NOT NULL OR i.external_ref IS NOT NULL)",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read where invites came from"))?;
        rows.iter()
            .map(|row| {
                Ok((
                    row.get_id(org, "id")?,
                    Origin::from_row(org, row, "external_ref")?,
                ))
            })
            .collect()
    }

    /// The token an invite was made with, if any.
    pub(crate) async fn invite_token(
        &mut self,
        invite: InviteId,
    ) -> Result<Option<TokenId>, StoreError> {
        let row = sqlx::query("SELECT created_by_token FROM invites WHERE org = $1 AND id = $2")
            .bind(org_blob(invite.org()))
            .bind(local_blob(invite))
            .fetch_optional(&mut *self.inner)
            .await
            .map_err(StoreError::query("read an invite's token"))?;
        row.map(|row| opt_id(&row, invite.org(), "created_by_token"))
            .transpose()
            .map(Option::flatten)
    }

    /// Marks a placeholder as made with `token` and sets its contact
    /// address.
    pub(crate) async fn set_user_origin(
        &mut self,
        user: UserId,
        token: Option<TokenId>,
        contact_email: Option<&str>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE users SET created_by_token = COALESCE($3, created_by_token), \
             contact_email = COALESCE($4, contact_email) WHERE org = $1 AND id = $2",
        )
        .bind(org_blob(user.org()))
        .bind(local_blob(user))
        .bind(token.map(local_blob))
        .bind(contact_email)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("record where a user came from"))?;
        Ok(())
    }

    /// The contact address the organization holds for `user`, if any.
    pub(crate) async fn contact_email(
        &mut self,
        user: UserId,
    ) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT contact_email FROM users WHERE org = $1 AND id = $2")
            .bind(org_blob(user.org()))
            .bind(local_blob(user))
            .fetch_optional(&mut *self.inner)
            .await
            .map_err(StoreError::query("read a user's contact address"))?;
        match row {
            Some(row) => row.get_opt_text("contact_email"),
            None => Ok(None),
        }
    }

    /// The token (by name) and contact address of every user that has
    /// either.
    pub(crate) async fn user_origins(
        &mut self,
        org: OrgId,
    ) -> Result<BTreeMap<UserId, Origin>, StoreError> {
        let rows = sqlx::query(
            "SELECT u.id, t.name AS token_name, u.created_by_token, u.contact_email \
             FROM users u LEFT JOIN api_tokens t ON t.org = u.org AND t.id = u.created_by_token \
             WHERE u.org = $1 AND (u.created_by_token IS NOT NULL OR u.contact_email IS NOT NULL)",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read where users came from"))?;
        rows.iter()
            .map(|row| {
                Ok((
                    row.get_id(org, "id")?,
                    Origin::from_row(org, row, "contact_email")?,
                ))
            })
            .collect()
    }

    /// Records a non-versioned admin action made with `token` on behalf of
    /// `actor`.
    pub(crate) async fn audit_token(
        &mut self,
        actor: UserId,
        token: Option<TokenId>,
        action: &str,
        subject: &str,
        at: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO admin_audit (org, at, actor, action, subject, token) \
             VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(org_blob(actor.org()))
        .bind(at.0)
        .bind(local_blob(actor))
        .bind(action)
        .bind(subject)
        .bind(token.map(local_blob))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("record an admin action"))?;
        Ok(())
    }

    /// Admin actions before `before`, newest first, with the token each
    /// was made with.
    pub(crate) async fn audit_page(
        &mut self,
        org: OrgId,
        before: Option<Timestamp>,
        limit: usize,
    ) -> Result<Vec<AuditRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT at, actor, action, subject, token FROM admin_audit \
             WHERE org = $1 AND at < $2 ORDER BY at DESC LIMIT $3",
        )
        .bind(org_blob(org))
        .bind(before.map_or(i64::MAX, |at| at.0))
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read the admin audit log"))?;
        rows.iter()
            .map(|row| {
                Ok(AuditRow {
                    at: row.get_time("at")?,
                    actor: row.get_id(org, "actor")?,
                    action: row.get_text("action")?,
                    subject: row.get_text("subject")?,
                    token: opt_id(row, org, "token")?,
                })
            })
            .collect()
    }
}

/// One entry of the admin audit log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditRow {
    /// When.
    pub at: Timestamp,
    /// Who, or on whose behalf a token acted.
    pub actor: UserId,
    /// What (`invite.create`).
    pub action: String,
    /// On what.
    pub subject: String,
    /// The token it was made with.
    pub token: Option<TokenId>,
}

/// Where an invitation or a placeholder came from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Origin {
    /// The token that made it and its name (`None` once the token was
    /// deleted after its retention).
    pub(crate) token: Option<(TokenId, Option<String>)>,
    /// The invite's external reference, or the user's contact address.
    pub(crate) note: Option<String>,
}

impl Origin {
    fn from_row(org: OrgId, row: &AnyRow, note: &'static str) -> Result<Self, StoreError> {
        let token: Option<TokenId> = opt_id(row, org, "created_by_token")?;
        Ok(Self {
            token: token
                .map(|id| Ok::<_, StoreError>((id, row.get_opt_text("token_name")?)))
                .transpose()?,
            note: row.get_opt_text(note)?,
        })
    }
}

fn join<T: std::fmt::Display>(items: impl Iterator<Item = T>) -> String {
    items
        .map(|item| item.to_string())
        .collect::<Vec<_>>()
        .join(" ")
}

fn token_from_row(org: OrgId, row: &AnyRow) -> Result<TokenRow, StoreError> {
    let scopes = row
        .get_text("scopes")?
        .split_whitespace()
        .map(|scope| {
            scope
                .parse()
                .map_err(|_| StoreError::corrupt("token scope", scope))
        })
        .collect::<Result<_, _>>()?;
    let ip_allow = row
        .get_text("ip_allow")?
        .split_whitespace()
        .map(|net| {
            net.parse()
                .map_err(|_| StoreError::corrupt("token network", net))
        })
        .collect::<Result<_, _>>()?;
    let days = row.get_int("lifetime_days")?;
    let lifetime = u32::try_from(days)
        .ok()
        .and_then(TokenLifetime::from_days)
        .ok_or_else(|| StoreError::corrupt("token lifetime", days))?;
    let verifier = row
        .get_opt_blob("verifier")?
        .map(|blob| {
            <[u8; 32]>::try_from(blob.as_slice())
                .map(TokenVerifier::from)
                .map_err(|_| StoreError::corrupt("token verifier", format!("{} bytes", blob.len())))
        })
        .transpose()?;
    let last_used_from = row
        .get_opt_text("last_used_from")?
        .map(|addr| {
            addr.parse()
                .map_err(|_| StoreError::corrupt("token last client", addr))
        })
        .transpose()?;
    Ok(TokenRow {
        id: row.get_id(org, "id")?,
        name: row.get_text("name")?,
        role: role_from(&row.get_text("role")?)?,
        scopes,
        ip_allow,
        lifetime,
        created_by: row.get_id(org, "created_by")?,
        created_at: row.get_time("created_at")?,
        request: opt_id(row, org, "request")?,
        approved_by: opt_id(row, org, "approved_by")?,
        approved_at: row.get_opt_time("approved_at")?,
        claim_deadline: row.get_time("claim_deadline")?,
        verifier,
        claimed_at: row.get_opt_time("claimed_at")?,
        expires_at: row.get_opt_time("expires_at")?,
        revoked_by: opt_id(row, org, "revoked_by")?,
        revoked_at: row.get_opt_time("revoked_at")?,
        reason: row.get_text("reason")?,
        last_used_at: row.get_opt_time("last_used_at")?,
        last_used_from,
    })
}
