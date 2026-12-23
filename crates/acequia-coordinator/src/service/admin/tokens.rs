//! API tokens: created through [`Change::TokenCreate`] (applied at once by
//! a sole owner, approved by another owner otherwise), claimed once by
//! their author, revoked at once, and authenticated for every HTTP call.
//!
//! A token acts as its role on behalf of the owner who created it: its
//! [`Caller`] carries the creator as `user` and only the token's role, so
//! every call goes through the same permission and reach checks as a
//! session's, and what it changes names the token next to its creator.

use std::collections::BTreeSet;
use std::net::IpAddr;

use acequia_core::control::admin::{
    AdminError, AdminReply, Change, DelegableRole, Field, NOTE_MAX, PAGE_MAX, Role, Scope,
    Submitted, TOKEN_NAME_MAX, TOKEN_NETWORKS_MAX, TOKEN_SCOPES_MAX, TokenActivityView,
    TokenCreated, TokenLifetime, TokenSpec, TokenState, TokenView,
};
use acequia_core::{ApiToken, DeviceId, TokenId};

use super::changes::{Effect, Prepared};
use super::{Caller, Dispatch, Via, bounded, invalid};
use crate::Coordinator;
use crate::error::Error;
use crate::model::{Clock, Timestamp};
use crate::store::{ActivityRow, KeyUse, TokenRow, Tx, VersionMeta};

/// Tokens waiting to be claimed or usable, per organization.
pub const MAX_LIVE_TOKENS: u32 = 50;
/// Time an approved token's author has to claim it.
pub const CLAIM_WINDOW_SECS: i64 = 24 * 3_600;
/// Time revoked and expired tokens stay listed (and recognised).
pub const TOKEN_RETENTION_SECS: i64 = 90 * 86_400;
/// Time a call stays in a token's activity.
pub const ACTIVITY_RETENTION_SECS: i64 = 90 * 86_400;
/// Time an idempotency key is honoured.
pub const KEY_RETENTION_SECS: i64 = 24 * 3_600;
/// `token.expiring` goes out this long before a token expires.
const EXPIRING_NOTICE_SECS: i64 = 7 * 86_400;
/// Least time between two writes of a token's last use.
const TOUCH_INTERVAL_SECS: i64 = 60;

/// Why a presented token is refused. Tokens the coordinator recognises
/// carry their id, so the call still lands in their activity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenRefusal {
    /// Not a token of this organization, or a wrong secret.
    Invalid,
    /// Past its expiry.
    Expired(TokenId),
    /// Revoked.
    Revoked(TokenId),
    /// Its creator is suspended; it works again once they are not.
    CreatorSuspended(TokenId),
    /// Called from a client address outside its allowlist.
    IpNotAllowed(TokenId),
}

/// An authenticated token: who it acts as and what it may do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApiCaller {
    /// The caller every admin call is made as.
    pub caller: Caller,
    /// The token.
    pub token: TokenView,
}

impl ApiCaller {
    /// The token's id.
    #[must_use]
    pub const fn id(&self) -> TokenId {
        self.token.id
    }

    /// Whether the token holds `scope`.
    #[must_use]
    pub fn may(&self, scope: Scope) -> bool {
        self.token.scopes.contains(&scope)
    }
}

/// `[a-z0-9-]`, 1 to [`TOKEN_NAME_MAX`] characters.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= TOKEN_NAME_MAX
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Checks what a token spec asks for: a name, a role a token may hold,
/// scopes within it, and a bounded allowlist.
fn check_spec(spec: &TokenSpec) -> Result<(), AdminError> {
    if !valid_name(&spec.name) {
        return Err(invalid(
            Field::Name,
            &format!("1 to {TOKEN_NAME_MAX} lowercase letters, digits and dashes"),
        ));
    }
    if spec.role == Role::Owner {
        return Err(invalid(Field::Request, "a token is never an owner"));
    }
    if spec.scopes.is_empty() || spec.scopes.len() > TOKEN_SCOPES_MAX {
        return Err(invalid(
            Field::Request,
            &format!("a token holds 1 to {TOKEN_SCOPES_MAX} scopes"),
        ));
    }
    if let Some(scope) = spec.scopes.iter().find(|scope| !scope.within(spec.role)) {
        return Err(invalid(
            Field::Request,
            &format!("{scope} is outside the {} role", spec.role),
        ));
    }
    if spec.ip_allow.len() > TOKEN_NETWORKS_MAX {
        return Err(invalid(
            Field::Request,
            &format!("at most {TOKEN_NETWORKS_MAX} networks"),
        ));
    }
    if spec.lifetime == TokenLifetime::Never && !spec.acknowledge_no_expiry {
        return Err(invalid(
            Field::Request,
            "a token that never expires needs acknowledge_no_expiry",
        ));
    }
    Ok(())
}

/// Where a stored token stands at `now`.
fn state(row: &TokenRow, now: Timestamp) -> TokenState {
    if row.revoked_at.is_some() {
        return TokenState::Revoked;
    }
    if row.claimed_at.is_none() {
        return if row.claim_deadline <= now {
            TokenState::Revoked
        } else {
            TokenState::Unclaimed
        };
    }
    match row.expires_at {
        Some(expires_at) if expires_at <= now => TokenState::Expired,
        Some(_) | None => TokenState::Active,
    }
}

fn view(row: &TokenRow, now: Timestamp) -> TokenView {
    TokenView {
        id: row.id,
        name: row.name.clone(),
        role: row.role,
        scopes: row.scopes.iter().copied().collect(),
        ip_allow: row.ip_allow.clone(),
        lifetime: row.lifetime,
        created_by: row.created_by,
        created_at: row.created_at.0,
        request: row.request,
        approved_by: row.approved_by,
        claim_deadline: row.claim_deadline.0,
        claimed_at: row.claimed_at.map(|at| at.0),
        expires_at: row.expires_at.map(|at| at.0),
        state: state(row, now),
        revoked_by: row.revoked_by,
        revoked_at: row.revoked_at.map(|at| at.0),
        reason: row.reason.clone(),
        last_used_at: row.last_used_at.map(|at| at.0),
        last_used_from: row.last_used_from,
    }
}

fn activity_view(row: ActivityRow) -> TokenActivityView {
    TokenActivityView {
        at: row.at.0,
        method: row.method,
        route: row.route,
        status: row.status,
        error_code: row.error_code,
        object: row.object,
        from: row.client,
        request_id: row.request_id,
    }
}

impl<C: Clock> Coordinator<C> {
    /// Whether owners let people admins create tokens of their own role.
    async fn people_admins_create_tokens(&self) -> Result<bool, AdminError> {
        let mut tx = self.store.read().await?;
        let settings = tx.settings(self.org).await?;
        tx.commit().await?;
        Ok(settings.people_admins_create_tokens)
    }

    /// The roles `caller` may give a token: every role but owner for
    /// owners, their own role for people admins when owners allow it,
    /// none for anyone else. Tokens never manage tokens.
    pub(super) async fn delegable_roles(&self, caller: &Caller) -> Result<Vec<Role>, AdminError> {
        caller.require_session()?;
        if caller.holds(Role::Owner) {
            return Ok(vec![Role::PeopleAdmin, Role::NetworkAdmin, Role::Auditor]);
        }
        if caller.holds(Role::PeopleAdmin) && self.people_admins_create_tokens().await? {
            return Ok(vec![Role::PeopleAdmin]);
        }
        Ok(Vec::new())
    }

    /// Refuses callers who may not create tokens.
    async fn require_token_creator(&self, caller: &Caller) -> Result<(), AdminError> {
        if self.delegable_roles(caller).await?.is_empty() {
            Err(AdminError::Forbidden)
        } else {
            Ok(())
        }
    }

    /// Owners, auditors and network admins see tokens (network admins
    /// read only), and people admins when they may create them; tokens
    /// never do.
    async fn require_token_reader(&self, caller: &Caller) -> Result<(), AdminError> {
        caller.require_session()?;
        if caller.holds(Role::Owner)
            || caller.holds(Role::Auditor)
            || caller.holds(Role::NetworkAdmin)
        {
            return Ok(());
        }
        self.require_token_creator(caller).await
    }

    /// Prepares a token creation inside `tx`: checks the spec, that the
    /// name is free and that the organization has room for another token.
    pub(super) async fn prepare_token(
        &self,
        tx: &mut Tx,
        spec: TokenSpec,
        version: u64,
    ) -> Result<Prepared, AdminError> {
        check_spec(&spec)?;
        if tx.token_by_name(self.org, &spec.name).await?.is_some() {
            return Err(AdminError::NameTaken);
        }
        if tx.live_tokens(self.org, self.now()).await? >= MAX_LIVE_TOKENS {
            return Err(invalid(
                Field::Request,
                &format!("at most {MAX_LIVE_TOKENS} tokens waiting or active"),
            ));
        }
        let summary = format!(
            "Created the API token {} ({}, {} scope{}, {}).",
            spec.name,
            spec.role,
            spec.scopes.len(),
            if spec.scopes.len() == 1 { "" } else { "s" },
            spec.lifetime
                .days()
                .map_or_else(|| "never expires".to_owned(), |days| format!("{days} days"))
        );
        Ok(Prepared::new(
            Change::TokenCreate(spec.clone()),
            format!("token:{}", spec.name),
            summary,
            Effect::Token(Box::new(spec)),
            version,
        ))
    }

    /// Writes an applied token creation inside `tx`: the token waits,
    /// unclaimed, for its author.
    pub(super) async fn insert_token(
        &self,
        tx: &mut Tx,
        spec: &TokenSpec,
        meta: &VersionMeta,
        now: Timestamp,
    ) -> Result<(), AdminError> {
        // The operator applies changes without an author; tokens always
        // name the owner they act for.
        let created_by = meta.author.ok_or(AdminError::Forbidden)?;
        let row = TokenRow {
            id: TokenId::random(self.org).map_err(Error::Randomness)?,
            name: spec.name.clone(),
            role: spec.role,
            scopes: spec.scopes.clone(),
            ip_allow: spec.ip_allow.clone(),
            lifetime: spec.lifetime,
            created_by,
            created_at: now,
            request: meta.request,
            approved_by: meta.approver,
            approved_at: meta.approver.map(|_| now),
            claim_deadline: Timestamp(now.0.saturating_add(CLAIM_WINDOW_SECS)),
            verifier: None,
            claimed_at: None,
            expires_at: None,
            revoked_by: None,
            revoked_at: None,
            reason: String::new(),
            last_used_at: None,
            last_used_from: None,
        };
        match tx.insert_token(&row).await {
            Ok(()) => Ok(()),
            Err(error) if error.is_unique_violation() => Err(AdminError::NameTaken),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) async fn token_views(
        &self,
        caller: &Caller,
        filter: Option<TokenState>,
        cursor: Option<TokenId>,
    ) -> Result<AdminReply, AdminError> {
        self.require_token_reader(caller).await?;
        let mut tx = self.store.read().await?;
        let rows = tx.tokens(self.org).await?;
        tx.commit().await?;
        let now = self.now();
        let skip = cursor
            .and_then(|cursor| rows.iter().position(|row| row.id == cursor))
            .map_or(0, |at| at + 1);
        Ok(AdminReply::Tokens(
            rows.iter()
                .skip(skip)
                .map(|row| view(row, now))
                .filter(|view| filter.is_none_or(|state| view.state == state))
                .take(PAGE_MAX)
                .collect(),
        ))
    }

    async fn load_token(&self, id: TokenId) -> Result<TokenRow, AdminError> {
        if id.org() != self.org {
            return Err(AdminError::NotFound);
        }
        let mut tx = self.store.read().await?;
        let row = tx.token(id).await?;
        tx.commit().await?;
        row.ok_or(AdminError::NotFound)
    }

    pub(super) async fn token_detail(
        &self,
        caller: &Caller,
        id: TokenId,
    ) -> Result<AdminReply, AdminError> {
        self.require_token_reader(caller).await?;
        let row = self.load_token(id).await?;
        Ok(AdminReply::Token(Box::new(view(&row, self.now()))))
    }

    pub(super) async fn token_activity(
        &self,
        caller: &Caller,
        id: TokenId,
        before: Option<i64>,
    ) -> Result<AdminReply, AdminError> {
        self.require_token_reader(caller).await?;
        self.load_token(id).await?;
        let mut tx = self.store.read().await?;
        let rows = tx
            .activity(self.org, Some(id), before.map(Timestamp), PAGE_MAX)
            .await?;
        tx.commit().await?;
        Ok(AdminReply::TokenActivity(
            rows.into_iter().map(activity_view).collect(),
        ))
    }

    pub(super) async fn token_delegable(&self, caller: &Caller) -> Result<AdminReply, AdminError> {
        self.require_token_creator(caller).await?;
        Ok(AdminReply::TokenDelegable(
            self.delegable_roles(caller)
                .await?
                .into_iter()
                .map(|role| DelegableRole {
                    role,
                    scopes: Scope::of_role(role),
                })
                .collect(),
        ))
    }

    /// Submits a token creation and, when it applied at once, claims it
    /// for the caller: the secret is returned this once.
    pub(super) async fn create_token(
        &self,
        caller: &Caller,
        spec: TokenSpec,
        note: &str,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
        notices: &mut Vec<Dispatch>,
    ) -> Result<AdminReply, AdminError> {
        self.require_token_creator(caller).await?;
        let name = spec.name.clone();
        let mut tx = self.store.read().await?;
        let base = tx
            .policy(self.org)
            .await?
            .map_or(0, |policy| policy.version);
        tx.commit().await?;
        let submitted = self
            .submit(
                caller,
                Change::TokenCreate(spec),
                base,
                note,
                online,
                notices,
            )
            .await?;
        match submitted {
            AdminReply::Submitted(Submitted::Requested { id, .. }) => {
                Ok(AdminReply::TokenCreated(TokenCreated::Requested { id }))
            }
            AdminReply::Submitted(Submitted::Applied { .. }) => {
                let mut tx = self.store.read().await?;
                let row = tx.token_by_name(self.org, &name).await?;
                tx.commit().await?;
                let row = row.ok_or(AdminError::Internal)?;
                let (token, secret) = self.claim(caller.user, row.id).await?;
                Ok(AdminReply::TokenCreated(TokenCreated::Active {
                    token: Box::new(token),
                    secret,
                }))
            }
            other => {
                tracing::error!(?other, "a token creation answered something else");
                Err(AdminError::Internal)
            }
        }
    }

    pub(super) async fn claim_token(
        &self,
        caller: &Caller,
        id: TokenId,
    ) -> Result<AdminReply, AdminError> {
        self.require_token_creator(caller).await?;
        let (token, secret) = self.claim(caller.user, id).await?;
        Ok(AdminReply::TokenClaimed {
            token: Box::new(token),
            secret,
        })
    }

    /// Generates a token's secret for its author, once, before its claim
    /// deadline.
    async fn claim(
        &self,
        author: acequia_core::UserId,
        id: TokenId,
    ) -> Result<(TokenView, ApiToken), AdminError> {
        let row = self.load_token(id).await?;
        // Only the author learns the secret; to anyone else the token is
        // not there to claim.
        if row.created_by != author {
            return Err(AdminError::NotFound);
        }
        let now = self.now();
        let secret = ApiToken::generate(id.local()).map_err(Error::Randomness)?;
        let expires_at = row
            .lifetime
            .days()
            .map(|days| Timestamp(now.0.saturating_add(i64::from(days) * 86_400)));
        let mut tx = self.store.write().await?;
        if !tx
            .claim_token(id, &secret.secret().verifier(), expires_at, now)
            .await?
        {
            return Err(match state(&row, now) {
                TokenState::Unclaimed => AdminError::Internal,
                TokenState::Active | TokenState::Expired => {
                    invalid(Field::Request, "the token was already claimed")
                }
                TokenState::Revoked => invalid(
                    Field::Request,
                    "the token was revoked or not claimed in time; ask for it again",
                ),
            });
        }
        tx.commit().await?;
        tracing::info!(token = %id, "API token claimed");
        let mut tx = self.store.read().await?;
        let row = tx.token(id).await?.ok_or(AdminError::Internal)?;
        tx.commit().await?;
        Ok((view(&row, now), secret))
    }

    pub(super) async fn revoke_token(
        &self,
        caller: &Caller,
        id: TokenId,
        reason: &str,
    ) -> Result<AdminReply, AdminError> {
        self.require_token_creator(caller).await?;
        bounded(reason, NOTE_MAX, Field::Note, false)?;
        // Owners revoke any token; people admins those they created.
        let row = self.load_token(id).await?;
        if !caller.holds(Role::Owner) && row.created_by != caller.user {
            return Err(AdminError::Forbidden);
        }
        let now = self.now();
        let mut tx = self.store.write().await?;
        if !tx.revoke_token(id, Some(caller.user), reason, now).await? {
            return Err(invalid(Field::Request, "already revoked"));
        }
        tx.commit().await?;
        tracing::info!(token = %id, "API token revoked");
        let row = self.load_token(id).await?;
        Ok(AdminReply::Token(Box::new(view(&row, now))))
    }

    /// Creates a token as the server operator for `owner` (an owner, on
    /// whose behalf it acts), applied without approval, and claims it.
    ///
    /// # Errors
    ///
    /// [`AdminError::NotFound`] when `owner` is unknown,
    /// [`AdminError::Forbidden`] when they are not an owner, and what
    /// preparing the token gives.
    pub async fn create_token_as_operator(
        &self,
        owner: acequia_core::UserId,
        spec: TokenSpec,
    ) -> Result<(TokenView, ApiToken), AdminError> {
        if owner.org() != self.org {
            return Err(AdminError::NotFound);
        }
        let mut tx = self.store.read().await?;
        self.load_user(&mut tx, owner).await?;
        let roles = tx.roles_of(owner).await?;
        tx.commit().await?;
        if !roles.contains(&Role::Owner) {
            return Err(AdminError::Forbidden);
        }
        let name = spec.name.clone();
        let meta = VersionMeta {
            author: Some(owner),
            note: "created with the coordinator CLI".to_owned(),
            ..VersionMeta::default()
        };
        self.apply_operator_change(Change::TokenCreate(spec), meta)
            .await?;
        let mut tx = self.store.read().await?;
        let row = tx
            .token_by_name(self.org, &name)
            .await?
            .ok_or(AdminError::Internal)?;
        tx.commit().await?;
        self.claim(owner, row.id).await
    }

    /// Every token for the server operator, newest first.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn tokens_for_operator(&self) -> Result<Vec<TokenView>, Error> {
        let mut tx = self.store.read().await?;
        let rows = tx.tokens(self.org).await?;
        tx.commit().await?;
        let now = self.now();
        Ok(rows.iter().map(|row| view(row, now)).collect())
    }

    /// Revokes a token as the server operator.
    ///
    /// # Errors
    ///
    /// [`AdminError::NotFound`], [`AdminError::Invalid`] when it already
    /// was revoked.
    pub async fn revoke_token_as_operator(
        &self,
        id: TokenId,
        reason: &str,
    ) -> Result<TokenView, AdminError> {
        bounded(reason, NOTE_MAX, Field::Note, false)?;
        self.load_token(id).await?;
        let now = self.now();
        let mut tx = self.store.write().await?;
        if !tx.revoke_token(id, None, reason, now).await? {
            return Err(invalid(Field::Request, "already revoked"));
        }
        tx.commit().await?;
        tracing::info!(token = %id, "API token revoked by the operator");
        Ok(view(&self.load_token(id).await?, now))
    }

    /// Finds the token named by `text`, checks its secret, state, creator
    /// and allowlist for a call from `client`: the caller to make calls as,
    /// or why the token is refused.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn authenticate_token(
        &self,
        text: &str,
        client: IpAddr,
    ) -> Result<Result<ApiCaller, TokenRefusal>, Error> {
        let Ok(presented) = text.parse::<ApiToken>() else {
            return Ok(Err(TokenRefusal::Invalid));
        };
        let id = TokenId::new(self.org, presented.id());
        let mut tx = self.store.read().await?;
        let row = tx.token(id).await?;
        let creator_roles = match &row {
            Some(row) => tx.roles_of(row.created_by).await?,
            None => BTreeSet::new(),
        };
        let suspended = match &row {
            Some(row) => tx
                .user(row.created_by)
                .await?
                .is_some_and(|user| user.suspended.is_some()),
            None => false,
        };
        let people_admins_create = tx.settings(self.org).await?.people_admins_create_tokens;
        tx.commit().await?;
        // Unknown tokens and wrong secrets look the same; tokens never
        // claimed have no secret to match.
        let Some(row) = row.filter(|row| {
            row.verifier
                .is_some_and(|verifier| verifier == presented.secret().verifier())
        }) else {
            return Ok(Err(TokenRefusal::Invalid));
        };
        let now = self.now();
        match state(&row, now) {
            TokenState::Active => {}
            TokenState::Expired => return Ok(Err(TokenRefusal::Expired(id))),
            TokenState::Revoked | TokenState::Unclaimed => {
                return Ok(Err(TokenRefusal::Revoked(id)));
            }
        }
        // Refused, not revoked: it works again once its creator is back.
        if suspended {
            return Ok(Err(TokenRefusal::CreatorSuspended(id)));
        }
        // A token is a delegation of its creator's rights: it ends when
        // the creator could no longer create it.
        let delegated = creator_roles.contains(&Role::Owner)
            || (row.role == Role::PeopleAdmin
                && people_admins_create
                && creator_roles.contains(&Role::PeopleAdmin));
        if !delegated {
            let mut tx = self.store.write().await?;
            tx.revoke_token(id, None, "its creator may no longer delegate it", now)
                .await?;
            tx.commit().await?;
            tracing::info!(token = %id, "API token revoked: its creator may no longer delegate it");
            return Ok(Err(TokenRefusal::Revoked(id)));
        }
        if !row.ip_allow.is_empty() && !row.ip_allow.iter().any(|net| net.contains(client)) {
            return Ok(Err(TokenRefusal::IpNotAllowed(id)));
        }
        Ok(Ok(ApiCaller {
            caller: Caller {
                via: Via::Token(id),
                user: row.created_by,
                roles: BTreeSet::from([row.role]),
            },
            token: view(&row, now),
        }))
    }

    /// Records a call made with `token` (any outcome) and, at most once a
    /// minute, its last use.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn record_api_call(&self, call: ApiCall, used: bool) -> Result<(), Error> {
        let now = self.now();
        let mut tx = self.store.write().await?;
        tx.insert_activity(&ActivityRow {
            token: call.token,
            at: now,
            method: call.method,
            route: call.route.to_owned(),
            status: call.status,
            error_code: call.error_code.map(str::to_owned),
            object: call.object,
            client: call.client,
            request_id: call.request_id,
        })
        .await?;
        if used {
            tx.touch_token(call.token, now, call.client, TOUCH_INTERVAL_SECS)
                .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Calls made with every token before `before`, newest first.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`] for callers without `audit:read`'s role.
    pub async fn api_activity(
        &self,
        caller: &Caller,
        before: Option<i64>,
    ) -> Result<Vec<(TokenId, TokenActivityView)>, AdminError> {
        require_auditor(caller)?;
        let mut tx = self.store.read().await?;
        let rows = tx
            .activity(self.org, None, before.map(Timestamp), PAGE_MAX)
            .await?;
        tx.commit().await?;
        Ok(rows
            .into_iter()
            .map(|row| (row.token, activity_view(row)))
            .collect())
    }

    /// The admin audit log before `before`, newest first: when, who, what,
    /// on what, and the token it was made with.
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`] for callers other than auditors and
    /// owners.
    pub async fn api_audit(
        &self,
        caller: &Caller,
        before: Option<i64>,
    ) -> Result<Vec<crate::store::AuditRow>, AdminError> {
        require_auditor(caller)?;
        let mut tx = self.store.read().await?;
        let rows = tx
            .audit_page(self.org, before.map(Timestamp), PAGE_MAX)
            .await?;
        tx.commit().await?;
        Ok(rows)
    }

    /// Takes an idempotency key for a write of `token`: `key` and `body`
    /// are hashed before they are stored.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn take_idempotency_key(
        &self,
        token: TokenId,
        key: &str,
        route: &str,
        body: &[u8],
    ) -> Result<KeyUse, Error> {
        let key = idempotency_hash(key.as_bytes());
        let body = idempotency_hash(body);
        let now = self.now();
        let fresh_after = Timestamp(now.0.saturating_sub(KEY_RETENTION_SECS));
        let mut tx = self.store.write().await?;
        let outcome = match tx
            .take_key(token, &key, route, &body, now, fresh_after)
            .await
        {
            Ok(outcome) => outcome,
            // A concurrent call with the same key took it first.
            Err(error) if error.is_unique_violation() => {
                return Ok(KeyUse::Replay { object: None });
            }
            Err(error) => return Err(error.into()),
        };
        tx.commit().await?;
        Ok(outcome)
    }

    /// Records what the write holding `key` made, or frees the key when it
    /// failed (`status` not a success) so the client may send it again.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn finish_idempotency_key(
        &self,
        token: TokenId,
        key: &str,
        status: u16,
        object: Option<&str>,
    ) -> Result<(), Error> {
        let key = idempotency_hash(key.as_bytes());
        let mut tx = self.store.write().await?;
        if (200..300).contains(&status) {
            tx.finish_key(token, &key, status, object).await?;
        } else {
            tx.release_key(token, &key).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// Revokes tokens nobody claimed in time and forgets what is past its
    /// retention: tokens revoked or expired 90 days ago, calls older than
    /// 90 days, idempotency keys older than a day.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn sweep_tokens(&self) -> Result<(), Error> {
        let now = self.now();
        let mut tx = self.store.write().await?;
        let unclaimed = tx.revoke_unclaimed(self.org, now).await?;
        tx.purge_tokens(
            self.org,
            Timestamp(now.0.saturating_sub(TOKEN_RETENTION_SECS)),
        )
        .await?;
        tx.prune_activity(
            self.org,
            Timestamp(now.0.saturating_sub(ACTIVITY_RETENTION_SECS)),
        )
        .await?;
        tx.prune_keys(
            self.org,
            Timestamp(now.0.saturating_sub(KEY_RETENTION_SECS)),
        )
        .await?;
        let expiring = tx
            .take_expiring_tokens(
                self.org,
                now,
                Timestamp(now.0.saturating_add(EXPIRING_NOTICE_SECS)),
            )
            .await?;
        for (token, name, expires_at) in expiring {
            let data = crate::service::webhooks::EventData {
                token: Some(crate::service::webhooks::Named::new(token, name)),
                expires_at: Some(expires_at.to_string()),
                ..crate::service::webhooks::EventData::default()
            };
            self.emit(
                &mut tx,
                acequia_core::control::admin::EventType::TokenExpiring,
                data,
            )
            .await?;
        }
        tx.commit().await?;
        if unclaimed > 0 {
            tracing::info!(unclaimed, "API tokens not claimed in time were revoked");
        }
        Ok(())
    }
}

/// Auditors and owners read integration activity and the audit log; a
/// token needs `audit:read`, which only auditor tokens hold.
fn require_auditor(caller: &Caller) -> Result<(), AdminError> {
    if caller.holds(Role::Owner) || caller.holds(Role::Auditor) {
        Ok(())
    } else {
        Err(AdminError::Forbidden)
    }
}

fn idempotency_hash(bytes: &[u8]) -> [u8; 32] {
    *blake3::Hasher::new_derive_key("acequia 2026-12-16 api idempotency")
        .update(bytes)
        .finalize()
        .as_bytes()
}

/// One call made with a token, as recorded.
#[derive(Clone, Debug)]
pub struct ApiCall {
    /// The token.
    pub token: TokenId,
    /// HTTP method.
    pub method: String,
    /// Route template.
    pub route: &'static str,
    /// Status answered.
    pub status: u16,
    /// Problem code of a failure.
    pub error_code: Option<&'static str>,
    /// What it touched.
    pub object: Option<String>,
    /// Client address.
    pub client: IpAddr,
    /// `x-request-id`.
    pub request_id: String,
}
