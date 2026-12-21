//! API tokens and webhooks over the coordinator's admin API
//! (design/integrations.md 5.7): tokens and webhooks are listed and read by
//! owners, network admins and auditors (people admins: their own tokens,
//! when owners allow it); creating either is a change other owners approve
//! when there are two or more.

use acequia_core::control::admin::{
    self as core, AdminCall, AdminReply, PAGE_MAX, RequestBox, WebhookChanges, WebhookSpec,
};
use acequia_core::{IpNetwork, UserId};
use acequia_i18n::t;

use super::super::convert::{Names, ago, now};
use super::{Admin, unexpected, unknown};
use crate::backend::types::{
    self as app, Created, DelegableRole, Delivery, DeliveryState, IntegrationsSummary, NewToken,
    NewWebhook, Paused, PendingToken, Role, Secret, Submitted, Token, TokenCall, TokenState,
    TokenUse, Tokens, Webhook,
};
use crate::backend::{BackendError, Pending};

/// Pages of tokens read at most (50 each; an organization holds 50 live).
const TOKEN_PAGES: usize = 4;

impl Admin {
    fn remote_token(&self, id: app::TokenId) -> Result<acequia_core::TokenId, BackendError> {
        self.ctx.ids().tokens.remote(id.0).ok_or_else(unknown)
    }

    fn remote_webhook(&self, id: app::WebhookId) -> Result<acequia_core::WebhookId, BackendError> {
        self.ctx.ids().webhooks.remote(id.0).ok_or_else(unknown)
    }

    /// Every token the caller may list, newest first.
    async fn all_tokens(&self) -> Result<Vec<core::TokenView>, BackendError> {
        let mut out: Vec<core::TokenView> = Vec::new();
        let mut cursor = None;
        for _ in 0..TOKEN_PAGES {
            let AdminReply::Tokens(page) = self
                .call(AdminCall::Tokens {
                    state: None,
                    cursor,
                })
                .await?
            else {
                return Err(unexpected());
            };
            let full = page.len() >= PAGE_MAX;
            cursor = page.last().map(|t| t.id);
            out.extend(page);
            if !full {
                break;
            }
        }
        Ok(out)
    }

    /// Requests creating a token, the caller's and the ones they decide.
    async fn token_requests(
        &self,
    ) -> Result<Vec<(core::ChangeRequestView, core::TokenSpec)>, BackendError> {
        let mut out = Vec::new();
        for mailbox in [RequestBox::Mine, RequestBox::ToApprove] {
            let requests = match self.call(AdminCall::Requests { mailbox }).await {
                Ok(AdminReply::Requests(requests)) => requests,
                Ok(_) => return Err(unexpected()),
                // A role without requests (people admins reading theirs).
                Err(BackendError::Denied) => continue,
                Err(error) => return Err(error),
            };
            for request in requests {
                if !matches!(
                    request.status,
                    core::RequestStatus::Pending | core::RequestStatus::Stale
                ) || out
                    .iter()
                    .any(|(r, _): &(core::ChangeRequestView, _)| r.id == request.id)
                {
                    continue;
                }
                if let core::Change::TokenCreate(spec) = &request.change {
                    let spec = spec.clone();
                    out.push((request, spec));
                }
            }
        }
        Ok(out)
    }
}

/// A token as the boards show it.
fn app_token(n: &mut Names<'_>, view: &core::TokenView, me: UserId) -> Token {
    let now = now();
    Token {
        id: n.ids.token(view.id),
        name: view.name.clone(),
        role: Role::from_core(view.role),
        scopes: view.scopes.clone(),
        networks: view.ip_allow.iter().map(ToString::to_string).collect(),
        lifetime: view.lifetime,
        created_by: n.dir.user_name(view.created_by),
        mine: view.created_by == me,
        created: ago(view.created_at),
        state: view.state,
        expires_in: view.expires_at.map(|at| at - now),
        claim_left: (view.state == TokenState::Unclaimed).then(|| view.claim_deadline - now),
        approved_by: view.approved_by.map(|u| n.dir.user_name(u)),
        last_used: view.last_used_at.map(|at| TokenUse {
            ago: ago(at),
            from: view
                .last_used_from
                .map(|ip| ip.to_string())
                .unwrap_or_default(),
        }),
        revoked_by: view.revoked_by.map(|u| n.dir.user_name(u)),
        revoked: view.revoked_at.map(ago),
        reason: view.reason.clone(),
    }
}

const fn app_pause(pause: core::WebhookPause) -> Paused {
    match pause {
        core::WebhookPause::Manual => Paused::Manual,
        core::WebhookPause::Failing { .. } => Paused::Failing,
        core::WebhookPause::Gone => Paused::Gone,
    }
}

fn app_webhook(n: &mut Names<'_>, view: &core::WebhookView, me: UserId) -> Webhook {
    let now = now();
    Webhook {
        id: n.ids.webhook(view.id),
        name: view.name.clone(),
        url: view.url.clone(),
        events: view.events.clone(),
        content: view.content,
        paused: view.paused.map(app_pause),
        secret_age: ago(view.secret_created_at),
        secret_claim_left: view
            .secret_claimable_until
            .filter(|_| view.created_by == me)
            .map(|until| until - now)
            .filter(|left| *left > 0),
        created_by: n.dir.user_name(view.created_by),
        mine: view.created_by == me,
        last_success: view.last_success_at.map(ago),
        failing_since: view.failing_since.map(ago),
        queued: view.queued,
        dropped: view.dropped,
        succeeded_24h: view.succeeded_24h,
        failed_24h: view.failed_24h,
    }
}

fn app_delivery(view: &core::DeliveryView) -> Delivery {
    Delivery {
        id: view.id.clone(),
        event: view.event.clone(),
        event_type: view.event_type,
        attempt: view.attempt,
        state: view.state,
        next_in: view.next_attempt_at.map(|at| at - now()),
        status: view.status,
        duration_ms: view.duration_ms,
        error: view.error,
        excerpt: view.response_excerpt.clone(),
        at: ago(view.created_at),
    }
}

/// The token spec of the form; networks that do not parse are field
/// errors before anything is sent.
fn token_spec(token: &NewToken) -> Result<core::TokenSpec, BackendError> {
    let mut networks = Vec::with_capacity(token.networks.len());
    for text in &token.networks {
        match text.parse::<IpNetwork>() {
            Ok(network) => networks.push(network),
            Err(_) => {
                return Err(BackendError::Invalid(vec![app::FieldError {
                    field: app::Field::Networks,
                    message: t!("backend-isn-t-valid-network-for-example", text = text),
                }]));
            }
        }
    }
    Ok(core::TokenSpec {
        name: token.name.clone(),
        role: token.role.core(),
        scopes: token.scopes.iter().copied().collect(),
        ip_allow: networks,
        lifetime: token.lifetime,
        acknowledge_no_expiry: token.acknowledge_no_expiry,
    })
}

fn webhook_spec(webhook: NewWebhook) -> WebhookSpec {
    WebhookSpec {
        name: webhook.name,
        url: webhook.url,
        events: webhook.events,
        content: webhook.content,
        enabled: webhook.enabled,
    }
}

pub(in super::super) fn integrations(admin: &Admin) -> Pending<IntegrationsSummary> {
    admin.run(async move |a| {
        let me = a.me().await?;
        let people_tokens = match a.call(AdminCall::Settings).await {
            Ok(AdminReply::Settings(settings)) => settings.people_admins_create_tokens,
            _ => false,
        };
        let tokens = match a.all_tokens().await {
            Ok(tokens) => tokens,
            Err(BackendError::Denied) => Vec::new(),
            Err(error) => return Err(error),
        };
        let webhooks = match a.call(AdminCall::Webhooks).await {
            Ok(AdminReply::Webhooks(webhooks)) => webhooks,
            Ok(_) => return Err(unexpected()),
            Err(BackendError::Denied) => Vec::new(),
            Err(error) => return Err(error),
        };
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let active = |t: &&core::TokenView| t.state == TokenState::Active;
        Ok(IntegrationsSummary {
            tokens_active: count(tokens.iter().filter(active).count()),
            tokens_mine: count(
                tokens
                    .iter()
                    .filter(active)
                    .filter(|t| t.created_by == me.user)
                    .count(),
            ),
            tokens_to_claim: count(
                tokens
                    .iter()
                    .filter(|t| t.state == TokenState::Unclaimed && t.created_by == me.user)
                    .count(),
            ),
            webhooks: count(webhooks.len()),
            webhooks_failing: webhooks
                .iter()
                .filter(|w| {
                    w.failing_since.is_some()
                        || matches!(w.paused, Some(core::WebhookPause::Failing { .. }))
                })
                .map(|w| w.name.clone())
                .collect(),
            people_admins_create_tokens: people_tokens,
        })
    })
}

pub(in super::super) fn tokens(admin: &Admin) -> Pending<Tokens> {
    admin.run(async move |a| {
        // Names are a nicety: a role that cannot list people still sees
        // its tokens, named by short ids.
        let _ = a.directory().await;
        let me = a.me().await?;
        let tokens = a.all_tokens().await?;
        let requests = a.token_requests().await?;
        Ok(a.names(None, |n| Tokens {
            tokens: tokens.iter().map(|t| app_token(n, t, me.user)).collect(),
            pending: requests
                .iter()
                .map(|(request, spec)| PendingToken {
                    request: n.ids.request(request.id),
                    name: spec.name.clone(),
                    role: Role::from_core(spec.role),
                    scopes: spec.scopes.len(),
                    author: n.dir.user_name(request.author),
                    mine: request.author == me.user,
                })
                .collect(),
        }))
    })
}

pub(in super::super) fn token(admin: &Admin, id: app::TokenId) -> Pending<Token> {
    admin.run(async move |a| {
        let _ = a.directory().await;
        let me = a.me().await?;
        let id = a.remote_token(id)?;
        let AdminReply::Token(view) = a.call(AdminCall::Token { id }).await? else {
            return Err(unexpected());
        };
        Ok(a.names(None, |n| app_token(n, &view, me.user)))
    })
}

pub(in super::super) fn token_activity(admin: &Admin, id: app::TokenId) -> Pending<Vec<TokenCall>> {
    admin.run(async move |a| {
        let id = a.remote_token(id)?;
        let AdminReply::TokenActivity(calls) = a
            .call(AdminCall::TokenActivity { id, before: None })
            .await?
        else {
            return Err(unexpected());
        };
        Ok(calls
            .iter()
            .map(|c| TokenCall {
                at: ago(c.at),
                method: c.method.clone(),
                route: c.route.clone(),
                status: c.status,
                error: c.error_code.clone(),
                from: c.from.to_string(),
            })
            .collect())
    })
}

pub(in super::super) fn token_delegable(admin: &Admin) -> Pending<Vec<DelegableRole>> {
    admin.run(async move |a| {
        let AdminReply::TokenDelegable(roles) = a.call(AdminCall::TokenDelegable).await? else {
            return Err(unexpected());
        };
        Ok(roles
            .iter()
            .map(|r| DelegableRole {
                role: Role::from_core(r.role),
                scopes: r.scopes.clone(),
            })
            .collect())
    })
}

pub(in super::super) fn create_token(
    admin: &Admin,
    token: NewToken,
    note: String,
) -> Pending<Created<Token>> {
    admin.run(async move |a| {
        let spec = token_spec(&token)?;
        let me = a.me().await?;
        let reply = a.call(AdminCall::TokenCreate { spec, note }).await;
        a.ctx.invalidate();
        match reply? {
            AdminReply::TokenCreated(core::TokenCreated::Active { token, secret }) => {
                Ok(Created::Shown {
                    item: Box::new(a.names(None, |n| app_token(n, &token, me.user))),
                    secret: Secret::new(secret.to_string()),
                })
            }
            AdminReply::TokenCreated(core::TokenCreated::Requested { id }) => {
                Ok(Created::Requested {
                    request: a.ctx.ids().request(id),
                })
            }
            _ => Err(unexpected()),
        }
    })
}

pub(in super::super) fn claim_token(admin: &Admin, id: app::TokenId) -> Pending<Secret> {
    admin.run(async move |a| {
        let id = a.remote_token(id)?;
        match a.call(AdminCall::TokenClaim { id }).await? {
            AdminReply::TokenClaimed { secret, .. } => Ok(Secret::new(secret.to_string())),
            _ => Err(unexpected()),
        }
    })
}

pub(in super::super) fn revoke_token(
    admin: &Admin,
    id: app::TokenId,
    reason: String,
) -> Pending<()> {
    admin.run(async move |a| {
        let id = a.remote_token(id)?;
        match a.call(AdminCall::TokenRevoke { id, reason }).await? {
            AdminReply::Done | AdminReply::Token(_) => Ok(()),
            _ => Err(unexpected()),
        }
    })
}

pub(in super::super) fn webhooks(admin: &Admin) -> Pending<Vec<Webhook>> {
    admin.run(async move |a| {
        let _ = a.directory().await;
        let me = a.me().await?;
        let AdminReply::Webhooks(list) = a.call(AdminCall::Webhooks).await? else {
            return Err(unexpected());
        };
        Ok(a.names(None, |n| {
            list.iter().map(|w| app_webhook(n, w, me.user)).collect()
        }))
    })
}

pub(in super::super) fn webhook(admin: &Admin, id: app::WebhookId) -> Pending<Webhook> {
    admin.run(async move |a| {
        let _ = a.directory().await;
        let me = a.me().await?;
        let id = a.remote_webhook(id)?;
        let AdminReply::Webhook(view) = a.call(AdminCall::Webhook { id }).await? else {
            return Err(unexpected());
        };
        Ok(a.names(None, |n| app_webhook(n, &view, me.user)))
    })
}

pub(in super::super) fn webhook_deliveries(
    admin: &Admin,
    id: app::WebhookId,
    state: Option<DeliveryState>,
) -> Pending<Vec<Delivery>> {
    admin.run(async move |a| {
        let id = a.remote_webhook(id)?;
        let AdminReply::WebhookDeliveries(list) = a
            .call(AdminCall::WebhookDeliveries {
                id,
                state,
                before: None,
            })
            .await?
        else {
            return Err(unexpected());
        };
        Ok(list.iter().map(app_delivery).collect())
    })
}

pub(in super::super) fn webhook_delivery(
    admin: &Admin,
    webhook: app::WebhookId,
    id: String,
) -> Pending<Delivery> {
    admin.run(async move |a| {
        let webhook = a.remote_webhook(webhook)?;
        let AdminReply::WebhookDelivery(view) =
            a.call(AdminCall::WebhookDelivery { webhook, id }).await?
        else {
            return Err(unexpected());
        };
        Ok(app_delivery(&view))
    })
}

pub(in super::super) fn create_webhook(
    admin: &Admin,
    webhook: NewWebhook,
    note: String,
) -> Pending<Created<Webhook>> {
    admin.run(async move |a| {
        let me = a.me().await?;
        let reply = a
            .call(AdminCall::WebhookCreate {
                spec: webhook_spec(webhook),
                note,
            })
            .await;
        a.ctx.invalidate();
        match reply? {
            AdminReply::WebhookCreated(core::WebhookCreated::Active { webhook, secret }) => {
                Ok(Created::Shown {
                    item: Box::new(a.names(None, |n| app_webhook(n, &webhook, me.user))),
                    secret: Secret::new(secret.expose()),
                })
            }
            AdminReply::WebhookCreated(core::WebhookCreated::Requested { id }) => {
                Ok(Created::Requested {
                    request: a.ctx.ids().request(id),
                })
            }
            _ => Err(unexpected()),
        }
    })
}

pub(in super::super) fn update_webhook(
    admin: &Admin,
    id: app::WebhookId,
    webhook: NewWebhook,
    note: String,
) -> Pending<Submitted> {
    admin.run(async move |a| {
        let id = a.remote_webhook(id)?;
        let AdminReply::Webhook(current) = a.call(AdminCall::Webhook { id }).await? else {
            return Err(unexpected());
        };
        let differs = |same: bool| (!same).then_some(());
        let changes = WebhookChanges {
            name: differs(current.name == webhook.name).map(|()| webhook.name.clone()),
            url: differs(current.url == webhook.url).map(|()| webhook.url.clone()),
            events: differs(current.events == webhook.events).map(|()| webhook.events.clone()),
            content: differs(current.content == webhook.content).map(|()| webhook.content),
        };
        if changes.is_empty() {
            return Err(BackendError::Refused(
                t!("backend-there-s-nothing-to-change").into(),
            ));
        }
        let reply = a.call(AdminCall::WebhookUpdate { id, changes, note }).await;
        a.ctx.invalidate();
        match reply? {
            AdminReply::Submitted(core::Submitted::Applied { version }) => {
                Ok(Submitted::Applied { version })
            }
            AdminReply::Submitted(core::Submitted::Requested { id, .. }) => {
                Ok(Submitted::Requested {
                    id: a.ctx.ids().request(id),
                    approver: String::new(),
                })
            }
            _ => Err(unexpected()),
        }
    })
}

/// A secret the coordinator answered for a webhook.
fn webhook_secret(reply: AdminReply) -> Result<Secret, BackendError> {
    match reply {
        AdminReply::WebhookSecret { secret, .. } => Ok(Secret::new(secret.expose())),
        _ => Err(unexpected()),
    }
}

pub(in super::super) fn claim_webhook_secret(admin: &Admin, id: app::WebhookId) -> Pending<Secret> {
    admin.run(async move |a| {
        let id = a.remote_webhook(id)?;
        webhook_secret(a.call(AdminCall::WebhookClaimSecret { id }).await?)
    })
}

pub(in super::super) fn set_webhook_enabled(
    admin: &Admin,
    id: app::WebhookId,
    enabled: bool,
) -> Pending<()> {
    admin.run(async move |a| {
        let id = a.remote_webhook(id)?;
        match a.call(AdminCall::WebhookSetEnabled { id, enabled }).await? {
            AdminReply::Done | AdminReply::Webhook(_) => Ok(()),
            _ => Err(unexpected()),
        }
    })
}

pub(in super::super) fn rotate_webhook_secret(
    admin: &Admin,
    id: app::WebhookId,
) -> Pending<Secret> {
    admin.run(async move |a| {
        let id = a.remote_webhook(id)?;
        webhook_secret(a.call(AdminCall::WebhookRotateSecret { id }).await?)
    })
}

pub(in super::super) fn delete_webhook(admin: &Admin, id: app::WebhookId) -> Pending<()> {
    admin.run(async move |a| {
        let id = a.remote_webhook(id)?;
        a.done(AdminCall::WebhookDelete { id }).await
    })
}

pub(in super::super) fn test_webhook(admin: &Admin, id: app::WebhookId) -> Pending<Delivery> {
    admin.run(async move |a| {
        let id = a.remote_webhook(id)?;
        match a.call(AdminCall::WebhookTest { id }).await? {
            AdminReply::WebhookDelivery(view) => Ok(app_delivery(&view)),
            _ => Err(unexpected()),
        }
    })
}

pub(in super::super) fn retry_delivery(
    admin: &Admin,
    webhook: app::WebhookId,
    id: String,
) -> Pending<Delivery> {
    admin.run(async move |a| {
        let webhook = a.remote_webhook(webhook)?;
        match a.call(AdminCall::WebhookRetry { webhook, id }).await? {
            AdminReply::WebhookDelivery(view) => Ok(app_delivery(&view)),
            _ => Err(unexpected()),
        }
    })
}

pub(in super::super) fn resume_webhook(admin: &Admin, id: app::WebhookId) -> Pending<u32> {
    admin.run(async move |a| {
        let id = a.remote_webhook(id)?;
        match a.call(AdminCall::WebhookResume { id }).await? {
            AdminReply::WebhookResumed { requeued, .. } => Ok(requeued),
            _ => Err(unexpected()),
        }
    })
}
