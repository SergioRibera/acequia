//! The routes of `/api/v1`, each with the scope it needs, and the `OpenAPI`
//! document generated from them.

use std::collections::BTreeSet;

use acequia_core::control::admin::{
    AdminCall, AdminReply, Change, DeliveryState, PAGE_MAX, RequestBox, RuleFilter, RuleView,
    Scope, Submitted,
};
use acequia_core::{GroupId, Id, IdKind, LocalId, OrgId, WebhookId};
use hyper::{Method, StatusCode};
use utoipa::openapi::security::{Http, HttpAuthScheme, SecurityScheme};
use utoipa::{Modify, OpenApi};

use super::schema::{
    self, Activity, AuditEntry, ChangeOutcome, ChangeSpec, ChangeSubmit, Delivery, Device, Group,
    Invite, InviteCreate, InviteCreated, InviteTarget, MemberChanged, Members, MembersChanged,
    Page, PendingDevice, Problem, Request, Rule, User, UserCreate, Version, Webhook, WhoAmI, id,
    time,
};
use super::{Context, Fail, Reply};
use crate::model::Clock;
use crate::service::{ApiInvite, ApiInviteTarget, UserFilter};

type LocalOf = LocalId;

/// One route of the API.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    OpenApi,
    WhoAmI,
    Invites,
    InviteCreate,
    Invite(LocalOf),
    InviteRevoke(LocalOf),
    Users,
    UserCreate,
    User(LocalOf),
    UserSuspend(LocalOf),
    UserReactivate(LocalOf),
    Groups,
    GroupMembers(LocalOf),
    Devices,
    DevicesPending,
    Device(LocalOf),
    DeviceApprove(LocalOf),
    DeviceReject(LocalOf),
    DeviceRevoke(LocalOf),
    Rules,
    History,
    Requests,
    Changes,
    Activity,
    Audit,
    Webhooks,
    Webhook(LocalOf),
    WebhookDeliveries(LocalOf),
    DnsLists,
    DnsRules,
    DnsExplain,
    AnalyticsDatasets,
    AnalyticsQuery,
    AnalyticsSettings,
    AnalyticsCoverage,
    AnalyticsExports,
    /// A dataset's day (days since the epoch).
    AnalyticsExport(acequia_core::control::admin::Dataset, u32),
    /// A dataset's day as Parquet.
    AnalyticsExportParquet(acequia_core::control::admin::Dataset, u32),
}

impl Route {
    /// The route `method` and `path` name; `404 not_found` or
    /// `405 method_not_allowed` otherwise.
    pub(crate) fn parse(method: &Method, path: &str, _org: OrgId) -> Result<Self, Fail> {
        let rest = path.strip_prefix("/api/v1/").ok_or_else(Fail::not_found)?;
        let segments: Vec<&str> = rest.split('/').collect();
        let local = |text: &str| text.parse::<LocalId>().map_err(|_| Fail::not_found());
        let (get, post, put) = (
            method == Method::GET || method == Method::HEAD,
            method == Method::POST,
            method == Method::PUT,
        );
        let wrong = || Fail::new(StatusCode::METHOD_NOT_ALLOWED, "method_not_allowed");
        let pick = |route: Self, allowed: bool| if allowed { Ok(route) } else { Err(wrong()) };
        match segments.as_slice() {
            ["openapi.json"] => pick(Self::OpenApi, get),
            ["whoami"] => pick(Self::WhoAmI, get),
            ["invites"] if post => Ok(Self::InviteCreate),
            ["invites"] => pick(Self::Invites, get),
            ["invites", id] => pick(Self::Invite(local(id)?), get),
            ["invites", id, "revoke"] => pick(Self::InviteRevoke(local(id)?), post),
            ["users"] if post => Ok(Self::UserCreate),
            ["users"] => pick(Self::Users, get),
            ["users", id] => pick(Self::User(local(id)?), get),
            ["users", id, "suspend"] => pick(Self::UserSuspend(local(id)?), post),
            ["users", id, "reactivate"] => pick(Self::UserReactivate(local(id)?), post),
            ["groups"] => pick(Self::Groups, get),
            ["groups", id, "members"] => pick(Self::GroupMembers(local(id)?), put),
            ["devices"] => pick(Self::Devices, get),
            ["devices", "pending"] => pick(Self::DevicesPending, get),
            ["devices", id] => pick(Self::Device(local(id)?), get),
            ["devices", id, "approve"] => pick(Self::DeviceApprove(local(id)?), post),
            ["devices", id, "reject"] => pick(Self::DeviceReject(local(id)?), post),
            ["devices", id, "revoke"] => pick(Self::DeviceRevoke(local(id)?), post),
            ["rules"] => pick(Self::Rules, get),
            ["history"] => pick(Self::History, get),
            ["requests"] => pick(Self::Requests, get),
            ["changes"] => pick(Self::Changes, post),
            ["activity"] => pick(Self::Activity, get),
            ["audit"] => pick(Self::Audit, get),
            ["webhooks"] => pick(Self::Webhooks, get),
            ["webhooks", id] => pick(Self::Webhook(local(id)?), get),
            ["webhooks", id, "deliveries"] => pick(Self::WebhookDeliveries(local(id)?), get),
            ["dns", "lists"] => pick(Self::DnsLists, get),
            ["dns", "rules"] => pick(Self::DnsRules, get),
            ["dns", "explain"] => pick(Self::DnsExplain, get),
            ["analytics", "datasets"] => pick(Self::AnalyticsDatasets, get),
            ["analytics", "query"] => pick(Self::AnalyticsQuery, get),
            ["analytics", "settings"] => pick(Self::AnalyticsSettings, get),
            ["analytics", "coverage"] => pick(Self::AnalyticsCoverage, get),
            ["analytics", "exports"] => pick(Self::AnalyticsExports, get),
            ["analytics", "exports", dataset, file] => {
                let dataset = dataset.parse().map_err(|_| Fail::not_found())?;
                let day = |stem: &str| {
                    super::analytics::parse_rfc3339(stem)
                        .and_then(|secs| u32::try_from(secs.div_euclid(86_400)).ok())
                        .ok_or_else(Fail::not_found)
                };
                if let Some(stem) = file.strip_suffix(".parquet") {
                    pick(Self::AnalyticsExportParquet(dataset, day(stem)?), get)
                } else {
                    let stem = file.strip_suffix(".csv").ok_or_else(Fail::not_found)?;
                    pick(Self::AnalyticsExport(dataset, day(stem)?), get)
                }
            }
            _ => Err(Fail::not_found()),
        }
    }

    /// The path template, as logged.
    pub(super) const fn template(&self) -> &'static str {
        match self {
            Self::OpenApi => "/api/v1/openapi.json",
            Self::WhoAmI => "/api/v1/whoami",
            Self::Invites | Self::InviteCreate => "/api/v1/invites",
            Self::Invite(_) => "/api/v1/invites/{id}",
            Self::InviteRevoke(_) => "/api/v1/invites/{id}/revoke",
            Self::Users | Self::UserCreate => "/api/v1/users",
            Self::User(_) => "/api/v1/users/{id}",
            Self::UserSuspend(_) => "/api/v1/users/{id}/suspend",
            Self::UserReactivate(_) => "/api/v1/users/{id}/reactivate",
            Self::Groups => "/api/v1/groups",
            Self::GroupMembers(_) => "/api/v1/groups/{id}/members",
            Self::Devices => "/api/v1/devices",
            Self::DevicesPending => "/api/v1/devices/pending",
            Self::Device(_) => "/api/v1/devices/{id}",
            Self::DeviceApprove(_) => "/api/v1/devices/{id}/approve",
            Self::DeviceReject(_) => "/api/v1/devices/{id}/reject",
            Self::DeviceRevoke(_) => "/api/v1/devices/{id}/revoke",
            Self::Rules => "/api/v1/rules",
            Self::History => "/api/v1/history",
            Self::Requests => "/api/v1/requests",
            Self::Changes => "/api/v1/changes",
            Self::Activity => "/api/v1/activity",
            Self::Audit => "/api/v1/audit",
            Self::Webhooks => "/api/v1/webhooks",
            Self::Webhook(_) => "/api/v1/webhooks/{id}",
            Self::WebhookDeliveries(_) => "/api/v1/webhooks/{id}/deliveries",
            Self::DnsLists => "/api/v1/dns/lists",
            Self::DnsRules => "/api/v1/dns/rules",
            Self::DnsExplain => "/api/v1/dns/explain",
            Self::AnalyticsDatasets => "/api/v1/analytics/datasets",
            Self::AnalyticsQuery => "/api/v1/analytics/query",
            Self::AnalyticsSettings => "/api/v1/analytics/settings",
            Self::AnalyticsCoverage => "/api/v1/analytics/coverage",
            Self::AnalyticsExports => "/api/v1/analytics/exports",
            Self::AnalyticsExport(..) => "/api/v1/analytics/exports/{dataset}/{date}.csv",
            Self::AnalyticsExportParquet(..) => {
                "/api/v1/analytics/exports/{dataset}/{date}.parquet"
            }
        }
    }

    /// The scope a call needs; `None` for `whoami` (any token) and the
    /// document. `POST /changes` needs `rules:write` or `dns:write` by
    /// kind of change, checked by its handler.
    pub(super) const fn scope(&self) -> Option<Scope> {
        Some(match self {
            Self::OpenApi | Self::WhoAmI | Self::Changes => return None,
            Self::Invites | Self::Invite(_) => Scope::InvitesRead,
            Self::InviteCreate => Scope::InvitesCreate,
            Self::InviteRevoke(_) => Scope::InvitesRevoke,
            Self::Users | Self::User(_) => Scope::UsersRead,
            Self::UserCreate | Self::UserSuspend(_) | Self::UserReactivate(_) => Scope::UsersWrite,
            Self::Groups => Scope::GroupsRead,
            Self::GroupMembers(_) => Scope::GroupsWrite,
            Self::Devices | Self::DevicesPending | Self::Device(_) => Scope::DevicesRead,
            Self::DeviceApprove(_) | Self::DeviceReject(_) => Scope::DevicesApprove,
            Self::DeviceRevoke(_) => Scope::DevicesRevoke,
            Self::Rules
            | Self::History
            | Self::Requests
            | Self::DnsLists
            | Self::DnsRules
            | Self::DnsExplain => Scope::RulesRead,
            Self::Activity
            | Self::Audit
            | Self::Webhooks
            | Self::Webhook(_)
            | Self::WebhookDeliveries(_) => Scope::AuditRead,
            Self::AnalyticsDatasets
            | Self::AnalyticsQuery
            | Self::AnalyticsSettings
            | Self::AnalyticsCoverage => Scope::AnalyticsRead,
            Self::AnalyticsExports
            | Self::AnalyticsExport(..)
            | Self::AnalyticsExportParquet(..) => Scope::AnalyticsExport,
        })
    }
}

/// Runs `route`.
pub(super) async fn dispatch<C: Clock>(
    ctx: &mut Context<'_, C>,
    route: &Route,
) -> Result<Reply, Fail> {
    let org = ctx.coordinator.org_id();
    match *route {
        Route::OpenApi => Err(Fail::not_found()),
        Route::WhoAmI => whoami(ctx),
        Route::Invites => list_invites(ctx).await,
        Route::InviteCreate => create_invite(ctx).await,
        Route::Invite(local) => get_invite(ctx, Id::new(org, local)).await,
        Route::InviteRevoke(local) => revoke_invite(ctx, Id::new(org, local)).await,
        Route::Users => list_users(ctx).await,
        Route::UserCreate => create_user(ctx).await,
        Route::User(local) => get_user(ctx, Id::new(org, local)).await,
        Route::UserSuspend(local) => suspend_user(ctx, Id::new(org, local)).await,
        Route::UserReactivate(local) => reactivate_user(ctx, Id::new(org, local)).await,
        Route::Groups => list_groups(ctx).await,
        Route::GroupMembers(local) => set_members(ctx, Id::new(org, local)).await,
        Route::Devices => list_devices(ctx).await,
        Route::DevicesPending => pending_devices(ctx).await,
        Route::Device(local) => get_device(ctx, Id::new(org, local)).await,
        Route::DeviceApprove(local) => approve_device(ctx, Id::new(org, local)).await,
        Route::DeviceReject(local) => reject_device(ctx, Id::new(org, local)).await,
        Route::DeviceRevoke(local) => revoke_device(ctx, Id::new(org, local)).await,
        Route::Rules => list_rules(ctx).await,
        Route::History => history(ctx).await,
        Route::Requests => requests(ctx).await,
        Route::Changes => submit_change(ctx).await,
        Route::Activity => activity(ctx).await,
        Route::Audit => audit(ctx).await,
        Route::Webhooks => list_webhooks(ctx).await,
        Route::Webhook(local) => get_webhook(ctx, Id::new(org, local)).await,
        Route::WebhookDeliveries(local) => webhook_deliveries(ctx, Id::new(org, local)).await,
        Route::DnsLists => super::dns::lists(ctx).await,
        Route::DnsRules => super::dns::rules(ctx).await,
        Route::DnsExplain => super::dns::explain(ctx).await,
        Route::AnalyticsDatasets => super::analytics::datasets(ctx).await,
        Route::AnalyticsQuery => super::analytics::query(ctx).await,
        Route::AnalyticsSettings => super::analytics::settings(ctx).await,
        Route::AnalyticsCoverage => super::analytics::coverage(ctx).await,
        Route::AnalyticsExports => super::analytics::exports(ctx).await,
        Route::AnalyticsExport(dataset, day) => super::analytics::export(ctx, dataset, day).await,
        Route::AnalyticsExportParquet(dataset, day) => {
            super::analytics::export_parquet(ctx, dataset, day).await
        }
    }
}

/// Runs an admin call as the token, exactly as a session would.
async fn admin<C: Clock>(ctx: &mut Context<'_, C>, call: AdminCall) -> Result<AdminReply, Fail> {
    Ok(admin_call(ctx, call).await?)
}

/// [`admin`], keeping the coordinator's refusal for the caller to map.
pub(super) async fn admin_call<C: Clock>(
    ctx: &mut Context<'_, C>,
    call: AdminCall,
) -> Result<AdminReply, acequia_core::control::admin::AdminError> {
    let outcome = ctx
        .coordinator
        .admin_as(&ctx.token.caller, call, &|_| false)
        .await;
    ctx.notices.extend(outcome.notices);
    outcome.result
}

pub(super) fn unexpected(reply: &AdminReply) -> Fail {
    tracing::error!(?reply, "an admin call answered something else");
    Fail::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable")
}

/// An id from a query parameter or body field.
pub(super) fn field_id<K: IdKind>(org: OrgId, field: &str, text: &str) -> Result<Id<K>, Fail> {
    text.parse::<LocalId>()
        .map(|local| Id::new(org, local))
        .map_err(|_| Fail::invalid(field, "invalid", "32 hexadecimal digits"))
}

/// A cursor parameter.
fn cursor<K: IdKind, C: Clock>(ctx: &Context<'_, C>) -> Result<Option<Id<K>>, Fail> {
    ctx.param("cursor")
        .map(|text| field_id(ctx.coordinator.org_id(), "cursor", text))
        .transpose()
}

/// A `before` parameter: an RFC 3339 instant or Unix seconds.
fn before<C>(ctx: &Context<'_, C>) -> Result<Option<i64>, Fail> {
    ctx.param("before")
        .map(|text| {
            text.parse::<i64>()
                .map_err(|_| Fail::invalid("before", "invalid", "Unix seconds"))
        })
        .transpose()
}

fn page<T>(items: Vec<T>, last: impl Fn(&T) -> String) -> Page<T> {
    let next_cursor = (items.len() >= PAGE_MAX)
        .then(|| items.last().map(last))
        .flatten();
    Page { items, next_cursor }
}

#[utoipa::path(
    get, path = "/api/v1/whoami", tag = "token",
    responses(
        (status = 200, description = "The calling token", body = WhoAmI),
        (status = 401, description = "No valid token", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// The calling token: its name, role, scopes and expiry. Any scope.
fn whoami<C>(ctx: &Context<'_, C>) -> Result<Reply, Fail> {
    let token = &ctx.token.token;
    Reply::json(
        StatusCode::OK,
        &WhoAmI {
            id: id(token.id),
            name: token.name.clone(),
            role: schema::role(token.role),
            scopes: token.scopes.iter().copied().map(schema::scope).collect(),
            expires_at: token.expires_at.map(time),
            never_expires: token.lifetime.days().is_none(),
            ip_allow: token.ip_allow.iter().map(ToString::to_string).collect(),
            created_by: id(token.created_by),
        },
    )
}

#[utoipa::path(
    get, path = "/api/v1/invites", tag = "invites",
    params(
        ("state" = Option<String>, Query, description = "`active`, `expired`, `exhausted` or `revoked`"),
        ("cursor" = Option<String>, Query, description = "The previous page's `next_cursor`"),
    ),
    responses(
        (status = 200, description = "Invites, newest first, 50 per page (never their links)", body = Page<Invite>),
        (status = 403, description = "`scope_missing` (`invites:read`) or `forbidden`", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// Invites, newest first. Needs `invites:read`.
async fn list_invites<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let state = ctx.param("state").map(str::to_owned);
    if let Some(state) = &state
        && !["active", "expired", "exhausted", "revoked"].contains(&state.as_str())
    {
        return Err(Fail::invalid(
            "state",
            "invalid",
            "active, expired, exhausted or revoked",
        ));
    }
    let after = cursor::<acequia_core::Invite, C>(ctx)?;
    let invites = ctx.coordinator.api_invites(&ctx.token.caller).await?;
    let filtered: Vec<_> = invites
        .into_iter()
        .filter(|invite| {
            state
                .as_deref()
                .is_none_or(|state| schema::invite_state(invite.status) == state)
        })
        .collect();
    let start = after
        .and_then(|after| filtered.iter().position(|invite| invite.id == after))
        .map_or(0, |at| at + 1);
    let items: Vec<Invite> = filtered
        .into_iter()
        .skip(start)
        .take(PAGE_MAX)
        .map(Invite::from)
        .collect();
    Reply::json(StatusCode::OK, &page(items, |invite| invite.id.clone()))
}

#[utoipa::path(
    post, path = "/api/v1/invites", tag = "invites",
    request_body = InviteCreate,
    params(("Idempotency-Key" = Option<String>, Header, description = "Retries with the same key and body within 24 hours answer `409 idempotent_replay` with the invite id and no link")),
    responses(
        (status = 201, description = "The invite and its link, shown only in this answer", body = InviteCreated),
        (status = 403, description = "`scope_missing` (`invites:create`) or `forbidden` (a group or person beyond the token's reach)", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "A named user or group does not exist", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "`idempotent_replay` or `name_taken`", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`invalid`", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// Creates an invite (and the placeholder it names) and answers its link
/// once. Needs `invites:create`.
async fn create_invite<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let asked: InviteCreate = ctx.body()?;
    let org = ctx.coordinator.org_id();
    let target = match asked.target {
        InviteTarget::User(user) => ApiInviteTarget::User(field_id(org, "target.user", &user)?),
        InviteTarget::Placeholder(spec) => ApiInviteTarget::Placeholder {
            name: spec.name,
            contact_email: spec.contact_email,
        },
        InviteTarget::Guest(_) => ApiInviteTarget::Guest,
    };
    let mut groups = Vec::with_capacity(asked.groups.len());
    for group in &asked.groups {
        groups.push(group_named(ctx, group).await?);
    }
    let made = ctx
        .coordinator
        .api_create_invite(
            &ctx.token.caller,
            ApiInvite {
                target,
                groups,
                uses: asked.uses,
                expires_in_days: asked.expires_in_days,
                requires_approval: asked.requires_approval,
                external_ref: asked.external_ref,
            },
        )
        .await?;
    let link = made.link.as_ref().map(|link| match &made.web_host {
        Some(host) => link.web_uri(host),
        None => link.to_string(),
    });
    let code = made.code.to_string();
    let qr = link.clone().unwrap_or_else(|| code.clone());
    let invite_id = id(made.invite.id);
    let created = InviteCreated {
        id: invite_id.clone(),
        selector: invite_id.clone(),
        qr_fits: qr.len() <= acequia_core::MAX_QR_LEN,
        qr,
        link,
        code,
        expires_at: time(made.invite.expires_at),
        invite: Invite::from(made.invite),
    };
    Ok(Reply::json(StatusCode::CREATED, &created)?.about(format!("invite:{invite_id}")))
}

/// A group by id or name.
async fn group_named<C: Clock>(ctx: &Context<'_, C>, text: &str) -> Result<GroupId, Fail> {
    let org = ctx.coordinator.org_id();
    if let Ok(local) = text.parse::<LocalId>() {
        return Ok(Id::new(org, local));
    }
    match ctx.coordinator.group(text).await {
        Ok(group) => Ok(group.id),
        Err(crate::Error::UnknownGroup(_)) => {
            Err(Fail::not_found().detail(format!("no group `{text}`")))
        }
        Err(error) => {
            tracing::warn!(%error, "cannot look a group up");
            Err(Fail::new(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))
        }
    }
}

#[utoipa::path(
    get, path = "/api/v1/invites/{id}", tag = "invites",
    params(("id" = String, Path, description = "Invite id")),
    responses(
        (status = 200, description = "The invite, without its link", body = Invite),
        (status = 404, description = "No such invite", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// One invite. Needs `invites:read`.
async fn get_invite<C: Clock>(
    ctx: &mut Context<'_, C>,
    invite: acequia_core::InviteId,
) -> Result<Reply, Fail> {
    let found = ctx
        .coordinator
        .api_invite(&ctx.token.caller, invite)
        .await?;
    Ok(Reply::json(StatusCode::OK, &Invite::from(found))?.about(format!("invite:{}", id(invite))))
}

#[utoipa::path(
    post, path = "/api/v1/invites/{id}/revoke", tag = "invites",
    params(("id" = String, Path, description = "Invite id")),
    responses(
        (status = 204, description = "Revoked"),
        (status = 404, description = "No such invite", body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "Already revoked", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// Revokes an invite. Needs `invites:revoke`.
async fn revoke_invite<C: Clock>(
    ctx: &mut Context<'_, C>,
    invite: acequia_core::InviteId,
) -> Result<Reply, Fail> {
    match admin(ctx, AdminCall::InviteRevoke { invite }).await? {
        AdminReply::Done => Ok(Reply::empty().about(format!("invite:{}", id(invite)))),
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/users", tag = "users",
    params(
        ("name" = Option<String>, Query, description = "Name substring, case-insensitive"),
        ("email" = Option<String>, Query, description = "A placeholder's contact address"),
        ("group" = Option<String>, Query, description = "Direct member of this group (id or name)"),
        ("cursor" = Option<String>, Query, description = "The previous page's `next_cursor`"),
    ),
    responses(
        (status = 200, description = "People by name, 50 per page", body = Page<User>),
    ),
    security(("bearer" = []))
)]
/// People and placeholders. Needs `users:read`.
async fn list_users<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let group = match ctx.param("group").map(str::to_owned) {
        Some(group) => Some(group_named(ctx, &group).await?),
        None => None,
    };
    let filter = UserFilter {
        name: ctx.param("name").map(str::to_owned),
        email: ctx.param("email").map(str::to_owned),
        group,
    };
    let after = cursor::<acequia_core::User, C>(ctx)?;
    let users = ctx
        .coordinator
        .api_users(&ctx.token.caller, &filter, after)
        .await?;
    let items: Vec<User> = users
        .into_iter()
        .map(|(view, origin)| User::of(view, origin))
        .collect();
    Reply::json(StatusCode::OK, &page(items, |user| user.id.clone()))
}

#[utoipa::path(
    post, path = "/api/v1/users", tag = "users",
    request_body = UserCreate,
    params(("Idempotency-Key" = Option<String>, Header, description = "Retries within 24 hours answer `409 idempotent_replay` with the id")),
    responses(
        (status = 201, description = "The placeholder (an existing placeholder of that name is reused)", body = User),
        (status = 409, description = "`name_taken` by a person who signed in", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// Creates a placeholder person with a contact address. Needs
/// `users:write`.
async fn create_user<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let asked: UserCreate = ctx.body()?;
    let (view, origin) = ctx
        .coordinator
        .api_create_placeholder(
            &ctx.token.caller,
            asked.name.as_deref(),
            asked.contact_email.as_deref(),
        )
        .await?;
    let user = User::of(view, origin);
    let object = format!("user:{}", user.id);
    Ok(Reply::json(StatusCode::CREATED, &user)?.about(object))
}

#[utoipa::path(
    get, path = "/api/v1/users/{id}", tag = "users",
    params(("id" = String, Path, description = "Person id")),
    responses(
        (status = 200, description = "The person", body = User),
        (status = 404, description = "No such person", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// One person. Needs `users:read`.
async fn get_user<C: Clock>(
    ctx: &mut Context<'_, C>,
    user: acequia_core::UserId,
) -> Result<Reply, Fail> {
    let (view, origin) = ctx.coordinator.api_user(&ctx.token.caller, user).await?;
    Ok(Reply::json(StatusCode::OK, &User::of(view, origin))?.about(format!("user:{}", id(user))))
}

#[utoipa::path(
    post, path = "/api/v1/users/{id}/suspend", tag = "users",
    params(("id" = String, Path, description = "Person id")),
    responses(
        (status = 200, description = "The person, suspended (also when they already were)", body = User),
        (status = 403, description = "`scope_missing` (`users:write`) or `forbidden`: the person holds roles and the token acts as a people admin", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such person", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "`last_owner`: the last owner who is not suspended; `managed_by_scim`: the organization's directory decides", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// Suspends a person: account, devices, groups and roles stay and give no
/// access. Needs `users:write`.
async fn suspend_user<C: Clock>(
    ctx: &mut Context<'_, C>,
    user: acequia_core::UserId,
) -> Result<Reply, Fail> {
    match admin(ctx, AdminCall::UserSuspend { user }).await? {
        AdminReply::Done => get_user(ctx, user).await,
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    post, path = "/api/v1/users/{id}/reactivate", tag = "users",
    params(("id" = String, Path, description = "Person id")),
    responses(
        (status = 200, description = "The person, with access again (also when they had it)", body = User),
        (status = 403, description = "`scope_missing` (`users:write`) or `forbidden`: the person holds roles and the token acts as a people admin", body = Problem, content_type = "application/problem+json"),
        (status = 404, description = "No such person", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "`managed_by_scim`: the organization's directory decides", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// Lifts a person's suspension: everything works as before. Needs
/// `users:write`.
async fn reactivate_user<C: Clock>(
    ctx: &mut Context<'_, C>,
    user: acequia_core::UserId,
) -> Result<Reply, Fail> {
    match admin(ctx, AdminCall::UserReactivate { user }).await? {
        AdminReply::Done => get_user(ctx, user).await,
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/groups", tag = "groups",
    params(("cursor" = Option<String>, Query, description = "The previous page's `next_cursor`")),
    responses((status = 200, description = "Groups by name with their direct members, 50 per page", body = Page<Group>)),
    security(("bearer" = []))
)]
/// Groups and their members. Needs `groups:read`.
async fn list_groups<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let after = cursor::<acequia_core::Group, C>(ctx)?;
    let groups = ctx.coordinator.api_groups(&ctx.token.caller, after).await?;
    let items: Vec<Group> = groups
        .into_iter()
        .map(|(view, members)| Group::of(view, members))
        .collect();
    Reply::json(StatusCode::OK, &page(items, |group| group.id.clone()))
}

#[utoipa::path(
    put, path = "/api/v1/groups/{id}/members", tag = "groups",
    params(("id" = String, Path, description = "Group id")),
    request_body = Members,
    responses(
        (status = 200, description = "One membership change per person who joined or left, each applied or waiting for approval as from the app", body = MembersChanged),
        (status = 403, description = "`forbidden`: a person or group beyond the token's reach", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// Makes the given people the group's direct members. Needs
/// `groups:write`.
async fn set_members<C: Clock>(ctx: &mut Context<'_, C>, group: GroupId) -> Result<Reply, Fail> {
    let asked: Members = ctx.body()?;
    let org = ctx.coordinator.org_id();
    let users = asked
        .users
        .iter()
        .map(|user| field_id(org, "users", user))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let mut notices = Vec::new();
    let changes = ctx
        .coordinator
        .api_set_members(&ctx.token.caller, group, &users, &mut notices)
        .await;
    ctx.notices.extend(notices);
    let changes = changes?;
    let body = MembersChanged {
        changes: changes
            .into_iter()
            .map(|change| {
                let (version, request) = match change.outcome {
                    Submitted::Applied { version } => (Some(version), None),
                    Submitted::Requested { id: request, .. } => (None, Some(id(request))),
                };
                MemberChanged {
                    user: id(change.user),
                    joined: change.join,
                    version,
                    request,
                }
            })
            .collect(),
    };
    Ok(Reply::json(StatusCode::OK, &body)?.about(format!("group:{}", id(group))))
}

#[utoipa::path(
    get, path = "/api/v1/devices", tag = "devices",
    params(
        ("name" = Option<String>, Query, description = "Name substring"),
        ("cursor" = Option<String>, Query, description = "The previous page's `next_cursor`"),
    ),
    responses((status = 200, description = "Devices by name, 50 per page", body = Page<Device>)),
    security(("bearer" = []))
)]
/// Devices. Needs `devices:read`.
async fn list_devices<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let query = ctx.param("name").unwrap_or_default().to_owned();
    let after = cursor::<acequia_core::Device, C>(ctx)?;
    match admin(
        ctx,
        AdminCall::Devices {
            query,
            cursor: after,
        },
    )
    .await?
    {
        AdminReply::Devices(devices) => {
            let items: Vec<Device> = devices.into_iter().map(Device::from).collect();
            Reply::json(StatusCode::OK, &page(items, |device| device.id.clone()))
        }
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/devices/pending", tag = "devices",
    responses((status = 200, description = "Devices waiting for approval, oldest first", body = Page<PendingDevice>)),
    security(("bearer" = []))
)]
/// Devices waiting for an admin's approval. Needs `devices:read`.
async fn pending_devices<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    match admin(ctx, AdminCall::PendingDevices).await? {
        AdminReply::PendingDevices(devices) => {
            let items = devices
                .into_iter()
                .map(|device| PendingDevice {
                    id: id(device.device),
                    name: device.name.to_string(),
                    owner: id(device.owner),
                    invite: device.invite.map(id),
                    groups: device.groups.into_iter().map(id).collect(),
                    created_at: time(device.created_at),
                    other_approver: device.other_approver,
                })
                .collect();
            Reply::json(
                StatusCode::OK,
                &Page {
                    items,
                    next_cursor: None,
                },
            )
        }
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/devices/{id}", tag = "devices",
    params(("id" = String, Path, description = "Device id")),
    responses(
        (status = 200, description = "The device", body = Device),
        (status = 404, description = "No such device", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// One device. Needs `devices:read`.
async fn get_device<C: Clock>(
    ctx: &mut Context<'_, C>,
    device: acequia_core::DeviceId,
) -> Result<Reply, Fail> {
    let view = ctx
        .coordinator
        .api_device(&ctx.token.caller, device)
        .await?;
    Ok(Reply::json(StatusCode::OK, &Device::from(view))?.about(format!("device:{}", id(device))))
}

async fn decide<C: Clock>(
    ctx: &mut Context<'_, C>,
    device: acequia_core::DeviceId,
    call: AdminCall,
) -> Result<Reply, Fail> {
    match admin(ctx, call).await? {
        AdminReply::Device(view) => Ok(Reply::json(StatusCode::OK, &Device::from(view))?
            .about(format!("device:{}", id(device)))),
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    post, path = "/api/v1/devices/{id}/approve", tag = "devices",
    params(("id" = String, Path, description = "Device id")),
    responses(
        (status = 200, description = "Admitted: it joins the network", body = Device),
        (status = 403, description = "`forbidden`: beyond the token's reach, or the invite's author approving its own", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// Approves a pending device. Needs `devices:approve`.
async fn approve_device<C: Clock>(
    ctx: &mut Context<'_, C>,
    device: acequia_core::DeviceId,
) -> Result<Reply, Fail> {
    decide(ctx, device, AdminCall::DeviceApprove { device }).await
}

#[utoipa::path(
    post, path = "/api/v1/devices/{id}/reject", tag = "devices",
    params(("id" = String, Path, description = "Device id")),
    responses((status = 200, description = "Turned away: it is revoked", body = Device)),
    security(("bearer" = []))
)]
/// Rejects a pending device. Needs `devices:approve`.
async fn reject_device<C: Clock>(
    ctx: &mut Context<'_, C>,
    device: acequia_core::DeviceId,
) -> Result<Reply, Fail> {
    decide(ctx, device, AdminCall::DeviceReject { device }).await
}

#[utoipa::path(
    post, path = "/api/v1/devices/{id}/revoke", tag = "devices",
    params(("id" = String, Path, description = "Device id")),
    responses((status = 200, description = "Revoked", body = Device)),
    security(("bearer" = []))
)]
/// Revokes a device. Needs `devices:revoke`.
async fn revoke_device<C: Clock>(
    ctx: &mut Context<'_, C>,
    device: acequia_core::DeviceId,
) -> Result<Reply, Fail> {
    decide(ctx, device, AdminCall::DeviceRevoke { device }).await
}

#[utoipa::path(
    get, path = "/api/v1/rules", tag = "rules",
    params(("cursor" = Option<String>, Query, description = "The previous page's `next_cursor`")),
    responses((status = 200, description = "Rules, 50 per page; `next_cursor` counts rules", body = Page<Rule>)),
    security(("bearer" = []))
)]
/// Rules and what they cover now. Needs `rules:read`.
async fn list_rules<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let skip = ctx
        .param("cursor")
        .map(|text| {
            text.parse::<u32>()
                .map_err(|_| Fail::invalid("cursor", "invalid", "a count of rules"))
        })
        .transpose()?
        .unwrap_or(0);
    let call = AdminCall::Rules {
        filter: RuleFilter::All,
        query: String::new(),
        cursor: skip,
    };
    match admin(ctx, call).await? {
        AdminReply::Rules { rules, .. } => {
            let count = u32::try_from(rules.len()).unwrap_or(u32::MAX);
            let full = rules.len() >= PAGE_MAX;
            let items = rules
                .into_iter()
                .map(|summary| {
                    let (rule_id, name, enabled) = match summary.rule {
                        RuleView::Visual { id: visual, rule } => {
                            (Some(id(visual)), Some(rule.name), rule.enabled)
                        }
                        RuleView::Advanced {
                            id: rule,
                            name,
                            enabled,
                            ..
                        } => (rule.map(id), name, enabled),
                    };
                    Rule {
                        id: rule_id,
                        name,
                        enabled,
                        sentence: summary.sentence,
                        version: summary.version,
                        pending_request: summary.pending.map(id),
                        who_devices: summary.who_devices,
                        reaches_devices: summary.reaches_devices,
                        broken: summary.broken,
                    }
                })
                .collect();
            Reply::json(
                StatusCode::OK,
                &Page {
                    items,
                    next_cursor: full.then(|| skip.saturating_add(count).to_string()),
                },
            )
        }
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/history", tag = "rules",
    params(("before" = Option<String>, Query, description = "Versions older than this one (the previous page's `next_cursor`)")),
    responses((status = 200, description = "Policy versions, newest first, 50 per page", body = Page<Version>)),
    security(("bearer" = []))
)]
/// Applied changes. Needs `rules:read`.
async fn history<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let before = ctx
        .param("before")
        .map(|text| {
            text.parse::<u64>()
                .map_err(|_| Fail::invalid("before", "invalid", "a version"))
        })
        .transpose()?;
    let call = AdminCall::History {
        before,
        rule: None,
        author: None,
    };
    match admin(ctx, call).await? {
        AdminReply::History(versions) => {
            let items: Vec<Version> = versions.into_iter().map(Version::from).collect();
            Reply::json(
                StatusCode::OK,
                &page(items, |version| version.version.to_string()),
            )
        }
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/requests", tag = "rules",
    params(("mailbox" = Option<String>, Query, description = "`mine` (default: the token creator's requests), `to_approve` or `closed`")),
    responses((status = 200, description = "Change requests", body = Page<Request>)),
    security(("bearer" = []))
)]
/// Change requests. Needs `rules:read`.
async fn requests<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let mailbox = match ctx.param("mailbox").unwrap_or("mine") {
        "mine" => RequestBox::Mine,
        "to_approve" => RequestBox::ToApprove,
        "closed" => RequestBox::Closed,
        _ => {
            return Err(Fail::invalid(
                "mailbox",
                "invalid",
                "mine, to_approve or closed",
            ));
        }
    };
    match admin(ctx, AdminCall::Requests { mailbox }).await? {
        AdminReply::Requests(requests) => {
            let items = requests
                .into_iter()
                .map(|request| Request {
                    id: id(request.id),
                    author: id(request.author),
                    role: schema::role(request.role),
                    summary: request.summary,
                    note: request.note,
                    status: schema::request_status(request.status).to_owned(),
                    created_at: time(request.created_at),
                    expires_at: time(request.expires_at),
                    decided_by: request.decided_by.map(id),
                    applied_version: request.applied_version,
                })
                .collect();
            Reply::json(
                StatusCode::OK,
                &Page {
                    items,
                    next_cursor: None,
                },
            )
        }
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    post, path = "/api/v1/changes", tag = "rules",
    request_body = ChangeSubmit,
    responses(
        (status = 201, description = "Applied as a policy version", body = ChangeOutcome),
        (status = 202, description = "Waiting for approval as a change request", body = ChangeOutcome),
        (status = 403, description = "`scope_missing` (`rules:write` for rules, `dns:write` for DNS filtering)", body = Problem, content_type = "application/problem+json"),
        (status = 409, description = "`stale_base`", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// Submits one change of access; approved by people like any other.
async fn submit_change<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let asked: ChangeSubmit = ctx.body()?;
    let org = ctx.coordinator.org_id();
    let (scope, change) = match asked.change {
        ChangeSpec::RuleEnable { rule, enabled } => (
            Scope::RulesWrite,
            Change::RuleEnable {
                id: field_id(org, "change.rule", &rule)?,
                enabled,
            },
        ),
        ChangeSpec::RuleDelete { rule } => (
            Scope::RulesWrite,
            Change::RuleDelete {
                id: field_id(org, "change.rule", &rule)?,
            },
        ),
        ChangeSpec::Undo { version } => (Scope::RulesWrite, Change::Undo { version }),
        ChangeSpec::DnsProfile { group, profile } => (
            Scope::DnsWrite,
            Change::DnsProfileAssign {
                group: field_id(org, "change.group", &group)?,
                profile: profile
                    .map(|profile| field_id(org, "change.profile", &profile))
                    .transpose()?,
            },
        ),
        ChangeSpec::DnsAllowedDomains { group, domains } => (
            Scope::DnsWrite,
            Change::DnsAllowedDomains {
                group: field_id(org, "change.group", &group)?,
                domains,
            },
        ),
        ChangeSpec::DnsRuleCreate { rule } => {
            (Scope::DnsWrite, Change::DnsRuleCreate(rule.spec(org)?))
        }
        ChangeSpec::DnsRuleUpdate { id, rule } => (
            Scope::DnsWrite,
            Change::DnsRuleUpdate {
                id: field_id(org, "change.id", &id)?,
                rule: rule.spec(org)?,
            },
        ),
        ChangeSpec::DnsRuleEnable { id, enabled } => (
            Scope::DnsWrite,
            Change::DnsRuleEnable {
                id: field_id(org, "change.id", &id)?,
                enabled,
            },
        ),
        ChangeSpec::DnsRuleDelete { id } => (
            Scope::DnsWrite,
            Change::DnsRuleDelete {
                id: field_id(org, "change.id", &id)?,
            },
        ),
    };
    if !ctx.token.may(scope) {
        let mut fail = Fail::new(StatusCode::FORBIDDEN, "scope_missing")
            .detail(format!("this change needs the {scope} scope"));
        fail.scope = Some(scope);
        return Err(fail);
    }
    let call = AdminCall::Submit {
        change,
        base_version: asked.base_version,
        note: asked.note,
    };
    match admin(ctx, call).await? {
        AdminReply::Submitted(Submitted::Applied { version }) => Ok(Reply::json(
            StatusCode::CREATED,
            &ChangeOutcome {
                version: Some(version),
                request: None,
            },
        )?
        .about(format!("version:{version}"))),
        AdminReply::Submitted(Submitted::Requested { id: request, .. }) => Ok(Reply::json(
            StatusCode::ACCEPTED,
            &ChangeOutcome {
                version: None,
                request: Some(id(request)),
            },
        )?
        .about(format!("request:{}", id(request)))),
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/activity", tag = "audit",
    params(("before" = Option<String>, Query, description = "Calls before this instant (Unix seconds; the previous page's `next_cursor`)")),
    responses((status = 200, description = "Calls made with every token, newest first, 50 per page", body = Page<Activity>)),
    security(("bearer" = []))
)]
/// Integration activity. Needs `audit:read`.
async fn activity<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let before = before(ctx)?;
    let rows = ctx
        .coordinator
        .api_activity(&ctx.token.caller, before)
        .await?;
    let full = rows.len() >= PAGE_MAX;
    let next_cursor = full
        .then(|| rows.last().map(|(_, view)| view.at.to_string()))
        .flatten();
    let items = rows
        .into_iter()
        .map(|(token, view)| Activity::of(token, view))
        .collect();
    Reply::json(StatusCode::OK, &Page { items, next_cursor })
}

#[utoipa::path(
    get, path = "/api/v1/audit", tag = "audit",
    params(("before" = Option<String>, Query, description = "Entries before this instant (Unix seconds; the previous page's `next_cursor`)")),
    responses((status = 200, description = "Admin actions that are not policy versions, newest first, 50 per page", body = Page<AuditEntry>)),
    security(("bearer" = []))
)]
/// The admin audit log. Needs `audit:read`.
async fn audit<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let before = before(ctx)?;
    let rows = ctx.coordinator.api_audit(&ctx.token.caller, before).await?;
    let full = rows.len() >= PAGE_MAX;
    let next_cursor = full
        .then(|| rows.last().map(|row| row.at.0.to_string()))
        .flatten();
    let items = rows
        .into_iter()
        .map(|row| AuditEntry {
            at: row.at.to_string(),
            actor: id(row.actor),
            token: row.token.map(id),
            action: row.action,
            subject: row.subject,
        })
        .collect();
    Reply::json(StatusCode::OK, &Page { items, next_cursor })
}

#[utoipa::path(
    get, path = "/api/v1/webhooks", tag = "webhooks",
    responses(
        (status = 200, description = "The organization's webhooks, by name (at most 20)", body = Vec<Webhook>),
        (status = 403, description = "`scope_missing` (`audit:read`) or `forbidden`", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// Webhooks, without secrets; URLs as their origin. Needs `audit:read`.
async fn list_webhooks<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    match admin(ctx, AdminCall::Webhooks).await? {
        AdminReply::Webhooks(webhooks) => Reply::json(
            StatusCode::OK,
            &webhooks.into_iter().map(Webhook::from).collect::<Vec<_>>(),
        ),
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/webhooks/{id}", tag = "webhooks",
    params(("id" = String, Path, description = "Webhook id")),
    responses(
        (status = 200, description = "The webhook", body = Webhook),
        (status = 404, description = "`not_found`", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// One webhook. Needs `audit:read`.
async fn get_webhook<C: Clock>(
    ctx: &mut Context<'_, C>,
    webhook: WebhookId,
) -> Result<Reply, Fail> {
    match admin(ctx, AdminCall::Webhook { id: webhook }).await? {
        AdminReply::Webhook(view) => Reply::json(StatusCode::OK, &Webhook::from(*view)),
        other => Err(unexpected(&other)),
    }
}

/// A delivery state parameter.
fn delivery_state<C>(ctx: &Context<'_, C>) -> Result<Option<DeliveryState>, Fail> {
    ctx.param("state")
        .map(|text| {
            [
                DeliveryState::Pending,
                DeliveryState::Retrying,
                DeliveryState::Succeeded,
                DeliveryState::Failed,
                DeliveryState::Dropped,
            ]
            .into_iter()
            .find(|state| state.as_str() == text)
            .ok_or_else(|| {
                Fail::invalid(
                    "state",
                    "invalid",
                    "pending, retrying, succeeded, failed or dropped",
                )
            })
        })
        .transpose()
}

#[utoipa::path(
    get, path = "/api/v1/webhooks/{id}/deliveries", tag = "webhooks",
    params(
        ("id" = String, Path, description = "Webhook id"),
        ("state" = Option<String>, Query, description = "`pending`, `retrying`, `succeeded`, `failed` or `dropped`"),
        ("before" = Option<String>, Query, description = "Deliveries of events before this instant (Unix seconds; the previous page's `next_cursor`)"),
    ),
    responses(
        (status = 200, description = "Deliveries, newest first, 50 per page; never payloads", body = Page<Delivery>),
        (status = 404, description = "`not_found`", body = Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// A webhook's delivery log (30 days). Needs `audit:read`.
async fn webhook_deliveries<C: Clock>(
    ctx: &mut Context<'_, C>,
    webhook: WebhookId,
) -> Result<Reply, Fail> {
    let call = AdminCall::WebhookDeliveries {
        id: webhook,
        state: delivery_state(ctx)?,
        before: before(ctx)?,
    };
    match admin(ctx, call).await? {
        AdminReply::WebhookDeliveries(rows) => {
            let full = rows.len() >= PAGE_MAX;
            let next_cursor = full
                .then(|| rows.last().map(|row| row.created_at.to_string()))
                .flatten();
            let items = rows.into_iter().map(Delivery::from).collect();
            Reply::json(StatusCode::OK, &Page { items, next_cursor })
        }
        other => Err(unexpected(&other)),
    }
}

/// Declares the bearer token scheme.
struct BearerToken;

impl Modify for BearerToken {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        let mut scheme = Http::new(HttpAuthScheme::Bearer);
        scheme.bearer_format = Some("aqt_ token".to_owned());
        scheme.description = Some(
            "An API token (`aqt_` followed by 64 base32 digits), created by an owner in the app \
             or with `acequia-coordinator token create`."
                .to_owned(),
        );
        components.add_security_scheme("bearer", SecurityScheme::Http(scheme));
    }
}

/// The `OpenAPI` 3.1 document of `/api/v1`.
#[derive(Debug, OpenApi)]
#[openapi(
    info(
        title = "acequia coordinator admin API",
        version = "1",
        description = "HTTP admin API for an organization's other systems. Every call carries an \
            API token (`Authorization: Bearer aqt_...`) acting as one role on behalf of the owner \
            who created it, limited to its scopes. Ids are 32 hexadecimal digits; times are \
            RFC 3339 in UTC. Errors are RFC 9457 problems (`application/problem+json`) with a \
            stable `code`: `401 token_missing | token_invalid | token_expired | token_revoked`, \
            `403 ip_not_allowed | scope_missing | forbidden`, `404 not_found`, `409 name_taken | \
            last_owner | idempotent_replay | stale_base | conflict`, `413 body_too_large`, \
            `422 invalid`, `429 rate_limited` (with `Retry-After`), `503 unavailable`. Every \
            answer carries `x-request-id` and `Cache-Control: no-store`.",
        license(name = "MIT OR Apache-2.0")
    ),
    paths(
        whoami,
        list_invites,
        create_invite,
        get_invite,
        revoke_invite,
        list_users,
        create_user,
        get_user,
        suspend_user,
        reactivate_user,
        list_groups,
        set_members,
        list_devices,
        pending_devices,
        get_device,
        approve_device,
        reject_device,
        revoke_device,
        list_rules,
        history,
        requests,
        submit_change,
        activity,
        audit,
        list_webhooks,
        get_webhook,
        webhook_deliveries,
        super::dns::lists,
        super::dns::rules,
        super::dns::explain,
        super::analytics::datasets,
        super::analytics::query,
        super::analytics::settings,
        super::analytics::coverage,
        super::analytics::exports,
        super::analytics::export,
        super::analytics::export_parquet,
    ),
    components(schemas(Problem, schema::FieldError, schema::PlaceholderSpec, schema::EmptyObject)),
    modifiers(&BearerToken),
    tags(
        (name = "token", description = "The calling token"),
        (name = "invites", description = "Invitations (`invites:*`)"),
        (name = "users", description = "People and placeholders (`users:*`)"),
        (name = "groups", description = "Groups and memberships (`groups:*`)"),
        (name = "devices", description = "Devices and approvals (`devices:*`)"),
        (name = "rules", description = "Rules, history, requests and changes (`rules:*`, `dns:write`)"),
        (name = "dns", description = "Block lists, DNS rules and why a domain is blocked (`rules:read`); `POST /changes` edits the rules (`dns:write`)"),
        (name = "audit", description = "Integration activity and the audit log (`audit:read`)"),
        (name = "webhooks", description = "Webhooks and their deliveries, read only (`audit:read`); owners manage them in the app"),
        (name = "analytics", description = "Organization analytics: hourly and daily aggregates under the `k` threshold, every read audited (`analytics:read`, `analytics:content`, `analytics:export`)"),
    )
)]
pub struct ApiDoc;
