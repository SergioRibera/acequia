//! The admin API: every [`AdminCall`] a node's session makes, authorised by
//! the roles of the user owning the session's device.
//!
//! Authorisation is decided here and nowhere else: the caller is read from
//! the database on every call (roles may change between calls), ids from
//! other organizations are treated as unknown, and a member without roles
//! only reaches the self-service calls. Everything an admin changes goes
//! through [`changes`]: one change, one policy version, or a request when
//! the acting role has more than one member ([`requests`]).
//!
//! Calls answer with an [`AdminOutcome`]: the reply and the notices to
//! push. The server resolves each [`Audience`] to devices and delivers the
//! notices through its router, on whatever replica the sessions are.

mod analytics;
mod api;
mod asks;
mod changes;
mod directory;
mod facts;
mod posture;
mod previews;
mod requests;
pub(super) mod scim;
mod tokens;
mod views;

pub(super) use views::{Names, covered};
mod webhooks;

pub(super) use previews::Previews;

pub(super) use changes::{Effect, Prepared, domain_ok};
use std::collections::BTreeSet;

use acequia_core::control::admin::{
    AdminCall, AdminError, AdminReply, Field, InviteTargetSpec, MyAccount, MyDevice, Notice,
    PAGE_MAX, Problem, Role, WhoAmI,
};
use acequia_core::{DeviceId, TokenId, UserId};

use super::{Coordinator, Reach};
use crate::error::Error;
use crate::model::{Clock, UserKind};

pub use api::{
    ApiInvite, ApiInviteTarget, ApiUserOrigin, CONTACT_EMAIL_MAX, EXTERNAL_REF_MAX, InviteMade,
    MemberChange, UserFilter,
};
pub use changes::PEER_CAP;
pub use posture::POSTURE_INTERVAL_SECS;
pub use tokens::{
    ACTIVITY_RETENTION_SECS, ApiCall, ApiCaller, CLAIM_WINDOW_SECS, KEY_RETENTION_SECS,
    MAX_LIVE_TOKENS, TOKEN_RETENTION_SECS, TokenRefusal,
};

/// Pending requests one person may have at once.
pub const MAX_PENDING_PER_AUTHOR: u32 = 20;

/// What a call came through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// The control session of this device.
    Session(DeviceId),
    /// The HTTP admin API with this token.
    Token(TokenId),
}

/// Who makes a call: the session's device and its owner's roles, or an API
/// token, the role it acts as and the person who created it (on whose
/// behalf it acts).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    /// The session or token.
    pub via: Via,
    /// The session device's owner, or the token's creator.
    pub user: UserId,
    /// The owner's roles, or the token's role.
    pub roles: BTreeSet<Role>,
}

/// What a caller may do, per the permissions table of the contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Permission {
    /// See rules, history, directory, check access.
    Read,
    /// Change rules, DNS filtering, exit nodes, shares.
    Network,
    /// Change users, groups, invitations, devices.
    People,
    /// Assign roles, change settings.
    Owner,
}

impl Caller {
    /// The session's device; calls about the caller's own device are
    /// refused to tokens.
    fn device(&self) -> Result<DeviceId, AdminError> {
        match self.via {
            Via::Session(device) => Ok(device),
            Via::Token(_) => Err(AdminError::Forbidden),
        }
    }

    /// The token the call was made with.
    pub(crate) const fn token(&self) -> Option<TokenId> {
        match self.via {
            Via::Session(_) => None,
            Via::Token(token) => Some(token),
        }
    }

    /// Refuses tokens: they never manage integrations.
    fn require_session(&self) -> Result<(), AdminError> {
        match self.via {
            Via::Session(_) => Ok(()),
            Via::Token(_) => Err(AdminError::Forbidden),
        }
    }

    fn holds(&self, role: Role) -> bool {
        self.roles.contains(&role)
    }

    fn may(&self, permission: Permission) -> bool {
        let owner = self.holds(Role::Owner);
        match permission {
            Permission::Read => !self.roles.is_empty(),
            Permission::Network => owner || self.holds(Role::NetworkAdmin),
            Permission::People => owner || self.holds(Role::PeopleAdmin),
            Permission::Owner => owner,
        }
    }

    /// Whose accounts and devices people-admin actions of this caller
    /// reach: owners reach everyone, people admins only people without
    /// roles.
    pub(crate) fn reach(&self) -> Reach {
        if self.holds(Role::Owner) {
            Reach::Anyone
        } else {
            Reach::Unprivileged
        }
    }

    fn require(&self, permission: Permission) -> Result<(), AdminError> {
        if self.may(permission) {
            Ok(())
        } else {
            Err(AdminError::Forbidden)
        }
    }
}

/// Who a notice is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Audience {
    /// These people's devices.
    Users(BTreeSet<UserId>),
    /// One device.
    Device(DeviceId),
    /// Everyone holding any role.
    Admins,
    /// Members of `role` and owners, but not `except`.
    Approvers {
        /// The role.
        role: Role,
        /// Who is left out (the author).
        except: Option<UserId>,
    },
}

/// A notice and who gets it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dispatch {
    /// Who.
    pub audience: Audience,
    /// What.
    pub notice: Notice,
}

/// The answer to an admin call and the notices it caused.
#[derive(Debug)]
pub struct AdminOutcome {
    /// The reply.
    pub result: Result<AdminReply, AdminError>,
    /// Notices to push.
    pub notices: Vec<Dispatch>,
}

impl From<Error> for AdminError {
    fn from(error: Error) -> Self {
        refused(error)
    }
}

impl From<crate::store::StoreError> for AdminError {
    fn from(error: crate::store::StoreError) -> Self {
        refused(Error::Store(error))
    }
}

/// The audit entry of a call that changes something outside policy
/// versions: action and subject. Reads and versioned changes have none
/// (versions carry their author, approver and request).
#[expect(clippy::too_many_lines, reason = "one arm per admin call")]
fn audited(call: &AdminCall) -> Option<(&'static str, String)> {
    Some(match call {
        AdminCall::ExitAdvertise { region } => ("exit.advertise", region.clone()),
        AdminCall::ExitWithdraw => ("exit.withdraw", String::new()),
        AdminCall::UserCreate { name } => ("user.create", name.clone()),
        AdminCall::UserRename { user, name } => ("user.rename", format!("{user} {name}")),
        AdminCall::UserDelete { user } => ("user.delete", user.to_string()),
        AdminCall::GroupCreate { name } => ("group.create", name.clone()),
        AdminCall::GroupRename { group, name } => ("group.rename", format!("{group} {name}")),
        AdminCall::GroupDelete { group } => ("group.delete", group.to_string()),
        AdminCall::DeviceRename { device, name } => ("device.rename", format!("{device} {name}")),
        AdminCall::DeviceRenew { device } => ("device.renew", device.to_string()),
        AdminCall::UserSuspend { user } => ("user.suspend", user.to_string()),
        AdminCall::UserReactivate { user } => ("user.reactivate", user.to_string()),
        AdminCall::DeviceRevoke { device } => ("device.revoke", device.to_string()),
        AdminCall::InviteCreate {
            target,
            groups,
            approval,
            ..
        } => {
            // The target alone when the invitation names no group and needs
            // no approval, so plain invitations keep their former subject.
            let mut subject = match target {
                InviteTargetSpec::User(user) => user.to_string(),
                InviteTargetSpec::Placeholder(name) => format!("placeholder {name}"),
                InviteTargetSpec::Guest => "guest".to_owned(),
            };
            if !groups.is_empty() {
                let names = groups
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",");
                subject.push_str(" groups=");
                subject.push_str(&names);
            }
            if *approval {
                subject.push_str(" approval");
            }
            ("invite.create", subject)
        }
        AdminCall::DeviceApprove { device } => ("device.approve", device.to_string()),
        AdminCall::DeviceReject { device } => ("device.reject", device.to_string()),
        AdminCall::InviteRevoke { invite } => ("invite.revoke", invite.to_string()),
        AdminCall::Submit { .. } => ("change.submit", String::new()),
        AdminCall::Approve { id } => ("request.approve", format!("{id} r0")),
        AdminCall::ApproveRevision { id, revision } => {
            ("request.approve", format!("{id} r{revision}"))
        }
        AdminCall::Reject { id, .. } => ("request.reject", format!("{id} r0")),
        AdminCall::RejectRevision { id, revision, .. } => {
            ("request.reject", format!("{id} r{revision}"))
        }
        AdminCall::Withdraw { id } => ("request.withdraw", id.to_string()),
        AdminCall::RequestUpdate { id, .. } => ("request.update", id.to_string()),
        AdminCall::DnsProfileCreate { profile } => ("dns.profile.create", profile.name.clone()),
        AdminCall::DnsListRefresh { id } => ("dns.list.refresh", id.to_string()),
        AdminCall::TokenClaim { id } => ("token.claim", id.to_string()),
        AdminCall::WebhookClaimSecret { id } => ("webhook.claim", id.to_string()),
        AdminCall::WebhookSetEnabled { id, enabled } => (
            if *enabled {
                "webhook.enable"
            } else {
                "webhook.pause"
            },
            id.to_string(),
        ),
        AdminCall::WebhookRotateSecret { id } => ("webhook.rotate", id.to_string()),
        AdminCall::WebhookDelete { id } => ("webhook.delete", id.to_string()),
        AdminCall::WebhookTest { id } => ("webhook.test", id.to_string()),
        AdminCall::WebhookRetry { webhook, id } => ("webhook.retry", format!("{webhook} {id}")),
        AdminCall::WebhookResume { id } => ("webhook.resume", id.to_string()),
        AdminCall::TokenRevoke { id, .. } => ("token.revoke", id.to_string()),
        AdminCall::AskAnswer { id, granted, .. } => (
            if *granted { "ask.grant" } else { "ask.refuse" },
            id.to_string(),
        ),
        AdminCall::SettingsSet { settings } => (
            "settings.set",
            format!(
                "posture {} s, requests {} s{}{}",
                settings.posture_stale_secs,
                settings.request_expiry_secs,
                if settings.people_admins_create_tokens {
                    ", people admins create tokens"
                } else {
                    ""
                },
                lock_summary(&settings.connection_lock),
            ),
        ),
        AdminCall::DnsFilterLockSet { lock } => ("dns.lock.set", filter_lock_summary(lock)),
        AdminCall::WhoAmI
        | AdminCall::MyAccount
        | AdminCall::MyPosture
        | AdminCall::MyRequirements
        | AdminCall::ExplainSelf { .. }
        | AdminCall::Users { .. }
        | AdminCall::Groups { .. }
        | AdminCall::Devices { .. }
        | AdminCall::Resolve(_)
        | AdminCall::DirectoryCounts
        | AdminCall::GroupMembers { .. }
        | AdminCall::UserDevices { .. }
        | AdminCall::DnsGroups { .. }
        | AdminCall::Posture { .. }
        | AdminCall::Search { .. }
        | AdminCall::Invites
        | AdminCall::Rules { .. }
        | AdminCall::Rule { .. }
        | AdminCall::Preview { .. }
        | AdminCall::Requests { .. }
        | AdminCall::Request { .. }
        | AdminCall::Explain { .. }
        | AdminCall::ExplainExit { .. }
        | AdminCall::History { .. }
        | AdminCall::Version { .. }
        | AdminCall::Roles
        | AdminCall::ExitNodes
        | AdminCall::DnsProfiles
        | AdminCall::DnsLists
        | AdminCall::DnsRules
        | AdminCall::DnsRulesTelling
        | AdminCall::DnsFilterLock
        | AdminCall::DnsExplain { .. }
        | AdminCall::DnsGroupFilter { .. }
        | AdminCall::DnsListPart { .. }
        // The version that uses the file records it.
        | AdminCall::DnsListUpload { .. }
        | AdminCall::DnsGroup { .. }
        | AdminCall::Shares
        | AdminCall::Settings
        | AdminCall::PendingDevices
        | AdminCall::Tokens { .. }
        | AdminCall::Token { .. }
        | AdminCall::TokenActivity { .. }
        | AdminCall::TokenDelegable
        | AdminCall::Webhooks
        | AdminCall::Webhook { .. }
        | AdminCall::WebhookDeliveries { .. }
        | AdminCall::WebhookDelivery { .. }
        // Versioned: the version records it.
        | AdminCall::TokenCreate { .. }
        | AdminCall::WebhookCreate { .. }
        | AdminCall::WebhookUpdate { .. }
        // Reads and exports are audited where they run, collapsed.
        | AdminCall::AnalyticsSettings
        | AdminCall::AnalyticsQuery(_)
        | AdminCall::AnalyticsExports { .. }
        | AdminCall::AnalyticsExport { .. }
        | AdminCall::AnalyticsDomains
        | AdminCall::Reauthentication
        | AdminCall::SuspendedUsers { .. }
        | AdminCall::IdentityProviders
        | AdminCall::Ask { .. }
        | AdminCall::Asks { .. }
        | AdminCall::Scim
        | AdminCall::ScimGroups { .. }
        | AdminCall::ScimEvents { .. }
        | AdminCall::ScimPeople { .. }
        // Audited where they run, with what they change.
        | AdminCall::ScimConnect { .. }
        | AdminCall::ScimRotate
        | AdminCall::ScimOnLeave { .. }
        | AdminCall::ScimDisconnect { .. }
        | AdminCall::ScimMap { .. }
        | AdminCall::ScimLink { .. }
        | AdminCall::AnalyticsMoreDomains
        | AdminCall::AnalyticsExportParquet { .. }
        | AdminCall::AnalyticsAlerts
        // Audited where they run, with the alert's id.
        | AdminCall::AnalyticsAlertCreate(_)
        | AdminCall::AnalyticsAlertUpdate { .. }
        | AdminCall::AnalyticsAlertDelete { .. } => return None,
    })
}

/// Maps a coordinator error to what the caller is told. Internal failures
/// are logged here and never described to the node.
pub(super) fn refused(error: Error) -> AdminError {
    match error {
        Error::UnknownUser(_)
        | Error::UnknownGroup(_)
        | Error::UnknownDevice(_)
        | Error::UnknownInvite(_)
        | Error::DeviceRevoked(_) => AdminError::NotFound,
        Error::UserNameTaken(_) | Error::GroupNameTaken(_) | Error::DeviceNameTaken(_) => {
            AdminError::NameTaken
        }
        Error::UserOwnsDevices { .. } => invalid(Field::Request, "the person still owns devices"),
        Error::RoleHolder(_)
        | Error::GroupHoldsRoleHolder(_)
        | Error::ReauthenticationRequired(_)
        | Error::UserSuspended(_) => AdminError::Forbidden,
        Error::NamedByRules { rules } => AdminError::NamedByRules { rules },
        Error::HoldsRoles(_) => invalid(Field::Request, "take the person's roles away first"),
        Error::LastOwner => AdminError::LastOwner,
        Error::UserManagedByDirectory(_) => AdminError::ManagedByDirectory,
        // A change request is older than the refusal of its own.
        Error::GroupManagedByDirectory(_) => invalid(
            Field::Request,
            "the organization's directory decides who is in this group",
        ),
        Error::GroupCycle { .. } => invalid(Field::Request, "a group cannot be nested in itself"),
        Error::InviteAlreadyRevoked(_) => invalid(Field::Request, "already revoked"),
        Error::PlaceholderTarget(_) | Error::NotPlaceholder(_) => {
            invalid(Field::Request, "not possible for this person")
        }
        Error::InvalidReauthentication(reason) => invalid(Field::Request, reason),
        Error::NotPending(_) => invalid(Field::Request, "the device is not waiting for approval"),
        Error::InviteAuthorApproval(_) => AdminError::SelfApproval,
        Error::NoIntegrationsKey => invalid(
            Field::Request,
            "webhooks need integrations.key on the coordinator",
        ),
        Error::TooManyInviteGroups { max } => invalid(
            Field::Request,
            &format!("an invitation names at most {max} groups"),
        ),
        error => {
            tracing::error!(%error, "admin call failed");
            AdminError::Internal
        }
    }
}

/// How the audit log names a DNS filter lock.
fn filter_lock_summary(lock: &acequia_core::control::admin::DnsFilterLockSpec) -> String {
    use acequia_core::control::admin::Target;
    let named = |targets: &[Target]| {
        targets
            .iter()
            .filter_map(|target| match target {
                Target::Org(_) => Some("everyone".to_owned()),
                Target::Group(id) => Some(id.to_string()),
                Target::User(id) => Some(id.to_string()),
                Target::Device(id) => Some(id.to_string()),
                Target::OwnDevices | Target::Internet { .. } | Target::Shared { .. } => None,
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut summary = if lock.enabled { "on" } else { "off" }.to_owned();
    for (key, targets) in [("for", &lock.who.any_of), ("except", &lock.who.except)] {
        if !targets.is_empty() {
            summary.extend([" ", key, "=", &named(targets)]);
        }
    }
    summary
}

/// How the audit log names a connection lock: nothing when off.
fn lock_summary(lock: &acequia_core::control::admin::ConnectionLock) -> String {
    if !lock.enabled {
        return String::new();
    }
    let mut summary = ", connection locked".to_owned();
    for role in &lock.exempt_roles {
        summary.push_str(" except=");
        summary.push_str(role.as_str());
    }
    for user in &lock.exempt_users {
        summary.push_str(" except=");
        summary.push_str(&user.to_string());
    }
    summary
}

/// One problem with the request.
pub(super) fn invalid(field: Field, message: &str) -> AdminError {
    AdminError::Invalid(vec![Problem {
        field,
        message: message.to_owned(),
    }])
}

/// Text of at most `max` characters without control characters (line
/// breaks allowed when `lines`).
pub(super) fn bounded(text: &str, max: usize, field: Field, lines: bool) -> Result<(), AdminError> {
    if text.chars().count() > max {
        return Err(invalid(field, &format!("at most {max} characters")));
    }
    if text
        .chars()
        .any(|c| c.is_control() && !(lines && (c == '\n' || c == '\t')))
    {
        return Err(invalid(field, "control characters are not allowed"));
    }
    Ok(())
}

impl<C: Clock> Coordinator<C> {
    /// Answers a read of the admin API for the server operator (the
    /// coordinator CLI), who holds no device: roles, exit nodes, rules,
    /// history, posture, access checks and settings. Changes go through
    /// [`Coordinator::apply_as_operator`].
    ///
    /// # Errors
    ///
    /// [`AdminError::Forbidden`] for calls that need a caller.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per call it answers or refuses"
    )]
    pub async fn operator_view(&self, call: AdminCall) -> Result<AdminReply, AdminError> {
        match call {
            AdminCall::Roles => self.role_views().await,
            AdminCall::ExitNodes => self.exit_views(&|_| false).await,
            AdminCall::Rules {
                filter,
                query,
                cursor,
            } => self.rule_views(filter, &query, cursor).await,
            AdminCall::Rule { id } => self.rule_view(id).await,
            AdminCall::History {
                before,
                rule,
                author,
            } => self.history(before, rule, author).await,
            AdminCall::Version { version } => self.version_view(version).await,
            AdminCall::Posture { device } => self.posture_view(device).await,
            AdminCall::Explain { from, to, port, at } => {
                self.explain_pair(from, to, port, at).await
            }
            AdminCall::ExplainExit { from, exit, at } => {
                self.explain_exit_pair(from, exit, at).await
            }
            AdminCall::Settings => self.settings_view().await,
            AdminCall::SettingsSet { settings } => self.set_settings(settings).await,
            AdminCall::DnsProfiles => self.dns_profile_views().await,
            AdminCall::DnsProfileCreate { profile } => self.create_dns_profile(profile).await,
            AdminCall::DnsLists => self.dns_list_views().await,
            AdminCall::DnsRules => self.dns_rule_views().await,
            AdminCall::DnsRulesTelling => self.dns_rules_telling().await,
            AdminCall::DnsFilterLock => self.dns_filter_lock_view().await,
            AdminCall::DnsFilterLockSet { lock } => self.set_dns_filter_lock(lock).await,
            AdminCall::DnsExplain { who, name } => self.explain_dns(who, &name, None).await,
            AdminCall::DnsGroupFilter { group } => self.dns_group_filter_view(group).await,
            AdminCall::DnsListRefresh { id } => self.refresh_dns_list(id).await,
            AdminCall::DnsGroup { group } => self.dns_group_view(group).await,
            AdminCall::Shares => self.share_views().await,
            AdminCall::Users { query, cursor } => self.user_views(&query, cursor).await,
            AdminCall::PendingDevices => self.pending_device_views().await,
            AdminCall::Reauthentication => self.reauthentication_view().await,
            AdminCall::SuspendedUsers { cursor } => self.suspended_views(cursor).await,
            AdminCall::IdentityProviders => self.identity_provider_views().await,
            AdminCall::WhoAmI
            | AdminCall::MyAccount
            | AdminCall::AnalyticsSettings
            | AdminCall::AnalyticsQuery(_)
            | AdminCall::AnalyticsExports { .. }
            | AdminCall::AnalyticsExport { .. }
            | AdminCall::AnalyticsDomains
            | AdminCall::AnalyticsMoreDomains
            | AdminCall::AnalyticsExportParquet { .. }
            | AdminCall::AnalyticsAlerts
            | AdminCall::AnalyticsAlertCreate(_)
            | AdminCall::AnalyticsAlertUpdate { .. }
            | AdminCall::AnalyticsAlertDelete { .. }
            | AdminCall::DnsListUpload { .. }
            | AdminCall::DnsListPart { .. }
            | AdminCall::MyPosture
            | AdminCall::MyRequirements
            | AdminCall::ExplainSelf { .. }
            | AdminCall::ExitAdvertise { .. }
            | AdminCall::ExitWithdraw
            | AdminCall::UserCreate { .. }
            | AdminCall::UserRename { .. }
            | AdminCall::UserDelete { .. }
            | AdminCall::Groups { .. }
            | AdminCall::GroupCreate { .. }
            | AdminCall::GroupRename { .. }
            | AdminCall::GroupDelete { .. }
            | AdminCall::Devices { .. }
            | AdminCall::DeviceRename { .. }
            | AdminCall::DeviceRevoke { .. }
            | AdminCall::Resolve(_)
            | AdminCall::DirectoryCounts
            | AdminCall::GroupMembers { .. }
            | AdminCall::UserDevices { .. }
            | AdminCall::DnsGroups { .. }
            | AdminCall::DeviceRenew { .. }
            | AdminCall::UserSuspend { .. }
            | AdminCall::UserReactivate { .. }
            | AdminCall::Search { .. }
            | AdminCall::Invites
            | AdminCall::InviteCreate { .. }
            | AdminCall::InviteRevoke { .. }
            | AdminCall::Preview { .. }
            | AdminCall::Submit { .. }
            | AdminCall::Requests { .. }
            | AdminCall::Request { .. }
            | AdminCall::Approve { .. }
            | AdminCall::ApproveRevision { .. }
            | AdminCall::Reject { .. }
            | AdminCall::RejectRevision { .. }
            | AdminCall::Withdraw { .. }
            | AdminCall::RequestUpdate { .. }
            | AdminCall::DeviceApprove { .. }
            | AdminCall::DeviceReject { .. }
            | AdminCall::Tokens { .. }
            | AdminCall::Token { .. }
            | AdminCall::TokenActivity { .. }
            | AdminCall::TokenDelegable
            | AdminCall::TokenCreate { .. }
            | AdminCall::TokenClaim { .. }
            | AdminCall::TokenRevoke { .. }
            | AdminCall::Webhooks
            | AdminCall::Webhook { .. }
            | AdminCall::WebhookDeliveries { .. }
            | AdminCall::WebhookDelivery { .. }
            | AdminCall::WebhookCreate { .. }
            | AdminCall::WebhookUpdate { .. }
            | AdminCall::WebhookClaimSecret { .. }
            | AdminCall::WebhookSetEnabled { .. }
            | AdminCall::WebhookRotateSecret { .. }
            | AdminCall::WebhookDelete { .. }
            | AdminCall::WebhookTest { .. }
            | AdminCall::WebhookRetry { .. }
            | AdminCall::WebhookResume { .. }
            | AdminCall::Ask { .. }
            | AdminCall::Asks { .. }
            | AdminCall::AskAnswer { .. }
            | AdminCall::Scim
            | AdminCall::ScimGroups { .. }
            | AdminCall::ScimEvents { .. }
            | AdminCall::ScimPeople { .. }
            | AdminCall::ScimConnect { .. }
            | AdminCall::ScimRotate
            | AdminCall::ScimOnLeave { .. }
            | AdminCall::ScimDisconnect { .. }
            | AdminCall::ScimMap { .. }
            | AdminCall::ScimLink { .. } => Err(AdminError::Forbidden),
        }
    }

    /// Who owns the live `device` and which roles they hold.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::DeviceRevoked`], [`Error::Store`].
    pub async fn caller(&self, device: DeviceId) -> Result<Caller, Error> {
        let mut tx = self.store.read().await?;
        let found = self.load_live_device(&mut tx, device).await?;
        if found.expired {
            return Err(Error::ReauthenticationRequired(device));
        }
        if found.suspended {
            return Err(Error::UserSuspended(found.owner));
        }
        let roles = tx.roles_of(found.owner).await?;
        tx.commit().await?;
        Ok(Caller {
            via: Via::Session(device),
            user: found.owner,
            roles,
        })
    }

    /// Runs an admin call made from the session of `device`. `online` says
    /// whether a device holds a session now (for impact figures).
    pub async fn admin(
        &self,
        device: DeviceId,
        call: AdminCall,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
    ) -> AdminOutcome {
        match self.caller(device).await {
            Ok(caller) => self.admin_as(&caller, call, online).await,
            Err(error) => AdminOutcome {
                result: Err(refused(error)),
                notices: Vec::new(),
            },
        }
    }

    /// Runs an admin call for `caller` (a session's device owner, or an
    /// API token), recording non-versioned changes in the audit log.
    pub async fn admin_as(
        &self,
        caller: &Caller,
        call: AdminCall,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
    ) -> AdminOutcome {
        let mut notices = Vec::new();
        let audit = audited(&call);
        let kind = crate::metrics::variant_name(&call);
        let started = std::time::Instant::now();
        let actor = match caller.via {
            Via::Session(_) => crate::service::webhooks::Actor::User(caller.user),
            Via::Token(token) => crate::service::webhooks::Actor::Token(token),
        };
        // Boxed: one arm per call makes the future large.
        let result = crate::service::webhooks::acting(
            actor,
            Box::pin(self.call(caller, call, online, &mut notices)),
        )
        .await;
        if let (Ok(_), Some((action, subject))) = (&result, audit)
            && let Err(error) = self.record_audit(caller, action, &subject).await
        {
            tracing::error!(%error, action, "cannot record an admin action");
        }
        if result.is_err() {
            notices.clear();
        }
        self.metrics
            .admin_seconds
            .observe_duration([], started.elapsed());
        let outcome = match &result {
            Ok(_) => "ok",
            Err(error) => crate::metrics::variant_name(error),
        };
        self.metrics.admin_calls.inc([kind, outcome]);
        self.count_fact(
            acequia_core::control::admin::Dataset::AdminCalls,
            (&format!("{kind}/{outcome}"), ""),
            &[1],
        );
        AdminOutcome { result, notices }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per call keeps every authorisation check in one place"
    )]
    async fn call(
        &self,
        caller: &Caller,
        call: AdminCall,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
        notices: &mut Vec<Dispatch>,
    ) -> Result<AdminReply, AdminError> {
        match call {
            AdminCall::WhoAmI => self.who_am_i(caller).await,
            AdminCall::MyAccount => self.my_account(caller, online).await,
            AdminCall::AnalyticsSettings => self.analytics_settings_view(caller).await,
            AdminCall::AnalyticsQuery(query) => self.analytics_query(caller, query).await,
            AdminCall::AnalyticsExports {
                dataset,
                from_day,
                to_day,
            } => {
                self.analytics_exports(caller, dataset, from_day, to_day)
                    .await
            }
            AdminCall::AnalyticsExport { dataset, day } => {
                self.analytics_export(caller, dataset, day).await
            }
            AdminCall::AnalyticsDomains => self.analytics_domains_view(caller).await,
            AdminCall::AnalyticsMoreDomains => self.analytics_more_view(caller).await,
            AdminCall::AnalyticsExportParquet { dataset, day } => {
                self.analytics_export_parquet(caller, dataset, day).await
            }
            AdminCall::AnalyticsAlerts => self.analytics_alerts(caller).await,
            AdminCall::AnalyticsAlertCreate(spec) => {
                self.save_analytics_alert(caller, None, spec).await
            }
            AdminCall::AnalyticsAlertUpdate { id, spec } => {
                self.save_analytics_alert(caller, Some(id), spec).await
            }
            AdminCall::AnalyticsAlertDelete { id } => self.delete_analytics_alert(caller, id).await,
            AdminCall::Ask { subject, note } => self.ask(caller, subject, &note, notices).await,
            AdminCall::Asks { mailbox, skip } => self.ask_views(caller, mailbox, skip).await,
            AdminCall::AskAnswer {
                id,
                granted,
                reason,
            } => self.answer_ask(caller, id, granted, &reason, notices).await,
            AdminCall::Scim => self.scim_view(caller).await,
            AdminCall::ScimGroups { skip } => self.scim_group_views(caller, skip).await,
            AdminCall::ScimEvents { skip } => self.scim_event_views(caller, skip).await,
            AdminCall::ScimPeople { skip } => self.scim_people_views(caller, skip).await,
            AdminCall::ScimConnect { provider, on_leave } => {
                self.connect_scim(caller, provider, on_leave).await
            }
            AdminCall::ScimRotate => self.rotate_scim(caller).await,
            AdminCall::ScimOnLeave { on_leave } => self.set_scim_on_leave(caller, on_leave).await,
            AdminCall::ScimDisconnect { reactivate } => {
                self.disconnect_scim(caller, reactivate).await
            }
            AdminCall::ScimMap { group, to } => self.map_scim_group(caller, group, to).await,
            AdminCall::ScimLink { person, same } => {
                self.link_scim_person(caller, person, same).await
            }
            AdminCall::MyPosture => self.posture_view(caller.device()?).await,
            AdminCall::MyRequirements => Ok(self.own_requirements(caller.device()?).await?),
            AdminCall::ExplainSelf { target } => self.explain_self(caller, target).await,
            AdminCall::ExitAdvertise { region } => {
                self.advertise_exit(caller, &region, notices).await
            }
            AdminCall::ExitWithdraw => self.withdraw_exit(caller).await,
            AdminCall::Users { query, cursor } => {
                caller.require(Permission::Read)?;
                self.user_views(&query, cursor).await
            }
            AdminCall::UserCreate { name } => {
                caller.require(Permission::People)?;
                self.admin_create_user(&name).await
            }
            AdminCall::UserRename { user, name } => {
                caller.require(Permission::People)?;
                self.admin_rename_user(user, &name, caller.reach()).await
            }
            AdminCall::UserDelete { user } => {
                caller.require(Permission::People)?;
                self.delete_member(user).await?;
                Ok(AdminReply::Done)
            }
            AdminCall::Groups { query, cursor } => {
                caller.require(Permission::Read)?;
                self.group_views(&query, cursor).await
            }
            AdminCall::GroupCreate { name } => {
                caller.require(Permission::People)?;
                self.admin_create_group(&name).await
            }
            AdminCall::GroupRename { group, name } => {
                caller.require(Permission::People)?;
                self.admin_rename_group(group, &name, caller.reach()).await
            }
            AdminCall::GroupDelete { group } => {
                caller.require(Permission::People)?;
                self.delete_group_within(group, caller.reach())
                    .await
                    .map_err(refused)?;
                Ok(AdminReply::Done)
            }
            AdminCall::Devices { query, cursor } => {
                caller.require(Permission::Read)?;
                self.device_views(&query, cursor).await
            }
            AdminCall::Resolve(refs) => {
                caller.require(Permission::Read)?;
                self.resolve(refs).await
            }
            AdminCall::DirectoryCounts => {
                caller.require(Permission::Read)?;
                self.directory_counts().await
            }
            AdminCall::GroupMembers { group, skip } => {
                caller.require(Permission::Read)?;
                self.group_member_views(group, skip).await
            }
            AdminCall::UserDevices { user, skip } => {
                caller.require(Permission::Read)?;
                self.user_device_views(user, skip).await
            }
            AdminCall::DnsGroups { skip } => {
                caller.require(Permission::Read)?;
                self.dns_group_views(skip).await
            }
            AdminCall::DeviceRename { device, name } => {
                caller.require(Permission::People)?;
                let renamed = self
                    .rename_device_within(device, name, caller.reach())
                    .await
                    .map_err(refused)?;
                self.device_view(renamed).await
            }
            AdminCall::Reauthentication => {
                caller.require(Permission::Read)?;
                self.reauthentication_view().await
            }
            AdminCall::DeviceRenew { device } => {
                caller.require(Permission::People)?;
                // Renewing is someone else vouching for the person.
                if self.owns(caller, device).await? {
                    return Err(AdminError::Forbidden);
                }
                let renewed = self
                    .renew_device_within(device, caller.reach())
                    .await
                    .map_err(refused)?;
                self.device_view(renewed).await
            }
            AdminCall::SuspendedUsers { cursor } => {
                caller.require(Permission::Read)?;
                self.suspended_views(cursor).await
            }
            AdminCall::IdentityProviders => {
                caller.require(Permission::Read)?;
                self.identity_provider_views().await
            }
            AdminCall::UserSuspend { user } => {
                caller.require(Permission::People)?;
                if user == caller.user {
                    return Err(AdminError::Forbidden);
                }
                self.suspend_user_within(user, caller.reach())
                    .await
                    .map_err(refused)?;
                Ok(AdminReply::Done)
            }
            AdminCall::UserReactivate { user } => {
                caller.require(Permission::People)?;
                self.reactivate_user_within(user, caller.reach())
                    .await
                    .map_err(refused)?;
                Ok(AdminReply::Done)
            }
            AdminCall::DeviceRevoke { device } => {
                caller.require(Permission::People)?;
                let revoked = self
                    .revoke_device_within(device, caller.reach())
                    .await
                    .map_err(refused)?;
                self.device_view(revoked).await
            }
            AdminCall::Posture { device } => {
                if !caller.may(Permission::Read) && !self.owns(caller, device).await? {
                    return Err(AdminError::Forbidden);
                }
                self.posture_view(device).await
            }
            AdminCall::Search {
                query,
                scope,
                limit,
            } => {
                caller.require(Permission::Read)?;
                self.search(&query, scope, limit).await
            }
            AdminCall::Invites => {
                caller.require(Permission::Read)?;
                self.invite_views().await
            }
            AdminCall::InviteCreate {
                target,
                max_uses,
                ttl_secs,
                groups,
                approval,
            } => {
                caller.require(Permission::People)?;
                self.admin_create_invite(
                    caller,
                    target,
                    max_uses,
                    ttl_secs,
                    groups,
                    approval,
                    &super::invites::InviteOrigin::default(),
                )
                .await
            }
            AdminCall::PendingDevices => {
                caller.require(Permission::Read)?;
                self.pending_device_views().await
            }
            AdminCall::DeviceApprove { device } => {
                caller.require(Permission::People)?;
                self.admin_decide_device(caller, device, true, notices)
                    .await
            }
            AdminCall::DeviceReject { device } => {
                caller.require(Permission::People)?;
                self.admin_decide_device(caller, device, false, notices)
                    .await
            }
            AdminCall::InviteRevoke { invite } => {
                caller.require(Permission::People)?;
                if invite.org() != self.org {
                    return Err(AdminError::NotFound);
                }
                self.revoke_invite(invite).await.map_err(refused)?;
                Ok(AdminReply::Done)
            }
            AdminCall::Rules {
                filter,
                query,
                cursor,
            } => {
                caller.require(Permission::Read)?;
                self.rule_views(filter, &query, cursor).await
            }
            AdminCall::Rule { id } => {
                caller.require(Permission::Read)?;
                self.rule_view(id).await
            }
            AdminCall::Preview {
                change,
                base_version,
            } => self.preview(caller, change, base_version, online).await,
            AdminCall::Submit {
                change,
                base_version,
                note,
            } => {
                self.submit(caller, change, base_version, &note, online, notices)
                    .await
            }
            AdminCall::Requests { mailbox } => self.request_views(caller, mailbox).await,
            AdminCall::Request { id } => self.request_detail(caller, id, online).await,
            // A request never updated is at revision 0.
            AdminCall::Approve { id } => self.approve(caller, id, 0, online, notices).await,
            AdminCall::ApproveRevision { id, revision } => {
                self.approve(caller, id, revision, online, notices).await
            }
            AdminCall::Reject { id, reason } => self.reject(caller, id, &reason, 0, notices).await,
            AdminCall::RejectRevision {
                id,
                reason,
                revision,
            } => self.reject(caller, id, &reason, revision, notices).await,
            AdminCall::Withdraw { id } => self.withdraw(caller, id).await,
            AdminCall::RequestUpdate {
                id,
                change,
                base_version,
            } => {
                self.update_request(caller, id, change, base_version, online, notices)
                    .await
            }
            AdminCall::Explain { from, to, port, at } => {
                caller.require(Permission::Read)?;
                self.explain_pair(from, to, port, at).await
            }
            AdminCall::ExplainExit { from, exit, at } => {
                caller.require(Permission::Read)?;
                self.explain_exit_pair(from, exit, at).await
            }
            AdminCall::History {
                before,
                rule,
                author,
            } => {
                caller.require(Permission::Read)?;
                self.history(before, rule, author).await
            }
            AdminCall::Version { version } => {
                caller.require(Permission::Read)?;
                self.version_view(version).await
            }
            AdminCall::Roles => self.role_views().await,
            AdminCall::ExitNodes => {
                caller.require(Permission::Read)?;
                self.exit_views(online).await
            }
            AdminCall::DnsProfiles => {
                caller.require(Permission::Read)?;
                self.dns_profile_views().await
            }
            AdminCall::DnsProfileCreate { profile } => {
                caller.require(Permission::Network)?;
                self.create_dns_profile(profile).await
            }
            AdminCall::DnsLists => {
                caller.require(Permission::Read)?;
                self.dns_list_views().await
            }
            AdminCall::DnsRules => {
                caller.require(Permission::Read)?;
                self.dns_rule_views().await
            }
            AdminCall::DnsRulesTelling => {
                caller.require(Permission::Read)?;
                self.dns_rules_telling().await
            }
            AdminCall::DnsFilterLock => {
                caller.require(Permission::Read)?;
                self.dns_filter_lock_view().await
            }
            AdminCall::DnsFilterLockSet { lock } => {
                caller.require(Permission::Owner)?;
                self.set_dns_filter_lock(lock).await
            }
            AdminCall::DnsExplain { who, name } => {
                caller.require(Permission::Read)?;
                self.explain_dns(who, &name, Some(caller.user)).await
            }
            AdminCall::DnsGroupFilter { group } => {
                caller.require(Permission::Read)?;
                self.dns_group_filter_view(group).await
            }
            AdminCall::DnsListUpload {
                blake3,
                size,
                index,
                data,
            } => {
                caller.require(Permission::Network)?;
                self.upload_dns_list(blake3, size, index, &data).await
            }
            AdminCall::DnsListRefresh { id } => {
                caller.require(Permission::Network)?;
                self.refresh_dns_list(id).await
            }
            AdminCall::DnsListPart { blake3, index } => {
                self.dns_list_part(caller.device()?, blake3, index).await
            }
            AdminCall::DnsGroup { group } => {
                caller.require(Permission::Read)?;
                self.dns_group_view(group).await
            }
            AdminCall::Shares => {
                caller.require(Permission::Read)?;
                self.share_views().await
            }
            AdminCall::Settings => {
                caller.require(Permission::Read)?;
                self.settings_view().await
            }
            AdminCall::SettingsSet { settings } => {
                caller.require(Permission::Owner)?;
                self.set_settings(settings).await
            }
            AdminCall::Tokens { state, cursor } => self.token_views(caller, state, cursor).await,
            AdminCall::Token { id } => self.token_detail(caller, id).await,
            AdminCall::TokenActivity { id, before } => {
                self.token_activity(caller, id, before).await
            }
            AdminCall::TokenDelegable => self.token_delegable(caller).await,
            AdminCall::TokenCreate { spec, note } => {
                self.create_token(caller, spec, &note, online, notices)
                    .await
            }
            AdminCall::TokenClaim { id } => self.claim_token(caller, id).await,
            AdminCall::TokenRevoke { id, reason } => self.revoke_token(caller, id, &reason).await,
            AdminCall::Webhooks => self.webhook_views(caller).await,
            AdminCall::Webhook { id } => self.webhook_detail(caller, id).await,
            AdminCall::WebhookDeliveries { id, state, before } => {
                self.webhook_deliveries(caller, id, state, before).await
            }
            AdminCall::WebhookDelivery { webhook, id } => {
                self.webhook_delivery(caller, webhook, &id).await
            }
            AdminCall::WebhookCreate { spec, note } => {
                self.create_webhook(caller, spec, &note, online, notices)
                    .await
            }
            AdminCall::WebhookUpdate { id, changes, note } => {
                self.update_webhook_call(caller, id, changes, &note, online, notices)
                    .await
            }
            AdminCall::WebhookClaimSecret { id } => self.claim_webhook_secret(caller, id).await,
            AdminCall::WebhookSetEnabled { id, enabled } => {
                self.set_webhook_enabled(caller, id, enabled).await
            }
            AdminCall::WebhookRotateSecret { id } => self.rotate_webhook_secret(caller, id).await,
            AdminCall::WebhookDelete { id } => self.delete_webhook_call(caller, id).await,
            AdminCall::WebhookTest { id } => self.test_webhook_call(caller, id).await,
            AdminCall::WebhookRetry { webhook, id } => {
                self.retry_webhook_delivery(caller, webhook, &id).await
            }
            AdminCall::WebhookResume { id } => self.resume_webhook(caller, id).await,
        }
    }

    async fn who_am_i(&self, caller: &Caller) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        let user = self
            .load_user(&mut tx, caller.user)
            .await
            .map_err(refused)?;
        let version = tx
            .policy(self.org)
            .await
            .map_err(Error::from)
            .map_err(refused)?
            .map_or(0, |policy| policy.version);
        tx.commit().await?;
        Ok(AdminReply::WhoAmI(WhoAmI {
            user: caller.user,
            name: user.name.to_string(),
            roles: caller.roles.iter().copied().collect(),
            device: caller.device()?,
            policy_version: version,
        }))
    }

    async fn my_account(
        &self,
        caller: &Caller,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
    ) -> Result<AdminReply, AdminError> {
        let this = caller.device()?;
        let mut tx = self.store.read().await?;
        let user = self
            .load_user(&mut tx, caller.user)
            .await
            .map_err(refused)?;
        let email = tx
            .contact_email(caller.user)
            .await
            .map_err(Error::from)
            .map_err(refused)?;
        let devices = tx
            .devices_owned_by(caller.user)
            .await
            .map_err(Error::from)
            .map_err(refused)?;
        tx.commit().await?;
        let (guest, provider) = match &user.kind {
            UserKind::Placeholder => (true, None),
            UserKind::Member { identity } => (
                false,
                identity
                    .as_ref()
                    .and_then(|identity| self.provider_name(&identity.provider)),
            ),
        };
        Ok(AdminReply::MyAccount(MyAccount {
            user: caller.user,
            name: user.name.to_string(),
            guest,
            provider,
            email,
            devices: devices
                .into_iter()
                .map(|device| MyDevice {
                    id: device.id,
                    name: device.name,
                    created_at: device.created_at.0,
                    online: online(device.id),
                    pending: device.pending,
                    this: device.id == this,
                })
                .collect(),
        }))
    }

    async fn record_audit(
        &self,
        caller: &Caller,
        action: &str,
        subject: &str,
    ) -> Result<(), Error> {
        let mut tx = self.store.write().await?;
        tx.audit_token(caller.user, caller.token(), action, subject, self.now())
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// The latest admin actions that are not policy versions, newest
    /// first: when, who, what and on what.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn audit_log(
        &self,
        limit: usize,
    ) -> Result<Vec<(crate::model::Timestamp, UserId, String, String)>, Error> {
        let mut tx = self.store.read().await?;
        let log = tx.audit_log(self.org, limit).await?;
        tx.commit().await?;
        Ok(log)
    }

    async fn reauthentication_view(&self) -> Result<AdminReply, AdminError> {
        let view = self.reauthentication().await.map_err(refused)?;
        Ok(AdminReply::Reauthentication(Box::new(view)))
    }

    async fn suspended_views(&self, cursor: Option<UserId>) -> Result<AdminReply, AdminError> {
        let people = self.suspended_users().await.map_err(refused)?;
        let start = cursor
            .and_then(|cursor| people.iter().position(|person| person.user == cursor))
            .map_or(0, |at| at + 1);
        Ok(AdminReply::SuspendedUsers(
            people.into_iter().skip(start).take(PAGE_MAX).collect(),
        ))
    }

    async fn identity_provider_views(&self) -> Result<AdminReply, AdminError> {
        let mut views = self.identity_providers();
        let mut tx = self.store.read().await?;
        for view in &mut views {
            view.users = tx.count_users_of(self.org, &view.issuer).await?;
        }
        tx.commit().await?;
        Ok(AdminReply::IdentityProviders(views))
    }

    /// Whether the caller owns `device`.
    async fn owns(&self, caller: &Caller, device: DeviceId) -> Result<bool, AdminError> {
        if device.org() != self.org {
            return Ok(false);
        }
        let mut tx = self.store.read().await?;
        let found = tx.device(device).await?;
        tx.commit().await?;
        Ok(found.is_some_and(|found| found.owner == caller.user))
    }

    /// The devices a notice for `audience` goes to.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn audience(&self, audience: &Audience) -> Result<Vec<DeviceId>, Error> {
        let mut tx = self.store.read().await?;
        let users: BTreeSet<UserId> = match audience {
            Audience::Device(device) => {
                tx.commit().await?;
                return Ok(vec![*device]);
            }
            Audience::Users(users) => users.clone(),
            Audience::Admins => tx
                .role_members(self.org)
                .await?
                .into_iter()
                .map(|(_, user, _)| user)
                .collect(),
            Audience::Approvers { role, except } => tx
                .role_members(self.org)
                .await?
                .into_iter()
                .filter(|(held, user, _)| {
                    (held == role || *held == Role::Owner) && Some(*user) != *except
                })
                .map(|(_, user, _)| user)
                .collect(),
        };
        let devices = tx.live_devices_of(self.org, &users).await?;
        tx.commit().await?;
        Ok(devices)
    }
}
