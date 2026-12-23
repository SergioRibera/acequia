//! The admin side of the interface over the coordinator's admin API,
//! relayed by the client service (design/policy-editor.md section 9).
//!
//! Every call acts as the device's owner; the coordinator decides by their
//! roles. Screens hold small ids ([`super::state::Ids`]) and names
//! ([`super::state::Directory`], read by id as they are needed and reused
//! for a few seconds); this module turns them into the coordinator's ids
//! and back. Lists are read a page at a time.

use acequia_i18n::t;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Instant;

mod analytics;
mod asks;
mod integrations;
mod scim;

pub(super) use analytics::*;
pub(super) use asks::*;
pub(super) use integrations::*;
pub(super) use scim::*;

use acequia_core::control::admin::{
    self as core, AdminCall, AdminReply, PAGE_MAX, RequestBox, Role as CoreRole, WhoAmI,
};
use acequia_ipc::{Client, ClientError, IpcError};

use super::convert::{self, Names, ago, app_check, app_kind, initials, now};
use super::state::{Context, Directory, Refs, RuleSlot};
use super::summary;
use crate::backend::mock::describe_ports;
use crate::backend::types::{
    self as app, AdminOverview, BlockList, ChangeRequest, DevicePosture, DnsAdmin, DnsGroup,
    DnsProfile, ExitApproval, ExitNodeAdmin, Explanation, GroupDetail, GroupSummary, HistoryFilter,
    Invite, InviteFor, InviteState, InviteUses, Mailbox, Moment, MyDevice, NewInvite, Page,
    PickScope, PolicyVersion, PostureCheck, PostureItem, Preview, RequestDetail, RequestStatus,
    Role, RoleDetail, RoleMember, RoleSummary, Rule, RuleFilter, RuleList, SearchHit,
    SearchResults, SelfExplanation, Share, StaleInfo, Submitted, Target, TargetKind, UserDetail,
    UserState, UserSummary,
};
use crate::backend::{BackendError, IdentitySettings, Pending, Provider};

/// Times a conversion is repeated for the entries it still lacks: what a
/// round reads may name others (a device its owner, a person their groups).
const RESOLVE_ROUNDS: usize = 5;

/// The interface's words for a failed relay.
pub(super) fn client_error(error: ClientError) -> BackendError {
    match error {
        ClientError::Transport(error) if error.is_timeout() => BackendError::TimedOut,
        ClientError::Transport(_) | ClientError::Codec(_) => BackendError::ServiceDown,
        ClientError::Service(IpcError::Denied) => BackendError::Denied,
        ClientError::Service(IpcError::Offline) => BackendError::CoordinatorUnreachable,
        ClientError::Service(IpcError::Timeout) => BackendError::TimedOut,
        ClientError::Service(IpcError::Admin(error)) => convert::refusal(&error),
        ClientError::Service(other) => BackendError::Refused(other.to_string()),
    }
}

fn unexpected() -> BackendError {
    BackendError::Refused(t!("backend-unexpected-answer-from-coordinator").into())
}

/// A page as the coordinator cut it: a full one may have more after it.
const fn page<T>(items: Vec<T>) -> Page<T> {
    Page {
        more: items.len() >= PAGE_MAX,
        items,
    }
}

fn unknown() -> BackendError {
    BackendError::Refused(t!("backend-it-no-longer-exists").into())
}

const fn core_role(role: Role) -> CoreRole {
    match role {
        Role::Owner => CoreRole::Owner,
        Role::NetworkAdmin => CoreRole::NetworkAdmin,
        Role::PeopleAdmin => CoreRole::PeopleAdmin,
        Role::Auditor => CoreRole::Auditor,
    }
}

pub(super) const fn app_role(role: CoreRole) -> Role {
    match role {
        CoreRole::Owner => Role::Owner,
        CoreRole::NetworkAdmin => Role::NetworkAdmin,
        CoreRole::PeopleAdmin => Role::PeopleAdmin,
        CoreRole::Auditor => Role::Auditor,
    }
}

/// Relays admin calls; cheap to clone into each future.
#[derive(Clone)]
pub(super) struct Admin {
    pub(super) client: Client,
    pub(super) ctx: Arc<Context>,
}

impl Admin {
    /// Wraps `work` for the interface's executor.
    fn run<T: 'static>(
        &self,
        work: impl AsyncFnOnce(Self) -> Result<T, BackendError> + 'static,
    ) -> Pending<T> {
        let this = self.clone();
        Box::pin(async move { work(this).await })
    }

    async fn call(&self, call: AdminCall) -> Result<AdminReply, BackendError> {
        self.client.admin_async(call).await.map_err(client_error)
    }

    /// A decision on a request at the revision seen: a refusal naming the
    /// request's current revision means its author updated it since.
    async fn decide(&self, call: AdminCall) -> Result<AdminReply, BackendError> {
        let reply = self.client.admin_async(call).await;
        self.ctx.invalidate();
        reply.map_err(|error| match error {
            ClientError::Service(IpcError::Admin(core::AdminError::StaleBase { current })) => {
                BackendError::RequestChanged { revision: current }
            }
            other => client_error(other),
        })
    }

    /// `error` for a change reaching `user`: people admins may not change
    /// a role holder, and a role holder is deleted only without roles.
    fn person_refusal(&self, user: acequia_core::UserId, error: BackendError) -> BackendError {
        let holds_role = self.ctx.directory().roles.iter().any(|m| m.user == user);
        match error {
            BackendError::Denied if holds_role => {
                BackendError::Refused(t!("backend-they-have-admin-role-only-owner").into())
            }
            BackendError::Invalid(_) if holds_role => {
                BackendError::Refused(t!("backend-they-have-admin-role-remove-it").into())
            }
            other => other,
        }
    }

    async fn done(&self, call: AdminCall) -> Result<(), BackendError> {
        match self.call(call).await? {
            AdminReply::Done => {
                self.ctx.invalidate();
                Ok(())
            }
            _ => Err(unexpected()),
        }
    }

    /// Who the device's owner is (reused for a minute).
    pub(super) async fn me(&self) -> Result<WhoAmI, BackendError> {
        {
            let account = self.ctx.account();
            if account.fresh()
                && let Some(me) = account.me.clone()
            {
                return Ok(me);
            }
        }
        let me = match self.call(AdminCall::WhoAmI).await {
            Ok(AdminReply::WhoAmI(me)) => me,
            Ok(_) => return Err(unexpected()),
            Err(error) => {
                // Not the operator, or no coordinator: no roles for a while
                // rather than asking again on every status.
                self.ctx.forget_account();
                return Err(error);
            }
        };
        let approvals = if me.roles.is_empty() {
            0
        } else {
            match self
                .call(AdminCall::Requests {
                    mailbox: RequestBox::ToApprove,
                })
                .await?
            {
                AdminReply::Requests(requests) => u32::try_from(
                    requests
                        .iter()
                        .filter(|r| {
                            matches!(
                                r.status,
                                core::RequestStatus::Pending | core::RequestStatus::Stale
                            )
                        })
                        .count(),
                )
                .unwrap_or(u32::MAX),
                _ => 0,
            }
        };
        let mut account = self.ctx.account();
        account.me = Some(me.clone());
        account.approvals = approvals;
        account.loaded = Some(Instant::now());
        drop(account);
        Ok(me)
    }

    /// Reads what every conversion needs (exit nodes, role holders, sizes)
    /// unless it is fresh, and forgets the entries read before. Members may
    /// read none of it.
    pub(super) async fn directory(&self) -> Result<(), BackendError> {
        if self.ctx.directory().fresh() {
            return Ok(());
        }
        let mut dir = Directory::default();
        match self.call(AdminCall::ExitNodes).await {
            Ok(AdminReply::ExitNodes(exits)) => {
                dir.exits = exits.into_iter().map(|e| (e.device, e)).collect();
            }
            Ok(_) => return Err(unexpected()),
            Err(BackendError::Denied) => {}
            Err(error) => return Err(error),
        }
        match self.call(AdminCall::DirectoryCounts).await {
            Ok(AdminReply::DirectoryCounts(counts)) => dir.counts = counts,
            Ok(_) => return Err(unexpected()),
            Err(BackendError::Denied) => {}
            Err(error) => return Err(error),
        }
        if let AdminReply::Roles(roles) = self.call(AdminCall::Roles).await? {
            dir.roles = roles;
        }
        dir.suspended = self.suspended().await;
        dir.loaded = Some(Instant::now());
        *self.ctx.directory() = dir;
        Ok(())
    }

    /// Everyone suspended; nobody when the coordinator predates suspension,
    /// so its other screens still work.
    async fn suspended(&self) -> HashSet<acequia_core::UserId> {
        let mut found = HashSet::new();
        let mut cursor = None;
        loop {
            let people = match self.call(AdminCall::SuspendedUsers { cursor }).await {
                Ok(AdminReply::SuspendedUsers(people)) => people,
                Ok(_) => return found,
                Err(error) => {
                    log::debug!("who is suspended is not known: {error}");
                    return found;
                }
            };
            cursor = people.last().map(|person| person.user);
            let full = people.len() >= PAGE_MAX;
            found.extend(people.into_iter().map(|person| person.user));
            if !full {
                return found;
            }
        }
    }

    /// Converts with the directory and the small ids. `convert` runs again
    /// after reading the entries it looked up and the directory did not
    /// hold, so what it returns names everything the coordinator could
    /// name; the rest shows as short ids.
    pub(super) async fn names<R>(
        &self,
        org: Option<acequia_core::OrgId>,
        mut convert: impl FnMut(&mut Names<'_>) -> R,
    ) -> R {
        let mut round = 0;
        loop {
            round += 1;
            let (converted, wanted) = {
                let domain = self.ctx.domain();
                let dir = self.ctx.directory();
                let mut ids = self.ctx.ids();
                let converted = convert(&mut Names {
                    dir: &dir,
                    ids: &mut ids,
                    domain: &domain,
                    org,
                });
                (converted, dir.take_wanted())
            };
            if wanted.is_empty() || round == RESOLVE_ROUNDS || !self.resolve(wanted).await {
                return converted;
            }
        }
    }

    /// Reads the entries behind `wanted`; false when the coordinator did
    /// not answer or the caller may not read them.
    async fn resolve(&self, mut wanted: Refs) -> bool {
        while let Some(refs) = wanted.next() {
            match self.call(AdminCall::Resolve(refs.clone())).await {
                Ok(AdminReply::Resolved(found)) => self.ctx.directory().learn(refs, *found),
                Ok(_) => return false,
                Err(error) => {
                    log::debug!("names could not be read: {error}");
                    return false;
                }
            }
        }
        true
    }

    /// The names in a group after the first `skip`, and how many there are.
    async fn member_names(
        &self,
        group: acequia_core::GroupId,
        skip: usize,
    ) -> Result<(Vec<String>, u32), BackendError> {
        let skip = u32::try_from(skip).unwrap_or(u32::MAX);
        match self.call(AdminCall::GroupMembers { group, skip }).await? {
            AdminReply::GroupMembers { members, total } => {
                Ok((members.into_iter().map(|m| m.name).collect(), total))
            }
            _ => Err(unexpected()),
        }
    }

    /// Every rule, page by page, with the policy version.
    async fn all_rules(
        &self,
        filter: core::RuleFilter,
        query: &str,
    ) -> Result<(Vec<core::RuleSummary>, u64), BackendError> {
        let mut rules = Vec::new();
        loop {
            let AdminReply::Rules {
                rules: page,
                version,
            } = self
                .call(AdminCall::Rules {
                    filter,
                    query: query.to_owned(),
                    cursor: u32::try_from(rules.len()).unwrap_or(u32::MAX),
                })
                .await?
            else {
                return Err(unexpected());
            };
            let full = page.len() >= PAGE_MAX;
            rules.extend(page);
            if !full {
                return Ok((rules, version));
            }
        }
    }

    /// Names of the current rules, for changes that carry only an id; none
    /// when the list cannot be read.
    async fn rule_names(&self) -> summary::RuleNames {
        self.all_rules(core::RuleFilter::All, "")
            .await
            .map(|(rules, _)| summary::rule_names(&rules))
            .unwrap_or_default()
    }

    fn remote_device(&self, id: app::DeviceId) -> Result<acequia_core::DeviceId, BackendError> {
        self.ctx.ids().devices.remote(id.0).ok_or_else(unknown)
    }

    fn remote_user(&self, id: app::UserId) -> Result<acequia_core::UserId, BackendError> {
        self.ctx.ids().users.remote(id.0).ok_or_else(unknown)
    }

    fn remote_group(&self, id: app::GroupId) -> Result<acequia_core::GroupId, BackendError> {
        self.ctx.ids().groups.remote(id.0).ok_or_else(unknown)
    }

    fn remote_request(
        &self,
        id: app::RequestId,
    ) -> Result<acequia_core::ChangeRequestId, BackendError> {
        self.ctx.ids().requests.remote(id.0).ok_or_else(unknown)
    }

    fn remote_rule(&self, id: app::RuleId) -> Result<acequia_core::RuleId, BackendError> {
        let slot = self.ctx.ids().rules.remote(id.0);
        match slot {
            Some(RuleSlot::Id(id)) => Ok(id),
            Some(RuleSlot::Unassigned(_)) | None => Err(unknown()),
        }
    }

    /// The role a change of rules is made as: network admin when held,
    /// owner otherwise.
    fn acting_role(me: &WhoAmI) -> CoreRole {
        if me.roles.contains(&CoreRole::NetworkAdmin) {
            CoreRole::NetworkAdmin
        } else {
            CoreRole::Owner
        }
    }

    /// Applies or requests one change of the coordinator's form.
    async fn submit_core(
        &self,
        change: core::Change,
        note: String,
    ) -> Result<core::Submitted, BackendError> {
        let base_version = self.me().await?.policy_version;
        let reply = self
            .call(AdminCall::Submit {
                change,
                base_version,
                note,
            })
            .await;
        self.ctx.invalidate();
        match reply? {
            AdminReply::Submitted(submitted) => Ok(submitted),
            _ => Err(unexpected()),
        }
    }
}

// ----------------------------------------------------------------- directory

pub(super) fn admin_overview(admin: &Admin) -> Pending<AdminOverview> {
    admin.run(async |a| {
        a.directory().await?;
        let me = a.me().await?;
        let rules = a
            .all_rules(core::RuleFilter::All, "")
            .await
            .map_or(0, |(rules, _)| rules.len());
        let invites = match a.call(AdminCall::Invites).await {
            Ok(AdminReply::Invites(invites)) => invites
                .iter()
                .filter(|i| i.status == core::InviteStatus::Active)
                .count(),
            _ => 0,
        };
        let shares = match a.call(AdminCall::Shares).await {
            Ok(AdminReply::Shares(shares)) => shares.len(),
            _ => 0,
        };
        let waiting = match a.call(AdminCall::PendingDevices).await {
            Ok(AdminReply::PendingDevices(pending)) => pending.len(),
            _ => 0,
        };
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        // Not known when the coordinator predates the call.
        let providers = match a.call(AdminCall::IdentityProviders).await {
            Ok(AdminReply::IdentityProviders(providers)) => Some(count(providers.len())),
            _ => None,
        };
        // Only a full page is not counted to the end: the badge says enough.
        let asks = match a
            .call(AdminCall::Asks {
                mailbox: core::AskBox::Pending,
                skip: 0,
            })
            .await
        {
            Ok(AdminReply::Asks(asks)) => Some(count(asks.len())),
            _ => None,
        };
        let dir = a.ctx.directory();
        let approvals = a.ctx.account().approvals;
        Ok(AdminOverview {
            approvals: count(waiting),
            active_invites: count(invites),
            users: dir.counts.users,
            groups: dir.counts.groups,
            rules: count(rules),
            requests: if me.roles.is_empty() { 0 } else { approvals },
            dns_lists: dir.counts.blocklists,
            // The coordinator reports no relay health and has no federation
            // yet.
            infra_warnings: None,
            providers,
            federations: None,
            asks,
            exit_nodes: count(
                dir.exits
                    .values()
                    .filter(|exit| exit.state == core::ExitState::Approved)
                    .count(),
            ),
            shares: count(shares),
        })
    })
}

/// The identity providers, for reading: they are set in the coordinator's
/// configuration.
pub(super) fn identity(admin: &Admin) -> Pending<IdentitySettings> {
    admin.run(async |a| {
        let reply = a.call(AdminCall::IdentityProviders).await?;
        let AdminReply::IdentityProviders(providers) = reply else {
            return Err(unexpected());
        };
        Ok(IdentitySettings {
            providers: providers.iter().map(provider).collect(),
            invites_without_account: true,
        })
    })
}

fn provider(view: &core::IdentityProviderView) -> Provider {
    let place = if view.domains.is_empty() {
        let issuer = view.issuer.strip_prefix("oauth2:").unwrap_or(&view.issuer);
        issuer.strip_prefix("https://").unwrap_or(issuer).to_owned()
    } else {
        view.domains.join(", ")
    };
    Provider {
        name: view.name.to_string(),
        detail: t!("admin-provider-detail", place = place, count = view.users),
    }
}

pub(super) fn invites(admin: &Admin) -> Pending<Vec<Invite>> {
    admin.run(async |a| {
        a.directory().await?;
        let AdminReply::Invites(invites) = a.call(AdminCall::Invites).await? else {
            return Err(unexpected());
        };
        Ok(a.names(None, |n| {
            invites
                .iter()
                .map(|invite| invite_view(n, invite, String::new()))
                .collect()
        })
        .await)
    })
}

fn invite_view(n: &mut Names<'_>, invite: &core::InviteView, code: String) -> Invite {
    // Listed invites have no code (it is shown once): `aq-` and its first
    // group, which come from the invite's id alone, tell them apart.
    let code = if code.is_empty() {
        acequia_core::InviteCode::from_parts(invite.id.local(), [0; 20])
            .to_string()
            .get(..11)
            .unwrap_or_default()
            .to_owned()
    } else {
        code
    };
    Invite {
        id: n.ids.invite(invite.id),
        code,
        link: None,
        target: invite
            .user
            .map_or_else(|| t!("backend-guest").to_owned(), |u| n.dir.user_name(u)),
        groups: invite
            .groups
            .iter()
            .map(|group| n.dir.group_name(*group))
            .collect(),
        used: invite.uses,
        uses: match invite.max_uses {
            None => InviteUses::Unlimited,
            Some(1) => InviteUses::One,
            Some(n) => InviteUses::Many(n),
        },
        // Whole days left, counting a started one: a week-long invite reads
        // "7 días" until a full day has passed.
        expires_days: i32::try_from(
            invite
                .expires_at
                .saturating_sub(now())
                .saturating_add(86_399)
                / 86_400,
        )
        .unwrap_or(i32::MAX),
        state: match invite.status {
            core::InviteStatus::Active => InviteState::Active,
            core::InviteStatus::Exhausted => InviteState::Used,
            core::InviteStatus::Expired => InviteState::Expired,
            core::InviteStatus::Revoked => InviteState::Revoked,
        },
        needs_approval: invite.approval,
    }
}

pub(super) fn create_invite(admin: &Admin, invite: NewInvite) -> Pending<Invite> {
    admin.run(async move |a| {
        // Groups the screens hold by small id; one gone from the directory
        // since the picker showed it is refused rather than dropped.
        let mut groups = Vec::with_capacity(invite.groups.len());
        for group in &invite.groups {
            let Some(id) = a.ctx.ids().groups.remote(group.0) else {
                return Err(BackendError::Refused(
                    t!("backend-one-of-groups-no-longer-exists").into(),
                ));
            };
            groups.push(id);
        }
        let target = match invite.target {
            InviteFor::Guest => core::InviteTargetSpec::Guest,
            InviteFor::NewPerson(name) if name.trim().is_empty() => core::InviteTargetSpec::Guest,
            InviteFor::NewPerson(name) => {
                core::InviteTargetSpec::Placeholder(name.trim().to_owned())
            }
            InviteFor::Existing(user) => {
                let Some(id) = a.ctx.ids().users.remote(user.0) else {
                    return Err(BackendError::Refused(
                        t!("backend-that-person-is-no-longer-on").into(),
                    ));
                };
                core::InviteTargetSpec::User(id)
            }
        };
        let max_uses = match invite.uses {
            InviteUses::One => Some(1),
            InviteUses::Many(n) => Some(n),
            InviteUses::Unlimited => None,
        };
        let AdminReply::Invite {
            invite: view,
            code,
            link,
            ..
        } = a
            .call(AdminCall::InviteCreate {
                target,
                max_uses,
                ttl_secs: invite.expires_days.saturating_mul(86_400),
                groups,
                approval: invite.needs_approval,
            })
            .await?
        else {
            return Err(unexpected());
        };
        a.ctx.invalidate();
        a.directory().await?;
        let mut created = a
            .names(None, |n| invite_view(n, &view, code.to_string()))
            .await;
        created.link = link.map(|link| link.to_string());
        Ok(created)
    })
}

/// Revokes an invitation: its code stops working at once (A05).
pub(super) fn revoke_invite(admin: &Admin, id: app::InviteId) -> Pending<()> {
    admin.run(async move |a| {
        let Some(invite) = a.ctx.ids().invites.remote(id.0) else {
            return Err(unknown());
        };
        a.done(AdminCall::InviteRevoke { invite }).await
    })
}

/// A03: devices registered with an invitation that requires approval.
pub(super) fn approvals(admin: &Admin) -> Pending<Vec<app::DeviceApproval>> {
    admin.run(async |a| {
        a.directory().await?;
        let AdminReply::PendingDevices(pending) = a.call(AdminCall::PendingDevices).await? else {
            return Err(unexpected());
        };
        Ok(a.names(None, |n| {
            pending
                .iter()
                .map(|waiting| app::DeviceApproval {
                    device: n.ids.device(waiting.device),
                    name: waiting.name.to_string(),
                    kind: app::DeviceKind::Laptop,
                    via: n.dir.user_name(waiting.owner),
                    when: ago(waiting.created_at),
                    code: convert::approval_code(acequia_core::OrgPrefix::device_address(
                        waiting.device,
                    )),
                })
                .collect()
        })
        .await)
    })
}

/// Approves or rejects a waiting device (A03).
pub(super) fn decide_approval(admin: &Admin, device: app::DeviceId, approve: bool) -> Pending<()> {
    admin.run(async move |a| {
        let Some(id) = a.ctx.ids().devices.remote(device.0) else {
            return Err(BackendError::Refused(
                t!("backend-that-device-is-no-longer-on").into(),
            ));
        };
        let call = if approve {
            AdminCall::DeviceApprove { device: id }
        } else {
            AdminCall::DeviceReject { device: id }
        };
        let reply = a.call(call).await;
        a.ctx.invalidate();
        match reply? {
            AdminReply::Device(_) => Ok(()),
            _ => Err(unexpected()),
        }
    })
}

fn user_summary(n: &mut Names<'_>, user: &core::UserView) -> UserSummary {
    UserSummary {
        id: n.ids.user(user.id),
        name: user.name.clone(),
        email: None,
        initials: initials(&user.name),
        devices: user.devices,
        admin: !user.roles.is_empty(),
        groups: user.groups.iter().map(|g| n.dir.group_name(*g)).collect(),
        state: if n.dir.suspended.contains(&user.id) {
            UserState::Suspended
        } else if user.placeholder {
            UserState::Guest
        } else {
            UserState::Active
        },
    }
}

/// A page of people, by name, after `after`.
pub(super) fn users(
    admin: &Admin,
    query: String,
    after: Option<app::UserId>,
) -> Pending<Page<UserSummary>> {
    admin.run(async move |a| {
        a.directory().await?;
        let cursor = after.map(|id| a.remote_user(id)).transpose()?;
        let AdminReply::Users(users) = a.call(AdminCall::Users { query, cursor }).await? else {
            return Err(unexpected());
        };
        let items = a
            .names(None, |n| users.iter().map(|u| user_summary(n, u)).collect())
            .await;
        Ok(page(items))
    })
}

fn my_device(
    n: &mut Names<'_>,
    device: &core::DeviceView,
    this: Option<acequia_core::DeviceId>,
) -> MyDevice {
    MyDevice {
        id: n.ids.device(device.id),
        name: device.name.to_string(),
        kind: app::DeviceKind::Laptop,
        os: device
            .revoked_at
            .map_or_else(String::new, |_| t!("backend-revoked").to_owned()),
        this_device: this == Some(device.id),
        key_expires_days: None,
        path: app::PeerPath::Unknown,
    }
}

pub(super) fn user(admin: &Admin, id: app::UserId) -> Pending<UserDetail> {
    admin.run(async move |a| {
        a.directory().await?;
        let remote = a.remote_user(id)?;
        let this = a.me().await.ok().map(|me| me.device);
        let mut devices: Vec<core::DeviceView> = Vec::new();
        loop {
            let skip = u32::try_from(devices.len()).unwrap_or(u32::MAX);
            let AdminReply::Devices(found) = a
                .call(AdminCall::UserDevices { user: remote, skip })
                .await?
            else {
                return Err(unexpected());
            };
            let full = found.len() >= PAGE_MAX;
            devices.extend(found);
            if !full {
                break;
            }
        }
        let joined = devices
            .iter()
            .map(|d| d.created_at)
            .min()
            .unwrap_or_else(now);
        a.names(None, |n| {
            let view = n.dir.user(remote).cloned().ok_or_else(unknown)?;
            Ok(UserDetail {
                summary: user_summary(n, &view),
                provider: None,
                since: String::new(),
                invite: None,
                joined: ago(joined),
                devices: devices.iter().map(|d| my_device(n, d, this)).collect(),
            })
        })
        .await
    })
}

pub(super) fn set_user_admin(admin: &Admin, id: app::UserId, on: bool) -> Pending<()> {
    admin.run(async move |a| {
        a.directory().await?;
        let user = a.remote_user(id)?;
        let held: Vec<CoreRole> = a
            .ctx
            .directory()
            .roles
            .iter()
            .filter(|m| m.user == user)
            .map(|m| m.role)
            .collect();
        let changes: Vec<(CoreRole, bool)> = if on {
            if held.is_empty() {
                vec![(CoreRole::NetworkAdmin, true)]
            } else {
                Vec::new()
            }
        } else {
            held.into_iter().map(|role| (role, false)).collect()
        };
        for (role, member) in changes {
            a.submit_core(core::Change::RoleSet { user, role, member }, String::new())
                .await?;
        }
        Ok(())
    })
}

pub(super) fn delete_user(admin: &Admin, id: app::UserId) -> Pending<()> {
    admin.run(async move |a| {
        a.directory().await?;
        let user = a.remote_user(id)?;
        a.done(AdminCall::UserDelete { user })
            .await
            .map_err(|error| a.person_refusal(user, error))
    })
}

pub(super) fn suspend_user(admin: &Admin, id: app::UserId, suspended: bool) -> Pending<()> {
    admin.run(async move |a| {
        a.directory().await?;
        let user = a.remote_user(id)?;
        a.done(if suspended {
            AdminCall::UserSuspend { user }
        } else {
            AdminCall::UserReactivate { user }
        })
        .await
        .map_err(|error| a.person_refusal(user, error))
    })
}

pub(super) fn rename_user(admin: &Admin, id: app::UserId, name: String) -> Pending<()> {
    admin.run(async move |a| {
        a.directory().await?;
        let user = a.remote_user(id)?;
        let reply = a
            .call(AdminCall::UserRename { user, name })
            .await
            .map_err(|error| a.person_refusal(user, error))?;
        match reply {
            AdminReply::User(_) => {
                a.ctx.invalidate();
                Ok(())
            }
            _ => Err(unexpected()),
        }
    })
}

/// Renames a person's device (A09).
pub(super) fn rename_device(admin: &Admin, id: app::DeviceId, name: String) -> Pending<()> {
    admin.run(async move |a| {
        a.directory().await?;
        let device = a.remote_device(id)?;
        let Ok(name) = acequia_core::DeviceName::try_from(name.trim()) else {
            return Err(BackendError::Refused(
                t!("backend-use-lowercase-letters-numbers-and-hyphens").into(),
            ));
        };
        let owner = a
            .names(None, |n| n.dir.device(device).map(|d| d.owner))
            .await;
        let reply = a
            .call(AdminCall::DeviceRename { device, name })
            .await
            .map_err(|error| match owner {
                Some(owner) => a.person_refusal(owner, error),
                None => error,
            })?;
        a.ctx.invalidate();
        match reply {
            AdminReply::Device(_) => Ok(()),
            _ => Err(unexpected()),
        }
    })
}

/// Revokes a person's device: its sessions end and it leaves every netmap.
pub(super) fn revoke_device(admin: &Admin, id: app::DeviceId) -> Pending<()> {
    admin.run(async move |a| {
        a.directory().await?;
        let device = a.remote_device(id)?;
        let owner = a
            .names(None, |n| n.dir.device(device).map(|d| d.owner))
            .await;
        let reply =
            a.call(AdminCall::DeviceRevoke { device })
                .await
                .map_err(|error| match owner {
                    Some(owner) => a.person_refusal(owner, error),
                    None => error,
                })?;
        a.ctx.invalidate();
        match reply {
            AdminReply::Device(_) => Ok(()),
            _ => Err(unexpected()),
        }
    })
}

fn group_summary(n: &mut Names<'_>, group: &core::GroupView, rules: u32) -> GroupSummary {
    GroupSummary {
        id: n.ids.group(group.id),
        name: group.name.clone(),
        people: n.dir.people_in(group.id),
        devices: group.devices,
        rules,
        dns_profile: None,
        owner_only: group.owner_only,
    }
}

/// How many rules name each group.
fn rules_per_group(rules: &[core::RuleSummary]) -> HashMap<acequia_core::GroupId, u32> {
    let mut counts = HashMap::new();
    for summary in rules {
        if let core::RuleView::Visual { rule, .. } = &summary.rule {
            let mut named: Vec<acequia_core::GroupId> = rule
                .who
                .any_of
                .iter()
                .chain(&rule.who.except)
                .chain(&rule.reaches.any_of)
                .filter_map(|t| match t {
                    core::Target::Group(g) => Some(*g),
                    _ => None,
                })
                .collect();
            named.sort_unstable();
            named.dedup();
            for group in named {
                *counts.entry(group).or_insert(0) += 1;
            }
        }
    }
    counts
}

/// A page of groups, by name, after `after`.
pub(super) fn groups(
    admin: &Admin,
    query: String,
    after: Option<app::GroupId>,
) -> Pending<Page<GroupSummary>> {
    admin.run(async move |a| {
        a.directory().await?;
        let (rules, _) = a.all_rules(core::RuleFilter::All, "").await?;
        let counts = rules_per_group(&rules);
        let cursor = after.map(|id| a.remote_group(id)).transpose()?;
        let AdminReply::Groups(groups) = a.call(AdminCall::Groups { query, cursor }).await? else {
            return Err(unexpected());
        };
        let items = a
            .names(None, |n| {
                groups
                    .iter()
                    .map(|g| group_summary(n, g, counts.get(&g.id).copied().unwrap_or(0)))
                    .collect()
            })
            .await;
        Ok(page(items))
    })
}

/// A page of the names in a group, after the first `skip`.
pub(super) fn group_members(admin: &Admin, id: app::GroupId, skip: usize) -> Pending<Page<String>> {
    admin.run(async move |a| {
        let group = a.remote_group(id)?;
        let (names, _) = a.member_names(group, skip).await?;
        Ok(page(names))
    })
}

pub(super) fn group(admin: &Admin, id: app::GroupId) -> Pending<GroupDetail> {
    admin.run(async move |a| {
        a.directory().await?;
        let remote = a.remote_group(id)?;
        let (rules, _) = a.all_rules(core::RuleFilter::All, "").await?;
        let (members, total) = a.member_names(remote, 0).await?;
        let managed_by = a.manager_of(remote).await;
        let me = a.me().await.ok();
        let org = me.as_ref().map(|m| m.device.org());
        a.names(org, |n| {
            let view = n.dir.group(remote).cloned().ok_or_else(unknown)?;
            let naming: Vec<&core::RuleSummary> = rules
                .iter()
                .filter(|summary| match &summary.rule {
                    core::RuleView::Visual { rule, .. } => rule
                        .who
                        .any_of
                        .iter()
                        .chain(&rule.reaches.any_of)
                        .any(|t| *t == core::Target::Group(remote)),
                    core::RuleView::Advanced { .. } => false,
                })
                .collect();
            let summary = group_summary(n, &view, u32::try_from(naming.len()).unwrap_or(0));
            Ok(GroupDetail {
                summary,
                zone: String::new(),
                members: members.clone(),
                members_total: total,
                managed_by: managed_by.clone(),
                rules: naming.into_iter().map(|r| n.rule(r)).collect(),
            })
        })
        .await
    })
}

/// Creates a group (A11).
pub(super) fn create_group(admin: &Admin, name: String) -> Pending<app::GroupId> {
    admin.run(async move |a| {
        let AdminReply::Group(view) = a
            .call(AdminCall::GroupCreate {
                name: name.trim().to_owned(),
            })
            .await?
        else {
            return Err(unexpected());
        };
        a.ctx.invalidate();
        Ok(a.ctx.ids().group(view.id))
    })
}

/// Renames a group (A12).
pub(super) fn rename_group(admin: &Admin, id: app::GroupId, name: String) -> Pending<()> {
    admin.run(async move |a| {
        a.directory().await?;
        let group = a.remote_group(id)?;
        match a
            .call(AdminCall::GroupRename {
                group,
                name: name.trim().to_owned(),
            })
            .await?
        {
            AdminReply::Group(_) => {
                a.ctx.invalidate();
                Ok(())
            }
            _ => Err(unexpected()),
        }
    })
}

/// Organization settings, in the screens' units.
pub(super) fn org_settings(admin: &Admin) -> Pending<app::OrgSettings> {
    admin.run(async |a| match a.call(AdminCall::Settings).await? {
        AdminReply::Settings(settings) => Ok(app_settings(&settings)),
        _ => Err(unexpected()),
    })
}

/// Changes organization settings (owners).
pub(super) fn set_org_settings(
    admin: &Admin,
    settings: app::OrgSettings,
) -> Pending<app::OrgSettings> {
    admin.run(async move |a| {
        // The screens do not edit the people exempt by name (the
        // coordinator's command line does): keep them, and the exempt
        // roles while the screens keep administrators exempt.
        let AdminReply::Settings(current) = a.call(AdminCall::Settings).await? else {
            return Err(unexpected());
        };
        let mut connection_lock = current.connection_lock;
        connection_lock.enabled = settings.lock_connection;
        if !settings.lock_exempts_admins {
            connection_lock.exempt_roles.clear();
        } else if connection_lock.exempt_roles.is_empty() {
            connection_lock.exempt_roles = core::Role::ALL.to_vec();
        }
        let settings = core::OrgSettings {
            posture_stale_secs: settings.posture_stale_hours.saturating_mul(3_600),
            request_expiry_secs: settings.request_expiry_days.saturating_mul(86_400),
            people_admins_create_tokens: settings.people_admins_create_tokens,
            connection_lock,
        };
        match a.call(AdminCall::SettingsSet { settings }).await? {
            AdminReply::Settings(settings) => Ok(app_settings(&settings)),
            _ => Err(unexpected()),
        }
    })
}

/// The re-authentication setting and the devices due.
pub(super) fn reauthentication(admin: &Admin) -> Pending<app::ReauthSettings> {
    admin.run(async |a| {
        let AdminReply::Reauthentication(view) = a.call(AdminCall::Reauthentication).await? else {
            return Err(unexpected());
        };
        let mut ids = a.ctx.ids();
        Ok(app::ReauthSettings {
            period_days: view.spec.period_days,
            warning_days: view.spec.warning_days,
            admin_renews: view.spec.without_provider == core::WithoutProvider::AdminRenews,
            exempt_groups: view
                .spec
                .exempt_groups
                .iter()
                .map(|group| ids.group(*group))
                .collect(),
            exempt_devices: u32::try_from(view.spec.exempt_devices.len()).unwrap_or(u32::MAX),
            providers: view.providers,
            devices: view
                .devices
                .iter()
                .map(|device| app::ReauthDevice {
                    id: ids.device(device.device),
                    name: device.name.to_string(),
                    owner: device.owner_name.clone(),
                    due: device.due,
                    expired: device.expired,
                })
                .collect(),
        })
    })
}

/// Changes the re-authentication setting (owners).
pub(super) fn set_reauthentication(
    admin: &Admin,
    settings: app::ReauthSettings,
) -> Pending<Submitted> {
    admin.run(async move |a| {
        let me = a.me().await?;
        // The screens do not edit the devices exempt by name: keep them.
        let AdminReply::Reauthentication(view) = a.call(AdminCall::Reauthentication).await? else {
            return Err(unexpected());
        };
        let exempt_groups = settings
            .exempt_groups
            .iter()
            .map(|group| a.remote_group(*group))
            .collect::<Result<_, _>>()?;
        let spec = core::ReauthenticationSpec {
            period_days: settings.period_days,
            warning_days: settings.warning_days,
            without_provider: if settings.admin_renews {
                core::WithoutProvider::AdminRenews
            } else {
                core::WithoutProvider::Exempt
            },
            exempt_groups,
            exempt_devices: view.spec.exempt_devices,
        };
        let submitted = a
            .submit_core(core::Change::Reauthentication(spec), String::new())
            .await?;
        Ok(a.submitted(&me, &submitted).await)
    })
}

/// Starts a device's period over without its person signing in.
pub(super) fn renew_device(admin: &Admin, id: app::DeviceId) -> Pending<()> {
    admin.run(async move |a| {
        let device = a.remote_device(id)?;
        a.done(AdminCall::DeviceRenew { device }).await
    })
}

const fn app_settings(settings: &core::OrgSettings) -> app::OrgSettings {
    app::OrgSettings {
        posture_stale_hours: settings.posture_stale_secs / 3_600,
        request_expiry_days: settings.request_expiry_secs / 86_400,
        people_admins_create_tokens: settings.people_admins_create_tokens,
        lock_connection: settings.connection_lock.enabled,
        lock_exempts_admins: !settings.connection_lock.exempt_roles.is_empty(),
    }
}

pub(super) fn delete_group(admin: &Admin, id: app::GroupId) -> Pending<()> {
    admin.run(async move |a| {
        let group = a.remote_group(id)?;
        a.done(AdminCall::GroupDelete { group }).await
    })
}

// ---------------------------------------------------------------- rules

pub(super) fn rules_list(admin: &Admin, filter: RuleFilter, query: String) -> Pending<RuleList> {
    admin.run(async move |a| {
        a.directory().await?;
        let me = a.me().await?;
        let filter = match filter {
            RuleFilter::All => core::RuleFilter::All,
            RuleFilter::Blocks => core::RuleFilter::Blocks,
            RuleFilter::Errors => core::RuleFilter::Errors,
            RuleFilter::Pending => core::RuleFilter::Pending,
        };
        let (rules, _) = a.all_rules(filter, &query).await?;
        let approvals = a.ctx.account().approvals;
        let role = Admin::acting_role(&me);
        let role_members = a.ctx.directory().members_of(role).count();
        Ok(RuleList {
            rules: a
                .names(Some(me.device.org()), |n| {
                    rules.iter().map(|r| n.rule(r)).collect()
                })
                .await,
            requests_to_approve: approvals,
            read_only: !(me.roles.contains(&CoreRole::Owner)
                || me.roles.contains(&CoreRole::NetworkAdmin)),
            single_admin: role_members < 2,
        })
    })
}

pub(super) fn rule(admin: &Admin, id: app::RuleId) -> Pending<Rule> {
    admin.run(async move |a| {
        a.directory().await?;
        let remote = a.remote_rule(id)?;
        let me = a.me().await?;
        let AdminReply::Rule(summary) = a.call(AdminCall::Rule { id: remote }).await? else {
            return Err(unexpected());
        };
        Ok(a.names(Some(me.device.org()), |n| n.rule(&summary)).await)
    })
}

pub(super) fn directory_search(
    admin: &Admin,
    query: String,
    kind: TargetKind,
    scope: PickScope,
) -> Pending<SearchResults> {
    admin.run(async move |a| {
        a.directory().await?;
        let me = a.me().await?;
        let AdminReply::Search { hits, total } = a
            .call(AdminCall::Search {
                query,
                scope: match scope {
                    PickScope::Who => core::SearchScope::Who,
                    PickScope::Reaches => core::SearchScope::Reaches,
                },
                limit: u8::try_from(core::SEARCH_MAX).unwrap_or(20),
            })
            .await?
        else {
            return Err(unexpected());
        };
        Ok(a.names(Some(me.device.org()), |n| {
            let mut results = SearchResults {
                hits: Vec::new(),
                total,
                shortcuts: Vec::new(),
                exits: Vec::new(),
                partners: Vec::new(),
            };
            for hit in &hits {
                let detail = match (hit.devices, hit.people) {
                    (d, 0) => t!("backend-1-device-devices", d = d),
                    (d, p) => t!("backend-1-person-people-1-device-devices", p = p, d = d),
                };
                let detail = hit
                    .partner_domain
                    .as_ref()
                    .map_or(detail, |partner| t!("backend-shared-by", partner = partner));
                let mut target = n.target(&hit.target);
                // The hit's own name is authoritative.
                match &mut target {
                    Target::Group { name, .. }
                    | Target::User { name, .. }
                    | Target::Device { name, .. }
                    | Target::Internet { name, .. }
                    | Target::Shared { name, .. } => name.clone_from(&hit.name),
                    Target::Org { .. } | Target::OwnDevices | Target::Missing { .. } => {}
                }
                let found = SearchHit { target, detail };
                match hit.target {
                    core::Target::Org(_) | core::Target::OwnDevices => {
                        results.shortcuts.push(found);
                    }
                    core::Target::Internet { .. } => results.exits.push(found),
                    core::Target::Shared { .. } => results.partners.push(found),
                    core::Target::Group(_) | core::Target::User(_) | core::Target::Device(_) => {
                        if kind == TargetKind::All || found.target.kind() == kind {
                            results.hits.push(found);
                        }
                    }
                }
            }
            if !results
                .shortcuts
                .iter()
                .any(|h| matches!(h.target, Target::Org { .. }))
            {
                let org = n.target(&core::Target::Org(me.device.org()));
                results.shortcuts.push(SearchHit {
                    detail: n.domain.to_owned(),
                    target: org,
                });
            }
            if scope == PickScope::Reaches
                && !results
                    .shortcuts
                    .iter()
                    .any(|h| h.target == Target::OwnDevices)
            {
                results.shortcuts.insert(
                    0,
                    SearchHit {
                        target: Target::OwnDevices,
                        detail: t!("backend-each-person-reaches-devices-that-are").into(),
                    },
                );
            }
            results
        })
        .await)
    })
}

/// Checks a change before asking: a rule must pass the editor's checks.
fn local_errors(change: &app::Change) -> Vec<app::FieldError> {
    match change {
        app::Change::RuleCreate(rule) | app::Change::RuleUpdate { after: rule, .. } => {
            convert::validate(rule)
        }
        app::Change::RuleDelete(_)
        | app::Change::RuleEnable { .. }
        | app::Change::Undo { .. }
        | app::Change::Restore { .. } => Vec::new(),
    }
}

pub(super) fn changes_preview(admin: &Admin, change: app::Change) -> Pending<Preview> {
    admin.run(async move |a| {
        a.directory().await?;
        let me = a.me().await?;
        let base_version = me.policy_version;
        let role = Admin::acting_role(&me);
        let (approvers, role_members) = {
            let dir = a.ctx.directory();
            let members: Vec<acequia_core::UserId> = dir.members_of(role).collect();
            let mut approvers: Vec<acequia_core::UserId> = members
                .iter()
                .copied()
                .chain(dir.members_of(CoreRole::Owner))
                .filter(|u| *u != me.user)
                .collect();
            drop(dir);
            approvers.sort();
            approvers.dedup();
            (approvers, u32::try_from(members.len()).unwrap_or(u32::MAX))
        };
        let approvers: Vec<(String, String)> = a
            .names(None, |n| {
                approvers
                    .iter()
                    .map(|u| {
                        let name = n.dir.user_name(*u);
                        let initials = initials(&name);
                        (name, initials)
                    })
                    .collect()
            })
            .await;
        let diff = convert::diff(&change, base_version);
        let mut preview = Preview {
            impact: app::Impact::default(),
            errors: local_errors(&change),
            diff,
            needs_approval: role_members > 1,
            approvers,
            role: app_role(role).label().to_owned(),
            role_members,
            base_version,
        };
        if !preview.errors.is_empty() {
            return Ok(preview);
        }
        let Some(core_change) = a
            .names(Some(me.device.org()), |n| n.change_back(&change))
            .await
        else {
            return Err(unknown());
        };
        match a
            .call(AdminCall::Preview {
                change: core_change,
                base_version,
            })
            .await
        {
            Ok(AdminReply::Preview(found)) => {
                preview.impact = a.names(None, |n| n.impact(&found.impact)).await;
                preview.needs_approval = found.needs_approval;
                Ok(preview)
            }
            Ok(_) => Err(unexpected()),
            Err(BackendError::Invalid(errors)) => {
                preview.errors = errors;
                Ok(preview)
            }
            Err(error) => Err(error),
        }
    })
}

pub(super) fn changes_submit(
    admin: &Admin,
    change: app::Change,
    note: String,
) -> Pending<Submitted> {
    admin.run(async move |a| {
        a.directory().await?;
        let errors = local_errors(&change);
        if !errors.is_empty() {
            return Err(BackendError::Invalid(errors));
        }
        let me = a.me().await?;
        let Some(core_change) = a
            .names(Some(me.device.org()), |n| n.change_back(&change))
            .await
        else {
            return Err(unknown());
        };
        let submitted = a.submit_core(core_change, note).await?;
        Ok(a.submitted(&me, &submitted).await)
    })
}

impl Admin {
    /// A submission as the screens show it: applied, or the request with
    /// who may approve it.
    async fn submitted(&self, me: &core::WhoAmI, submitted: &core::Submitted) -> Submitted {
        match *submitted {
            core::Submitted::Applied { version } => Submitted::Applied { version },
            core::Submitted::Requested { id, .. } => {
                let role = Self::acting_role(me);
                self.names(None, |n| {
                    let approver = n
                        .dir
                        .members_of(role)
                        .chain(n.dir.members_of(CoreRole::Owner))
                        .find(|u| *u != me.user)
                        .map(|u| {
                            let name = n.dir.user_name(u);
                            name.split_whitespace().next().unwrap_or("").to_owned()
                        })
                        .unwrap_or_default();
                    Submitted::Requested {
                        id: n.ids.request(id),
                        approver,
                    }
                })
                .await
            }
        }
    }
}

pub(super) fn decide_exit_node(
    admin: &Admin,
    device: app::DeviceId,
    approve: bool,
) -> Pending<Submitted> {
    admin.run(async move |a| {
        a.directory().await?;
        let me = a.me().await?;
        let device = a.remote_device(device)?;
        let submitted = a
            .submit_core(
                core::Change::ExitNodeApprove { device, approve },
                String::new(),
            )
            .await?;
        Ok(a.submitted(&me, &submitted).await)
    })
}

/// Devices to test access between: this one, those `include` names and the
/// first page matching `query`.
pub(super) fn access_devices(
    admin: &Admin,
    query: String,
    include: Vec<app::DeviceId>,
) -> Pending<Vec<app::Peer>> {
    admin.run(async move |a| {
        a.directory().await?;
        let this = a.me().await.ok().map(|me| me.device);
        let mut found: Vec<core::DeviceView> = Vec::new();
        let mut cursor = None;
        // Revoked and waiting devices are listed too: read on until a page's
        // worth can be chosen.
        while found.len() < PAGE_MAX {
            let AdminReply::Devices(devices) = a
                .call(AdminCall::Devices {
                    query: query.clone(),
                    cursor,
                })
                .await?
            else {
                return Err(unexpected());
            };
            let full = devices.len() >= PAGE_MAX;
            cursor = devices.last().map(|d| d.id);
            found.extend(devices.into_iter().filter(selectable));
            if !full {
                break;
            }
        }
        let mut kept: Vec<acequia_core::DeviceId> = this.into_iter().collect();
        for id in include {
            kept.push(a.remote_device(id)?);
        }
        kept.sort_unstable();
        kept.dedup();
        kept.retain(|id| found.iter().all(|d| d.id != *id));
        let mut devices: Vec<app::Peer> = a
            .names(None, |n| {
                let dir = n.dir;
                let kept = kept.iter().filter_map(|id| dir.device(*id));
                kept.filter(|d| selectable(d))
                    .chain(&found)
                    .map(|d| access_device(n, d, this))
                    .collect()
            })
            .await;
        devices.sort_by(|a, b| (!a.this_device, &a.name).cmp(&(!b.this_device, &b.name)));
        Ok(devices)
    })
}

/// In the network: neither revoked nor waiting for approval.
const fn selectable(device: &core::DeviceView) -> bool {
    device.revoked_at.is_none() && !device.pending
}

fn access_device(
    n: &mut Names<'_>,
    device: &core::DeviceView,
    this: Option<acequia_core::DeviceId>,
) -> app::Peer {
    // Its own groups and its owner's: both admit it.
    let mut groups: Vec<acequia_core::GroupId> = device.groups.clone();
    if let Some(owner) = n.dir.user(device.owner) {
        groups.extend(owner.groups.iter().copied());
    }
    groups.sort_unstable();
    groups.dedup();
    app::Peer {
        id: n.ids.device(device.id),
        name: device.name.to_string(),
        kind: app::DeviceKind::Laptop,
        owner: n.dir.user_name(device.owner),
        groups: groups.iter().map(|g| n.dir.group_name(*g)).collect(),
        this_device: this == Some(device.id),
        path: app::PeerPath::Unknown,
    }
}

// ------------------------------------------------------------- requests

const fn request_status(status: core::RequestStatus) -> RequestStatus {
    match status {
        core::RequestStatus::Pending => RequestStatus::Pending,
        core::RequestStatus::Approved => RequestStatus::Approved,
        core::RequestStatus::Rejected => RequestStatus::Rejected,
        core::RequestStatus::Withdrawn => RequestStatus::Withdrawn,
        core::RequestStatus::Expired => RequestStatus::Expired,
        core::RequestStatus::Stale => RequestStatus::Stale,
    }
}

fn change_request(
    n: &mut Names<'_>,
    request: &core::ChangeRequestView,
    me: acequia_core::UserId,
    rules: &summary::RuleNames,
) -> ChangeRequest {
    let author = n.dir.user_name(request.author);
    ChangeRequest {
        id: n.ids.request(request.id),
        author_initials: initials(&author),
        author,
        when: ago(request.created_at),
        summary: summary::describe(Some(&request.change), n.dir, rules, &request.summary),
        status: request_status(request.status),
        gain: request.impact_at_submit.gain_devices,
        lose: request.impact_at_submit.lose_devices,
        mine: request.author == me,
    }
}

pub(super) fn requests_list(admin: &Admin, mailbox: Mailbox) -> Pending<Vec<ChangeRequest>> {
    admin.run(async move |a| {
        a.directory().await?;
        let me = a.me().await?;
        let rules = a.rule_names().await;
        let AdminReply::Requests(requests) = a
            .call(AdminCall::Requests {
                mailbox: match mailbox {
                    Mailbox::ToApprove => RequestBox::ToApprove,
                    Mailbox::Mine => RequestBox::Mine,
                    Mailbox::Closed => RequestBox::Closed,
                },
            })
            .await?
        else {
            return Err(unexpected());
        };
        Ok(a.names(None, |n| {
            requests
                .iter()
                .map(|r| change_request(n, r, me.user, &rules))
                .collect()
        })
        .await)
    })
}

/// A change of the coordinator's form as the review card shows it.
async fn app_change(
    a: &Admin,
    change: &core::Change,
    summary: &str,
    org: acequia_core::OrgId,
) -> Result<app::Change, BackendError> {
    let current = async |id: acequia_core::RuleId| -> Result<Rule, BackendError> {
        match a.call(AdminCall::Rule { id }).await {
            Ok(AdminReply::Rule(summary)) => Ok(a.names(Some(org), |n| n.rule(&summary)).await),
            Ok(_) => Err(unexpected()),
            Err(error) => Err(error),
        }
    };
    let placeholder = |name: &str| {
        let mut rule = convert::finding_rule(&core::Finding {
            rule: core::RuleKey::Policy(String::new()),
            name: Some(name.to_owned()),
            block: false,
            grant: Vec::new(),
            principal_path: Vec::new(),
            resource_path: Vec::new(),
            owner: None,
            schedule: None,
            requirements: Vec::new(),
        });
        rule.kind = app::RuleKind::Visual;
        rule
    };
    Ok(match change {
        core::Change::RuleCreate(spec) => {
            app::Change::RuleCreate(Box::new(a.names(Some(org), |n| n.spec(None, spec)).await))
        }
        core::Change::RuleUpdate { id, rule } => {
            let after = a.names(Some(org), |n| n.spec(Some(*id), rule)).await;
            let before = current(*id)
                .await
                .unwrap_or_else(|_| placeholder(&rule.name));
            app::Change::RuleUpdate {
                before: Box::new(before),
                after: Box::new(after),
            }
        }
        core::Change::RuleDelete { id } => app::Change::RuleDelete(Box::new(
            current(*id).await.unwrap_or_else(|_| placeholder(summary)),
        )),
        core::Change::RuleEnable { id, enabled } => app::Change::RuleEnable {
            rule: Box::new(current(*id).await.unwrap_or_else(|_| placeholder(summary))),
            enabled: *enabled,
        },
        core::Change::Undo { version } => app::Change::Undo { version: *version },
        core::Change::Restore { version } => app::Change::Restore { version: *version },
        // Changes that are not rules show as a card named by their summary.
        core::Change::DnsProfileAssign { .. }
        | core::Change::DnsAllowedDomains { .. }
        | core::Change::ExitNodeApprove { .. }
        | core::Change::ShareCreate(_)
        | core::Change::ShareUpdate { .. }
        | core::Change::ShareEnable { .. }
        | core::Change::ShareDelete { .. }
        | core::Change::RoleSet { .. }
        | core::Change::Membership { .. }
        | core::Change::TokenCreate(_)
        | core::Change::WebhookCreate(_)
        | core::Change::WebhookUpdate { .. }
        | core::Change::AnalyticsSettings(_)
        | core::Change::AnalyticsDomains(_)
        | core::Change::AnalyticsMoreDomains(_)
        | core::Change::Reauthentication(_) => {
            app::Change::RuleCreate(Box::new(placeholder(summary)))
        }
    })
}

pub(super) fn request(admin: &Admin, id: app::RequestId) -> Pending<RequestDetail> {
    admin.run(async move |a| {
        a.directory().await?;
        let me = a.me().await?;
        let rules = a.rule_names().await;
        let remote = a.remote_request(id)?;
        let AdminReply::Request(detail) = a.call(AdminCall::Request { id: remote }).await? else {
            return Err(unexpected());
        };
        let org = me.device.org();
        let spoken = a
            .names(Some(org), |n| {
                summary::describe(
                    Some(&detail.request.change),
                    n.dir,
                    &rules,
                    &detail.request.summary,
                )
            })
            .await;
        let change = app_change(&a, &detail.request.change, &spoken, org).await?;
        let current_version = me.policy_version;
        let diff = convert::diff(&change, current_version);
        Ok(a.names(Some(org), |n| {
            let impact = n.impact(
                detail
                    .impact_now
                    .as_ref()
                    .unwrap_or(&detail.request.impact_at_submit),
            );
            let stale = match detail.rebase {
                core::Rebase::Stale { changed_in } => Some(StaleInfo {
                    by: String::new(),
                    version: changed_in,
                    today: diff.first().cloned().unwrap_or_else(|| app::DiffRow {
                        field: t!("backend-rule").into(),
                        before: String::new(),
                        after: String::new(),
                    }),
                }),
                core::Rebase::Current | core::Rebase::Rebased => None,
            };
            RequestDetail {
                request: change_request(n, &detail.request, me.user, &rules),
                note: detail.request.note.clone(),
                change: change.clone(),
                diff: diff.clone(),
                impact,
                current_version,
                revision: detail.request.revision,
                stale,
                decided_by: detail.request.decided_by.map(|u| n.dir.user_name(u)),
                reason: (!detail.request.reason.is_empty()).then(|| detail.request.reason.clone()),
            }
        })
        .await)
    })
}

pub(super) fn approve_request(admin: &Admin, id: app::RequestId, revision: u64) -> Pending<u64> {
    admin.run(async move |a| {
        let id = a.remote_request(id)?;
        match a
            .decide(AdminCall::ApproveRevision { id, revision })
            .await?
        {
            AdminReply::Approved { version } => Ok(version),
            _ => Err(unexpected()),
        }
    })
}

pub(super) fn reject_request(
    admin: &Admin,
    id: app::RequestId,
    revision: u64,
    reason: String,
) -> Pending<()> {
    admin.run(async move |a| {
        let id = a.remote_request(id)?;
        match a
            .decide(AdminCall::RejectRevision {
                id,
                reason,
                revision,
            })
            .await?
        {
            AdminReply::Done => Ok(()),
            _ => Err(unexpected()),
        }
    })
}

pub(super) fn withdraw_request(admin: &Admin, id: app::RequestId) -> Pending<()> {
    admin.run(async move |a| {
        let id = a.remote_request(id)?;
        a.done(AdminCall::Withdraw { id }).await
    })
}

// --------------------------------------------------------------- access

/// Replaces the change of the author's pending request, keeping it.
pub(super) fn update_request(
    admin: &Admin,
    id: app::RequestId,
    change: app::Change,
) -> Pending<Submitted> {
    admin.run(async move |a| {
        a.directory().await?;
        let errors = local_errors(&change);
        if !errors.is_empty() {
            return Err(BackendError::Invalid(errors));
        }
        let remote = a.remote_request(id)?;
        let me = a.me().await?;
        let Some(core_change) = a
            .names(Some(me.device.org()), |n| n.change_back(&change))
            .await
        else {
            return Err(unknown());
        };
        let reply = a
            .call(AdminCall::RequestUpdate {
                id: remote,
                change: core_change,
                base_version: me.policy_version,
            })
            .await;
        a.ctx.invalidate();
        match reply? {
            AdminReply::Done => Ok(Submitted::Updated { id }),
            _ => Err(unexpected()),
        }
    })
}

pub(super) fn explain(
    admin: &Admin,
    from: app::DeviceId,
    to: app::DeviceId,
    port: Option<u16>,
    at: Moment,
) -> Pending<Explanation> {
    admin.run(async move |a| {
        a.directory().await?;
        let me = a.me().await?;
        let from = a.remote_device(from)?;
        let to = a.remote_device(to)?;
        let AdminReply::Explanation(explanation) = a
            .call(AdminCall::Explain {
                from,
                to,
                port: port.map(|p| (acequia_core::Protocol::Tcp, p)),
                at: None,
            })
            .await?
        else {
            return Err(unexpected());
        };
        let (rules, _) = a.all_rules(core::RuleFilter::All, "").await?;
        let by_id: HashMap<acequia_core::RuleId, core::RuleSummary> = rules
            .into_iter()
            .filter_map(|summary| {
                let id = match &summary.rule {
                    core::RuleView::Visual { id, .. } => Some(*id),
                    core::RuleView::Advanced { id, .. } => *id,
                };
                id.map(|id| (id, summary))
            })
            .collect();
        let label = match at {
            Moment::Now => t!("backend-now").to_owned(),
            Moment::At(label) => label,
        };
        Ok(a.names(Some(me.device.org()), |n| {
            n.explanation(
                &explanation,
                |n, finding| match &finding.rule {
                    core::RuleKey::Rule(id) => by_id
                        .get(id)
                        .map_or_else(|| convert::finding_rule(finding), |summary| n.rule(summary)),
                    core::RuleKey::Policy(_) => convert::finding_rule(finding),
                },
                label.clone(),
            )
        })
        .await)
    })
}

fn version_view(
    n: &mut Names<'_>,
    view: &core::VersionView,
    latest: u64,
    rules: &summary::RuleNames,
) -> PolicyVersion {
    let author = view.author.map_or_else(
        || t!("backend-coordinator").to_owned(),
        |u| n.dir.user_name(u),
    );
    let when = ago(view.created_at).to_string();
    let rule = match &view.change {
        Some(core::Change::RuleCreate(spec)) => Some(n.spec(None, spec)),
        Some(core::Change::RuleUpdate { id, rule }) => Some(n.spec(Some(*id), rule)),
        _ => None,
    };
    PolicyVersion {
        version: view.version,
        requested_at: t!("backend-text", author = author, when = when),
        author,
        when: when.clone(),
        summary: summary::describe(view.change.as_ref(), n.dir, rules, &view.summary),
        approver: view.approver.map(|u| n.dir.user_name(u)),
        note: summary::note(&view.note),
        lose: view.impact.as_ref().map_or(0, |i| i.lose_devices),
        gain: view.impact.as_ref().map_or(0, |i| i.gain_devices),
        current: view.version == latest,
        rule,
        approved_at: view.approver.map(|_| when),
    }
}

/// A page of versions, newest first, before `before`.
pub(super) fn history(
    admin: &Admin,
    filter: HistoryFilter,
    before: Option<u64>,
) -> Pending<Page<PolicyVersion>> {
    admin.run(async move |a| {
        a.directory().await?;
        let me = a.me().await?;
        let rules = a.rule_names().await;
        let (rule, author) = match filter {
            HistoryFilter::All => (None, None),
            HistoryFilter::Mine => (None, Some(me.user)),
            HistoryFilter::Rule(id) => (Some(a.remote_rule(id)?), None),
        };
        let AdminReply::History(versions) = a
            .call(AdminCall::History {
                before,
                rule,
                author,
            })
            .await?
        else {
            return Err(unexpected());
        };
        let items = a
            .names(Some(me.device.org()), |n| {
                versions
                    .iter()
                    .map(|v| version_view(n, v, me.policy_version, &rules))
                    .collect()
            })
            .await;
        Ok(page(items))
    })
}

pub(super) fn version(admin: &Admin, version: u64) -> Pending<PolicyVersion> {
    admin.run(async move |a| {
        a.directory().await?;
        let me = a.me().await?;
        let rules = a.rule_names().await;
        let AdminReply::Version { version, .. } = a.call(AdminCall::Version { version }).await?
        else {
            return Err(unexpected());
        };
        Ok(a.names(Some(me.device.org()), |n| {
            version_view(n, &version, me.policy_version, &rules)
        })
        .await)
    })
}

fn role_description(role: Role) -> &'static str {
    match role {
        Role::Owner => t!("backend-everything-including-roles-and-organization"),
        Role::NetworkAdmin => t!("backend-rules-exit-nodes-shares-and-dns"),
        Role::PeopleAdmin => t!("backend-users-groups-invitations-and-devices"),
        Role::Auditor => t!("backend-sees-everything-and-tests-access-changes"),
    }
}

fn permissions(role: Role) -> Vec<String> {
    let list: &[&str] = match role {
        Role::Owner => &[
            t!("backend-everything-other-roles-do"),
            t!("backend-assign-roles"),
            t!("backend-configure-organization"),
        ],
        Role::NetworkAdmin => &[
            t!("backend-create-edit-turn-on-and-turn"),
            t!("backend-exit-nodes-and-shares-with-other"),
            t!("backend-groups-dns-filter"),
            t!("backend-approve-other-network-admins-changes"),
        ],
        Role::PeopleAdmin => &[
            t!("backend-users-and-groups"),
            t!("backend-invitations"),
            t!("backend-organization-s-devices"),
        ],
        Role::Auditor => &[
            t!("backend-view-everything"),
            t!("backend-test-access"),
            t!("backend-read-history"),
        ],
    };
    list.iter().map(|s| (*s).to_owned()).collect()
}

pub(super) fn roles(admin: &Admin) -> Pending<Vec<RoleSummary>> {
    admin.run(async |a| {
        a.directory().await?;
        let dir = a.ctx.directory();
        Ok(Role::ALL
            .into_iter()
            .map(|role| RoleSummary {
                role,
                description: role_description(role).to_owned(),
                members: u32::try_from(dir.members_of(core_role(role)).count()).unwrap_or(u32::MAX),
            })
            .collect())
    })
}

pub(super) fn role(admin: &Admin, role: Role) -> Pending<RoleDetail> {
    admin.run(async move |a| {
        a.directory().await?;
        let me = a.me().await?;
        Ok(a.names(None, |n| {
            let members = n
                .dir
                .roles
                .iter()
                .filter(|m| m.role == core_role(role))
                .map(|m| {
                    let name = n.dir.user_name(m.user);
                    RoleMember {
                        user: n.ids.user(m.user),
                        initials: initials(&name),
                        name,
                        detail: t!("backend-since", value = ago(m.since)),
                    }
                })
                .collect();
            RoleDetail {
                role,
                members,
                permissions: permissions(role),
                can_assign: me.roles.contains(&CoreRole::Owner),
            }
        })
        .await)
    })
}

pub(super) fn set_role_member(
    admin: &Admin,
    role: Role,
    user: app::UserId,
    member: bool,
) -> Pending<()> {
    admin.run(async move |a| {
        let user = a.remote_user(user)?;
        a.submit_core(
            core::Change::RoleSet {
                user,
                role: core_role(role),
                member,
            },
            String::new(),
        )
        .await
        .map(|_| ())
    })
}

pub(super) fn exit_node_admin(admin: &Admin) -> Pending<Vec<ExitNodeAdmin>> {
    admin.run(async |a| {
        a.directory().await?;
        let AdminReply::ExitNodes(exits) = a.call(AdminCall::ExitNodes).await? else {
            return Err(unexpected());
        };
        Ok(a.names(None, |n| {
            exits
                .iter()
                .map(|exit| {
                    let approval = match exit.state {
                        core::ExitState::Pending => ExitApproval::Pending,
                        core::ExitState::Approved => ExitApproval::Approved,
                        core::ExitState::Rejected => ExitApproval::Rejected,
                    };
                    ExitNodeAdmin {
                        device: n.ids.device(exit.device),
                        name: exit.name.to_string(),
                        detail: match approval {
                            ExitApproval::Pending => t!(
                                "backend-offered-by-in",
                                exit = exit.name,
                                region = exit.region,
                                value = ago(exit.advertised_at)
                            ),
                            ExitApproval::Approved => exit.region.clone(),
                            ExitApproval::Rejected => {
                                t!("backend-rejected-in", region = exit.region)
                            }
                        },
                        approval,
                        online: exit.online,
                        latency_ms: None,
                        users_now: 0,
                        rules: u32::try_from(exit.rules.len()).unwrap_or(u32::MAX),
                    }
                })
                .collect()
        })
        .await)
    })
}

pub(super) fn shares(admin: &Admin) -> Pending<Vec<Share>> {
    admin.run(async |a| {
        a.directory().await?;
        let AdminReply::Shares(shares) = a.call(AdminCall::Shares).await? else {
            return Err(unexpected());
        };
        Ok(a.names(None, |n| {
            shares
                .iter()
                .map(|share| {
                    let ports: Vec<app::PortRange> = share
                        .share
                        .ports
                        .iter()
                        .map(|p| match p {
                            core::PortRule::Tcp(r) | core::PortRule::Udp(r) => {
                                let (from, to) = <(u16, u16)>::from(*r);
                                app::PortRange {
                                    protocol: if matches!(p, core::PortRule::Tcp(_)) {
                                        app::Protocol::Tcp
                                    } else {
                                        app::Protocol::Udp
                                    },
                                    from: u32::from(from),
                                    to: u32::from(to),
                                }
                            }
                            core::PortRule::Icmp => app::PortRange {
                                protocol: app::Protocol::Icmp,
                                from: 0,
                                to: 0,
                            },
                        })
                        .collect();
                    Share {
                        id: n.ids.share(share.id),
                        group: n.dir.group_name(share.share.group),
                        partner: share.share.partner_domain.clone(),
                        ports: describe_ports(&ports),
                        enabled: share.share.enabled,
                        pending: false,
                        offered: share.direction == core::ShareDirection::Offered,
                        devices: n.dir.group(share.share.group).map_or(0, |g| g.devices),
                        used_by: String::new(),
                    }
                })
                .collect()
        })
        .await)
    })
}

fn list_name(url: &str) -> String {
    let host = url
        .split("://")
        .nth(1)
        .unwrap_or(url)
        .split('/')
        .next()
        .unwrap_or(url);
    host.to_owned()
}

pub(super) fn dns_profiles(admin: &Admin) -> Pending<DnsAdmin> {
    admin.run(async |a| {
        a.directory().await?;
        let AdminReply::DnsProfiles(profiles) = a.call(AdminCall::DnsProfiles).await? else {
            return Err(unexpected());
        };
        // Groups that filter something: as many as someone configured.
        let mut views: Vec<core::DnsGroupView> = Vec::new();
        loop {
            let skip = u32::try_from(views.len()).unwrap_or(u32::MAX);
            let AdminReply::DnsGroups(found) = a.call(AdminCall::DnsGroups { skip }).await? else {
                return Err(unexpected());
            };
            let full = found.len() >= PAGE_MAX;
            views.extend(found);
            if !full {
                break;
            }
        }
        let mut assigned: HashMap<acequia_core::DnsProfileId, Vec<acequia_core::GroupId>> =
            HashMap::new();
        let mut allowed = 0u32;
        let mut filters = Vec::new();
        for view in views {
            let domains = u32::try_from(view.allowed_domains.len()).unwrap_or(u32::MAX);
            allowed = allowed.saturating_add(domains);
            let profile = view.profile.and_then(|id| {
                profiles
                    .iter()
                    .find(|p| p.id == id)
                    .map(|p| p.profile.name.clone())
            });
            if let Some(profile) = view.profile {
                assigned.entry(profile).or_default().push(view.group);
            }
            filters.push((view.group, group_filter(profile, view.lists.len()), domains));
        }
        Ok(a.names(None, |n| DnsAdmin {
            profiles: profiles
                .iter()
                .map(|profile| DnsProfile {
                    name: profile.profile.name.clone(),
                    summary: profile
                        .profile
                        .lists
                        .iter()
                        .map(|l| list_name(&l.url))
                        .collect::<Vec<_>>()
                        .join(", "),
                    groups: assigned
                        .get(&profile.id)
                        .map(|groups| {
                            groups
                                .iter()
                                .map(|g| (n.ids.group(*g), n.dir.group_name(*g)))
                                .collect()
                        })
                        .unwrap_or_default(),
                })
                .collect(),
            groups: filters
                .iter()
                .map(|(group, filter, allowed)| app::DnsGroupRow {
                    id: n.ids.group(*group),
                    name: n.dir.group_name(*group),
                    filter: filter.clone(),
                    allowed: *allowed,
                })
                .collect(),
            allowed_domains: allowed,
            unblock_requests: None,
            enforced: None,
        })
        .await)
    })
}

/// What filters a group's DNS: its profile, else its own lists.
fn group_filter(profile: Option<String>, lists: usize) -> String {
    profile.unwrap_or_else(|| match lists {
        0 => t!("backend-no-filter").to_owned(),
        n => t!("count-lists", count = u64::try_from(n).unwrap_or(u64::MAX)),
    })
}

pub(super) fn dns_group(admin: &Admin, group: app::GroupId) -> Pending<DnsGroup> {
    admin.run(async move |a| {
        a.directory().await?;
        let remote = a.remote_group(group)?;
        let AdminReply::DnsGroup(view) = a.call(AdminCall::DnsGroup { group: remote }).await?
        else {
            return Err(unexpected());
        };
        let profile = match view.profile {
            Some(id) => match a.call(AdminCall::DnsProfiles).await? {
                AdminReply::DnsProfiles(profiles) => profiles
                    .into_iter()
                    .find(|p| p.id == id)
                    .map(|p| p.profile.name),
                _ => None,
            },
            None => None,
        };
        let (group, devices) = a
            .names(None, |n| {
                (
                    n.dir.group_name(remote),
                    n.dir.group(remote).map_or(0, |g| g.devices),
                )
            })
            .await;
        let lists: Vec<BlockList> = view
            .lists
            .iter()
            .map(|state| BlockList {
                name: list_name(&state.list.url),
                detail: state.pinned_at.map_or_else(
                    || t!("backend-not-downloaded-yet").to_owned(),
                    |at| t!("backend-updated", value = ago(at)),
                ),
                tone: if state.list.url.contains("doh") {
                    app::ListTone::Doh
                } else if state.list.url.contains("malware") {
                    app::ListTone::Malware
                } else {
                    app::ListTone::Ads
                },
            })
            .collect();
        Ok(DnsGroup {
            group,
            devices,
            enabled: view.profile.is_some() || !view.lists.is_empty(),
            from_profile: profile.is_some(),
            profile: group_filter(profile, view.lists.len()),
            summary: lists
                .iter()
                .map(|l| l.name.clone())
                .collect::<Vec<_>>()
                .join(", "),
            lists,
            allowed: u32::try_from(view.allowed_domains.len()).unwrap_or(u32::MAX),
        })
    })
}

fn posture_items(view: &core::PostureView) -> Vec<PostureItem> {
    acequia_core::CheckKind::ALL
        .into_iter()
        .map(|kind| {
            let value = view.values.iter().find(|v| v.kind() == kind);
            let meets = view.satisfied.iter().any(|c| c.kind() == kind) && !view.stale;
            let detail = match value {
                None => t!("backend-not-reported").to_owned(),
                Some(acequia_core::PostureValue::ClientVersion(v)) => v.to_string(),
                Some(
                    acequia_core::PostureValue::OsCurrent(on)
                    | acequia_core::PostureValue::DiskEncrypted(on)
                    | acequia_core::PostureValue::ScreenLock(on)
                    | acequia_core::PostureValue::Firewall(on),
                ) => if *on {
                    t!("backend-yes")
                } else {
                    t!("backend-no")
                }
                .to_owned(),
            };
            PostureItem {
                check: app_kind(kind),
                detail,
                meets,
            }
        })
        .collect()
}

pub(super) fn posture(admin: &Admin, device: app::DeviceId) -> Pending<DevicePosture> {
    admin.run(async move |a| {
        a.directory().await?;
        let remote = a.remote_device(device)?;
        let AdminReply::Posture(view) = a.call(AdminCall::Posture { device: remote }).await? else {
            return Err(unexpected());
        };
        Ok(DevicePosture {
            device: a.names(None, |n| n.dir.device_name(remote)).await,
            items: posture_items(&view),
            reported: app::Ago(u64::try_from(view.age.unwrap_or(0)).unwrap_or(0)),
            rules_affected: 0,
        })
    })
}

// --------------------------------------------------------------- member

pub(super) fn account(admin: &Admin) -> Pending<app::Account> {
    admin.run(async |a| {
        let me = my_account(&a).await?;
        Ok(app::Account {
            initials: initials(&me.name),
            guest: me.guest,
            devices: u32::try_from(me.devices.len()).unwrap_or(u32::MAX),
            name: me.name,
            email: me.email,
            provider: me.provider,
            providers: Vec::new(),
        })
    })
}

async fn my_account(a: &Admin) -> Result<core::MyAccount, BackendError> {
    match a.call(AdminCall::MyAccount).await? {
        AdminReply::MyAccount(me) => Ok(me),
        _ => Err(unexpected()),
    }
}

/// The person's devices, with how each is reached when it is one of this
/// device's peers (`peers`), else whether it has a coordinator session.
pub(super) fn my_devices(
    admin: &Admin,
    peers: Vec<acequia_ipc::PeerInfo>,
) -> Pending<Vec<MyDevice>> {
    admin.run(async move |a| {
        let me = my_account(&a).await?;
        let mut ids = a.ctx.ids();
        Ok(me
            .devices
            .into_iter()
            .map(|device| {
                let path = match peers.iter().find(|peer| peer.id == device.id) {
                    Some(peer) => super::map_path(peer.path, peer.rtt, peer.online),
                    None if device.online => app::PeerPath::Online,
                    None => app::PeerPath::Offline { since: None },
                };
                MyDevice {
                    id: ids.device(device.id),
                    name: device.name.to_string(),
                    kind: app::DeviceKind::Laptop,
                    os: if device.pending {
                        t!("backend-waiting-for-approval").to_owned()
                    } else {
                        String::new()
                    },
                    this_device: device.this,
                    key_expires_days: None,
                    path,
                }
            })
            .collect())
    })
}

fn how_to(unmet: &[PostureCheck]) -> String {
    let steps: Vec<&str> = unmet
        .iter()
        .map(|check| match check {
            PostureCheck::OsCurrent => t!("backend-install-system-s-pending-updates"),
            PostureCheck::DiskEncrypted => {
                t!("backend-encrypt-system-disk-luks-filevault-or")
            }
            PostureCheck::ScreenLock => t!("backend-turn-on-screen-lock-with-password"),
            PostureCheck::Firewall => t!("backend-turn-on-system-firewall"),
            PostureCheck::ClientVersion => t!("backend-update-acequia"),
        })
        .collect();
    steps.join(" ")
}

fn self_explanation(target: String, access: &core::SelfAccess) -> SelfExplanation {
    let (unmet, schedule) = match access {
        core::SelfAccess::Allowed | core::SelfAccess::NoAccess => (Vec::new(), None),
        core::SelfAccess::Unmet { checks, schedule } => (
            checks.iter().map(|c| app_check(*c)).collect::<Vec<_>>(),
            schedule.as_ref().map(|state| {
                if state.active {
                    t!("backend-rule-is-on-schedule-now").to_owned()
                } else {
                    t!("backend-rule-works-only-on-its-schedule").to_owned()
                }
            }),
        ),
    };
    SelfExplanation {
        target,
        how_to: how_to(&unmet),
        unmet,
        settings_label: t!("backend-open-settings").to_owned(),
        schedule,
    }
}

/// Why this device cannot reach `target`; `None` when nothing is unmet.
/// Why the device cannot reach `target`, when a posture requirement is
/// what stops it, and whether it may reach it now.
pub(super) async fn explain_self_remote(
    a: &Admin,
    target: acequia_core::DeviceId,
    name: String,
) -> Result<(Option<SelfExplanation>, bool), BackendError> {
    let AdminReply::SelfAccess(access) = a
        .call(AdminCall::ExplainSelf {
            target: core::SelfTarget::Device(target),
        })
        .await?
    else {
        return Err(unexpected());
    };
    let allowed = matches!(access, core::SelfAccess::Allowed);
    Ok((
        matches!(access, core::SelfAccess::Unmet { .. }).then(|| self_explanation(name, &access)),
        allowed,
    ))
}

pub(super) fn explain_self(
    admin: &Admin,
    target: app::DeviceId,
    name: String,
) -> Pending<SelfExplanation> {
    admin.run(async move |a| {
        let remote = a.remote_device(target)?;
        let AdminReply::SelfAccess(access) = a
            .call(AdminCall::ExplainSelf {
                target: core::SelfTarget::Device(remote),
            })
            .await?
        else {
            return Err(unexpected());
        };
        Ok(self_explanation(name, &access))
    })
}

/// What this device lacks of what the coordinator asks for.
pub(super) fn check_posture(
    admin: &Admin,
    required: Vec<acequia_core::CheckKind>,
) -> Pending<SelfExplanation> {
    admin.run(async move |a| {
        let AdminReply::Posture(view) = a.call(AdminCall::MyPosture).await? else {
            return Err(unexpected());
        };
        let unmet: Vec<PostureCheck> = required
            .iter()
            .filter(|kind| view.stale || !view.satisfied.iter().any(|c| c.kind() == **kind))
            .map(|kind| app_kind(*kind))
            .collect();
        Ok(SelfExplanation {
            target: t!("backend-this-device").to_owned(),
            how_to: how_to(&unmet),
            unmet,
            settings_label: t!("backend-open-settings").to_owned(),
            schedule: None,
        })
    })
}
