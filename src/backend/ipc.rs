//! The real backend: the client service over its IPC endpoint
//! (`acequia-ipc`) on desktop, the tunnel through istmo's VPN plugin on
//! phones ([`super::tunnel`]).
//!
//! Member screens read the service's state; admin screens
//! and the member views of the coordinator (account, own devices, posture,
//! why something is unreachable) go through the coordinator's admin API,
//! which the service relays over the device's control session ([`admin`]).
//! Coordinator notices arrive on a subscription and become OS notifications
//! or snackbars ([`notices`]).

mod admin;
mod convert;
mod networks;
mod notices;
mod sign_in;
mod state;
mod summary;

use crate::backend::types::{
    AlertId, AlertSpec, AlertView, AnalyticsDomainsSpec, AnalyticsDomainsView,
    AnalyticsMoreDomainsSpec, AnalyticsMoreDomainsView, AnalyticsPreview, AnalyticsQuery,
    AnalyticsResult, AnalyticsSettingsSpec, AnalyticsSettingsView, Dataset, ExportDay,
};
use acequia_i18n::t;
use std::sync::Arc;
use std::time::Duration;

use super::offload::{UiSender, ui_channel};
use acequia_core::control::DnsFilterLock;
use acequia_core::control::admin::{AdminCall, AdminReply, Notice as CoreNotice, RequestBox};
use acequia_ipc::dns_history::{DnsListInfo, DnsRuleInfo};
use acequia_ipc::updates::UpdateStatus;
use acequia_ipc::{
    Client, ClientError, Event, IpcError, Join, LockedAction, Login, LoginState, PeerInfo,
    PreferencesUpdate, Reply, Request, SessionEnd, SessionState, Topics, TunnelState,
};

use self::admin::Admin;
use self::notices::PostureShown;
use self::state::Context;
use super::{Backend, BackendError, BackendEvent, Events, Pending};
use crate::backend::types::{
    Account, AdminOverview, Change, ChangeRequest, Connection, CoordinatorInfo, DeviceApproval,
    DeviceCheck, DeviceId, DeviceKind, DevicePosture, Diagnostics, DnsInfo, Enrollment, ExitChoice,
    ExitNodeAdmin, Explanation, Feature, Federation, FederationPreview, GroupDetail, GroupId,
    GroupSummary, HistoryFilter, IdentitySettings, InfraNode, Infrastructure, Invite, InviteId,
    InviteInfo, JoinProblem, Mailbox, MembershipChange, Moment, MyDevice, NetworkId, Networks,
    NewInvite, NewProvider, OrgSettings, Peer, PeerDetail, PeerPath, PickScope, PolicyVersion,
    Preview, RequestDetail, RequestId, Role, RoleDetail, RoleSummary, Rule, RuleFilter, RuleId,
    RuleList, SearchResults, SelfExplanation, Share, Status, Submitted, SwitchOutcome, Target,
    TargetKind, UserDetail, UserId, UserSummary,
};
use crate::backend::types::{Ago, BlockedBy, BlockedDomain, DnsHistory};
use crate::backend::types::{
    AllowedName, DnsExplained, DnsFilterLockForm, DnsFilterLockInfo, DnsKeptBy, DnsList, DnsListId,
    DnsListSpec, DnsRule, DnsRuleForm, DnsRuleId, DnsRuleReach, PickedText,
};
use crate::backend::types::{
    Ask, AskBox, AskId, ScimCredentials, ScimEvent, ScimGroup, ScimLeaver, ScimMapping, ScimPerson,
    ScimProvider, ScimStatus,
};
use crate::backend::types::{
    Created, DelegableRole, Delivery, DeliveryState, IntegrationsSummary, NewToken, NewWebhook,
    Page, Secret, Token, TokenCall, TokenId, Tokens, Webhook, WebhookId,
};
use crate::backend::types::{ReauthSettings, Reauthentication, Suspension};

/// How long the notice relay waits before subscribing again after the
/// service refused (not the operator) or went away.
const NOTICE_RETRY: Duration = Duration::from_secs(30);

/// Real backend for desktop builds.
#[derive(Clone)]
pub struct IpcBackend {
    client: Client,
    ctx: Arc<Context>,
    /// The network being joined (O2 to O4): where to ask, its providers.
    joining: sign_in::JoiningState,
    /// How long a join follows the registration ([`JOIN_WAIT`]).
    join_wait: Duration,
}

impl std::fmt::Debug for IpcBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpcBackend").finish_non_exhaustive()
    }
}

#[cfg(not(any(target_os = "android", target_os = "ios")))]
impl Default for IpcBackend {
    fn default() -> Self {
        Self::new(Client::default())
    }
}

fn unavailable<T: 'static>() -> Pending<T> {
    Box::pin(async { Err(BackendError::Unavailable) })
}

fn unexpected() -> BackendError {
    BackendError::Refused(t!("backend-unexpected-answer-from-service").into())
}

impl IpcBackend {
    #[must_use]
    pub fn new(client: Client) -> Self {
        Self {
            client,
            ctx: Arc::default(),
            joining: Arc::default(),
            join_wait: JOIN_WAIT,
        }
    }

    /// Follows registrations for `wait` instead of [`JOIN_WAIT`].
    #[must_use]
    pub const fn with_join_wait(mut self, wait: Duration) -> Self {
        self.join_wait = wait;
        self
    }

    fn admin(&self) -> Admin {
        Admin {
            client: self.client.clone(),
            ctx: Arc::clone(&self.ctx),
        }
    }

    fn call(
        &self,
        request: Request,
    ) -> impl std::future::Future<Output = Result<Reply, BackendError>> + 'static {
        let client = self.client.clone();
        async move { client.request_async(&request).await.map_err(map_error) }
    }

    fn done(&self, request: Request) -> Pending<()> {
        let call = self.call(request);
        Box::pin(async move {
            call.await?;
            Ok(())
        })
    }
}

/// Blocked names the DNS tab shows before "Ver todo".
const RECENT_BLOCKED: u32 = 5;

/// The first `limit` names of the DNS history.
const fn history_page(limit: u32) -> Request {
    Request::DnsHistory(acequia_ipc::dns_history::DnsHistoryQuery {
        offset: 0,
        limit,
        search: None,
    })
}

/// The lists the filter applies, in words; none when they are not known.
fn list_words(reply: Result<Reply, BackendError>) -> Vec<DnsListInfo> {
    match reply {
        Ok(Reply::DnsLists(lists)) => lists,
        _ => Vec::new(),
    }
}

/// The DNS rules in force on this device; none when they are not known.
fn rules_in_force(reply: Result<Reply, BackendError>) -> Vec<DnsRuleInfo> {
    match reply {
        Ok(Reply::DnsRules(rules)) => rules,
        _ => Vec::new(),
    }
}

/// When what `source` (a list, or a rule by its name) blocks stops being
/// blocked: once the last rule that blocks it is over.
fn blocked_until(rules: &[DnsRuleInfo], source: &str) -> Option<i64> {
    rules
        .iter()
        .filter(|rule| !rule.allows)
        .filter(|rule| rule.label == source || rule.lists.iter().any(|list| list == source))
        .map(|rule| rule.until)
        .reduce(|a, b| a.zip(b).map(|(a, b)| a.max(b)))
        .flatten()
}

/// What the person reads when `blocked`, with these rules in force.
#[cfg(target_os = "android")]
pub(crate) fn blocked_notice(
    blocked: &acequia_ipc::dns_history::BlockedByList,
    rules: &[DnsRuleInfo],
) -> super::Notice {
    notices::name_blocked(blocked, blocked_until(rules, &blocked.list.name))
}

/// What rules for this person or device let through.
fn allowed_names(rules: &[DnsRuleInfo]) -> Vec<AllowedName> {
    let mut allowed: Vec<AllowedName> = Vec::new();
    for rule in rules.iter().filter(|rule| rule.allows && rule.personal) {
        for (name, is_list) in rule
            .names
            .iter()
            .map(|name| (name, false))
            .chain(rule.lists.iter().map(|list| (list, true)))
        {
            match allowed
                .iter_mut()
                .find(|known| known.name == *name && known.is_list == is_list)
            {
                Some(known) => {
                    known.until = known.until.zip(rule.until).map(|(a, b)| a.max(b));
                }
                None => allowed.push(AllowedName {
                    name: name.clone(),
                    is_list,
                    until: rule.until,
                }),
            }
        }
    }
    allowed
}

/// The DNS history the service answered, timed from now and explained by
/// `lists` and `rules`.
fn dns_history(reply: Reply, lists: &[DnsListInfo], rules: &[DnsRuleInfo]) -> Option<DnsHistory> {
    use acequia_ipc::dns_history::DnsBlockSource;

    let Reply::DnsHistory(page) = reply else {
        return None;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    Some(DnsHistory {
        recording: page.recording,
        total: page.total,
        names: page
            .names
            .into_iter()
            .map(|name| {
                let list = match &name.blocked_by {
                    DnsBlockSource::List { origin } => {
                        lists.iter().find(|list| list.name == *origin)
                    }
                    DnsBlockSource::Local => None,
                };
                BlockedDomain {
                    domain: name.name,
                    reason: list.map(|list| list.reason.clone()).unwrap_or_default(),
                    asks: list.is_none_or(|list| list.requests),
                    until: match &name.blocked_by {
                        DnsBlockSource::List { origin } => blocked_until(rules, origin),
                        DnsBlockSource::Local => None,
                    },
                    blocked_by: match name.blocked_by {
                        DnsBlockSource::List { origin } => BlockedBy::List(if list.is_some() {
                            origin
                        } else {
                            list_host(&origin)
                        }),
                        DnsBlockSource::Local => BlockedBy::Local,
                    },
                    when: Ago(now.saturating_sub(name.last_at)),
                    count: name.count,
                }
            })
            .collect(),
    })
}

/// A list's host, as people know it ("lists.example" for
/// `https://lists.example:8443`).
fn list_host(origin: &str) -> String {
    let host = origin.split_once("://").map_or(origin, |(_, rest)| rest);
    let host = match host.rsplit_once(':') {
        Some((name, port)) if !name.ends_with(']') && port.bytes().all(|b| b.is_ascii_digit()) => {
            name
        }
        _ => host,
    };
    host.to_owned()
}

fn parse_link(text: &str) -> Result<acequia_core::InviteLink, BackendError> {
    text.parse::<acequia_core::InviteLink>().map_err(|error| {
        BackendError::Join(JoinProblem::from(&acequia_ipc::JoinError::from(&error)))
    })
}

/// How long [`Backend::join`] follows a registration before it shows that
/// the coordinator does not answer. The node keeps retrying with a backoff
/// of up to a minute, so this covers the first attempts and one retry at
/// the longest backoff.
pub(super) const JOIN_WAIT: Duration = Duration::from_secs(75);
/// How often it reads the state meanwhile.
const JOIN_POLL: Duration = Duration::from_millis(300);

/// Follows the state after a join was accepted until the coordinator
/// registered the device or refused it, for at most `wait`.
async fn join_outcome(client: &Client, wait: Duration) -> Result<Enrollment, BackendError> {
    let deadline = std::time::Instant::now() + wait;
    let mut reason = None;
    while std::time::Instant::now() < deadline {
        let Reply::Status(status) = client
            .request_async(&Request::Status)
            .await
            .map_err(map_error)?
        else {
            return Err(unexpected());
        };
        match status.login {
            LoginState::LoggedIn(me) if status.session == SessionState::PendingApproval => {
                return Ok(Enrollment::Pending {
                    device: me.name.to_string(),
                    code: convert::approval_code(me.ipv6),
                });
            }
            LoginState::LoggedIn(_) => return Ok(Enrollment::Enrolled),
            LoginState::LoggedOut => {
                return Err(
                    match (&status.join_error, status.enroll_error, &status.last_error) {
                        (Some(error), _, _) => BackendError::Join(JoinProblem::from(error)),
                        (None, Some(reason), _) => {
                            BackendError::Refused(sign_in::rejection(reason))
                        }
                        (None, None, Some(reason)) => BackendError::Refused(reason.clone()),
                        (None, None, None) => {
                            BackendError::Refused(t!("backend-couldn-t-join-network").into())
                        }
                    },
                );
            }
            LoginState::Registering => {
                reason.clone_from(&status.last_error);
                super::sleep(JOIN_POLL).await;
            }
        }
    }
    Err(BackendError::Join(JoinProblem::NoAnswer { reason }))
}

/// Follows a network added while another one is active: done once the
/// service lists it (waiting for approval or not), refused when the
/// registration failed.
async fn additional_outcome(
    client: &Client,
    org: acequia_core::OrgId,
    wait: Duration,
) -> Result<Enrollment, BackendError> {
    let deadline = std::time::Instant::now() + wait;
    let mut reason = None;
    while std::time::Instant::now() < deadline {
        let Reply::Networks(list) = client
            .request_async(&Request::Networks)
            .await
            .map_err(map_error)?
        else {
            return Err(unexpected());
        };
        if list.get(org).is_some() {
            return Ok(Enrollment::Enrolled);
        }
        let Reply::Status(status) = client
            .request_async(&Request::Status)
            .await
            .map_err(map_error)?
        else {
            return Err(unexpected());
        };
        if let Some(error) = &status.join_error {
            return Err(BackendError::Join(JoinProblem::from(error)));
        }
        if let Some(reason) = status.enroll_error {
            return Err(BackendError::Refused(sign_in::rejection(reason)));
        }
        reason.clone_from(&status.last_error);
        super::sleep(JOIN_POLL).await;
    }
    Err(BackendError::Join(JoinProblem::NoAnswer { reason }))
}

/// Any local user joins a device nobody holds; the service refuses only
/// when another account of this computer holds it, which is not a matter
/// of roles in the network.
fn join_refusal(error: BackendError) -> BackendError {
    match error {
        BackendError::Denied => {
            BackendError::Refused(t!("backend-another-account-on-this-computer-already").into())
        }
        other => other,
    }
}

fn map_error(err: ClientError) -> BackendError {
    match err {
        ClientError::Transport(error) if error.is_timeout() => BackendError::TimedOut,
        ClientError::Transport(_) | ClientError::Codec(_) => BackendError::ServiceDown,
        ClientError::Service(IpcError::Timeout) => BackendError::TimedOut,
        ClientError::Service(IpcError::Denied) => BackendError::Denied,
        ClientError::Service(IpcError::Join(error)) => {
            BackendError::Join(JoinProblem::from(&error))
        }
        ClientError::Service(IpcError::Login(reason)) => {
            BackendError::Refused(sign_in::rejection(reason))
        }
        ClientError::Service(IpcError::Offline) => BackendError::CoordinatorUnreachable,
        ClientError::Service(IpcError::Network(error)) => networks::refusal(error),
        ClientError::Service(IpcError::Locked(LockedAction::SystemDns)) => {
            BackendError::Refused(t!("backend-organization-keeps-filter-on").into())
        }
        ClientError::Service(IpcError::Locked(_)) => {
            BackendError::Refused(t!("backend-organization-keeps-connection-on").into())
        }
        ClientError::Service(other) => BackendError::Refused(other.to_string()),
    }
}

fn local_id(ctx: &Context, id: acequia_core::DeviceId) -> DeviceId {
    ctx.ids().device(id)
}

fn remote_id(ctx: &Context, id: DeviceId) -> Option<acequia_core::DeviceId> {
    ctx.ids().devices.remote(id.0)
}

fn map_status(status: &acequia_ipc::Status, ctx: &Context) -> Status {
    let (enrollment, org, device, ipv6) = match &status.login {
        // The active network was removed: the others stay, the switcher
        // picks the next one.
        LoginState::LoggedOut if ctx.saved() > 0 => (
            Enrollment::Enrolled,
            String::new(),
            String::new(),
            String::new(),
        ),
        LoginState::LoggedOut => (
            Enrollment::None,
            String::new(),
            String::new(),
            String::new(),
        ),
        LoginState::Registering => (
            Enrollment::Pending {
                device: String::new(),
                code: String::new(),
            },
            String::new(),
            String::new(),
            String::new(),
        ),
        // O6: registered, outside the network until an admin approves it.
        LoginState::LoggedIn(me) if status.session == SessionState::PendingApproval => (
            Enrollment::Pending {
                device: me.name.to_string(),
                code: convert::approval_code(me.ipv6),
            },
            me.domain.to_string(),
            me.name.to_string(),
            me.ipv6.to_string(),
        ),
        LoginState::LoggedIn(me) => (
            Enrollment::Enrolled,
            me.domain.to_string(),
            me.name.to_string(),
            me.ipv6.to_string(),
        ),
    };
    ctx.set_domain(org.clone());
    let peers = status.netmap.as_ref().map_or(0, |n| n.peers);
    let connection = match (&status.session, &status.tunnel, status.want_up) {
        // First: a phone's tunnel also fails when its session ends.
        (SessionState::Stopped { reason }, _, _) => {
            Connection::SessionEnded(SessionEnd::of(reason))
        }
        (_, TunnelState::Failed { .. }, _) => Connection::ServiceDown { retry_in: 5 },
        (_, _, false) => Connection::Disconnected,
        (SessionState::Connected, TunnelState::Up { .. }, true) => Connection::Connected,
        (SessionState::Disconnected { .. }, TunnelState::Up { .. }, true) => Connection::Degraded,
        _ => Connection::Connecting { peers },
    };
    let (admin, approvals, person) = {
        let account = ctx.account();
        (
            account.roles(),
            account.approvals,
            account.me.as_ref().map(|me| me.name.clone()),
        )
    };
    let extras = ctx.extras();
    let registration_problem = if matches!(status.login, LoginState::Registering)
        || !matches!(connection, Connection::Connected)
    {
        status.last_error.clone()
    } else {
        None
    };
    Status {
        enrollment,
        connection,
        org,
        // The person's initials once the coordinator named them.
        initials: person
            .as_deref()
            .unwrap_or(&device)
            .chars()
            .take(2)
            .collect::<String>()
            .to_uppercase(),
        device,
        ipv6,
        exit_node: status.preferences.exit_node.map(|id| {
            let known = extras.exits.iter().find(|exit| exit.id == id);
            ExitChoice {
                id: local_id(ctx, id),
                name: known.map_or_else(String::new, |exit| exit.name.to_string()),
                region: String::new(),
                path: match status.exit.using {
                    acequia_ipc::ExitUse::Active { .. } => PeerPath::Online,
                    acequia_ipc::ExitUse::Unavailable { .. } => PeerPath::Offline { since: None },
                    acequia_ipc::ExitUse::Direct => PeerPath::Connecting,
                },
            }
        }),
        internet_blocked: matches!(
            status.exit.using,
            acequia_ipc::ExitUse::Unavailable { blocked: true, .. }
        ),
        dns_blocked_day: extras.blocked_day,
        dns_active: status.preferences.accept_dns,
        admin,
        pending_approvals: if admin.is_some() { approvals } else { 0 },
        version: status.version.clone(),
        registration_problem,
        locked: status.locked,
        reauthentication: extras.reauthentication,
        suspended: extras.suspension.suspended,
        dns_filter_locked: extras.dns_filter_lock.locked,
    }
}

/// Whether the coordinator can be asked about the owner now.
const fn connected(status: &acequia_ipc::Status) -> bool {
    matches!(status.login, LoginState::LoggedIn(_))
        && matches!(status.session, SessionState::Connected)
}

fn map_peer(info: &PeerInfo, ctx: &Context) -> Peer {
    Peer {
        id: local_id(ctx, info.id),
        name: info.name.to_string(),
        kind: DeviceKind::Laptop,
        owner: info.owner.clone().unwrap_or_default(),
        groups: info.groups.clone(),
        this_device: false,
        path: map_path(info.path, info.rtt, info.online),
    }
}

/// How a peer is reached: the data plane's session and its measured round
/// trip, or whether it has a coordinator session at all.
fn map_path(path: acequia_ipc::PeerPath, rtt: Option<Duration>, online: bool) -> PeerPath {
    let latency_ms =
        rtt.map(|rtt| u32::try_from(rtt.as_micros().div_ceil(1_000)).unwrap_or(u32::MAX));
    match path {
        acequia_ipc::PeerPath::Direct => PeerPath::Direct { latency_ms },
        acequia_ipc::PeerPath::Relayed => PeerPath::Relay {
            region: None,
            latency_ms,
        },
        acequia_ipc::PeerPath::None if online => PeerPath::Online,
        acequia_ipc::PeerPath::None => PeerPath::Offline { since: None },
    }
}

/// Reads what the status shows besides the service's status (blocking,
/// from an event thread).
fn read_extras(client: &Client, status: &acequia_ipc::Status, ctx: &Context) {
    let exits = if status.preferences.exit_node.is_some() {
        match client.request(&Request::ExitNodes) {
            Ok(Reply::ExitNodes(exits)) => exits,
            _ => Vec::new(),
        }
    } else {
        Vec::new()
    };
    let blocked_day = match client.request(&Request::Dns) {
        Ok(Reply::Dns(dns)) => Some(u32::try_from(dns.stats.blocked_last_day).unwrap_or(u32::MAX)),
        _ => None,
    };
    // An older service has no answer for it.
    let reauthentication = match client.request(&Request::Reauthentication) {
        Ok(Reply::Reauthentication(state)) => state,
        _ => Reauthentication::default(),
    };
    let suspension = match client.request(&Request::Suspension) {
        Ok(Reply::Suspension(state)) => state,
        _ => Suspension::default(),
    };
    let dns_filter_lock = match client.request(&Request::DnsFilterLock) {
        Ok(Reply::DnsFilterLock(state)) => state,
        _ => DnsFilterLock::default(),
    };
    ctx.set_extras(state::StatusExtras {
        exits,
        blocked_day,
        reauthentication,
        suspension,
        dns_filter_lock,
    });
}

async fn all_peers(client: Client, ctx: Arc<Context>) -> Result<Vec<PeerInfo>, BackendError> {
    let mut out = Vec::new();
    loop {
        let offset = u32::try_from(out.len()).unwrap_or(u32::MAX);
        let reply = client
            .request_async(&Request::Peers {
                offset,
                limit: acequia_ipc::MAX_PEERS_PAGE,
            })
            .await
            .map_err(map_error)?;
        let Reply::Peers(page) = reply else {
            return Err(unexpected());
        };
        let done = page.peers.is_empty()
            || offset + u32::try_from(page.peers.len()).unwrap_or(0) >= page.total;
        out.extend(page.peers);
        if done {
            for peer in &out {
                local_id(&ctx, peer.id);
            }
            return Ok(out);
        }
    }
}

/// Reads the owner's roles and pending approvals again (blocking, from an
/// event thread); `true` when they changed.
fn refresh_account(client: &Client, ctx: &Context) -> bool {
    let before = {
        let account = ctx.account();
        (account.roles(), account.approvals)
    };
    let Ok(AdminReply::WhoAmI(me)) = client.admin(AdminCall::WhoAmI) else {
        // Not the operator, or no coordinator: no roles for a while rather
        // than asking again on every state event.
        ctx.forget_account();
        return before.0.is_some();
    };
    let approvals = if me.roles.is_empty() {
        0
    } else {
        match client.admin(AdminCall::Requests {
            mailbox: RequestBox::ToApprove,
        }) {
            Ok(AdminReply::Requests(requests)) => u32::try_from(
                requests
                    .iter()
                    .filter(|r| {
                        matches!(
                            r.status,
                            acequia_core::control::admin::RequestStatus::Pending
                                | acequia_core::control::admin::RequestStatus::Stale
                        )
                    })
                    .count(),
            )
            .unwrap_or(u32::MAX),
            _ => 0,
        }
    };
    let mut account = ctx.account();
    account.me = Some(me);
    account.approvals = approvals;
    account.loaded = Some(std::time::Instant::now());
    (account.roles(), account.approvals) != before
}

/// Relays coordinator notices until the app closes: shows them and keeps
/// the approvals badge and cached lists current.
fn relay_notices(client: &Client, ctx: &Arc<Context>, tx: &UiSender<BackendEvent>) {
    let mut shown = PostureShown::default();
    loop {
        if tx.is_closed() {
            return;
        }
        let stream = match client.subscribe(Topics {
            notices: true,
            ..Topics::default()
        }) {
            Ok(stream) => stream,
            Err(err) => {
                log::debug!("coordinator notices unavailable: {err}");
                std::thread::sleep(NOTICE_RETRY);
                continue;
            }
        };
        loop {
            match stream.recv_timeout(Duration::from_secs(30)) {
                Ok(Some(Event::Notice(notice))) => {
                    ctx.invalidate();
                    // Told again once the names it needs were read, as if
                    // for the first time.
                    let before = shown.clone();
                    let admin = admin::Admin {
                        client: client.clone(),
                        ctx: Arc::clone(ctx),
                    };
                    let told = pollster::block_on(admin.names(None, |n| {
                        shown.clone_from(&before);
                        notices::describe(&notice, n.dir, n.ids, &mut shown, convert::now())
                    }));
                    if let Some(shown) = told
                        && tx.send(BackendEvent::Notice(shown)).is_err()
                    {
                        return;
                    }
                    let refreshes = matches!(
                        *notice,
                        CoreNotice::PolicyChanged { .. } | CoreNotice::Admin(_)
                    );
                    if refreshes && refresh_account(client, ctx) {
                        let approvals = ctx.account().approvals;
                        if tx.send(BackendEvent::Approvals(approvals)).is_err() {
                            return;
                        }
                    }
                }
                Ok(Some(Event::NameBlocked(blocked))) => {
                    let rules = rules_in_force(
                        client
                            .request(&Request::DnsRules)
                            .map_err(admin::client_error),
                    );
                    let until = blocked_until(&rules, &blocked.list.name);
                    let told = BackendEvent::Notice(notices::name_blocked(&blocked, until));
                    if tx.send(told).is_err() {
                        return;
                    }
                }
                Ok(Some(_) | None) => {
                    if tx.is_closed() {
                        return;
                    }
                }
                Err(_) => break,
            }
        }
    }
}

/// How long the event thread waits before subscribing again when the
/// service (or the phone's tunnel) is not there.
const SUBSCRIBE_RETRY: Duration = Duration::from_secs(2);

/// What the follower has to read again.
enum Follow {
    State(Box<acequia_ipc::Status>),
    Peers,
    Updates,
}

/// Reads what an event implies but does not carry, off the event thread,
/// so the next events are never held behind slow requests: the status
/// line's extras and the account after a state event (sending the status
/// again when they change what it shows), the peer list after a peers
/// event. Work that piles up is done once, with the latest status.
struct Follower(std::sync::mpsc::Sender<Follow>);

impl Follower {
    fn start(client: &Client, ctx: &Arc<Context>, tx: &UiSender<BackendEvent>) -> Self {
        let (work, jobs) = std::sync::mpsc::channel::<Follow>();
        let client = client.clone();
        let ctx = Arc::clone(ctx);
        let tx = tx.clone();
        let spawned = std::thread::Builder::new()
            .name("acequia-ipc-follow".into())
            .spawn(move || {
                while let Ok(first) = jobs.recv() {
                    let mut latest = None;
                    let mut peers = false;
                    let mut updates = false;
                    for job in std::iter::once(first).chain(jobs.try_iter()) {
                        match job {
                            Follow::State(status) => latest = Some(status),
                            Follow::Peers => peers = true,
                            Follow::Updates => updates = true,
                        }
                    }
                    if let Some(status) = latest {
                        let before = map_status(&status, &ctx);
                        if connected(&status) && !ctx.account().fresh() {
                            refresh_account(&client, &ctx);
                        }
                        read_extras(&client, &status, &ctx);
                        if let Some(state) = ctx.reauthentication_news()
                            && tx
                                .send(BackendEvent::Notice(notices::reauthentication(state)))
                                .is_err()
                        {
                            return;
                        }
                        if let Some(state) = ctx.suspension_news()
                            && tx
                                .send(BackendEvent::Notice(notices::suspension(state)))
                                .is_err()
                        {
                            return;
                        }
                        let after = map_status(&status, &ctx);
                        if after != before && tx.send(BackendEvent::Status(after)).is_err() {
                            return;
                        }
                    }
                    if updates
                        && let Ok(Reply::Updates(updates)) = client.request(&Request::Updates)
                        && tx.send(BackendEvent::Updates(*updates)).is_err()
                    {
                        return;
                    }
                    if peers
                        && let Some(list) = pollster_peers(&client, &ctx)
                        && tx.send(BackendEvent::Peers(list)).is_err()
                    {
                        return;
                    }
                }
            });
        if let Err(err) = spawned {
            log::error!("cannot follow the acequia service: {err}");
        }
        Self(work)
    }

    fn state(&self, status: acequia_ipc::Status) {
        let _ = self.0.send(Follow::State(Box::new(status)));
    }

    fn peers(&self) {
        let _ = self.0.send(Follow::Peers);
    }

    fn updates(&self) {
        let _ = self.0.send(Follow::Updates);
    }
}

/// The updates `call` answers with.
fn updates(
    call: impl Future<Output = Result<Reply, BackendError>> + 'static,
) -> Pending<UpdateStatus> {
    Box::pin(async move {
        match call.await? {
            Reply::Updates(updates) => Ok(*updates),
            _ => Err(unexpected()),
        }
    })
}

impl Backend for IpcBackend {
    /// Every feature the service and the coordinator answer; the rest
    /// have no call yet (see each method that answers `Unavailable`).
    fn offers(&self, feature: Feature) -> bool {
        match feature {
            Feature::ApproveMembers
            | Feature::AskUpdate
            | Feature::InstallService
            | Feature::EditIdentityProviders
            | Feature::Federation => false,
            Feature::LocalNetwork
            | Feature::RequestAccess
            | Feature::RequestUnblock
            | Feature::Scim
            | Feature::Integrations
            | Feature::Analytics
            | Feature::SuspendUser
            | Feature::IdentityProviders => true,
        }
    }

    fn events(&self) -> Events {
        let (tx, rx) = ui_channel();
        let client = self.client.clone();
        let ctx = Arc::clone(&self.ctx);
        let state_tx = tx.clone();
        let follow = Follower::start(&self.client, &self.ctx, &tx);
        let spawned = std::thread::Builder::new()
            .name("acequia-ipc-events".into())
            .spawn(move || {
                let tx = state_tx;
                let mut shown: Option<Box<acequia_ipc::Status>> = None;
                loop {
                    let stream = match client.subscribe(Topics {
                        state: true,
                        peers: true,
                        ..Topics::default()
                    }) {
                        Ok(stream) => stream,
                        Err(err) => {
                            log::debug!("service events unavailable: {err}");
                            if tx.is_closed() {
                                return;
                            }
                            std::thread::sleep(SUBSCRIBE_RETRY);
                            continue;
                        }
                    };
                    // Not in the snapshot; a service that just restarted may
                    // be the new version.
                    follow.updates();
                    for event in
                        stream
                            .snapshot()
                            .iter()
                            .cloned()
                            .map(Ok)
                            .chain(std::iter::from_fn(|| {
                                match stream.recv_timeout(Duration::from_secs(30)) {
                                    Ok(Some(event)) => Some(Ok(event)),
                                    Ok(None) => Some(Err(false)),
                                    Err(_) => None,
                                }
                            }))
                    {
                        // Forwarded at once: what needs more requests (the
                        // status line's extras, the account, the peer list)
                        // is read by the follower, which sends again.
                        let mapped = match event {
                            Ok(Event::State(status)) => {
                                let mapped = BackendEvent::Status(map_status(&status, &ctx));
                                follow.state((*status).clone());
                                shown = Some(status);
                                mapped
                            }
                            Ok(Event::Peers { .. }) => {
                                follow.peers();
                                continue;
                            }
                            Ok(Event::NetworksChanged(list)) => {
                                ctx.set_saved(list.networks.len());
                                let owner = ctx.account().me.as_ref().map(|me| me.name.clone());
                                BackendEvent::Networks(networks::networks(&list, owner.as_deref()))
                            }
                            Ok(Event::SwitchProgress(progress)) => {
                                let progress = networks::progress(progress);
                                BackendEvent::Switch(
                                    (progress.step != crate::backend::types::SwitchStep::Up)
                                        .then_some(progress),
                                )
                            }
                            Ok(Event::NetworkSwitched { from, to }) => {
                                // Another network: its owner and roles are read again.
                                ctx.invalidate();
                                BackendEvent::Switched {
                                    from: from.map(networks::id),
                                    to: to.map(networks::id),
                                }
                            }
                            Ok(Event::UpdatesChanged(updates)) => BackendEvent::Updates(*updates),
                            Ok(Event::AnalyticsChanged(change)) => {
                                match notices::analytics(&change, convert::now()) {
                                    Some(notice) => BackendEvent::Notice(notice),
                                    None => continue,
                                }
                            }
                            Ok(Event::Reauthentication(state)) => {
                                ctx.set_reauthentication(state);
                                if let Some(state) = ctx.reauthentication_news()
                                    && tx
                                        .send(BackendEvent::Notice(notices::reauthentication(
                                            state,
                                        )))
                                        .is_err()
                                {
                                    return;
                                }
                                match &shown {
                                    Some(status) => BackendEvent::Status(map_status(status, &ctx)),
                                    None => continue,
                                }
                            }
                            Ok(Event::Suspension(state)) => {
                                ctx.set_suspension(state);
                                if let Some(state) = ctx.suspension_news()
                                    && tx
                                        .send(BackendEvent::Notice(notices::suspension(state)))
                                        .is_err()
                                {
                                    return;
                                }
                                match &shown {
                                    Some(status) => BackendEvent::Status(map_status(status, &ctx)),
                                    None => continue,
                                }
                            }
                            Ok(Event::DnsFilterLock(state)) => {
                                ctx.set_dns_filter_lock(state);
                                match &shown {
                                    Some(status) => BackendEvent::Status(map_status(status, &ctx)),
                                    None => continue,
                                }
                            }
                            Ok(Event::Notice(_) | Event::Posture(_) | Event::NameBlocked(_))
                            | Err(_) => {
                                continue;
                            }
                        };
                        if tx.send(mapped).is_err() {
                            return;
                        }
                    }
                }
            });
        if let Err(err) = spawned {
            log::error!("cannot watch the acequia service: {err}");
        }
        let client = self.client.clone();
        let ctx = Arc::clone(&self.ctx);
        let spawned = std::thread::Builder::new()
            .name("acequia-ipc-notices".into())
            .spawn(move || relay_notices(&client, &ctx, &tx));
        if let Err(err) = spawned {
            log::error!("cannot relay coordinator notices: {err}");
        }
        rx
    }

    fn status(&self) -> Pending<Status> {
        let call = self.call(Request::Status);
        let admin = self.admin();
        let saved = self.call(Request::Networks);
        let exits = self.call(Request::ExitNodes);
        let dns = self.call(Request::Dns);
        let asked = self.call(Request::Reauthentication);
        let suspension = self.call(Request::Suspension);
        let filter_lock = self.call(Request::DnsFilterLock);
        Box::pin(async move {
            match call.await {
                Ok(Reply::Status(status)) => {
                    if let Ok(Reply::Networks(list)) = saved.await {
                        admin.ctx.set_saved(list.networks.len());
                    }
                    let exits = match exits.await {
                        Ok(Reply::ExitNodes(exits)) => exits,
                        _ => Vec::new(),
                    };
                    let blocked_day = match dns.await {
                        Ok(Reply::Dns(dns)) => {
                            Some(u32::try_from(dns.stats.blocked_last_day).unwrap_or(u32::MAX))
                        }
                        _ => None,
                    };
                    let reauthentication = match asked.await {
                        Ok(Reply::Reauthentication(state)) => state,
                        _ => Reauthentication::default(),
                    };
                    let suspension = match suspension.await {
                        Ok(Reply::Suspension(state)) => state,
                        _ => Suspension::default(),
                    };
                    let dns_filter_lock = match filter_lock.await {
                        Ok(Reply::DnsFilterLock(state)) => state,
                        _ => DnsFilterLock::default(),
                    };
                    admin.ctx.set_extras(state::StatusExtras {
                        exits,
                        blocked_day,
                        reauthentication,
                        suspension,
                        dns_filter_lock,
                    });
                    if connected(&status) && !admin.ctx.account().fresh() {
                        // Roles decide whether the Admin tab shows; a member
                        // or a user who is not the operator has none.
                        let _ = admin.me().await;
                    }
                    Ok(map_status(&status, &admin.ctx))
                }
                Ok(_) => Err(unexpected()),
                Err(BackendError::ServiceDown) => Ok(Status {
                    enrollment: Enrollment::ServiceMissing,
                    connection: Connection::ServiceDown { retry_in: 5 },
                    org: String::new(),
                    device: String::new(),
                    ipv6: String::new(),
                    initials: String::new(),
                    exit_node: None,
                    internet_blocked: false,
                    dns_blocked_day: None,
                    dns_active: false,
                    admin: None,
                    pending_approvals: 0,
                    version: String::new(),
                    registration_problem: None,
                    locked: false,
                    reauthentication: Reauthentication::default(),
                    suspended: false,
                    dns_filter_locked: false,
                }),
                Err(err) => Err(err),
            }
        })
    }

    fn peers(&self) -> Pending<Vec<Peer>> {
        let client = self.client.clone();
        let ctx = Arc::clone(&self.ctx);
        Box::pin(async move {
            let peers = all_peers(client, Arc::clone(&ctx)).await?;
            Ok(peers.iter().map(|p| map_peer(p, &ctx)).collect())
        })
    }

    fn peer(&self, id: DeviceId) -> Pending<PeerDetail> {
        let client = self.client.clone();
        let admin = self.admin();
        Box::pin(async move {
            let ctx = Arc::clone(&admin.ctx);
            let peers = all_peers(client, Arc::clone(&ctx)).await?;
            let wanted = remote_id(&ctx, id).ok_or(BackendError::Unavailable)?;
            let info = peers
                .iter()
                .find(|p| p.id == wanted)
                .ok_or(BackendError::Unavailable)?;
            // Only the operator may ask the coordinator; anyone else sees
            // the peer without whether it is reachable or why not.
            let (posture_block, allowed) =
                match admin::explain_self_remote(&admin, wanted, info.name.to_string()).await {
                    Ok((block, allowed)) => (block, Some(allowed)),
                    Err(_) => (None, None),
                };
            Ok(PeerDetail {
                peer: map_peer(info, &ctx),
                os: String::new(),
                seen: None,
                fqdn: info.fqdn.clone().unwrap_or_default(),
                ipv6: info.ipv6.to_string(),
                ipv4: info.ipv4.map(|v| v.to_string()),
                access: None,
                allowed,
                my_groups: vec![],
                posture_block,
            })
        })
    }

    fn ping(&self, peer: DeviceId) -> Pending<Option<u32>> {
        let Some(remote) = remote_id(&self.ctx, peer) else {
            return unavailable();
        };
        let call = self.call(Request::Ping { peer: remote });
        Box::pin(async move {
            let Reply::Pong(pong) = call.await? else {
                return Err(unexpected());
            };
            Ok(pong
                .rtt
                .map(|rtt| u32::try_from(rtt.as_micros().div_ceil(1_000)).unwrap_or(u32::MAX)))
        })
    }

    fn set_connected(&self, up: bool) -> Pending<()> {
        self.done(if up { Request::Up } else { Request::Down })
    }

    /// The exit nodes the device's rules let it use, as the netmap lists
    /// them; the service refuses any other.
    fn exit_nodes_available(&self) -> Pending<Vec<ExitChoice>> {
        let call = self.call(Request::ExitNodes);
        let ctx = Arc::clone(&self.ctx);
        Box::pin(async move {
            let Reply::ExitNodes(exits) = call.await? else {
                return Err(unexpected());
            };
            Ok(exits
                .into_iter()
                .map(|exit| ExitChoice {
                    id: local_id(&ctx, exit.id),
                    name: exit.name.to_string(),
                    region: String::new(),
                    path: if exit.online {
                        PeerPath::Online
                    } else {
                        PeerPath::Offline { since: None }
                    },
                })
                .collect())
        })
    }

    fn set_exit_node(&self, exit: Option<DeviceId>) -> Pending<()> {
        let exit_node = match exit {
            None => acequia_ipc::ExitNode::None,
            Some(id) => match remote_id(&self.ctx, id) {
                Some(remote) => acequia_ipc::ExitNode::Device(remote),
                None => return unavailable(),
            },
        };
        self.done(Request::SetPreferences(PreferencesUpdate {
            accept_dns: None,
            exit_node: Some(exit_node),
        }))
    }

    fn local_network(&self) -> Pending<Option<bool>> {
        let call = self.call(Request::LocalNetwork);
        Box::pin(async move {
            // A service that predates the choice drops the request.
            Ok(match call.await {
                Ok(Reply::LocalNetwork(local)) if local.adjustable => Some(local.allowed),
                _ => None,
            })
        })
    }

    fn set_local_network(&self, allowed: bool) -> Pending<()> {
        self.done(Request::SetLocalNetwork { allowed })
    }

    fn dns(&self) -> Pending<DnsInfo> {
        let call = self.call(Request::Dns);
        let status = self.call(Request::Status);
        let history = self.call(history_page(RECENT_BLOCKED));
        let words = self.call(Request::DnsLists);
        let rules = self.call(Request::DnsRules);
        let filter_lock = self.call(Request::DnsFilterLock);
        Box::pin(async move {
            let Reply::Dns(dns) = call.await? else {
                return Err(unexpected());
            };
            let Reply::Status(status) = status.await? else {
                return Err(unexpected());
            };
            let enabled = status.preferences.accept_dns;
            let words = list_words(words.await);
            let rules = rules_in_force(rules.await);
            // An older service knows no such lock.
            let filter_locked =
                matches!(filter_lock.await, Ok(Reply::DnsFilterLock(state)) if state.locked);
            Ok(DnsInfo {
                enabled,
                // Turning it on is always the person's.
                kept_on: if !enabled {
                    None
                } else if status.locked {
                    Some(DnsKeptBy::Connection)
                } else {
                    filter_locked.then_some(DnsKeptBy::Filter)
                },
                policy_group: dns.domain.map(|d| d.to_string()).unwrap_or_default(),
                lists: u32::try_from(dns.blocklists.len()).unwrap_or(u32::MAX),
                blocked_day: u32::try_from(dns.stats.blocked_last_day).unwrap_or(u32::MAX),
                blocked: u32::try_from(dns.stats.blocked).unwrap_or(u32::MAX),
                queries: u32::try_from(dns.stats.queries).unwrap_or(u32::MAX),
                // Another account's device, or a service without it.
                history: history
                    .await
                    .ok()
                    .and_then(|page| dns_history(page, &words, &rules)),
                allowed: allowed_names(&rules),
            })
        })
    }

    fn dns_history(&self) -> Pending<DnsHistory> {
        let call = self.call(history_page(acequia_ipc::dns_history::MAX_DNS_HISTORY_PAGE));
        let lists = self.call(Request::DnsLists);
        let rules = self.call(Request::DnsRules);
        Box::pin(async move {
            let page = call.await?;
            let lists = list_words(lists.await);
            let rules = rules_in_force(rules.await);
            dns_history(page, &lists, &rules).ok_or_else(unexpected)
        })
    }

    fn clear_dns_history(&self) -> Pending<()> {
        self.done(Request::ClearDnsHistory)
    }

    fn set_dns_history_recording(&self, recording: bool) -> Pending<()> {
        self.done(Request::RecordDnsHistory { record: recording })
    }

    fn set_dns_enabled(&self, enabled: bool) -> Pending<()> {
        self.done(Request::SetPreferences(PreferencesUpdate {
            accept_dns: Some(enabled),
            exit_node: None,
        }))
    }

    fn request_unblock(&self, domain: String, note: String) -> Pending<()> {
        admin::request_unblock(&self.admin(), domain, note)
    }

    fn request_access(&self, peer: DeviceId, note: String) -> Pending<()> {
        admin::request_access(&self.admin(), peer, note)
    }

    fn asks(&self, mailbox: AskBox, skip: usize) -> Pending<Page<Ask>> {
        admin::asks(&self.admin(), mailbox, skip, self.peers())
    }

    fn answer_ask(&self, id: AskId, granted: bool, reason: String) -> Pending<()> {
        admin::answer_ask(&self.admin(), id, granted, reason)
    }

    fn account(&self) -> Pending<Account> {
        let account = admin::account(&self.admin());
        let client = self.client.clone();
        let joining = Arc::clone(&self.joining);
        Box::pin(async move {
            let mut account = account.await?;
            if account.unlinked() {
                // M18 offers the network's providers to link the account to.
                account.providers = sign_in::providers(&client, &joining).await;
            }
            Ok(account)
        })
    }

    fn my_devices(&self) -> Pending<Vec<MyDevice>> {
        let client = self.client.clone();
        let admin = self.admin();
        Box::pin(async move {
            let peers = all_peers(client, Arc::clone(&admin.ctx))
                .await
                .unwrap_or_default();
            admin::my_devices(&admin, peers).await
        })
    }

    fn networks(&self) -> Pending<Networks> {
        self.list_networks()
    }

    fn switch_network(&self, id: NetworkId, confirmed: bool) -> Pending<SwitchOutcome> {
        self.switch_to(&id, confirmed)
    }

    fn cancel_switch(&self) -> Pending<()> {
        self.done(Request::CancelSwitch)
    }

    fn rename_network(&self, id: NetworkId, label: String) -> Pending<()> {
        self.rename(&id, &label)
    }

    fn remove_network(&self, id: NetworkId, leave: bool) -> Pending<()> {
        self.network_request(&id, |id| Request::RemoveNetwork { id, leave })
    }

    fn check_network(&self, id: NetworkId) -> Pending<()> {
        self.network_request(&id, |id| Request::CheckNetwork { id })
    }

    fn diagnostics(&self) -> Pending<Diagnostics> {
        let call = self.call(Request::Status);
        Box::pin(async move {
            let Reply::Status(status) = call.await? else {
                return Err(unexpected());
            };
            let session = match &status.session {
                SessionState::Connected => t!("backend-session-connected"),
                SessionState::PendingApproval => t!("backend-waiting-for-approval-2"),
                SessionState::Connecting => t!("backend-session-connecting"),
                SessionState::Idle => t!("backend-no-session"),
                SessionState::Disconnected { .. } => t!("backend-session-reconnecting"),
                SessionState::Stopped { .. } => t!("backend-session-ended"),
            };
            let coordinator = match &status.login {
                LoginState::LoggedIn(me) => t!(
                    "backend-text-2",
                    coordinator = me.coordinator,
                    session = session
                ),
                _ => t!("backend-no-network").into(),
            };
            Ok(Diagnostics {
                service: t!("backend-running-version", version = status.version),
                service_ok: true,
                coordinator,
                nat: None,
                last_error: status.last_error.clone(),
                interface: match &status.tunnel {
                    TunnelState::Up { interface } => interface.clone(),
                    TunnelState::Down => t!("backend-off-2").into(),
                    TunnelState::Failed { reason } => reason.clone(),
                },
            })
        })
    }

    fn export_logs(&self) -> Pending<String> {
        let call = self.call(Request::Logs {
            lines: acequia_ipc::MAX_LOG_LINES,
        });
        Box::pin(async move {
            match call.await? {
                Reply::Logs(lines) => Ok(lines.join("\n")),
                _ => Err(unexpected()),
            }
        })
    }

    fn diagnostics_report(
        &self,
        include_names: bool,
    ) -> Pending<acequia_ipc::diagnostics::Diagnostics> {
        let call = self.call(Request::Diagnostics(
            acequia_ipc::diagnostics::DiagnosticsRequest {
                include_names,
                log_lines: acequia_ipc::MAX_LOG_LINES,
            },
        ));
        Box::pin(async move {
            match call.await? {
                Reply::Diagnostics(report) => Ok(*report),
                _ => Err(unexpected()),
            }
        })
    }

    fn logout(&self) -> Pending<()> {
        self.done(Request::Logout)
    }

    fn explain_self(&self, target: DeviceId) -> Pending<SelfExplanation> {
        let peers = self.peers();
        let admin = self.admin();
        Box::pin(async move {
            let name = peers
                .await
                .ok()
                .and_then(|peers| peers.into_iter().find(|p| p.id == target))
                .map(|p| p.name)
                .unwrap_or_default();
            admin::explain_self(&admin, target, name).await
        })
    }

    fn device_checks(&self) -> Pending<Vec<DeviceCheck>> {
        let checks = self.call(Request::DeviceChecks);
        let asked = self.call(Request::Posture);
        let admin = self.admin();
        Box::pin(async move {
            let Reply::DeviceChecks(report) = checks.await? else {
                return Err(unexpected());
            };
            let Reply::Posture(state) = asked.await? else {
                return Err(unexpected());
            };
            admin::device_checks(&admin, *report, state.required.checks).await
        })
    }

    fn probe_coordinator(&self, address: String) -> Pending<CoordinatorInfo> {
        sign_in::probe(self.client.clone(), Arc::clone(&self.joining), address)
    }

    fn sign_in(&self, provider: String) -> Pending<Enrollment> {
        sign_in::sign_in(self.client.clone(), Arc::clone(&self.joining), provider)
    }

    fn join_open(&self, device_name: String) -> Pending<Enrollment> {
        sign_in::join_open(self.client.clone(), Arc::clone(&self.joining), device_name)
    }

    fn redeem_invite(&self, code: String) -> Pending<Enrollment> {
        let parsed = code.trim().parse::<acequia_core::InviteCode>();
        let Ok(code) = parsed else {
            return Box::pin(async {
                Err(BackendError::Refused(t!("backend-code-isn-t-valid").into()))
            });
        };
        let call = self.call(Request::Login(Box::new(Login {
            code,
            name: None,
            coordinator: None,
            org_key: None,
            activate: true,
        })));
        Box::pin(async move {
            call.await.map_err(join_refusal)?;
            Ok(Enrollment::Enrolled)
        })
    }

    fn inspect_invite(&self, link: String) -> Pending<InviteInfo> {
        let link = match parse_link(&link) {
            Ok(link) => link,
            Err(error) => return Box::pin(async move { Err(error) }),
        };
        let call = self.call(Request::InspectInvite(Box::new(link.clone())));
        Box::pin(async move {
            match call.await? {
                Reply::Invite(preview) => Ok(InviteInfo::new(&link, &preview)),
                _ => Err(unexpected()),
            }
        })
    }

    fn join(&self, link: String, device_name: String, activate: bool) -> Pending<Enrollment> {
        let link = match parse_link(&link) {
            Ok(link) => link,
            Err(error) => return Box::pin(async move { Err(error) }),
        };
        let name = device_name.trim();
        let name = if name.is_empty() {
            None
        } else {
            match acequia_core::DeviceName::try_from(name) {
                Ok(name) => Some(name),
                Err(_) => {
                    return Box::pin(async {
                        Err(BackendError::Refused(
                            t!("backend-device-name-isn-t-valid").into(),
                        ))
                    });
                }
            }
        };
        let org = link.org_key().org_id();
        let before = self.call(Request::Status);
        let call = self.call(Request::Join(Box::new(Join {
            link,
            name,
            activate,
        })));
        let client = self.client.clone();
        let wait = self.join_wait;
        Box::pin(async move {
            let additional = matches!(
                before.await,
                Ok(Reply::Status(status)) if matches!(status.login, LoginState::LoggedIn(_))
            );
            call.await.map_err(join_refusal)?;
            if additional {
                additional_outcome(&client, org, wait).await
            } else {
                join_outcome(&client, wait).await
            }
        })
    }

    fn cancel_enrollment(&self) -> Pending<()> {
        self.done(Request::Logout)
    }

    fn install_service(&self) -> Pending<()> {
        unavailable()
    }

    fn link_account(&self, provider: String) -> Pending<()> {
        let signed_in = sign_in::sign_in(self.client.clone(), Arc::clone(&self.joining), provider);
        let ctx = Arc::clone(&self.ctx);
        Box::pin(async move {
            signed_in.await?;
            // The account changed: read it again.
            ctx.forget_account();
            ctx.invalidate();
            Ok(())
        })
    }

    fn reauthentication(&self) -> Pending<ReauthSettings> {
        admin::reauthentication(&self.admin())
    }
    fn set_reauthentication(&self, settings: ReauthSettings) -> Pending<Submitted> {
        admin::set_reauthentication(&self.admin(), settings)
    }
    fn renew_device(&self, id: DeviceId) -> Pending<()> {
        admin::renew_device(&self.admin(), id)
    }
    fn sign_in_providers(&self) -> Pending<Vec<String>> {
        let client = self.client.clone();
        let joining = Arc::clone(&self.joining);
        Box::pin(async move { Ok(sign_in::providers(&client, &joining).await) })
    }

    fn admin_overview(&self) -> Pending<AdminOverview> {
        admin::admin_overview(&self.admin())
    }
    fn approvals(&self) -> Pending<Vec<DeviceApproval>> {
        admin::approvals(&self.admin())
    }
    fn decide_approval(&self, device: DeviceId, approve: bool) -> Pending<()> {
        admin::decide_approval(&self.admin(), device, approve)
    }
    fn set_approve_members(&self, _on: bool) -> Pending<()> {
        unavailable()
    }
    fn invites(&self) -> Pending<Vec<Invite>> {
        admin::invites(&self.admin())
    }
    fn create_invite(&self, invite: NewInvite) -> Pending<Invite> {
        admin::create_invite(&self.admin(), invite)
    }
    fn revoke_invite(&self, id: InviteId) -> Pending<()> {
        admin::revoke_invite(&self.admin(), id)
    }
    fn users(&self, query: String, after: Option<UserId>) -> Pending<Page<UserSummary>> {
        admin::users(&self.admin(), query, after)
    }
    fn user(&self, id: UserId) -> Pending<UserDetail> {
        admin::user(&self.admin(), id)
    }
    fn set_user_admin(&self, id: UserId, admin: bool) -> Pending<()> {
        admin::set_user_admin(&self.admin(), id, admin)
    }
    fn suspend_user(&self, id: UserId, suspended: bool) -> Pending<()> {
        admin::suspend_user(&self.admin(), id, suspended)
    }
    fn delete_user(&self, id: UserId) -> Pending<()> {
        admin::delete_user(&self.admin(), id)
    }
    fn rename_user(&self, id: UserId, name: String) -> Pending<()> {
        admin::rename_user(&self.admin(), id, name)
    }
    fn rename_device(&self, id: DeviceId, name: String) -> Pending<()> {
        admin::rename_device(&self.admin(), id, name)
    }
    fn revoke_device(&self, id: DeviceId) -> Pending<()> {
        admin::revoke_device(&self.admin(), id)
    }
    fn groups(&self, query: String, after: Option<GroupId>) -> Pending<Page<GroupSummary>> {
        admin::groups(&self.admin(), query, after)
    }
    fn group_members(&self, id: GroupId, skip: usize) -> Pending<Page<String>> {
        admin::group_members(&self.admin(), id, skip)
    }
    fn group(&self, id: GroupId) -> Pending<GroupDetail> {
        admin::group(&self.admin(), id)
    }
    fn create_group(&self, name: String) -> Pending<GroupId> {
        admin::create_group(&self.admin(), name)
    }
    fn rename_group(&self, id: GroupId, name: String) -> Pending<()> {
        admin::rename_group(&self.admin(), id, name)
    }
    fn delete_group(&self, id: GroupId) -> Pending<()> {
        admin::delete_group(&self.admin(), id)
    }
    fn change_membership(&self, changes: Vec<MembershipChange>) -> Pending<Submitted> {
        admin::change_membership(&self.admin(), changes)
    }
    fn org_settings(&self) -> Pending<OrgSettings> {
        admin::org_settings(&self.admin())
    }
    fn set_org_settings(&self, settings: OrgSettings) -> Pending<OrgSettings> {
        admin::set_org_settings(&self.admin(), settings)
    }
    fn infrastructure(&self) -> Pending<Infrastructure> {
        let call = self.call(Request::Status);
        let exits = self.call(Request::ExitNodes);
        Box::pin(async move {
            let Reply::Status(status) = call.await? else {
                return Err(unexpected());
            };
            let coordinators = match &status.login {
                LoginState::LoggedIn(me) => vec![InfraNode {
                    name: me.coordinator.to_string(),
                    detail: t!("backend-coordinator").into(),
                    path: match status.session {
                        SessionState::Connected => PeerPath::Online,
                        SessionState::Connecting | SessionState::Idle => PeerPath::Connecting,
                        _ => PeerPath::Offline { since: None },
                    },
                    exit: false,
                }],
                LoginState::LoggedOut | LoginState::Registering => Vec::new(),
            };
            // The exit nodes this device may use, as its netmap lists them.
            let relays = match exits.await {
                Ok(Reply::ExitNodes(exits)) => exits
                    .iter()
                    .map(|exit| InfraNode {
                        name: exit.name.to_string(),
                        detail: t!("backend-exit-node").into(),
                        path: if exit.online {
                            PeerPath::Online
                        } else {
                            PeerPath::Offline { since: None }
                        },
                        exit: true,
                    })
                    .collect(),
                _ => Vec::new(),
            };
            Ok(Infrastructure {
                coordinators,
                relays,
                warning: None,
            })
        })
    }
    fn identity(&self) -> Pending<IdentitySettings> {
        admin::identity(&self.admin())
    }
    fn save_provider(&self, _provider: NewProvider) -> Pending<()> {
        unavailable()
    }
    fn federations(&self) -> Pending<Vec<Federation>> {
        Box::pin(async { Ok(Vec::new()) })
    }
    fn preview_federation(&self, _code: String) -> Pending<FederationPreview> {
        unavailable()
    }
    fn confirm_federation(&self, _code: String, _shared: Vec<GroupId>) -> Pending<()> {
        unavailable()
    }
    fn rules_list(&self, filter: RuleFilter, query: String) -> Pending<RuleList> {
        admin::rules_list(&self.admin(), filter, query)
    }
    fn rule(&self, id: RuleId) -> Pending<Rule> {
        admin::rule(&self.admin(), id)
    }
    fn directory_search(
        &self,
        query: String,
        kind: TargetKind,
        scope: PickScope,
    ) -> Pending<SearchResults> {
        admin::directory_search(&self.admin(), query, kind, scope)
    }
    fn changes_preview(&self, change: Change) -> Pending<Preview> {
        admin::changes_preview(&self.admin(), change)
    }
    fn changes_submit(&self, change: Change, note: String) -> Pending<Submitted> {
        admin::changes_submit(&self.admin(), change, note)
    }
    fn requests_list(&self, mailbox: Mailbox) -> Pending<Vec<ChangeRequest>> {
        admin::requests_list(&self.admin(), mailbox)
    }
    fn request(&self, id: RequestId) -> Pending<RequestDetail> {
        admin::request(&self.admin(), id)
    }
    fn approve_request(&self, id: RequestId, revision: u64) -> Pending<u64> {
        admin::approve_request(&self.admin(), id, revision)
    }
    fn reject_request(&self, id: RequestId, revision: u64, reason: String) -> Pending<()> {
        admin::reject_request(&self.admin(), id, revision, reason)
    }
    fn withdraw_request(&self, id: RequestId) -> Pending<()> {
        admin::withdraw_request(&self.admin(), id)
    }
    fn update_request(&self, id: RequestId, change: Change) -> Pending<Submitted> {
        admin::update_request(&self.admin(), id, change)
    }
    /// The coordinator has no call to ask an author for an update; the
    /// author is told when their request goes stale.
    fn ask_update(&self, _id: RequestId) -> Pending<()> {
        unavailable()
    }
    fn explain(
        &self,
        from: DeviceId,
        to: DeviceId,
        port: Option<u16>,
        at: Moment,
    ) -> Pending<Explanation> {
        admin::explain(&self.admin(), from, to, port, at)
    }
    fn history(&self, filter: HistoryFilter, before: Option<u64>) -> Pending<Page<PolicyVersion>> {
        admin::history(&self.admin(), filter, before)
    }
    fn version(&self, version: u64) -> Pending<PolicyVersion> {
        admin::version(&self.admin(), version)
    }
    fn roles(&self) -> Pending<Vec<RoleSummary>> {
        admin::roles(&self.admin())
    }
    fn role(&self, role: Role) -> Pending<RoleDetail> {
        admin::role(&self.admin(), role)
    }
    fn set_role_member(&self, role: Role, user: UserId, member: bool) -> Pending<()> {
        admin::set_role_member(&self.admin(), role, user, member)
    }
    fn access_devices(&self, query: String, include: Vec<DeviceId>) -> Pending<Vec<Peer>> {
        admin::access_devices(&self.admin(), query, include)
    }
    fn decide_exit_node(&self, device: DeviceId, approve: bool) -> Pending<Submitted> {
        admin::decide_exit_node(&self.admin(), device, approve)
    }
    fn exit_node_admin(&self) -> Pending<Vec<ExitNodeAdmin>> {
        admin::exit_node_admin(&self.admin())
    }
    fn shares(&self) -> Pending<Vec<Share>> {
        admin::shares(&self.admin())
    }
    fn dns_lists(&self) -> Pending<Vec<DnsList>> {
        admin::dns_lists(&self.admin())
    }
    fn save_dns_list(
        &self,
        id: Option<DnsListId>,
        spec: DnsListSpec,
        file: Option<PickedText>,
    ) -> Pending<Submitted> {
        admin::save_dns_list(&self.admin(), id, spec, file)
    }
    fn delete_dns_list(&self, id: DnsListId) -> Pending<Submitted> {
        admin::delete_dns_list(&self.admin(), id)
    }
    fn refresh_dns_list(&self, id: DnsListId) -> Pending<()> {
        admin::refresh_dns_list(&self.admin(), id)
    }
    fn dns_rules(&self) -> Pending<Vec<DnsRule>> {
        admin::dns_rules(&self.admin())
    }
    fn preview_dns_rule(&self, id: Option<DnsRuleId>, rule: DnsRuleForm) -> Pending<DnsRuleReach> {
        admin::preview_dns_rule(&self.admin(), id, rule)
    }
    fn save_dns_rule(
        &self,
        id: Option<DnsRuleId>,
        rule: DnsRuleForm,
        note: String,
    ) -> Pending<Submitted> {
        admin::save_dns_rule(&self.admin(), id, rule, note)
    }
    fn turn_dns_rule(&self, id: DnsRuleId, enabled: bool) -> Pending<Submitted> {
        admin::turn_dns_rule(&self.admin(), id, enabled)
    }
    fn dns_filter_lock(&self) -> Pending<DnsFilterLockInfo> {
        admin::dns_filter_lock(&self.admin())
    }
    fn set_dns_filter_lock(&self, lock: DnsFilterLockForm) -> Pending<DnsFilterLockInfo> {
        admin::set_dns_filter_lock(&self.admin(), lock)
    }
    fn delete_dns_rule(&self, id: DnsRuleId) -> Pending<Submitted> {
        admin::delete_dns_rule(&self.admin(), id)
    }
    fn explain_dns(&self, who: Target, name: String) -> Pending<DnsExplained> {
        admin::explain_dns(&self.admin(), who, name)
    }

    fn posture(&self, device: DeviceId) -> Pending<DevicePosture> {
        admin::posture(&self.admin(), device)
    }

    fn analytics_settings(&self) -> Pending<AnalyticsSettingsView> {
        admin::analytics_settings(&self.admin())
    }
    fn analytics_query(&self, query: AnalyticsQuery) -> Pending<AnalyticsResult> {
        admin::analytics_query(&self.admin(), query)
    }
    fn analytics_exports(
        &self,
        dataset: Dataset,
        from_day: u32,
        to_day: u32,
    ) -> Pending<Vec<ExportDay>> {
        admin::analytics_exports(&self.admin(), dataset, from_day, to_day)
    }
    fn analytics_export(&self, dataset: Dataset, day: u32) -> Pending<String> {
        admin::analytics_export(&self.admin(), dataset, day)
    }
    fn set_analytics(&self, spec: AnalyticsSettingsSpec) -> Pending<Submitted> {
        admin::set_analytics(&self.admin(), spec)
    }
    fn analytics_domains(&self) -> Pending<AnalyticsDomainsView> {
        admin::analytics_domains(&self.admin())
    }
    fn set_analytics_domains(&self, spec: AnalyticsDomainsSpec) -> Pending<Submitted> {
        admin::set_analytics_domains(&self.admin(), spec)
    }
    fn analytics_more_domains(&self) -> Pending<AnalyticsMoreDomainsView> {
        admin::analytics_more_domains(&self.admin())
    }

    fn set_analytics_more_domains(&self, spec: AnalyticsMoreDomainsSpec) -> Pending<Submitted> {
        admin::set_analytics_more_domains(&self.admin(), spec)
    }

    fn analytics_alerts(&self) -> Pending<Vec<AlertView>> {
        admin::analytics_alerts(&self.admin())
    }
    fn save_analytics_alert(&self, id: Option<AlertId>, spec: AlertSpec) -> Pending<AlertView> {
        admin::save_analytics_alert(&self.admin(), id, spec)
    }
    fn delete_analytics_alert(&self, id: AlertId) -> Pending<()> {
        admin::delete_analytics_alert(&self.admin(), id)
    }
    fn updates(&self) -> Pending<UpdateStatus> {
        updates(self.call(Request::Updates))
    }
    fn check_updates(&self) -> Pending<UpdateStatus> {
        updates(self.call(Request::CheckUpdates))
    }
    fn analytics_preview(&self) -> Pending<AnalyticsPreview> {
        let call = self.call(Request::AnalyticsPreview);
        Box::pin(async move {
            match call.await? {
                Reply::AnalyticsPreview(preview) => Ok(*preview),
                _ => Err(unexpected()),
            }
        })
    }
    fn scim(&self) -> Pending<ScimStatus> {
        admin::scim(&self.admin())
    }
    fn scim_groups(&self, skip: usize) -> Pending<Page<ScimGroup>> {
        admin::scim_groups(&self.admin(), skip)
    }
    fn scim_events(&self, skip: usize) -> Pending<Page<ScimEvent>> {
        admin::scim_events(&self.admin(), skip)
    }
    fn scim_people(&self, skip: usize) -> Pending<Page<ScimPerson>> {
        admin::scim_people(&self.admin(), skip)
    }
    fn connect_scim(
        &self,
        provider: ScimProvider,
        on_leave: ScimLeaver,
    ) -> Pending<ScimCredentials> {
        admin::connect_scim(&self.admin(), provider, on_leave)
    }
    fn rotate_scim(&self) -> Pending<ScimCredentials> {
        admin::rotate_scim(&self.admin())
    }
    fn set_scim_on_leave(&self, on_leave: ScimLeaver) -> Pending<()> {
        admin::set_scim_on_leave(&self.admin(), on_leave)
    }
    fn disconnect_scim(&self, reactivate: bool) -> Pending<()> {
        admin::disconnect_scim(&self.admin(), reactivate)
    }
    fn map_scim_group(&self, group: acequia_core::LocalId, to: ScimMapping) -> Pending<()> {
        admin::map_scim_group(&self.admin(), group, to)
    }
    fn link_scim_person(&self, person: acequia_core::LocalId, same: bool) -> Pending<()> {
        admin::link_scim_person(&self.admin(), person, same)
    }
    fn integrations(&self) -> Pending<IntegrationsSummary> {
        admin::integrations(&self.admin())
    }
    fn tokens(&self) -> Pending<Tokens> {
        admin::tokens(&self.admin())
    }
    fn past_tokens(&self, after: Option<TokenId>) -> Pending<Page<Token>> {
        admin::past_tokens(&self.admin(), after)
    }
    fn token(&self, id: TokenId) -> Pending<Token> {
        admin::token(&self.admin(), id)
    }
    fn token_activity(&self, id: TokenId, after: Option<TokenCall>) -> Pending<Page<TokenCall>> {
        admin::token_activity(&self.admin(), id, after)
    }
    fn token_delegable(&self) -> Pending<Vec<DelegableRole>> {
        admin::token_delegable(&self.admin())
    }
    fn create_token(&self, token: NewToken, note: String) -> Pending<Created<Token>> {
        admin::create_token(&self.admin(), token, note)
    }
    fn claim_token(&self, id: TokenId) -> Pending<Secret> {
        admin::claim_token(&self.admin(), id)
    }
    fn revoke_token(&self, id: TokenId, reason: String) -> Pending<()> {
        admin::revoke_token(&self.admin(), id, reason)
    }
    fn webhooks(&self) -> Pending<Vec<Webhook>> {
        admin::webhooks(&self.admin())
    }
    fn webhook(&self, id: WebhookId) -> Pending<Webhook> {
        admin::webhook(&self.admin(), id)
    }
    fn webhook_deliveries(
        &self,
        id: WebhookId,
        state: Option<DeliveryState>,
        after: Option<Delivery>,
    ) -> Pending<Page<Delivery>> {
        admin::webhook_deliveries(&self.admin(), id, state, after)
    }
    fn webhook_delivery(&self, webhook: WebhookId, id: String) -> Pending<Delivery> {
        admin::webhook_delivery(&self.admin(), webhook, id)
    }
    fn create_webhook(&self, webhook: NewWebhook, note: String) -> Pending<Created<Webhook>> {
        admin::create_webhook(&self.admin(), webhook, note)
    }
    fn update_webhook(
        &self,
        id: WebhookId,
        webhook: NewWebhook,
        note: String,
    ) -> Pending<Submitted> {
        admin::update_webhook(&self.admin(), id, webhook, note)
    }
    fn claim_webhook_secret(&self, id: WebhookId) -> Pending<Secret> {
        admin::claim_webhook_secret(&self.admin(), id)
    }
    fn set_webhook_enabled(&self, id: WebhookId, enabled: bool) -> Pending<()> {
        admin::set_webhook_enabled(&self.admin(), id, enabled)
    }
    fn rotate_webhook_secret(&self, id: WebhookId) -> Pending<Secret> {
        admin::rotate_webhook_secret(&self.admin(), id)
    }
    fn delete_webhook(&self, id: WebhookId) -> Pending<()> {
        admin::delete_webhook(&self.admin(), id)
    }
    fn test_webhook(&self, id: WebhookId) -> Pending<Delivery> {
        admin::test_webhook(&self.admin(), id)
    }
    fn retry_delivery(&self, webhook: WebhookId, id: String) -> Pending<Delivery> {
        admin::retry_delivery(&self.admin(), webhook, id)
    }
    fn resume_webhook(&self, id: WebhookId) -> Pending<u32> {
        admin::resume_webhook(&self.admin(), id)
    }
}

/// Blocking fetch of the whole peer list from the event thread.
fn pollster_peers(client: &Client, ctx: &Context) -> Option<Vec<Peer>> {
    let mut out = Vec::new();
    loop {
        let offset = u32::try_from(out.len()).unwrap_or(u32::MAX);
        let Ok(Reply::Peers(page)) = client.request(&Request::Peers {
            offset,
            limit: acequia_ipc::MAX_PEERS_PAGE,
        }) else {
            return None;
        };
        let done = page.peers.is_empty()
            || offset + u32::try_from(page.peers.len()).unwrap_or(0) >= page.total;
        out.extend(page.peers.iter().map(|p| map_peer(p, ctx)));
        if done {
            return Some(out);
        }
    }
}
