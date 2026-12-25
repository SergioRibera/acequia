//! What the interface reads and changes, behind one trait.
//!
//! The member side maps onto the client service IPC (`acequia-ipc`, see
//! [`ipc`]); the admin side follows the implementation contract of
//! `design/policy-editor.md` (section 9) and is served by [`mock`] until
//! the coordinator admin API exists. Screens never know which one runs.

pub mod clock;
pub mod links;
pub mod mock;
pub mod offload;
pub mod types;

pub mod ipc;
pub mod tunnel;

use acequia_i18n::t;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;

use acequia_ipc::updates::UpdateStatus;

pub use types::*;

pub(crate) use offload::sleep;

/// How long a [`Backend::ping`] waits for its answer, in seconds.
pub const PING_WAIT_SECS: u64 = 3;

/// A future the UI awaits on its own executor.
pub type Pending<T> = Pin<Box<dyn Future<Output = Result<T, BackendError>>>>;

/// Why a call failed, worded for the person using the app.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum BackendError {
    /// The local acequia service does not answer.
    #[error("{}", t!("error-service-down"))]
    ServiceDown,
    /// The service or the coordinator did not answer in time; the change
    /// may still have been applied.
    #[error("{}", t!("error-timed-out"))]
    TimedOut,
    /// The coordinator cannot be reached; nothing was applied.
    #[error("{}", t!("error-coordinator-unreachable"))]
    CoordinatorUnreachable,
    /// The coordinator or service refused the change.
    #[error("{0}")]
    Refused(String),
    /// The request failed validation.
    #[error("{}", t!("error-invalid"))]
    Invalid(Vec<FieldError>),
    /// A newer version changed the same rule.
    #[error("{}", t!("error-stale-base", current = current))]
    StaleBase { current: u64 },
    /// The author updated the request after it was opened; nothing was
    /// decided.
    #[error("{}", t!("error-request-changed"))]
    RequestChanged { revision: u64 },
    /// The account cannot do this.
    #[error("{}", t!("error-denied"))]
    Denied,
    /// Not implemented by this backend yet.
    #[error("{}", t!("error-unavailable"))]
    Unavailable,
    /// Joining with an invite failed (design/invites.md E01 to E08).
    #[error("{0}")]
    Join(JoinProblem),
}

/// Events pushed by the backend while the app runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendEvent {
    /// Connection, session or service state changed.
    Status(Status),
    /// The peer list changed.
    Peers(Vec<Peer>),
    /// The pending approvals count changed.
    Approvals(u32),
    /// Something the person must know (see design/policy-editor.md 3.4).
    Notice(Notice),
    /// The saved networks changed (added, removed, renamed, approved).
    Networks(Networks),
    /// What is known about newer versions of acequia changed.
    Updates(UpdateStatus),
    /// A switch moved to its next step; `None` once it ended.
    Switch(Option<SwitchProgress>),
    /// Another network became the active one (`to: None`: none is).
    Switched {
        from: Option<NetworkId>,
        to: Option<NetworkId>,
    },
}

/// Receiver of [`BackendEvent`]s.
pub type Events = futures_channel::mpsc::UnboundedReceiver<BackendEvent>;

/// Everything the interface can ask for.
pub trait Backend {
    /// Whether the backend can do `feature`; screens hide or disable the
    /// controls of a feature it cannot.
    fn offers(&self, feature: Feature) -> bool;

    /// Now, on this device's wall clock.
    fn clock(&self) -> clock::Clock {
        clock::Clock::device()
    }

    /// Subscribes to pushed events.
    fn events(&self) -> Events;

    // ----- member -----
    fn status(&self) -> Pending<Status>;
    fn peers(&self) -> Pending<Vec<Peer>>;
    fn peer(&self, id: DeviceId) -> Pending<PeerDetail>;
    /// Sends one echo to `peer` through the tunnel: its round trip in
    /// milliseconds, or `None` when it did not answer within
    /// [`PING_WAIT_SECS`].
    fn ping(&self, peer: DeviceId) -> Pending<Option<u32>>;
    fn set_connected(&self, up: bool) -> Pending<()>;
    fn exit_nodes_available(&self) -> Pending<Vec<ExitChoice>>;
    fn set_exit_node(&self, exit: Option<DeviceId>) -> Pending<()>;
    /// Whether the local network's private addresses stay reachable while
    /// an exit node is in use; `None` when this device cannot choose.
    fn local_network(&self) -> Pending<Option<bool>>;
    fn set_local_network(&self, allowed: bool) -> Pending<()>;
    fn dns(&self) -> Pending<DnsInfo>;
    fn set_dns_enabled(&self, enabled: bool) -> Pending<()>;
    /// Asks whoever runs the network to let `domain` through the filter.
    fn request_unblock(&self, domain: String, note: String) -> Pending<()>;
    /// Every name the DNS filter blocked on this device (at most 500),
    /// newest first.
    fn dns_history(&self) -> Pending<DnsHistory>;
    /// Forgets the blocked names, on the device and on disk.
    fn clear_dns_history(&self) -> Pending<()>;
    /// Starts or stops recording blocked names; stopping forgets them.
    fn set_dns_history_recording(&self, recording: bool) -> Pending<()>;
    /// Asks whoever runs the network to reach `peer`.
    fn request_access(&self, peer: DeviceId, note: String) -> Pending<()>;
    /// What was asked for, newest first, after the first `skip`: everyone
    /// their own; the rest network admins, owners and auditors.
    fn asks(&self, mailbox: AskBox, skip: usize) -> Pending<Page<Ask>>;
    /// Tells the member it is done or refused; changes nothing else.
    fn answer_ask(&self, id: AskId, granted: bool, reason: String) -> Pending<()>;
    fn account(&self) -> Pending<Account>;
    fn my_devices(&self) -> Pending<Vec<MyDevice>>;
    // ----- saved networks (design/networks.md) -----
    /// The saved networks and the active one.
    fn networks(&self) -> Pending<Networks>;
    /// Makes `id` the active network. Without `confirmed`, answers
    /// [`SwitchOutcome::Confirm`] when an exit node in use or the kill
    /// switch is affected (N05); the steps arrive as
    /// [`BackendEvent::Switch`].
    fn switch_network(&self, id: NetworkId, confirmed: bool) -> Pending<SwitchOutcome>;
    /// Goes back to the network the switch under way left.
    fn cancel_switch(&self) -> Pending<()>;
    fn rename_network(&self, id: NetworkId, label: String) -> Pending<()>;
    /// Forgets `id`; with `leave`, its coordinator is asked to remove this
    /// device first (best effort).
    fn remove_network(&self, id: NetworkId, leave: bool) -> Pending<()>;
    /// Asks a network waiting for approval whether it approved this device.
    fn check_network(&self, id: NetworkId) -> Pending<()>;
    fn diagnostics(&self) -> Pending<Diagnostics>;
    fn export_logs(&self) -> Pending<String>;
    /// The service's (or the phone tunnel's) diagnostics report, redacted;
    /// names only with `include_names`.
    fn diagnostics_report(
        &self,
        include_names: bool,
    ) -> Pending<acequia_ipc::diagnostics::Diagnostics>;
    /// The version running, a newer one and what this installation can do
    /// about it.
    fn updates(&self) -> Pending<UpdateStatus>;
    /// Looks for a newer version now; the outcome arrives as
    /// [`BackendEvent::Updates`].
    fn check_updates(&self) -> Pending<UpdateStatus>;
    fn logout(&self) -> Pending<()>;
    fn explain_self(&self, target: DeviceId) -> Pending<SelfExplanation>;
    /// Every requirement a rule can ask for, as this device meets it now.
    fn device_checks(&self) -> Pending<Vec<DeviceCheck>>;

    // ----- onboarding -----
    fn probe_coordinator(&self, address: String) -> Pending<CoordinatorInfo>;
    /// Signs in with the provider named `provider` (from
    /// [`CoordinatorInfo::providers`]) in the system browser: registers
    /// this device under the person's account, or links a registered
    /// guest device's account to it.
    fn sign_in(&self, provider: String) -> Pending<Enrollment>;
    /// Joins the network probed last without an invite, as a guest
    /// ([`CoordinatorInfo::open`]), asking for `device_name` (empty: the
    /// service's default).
    fn join_open(&self, device_name: String) -> Pending<Enrollment>;
    fn redeem_invite(&self, code: String) -> Pending<Enrollment>;
    /// What an invite link joins, without contacting anyone: shown for the
    /// person to confirm before [`Backend::join`].
    fn inspect_invite(&self, link: String) -> Pending<InviteInfo>;
    /// Registers this device with an invite link (coordinator and keys
    /// from the link), asking for `device_name` (empty: the service's
    /// default name), and resolves once the coordinator registered it or
    /// refused ([`BackendError::Join`]). With another network active, the
    /// new one is saved and becomes active only with `activate` ("Agregar
    /// y cambiar"); it resolves once it is saved.
    fn join(&self, link: String, device_name: String, activate: bool) -> Pending<Enrollment>;
    fn cancel_enrollment(&self) -> Pending<()>;
    fn install_service(&self) -> Pending<()>;
    fn link_account(&self, provider: String) -> Pending<()>;

    // ----- admin: directory -----
    fn admin_overview(&self) -> Pending<AdminOverview>;
    fn approvals(&self) -> Pending<Vec<DeviceApproval>>;
    fn decide_approval(&self, device: DeviceId, approve: bool) -> Pending<()>;
    fn set_approve_members(&self, on: bool) -> Pending<()>;
    fn invites(&self) -> Pending<Vec<Invite>>;
    fn create_invite(&self, invite: NewInvite) -> Pending<Invite>;
    fn revoke_invite(&self, id: InviteId) -> Pending<()>;
    /// People matching `query`, by name, after `after`.
    fn users(&self, query: String, after: Option<UserId>) -> Pending<Page<UserSummary>>;
    fn user(&self, id: UserId) -> Pending<UserDetail>;
    fn set_user_admin(&self, id: UserId, admin: bool) -> Pending<()>;
    fn suspend_user(&self, id: UserId, suspended: bool) -> Pending<()>;
    fn delete_user(&self, id: UserId) -> Pending<()>;
    fn rename_user(&self, id: UserId, name: String) -> Pending<()>;
    /// Renames a person's device (people admins and owners).
    fn rename_device(&self, id: DeviceId, name: String) -> Pending<()>;
    /// Revokes a person's device: it leaves the network at once.
    fn revoke_device(&self, id: DeviceId) -> Pending<()>;
    /// Groups matching `query`, by name, after `after`.
    fn groups(&self, query: String, after: Option<GroupId>) -> Pending<Page<GroupSummary>>;
    fn group(&self, id: GroupId) -> Pending<GroupDetail>;
    /// Names in a group, after the first `skip`.
    fn group_members(&self, id: GroupId, skip: usize) -> Pending<Page<String>>;
    fn create_group(&self, name: String) -> Pending<GroupId>;
    fn rename_group(&self, id: GroupId, name: String) -> Pending<()>;
    fn delete_group(&self, id: GroupId) -> Pending<()>;
    /// People joining and leaving groups, one after the other; stops at
    /// the first refusal. Asks for approval when any of them needs it.
    fn change_membership(&self, changes: Vec<MembershipChange>) -> Pending<Submitted>;
    fn org_settings(&self) -> Pending<OrgSettings>;
    fn set_org_settings(&self, settings: OrgSettings) -> Pending<OrgSettings>;
    fn infrastructure(&self) -> Pending<Infrastructure>;
    fn identity(&self) -> Pending<IdentitySettings>;
    fn save_provider(&self, provider: NewProvider) -> Pending<()>;
    fn federations(&self) -> Pending<Vec<Federation>>;
    fn preview_federation(&self, code: String) -> Pending<FederationPreview>;
    fn confirm_federation(&self, code: String, shared: Vec<GroupId>) -> Pending<()>;

    // ----- admin: access rules (design/policy-editor.md 9.2) -----
    fn rules_list(&self, filter: RuleFilter, query: String) -> Pending<RuleList>;
    fn rule(&self, id: RuleId) -> Pending<Rule>;
    /// Devices Probar acceso picks from: this one, those in `include` and
    /// the first ones matching `query`.
    fn access_devices(&self, query: String, include: Vec<DeviceId>) -> Pending<Vec<Peer>>;
    /// Approves or rejects an exit node someone advertised.
    fn decide_exit_node(&self, device: DeviceId, approve: bool) -> Pending<Submitted>;
    fn directory_search(
        &self,
        query: String,
        kind: TargetKind,
        scope: PickScope,
    ) -> Pending<SearchResults>;
    fn changes_preview(&self, change: Change) -> Pending<Preview>;
    fn changes_submit(&self, change: Change, note: String) -> Pending<Submitted>;
    fn requests_list(&self, mailbox: Mailbox) -> Pending<Vec<ChangeRequest>>;
    fn request(&self, id: RequestId) -> Pending<RequestDetail>;
    /// Approves the request at `revision`, the one the approver reviewed
    /// ([`RequestDetail::revision`]); [`BackendError::RequestChanged`] when
    /// its author updated it since.
    fn approve_request(&self, id: RequestId, revision: u64) -> Pending<u64>;
    /// Rejects the request at `revision`, like [`Backend::approve_request`].
    fn reject_request(&self, id: RequestId, revision: u64, reason: String) -> Pending<()>;
    fn withdraw_request(&self, id: RequestId) -> Pending<()>;
    /// The author replaces the change of a pending (or out-of-date)
    /// request, keeping the request; approvers are told again.
    fn update_request(&self, id: RequestId, change: Change) -> Pending<Submitted>;
    fn ask_update(&self, id: RequestId) -> Pending<()>;
    fn explain(
        &self,
        from: DeviceId,
        to: DeviceId,
        port: Option<u16>,
        at: Moment,
    ) -> Pending<Explanation>;
    /// Versions, newest first, before `before`.
    fn history(&self, filter: HistoryFilter, before: Option<u64>) -> Pending<Page<PolicyVersion>>;
    fn version(&self, version: u64) -> Pending<PolicyVersion>;
    fn roles(&self) -> Pending<Vec<RoleSummary>>;
    fn role(&self, role: Role) -> Pending<RoleDetail>;
    fn set_role_member(&self, role: Role, user: UserId, member: bool) -> Pending<()>;
    fn exit_node_admin(&self) -> Pending<Vec<ExitNodeAdmin>>;
    fn shares(&self) -> Pending<Vec<Share>>;
    /// The organization's block lists.
    fn dns_lists(&self) -> Pending<Vec<DnsList>>;
    /// Adds (`None`) or changes a list. `file` is the content its
    /// [`DnsListSource::File`] names, when the person just picked it.
    fn save_dns_list(
        &self,
        id: Option<DnsListId>,
        spec: DnsListSpec,
        file: Option<PickedText>,
    ) -> Pending<Submitted>;
    /// Deletes a list no rule uses.
    fn delete_dns_list(&self, id: DnsListId) -> Pending<Submitted>;
    /// Downloads a list now; what it finds shows in [`Backend::dns_lists`].
    fn refresh_dns_list(&self, id: DnsListId) -> Pending<()>;
    /// The DNS rules, in the order they were made.
    fn dns_rules(&self) -> Pending<Vec<DnsRule>>;
    /// What adding (`None`) or changing a rule would do.
    fn preview_dns_rule(&self, id: Option<DnsRuleId>, rule: DnsRuleForm) -> Pending<DnsRuleReach>;
    fn save_dns_rule(
        &self,
        id: Option<DnsRuleId>,
        rule: DnsRuleForm,
        note: String,
    ) -> Pending<Submitted>;
    fn turn_dns_rule(&self, id: DnsRuleId, enabled: bool) -> Pending<Submitted>;
    fn delete_dns_rule(&self, id: DnsRuleId) -> Pending<Submitted>;
    /// Whose devices keep the DNS filter on.
    fn dns_filter_lock(&self) -> Pending<DnsFilterLockInfo>;
    /// Changes whose devices keep the DNS filter on (owners).
    fn set_dns_filter_lock(&self, lock: DnsFilterLockForm) -> Pending<DnsFilterLockInfo>;
    /// Why `name` is blocked for a person or a device, or is not.
    fn explain_dns(&self, who: Target, name: String) -> Pending<DnsExplained>;
    fn posture(&self, device: DeviceId) -> Pending<DevicePosture>;

    // ----- admin: integrations (design/integrations.md) -----
    /// What the Integraciones row and hub show for the viewer's roles.
    /// The organization's analytics settings (owners, network admins,
    /// auditors).
    fn analytics_settings(&self) -> Pending<AnalyticsSettingsView>;
    /// Runs an analytics query; an audited read.
    fn analytics_query(&self, query: AnalyticsQuery) -> Pending<AnalyticsResult>;
    /// Closed days of a dataset with data, between two UTC days.
    fn analytics_exports(
        &self,
        dataset: Dataset,
        from_day: u32,
        to_day: u32,
    ) -> Pending<Vec<ExportDay>>;
    /// One closed day of a dataset as CSV; an audited export.
    fn analytics_export(&self, dataset: Dataset, day: u32) -> Pending<String>;
    /// Replaces the analytics settings (owners): applied at once when it
    /// only collects less or the caller is the only owner, a request
    /// otherwise.
    fn set_analytics(&self, spec: AnalyticsSettingsSpec) -> Pending<Submitted>;
    /// The connectivity, traffic and policy levels in force.
    fn analytics_domains(&self) -> Pending<AnalyticsDomainsView>;
    /// Replaces the connectivity, traffic and policy levels (owners), like
    /// [`Backend::set_analytics`].
    fn set_analytics_domains(&self, spec: AnalyticsDomainsSpec) -> Pending<Submitted>;
    /// The exit-node and inventory levels in force.
    fn analytics_more_domains(&self) -> Pending<AnalyticsMoreDomainsView>;
    /// Replaces the exit-node and inventory levels (owners), like
    /// [`Backend::set_analytics`].
    fn set_analytics_more_domains(&self, spec: AnalyticsMoreDomainsSpec) -> Pending<Submitted>;
    /// The organization's analytics alerts.
    fn analytics_alerts(&self) -> Pending<Vec<AlertView>>;
    /// Creates (`None`) or replaces an alert (owners).
    fn save_analytics_alert(&self, id: Option<AlertId>, spec: AlertSpec) -> Pending<AlertView>;
    /// Deletes an alert (owners).
    fn delete_analytics_alert(&self, id: AlertId) -> Pending<()>;
    /// What this device collects and sends its organization.
    fn analytics_preview(&self) -> Pending<AnalyticsPreview>;
    /// Now, as Unix seconds, for the ranges of analytics queries (the
    /// mock answers its boards' fixed moment).
    fn analytics_now(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| {
                i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
            })
    }
    /// How often devices prove their person again, and those due.
    fn reauthentication(&self) -> Pending<ReauthSettings>;
    /// Changes it (owners): applied, or a request when another owner has
    /// to approve it. Devices exempt by name stay as they are.
    fn set_reauthentication(&self, settings: ReauthSettings) -> Pending<Submitted>;
    /// Starts a device's period over without its person signing in.
    fn renew_device(&self, id: DeviceId) -> Pending<()>;
    /// The sign-in providers of the network in use, by name
    /// ([`Backend::link_account`] signs in with one).
    fn sign_in_providers(&self) -> Pending<Vec<String>>;
    fn integrations(&self) -> Pending<IntegrationsSummary>;
    /// Tokens the viewer may list that work or wait to be claimed, and the
    /// ones waiting for approval.
    fn tokens(&self) -> Pending<Tokens>;
    /// Expired and revoked tokens, newest first, after `after`.
    fn past_tokens(&self, after: Option<TokenId>) -> Pending<Page<Token>>;
    fn token(&self, id: TokenId) -> Pending<Token>;
    /// Calls made with a token, newest first, after `after`.
    fn token_activity(&self, id: TokenId, after: Option<TokenCall>) -> Pending<Page<TokenCall>>;
    /// Roles the viewer may delegate to a token, with their scopes.
    fn token_delegable(&self) -> Pending<Vec<DelegableRole>>;
    /// Creates a token: its secret once when applied, a request when
    /// another owner must approve it.
    fn create_token(&self, token: NewToken, note: String) -> Pending<Created<Token>>;
    /// The secret of an approved token, once, for its author.
    fn claim_token(&self, id: TokenId) -> Pending<Secret>;
    fn revoke_token(&self, id: TokenId, reason: String) -> Pending<()>;
    fn webhooks(&self) -> Pending<Vec<Webhook>>;
    fn webhook(&self, id: WebhookId) -> Pending<Webhook>;
    fn webhook_deliveries(
        &self,
        id: WebhookId,
        state: Option<DeliveryState>,
        after: Option<Delivery>,
    ) -> Pending<Page<Delivery>>;
    fn webhook_delivery(&self, webhook: WebhookId, id: String) -> Pending<Delivery>;
    /// Creates a webhook: its signing secret once when applied, a request
    /// when another owner must approve it.
    fn create_webhook(&self, webhook: NewWebhook, note: String) -> Pending<Created<Webhook>>;
    /// Changes a webhook's name, URL, events or content (an expansion:
    /// approved like a creation).
    fn update_webhook(
        &self,
        id: WebhookId,
        webhook: NewWebhook,
        note: String,
    ) -> Pending<Submitted>;
    /// The signing secret of a webhook made through an approved request,
    /// once, for its author.
    fn claim_webhook_secret(&self, id: WebhookId) -> Pending<Secret>;
    fn set_webhook_enabled(&self, id: WebhookId, enabled: bool) -> Pending<()>;
    /// A new signing secret, shown once; the old one signs too for 24 h.
    fn rotate_webhook_secret(&self, id: WebhookId) -> Pending<Secret>;
    fn delete_webhook(&self, id: WebhookId) -> Pending<()>;
    /// Sends a test event now and waits for the answer (W09, W10).
    fn test_webhook(&self, id: WebhookId) -> Pending<Delivery>;
    fn retry_delivery(&self, webhook: WebhookId, id: String) -> Pending<Delivery>;
    /// Resumes a paused webhook and sends what queued; how many.
    fn resume_webhook(&self, id: WebhookId) -> Pending<u32>;

    // ----- the organization's directory (SCIM) -----
    fn scim(&self) -> Pending<ScimStatus>;
    fn scim_groups(&self, skip: usize) -> Pending<Page<ScimGroup>>;
    fn scim_events(&self, skip: usize) -> Pending<Page<ScimEvent>>;
    /// People to tell from accounts that exist.
    fn scim_people(&self, skip: usize) -> Pending<Page<ScimPerson>>;
    /// Connects a directory; the token is shown once.
    fn connect_scim(
        &self,
        provider: ScimProvider,
        on_leave: ScimLeaver,
    ) -> Pending<ScimCredentials>;
    /// A new token; the previous one works for another hour.
    fn rotate_scim(&self) -> Pending<ScimCredentials>;
    fn set_scim_on_leave(&self, on_leave: ScimLeaver) -> Pending<()>;
    /// Nothing is deleted; `reactivate` lets in whoever it suspended.
    fn disconnect_scim(&self, reactivate: bool) -> Pending<()>;
    fn map_scim_group(&self, group: acequia_core::LocalId, to: ScimMapping) -> Pending<()>;
    /// Whether a person is the account that shares their address, or
    /// somebody else, who gets one of their own.
    fn link_scim_person(&self, person: acequia_core::LocalId, same: bool) -> Pending<()>;
}

/// Shared handle the components receive through context.
#[derive(Clone)]
pub struct BackendHandle(pub Rc<dyn Backend>);

impl BackendHandle {
    #[must_use]
    pub fn new(backend: impl Backend + 'static) -> Self {
        Self(Rc::new(backend))
    }
}

impl std::ops::Deref for BackendHandle {
    type Target = dyn Backend;
    fn deref(&self) -> &Self::Target {
        self.0.as_ref()
    }
}

impl std::fmt::Debug for BackendHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackendHandle")
    }
}

impl PartialEq for BackendHandle {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}
