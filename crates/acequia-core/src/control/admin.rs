//! Administration over the control session: what the admin screens ask
//! and what the coordinator pushes.
//!
//! A node sends [`AdminRequest`]s (`ClientMessage::Admin`) and gets one
//! [`AdminResponse`] per request (`ServerMessage::Admin`), correlated by
//! [`RequestId`]. Every call is authorised on the coordinator by the
//! [`Role`]s of the user owning the session's device, never by the client;
//! a member without roles may only ask about themselves
//! ([`AdminCall::WhoAmI`], [`AdminCall::ExplainSelf`],
//! [`AdminCall::MyPosture`], [`AdminCall::ExitAdvertise`],
//! [`AdminCall::ExitWithdraw`], [`AdminCall::MyAccount`],
//! [`AdminCall::MyRequirements`], [`AdminCall::DnsListPart`]) and ask administrators for something
//! ([`AdminCall::Ask`], [`AskBox::Mine`]).
//!
//! Every change of access goes through [`AdminCall::Submit`]: it applies as
//! one policy version when the acting role has one member, and becomes a
//! [`ChangeRequestView`] another member of the role (or an owner) approves
//! otherwise. Pushes arrive as [`Notice`]s (`ServerMessage::Notice`) on the
//! devices of the people concerned.
//!
//! Sizes are bounded by the coordinator ([`NOTE_MAX`], [`PAGE_MAX`],
//! [`SEARCH_MAX`], [`QUERY_MAX`], [`DOMAINS_MAX`]) and by the frame size;
//! requests over a bound answer [`AdminError::Invalid`].

mod analytics;
mod ask;
mod dns_filter_lock;
mod dns_lists;
mod dns_presets;
mod dns_rules;
mod identity;
mod reauth;
mod scim;
mod suspension;
mod webhook;

use serde::{Deserialize, Serialize};

pub use analytics::{
    ALERT_HOURS_MAX, ALERT_NAME_MAX, ALERTS_MAX, AlertSpec, AlertSpecError, AlertView,
    AnalyticsDomainsSpec, AnalyticsDomainsView, AnalyticsMoreDomainsSpec, AnalyticsMoreDomainsView,
    AnalyticsQuery, AnalyticsResult, AnalyticsRow, AnalyticsSettingsSpec, AnalyticsSettingsView,
    Column, Comparison, Coverage, DOMAINS_DELAY_HOURS, Dataset, DatasetDomain, Dimension,
    ExportDay, Granularity, HOURLY_DAYS, K_DEFAULT, K_FEW, K_RANGE, QUERY_DAYS_MAX,
    RESULT_ROWS_MAX, RETENTION_DAYS, RETENTION_DEFAULT, SENSITIVE_RETENTION_MAX, Tier,
};
pub use ask::{ASKS_PER_DAY, AskBox, AskState, AskSubject, AskView};
pub use dns_filter_lock::{DnsFilterLockSpec, DnsFilterLockView};
pub use dns_lists::{
    DNS_GROUP_LISTS_MAX, DNS_LIST_FILE_MAX, DNS_LIST_NAME_MAX, DNS_LIST_PART_SIZE,
    DNS_LIST_URL_MAX, DNS_LISTS_MAX, DnsGroupFilter, DnsGroupFilterView, DnsListPart,
    DnsListProblem, DnsListSource, DnsListSpec, DnsListView,
};
pub use dns_presets::{DNS_LIST_PRESETS, DnsListCategory, DnsListPreset, dns_list_name};
pub use dns_rules::{
    DNS_RULE_LISTS_MAX, DNS_RULE_NAME_MAX, DNS_RULE_NAMES_MAX, DNS_RULE_WHO_MAX, DNS_RULES_MAX,
    DNS_RULES_NAMES_MAX, DnsExplainedRule, DnsExplanation, DnsOutcome, DnsRuleRole, DnsRuleSpec,
    DnsRuleView,
};
pub use identity::IdentityProviderView;
pub use reauth::{
    REAUTH_DEVICES_MAX, REAUTH_EXEMPT_MAX, REAUTH_PERIOD_DAYS_MAX, REAUTH_WARNING_DAYS_DEFAULT,
    REAUTH_WARNING_DAYS_MAX, ReauthenticationDevice, ReauthenticationSpec, ReauthenticationView,
    WithoutProvider,
};
pub use scim::{
    ScimConnection, ScimCredentials, ScimEvent, ScimEventKind, ScimGroupView, ScimLeaver,
    ScimMapping, ScimPerson, ScimProvider, ScimSecret, ScimState, ScimTarget, ScimView,
};
pub use suspension::SuspendedUser;
pub use webhook::{
    DeliveryError, DeliveryState, DeliveryView, EventSelection, EventType, WEBHOOK_EVENTS_MAX,
    WEBHOOK_NAME_MAX, WEBHOOK_SECRET_PREFIX, WEBHOOK_URL_MAX, WEBHOOKS_MAX, WebhookChanges,
    WebhookContent, WebhookCreated, WebhookPause, WebhookSecret, WebhookSpec, WebhookView,
};

use super::RequestId;
use crate::bytes;
use crate::{
    ApiToken, AskId, BlocklistFormat, ChangeRequestId, DeviceId, DeviceName, DnsListId,
    DnsProfileId, DnsRuleId, GroupId, HostName, InviteCode, InviteId, InviteLink, IpNetwork,
    LocalId, OrgId, PortRange, PostureCheck, PostureSource, PostureValue, Protocol, RuleId,
    ShareId, TokenId, UserId, WebhookId,
};

/// Notes, reasons and descriptions are at most this many characters.
pub const NOTE_MAX: usize = 280;
/// Items per page of a listing.
pub const PAGE_MAX: usize = 50;
/// Results of a directory search.
pub const SEARCH_MAX: usize = 20;
/// How a [`SearchHit`] of an exit node starts; the name of the node follows.
pub const INTERNET_HIT_PREFIX: &str = "Internet through ";
/// Most entries one [`AdminCall::Resolve`] names, of every kind together.
pub const RESOLVE_MAX: usize = 200;
/// Characters of a search query.
pub const QUERY_MAX: usize = 80;
/// Allowed domains per group.
pub const DOMAINS_MAX: usize = 500;
/// Lists per DNS profile.
pub const PROFILE_LISTS_MAX: usize = 32;

/// What a person may do in the organization. A person may hold several.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Role {
    /// Propietario: everything, including roles and settings; approves any
    /// request. There is always at least one.
    Owner,
    /// Admin de red: rules, exit nodes, shares, DNS filtering.
    NetworkAdmin,
    /// Admin de personas: users, groups, invitations, devices.
    PeopleAdmin,
    /// Auditor: reads everything, changes nothing.
    Auditor,
}

impl Role {
    /// Every role.
    pub const ALL: [Self; 4] = [
        Self::Owner,
        Self::NetworkAdmin,
        Self::PeopleAdmin,
        Self::Auditor,
    ];

    /// Stable lowercase name (`owner`, `network_admin`, ...).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Owner => "owner",
            Self::NetworkAdmin => "network_admin",
            Self::PeopleAdmin => "people_admin",
            Self::Auditor => "auditor",
        }
    }
}

impl std::str::FromStr for Role {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|role| role.as_str() == text)
            .ok_or_else(|| format!("unknown role `{text}`"))
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One admin call.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminRequest {
    /// Correlates the answer; unique among the node's requests in flight.
    pub id: RequestId,
    /// What is asked.
    pub call: AdminCall,
}

/// The answer to an [`AdminRequest`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdminResponse {
    /// The request.
    pub id: RequestId,
    /// What it gave.
    pub result: Result<AdminReply, AdminError>,
}

/// Every call of the admin API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdminCall {
    // --- Self ---
    /// Who the session's user is and which roles they hold. Everyone.
    WhoAmI,
    /// The device's own posture. Everyone.
    MyPosture,
    /// Why the caller's device cannot reach `target` (member view: only
    /// the unmet requirements). Everyone.
    ExplainSelf {
        /// What the caller wants to reach.
        target: SelfTarget,
    },
    /// Advertises the session's device as an exit node. Everyone.
    ExitAdvertise {
        /// Region label shown to admins (`fra`, `us-east`).
        region: String,
    },
    /// Withdraws the session's device as an exit node. Everyone.
    ExitWithdraw,

    // --- Directory ---
    /// Users, by name; [`PAGE_MAX`] per page.
    Users {
        /// Name prefix or substring, case-insensitive.
        query: String,
        /// Continue after this user.
        cursor: Option<UserId>,
    },
    /// Creates a user. People admin, owner.
    UserCreate {
        /// Its name.
        name: String,
    },
    /// Renames a user. People admin, owner.
    UserRename {
        /// The user.
        user: UserId,
        /// The new name.
        name: String,
    },
    /// Deletes a user without live devices. People admin, owner.
    UserDelete {
        /// The user.
        user: UserId,
    },
    /// Groups, by name.
    Groups {
        /// Name substring, case-insensitive.
        query: String,
        /// Continue after this group.
        cursor: Option<GroupId>,
    },
    /// Creates a group. People admin, owner.
    GroupCreate {
        /// Its name.
        name: String,
    },
    /// Renames a group. People admin, owner.
    GroupRename {
        /// The group.
        group: GroupId,
        /// The new name.
        name: String,
    },
    /// Deletes a group. People admin, owner.
    GroupDelete {
        /// The group.
        group: GroupId,
    },
    /// Devices, by name.
    Devices {
        /// Name substring, case-insensitive.
        query: String,
        /// Continue after this device.
        cursor: Option<DeviceId>,
    },
    /// Renames a device. People admin, owner.
    DeviceRename {
        /// The device.
        device: DeviceId,
        /// The new name.
        name: DeviceName,
    },
    /// Revokes a device. People admin, owner.
    DeviceRevoke {
        /// The device.
        device: DeviceId,
    },
    /// A device's posture. Admins, auditors and the device's owner.
    Posture {
        /// The device.
        device: DeviceId,
    },
    /// Ranked matches for the rule editor's pickers.
    Search {
        /// Name substring, case-insensitive.
        query: String,
        /// Side of the rule the picker fills.
        scope: SearchScope,
        /// Results wanted, at most [`SEARCH_MAX`].
        limit: u8,
    },

    // --- Invitations ---
    /// Invitations. People admin, owner, auditor.
    Invites,
    /// Issues an invitation; its code is shown once. People admin, owner.
    InviteCreate {
        /// Who registered devices belong to.
        target: InviteTargetSpec,
        /// Uses allowed; `None` for unlimited.
        max_uses: Option<u32>,
        /// Seconds until it expires.
        ttl_secs: u32,
        /// Groups the owner of each registered device joins, at most
        /// [`INVITE_GROUPS_MAX`]; a people admin names only groups holding
        /// no role holder ([`GroupView::owner_only`]).
        groups: Vec<GroupId>,
        /// Registered devices wait for a people admin's or an owner's
        /// approval before they join the network.
        approval: bool,
    },
    /// Revokes an invitation. People admin, owner.
    InviteRevoke {
        /// The invitation.
        invite: InviteId,
    },

    // --- Rules ---
    /// Rules, [`PAGE_MAX`] per page.
    Rules {
        /// Which rules.
        filter: RuleFilter,
        /// Name substring, case-insensitive.
        query: String,
        /// Continue after this many rules.
        cursor: u32,
    },
    /// One rule with its counts.
    Rule {
        /// The rule.
        id: RuleId,
    },
    /// What a change would do, without applying it.
    Preview {
        /// The change.
        change: Change,
        /// The policy version it was edited against.
        base_version: u64,
    },
    /// Applies a change, or creates a request when the acting role has
    /// more than one member.
    Submit {
        /// The change.
        change: Change,
        /// The policy version it was edited against.
        base_version: u64,
        /// For the approver, up to [`NOTE_MAX`] characters.
        note: String,
    },

    // --- Requests ---
    /// Requests in a box.
    Requests {
        /// Which box.
        mailbox: RequestBox,
    },
    /// One request, with its impact recomputed on the current version.
    Request {
        /// The request.
        id: ChangeRequestId,
    },
    /// Approves and applies a request as submitted: refused with
    /// [`AdminError::StaleBase`] once its author updated it
    /// ([`AdminCall::ApproveRevision`] names the revision seen).
    Approve {
        /// The request.
        id: ChangeRequestId,
    },
    /// Rejects a request as submitted, like [`AdminCall::Approve`]
    /// ([`AdminCall::RejectRevision`] names the revision seen).
    Reject {
        /// The request.
        id: ChangeRequestId,
        /// Why, up to [`NOTE_MAX`] characters.
        reason: String,
    },
    /// The author withdraws a pending request.
    Withdraw {
        /// The request.
        id: ChangeRequestId,
    },
    /// The author replaces the change of a pending request (stale ones
    /// included; rejected ones are sent again as new requests); expiry
    /// restarts, its revision moves and approvers are told again.
    RequestUpdate {
        /// The request.
        id: ChangeRequestId,
        /// The new change.
        change: Change,
        /// The version it was edited against.
        base_version: u64,
    },

    // --- Access ---
    /// Why `from` may or may not reach `to`.
    Explain {
        /// The connecting device.
        from: DeviceId,
        /// The target device.
        to: DeviceId,
        /// Protocol and port; any traffic when `None`.
        port: Option<(Protocol, u16)>,
        /// Instant (Unix seconds); now when `None`.
        at: Option<i64>,
    },
    /// Why `from` may or may not use `exit` as exit node.
    ExplainExit {
        /// The device.
        from: DeviceId,
        /// The exit node.
        exit: DeviceId,
        /// Instant (Unix seconds); now when `None`.
        at: Option<i64>,
    },

    // --- History ---
    /// Policy versions, newest first, [`PAGE_MAX`] per page.
    History {
        /// Versions older than this one.
        before: Option<u64>,
        /// Only versions that changed this rule.
        rule: Option<RuleId>,
        /// Only versions by this author.
        author: Option<UserId>,
    },
    /// One version with its Cedar text.
    Version {
        /// The version.
        version: u64,
    },

    // --- Roles ---
    /// Who holds which role. Everyone.
    Roles,

    // --- Exit nodes ---
    /// Exit nodes, pending and approved.
    ExitNodes,

    // --- DNS ---
    /// DNS profiles.
    DnsProfiles,
    /// Creates a custom DNS profile. Network admin, owner.
    DnsProfileCreate {
        /// The profile.
        profile: DnsProfileSpec,
    },
    /// A group's DNS filtering.
    DnsGroup {
        /// The group.
        group: GroupId,
    },

    // --- Shares ---
    /// Shares offered and received.
    Shares,

    // --- Settings ---
    /// Organization settings.
    Settings,
    /// Changes organization settings. Owners.
    SettingsSet {
        /// The settings.
        settings: OrgSettings,
    },

    // --- Requests, naming what was seen ---
    /// Approves and applies a request at the revision the approver saw
    /// ([`ChangeRequestView::revision`]); [`AdminError::StaleBase`] with
    /// the current revision when the author updated it since.
    ApproveRevision {
        /// The request.
        id: ChangeRequestId,
        /// The revision seen.
        revision: u64,
    },
    /// Rejects a request at the revision the approver saw, like
    /// [`AdminCall::ApproveRevision`].
    RejectRevision {
        /// The request.
        id: ChangeRequestId,
        /// Why, up to [`NOTE_MAX`] characters.
        reason: String,
        /// The revision seen.
        revision: u64,
    },

    // --- Device approvals ---
    /// Devices registered with an invitation that requires approval and
    /// still waiting for it. People admin, owner, auditor.
    PendingDevices,
    /// Admits a pending device: it joins the network and its owner the
    /// invitation's groups. People admin (devices of people without roles),
    /// owner; never the invitation's author when the invitation needed a
    /// second person ([`PendingDeviceView::other_approver`]).
    DeviceApprove {
        /// The device.
        device: DeviceId,
    },
    /// Turns a pending device away: it is revoked and never joins. Same
    /// permissions as [`AdminCall::DeviceApprove`].
    DeviceReject {
        /// The device.
        device: DeviceId,
    },

    // --- API tokens ---
    /// API tokens, newest first, [`PAGE_MAX`] per page; tokens waiting
    /// for approval are requests ([`AdminCall::Requests`]). Owner, auditor.
    Tokens {
        /// Only tokens in this state.
        state: Option<TokenState>,
        /// Continue after this token.
        cursor: Option<TokenId>,
    },
    /// One API token. Owner, auditor.
    Token {
        /// The token.
        id: TokenId,
    },
    /// Calls made with a token, newest first, [`PAGE_MAX`] per page.
    /// Owner, auditor.
    TokenActivity {
        /// The token.
        id: TokenId,
        /// Calls before this instant (Unix seconds); the newest when
        /// `None`.
        before: Option<i64>,
    },
    /// Roles the caller may delegate to a token, each with the scopes it
    /// allows. Owner.
    TokenDelegable,
    /// Creates a token ([`Change::TokenCreate`]): applied at once when
    /// the caller is the only owner, its secret returned once; a request
    /// other owners approve otherwise, claimed by its author with
    /// [`AdminCall::TokenClaim`]. Owner.
    TokenCreate {
        /// The token.
        spec: TokenSpec,
        /// For the approver, up to [`NOTE_MAX`] characters.
        note: String,
    },
    /// Generates and returns the secret of an approved token, once, before
    /// its claim deadline. Its author.
    TokenClaim {
        /// The token.
        id: TokenId,
    },
    /// Revokes a token at once. Owner.
    TokenRevoke {
        /// The token.
        id: TokenId,
        /// Why, up to [`NOTE_MAX`] characters.
        reason: String,
    },

    // --- Webhooks ---
    /// The organization's webhooks. Owner, network admin, auditor.
    Webhooks,
    /// One webhook. Owner, network admin, auditor.
    Webhook {
        /// The webhook.
        id: WebhookId,
    },
    /// A webhook's deliveries, newest first, [`PAGE_MAX`] per page. Owner,
    /// network admin, auditor.
    WebhookDeliveries {
        /// The webhook.
        id: WebhookId,
        /// Only deliveries in this state.
        state: Option<DeliveryState>,
        /// Deliveries of events before this instant (Unix seconds); the
        /// newest when `None`.
        before: Option<i64>,
    },
    /// One delivery. Owner, network admin, auditor.
    WebhookDelivery {
        /// The webhook.
        webhook: WebhookId,
        /// The delivery (`msg_...`).
        id: String,
    },
    /// Creates a webhook ([`Change::WebhookCreate`]): applied at once when
    /// the caller is the only owner, its secret returned once; a request
    /// other owners approve otherwise. Owner.
    WebhookCreate {
        /// The webhook.
        spec: WebhookSpec,
        /// For the approver, up to [`NOTE_MAX`] characters.
        note: String,
    },
    /// Changes a webhook's name, URL, events or content
    /// ([`Change::WebhookUpdate`]), with approval like a creation. Owner.
    WebhookUpdate {
        /// The webhook.
        id: WebhookId,
        /// What changes.
        changes: WebhookChanges,
        /// For the approver.
        note: String,
    },
    /// The secret of a webhook created through an approved request, once,
    /// within 24 hours of the approval. Its author.
    WebhookClaimSecret {
        /// The webhook.
        id: WebhookId,
    },
    /// Switches a webhook on or off ([`WebhookPause::Manual`]); applied at
    /// once. Owner.
    WebhookSetEnabled {
        /// The webhook.
        id: WebhookId,
        /// On or off.
        enabled: bool,
    },
    /// Replaces a webhook's secret, returned once; deliveries carry the
    /// old secret's signature too for 24 hours. Owner.
    WebhookRotateSecret {
        /// The webhook.
        id: WebhookId,
    },
    /// Deletes a webhook and its deliveries. Owner.
    WebhookDelete {
        /// The webhook.
        id: WebhookId,
    },
    /// Sends a `webhook.test` event now and waits up to 10 seconds for the
    /// answer. Owner.
    WebhookTest {
        /// The webhook.
        id: WebhookId,
    },
    /// Attempts a delivery again now. Owner.
    WebhookRetry {
        /// The webhook.
        webhook: WebhookId,
        /// The delivery.
        id: String,
    },
    /// Resumes a paused webhook and sends what queued, oldest first
    /// ("Reactivar y reenviar"). Owner.
    WebhookResume {
        /// The webhook.
        id: WebhookId,
    },
    /// The session's user's account and their devices. Everyone (not API
    /// tokens).
    MyAccount,

    // --- Analytics ---
    /// The analytics settings in force. Owner, network admin, auditor.
    AnalyticsSettings,
    /// Runs an analytics query; an audited read. Owner, network admin,
    /// auditor (content datasets: owners, network admins, auditors; per
    /// device: while the organization keeps it).
    AnalyticsQuery(AnalyticsQuery),
    /// The day files of a dataset between two UTC days (days since the
    /// epoch, inclusive). Owner, network admin, auditor.
    AnalyticsExports {
        /// The dataset.
        dataset: Dataset,
        /// First day.
        from_day: u32,
        /// Last day.
        to_day: u32,
    },
    /// One day file as CSV; an audited export. Owner, network admin,
    /// auditor.
    AnalyticsExport {
        /// The dataset.
        dataset: Dataset,
        /// The UTC day, as days since the epoch.
        day: u32,
    },
    /// The connectivity, traffic and policy levels in force. Owner,
    /// network admin, auditor.
    AnalyticsDomains,
    /// The organization's analytics alerts. Owner, network admin,
    /// auditor.
    AnalyticsAlerts,
    /// Creates an alert. Owner.
    AnalyticsAlertCreate(AlertSpec),
    /// Replaces an alert's settings. Owner.
    AnalyticsAlertUpdate {
        /// The alert.
        id: crate::AlertId,
        /// What it watches now.
        spec: AlertSpec,
    },
    /// Deletes an alert. Owner.
    AnalyticsAlertDelete {
        /// The alert.
        id: crate::AlertId,
    },
    /// The exit-node and inventory levels in force. Owner, network admin,
    /// auditor.
    AnalyticsMoreDomains,
    /// One day file as Parquet; an audited export. Owner, network admin,
    /// auditor.
    AnalyticsExportParquet {
        /// The dataset.
        dataset: Dataset,
        /// The UTC day, as days since the epoch.
        day: u32,
    },

    // --- Large directories ---
    /// The people, groups and devices behind these ids, at most
    /// [`RESOLVE_MAX`]: what a screen needs to name what it shows without
    /// listing the directory. Ids of nothing (deleted, never existed,
    /// another organization's) are left out of the answer. Any role.
    Resolve(DirectoryRefs),
    /// How many people, groups, devices and blocklists there are. Any
    /// role.
    DirectoryCounts,
    /// The people and devices in a group directly, by name,
    /// [`PAGE_MAX`] per page. Any role.
    GroupMembers {
        /// The group.
        group: GroupId,
        /// Members to skip: the ones already read.
        skip: u32,
    },
    /// The devices a person holds (not revoked), by name, [`PAGE_MAX`]
    /// per page, as [`AdminReply::Devices`]. Any role.
    UserDevices {
        /// The person.
        user: UserId,
        /// Devices to skip: the ones already read.
        skip: u32,
    },
    /// The groups whose DNS is filtered (a profile, lists or allowed
    /// domains), by name, [`PAGE_MAX`] per page. Any role.
    DnsGroups {
        /// Groups to skip: the ones already read.
        skip: u32,
    },
    /// The posture checks the enabled rules covering this device require,
    /// with the versions they name ([`AdminReply::MyRequirements`]).
    /// Everyone, about their own device.
    MyRequirements,
    /// The re-authentication setting and the devices it concerns now. Any
    /// role.
    Reauthentication,
    /// Vouches for a device in place of its person: its re-authentication
    /// period starts again. People admins, owners; never for a device of
    /// their own.
    DeviceRenew {
        /// The device.
        device: DeviceId,
    },
    /// Suspends a person: account, devices, groups and roles stay, none of
    /// it gives access until [`AdminCall::UserReactivate`]. People admins
    /// (only people without roles), owners; never oneself.
    UserSuspend {
        /// The person.
        user: UserId,
    },
    /// Lifts a suspension. As [`AdminCall::UserSuspend`].
    UserReactivate {
        /// The person.
        user: UserId,
    },
    /// Suspended people by name, [`PAGE_MAX`] per page. Any role.
    SuspendedUsers {
        /// The previous page's last person.
        cursor: Option<UserId>,
    },
    /// The identity providers people sign in with. Any role.
    IdentityProviders,

    // --- What members ask for ---
    /// Asks administrators for something; asking twice for the same is one
    /// ask. At most [`ASKS_PER_DAY`] a day. Everyone.
    Ask {
        /// What for.
        subject: AskSubject,
        /// Why, up to [`NOTE_MAX`] characters.
        note: String,
    },
    /// Asks, newest first, [`PAGE_MAX`] per page. Everyone their own; the
    /// rest network admin, owner, auditor.
    Asks {
        /// Which.
        mailbox: AskBox,
        /// Asks to skip: the ones already read.
        skip: u32,
    },
    /// Answers an ask: the member is told. It changes nothing else.
    /// Network admin, owner.
    AskAnswer {
        /// The ask.
        id: AskId,
        /// Done, or refused.
        granted: bool,
        /// What to tell them, up to [`NOTE_MAX`] characters.
        reason: String,
    },

    // --- The organization's directory (SCIM) ---
    /// Whether SCIM is served, and the connection. Any role.
    Scim,
    /// Its groups by name, [`PAGE_MAX`] per page. Owner, people admin,
    /// auditor.
    ScimGroups {
        /// Groups to skip: the ones already read.
        skip: u32,
    },
    /// What it did, newest first, [`PAGE_MAX`] per page. Owner, people
    /// admin, auditor.
    ScimEvents {
        /// Events to skip: the ones already read.
        skip: u32,
    },
    /// People to tell from accounts that exist, [`PAGE_MAX`] per page.
    /// Owner, people admin, auditor.
    ScimPeople {
        /// People to skip: the ones already read.
        skip: u32,
    },
    /// Connects a directory; its token is returned once. Owner.
    ScimConnect {
        /// Whose.
        provider: ScimProvider,
        /// What happens to people it turns off.
        on_leave: ScimLeaver,
    },
    /// Replaces its token, returned once; the previous one works for
    /// another hour. Owner.
    ScimRotate,
    /// Changes what happens to people it turns off from now on. Owner.
    ScimOnLeave {
        /// What.
        on_leave: ScimLeaver,
    },
    /// Disconnects it: nothing is deleted. Owner.
    ScimDisconnect {
        /// Let in everyone it suspended.
        reactivate: bool,
    },
    /// Maps one of its groups. Owner.
    ScimMap {
        /// Its group.
        group: LocalId,
        /// To what.
        to: ScimMapping,
    },
    /// Says whether a person it told about is the account that shares
    /// their address or name (the directory manages it from now on), or
    /// somebody else (they get an account of their own). Owner.
    ScimLink {
        /// The person.
        person: LocalId,
        /// They are the same.
        same: bool,
    },

    // --- DNS block lists ---
    /// The organization's DNS block lists, by name. Any role. They change
    /// through [`Change::DnsListCreate`], [`Change::DnsListUpdate`] and
    /// [`Change::DnsListDelete`].
    DnsLists,
    /// What a group filters DNS with ([`AdminReply::DnsGroupFilter`]). Any
    /// role. It changes through [`Change::DnsGroupLists`] and
    /// [`Change::DnsAllowedDomains`].
    DnsGroupFilter {
        /// The group.
        group: GroupId,
    },
    /// Uploads one part of a file to import, before the change that names
    /// it ([`DnsListSource::File`]). A file no list uses is dropped a month
    /// later. Network admin, owner.
    DnsListUpload {
        /// BLAKE3 of the whole file.
        #[serde(with = "bytes")]
        blake3: [u8; 32],
        /// Bytes of the whole file, at most [`DNS_LIST_FILE_MAX`].
        size: u32,
        /// Which part, from 0.
        index: u32,
        /// Its bytes: [`DNS_LIST_PART_SIZE`], fewer only in the last.
        data: Vec<u8>,
    },
    /// Downloads a list again now. Network admin, owner.
    DnsListRefresh {
        /// The list.
        id: DnsListId,
    },
    /// One part of the content of a list the device's groups apply, as the
    /// coordinator approved it ([`AdminReply::DnsListPart`]). Everyone.
    DnsListPart {
        /// The pin ([`crate::BlocklistRef::blake3`]).
        #[serde(with = "bytes")]
        blake3: [u8; 32],
        /// Which part, from 0.
        index: u32,
    },

    // --- DNS rules ---
    /// The organization's DNS rules, by name. Any role. They change
    /// through [`Change::DnsRuleCreate`], [`Change::DnsRuleUpdate`],
    /// [`Change::DnsRuleDelete`] and [`Change::DnsRuleEnable`].
    DnsRules,
    /// What the DNS rules do now with a name, and why
    /// ([`AdminReply::DnsExplanation`]). Any role.
    DnsExplain {
        /// A person or a device.
        who: Target,
        /// The name.
        name: String,
    },
    /// The DNS rules that tell the person when one of their names blocks
    /// ([`AdminReply::DnsRulesTelling`]). Any role. It is set through
    /// [`Change::DnsRuleSave`].
    DnsRulesTelling,
    /// Who may not turn their DNS filter off
    /// ([`AdminReply::DnsFilterLock`]). Any role.
    DnsFilterLock,
    /// Change who may not turn their DNS filter off; answered like
    /// [`AdminCall::DnsFilterLock`]. Owners.
    DnsFilterLockSet {
        /// The whole lock.
        lock: DnsFilterLockSpec,
    },
}

/// Ids to read ([`AdminCall::Resolve`]).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryRefs {
    /// People.
    pub users: Vec<UserId>,
    /// Groups.
    pub groups: Vec<GroupId>,
    /// Devices, revoked ones included.
    pub devices: Vec<DeviceId>,
}

impl DirectoryRefs {
    /// How many ids it names.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.users
            .len()
            .saturating_add(self.groups.len())
            .saturating_add(self.devices.len())
    }

    /// Whether it names nothing.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Groups one invitation may name.
pub const INVITE_GROUPS_MAX: usize = 32;

/// What [`AdminCall::ExplainSelf`] asks about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SelfTarget {
    /// A device.
    Device(DeviceId),
    /// The internet through an exit node.
    Exit(DeviceId),
}

/// Side of a rule a picker fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SearchScope {
    /// "Who".
    Who,
    /// "Can access": also offers own devices, exit nodes and shares.
    Reaches,
}

/// Which rules [`AdminCall::Rules`] lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleFilter {
    /// Every rule.
    All,
    /// Block rules.
    Blocks,
    /// Rules naming something that no longer exists.
    Errors,
    /// Rules with a pending request.
    Pending,
}

/// Which requests [`AdminCall::Requests`] lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RequestBox {
    /// Pending requests the caller may approve.
    ToApprove,
    /// The caller's own requests.
    Mine,
    /// Decided, withdrawn and expired requests.
    Closed,
}

/// Who an invitation's devices belong to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum InviteTargetSpec {
    /// An existing user.
    User(UserId),
    /// A named placeholder, created with the invitation.
    Placeholder(String),
    /// A fresh `guest-…` placeholder per use.
    Guest,
}

/// Allow or block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Effect {
    /// Opens a path.
    Allow,
    /// Closes a path whatever allows it.
    Block,
}

/// One chip of a rule's "who" or "can access".
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Target {
    /// Every device of an organization.
    Org(OrgId),
    /// Devices in a group.
    Group(GroupId),
    /// Devices a person owns.
    User(UserId),
    /// One device.
    Device(DeviceId),
    /// The connecting person's other devices ("can access" only).
    OwnDevices,
    /// The internet through an exit node ("can access" of an allow only).
    Internet {
        /// The exit node.
        exit: DeviceId,
    },
    /// A partner's group imported through a share ("can access" only).
    Shared {
        /// The partner's group.
        group: GroupId,
    },
}

/// Who or what a rule covers.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Selector {
    /// 1 to 50 targets.
    pub any_of: Vec<Target>,
    /// 0 to 20 exceptions; "who" only.
    pub except: Vec<Target>,
}

/// One entry of a rule's ports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PortRule {
    /// TCP to these ports.
    Tcp(PortRange),
    /// UDP to these ports.
    Udp(PortRange),
    /// ICMP; no ports.
    Icmp,
}

/// A weekly window in a time zone.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ScheduleSpec {
    /// Days the window starts on: bit 0 Monday to bit 6 Sunday.
    pub days: u8,
    /// Start, minutes after midnight.
    pub from: u16,
    /// End, minutes after midnight; before `from` ends the next day.
    pub to: u16,
    /// IANA time zone.
    pub zone: String,
}

/// A rule as the editor edits it.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RuleSpec {
    /// 1 to 80 characters, unique ignoring case.
    pub name: String,
    /// 0 to 280 characters.
    pub description: String,
    /// Allow or block.
    pub effect: Effect,
    /// On or off.
    pub enabled: bool,
    /// Devices that open the connection.
    pub who: Selector,
    /// What they may reach.
    pub reaches: Selector,
    /// Empty: all traffic. Allows only.
    pub ports: Vec<PortRule>,
    /// When it applies; always when `None`.
    pub schedule: Option<ScheduleSpec>,
    /// Posture the connecting device must meet. Allows only.
    pub requires: Vec<PostureCheck>,
}

/// A rule as listed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RuleView {
    /// Editable.
    Visual {
        /// Its id.
        id: RuleId,
        /// The rule.
        rule: RuleSpec,
    },
    /// Hand-written Cedar: only on/off and delete.
    Advanced {
        /// Its id, once assigned.
        id: Option<RuleId>,
        /// `@name`, when present.
        name: Option<String>,
        /// On or off.
        enabled: bool,
        /// The Cedar text.
        source: String,
    },
}

/// A rule with what the list and detail screens show next to it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSummary {
    /// The rule.
    pub rule: RuleView,
    /// The rule in plain words (English).
    pub sentence: String,
    /// Who created it.
    pub created_by: Option<UserId>,
    /// When it last changed (Unix seconds).
    pub updated_at: Option<i64>,
    /// The last version that changed it.
    pub version: Option<u64>,
    /// A pending request on it.
    pub pending: Option<ChangeRequestId>,
    /// Devices "who" covers now.
    pub who_devices: u32,
    /// Devices "can access" covers now.
    pub reaches_devices: u32,
    /// Of `who_devices`, those meeting the requirements now.
    pub compliant: u32,
    /// Targets that no longer exist.
    pub broken: bool,
}

/// What a request or a version changes: exactly one thing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Change {
    /// A new rule.
    RuleCreate(RuleSpec),
    /// A rule edited.
    RuleUpdate {
        /// The rule.
        id: RuleId,
        /// Its new form.
        rule: RuleSpec,
    },
    /// A rule deleted.
    RuleDelete {
        /// The rule.
        id: RuleId,
    },
    /// A rule turned on or off.
    RuleEnable {
        /// The rule.
        id: RuleId,
        /// On or off.
        enabled: bool,
    },
    /// A group's DNS profile.
    DnsProfileAssign {
        /// The group.
        group: GroupId,
        /// The profile; `None` for no filtering.
        profile: Option<DnsProfileId>,
    },
    /// A group's allowed domains, replaced.
    DnsAllowedDomains {
        /// The group.
        group: GroupId,
        /// Domains never blocked for its members.
        domains: Vec<String>,
    },
    /// An exit node advertisement approved or rejected.
    ExitNodeApprove {
        /// The device.
        device: DeviceId,
        /// Approve or reject.
        approve: bool,
    },
    /// A share offered to a partner.
    ShareCreate(ShareSpec),
    /// A share edited.
    ShareUpdate {
        /// The share.
        id: ShareId,
        /// Its new form.
        share: ShareSpec,
    },
    /// A share turned on or off.
    ShareEnable {
        /// The share.
        id: ShareId,
        /// On or off.
        enabled: bool,
    },
    /// A share withdrawn.
    ShareDelete {
        /// The share.
        id: ShareId,
    },
    /// Every rule as it was at a version.
    Restore {
        /// The version.
        version: u64,
    },
    /// The inverse of one version.
    Undo {
        /// The version.
        version: u64,
    },
    /// A role granted or taken away. Owners.
    RoleSet {
        /// The person.
        user: UserId,
        /// The role.
        role: Role,
        /// Grant or take away.
        member: bool,
    },
    /// A group membership. People admins, owners.
    Membership {
        /// The group.
        group: GroupId,
        /// Who joins or leaves.
        member: Member,
        /// Join or leave.
        join: bool,
    },
    /// An API token created. Owners; applying it leaves the token waiting
    /// for its author to claim the secret ([`AdminCall::TokenClaim`]).
    TokenCreate(TokenSpec),
    /// A webhook created. Owners.
    WebhookCreate(WebhookSpec),
    /// A webhook's name, URL, events or content changed. Owners.
    WebhookUpdate {
        /// The webhook.
        id: WebhookId,
        /// What changes.
        changes: WebhookChanges,
    },
    /// The analytics settings replaced. Owners; a rise needs another
    /// owner's approval when there are several.
    AnalyticsSettings(AnalyticsSettingsSpec),
    /// The connectivity, traffic and policy levels replaced. Owners; a rise
    /// needs another owner's approval when there are several.
    AnalyticsDomains(AnalyticsDomainsSpec),
    /// The exit-node and inventory levels replaced. Owners; a rise needs
    /// another owner's approval when there are several.
    AnalyticsMoreDomains(AnalyticsMoreDomainsSpec),
    /// The re-authentication setting replaced. Owners.
    Reauthentication(ReauthenticationSpec),
    /// A new DNS block list.
    DnsListCreate(DnsListSpec),
    /// A DNS block list edited.
    DnsListUpdate {
        /// The list.
        id: DnsListId,
        /// Its new form.
        list: DnsListSpec,
    },
    /// A DNS block list no group applies deleted.
    DnsListDelete {
        /// The list.
        id: DnsListId,
    },
    /// What a group filters DNS with, replaced.
    DnsGroupLists {
        /// The group.
        group: GroupId,
        /// The filter.
        filter: DnsGroupFilter,
    },
    /// A new DNS rule.
    DnsRuleCreate(DnsRuleSpec),
    /// A DNS rule edited.
    DnsRuleUpdate {
        /// The rule.
        id: DnsRuleId,
        /// Its new form.
        rule: DnsRuleSpec,
    },
    /// A DNS rule deleted.
    DnsRuleDelete {
        /// The rule.
        id: DnsRuleId,
    },
    /// A DNS rule turned on or off.
    DnsRuleEnable {
        /// The rule.
        id: DnsRuleId,
        /// On or off.
        enabled: bool,
    },
    /// A DNS rule created or edited, with whether it tells the person when
    /// one of its names blocks ([`Change::DnsRuleCreate`] makes one that
    /// does not, [`Change::DnsRuleUpdate`] leaves it as it is). Answers
    /// show it as a [`Change::DnsRuleUpdate`], which older apps read.
    DnsRuleSave {
        /// The rule; `None` for a new one.
        id: Option<DnsRuleId>,
        /// What it says.
        rule: DnsRuleSpec,
        /// Whether it tells.
        tell: bool,
    },
}

/// A member of a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Member {
    /// A person (and their devices).
    User(UserId),
    /// One device.
    Device(DeviceId),
    /// A nested group.
    Group(GroupId),
}

/// A rule's policies, or a policy without a rule.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum RuleKey {
    /// A rule.
    Rule(RuleId),
    /// A hand-written policy without `@rule`, by Cedar id.
    Policy(String),
}

/// Something worth telling the admin about a change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImpactWarning {
    /// Nothing moves: other rules already grant it.
    NoEffect {
        /// Those rules.
        covered_by: Vec<RuleKey>,
    },
    /// A block covers everything the rule allows.
    Overridden {
        /// The overridden rule.
        rule: RuleKey,
        /// The blocks.
        by: Vec<RuleKey>,
    },
    /// No device the rule applies to meets its requirements now.
    NoDeviceMeetsRequirements {
        /// The rule.
        rule: RuleKey,
    },
    /// A device would get more peers than its netmap carries.
    PeerBudget {
        /// The device.
        device: DeviceId,
        /// Its peers after the change.
        peers: u32,
        /// The budget.
        cap: u32,
    },
    /// More exceptions than recommended.
    TooManyExceptions {
        /// How many.
        len: u32,
        /// The recommended maximum.
        max: u32,
    },
}

/// One pair whose access changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PairExample {
    /// The connecting device.
    pub from: DeviceId,
    /// The device it connects to.
    pub to: DeviceId,
    /// Gained, otherwise lost.
    pub gained: bool,
}

/// The largest outbound view after a change.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundPeak {
    /// The device.
    pub device: DeviceId,
    /// Its outbound peers after the change.
    pub peers: u32,
    /// Change against before.
    pub delta: i64,
}

/// What a change does to access.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Impact {
    /// Devices that gain access to some device.
    pub gain_devices: u32,
    /// Devices that lose access to some device.
    pub lose_devices: u32,
    /// Pairs gained.
    pub gained_pairs: u64,
    /// Pairs lost.
    pub lost_pairs: u64,
    /// Losing devices connected now.
    pub connected_losing: u32,
    /// Exit-node grants gained and lost.
    pub exit_gains: u32,
    /// Exit-node grants lost.
    pub exit_losses: u32,
    /// Nodes that get a netmap update.
    pub updated_nodes: u32,
    /// The largest outbound view among the changed nodes.
    pub max_outbound: Option<OutboundPeak>,
    /// Up to five changed pairs.
    pub examples: Vec<PairExample>,
    /// Warnings.
    pub warnings: Vec<ImpactWarning>,
}

/// A field a problem concerns.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Field {
    /// Rule name.
    Name,
    /// Rule description.
    Description,
    /// "Who".
    Who,
    /// "Except".
    Except,
    /// "Can access".
    Reaches,
    /// Ports.
    Ports,
    /// Requirements.
    Requires,
    /// Schedule.
    Schedule,
    /// Note or reason.
    Note,
    /// Anything else in the request.
    Request,
    /// A URL.
    Url,
    /// Events.
    Events,
    /// Domain names of a DNS rule.
    Domains,
    /// When something ends.
    Until,
}

/// One reason a request cannot be accepted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    /// The field.
    pub field: Field,
    /// What is wrong (English).
    pub message: String,
}

/// What a preview gives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preview {
    /// The change's effect.
    pub impact: Impact,
    /// The change in one sentence.
    pub summary: String,
    /// Whether it would need approval.
    pub needs_approval: bool,
    /// A pending request on the same subject.
    pub pending_conflict: Option<ChangeRequestId>,
}

/// What a submit did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Submitted {
    /// Applied as this policy version.
    Applied {
        /// The version.
        version: u64,
    },
    /// Waiting for approval.
    Requested {
        /// The request.
        id: ChangeRequestId,
        /// Another pending request on the same subject (a warning).
        pending_conflict: Option<ChangeRequestId>,
    },
}

/// Where a request is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RequestStatus {
    /// Waiting.
    Pending,
    /// Applied.
    Approved,
    /// Turned down.
    Rejected,
    /// Taken back by its author.
    Withdrawn,
    /// Not decided in time.
    Expired,
    /// The same subject changed since its base: cannot be approved.
    Stale,
}

/// A change request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChangeRequestView {
    /// Its id.
    pub id: ChangeRequestId,
    /// Who asked.
    pub author: UserId,
    /// The role they acted as.
    pub role: Role,
    /// The version the change was edited against.
    pub base_version: u64,
    /// The change.
    pub change: Change,
    /// The change in one sentence.
    pub summary: String,
    /// The author's note.
    pub note: String,
    /// Where it is (stale and expired evaluated on read).
    pub status: RequestStatus,
    /// What it did when submitted.
    pub impact_at_submit: Impact,
    /// When submitted (Unix seconds).
    pub created_at: i64,
    /// When it expires.
    pub expires_at: i64,
    /// Who decided it.
    pub decided_by: Option<UserId>,
    /// When.
    pub decided_at: Option<i64>,
    /// The reason given with a rejection.
    pub reason: String,
    /// The version it was applied as.
    pub applied_version: Option<u64>,
    /// Moves with every update of its change by the author; approvals and
    /// rejections name the one they saw.
    pub revision: u64,
}

/// How a request stands against the current version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Rebase {
    /// No version since its base.
    Current,
    /// Newer versions changed other things; it applies on top.
    Rebased,
    /// A newer version changed the same subject.
    Stale {
        /// That version.
        changed_in: u64,
    },
}

/// A request with its impact recomputed on the current version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestDetail {
    /// The request.
    pub request: ChangeRequestView,
    /// What it would do now; `None` when it cannot apply.
    pub impact_now: Option<Impact>,
    /// Against the current version.
    pub rebase: Rebase,
    /// Another pending request on the same subject.
    pub pending_conflict: Option<ChangeRequestId>,
}

/// A policy version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionView {
    /// The version.
    pub version: u64,
    /// Who made it; `None` for versions from the operator CLI.
    pub author: Option<UserId>,
    /// Who approved it.
    pub approver: Option<UserId>,
    /// The request it came from.
    pub request: Option<ChangeRequestId>,
    /// One sentence.
    pub summary: String,
    /// The request's note.
    pub note: String,
    /// What it did.
    pub impact: Option<Impact>,
    /// The change, when made through the admin API.
    pub change: Option<Change>,
    /// When (Unix seconds).
    pub created_at: i64,
}

/// An entity on a membership path.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntityRef {
    /// An organization.
    Org(OrgId),
    /// A group.
    Group(GroupId),
    /// A person.
    User(UserId),
    /// A device.
    Device(DeviceId),
}

/// A schedule at an instant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleState {
    /// Open now.
    pub active: bool,
    /// When that changes (Unix seconds).
    pub next_change: Option<i64>,
}

/// One rule matching a pair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    /// The rule.
    pub rule: RuleKey,
    /// Its name, when it has one.
    pub name: Option<String>,
    /// A block.
    pub block: bool,
    /// Protocols and ports it allows.
    pub grant: Vec<(Protocol, PortRange)>,
    /// From the connecting device up to the rule's "who".
    pub principal_path: Vec<EntityRef>,
    /// From the target up to the rule's "can access".
    pub resource_path: Vec<EntityRef>,
    /// The shared owner, for "own devices".
    pub owner: Option<UserId>,
    /// The schedule's state.
    pub schedule: Option<ScheduleState>,
    /// Each required check and whether the device meets it.
    pub requirements: Vec<(PostureCheck, bool)>,
}

/// The outcome of an explanation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Verdict {
    /// Allowed now.
    Allowed,
    /// A block rule matches.
    BlockedByRule,
    /// No rule allows it.
    NoRule,
    /// A rule would allow it outside its schedule or posture.
    NotNow,
}

/// Why a device may or may not reach another.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Explanation {
    /// The outcome.
    pub verdict: Verdict,
    /// The rules that decide it.
    pub deciding: Vec<Finding>,
    /// Allows that lose to a block.
    pub overridden: Vec<Finding>,
    /// Allows out of schedule or posture.
    pub unmet: Vec<Finding>,
    /// Allows on other ports.
    pub other_ports: Vec<Finding>,
    /// Age of the connecting device's posture report, in seconds.
    pub posture_age: Option<i64>,
}

/// What a member may learn about their own access.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SelfAccess {
    /// Allowed now.
    Allowed,
    /// No rule gives access, or a block decides it: nothing more is said.
    NoAccess,
    /// A rule would give access once these are met.
    Unmet {
        /// Checks the device fails.
        checks: Vec<PostureCheck>,
        /// The window, when closed now.
        schedule: Option<ScheduleState>,
    },
}

/// A person.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserView {
    /// Id.
    pub id: UserId,
    /// Name.
    pub name: String,
    /// A placeholder created by an invitation.
    pub placeholder: bool,
    /// Roles held.
    pub roles: Vec<Role>,
    /// Groups joined directly.
    pub groups: Vec<GroupId>,
    /// Live devices owned.
    pub devices: u32,
}

/// A group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupView {
    /// Id.
    pub id: GroupId,
    /// Name.
    pub name: String,
    /// Groups it is nested in.
    pub parents: Vec<GroupId>,
    /// Devices in it, directly or not.
    pub devices: u32,
    /// It holds a role holder, directly or through a nested group: only
    /// owners rename or delete it or hand it out with an invitation.
    pub owner_only: bool,
}

/// Approval state of an exit node.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExitState {
    /// Advertised, waiting.
    Pending,
    /// Approved: rules may name it.
    Approved,
    /// Turned down.
    Rejected,
}

/// A device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceView {
    /// Id.
    pub id: DeviceId,
    /// Name.
    pub name: DeviceName,
    /// Owner.
    pub owner: UserId,
    /// Groups joined directly.
    pub groups: Vec<GroupId>,
    /// Registration (Unix seconds).
    pub created_at: i64,
    /// Revocation.
    pub revoked_at: Option<i64>,
    /// Exit-node state, when advertised.
    pub exit: Option<ExitState>,
    /// Registered with an invitation requiring approval and not approved
    /// yet: it is outside the network.
    pub pending: bool,
}

/// A device waiting for approval ([`AdminCall::PendingDevices`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingDeviceView {
    /// The device.
    pub device: DeviceId,
    /// Its name.
    pub name: DeviceName,
    /// Its owner.
    pub owner: UserId,
    /// The invitation it registered with.
    pub invite: Option<InviteId>,
    /// Groups its owner joins once approved.
    pub groups: Vec<GroupId>,
    /// Registration (Unix seconds).
    pub created_at: i64,
    /// Only someone other than the invitation's author approves it.
    pub other_approver: bool,
}

/// Status of an invitation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum InviteStatus {
    /// Redeemable.
    Active,
    /// Past its expiry.
    Expired,
    /// No uses left.
    Exhausted,
    /// Revoked.
    Revoked,
}

/// An invitation, without its secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InviteView {
    /// Id.
    pub id: InviteId,
    /// Owner of registered devices; `None` for a fresh guest per use.
    pub user: Option<UserId>,
    /// Uses allowed.
    pub max_uses: Option<u32>,
    /// Uses so far.
    pub uses: u32,
    /// Expiry (Unix seconds).
    pub expires_at: i64,
    /// Status now.
    pub status: InviteStatus,
    /// Groups the owner of each registered device joins (deleted ones
    /// left out).
    pub groups: Vec<GroupId>,
    /// Registered devices wait for approval.
    pub approval: bool,
    /// Name of the API token that created it, when one did.
    pub created_by_token: Option<String>,
    /// Reference the creating system gave it (an HR ticket, say).
    pub external_ref: Option<String>,
}

/// A device's last posture report.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureView {
    /// The device.
    pub device: DeviceId,
    /// What it reported.
    pub values: Vec<PostureValue>,
    /// When it collected them (device clock).
    pub collected_at: Option<i64>,
    /// When the coordinator received them.
    pub received_at: Option<i64>,
    /// Seconds since received.
    pub age: Option<i64>,
    /// Checks the device counts as meeting now.
    pub satisfied: Vec<PostureCheck>,
    /// The report is older than the organization's staleness limit.
    pub stale: bool,
    /// "Lo informó el dispositivo".
    pub source: PostureSource,
}

/// An exit node.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitNodeView {
    /// The device.
    pub device: DeviceId,
    /// Its name.
    pub name: DeviceName,
    /// Region label.
    pub region: String,
    /// Approval.
    pub state: ExitState,
    /// When advertised (Unix seconds).
    pub advertised_at: i64,
    /// Who decided.
    pub approved_by: Option<UserId>,
    /// When.
    pub approved_at: Option<i64>,
    /// Holds a control session now (on any replica this one links to).
    pub online: bool,
    /// Rules naming it.
    pub rules: Vec<RuleId>,
}

/// One list of a DNS profile.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct DnsList {
    /// Where it is fetched from.
    pub url: String,
    /// Line format.
    pub format: BlocklistFormat,
}

/// A DNS profile to create.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProfileSpec {
    /// Unique name.
    pub name: String,
    /// Its lists, up to [`PROFILE_LISTS_MAX`].
    pub lists: Vec<DnsList>,
    /// Also block public DNS-over-HTTPS endpoints.
    pub block_doh: bool,
}

/// A DNS profile.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsProfileView {
    /// Id.
    pub id: DnsProfileId,
    /// The profile.
    pub profile: DnsProfileSpec,
    /// Built in (Estricto, Familiar, Mínimo).
    pub builtin: bool,
}

/// One list as a group applies it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListState {
    /// The list.
    pub list: DnsList,
    /// When its content was last pinned (Unix seconds).
    pub pinned_at: Option<i64>,
    /// When it was last fetched.
    pub checked_at: Option<i64>,
}

/// A group's DNS filtering.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsGroupView {
    /// The group.
    pub group: GroupId,
    /// Its profile.
    pub profile: Option<DnsProfileId>,
    /// Its lists with freshness.
    pub lists: Vec<ListState>,
    /// Domains never blocked.
    pub allowed_domains: Vec<String>,
}

/// A share as offered.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareSpec {
    /// The shared group.
    pub group: GroupId,
    /// The partner organization.
    pub partner: OrgId,
    /// Its domain, for display.
    pub partner_domain: String,
    /// Ports opened; empty for all traffic.
    pub ports: Vec<PortRule>,
    /// On or off.
    pub enabled: bool,
}

/// Which way a share goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShareDirection {
    /// This organization offers it.
    Offered,
    /// A partner offers it to this organization.
    Received,
}

/// A share. Federation is not built yet: shares are stored and listed only.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShareView {
    /// Id.
    pub id: ShareId,
    /// Which way.
    pub direction: ShareDirection,
    /// The share.
    pub share: ShareSpec,
    /// When created (Unix seconds).
    pub created_at: i64,
}

/// A picker result.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchHit {
    /// What to put in the rule.
    pub target: Target,
    /// Its name.
    pub name: String,
    /// Devices it covers.
    pub devices: u32,
    /// People it covers.
    pub people: u32,
    /// The partner's domain, for shares.
    pub partner_domain: Option<String>,
}

/// Most people a connection lock exempts by name.
pub const LOCK_EXEMPT_USERS_MAX: usize = 64;

/// "Conexión bloqueada": the organization keeps its members' connection on.
///
/// While enabled, the devices of everyone not exempt receive
/// [`crate::NodeAccess::locked`] in their netmap, and their client refuses
/// to disconnect, log out, leave or switch away from the network, or stop
/// pointing the system resolver at the stub, to anyone but the machine's
/// administrators. Exempt: the holders of `exempt_roles` and the people in
/// `exempt_users`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionLock {
    /// The lock applies.
    pub enabled: bool,
    /// Roles whose holders are exempt.
    pub exempt_roles: Vec<Role>,
    /// People exempt by name, at most [`LOCK_EXEMPT_USERS_MAX`].
    pub exempt_users: Vec<UserId>,
}

/// Organization settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OrgSettings {
    /// Posture reports older than this count as failing (seconds).
    pub posture_stale_secs: u32,
    /// Change requests expire after this long (seconds).
    pub request_expiry_secs: u32,
    /// People admins may create API tokens of their own role (with the
    /// approval rules of their role). Off by default.
    pub people_admins_create_tokens: bool,
    /// Whether members may turn their connection off.
    pub connection_lock: ConnectionLock,
}

/// The session's user.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhoAmI {
    /// The user.
    pub user: UserId,
    /// Their name.
    pub name: String,
    /// Their roles; empty for a member.
    pub roles: Vec<Role>,
    /// The session's device.
    pub device: DeviceId,
    /// The current policy version.
    pub policy_version: u64,
}

/// One role holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleMember {
    /// The role.
    pub role: Role,
    /// The person.
    pub user: UserId,
    /// Since when (Unix seconds).
    pub since: i64,
}

/// What a successful call gives.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdminReply {
    /// Done, nothing to return.
    Done,
    /// [`AdminCall::WhoAmI`].
    WhoAmI(WhoAmI),
    /// A posture.
    Posture(Box<PostureView>),
    /// [`AdminCall::ExplainSelf`].
    SelfAccess(SelfAccess),
    /// A page of users.
    Users(Vec<UserView>),
    /// A user.
    User(UserView),
    /// A page of groups.
    Groups(Vec<GroupView>),
    /// A group.
    Group(GroupView),
    /// A page of devices.
    Devices(Vec<DeviceView>),
    /// A device.
    Device(DeviceView),
    /// Picker results and the total count.
    Search {
        /// The results.
        hits: Vec<SearchHit>,
        /// Matches in all.
        total: u32,
    },
    /// Invitations.
    Invites(Vec<InviteView>),
    /// A new invitation and its code, shown once.
    Invite {
        /// The invitation.
        invite: InviteView,
        /// The code.
        code: InviteCode,
        /// The same code as an invite link, when the coordinator is
        /// configured with its public endpoints (`invite.endpoints`).
        link: Option<Box<InviteLink>>,
        /// Host of the web page that passes links on to the app, for the
        /// https form ([`InviteLink::web_uri`]), when configured.
        web_host: Option<HostName>,
    },
    /// A page of rules and the current version.
    Rules {
        /// The rules.
        rules: Vec<RuleSummary>,
        /// The current policy version.
        version: u64,
    },
    /// One rule.
    Rule(Box<RuleSummary>),
    /// A preview.
    Preview(Box<Preview>),
    /// A submit.
    Submitted(Submitted),
    /// Requests.
    Requests(Vec<ChangeRequestView>),
    /// One request.
    Request(Box<RequestDetail>),
    /// An approval: the version it applied as.
    Approved {
        /// The version.
        version: u64,
    },
    /// An explanation.
    Explanation(Box<Explanation>),
    /// Versions.
    History(Vec<VersionView>),
    /// One version and its Cedar text.
    Version {
        /// The version.
        version: Box<VersionView>,
        /// Its Cedar text.
        source: String,
    },
    /// Role holders.
    Roles(Vec<RoleMember>),
    /// Exit nodes.
    ExitNodes(Vec<ExitNodeView>),
    /// DNS profiles.
    DnsProfiles(Vec<DnsProfileView>),
    /// A DNS profile.
    DnsProfile(DnsProfileView),
    /// A group's DNS filtering.
    DnsGroup(Box<DnsGroupView>),
    /// Shares.
    Shares(Vec<ShareView>),
    /// Settings.
    Settings(OrgSettings),
    /// Devices waiting for approval, oldest first.
    PendingDevices(Vec<PendingDeviceView>),
    /// A page of API tokens.
    Tokens(Vec<TokenView>),
    /// One API token.
    Token(Box<TokenView>),
    /// Calls made with a token.
    TokenActivity(Vec<TokenActivityView>),
    /// Roles a token may be given and the scopes of each.
    TokenDelegable(Vec<DelegableRole>),
    /// A token created: its secret, shown once, when applied at once; the
    /// request otherwise.
    TokenCreated(TokenCreated),
    /// A claimed token and its secret, shown once.
    TokenClaimed {
        /// The token.
        token: Box<TokenView>,
        /// The secret.
        secret: ApiToken,
    },
    /// Webhooks.
    Webhooks(Vec<WebhookView>),
    /// One webhook.
    Webhook(Box<WebhookView>),
    /// A page of deliveries.
    WebhookDeliveries(Vec<DeliveryView>),
    /// One delivery (a test's or a retry's included).
    WebhookDelivery(Box<DeliveryView>),
    /// A webhook created: its secret, shown once, when applied at once;
    /// the request otherwise.
    WebhookCreated(WebhookCreated),
    /// A webhook's secret, shown once: claimed after approval, or
    /// rotated.
    WebhookSecret {
        /// The webhook.
        webhook: Box<WebhookView>,
        /// Its secret, shown once.
        secret: WebhookSecret,
    },
    /// A paused webhook resumed: deliveries queued again.
    WebhookResumed {
        /// The webhook.
        webhook: Box<WebhookView>,
        /// Deliveries sent again, oldest first.
        requeued: u32,
    },
    /// [`AdminCall::MyAccount`].
    MyAccount(MyAccount),
    /// [`AdminCall::AnalyticsSettings`].
    AnalyticsSettings(Box<AnalyticsSettingsView>),
    /// [`AdminCall::AnalyticsQuery`].
    AnalyticsResult(Box<AnalyticsResult>),
    /// [`AdminCall::AnalyticsExports`].
    AnalyticsExports(Vec<ExportDay>),
    /// [`AdminCall::AnalyticsExport`]: the CSV text.
    AnalyticsCsv(String),
    /// [`AdminCall::AnalyticsDomains`].
    AnalyticsDomains(AnalyticsDomainsView),
    /// [`AdminCall::AnalyticsAlerts`].
    AnalyticsAlerts(Vec<AlertView>),
    /// [`AdminCall::AnalyticsAlertCreate`] and
    /// [`AdminCall::AnalyticsAlertUpdate`].
    AnalyticsAlert(Box<AlertView>),
    /// [`AdminCall::AnalyticsMoreDomains`].
    AnalyticsMoreDomains(AnalyticsMoreDomainsView),
    /// [`AdminCall::AnalyticsExportParquet`]: the file.
    AnalyticsParquet(Vec<u8>),
    /// [`AdminCall::Resolve`]: what was found, in no particular order.
    Resolved(Box<DirectoryEntries>),
    /// [`AdminCall::DirectoryCounts`].
    DirectoryCounts(DirectoryCounts),
    /// [`AdminCall::GroupMembers`].
    GroupMembers {
        /// The page.
        members: Vec<MemberView>,
        /// Members in all.
        total: u32,
    },
    /// [`AdminCall::DnsGroups`].
    DnsGroups(Vec<DnsGroupView>),
    /// [`AdminCall::MyRequirements`]: the checks, sorted, each once.
    MyRequirements(Vec<PostureCheck>),
    /// [`AdminCall::Reauthentication`].
    Reauthentication(Box<ReauthenticationView>),
    /// [`AdminCall::SuspendedUsers`].
    SuspendedUsers(Vec<SuspendedUser>),
    /// [`AdminCall::IdentityProviders`], in the order sign-in shows them.
    IdentityProviders(Vec<IdentityProviderView>),
    /// A page of asks.
    Asks(Vec<AskView>),
    /// [`AdminCall::Scim`].
    Scim(ScimView),
    /// A page of the directory's groups.
    ScimGroups(Vec<ScimGroupView>),
    /// A page of what the directory did.
    ScimEvents(Vec<ScimEvent>),
    /// A page of people to tell from accounts that exist.
    ScimPeople(Vec<ScimPerson>),
    /// [`AdminCall::ScimConnect`] and [`AdminCall::ScimRotate`].
    ScimCredentials(ScimCredentials),
    /// [`AdminCall::DnsLists`].
    DnsLists(Vec<DnsListView>),
    /// [`AdminCall::DnsGroupFilter`].
    DnsGroupFilter(DnsGroupFilterView),
    /// [`AdminCall::DnsListPart`].
    DnsListPart(DnsListPart),
    /// [`AdminCall::DnsRules`].
    DnsRules(Vec<DnsRuleView>),
    /// [`AdminCall::DnsExplain`].
    DnsExplanation(Box<DnsExplanation>),
    /// [`AdminCall::DnsRulesTelling`].
    DnsRulesTelling(Vec<DnsRuleId>),
    /// [`AdminCall::DnsFilterLock`] and [`AdminCall::DnsFilterLockSet`].
    DnsFilterLock(Box<DnsFilterLockView>),
}

/// The entries behind the ids of an [`AdminCall::Resolve`].
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryEntries {
    /// People.
    pub users: Vec<UserView>,
    /// Groups.
    pub groups: Vec<GroupEntry>,
    /// Devices.
    pub devices: Vec<DeviceView>,
}

/// A group and how many people are in it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupEntry {
    /// The group.
    pub group: GroupView,
    /// People in it directly.
    pub people: u32,
}

/// Sizes of the directory ([`AdminCall::DirectoryCounts`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectoryCounts {
    /// People, guests included.
    pub users: u32,
    /// Groups.
    pub groups: u32,
    /// Devices in the network: neither revoked nor waiting for approval.
    pub devices: u32,
    /// Different blocklists the groups apply.
    pub blocklists: u32,
}

/// Who or what a [`MemberView`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GroupMember {
    /// A person.
    User(UserId),
    /// One device.
    Device(DeviceId),
}

/// Someone or something in a group directly.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberView {
    /// The person or device.
    pub member: GroupMember,
    /// Its name.
    pub name: String,
}

/// The session's user's account ([`AdminCall::MyAccount`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyAccount {
    /// The user.
    pub user: UserId,
    /// Their name.
    pub name: String,
    /// A placeholder nobody signed in as yet (a guest account).
    pub guest: bool,
    /// The configured name of the sign-in provider the account is linked
    /// to, when it is and the provider is still configured.
    pub provider: Option<String>,
    /// The contact address the organization holds for the person, when
    /// it holds one.
    pub email: Option<String>,
    /// Their devices that were not revoked, by name.
    pub devices: Vec<MyDevice>,
}

/// One device of [`MyAccount`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MyDevice {
    /// Id.
    pub id: DeviceId,
    /// Name.
    pub name: DeviceName,
    /// Registration (Unix seconds).
    pub created_at: i64,
    /// It has a session with the coordinator now.
    pub online: bool,
    /// It waits for an admin's approval.
    pub pending: bool,
    /// It is the session's own device.
    pub this: bool,
}

/// Why a call failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum AdminError {
    /// The caller's roles do not allow it.
    #[error("not allowed")]
    Forbidden,
    /// Nothing with that id (or not visible to the caller).
    #[error("not found")]
    NotFound,
    /// The request is invalid.
    #[error("invalid request: {0:?}")]
    Invalid(Vec<Problem>),
    /// The policy moved past the base the change was edited against and
    /// changed the same subject; reload and edit again.
    #[error("the policy is at version {current}; reload")]
    StaleBase {
        /// The current version.
        current: u64,
    },
    /// The request cannot be approved: the same subject changed.
    #[error("the request is stale: version {changed_in} changed the same subject")]
    Stale {
        /// That version.
        changed_in: u64,
    },
    /// Nobody approves their own request.
    #[error("you cannot approve your own request")]
    SelfApproval,
    /// The request is no longer pending.
    #[error("the request is {0:?}")]
    NotPending(RequestStatus),
    /// Too many pending requests by the caller.
    #[error("at most {max} pending requests per person")]
    TooManyPending {
        /// The limit.
        max: u32,
    },
    /// The name is taken.
    #[error("the name is taken")]
    NameTaken,
    /// The organization would be left without an owner.
    #[error("there must always be an owner")]
    LastOwner,
    /// The change does nothing.
    #[error("nothing to change")]
    NoChange,
    /// Too many requests; retry later.
    #[error("too many requests")]
    Limited,
    /// The coordinator failed; retry later.
    #[error("coordinator error")]
    Internal,
    /// Rules name the group or person to delete; edit them first (a
    /// reviewed rule change), then delete.
    #[error("rules name it: {}", rules.join(", "))]
    NamedByRules {
        /// The rules' names.
        rules: Vec<String>,
    },
    /// The organization's directory (SCIM) manages it: it is changed
    /// there. Only answers calls newer than this variant.
    #[error("managed by the organization's directory; change it there")]
    ManagedByDirectory,
}

/// Pushed to the devices of the people concerned.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Notice {
    /// For approvers and authors.
    Admin(AdminEvent),
    /// For the person whose access changed.
    Access(AccessEvent),
    /// A new policy version: admin screens refresh.
    PolicyChanged {
        /// The version.
        version: u64,
    },
}

/// Events about requests and exit nodes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AdminEvent {
    /// A request awaits the receiver's approval.
    RequestCreated {
        /// The request.
        id: ChangeRequestId,
        /// Its author.
        author: UserId,
        /// The change in one sentence.
        summary: String,
    },
    /// The receiver's request was decided.
    RequestDecided {
        /// The request.
        id: ChangeRequestId,
        /// Approved, otherwise rejected.
        approved: bool,
        /// Who decided.
        by: UserId,
        /// The reason given.
        reason: String,
        /// The version it applied as.
        version: Option<u64>,
    },
    /// The receiver's request became stale.
    RequestStale {
        /// The request.
        id: ChangeRequestId,
        /// The version that changed its subject.
        changed_in: u64,
    },
    /// The receiver's request expired.
    RequestExpired {
        /// The request.
        id: ChangeRequestId,
    },
    /// A device offers to be an exit node.
    ExitNodeAdvertised {
        /// The device.
        device: DeviceId,
        /// Its region label.
        region: String,
    },
    /// An approved exit node lost its control session.
    ExitNodeDown {
        /// The device.
        device: DeviceId,
    },
    /// It is back.
    ExitNodeUp {
        /// The device.
        device: DeviceId,
    },
    /// A device registered with an invitation requiring approval waits
    /// for the receiver's decision.
    DeviceAwaitingApproval {
        /// The device.
        device: DeviceId,
        /// Its name.
        name: DeviceName,
        /// Its owner.
        owner: UserId,
    },
    /// An API token that never expires was created (owners hear it).
    TokenWithoutExpiry {
        /// The token.
        token: TokenId,
        /// Its name.
        name: String,
        /// Who created it.
        by: UserId,
    },
    /// A webhook has failed for an hour without a success (owners hear it
    /// once per failing period).
    WebhookFailing {
        /// The webhook.
        webhook: WebhookId,
        /// Its name.
        name: String,
        /// The last HTTP status answered, if any.
        status: Option<u16>,
        /// Since when it fails (Unix seconds).
        since: i64,
    },
    /// A webhook was paused: 3 days of failures (events keep queuing) or a
    /// `410 Gone` answer.
    WebhookPaused {
        /// The webhook.
        webhook: WebhookId,
        /// Its name.
        name: String,
        /// Why.
        pause: WebhookPause,
    },
    /// A member asks for something (network admins and owners hear it).
    AskCreated {
        /// The ask.
        id: AskId,
        /// Who asks.
        author: UserId,
        /// What for.
        subject: AskSubject,
    },
    /// The receiver's ask was answered.
    AskAnswered {
        /// The ask.
        id: AskId,
        /// What it was for.
        subject: AskSubject,
        /// Done, otherwise refused.
        granted: bool,
        /// What the administrator said.
        reason: String,
    },
    /// The calls of the organization's directory stopped working (owners
    /// and people admins hear it once per failing period).
    ScimFailing {
        /// Whose directory.
        provider: ScimProvider,
        /// Since when (Unix seconds).
        since: i64,
    },
}

/// Events about the receiver's own access.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AccessEvent {
    /// The device fails checks some rule requires of it.
    PostureFailing {
        /// The failing checks.
        checks: Vec<PostureCheck>,
        /// A rule that requires them.
        rule: Option<RuleId>,
    },
    /// It meets them again.
    PostureOk,
    /// A rule change removed a peer.
    AccessRevoked {
        /// The peer.
        peer: DeviceId,
    },
    /// A rule's window closes soon.
    ScheduleEnding {
        /// The rule.
        rule: RuleId,
        /// When (Unix seconds).
        at: i64,
    },
    /// An admin approved the receiving device: it joins the network.
    DeviceApproved,
    /// An admin turned the receiving device away: it is revoked.
    DeviceRejected,
}

/// What an API token may do: one action on one kind of resource, written
/// `resource:action`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Scope {
    /// `invites:read`: list and read invitations (never links).
    InvitesRead,
    /// `invites:create`: create invitations, receiving the link once.
    InvitesCreate,
    /// `invites:revoke`: revoke invitations.
    InvitesRevoke,
    /// `users:read`: people, placeholders, their groups and devices.
    UsersRead,
    /// `users:write`: create placeholders, set contact emails, suspend and
    /// reactivate people.
    UsersWrite,
    /// `groups:read`: groups and their members.
    GroupsRead,
    /// `groups:write`: change the members of groups.
    GroupsWrite,
    /// `devices:read`: devices and their state.
    DevicesRead,
    /// `devices:approve`: approve or reject pending devices.
    DevicesApprove,
    /// `devices:revoke`: revoke devices.
    DevicesRevoke,
    /// `rules:read`: rules, history, requests and access checks.
    RulesRead,
    /// `rules:write`: submit rule changes.
    RulesWrite,
    /// `dns:write`: submit DNS filtering changes.
    DnsWrite,
    /// `audit:read`: integration activity and the admin audit log.
    AuditRead,
    /// `analytics:read`: aggregate and per-device analytics the role may
    /// read.
    AnalyticsRead,
    /// `analytics:content`: content analytics (blocked names).
    AnalyticsContent,
    /// `analytics:export`: daily export files.
    AnalyticsExport,
}

impl Scope {
    /// Every scope.
    pub const ALL: [Self; 17] = [
        Self::InvitesRead,
        Self::InvitesCreate,
        Self::InvitesRevoke,
        Self::UsersRead,
        Self::UsersWrite,
        Self::GroupsRead,
        Self::GroupsWrite,
        Self::DevicesRead,
        Self::DevicesApprove,
        Self::DevicesRevoke,
        Self::RulesRead,
        Self::RulesWrite,
        Self::DnsWrite,
        Self::AuditRead,
        Self::AnalyticsRead,
        Self::AnalyticsContent,
        Self::AnalyticsExport,
    ];

    /// The `resource:action` text.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvitesRead => "invites:read",
            Self::InvitesCreate => "invites:create",
            Self::InvitesRevoke => "invites:revoke",
            Self::UsersRead => "users:read",
            Self::UsersWrite => "users:write",
            Self::GroupsRead => "groups:read",
            Self::GroupsWrite => "groups:write",
            Self::DevicesRead => "devices:read",
            Self::DevicesApprove => "devices:approve",
            Self::DevicesRevoke => "devices:revoke",
            Self::RulesRead => "rules:read",
            Self::RulesWrite => "rules:write",
            Self::DnsWrite => "dns:write",
            Self::AuditRead => "audit:read",
            Self::AnalyticsRead => "analytics:read",
            Self::AnalyticsContent => "analytics:content",
            Self::AnalyticsExport => "analytics:export",
        }
    }

    /// Whether a token of `role` may hold this scope (the role's ceiling).
    /// Nothing is within [`Role::Owner`]: tokens are never owners.
    #[must_use]
    pub const fn within(self, role: Role) -> bool {
        match role {
            Role::Owner => false,
            Role::PeopleAdmin => !matches!(
                self,
                Self::RulesWrite
                    | Self::DnsWrite
                    | Self::AuditRead
                    | Self::AnalyticsRead
                    | Self::AnalyticsContent
                    | Self::AnalyticsExport
            ),
            Role::NetworkAdmin => matches!(
                self,
                Self::UsersRead
                    | Self::GroupsRead
                    | Self::DevicesRead
                    | Self::RulesRead
                    | Self::RulesWrite
                    | Self::DnsWrite
                    | Self::AnalyticsRead
                    | Self::AnalyticsContent
                    | Self::AnalyticsExport
            ),
            Role::Auditor => matches!(
                self,
                Self::InvitesRead
                    | Self::UsersRead
                    | Self::GroupsRead
                    | Self::DevicesRead
                    | Self::RulesRead
                    | Self::AuditRead
                    | Self::AnalyticsRead
                    | Self::AnalyticsContent
                    | Self::AnalyticsExport
            ),
        }
    }

    /// The scopes within `role`.
    #[must_use]
    pub fn of_role(role: Role) -> Vec<Self> {
        Self::ALL
            .into_iter()
            .filter(|scope| scope.within(role))
            .collect()
    }
}

impl std::str::FromStr for Scope {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|scope| scope.as_str() == text)
            .ok_or_else(|| format!("unknown scope `{text}`"))
    }
}

impl std::fmt::Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Scopes one token holds at most.
pub const TOKEN_SCOPES_MAX: usize = 32;
/// Networks one token's allowlist holds at most.
pub const TOKEN_NETWORKS_MAX: usize = 16;
/// Characters of a token name.
pub const TOKEN_NAME_MAX: usize = 64;

/// How long a token lives after it is claimed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TokenLifetime {
    /// 30 days.
    Days30,
    /// 90 days.
    #[default]
    Days90,
    /// 365 days, the longest an expiring token lives.
    Days365,
    /// Until revoked. Asked for with
    /// [`TokenSpec::acknowledge_no_expiry`]; owners are told.
    Never,
}

impl TokenLifetime {
    /// Days; `None` for a token that never expires.
    #[must_use]
    pub const fn days(self) -> Option<u32> {
        match self {
            Self::Days30 => Some(30),
            Self::Days90 => Some(90),
            Self::Days365 => Some(365),
            Self::Never => None,
        }
    }

    /// The lifetime of `days` (0 for never), if it is one of those
    /// offered.
    #[must_use]
    pub const fn from_days(days: u32) -> Option<Self> {
        match days {
            0 => Some(Self::Never),
            30 => Some(Self::Days30),
            90 => Some(Self::Days90),
            365 => Some(Self::Days365),
            _ => None,
        }
    }
}

/// A token to create.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TokenSpec {
    /// 1 to [`TOKEN_NAME_MAX`] characters of `[a-z0-9-]`, unique among the
    /// organization's tokens.
    pub name: String,
    /// The role it acts as: never [`Role::Owner`].
    pub role: Role,
    /// 1 to [`TOKEN_SCOPES_MAX`] scopes within the role
    /// ([`Scope::within`]).
    pub scopes: std::collections::BTreeSet<Scope>,
    /// Client networks it may be used from, at most
    /// [`TOKEN_NETWORKS_MAX`]; empty for any.
    pub ip_allow: Vec<IpNetwork>,
    /// How long it lives once claimed.
    pub lifetime: TokenLifetime,
    /// The creator acknowledges a token that never expires: required with
    /// [`TokenLifetime::Never`].
    pub acknowledge_no_expiry: bool,
}

/// Where a token stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TokenState {
    /// Approved, its secret not generated yet: its author claims it before
    /// the claim deadline.
    Unclaimed,
    /// Usable.
    Active,
    /// Past its expiry.
    Expired,
    /// Revoked, or never claimed in time.
    Revoked,
}

impl TokenState {
    /// Stable lowercase name (`unclaimed`, `active`, ...).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unclaimed => "unclaimed",
            Self::Active => "active",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }
}

/// An API token, without its secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenView {
    /// Id.
    pub id: TokenId,
    /// Name.
    pub name: String,
    /// The role it acts as.
    pub role: Role,
    /// Its scopes.
    pub scopes: Vec<Scope>,
    /// Client networks it may be used from; empty for any.
    pub ip_allow: Vec<IpNetwork>,
    /// How long it lives once claimed.
    pub lifetime: TokenLifetime,
    /// Who asked for it (its changes are made on their behalf).
    pub created_by: UserId,
    /// When it was created (Unix seconds).
    pub created_at: i64,
    /// The request it was approved through.
    pub request: Option<ChangeRequestId>,
    /// Who approved it.
    pub approved_by: Option<UserId>,
    /// The latest instant its author may claim it.
    pub claim_deadline: i64,
    /// When it was claimed (its secret generated); `None` until then.
    pub claimed_at: Option<i64>,
    /// When it expires; `None` until claimed, and for tokens that never
    /// expire ([`TokenLifetime::Never`]).
    pub expires_at: Option<i64>,
    /// Where it stands now.
    pub state: TokenState,
    /// Who revoked it; `None` for the operator or an unclaimed token.
    pub revoked_by: Option<UserId>,
    /// When.
    pub revoked_at: Option<i64>,
    /// Why.
    pub reason: String,
    /// The last call made with it (Unix seconds, at most a minute stale).
    pub last_used_at: Option<i64>,
    /// The client address of that call.
    pub last_used_from: Option<std::net::IpAddr>,
}

/// One call made with a token.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenActivityView {
    /// When (Unix seconds).
    pub at: i64,
    /// HTTP method.
    pub method: String,
    /// The route template (`/api/v1/invites/{id}`), never the query.
    pub route: String,
    /// HTTP status answered.
    pub status: u16,
    /// The problem code of a failure.
    pub error_code: Option<String>,
    /// What it touched (`invite:<id>`).
    pub object: Option<String>,
    /// The client address.
    pub from: std::net::IpAddr,
    /// The request id answered in `x-request-id`.
    pub request_id: String,
}

/// A role a token may be given, with the scopes it allows.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegableRole {
    /// The role.
    pub role: Role,
    /// Scopes within it.
    pub scopes: Vec<Scope>,
}

/// What [`AdminCall::TokenCreate`] did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum TokenCreated {
    /// Applied: the token and its secret, shown once.
    Active {
        /// The token.
        token: Box<TokenView>,
        /// The secret.
        secret: ApiToken,
    },
    /// Waiting for another owner's approval.
    Requested {
        /// The request.
        id: ChangeRequestId,
    },
}
