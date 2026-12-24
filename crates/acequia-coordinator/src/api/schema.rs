//! JSON bodies of the HTTP admin API. Ids are the 32 hexadecimal digits of
//! an entity's local id (the organization is the coordinator's own); times
//! are RFC 3339 in UTC.

use acequia_core::control::admin::{
    DeliveryView, DeviceView, EventSelection, EventType, ExitState, GroupView, InviteStatus,
    InviteView, RequestStatus, Role, Scope, TokenActivityView, UserView, VersionView, WebhookPause,
    WebhookView,
};
use acequia_core::{Id, IdKind};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use crate::model::Timestamp;
use crate::service::ApiUserOrigin;

/// An id as the API writes it.
pub(super) fn id<K: IdKind>(id: Id<K>) -> String {
    id.local().to_string()
}

/// A Unix time as the API writes it.
pub(super) fn time(secs: i64) -> String {
    Timestamp(secs).to_string()
}

/// A page of a listing.
#[derive(Debug, Serialize, ToSchema)]
pub struct Page<T> {
    /// The items.
    pub items: Vec<T>,
    /// Pass as `cursor` (or `before`) for the next page; `null` on the
    /// last one.
    pub next_cursor: Option<String>,
}

/// The calling token.
#[derive(Debug, Serialize, ToSchema)]
pub struct WhoAmI {
    /// Token id.
    pub id: String,
    /// Token name.
    pub name: String,
    /// The role it acts as.
    #[schema(value_type = String, example = "people_admin")]
    pub role: String,
    /// Its scopes.
    #[schema(example = json!(["invites:create", "users:read"]))]
    pub scopes: Vec<String>,
    /// When it expires; `null` for a token that never expires.
    pub expires_at: Option<String>,
    /// Whether it never expires.
    pub never_expires: bool,
    /// Client networks it may be used from; empty for any.
    pub ip_allow: Vec<String>,
    /// The person it acts on behalf of.
    pub created_by: String,
}

/// Who an invite's devices belong to.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum InviteTarget {
    /// An existing person, by id.
    User(String),
    /// A placeholder created with the invite (or the existing placeholder
    /// of that name): named, or named after its contact address.
    Placeholder(PlaceholderSpec),
    /// A fresh guest for each use.
    Guest(EmptyObject),
}

/// An empty JSON object.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct EmptyObject {}

/// A placeholder person.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PlaceholderSpec {
    /// Its name; taken from the contact address when absent.
    pub name: Option<String>,
    /// Where the person is reached (shown to admins; never used to send
    /// anything).
    pub contact_email: Option<String>,
}

/// `POST /api/v1/invites`.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct InviteCreate {
    /// Who devices belong to.
    pub target: InviteTarget,
    /// Groups (ids or names, at most 20) the owner of each admitted device
    /// joins.
    #[serde(default)]
    pub groups: Vec<String>,
    /// Uses, 1 to 1000; `null` for unlimited. Default: 1.
    #[serde(default = "one_use")]
    #[schema(default = 1)]
    pub uses: Option<u32>,
    /// Days until it expires, 1 to 30. Default: 7.
    #[serde(default = "seven_days")]
    #[schema(default = 7)]
    pub expires_in_days: u32,
    /// Devices wait for an admin's approval.
    #[serde(default)]
    pub requires_approval: bool,
    /// The asking system's reference (0 to 128 printable ASCII).
    pub external_ref: Option<String>,
}

#[expect(
    clippy::unnecessary_wraps,
    reason = "serde's default for an optional field"
)]
const fn one_use() -> Option<u32> {
    Some(1)
}

const fn seven_days() -> u32 {
    7
}

/// A new invite: the only answer holding its link and code.
#[derive(Debug, Serialize, ToSchema)]
pub struct InviteCreated {
    /// Invite id.
    pub id: String,
    /// The selector of its code (the invite id).
    pub selector: String,
    /// The link to hand over: the https spelling when the coordinator has
    /// a web host, else `acequia://join?...`; `null` when the coordinator
    /// writes no links (hand over `code`).
    pub link: Option<String>,
    /// The invite code (`aq-...`).
    pub code: String,
    /// What a QR code for the invite encodes (the link, else the code).
    pub qr: String,
    /// Whether `qr` fits a QR code readable from a screen.
    pub qr_fits: bool,
    /// When it expires.
    pub expires_at: String,
    /// The invite.
    pub invite: Invite,
}

/// An invite, without its secret.
#[derive(Debug, Serialize, ToSchema)]
pub struct Invite {
    /// Id (also its code's selector).
    pub id: String,
    /// Owner of its devices; `null` for a fresh guest per use.
    pub user: Option<String>,
    /// Groups the owner of each admitted device joins.
    pub groups: Vec<String>,
    /// Uses allowed; `null` for unlimited.
    pub max_uses: Option<u32>,
    /// Uses so far.
    pub uses: u32,
    /// Expiry.
    pub expires_at: String,
    /// `active`, `expired`, `exhausted` or `revoked`.
    #[schema(example = "active")]
    pub state: String,
    /// Devices wait for approval.
    pub requires_approval: bool,
    /// The token that created it, by name.
    pub created_by_token: Option<String>,
    /// The creating system's reference.
    pub external_ref: Option<String>,
}

impl From<InviteView> for Invite {
    fn from(view: InviteView) -> Self {
        Self {
            id: id(view.id),
            user: view.user.map(id),
            groups: view.groups.into_iter().map(id).collect(),
            max_uses: view.max_uses,
            uses: view.uses,
            expires_at: time(view.expires_at),
            state: invite_state(view.status).to_owned(),
            requires_approval: view.approval,
            created_by_token: view.created_by_token,
            external_ref: view.external_ref,
        }
    }
}

pub(super) const fn invite_state(status: InviteStatus) -> &'static str {
    match status {
        InviteStatus::Active => "active",
        InviteStatus::Expired => "expired",
        InviteStatus::Exhausted => "exhausted",
        InviteStatus::Revoked => "revoked",
    }
}

/// A person.
#[derive(Debug, Serialize, ToSchema)]
pub struct User {
    /// Id.
    pub id: String,
    /// Name.
    pub name: String,
    /// A placeholder (created by an invite or the API) nobody signed in as
    /// yet.
    pub placeholder: bool,
    /// Roles held.
    pub roles: Vec<String>,
    /// Groups joined directly.
    pub groups: Vec<String>,
    /// Live devices owned.
    pub devices: u32,
    /// A placeholder's contact address.
    pub contact_email: Option<String>,
    /// The token that created the placeholder, by name.
    pub created_by_token: Option<String>,
    /// Since when the person is suspended (RFC 3339); `null` when they are
    /// not.
    pub suspended_at: Option<String>,
}

impl User {
    pub(super) fn of(view: UserView, origin: ApiUserOrigin) -> Self {
        Self {
            id: id(view.id),
            name: view.name,
            placeholder: view.placeholder,
            roles: view
                .roles
                .iter()
                .map(|role| role.as_str().to_owned())
                .collect(),
            groups: view.groups.into_iter().map(id).collect(),
            devices: view.devices,
            contact_email: origin.contact_email,
            created_by_token: origin.created_by_token,
            suspended_at: origin.suspended_at.map(time),
        }
    }
}

/// `POST /api/v1/users`: a placeholder person.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct UserCreate {
    /// Its name; taken from the contact address when absent.
    pub name: Option<String>,
    /// Where the person is reached.
    pub contact_email: Option<String>,
}

/// A group.
#[derive(Debug, Serialize, ToSchema)]
pub struct Group {
    /// Id.
    pub id: String,
    /// Name.
    pub name: String,
    /// Groups it is nested in.
    pub parents: Vec<String>,
    /// People in it directly.
    pub members: Vec<String>,
    /// Devices in it, directly or not.
    pub devices: u32,
    /// It holds a role holder: only owners change it.
    pub owner_only: bool,
}

impl Group {
    pub(super) fn of(
        view: GroupView,
        members: impl IntoIterator<Item = acequia_core::UserId>,
    ) -> Self {
        Self {
            id: id(view.id),
            name: view.name,
            parents: view.parents.into_iter().map(id).collect(),
            members: members.into_iter().map(id).collect(),
            devices: view.devices,
            owner_only: view.owner_only,
        }
    }
}

/// `PUT /api/v1/groups/{id}/members`: the people directly in the group.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct Members {
    /// Person ids.
    pub users: Vec<String>,
}

/// One membership change a member list made.
#[derive(Debug, Serialize, ToSchema)]
pub struct MemberChanged {
    /// The person.
    pub user: String,
    /// Joined, otherwise left.
    pub joined: bool,
    /// The policy version it applied as, when applied.
    pub version: Option<u64>,
    /// The change request waiting for approval, when it needs one.
    pub request: Option<String>,
}

/// What a member list changed.
#[derive(Debug, Serialize, ToSchema)]
pub struct MembersChanged {
    /// One entry per person who joined or left.
    pub changes: Vec<MemberChanged>,
}

/// A device.
#[derive(Debug, Serialize, ToSchema)]
pub struct Device {
    /// Id.
    pub id: String,
    /// Name.
    pub name: String,
    /// Owner.
    pub owner: String,
    /// Groups joined directly.
    pub groups: Vec<String>,
    /// Registration.
    pub created_at: String,
    /// Revocation.
    pub revoked_at: Option<String>,
    /// Waiting for an admin's approval.
    pub pending: bool,
    /// Exit-node state when advertised: `pending`, `approved`,
    /// `rejected`.
    pub exit: Option<String>,
}

impl From<DeviceView> for Device {
    fn from(view: DeviceView) -> Self {
        Self {
            id: id(view.id),
            name: view.name.to_string(),
            owner: id(view.owner),
            groups: view.groups.into_iter().map(id).collect(),
            created_at: time(view.created_at),
            revoked_at: view.revoked_at.map(time),
            pending: view.pending,
            exit: view.exit.map(|state| {
                match state {
                    ExitState::Pending => "pending",
                    ExitState::Approved => "approved",
                    ExitState::Rejected => "rejected",
                }
                .to_owned()
            }),
        }
    }
}

/// A device waiting for approval.
#[derive(Debug, Serialize, ToSchema)]
pub struct PendingDevice {
    /// The device.
    pub id: String,
    /// Its name.
    pub name: String,
    /// Its owner.
    pub owner: String,
    /// The invite it registered with.
    pub invite: Option<String>,
    /// Groups its owner joins once approved.
    pub groups: Vec<String>,
    /// Registration.
    pub created_at: String,
    /// Only someone other than the invite's author may approve it.
    pub other_approver: bool,
}

/// A rule.
#[derive(Debug, Serialize, ToSchema)]
pub struct Rule {
    /// Id; `null` for hand-written policies without one.
    pub id: Option<String>,
    /// Name.
    pub name: Option<String>,
    /// On or off.
    pub enabled: bool,
    /// The rule in plain words (English).
    pub sentence: String,
    /// The last version that changed it.
    pub version: Option<u64>,
    /// A pending change request on it.
    pub pending_request: Option<String>,
    /// Devices "who" covers now.
    pub who_devices: u32,
    /// Devices "can access" covers now.
    pub reaches_devices: u32,
    /// It names something that no longer exists.
    pub broken: bool,
}

/// A policy version: one applied change.
#[derive(Debug, Serialize, ToSchema)]
pub struct Version {
    /// The version.
    pub version: u64,
    /// Who made it; `null` for the operator.
    pub author: Option<String>,
    /// Who approved it.
    pub approver: Option<String>,
    /// The request it came from.
    pub request: Option<String>,
    /// One sentence.
    pub summary: String,
    /// The note.
    pub note: String,
    /// When.
    pub created_at: String,
}

impl From<VersionView> for Version {
    fn from(view: VersionView) -> Self {
        Self {
            version: view.version,
            author: view.author.map(id),
            approver: view.approver.map(id),
            request: view.request.map(id),
            summary: view.summary,
            note: view.note,
            created_at: time(view.created_at),
        }
    }
}

/// A change request.
#[derive(Debug, Serialize, ToSchema)]
pub struct Request {
    /// Id.
    pub id: String,
    /// Who asked (for a token: its creator).
    pub author: String,
    /// The role they acted as.
    pub role: String,
    /// The change in one sentence.
    pub summary: String,
    /// The author's note.
    pub note: String,
    /// `pending`, `approved`, `rejected`, `withdrawn`, `expired`, `stale`.
    pub status: String,
    /// When submitted.
    pub created_at: String,
    /// When it expires.
    pub expires_at: String,
    /// Who decided it.
    pub decided_by: Option<String>,
    /// The version it applied as.
    pub applied_version: Option<u64>,
}

pub(super) const fn request_status(status: RequestStatus) -> &'static str {
    match status {
        RequestStatus::Pending => "pending",
        RequestStatus::Approved => "approved",
        RequestStatus::Rejected => "rejected",
        RequestStatus::Withdrawn => "withdrawn",
        RequestStatus::Expired => "expired",
        RequestStatus::Stale => "stale",
    }
}

/// `POST /api/v1/changes`: one change of access, applied or requested
/// like a change from the app.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ChangeSubmit {
    /// The change.
    pub change: ChangeSpec,
    /// The policy version it was edited against (`GET /api/v1/rules`
    /// answers the current one); `409 stale_base` when the same subject
    /// changed since.
    pub base_version: u64,
    /// For the approver, up to 280 characters.
    #[serde(default)]
    pub note: String,
}

/// The changes the API submits (`rules:write` for rules, `dns:write` for
/// DNS filtering).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ChangeSpec {
    /// Turns a rule on or off.
    RuleEnable {
        /// The rule.
        rule: String,
        /// On or off.
        enabled: bool,
    },
    /// Deletes a rule.
    RuleDelete {
        /// The rule.
        rule: String,
    },
    /// Applies the inverse of a version.
    Undo {
        /// The version.
        version: u64,
    },
    /// Sets a group's DNS filtering profile.
    DnsProfile {
        /// The group.
        group: String,
        /// The profile id; `null` for no filtering.
        profile: Option<String>,
    },
    /// Replaces a group's allowed domains.
    DnsAllowedDomains {
        /// The group.
        group: String,
        /// Domains never blocked for its members.
        domains: Vec<String>,
    },
    /// Adds a DNS rule.
    DnsRuleCreate {
        /// The rule.
        rule: super::dns::DnsRuleBody,
    },
    /// Replaces what a DNS rule says.
    DnsRuleUpdate {
        /// The DNS rule.
        id: String,
        /// The whole rule.
        rule: super::dns::DnsRuleBody,
    },
    /// Turns a DNS rule on or off.
    DnsRuleEnable {
        /// The DNS rule.
        id: String,
        /// On or off.
        enabled: bool,
    },
    /// Deletes a DNS rule.
    DnsRuleDelete {
        /// The DNS rule.
        id: String,
    },
}

/// What a change did.
#[derive(Debug, Serialize, ToSchema)]
pub struct ChangeOutcome {
    /// The version it applied as (`201`).
    pub version: Option<u64>,
    /// The change request waiting for approval (`202`).
    pub request: Option<String>,
}

/// One call made with a token.
#[derive(Debug, Serialize, ToSchema)]
pub struct Activity {
    /// The token.
    pub token: String,
    /// When.
    pub at: String,
    /// HTTP method.
    pub method: String,
    /// The route template, never the query.
    pub route: String,
    /// Status answered.
    pub status: u16,
    /// The problem code of a failure.
    pub error_code: Option<String>,
    /// What it touched (`invite:<id>`).
    pub object: Option<String>,
    /// Client address.
    pub client: String,
    /// The `x-request-id` answered.
    pub request_id: String,
}

impl Activity {
    pub(super) fn of(token: acequia_core::TokenId, view: TokenActivityView) -> Self {
        Self {
            token: id(token),
            at: time(view.at),
            method: view.method,
            route: view.route,
            status: view.status,
            error_code: view.error_code,
            object: view.object,
            client: view.from.to_string(),
            request_id: view.request_id,
        }
    }
}

/// One admin action that is not a policy version.
#[derive(Debug, Serialize, ToSchema)]
pub struct AuditEntry {
    /// When.
    pub at: String,
    /// Who (for a token: its creator).
    pub actor: String,
    /// The token it was made with.
    pub token: Option<String>,
    /// What (`invite.create`).
    pub action: String,
    /// On what.
    pub subject: String,
}

/// An RFC 9457 problem.
#[derive(Debug, Serialize, ToSchema)]
pub struct Problem {
    /// URI of the problem type (`urn:acequia:problem:<code>`).
    #[serde(rename = "type")]
    pub kind: String,
    /// Short summary.
    pub title: String,
    /// HTTP status.
    pub status: u16,
    /// Stable machine-readable code (`scope_missing`, `token_expired`).
    pub code: String,
    /// What went wrong in this call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    /// Validation problems (`422 invalid`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errors: Option<Vec<FieldError>>,
    /// The scope a `403 scope_missing` needs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// What an `idempotent_replay` created the first time, when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
}

/// One validation problem.
#[derive(Debug, Serialize, ToSchema)]
pub struct FieldError {
    /// The field (`target`, `groups`, `body`).
    pub field: String,
    /// Stable code (`invalid`, `unknown`, `reused`).
    pub code: String,
    /// What is wrong (English).
    pub message: String,
}

/// Role names as the API writes them.
pub(super) fn role(role: Role) -> String {
    role.as_str().to_owned()
}

/// Scope names as the API writes them.
pub(super) fn scope(scope: Scope) -> String {
    scope.as_str().to_owned()
}

/// A webhook, without its secret. Its URL is shown as its origin
/// (`scheme://host[:port]`): paths and queries of receiver URLs may hold
/// credentials.
#[derive(Debug, Serialize, ToSchema)]
pub struct Webhook {
    /// Id.
    pub id: String,
    /// Name.
    pub name: String,
    /// `scheme://host[:port]` of its URL.
    pub origin: String,
    /// Every event type, those added later included.
    pub all_events: bool,
    /// The event types it is sent (every subscribable one when
    /// `all_events`).
    pub events: Vec<String>,
    /// `identifiers` (ids only) or `full` (names too).
    pub content: String,
    /// Delivering now.
    pub enabled: bool,
    /// `manual`, `failing` or `gone` while paused.
    pub paused: Option<String>,
    /// Who created it.
    pub created_by: String,
    /// When.
    pub created_at: String,
    /// The last delivery its receiver accepted.
    pub last_success_at: Option<String>,
    /// Since when its deliveries fail.
    pub failing_since: Option<String>,
    /// Deliveries waiting to be sent or retried.
    pub queued: u32,
    /// Events dropped while it was paused for failures.
    pub dropped: u64,
    /// Deliveries accepted in the last 24 hours.
    pub succeeded_24h: u32,
    /// Attempts failed in the last 24 hours.
    pub failed_24h: u32,
}

impl From<WebhookView> for Webhook {
    fn from(view: WebhookView) -> Self {
        let events = match &view.events {
            EventSelection::All => EventType::ALL
                .into_iter()
                .filter(|kind| kind.subscribable())
                .map(|kind| kind.as_str().to_owned())
                .collect(),
            EventSelection::Only(kinds) => {
                kinds.iter().map(|kind| kind.as_str().to_owned()).collect()
            }
        };
        let origin = url::Url::parse(&view.url)
            .map_or_else(|_| String::new(), |url| url.origin().ascii_serialization());
        Self {
            id: id(view.id),
            name: view.name,
            origin,
            all_events: view.events == EventSelection::All,
            events,
            content: view.content.as_str().to_owned(),
            enabled: view.enabled,
            paused: view.paused.map(|pause| {
                match pause {
                    WebhookPause::Manual => "manual",
                    WebhookPause::Failing { .. } => "failing",
                    WebhookPause::Gone => "gone",
                }
                .to_owned()
            }),
            created_by: id(view.created_by),
            created_at: time(view.created_at),
            last_success_at: view.last_success_at.map(time),
            failing_since: view.failing_since.map(time),
            queued: view.queued,
            dropped: view.dropped,
            succeeded_24h: view.succeeded_24h,
            failed_24h: view.failed_24h,
        }
    }
}

/// One event's delivery to a webhook, as its last attempt left it. Never
/// the payload.
#[derive(Debug, Serialize, ToSchema)]
pub struct Delivery {
    /// The `webhook-id` header (`msg_...`), the same for every attempt.
    pub id: String,
    /// The event (`evt_...`).
    pub event: String,
    /// Its type (`invite.used`).
    #[serde(rename = "type")]
    pub kind: String,
    /// Attempts made, 0 to 8.
    pub attempt: u8,
    /// `pending`, `retrying`, `succeeded`, `failed` or `dropped`.
    pub state: String,
    /// When the next attempt is due.
    pub next_attempt_at: Option<String>,
    /// HTTP status of the last answer.
    pub status: Option<u16>,
    /// How long the last attempt took.
    pub duration_ms: Option<u32>,
    /// `timeout`, `connect`, `dns`, `tls`, `redirect`, `refused_address` or
    /// `body_too_large`.
    pub error: Option<String>,
    /// The first KiB of the last answer, as text.
    pub response_excerpt: String,
    /// When the event happened.
    pub created_at: String,
    /// When the last attempt ended.
    pub updated_at: Option<String>,
}

impl From<DeliveryView> for Delivery {
    fn from(view: DeliveryView) -> Self {
        Self {
            id: view.id,
            event: view.event,
            kind: view.event_type.as_str().to_owned(),
            attempt: view.attempt,
            state: view.state.as_str().to_owned(),
            next_attempt_at: view.next_attempt_at.map(time),
            status: view.status,
            duration_ms: view.duration_ms,
            error: view.error.map(|error| error.as_str().to_owned()),
            response_excerpt: view.response_excerpt,
            created_at: time(view.created_at),
            updated_at: view.updated_at.map(time),
        }
    }
}
