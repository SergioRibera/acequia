//! Integrations (design/integrations.md, page 10): API tokens that let
//! other systems call the HTTP admin API, and webhooks that tell them what
//! happens. Scopes, event types, lifetimes and delivery states are the
//! coordinator's own enums; the rest is shaped for the boards.

use acequia_i18n::t;
use std::fmt;

use acequia_core::control::admin::Role as CoreRole;
pub use acequia_core::control::admin::{
    DeliveryError, DeliveryState, EventSelection, EventType, Scope, TokenLifetime, TokenState,
    WebhookContent,
};

use super::{Ago, RequestId, Role, TokenId, WebhookId};

impl Role {
    /// The coordinator's name of the role.
    #[must_use]
    pub const fn core(self) -> CoreRole {
        match self {
            Self::Owner => CoreRole::Owner,
            Self::NetworkAdmin => CoreRole::NetworkAdmin,
            Self::PeopleAdmin => CoreRole::PeopleAdmin,
            Self::Auditor => CoreRole::Auditor,
        }
    }

    /// The role of the coordinator's name.
    #[must_use]
    pub const fn from_core(role: CoreRole) -> Self {
        match role {
            CoreRole::Owner => Self::Owner,
            CoreRole::NetworkAdmin => Self::NetworkAdmin,
            CoreRole::PeopleAdmin => Self::PeopleAdmin,
            CoreRole::Auditor => Self::Auditor,
        }
    }
}

/// What a scope allows, worded for the scope picker (K05).
#[must_use]
pub fn scope_sentence(scope: Scope) -> &'static str {
    match scope {
        Scope::InvitesRead => t!("backend-view-invitations-never-their-links"),
        Scope::InvitesCreate => t!("backend-create-invitations-and-get-link-once"),
        Scope::InvitesRevoke => t!("backend-revoke-invitations"),
        Scope::UsersRead => t!("backend-view-people-their-groups-and-devices"),
        Scope::UsersWrite => t!("backend-create-provisional-people-and-their-contact"),
        Scope::GroupsRead => t!("backend-view-groups-and-their-members"),
        Scope::GroupsWrite => t!("backend-change-group-members"),
        Scope::DevicesRead => t!("backend-view-devices-and-their-state"),
        Scope::DevicesApprove => t!("backend-approve-or-reject-devices"),
        Scope::DevicesRevoke => t!("backend-revoke-devices"),
        Scope::RulesRead => t!("backend-view-rules-and-history-and-check"),
        Scope::RulesWrite => t!("backend-propose-rule-changes"),
        Scope::DnsWrite => t!("backend-propose-dns-filter-changes"),
        Scope::AuditRead => t!("backend-view-integration-activity"),
        Scope::AnalyticsRead => t!("backend-view-analytics"),
        Scope::AnalyticsContent => t!("backend-view-analytics-content"),
        Scope::AnalyticsExport => t!("backend-export-analytics"),
    }
}

/// The lowest role whose ceiling holds `scope`, to say whose it is when
/// it is locked ("Es de Admin de red").
#[must_use]
pub fn scope_owner(scope: Scope) -> Option<Role> {
    [Role::PeopleAdmin, Role::NetworkAdmin, Role::Auditor]
        .into_iter()
        .find(|role| scope.within(role.core()))
}

/// The scopes a token of `role` may hold.
#[must_use]
pub fn role_scopes(role: Role) -> Vec<Scope> {
    Scope::of_role(role.core())
}

/// What an event means, worded for the event picker (W04).
#[must_use]
pub fn event_sentence(event: EventType) -> &'static str {
    match event {
        EventType::DevicePendingApproval => t!("backend-device-is-waiting-for-approval"),
        EventType::DeviceApproved => t!("backend-admin-approved-device"),
        EventType::DeviceRejected => t!("backend-admin-rejected-device"),
        EventType::DeviceRevoked => t!("backend-device-was-revoked-or-left-network"),
        EventType::InviteCreated => t!("backend-invitation-was-created"),
        EventType::InviteUsed => t!("backend-device-joined-with-invitation"),
        EventType::InviteRevoked => t!("backend-invitation-was-revoked"),
        EventType::UserCreated => t!("backend-person-or-provisional-account-was-created"),
        EventType::UserLinked => t!("backend-sign-in-linked-identity-to-account"),
        EventType::RequestCreated => t!("backend-change-is-waiting-for-approval"),
        EventType::RequestDecided => t!("backend-request-was-decided-withdrawn-or-expired"),
        EventType::PostureFailing => t!("backend-device-stops-meeting-requirement"),
        EventType::PostureOk => t!("backend-device-meets-its-requirements-again"),
        EventType::ExitDown => t!("backend-exit-node-went-down"),
        EventType::ExitUp => t!("backend-exit-node-is-back"),
        EventType::TokenExpiring => t!("backend-api-token-expires-in-7-days"),
        EventType::WebhookTest => t!("backend-test-sent-from-webhook"),
        EventType::UserSuspended => t!("backend-person-was-suspended"),
        EventType::UserReactivated => t!("backend-person-s-suspension-was-lifted"),
        EventType::ScimFailing => t!("backend-directory-stopped-syncing"),
        EventType::AnalyticsAlert => t!("backend-analytics-alert-fired"),
    }
}

/// Event types a webhook may subscribe to (the test is sent on demand).
#[must_use]
pub fn subscribable_events() -> Vec<EventType> {
    EventType::ALL
        .into_iter()
        .filter(|event| event.subscribable())
        .collect()
}

/// A secret shown once: an API token or a webhook signing secret. `Debug`
/// hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    #[must_use]
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// The text to copy.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

/// The prefix tokens are shown with before their secret exists.
pub const TOKEN_PREFIX: &str = "aqt_";
/// The prefix signing secrets are shown with once they were shown.
pub const WEBHOOK_SECRET_PREFIX: &str = "whsec_";

/// What the Integraciones row and hub show (G01, G02, G05, G06).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct IntegrationsSummary {
    /// Tokens the viewer can list that are active.
    pub tokens_active: u32,
    /// Of those, the ones the viewer created (people admins, G05).
    pub tokens_mine: u32,
    /// Tokens the viewer may claim now (approved, not claimed yet).
    pub tokens_to_claim: u32,
    /// Webhooks the viewer can list (none for people admins).
    pub webhooks: u32,
    /// Webhooks failing or paused for failures.
    pub webhooks_failing: Vec<String>,
    /// "Admin de personas crea tokens".
    pub people_admins_create_tokens: bool,
}

/// The last call made with a token.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TokenUse {
    pub ago: Ago,
    pub from: String,
}

/// An API token, without its secret (K02, K08).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Token {
    pub id: TokenId,
    pub name: String,
    pub role: Role,
    pub scopes: Vec<Scope>,
    /// Client networks it may be used from; empty for any.
    pub networks: Vec<String>,
    pub lifetime: TokenLifetime,
    pub created_by: String,
    /// The viewer asked for it: only they claim its secret.
    pub mine: bool,
    pub created: Ago,
    pub state: TokenState,
    /// Seconds until it expires (negative once past); `None` until it is
    /// claimed and for tokens that never expire.
    pub expires_in: Option<i64>,
    /// Seconds left to claim an approved token.
    pub claim_left: Option<i64>,
    pub approved_by: Option<String>,
    pub last_used: Option<TokenUse>,
    pub revoked_by: Option<String>,
    pub revoked: Option<Ago>,
    pub reason: String,
}

impl Token {
    /// Never expires once claimed (K18, K19).
    #[must_use]
    pub fn never_expires(&self) -> bool {
        self.lifetime == TokenLifetime::Never
    }
}

/// A token waiting for another owner's approval: a change request.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PendingToken {
    pub request: RequestId,
    pub name: String,
    pub role: Role,
    pub scopes: usize,
    pub author: String,
    /// The viewer asked for it (K12); otherwise they may decide it (K13).
    pub mine: bool,
}

/// K02: tokens by state and the ones waiting for approval.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Tokens {
    pub tokens: Vec<Token>,
    pub pending: Vec<PendingToken>,
}

/// One call made with a token (K08, K11).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TokenCall {
    /// The call's `x-request-id`.
    pub request: String,
    /// When, in Unix seconds: where the next page starts.
    pub time: i64,
    pub at: Ago,
    pub method: String,
    pub route: String,
    pub status: u16,
    pub error: Option<String>,
    pub from: String,
}

/// A role the viewer may delegate, with the scopes it allows (K04, K05).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DelegableRole {
    pub role: Role,
    pub scopes: Vec<Scope>,
}

/// A token to create (K03).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewToken {
    pub name: String,
    pub role: Role,
    pub scopes: Vec<Scope>,
    /// CIDRs; empty for any network.
    pub networks: Vec<String>,
    pub lifetime: TokenLifetime,
    /// Required with [`TokenLifetime::Never`] (K16, K17).
    pub acknowledge_no_expiry: bool,
}

/// What creating a token or a webhook did.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Created<T> {
    /// Applied: its secret, shown once.
    Shown { item: Box<T>, secret: Secret },
    /// Waiting for another owner's approval.
    Requested { request: RequestId },
}

/// Why a webhook is not delivering.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Paused {
    /// Switched off by an owner; events are not queued.
    Manual,
    /// Paused after 3 days of failures; events keep queuing (W11).
    Failing,
    /// The receiver answered 410; events are not queued.
    Gone,
}

/// A webhook, without its secret (W02, W06).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Webhook {
    pub id: WebhookId,
    pub name: String,
    pub url: String,
    pub events: EventSelection,
    pub content: WebhookContent,
    pub paused: Option<Paused>,
    pub secret_age: Ago,
    /// Seconds left for its author to see the secret of a webhook made
    /// through an approved request.
    pub secret_claim_left: Option<i64>,
    pub created_by: String,
    pub mine: bool,
    pub last_success: Option<Ago>,
    /// Since when it fails without a success in between.
    pub failing_since: Option<Ago>,
    pub queued: u32,
    pub dropped: u64,
    pub succeeded_24h: u32,
    pub failed_24h: u32,
}

impl Webhook {
    /// The host deliveries go to, as lists show it.
    #[must_use]
    pub fn host(&self) -> String {
        let rest = self
            .url
            .split_once("://")
            .map_or(self.url.as_str(), |(_, rest)| rest);
        rest.split(['/', '?']).next().unwrap_or(rest).to_owned()
    }
}

/// A webhook to create or the fields of one to change (W03).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewWebhook {
    pub name: String,
    pub url: String,
    pub events: EventSelection,
    pub content: WebhookContent,
    pub enabled: bool,
}

/// One event's delivery to a webhook (W07, W08).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Delivery {
    pub id: String,
    pub event: String,
    pub event_type: EventType,
    pub attempt: u8,
    pub state: DeliveryState,
    /// Seconds until the next attempt.
    pub next_in: Option<i64>,
    pub status: Option<u16>,
    pub duration_ms: Option<u32>,
    pub error: Option<DeliveryError>,
    pub excerpt: String,
    /// When, in Unix seconds: where the next page starts.
    pub time: i64,
    pub at: Ago,
}

/// Why an attempt got no answer, worded for W08 and W10.
#[must_use]
pub fn delivery_error_text(error: DeliveryError) -> &'static str {
    match error {
        DeliveryError::Timeout => t!("backend-didn-t-answer-in-10-seconds"),
        DeliveryError::Connect => t!("backend-couldn-t-connect"),
        DeliveryError::Dns => t!("backend-name-doesn-t-resolve"),
        DeliveryError::Tls => t!("backend-certificate-or-tls-failed"),
        DeliveryError::Redirect => t!("backend-it-answered-with-redirect-which-isn"),
        DeliveryError::RefusedAddress => t!("backend-address-isn-t-allowed"),
        DeliveryError::BodyTooLarge => t!("backend-event-is-over-256-kib"),
    }
}

/// Words for a delivery state (W07 chips).
#[must_use]
pub fn delivery_state_text(state: DeliveryState) -> &'static str {
    match state {
        DeliveryState::Pending => t!("backend-pending"),
        DeliveryState::Retrying => t!("backend-retrying"),
        DeliveryState::Succeeded => t!("backend-delivered"),
        DeliveryState::Failed => t!("backend-failed"),
        DeliveryState::Dropped => t!("backend-dropped"),
    }
}

/// "en 5 min", "en 2 h", "en 3 días": how long until something.
#[must_use]
pub fn within(seconds: i64) -> String {
    let s = seconds.max(0);
    match s {
        0..=59 => t!("backend-in-less-than-1-min").to_owned(),
        60..=3_599 => t!("backend-in-min", value = s / 60),
        3_600..=86_399 => t!("backend-in-h", value = s / 3_600),
        86_400..=172_799 => t!("backend-in-1-day").to_owned(),
        _ => t!("backend-in-days", value = s / 86_400),
    }
}
