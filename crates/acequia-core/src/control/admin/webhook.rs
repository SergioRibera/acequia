//! Webhooks: signed HTTP deliveries of what happens in the organization to
//! systems outside it, managed by owners and read by network admins and
//! auditors.
//!
//! A webhook subscribes to [`EventType`]s and chooses what its payloads
//! carry ([`WebhookContent`]): identifiers only (the default) or names too.
//! Payloads never carry addresses, endpoints, secrets or invite links.
//! Deliveries follow Standard Webhooks (`webhook-id`, `webhook-timestamp`,
//! `webhook-signature`), signed with a [`WebhookSecret`] shown once.

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{ChangeRequestId, UserId, WebhookId};

/// Webhooks per organization.
pub const WEBHOOKS_MAX: usize = 20;
/// Characters of a webhook name.
pub const WEBHOOK_NAME_MAX: usize = 64;
/// Bytes of a webhook URL.
pub const WEBHOOK_URL_MAX: usize = 2_048;
/// Event types one webhook names at most.
pub const WEBHOOK_EVENTS_MAX: usize = 32;
/// Prefix of a signing secret's text.
pub const WEBHOOK_SECRET_PREFIX: &str = "whsec_";

/// What a webhook can be told about.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum EventType {
    /// `device.pending_approval`: a device waits for an admin's decision.
    DevicePendingApproval,
    /// `device.approved`: an admin let a waiting device join.
    DeviceApproved,
    /// `device.rejected`: an admin turned a waiting device away.
    DeviceRejected,
    /// `device.revoked`: a device was revoked or left.
    DeviceRevoked,
    /// `invite.created`: an invitation was made.
    InviteCreated,
    /// `invite.used`: a device registered with an invitation.
    InviteUsed,
    /// `invite.revoked`: an invitation was revoked.
    InviteRevoked,
    /// `user.created`: a person or placeholder account was created.
    UserCreated,
    /// `user.linked`: a sign-in linked an identity to an account.
    UserLinked,
    /// `request.created`: a change waits for approval.
    RequestCreated,
    /// `request.decided`: a request was approved, rejected, withdrawn or
    /// expired.
    RequestDecided,
    /// `posture.failing`: a device fails checks a rule requires.
    PostureFailing,
    /// `posture.ok`: it meets them again.
    PostureOk,
    /// `exit.down`: an approved exit node lost its session.
    ExitDown,
    /// `exit.up`: it is back.
    ExitUp,
    /// `token.expiring`: an API token expires in 7 days.
    TokenExpiring,
    /// `webhook.test`: sent only by a test of the webhook.
    WebhookTest,
    /// `analytics.alert`: an analytics alert crossed its threshold.
    AnalyticsAlert,
    /// `user.suspended`: a person was suspended.
    UserSuspended,
    /// `user.reactivated`: their suspension was lifted.
    UserReactivated,
    /// `scim.failing`: calls of the organization's directory stopped
    /// working.
    ScimFailing,
}

impl EventType {
    /// Every event type.
    pub const ALL: [Self; 21] = [
        Self::DevicePendingApproval,
        Self::DeviceApproved,
        Self::DeviceRejected,
        Self::DeviceRevoked,
        Self::InviteCreated,
        Self::InviteUsed,
        Self::InviteRevoked,
        Self::UserCreated,
        Self::UserLinked,
        Self::RequestCreated,
        Self::RequestDecided,
        Self::PostureFailing,
        Self::PostureOk,
        Self::ExitDown,
        Self::ExitUp,
        Self::TokenExpiring,
        Self::WebhookTest,
        Self::AnalyticsAlert,
        Self::UserSuspended,
        Self::UserReactivated,
        Self::ScimFailing,
    ];

    /// The dotted name (`invite.used`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DevicePendingApproval => "device.pending_approval",
            Self::DeviceApproved => "device.approved",
            Self::DeviceRejected => "device.rejected",
            Self::DeviceRevoked => "device.revoked",
            Self::InviteCreated => "invite.created",
            Self::InviteUsed => "invite.used",
            Self::InviteRevoked => "invite.revoked",
            Self::UserCreated => "user.created",
            Self::UserLinked => "user.linked",
            Self::RequestCreated => "request.created",
            Self::RequestDecided => "request.decided",
            Self::PostureFailing => "posture.failing",
            Self::PostureOk => "posture.ok",
            Self::ExitDown => "exit.down",
            Self::ExitUp => "exit.up",
            Self::TokenExpiring => "token.expiring",
            Self::WebhookTest => "webhook.test",
            Self::AnalyticsAlert => "analytics.alert",
            Self::UserSuspended => "user.suspended",
            Self::UserReactivated => "user.reactivated",
            Self::ScimFailing => "scim.failing",
        }
    }

    /// One sentence for the event picker.
    #[must_use]
    pub const fn sentence(self) -> &'static str {
        match self {
            Self::DevicePendingApproval => "A device waits for an admin's approval.",
            Self::DeviceApproved => "An admin approved a waiting device.",
            Self::DeviceRejected => "An admin rejected a waiting device.",
            Self::DeviceRevoked => "A device was revoked or left the network.",
            Self::InviteCreated => "An invitation was created.",
            Self::InviteUsed => "A device registered with an invitation.",
            Self::InviteRevoked => "An invitation was revoked.",
            Self::UserCreated => "A person or placeholder account was created.",
            Self::UserLinked => "A sign-in linked an identity to an account.",
            Self::RequestCreated => "A change waits for approval.",
            Self::RequestDecided => "A change request was decided, withdrawn or expired.",
            Self::PostureFailing => "A device fails checks a rule requires.",
            Self::PostureOk => "A device meets its required checks again.",
            Self::ExitDown => "An exit node went down.",
            Self::ExitUp => "An exit node is back.",
            Self::TokenExpiring => "An API token expires in 7 days.",
            Self::WebhookTest => "A test sent from the webhook's screen.",
            Self::AnalyticsAlert => "An analytics alert crossed its threshold.",
            Self::UserSuspended => "A person was suspended.",
            Self::UserReactivated => "A person's suspension was lifted.",
            Self::ScimFailing => "Directory provisioning stopped working.",
        }
    }

    /// Whether a webhook may subscribe to it: every type but
    /// [`EventType::WebhookTest`], which only a test sends.
    #[must_use]
    pub const fn subscribable(self) -> bool {
        !matches!(self, Self::WebhookTest)
    }
}

impl std::str::FromStr for EventType {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.as_str() == text)
            .ok_or_else(|| format!("unknown event type `{text}`"))
    }
}

impl fmt::Display for EventType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which events a webhook is sent.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum EventSelection {
    /// Every subscribable type, those added later included.
    All,
    /// These types: 1 to [`WEBHOOK_EVENTS_MAX`] subscribable ones.
    Only(BTreeSet<EventType>),
}

impl EventSelection {
    /// Whether events of `kind` are sent.
    #[must_use]
    pub fn includes(&self, kind: EventType) -> bool {
        kind.subscribable()
            && match self {
                Self::All => true,
                Self::Only(kinds) => kinds.contains(&kind),
            }
    }

    /// How many types it names (every subscribable one for
    /// [`EventSelection::All`]).
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::All => EventType::ALL
                .iter()
                .filter(|kind| kind.subscribable())
                .count(),
            Self::Only(kinds) => kinds.len(),
        }
    }

    /// Whether it names no type.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// What a webhook's payloads carry.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WebhookContent {
    /// The event type, its time and ids (device, user, request, invite,
    /// token, group), enumerated values and counts: no names, emails,
    /// summaries, regions or references. The receiver reads details with
    /// an API token.
    #[default]
    Identifiers,
    /// Names, summaries and references too.
    Full,
}

impl WebhookContent {
    /// Stable lowercase name (`identifiers`, `full`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Identifiers => "identifiers",
            Self::Full => "full",
        }
    }
}

/// Why a webhook is not delivering.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WebhookPause {
    /// Switched off by an owner; events are not queued.
    Manual,
    /// No success for 3 days and at least 20 failed events: events keep
    /// queuing until an owner resumes it ([`super::AdminCall::WebhookResume`]).
    Failing {
        /// When the failures began (Unix seconds).
        since: i64,
    },
    /// The receiver answered `410 Gone`; events are not queued.
    Gone,
}

/// A webhook to create.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WebhookSpec {
    /// 1 to [`WEBHOOK_NAME_MAX`] characters of `[a-z0-9-]`, unique among
    /// the organization's webhooks.
    pub name: String,
    /// Absolute `https://` URL of a public host, or `http(s)://` of a
    /// device of the organization's mesh; at most [`WEBHOOK_URL_MAX`]
    /// bytes, without user info or fragment, used by no other webhook.
    pub url: String,
    /// The events it is sent.
    pub events: EventSelection,
    /// What its payloads carry.
    pub content: WebhookContent,
    /// Delivering from the start; a webhook created off waits switched off
    /// ([`WebhookPause::Manual`]).
    pub enabled: bool,
}

/// What [`super::Change::WebhookUpdate`] changes; `None` keeps a field.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WebhookChanges {
    /// A new name.
    pub name: Option<String>,
    /// A new URL.
    pub url: Option<String>,
    /// New events.
    pub events: Option<EventSelection>,
    /// New content.
    pub content: Option<WebhookContent>,
}

impl WebhookChanges {
    /// Whether it changes nothing.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.name.is_none() && self.url.is_none() && self.events.is_none() && self.content.is_none()
    }
}

/// A webhook, without its secret.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookView {
    /// Id.
    pub id: WebhookId,
    /// Name.
    pub name: String,
    /// Where deliveries go.
    pub url: String,
    /// The events it is sent.
    pub events: EventSelection,
    /// What its payloads carry.
    pub content: WebhookContent,
    /// Delivering now: not paused.
    pub enabled: bool,
    /// Why it is not delivering.
    pub paused: Option<WebhookPause>,
    /// When its current secret was made (Unix seconds).
    pub secret_created_at: i64,
    /// Until when deliveries also carry the signature of the secret a
    /// rotation replaced.
    pub previous_secret_until: Option<i64>,
    /// Until when its author may see the secret of a webhook created
    /// through an approved request ([`super::AdminCall::WebhookClaimSecret`]).
    pub secret_claimable_until: Option<i64>,
    /// Who created it.
    pub created_by: UserId,
    /// When (Unix seconds).
    pub created_at: i64,
    /// The request it was approved through.
    pub request: Option<ChangeRequestId>,
    /// Who approved it.
    pub approved_by: Option<UserId>,
    /// The last delivery a receiver accepted.
    pub last_success_at: Option<i64>,
    /// Since when deliveries fail without a success in between.
    pub failing_since: Option<i64>,
    /// Deliveries waiting to be sent or retried.
    pub queued: u32,
    /// Events dropped while it was paused for failures (over 10 000
    /// queued or older than 3 days).
    pub dropped: u64,
    /// Deliveries accepted in the last 24 hours.
    pub succeeded_24h: u32,
    /// Attempts that failed in the last 24 hours.
    pub failed_24h: u32,
}

/// Where a delivery stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeliveryState {
    /// Not attempted yet.
    Pending,
    /// Failed at least once; another attempt is due.
    Retrying,
    /// Accepted by the receiver.
    Succeeded,
    /// Every attempt failed, or the payload could not be sent.
    Failed,
    /// Dropped while the webhook was paused for failures.
    Dropped,
}

impl DeliveryState {
    /// Stable lowercase name (`pending`, `retrying`, ...).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Retrying => "retrying",
            Self::Succeeded => "succeeded",
            Self::Failed => "failed",
            Self::Dropped => "dropped",
        }
    }
}

/// Why an attempt did not reach the receiver or got no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DeliveryError {
    /// No answer within 10 seconds.
    Timeout,
    /// The connection failed.
    Connect,
    /// The name did not resolve.
    Dns,
    /// The TLS handshake or certificate failed.
    Tls,
    /// The receiver answered with a redirect, which is never followed.
    Redirect,
    /// The URL resolves to an address webhooks may not reach.
    RefusedAddress,
    /// The payload is over 256 KiB.
    BodyTooLarge,
}

impl DeliveryError {
    /// Stable lowercase name (`timeout`, `refused_address`, ...).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Timeout => "timeout",
            Self::Connect => "connect",
            Self::Dns => "dns",
            Self::Tls => "tls",
            Self::Redirect => "redirect",
            Self::RefusedAddress => "refused_address",
            Self::BodyTooLarge => "body_too_large",
        }
    }
}

/// One event's delivery to one webhook, as its last attempt left it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeliveryView {
    /// The `webhook-id` header: `msg_` and 26 base32 digits, the same for
    /// every attempt.
    pub id: String,
    /// The webhook.
    pub webhook: WebhookId,
    /// The event (`evt_` and 26 base32 digits).
    pub event: String,
    /// Its type.
    pub event_type: EventType,
    /// Attempts made, 0 to 8.
    pub attempt: u8,
    /// Where it stands.
    pub state: DeliveryState,
    /// When the next attempt is due.
    pub next_attempt_at: Option<i64>,
    /// The HTTP status of the last answer.
    pub status: Option<u16>,
    /// How long the last attempt took.
    pub duration_ms: Option<u32>,
    /// Why the last attempt got no answer.
    pub error: Option<DeliveryError>,
    /// The first KiB of the last answer's body, as text without control
    /// characters.
    pub response_excerpt: String,
    /// When the event happened (Unix seconds).
    pub created_at: i64,
    /// When the last attempt ended.
    pub updated_at: Option<i64>,
}

/// A webhook's signing secret: `whsec_` and the base64 of 32 random
/// bytes. Shown once; `Debug` hides it and the text is wiped on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebhookSecret(String);

impl WebhookSecret {
    /// Wraps the text form; the coordinator makes them.
    #[must_use]
    pub const fn new(text: String) -> Self {
        Self(text)
    }

    /// The text form.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for WebhookSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for WebhookSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WebhookSecret(<redacted>)")
    }
}

/// What [`super::AdminCall::WebhookCreate`] did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebhookCreated {
    /// Applied: the webhook and its secret, shown once.
    Active {
        /// The webhook.
        webhook: Box<WebhookView>,
        /// The secret.
        secret: WebhookSecret,
    },
    /// Waiting for another owner's approval; once approved its author sees
    /// the secret once ([`super::AdminCall::WebhookClaimSecret`]).
    Requested {
        /// The request.
        id: ChangeRequestId,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_types_round_trip_and_tests_are_never_subscribed() {
        for kind in EventType::ALL {
            assert_eq!(kind.as_str().parse::<EventType>().unwrap(), kind);
            assert_eq!(EventSelection::All.includes(kind), kind.subscribable());
        }
        assert_eq!(EventSelection::All.len(), 20);
        let only = EventSelection::Only(BTreeSet::from([EventType::InviteUsed]));
        assert!(only.includes(EventType::InviteUsed));
        assert!(!only.includes(EventType::DeviceRevoked));
    }

    #[test]
    fn secrets_stay_out_of_debug() {
        let secret = WebhookSecret::new("whsec_c2VjcmV0".to_owned());
        assert!(!format!("{secret:?}").contains("c2VjcmV0"));
    }
}
