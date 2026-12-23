//! What the coordinator holds, as JSON documents people and programs read:
//! the organization's directory, or everything about one person.
//!
//! Neither holds a secret: no invite or token verifier, webhook secret, key
//! or webhook path. Within a format version keys are only added
//! (docs/ops/operations.md).

mod directory;
mod person;

use acequia_core::control::admin::{EventSelection, ExitState, ShareDirection};
use acequia_core::{BlocklistFormat, Id, IdKind};
use serde::Serialize;

pub use self::directory::DirectoryExport;
pub use self::person::PersonExport;
use crate::analytics::query::hex;
use crate::model::{Device, Invite, InviteApproval, InviteTarget, Timestamp, User, UserKind};
use crate::service::{ScimGroup, ScimTarget, ScimUser};
use crate::store::{ExitRow, Origin, PauseKind, TokenRow, WebhookRow};

/// `format` of [`DirectoryExport`].
pub const DIRECTORY_FORMAT: &str = "acequia-directory";
/// `format` of [`PersonExport`].
pub const PERSON_FORMAT: &str = "acequia-person";
/// `version` of both: moves when a key changes meaning or goes.
pub const EXPORT_VERSION: u32 = 1;

/// The 32 hexadecimal digits of the local id, as the HTTP API writes them.
fn id<K: IdKind>(id: Id<K>) -> String {
    id.local().to_string()
}

fn ids<K: IdKind>(ids: impl IntoIterator<Item = Id<K>>) -> Vec<String> {
    ids.into_iter().map(id).collect()
}

fn time(at: Timestamp) -> String {
    at.to_string()
}

const fn exit_state(state: ExitState) -> &'static str {
    match state {
        ExitState::Pending => "pending",
        ExitState::Approved => "approved",
        ExitState::Rejected => "rejected",
    }
}

const fn direction(direction: ShareDirection) -> &'static str {
    match direction {
        ShareDirection::Offered => "offered",
        ShareDirection::Received => "received",
    }
}

const fn list_format(format: BlocklistFormat) -> &'static str {
    match format {
        BlocklistFormat::Hosts => "hosts",
        BlocklistFormat::Domains => "domains",
        BlocklistFormat::Adblock => "adblock",
    }
}

/// An account at a sign-in provider.
#[derive(Debug, Serialize)]
struct Identity {
    provider: String,
    subject: String,
}

/// A person.
#[derive(Debug, Serialize)]
struct Person {
    id: String,
    name: String,
    /// Nobody signed in as them yet.
    placeholder: bool,
    identity: Option<Identity>,
    contact_email: Option<String>,
    roles: Vec<&'static str>,
    groups: Vec<String>,
    created_at: String,
    created_by_token: Option<String>,
    suspended_at: Option<String>,
    /// The organization's directory suspended them, not an administrator.
    suspended_by_directory: bool,
}

impl Person {
    fn new(user: &User, roles: Vec<&'static str>, origin: Option<&Origin>) -> Self {
        let (placeholder, identity) = match &user.kind {
            UserKind::Placeholder => (true, None),
            UserKind::Member { identity } => (
                false,
                identity.as_ref().map(|identity| Identity {
                    provider: identity.provider.clone(),
                    subject: identity.subject.clone(),
                }),
            ),
        };
        Self {
            id: id(user.id),
            name: user.name.to_string(),
            placeholder,
            identity,
            contact_email: origin.and_then(|origin| origin.note.clone()),
            roles,
            groups: ids(user.groups.iter().copied()),
            created_at: time(user.created_at),
            created_by_token: origin
                .and_then(|origin| origin.token.as_ref())
                .map(|(token, _)| id(*token)),
            suspended_at: user.suspended.map(|held| time(held.since)),
            suspended_by_directory: user.suspended.is_some_and(|held| held.by_directory),
        }
    }
}

/// What the identity provider said about a person.
#[derive(Debug, Serialize)]
struct ProvisionedPerson {
    id: String,
    /// The account it is; `null` while nobody said whether it is
    /// `candidate`.
    account: Option<String>,
    candidate: Option<String>,
    external_id: Option<String>,
    user_name: String,
    display_name: Option<String>,
    given_name: Option<String>,
    family_name: Option<String>,
    email: Option<String>,
    active: bool,
    created_at: String,
    updated_at: String,
    deleted_at: Option<String>,
}

impl From<ScimUser> for ProvisionedPerson {
    fn from(user: ScimUser) -> Self {
        let person = user.person;
        Self {
            id: user.id.to_string(),
            account: user.account.map(id),
            candidate: user.candidate.map(id),
            external_id: person.external_id,
            user_name: person.user_name,
            display_name: person.display_name,
            given_name: person.given_name,
            family_name: person.family_name,
            email: person.email,
            active: person.active,
            created_at: time(user.created_at),
            updated_at: time(user.updated_at),
            deleted_at: user.deleted_at.map(time),
        }
    }
}

/// A group of the identity provider and the group it is mapped to.
#[derive(Debug, Serialize)]
struct ProvisionedGroup {
    id: String,
    external_id: Option<String>,
    display_name: String,
    group: Option<String>,
    ignored: bool,
    members: Vec<String>,
}

impl From<ScimGroup> for ProvisionedGroup {
    fn from(group: ScimGroup) -> Self {
        Self {
            id: group.id.to_string(),
            external_id: group.external_id,
            display_name: group.display_name,
            group: match group.target {
                ScimTarget::Group(target) => Some(id(target)),
                ScimTarget::Unassigned | ScimTarget::Ignored => None,
            },
            ignored: group.target == ScimTarget::Ignored,
            members: group.members.iter().map(ToString::to_string).collect(),
        }
    }
}

/// An exit node's advertisement.
#[derive(Debug, Serialize)]
struct Exit {
    region: String,
    state: &'static str,
    advertised_at: String,
    approved_by: Option<String>,
    approved_at: Option<String>,
}

/// A device, revoked ones included.
#[derive(Debug, Serialize)]
struct DeviceEntry {
    id: String,
    name: String,
    owner: String,
    address: String,
    public_key: String,
    groups: Vec<String>,
    created_at: String,
    revoked_at: Option<String>,
    pending: bool,
    expired: bool,
    invite: Option<String>,
    exit_node: Option<Exit>,
}

impl DeviceEntry {
    fn new(device: &Device, exits: &[ExitRow]) -> Self {
        Self {
            id: id(device.id),
            name: device.name.to_string(),
            owner: id(device.owner),
            address: acequia_core::OrgPrefix::device_address(device.id).to_string(),
            public_key: hex(device.public_key.as_bytes()),
            groups: ids(device.groups.iter().copied()),
            created_at: time(device.created_at),
            revoked_at: device.revoked_at.map(time),
            pending: device.pending,
            expired: device.expired,
            invite: device.invite.map(id),
            exit_node: exits
                .iter()
                .find(|exit| exit.device == device.id)
                .map(|exit| Exit {
                    region: exit.region.clone(),
                    state: exit_state(exit.state),
                    advertised_at: time(exit.advertised_at),
                    approved_by: exit.approved_by.map(id),
                    approved_at: exit.approved_at.map(time),
                }),
        }
    }
}

/// An invitation, without its code: only its verifier is stored.
#[derive(Debug, Serialize)]
struct InviteEntry {
    id: String,
    /// Whom its devices belong to; `null` for a new guest per use.
    user: Option<String>,
    groups: Vec<String>,
    requires_approval: bool,
    max_uses: Option<u32>,
    uses: u32,
    created_at: String,
    expires_at: String,
    revoked_at: Option<String>,
    created_by_token: Option<String>,
    external_ref: Option<String>,
}

impl InviteEntry {
    fn new(invite: &Invite, origin: Option<&Origin>) -> Self {
        Self {
            id: id(invite.id),
            user: match invite.target {
                InviteTarget::User(user) => Some(id(user)),
                InviteTarget::RandomPlaceholder => None,
            },
            groups: ids(invite.groups.iter().copied()),
            requires_approval: match invite.approval {
                InviteApproval::Required | InviteApproval::OtherApprover => true,
                InviteApproval::None => false,
            },
            max_uses: invite.max_uses,
            uses: invite.uses,
            created_at: time(invite.created_at),
            expires_at: time(invite.expires_at),
            revoked_at: invite.revoked_at.map(time),
            created_by_token: origin
                .and_then(|origin| origin.token.as_ref())
                .map(|(token, _)| id(*token)),
            external_ref: origin.and_then(|origin| origin.note.clone()),
        }
    }
}

/// An API token, without its value: only its verifier is stored.
#[derive(Debug, Serialize)]
struct TokenEntry {
    id: String,
    name: String,
    role: &'static str,
    scopes: Vec<String>,
    ip_allow: Vec<String>,
    created_by: String,
    created_at: String,
    claimed_at: Option<String>,
    expires_at: Option<String>,
    revoked_at: Option<String>,
    revoked_by: Option<String>,
    reason: String,
    last_used_at: Option<String>,
    last_used_from: Option<String>,
}

impl TokenEntry {
    fn new(token: &TokenRow) -> Self {
        Self {
            id: id(token.id),
            name: token.name.clone(),
            role: token.role.as_str(),
            scopes: token.scopes.iter().map(ToString::to_string).collect(),
            ip_allow: token.ip_allow.iter().map(ToString::to_string).collect(),
            created_by: id(token.created_by),
            created_at: time(token.created_at),
            claimed_at: token.claimed_at.map(time),
            expires_at: token.expires_at.map(time),
            revoked_at: token.revoked_at.map(time),
            revoked_by: token.revoked_by.map(id),
            reason: token.reason.clone(),
            last_used_at: token.last_used_at.map(time),
            last_used_from: token.last_used_from.map(|address| address.to_string()),
        }
    }
}

/// A webhook, without its secret. Receivers put credentials in paths, so
/// of its URL only `scheme://host[:port]`.
#[derive(Debug, Serialize)]
struct WebhookEntry {
    id: String,
    name: String,
    origin: String,
    all_events: bool,
    events: Vec<&'static str>,
    content: &'static str,
    paused: Option<&'static str>,
    created_by: String,
    created_at: String,
}

impl WebhookEntry {
    fn new(webhook: &WebhookRow) -> Self {
        let (all_events, events) = match &webhook.events {
            EventSelection::All => (true, Vec::new()),
            EventSelection::Only(kinds) => {
                (false, kinds.iter().map(|kind| kind.as_str()).collect())
            }
        };
        Self {
            id: id(webhook.id),
            name: webhook.name.clone(),
            origin: super::erase::origin_of(&webhook.url),
            all_events,
            events,
            content: webhook.content.as_str(),
            paused: webhook.paused.map(PauseKind::as_str),
            created_by: id(webhook.created_by),
            created_at: time(webhook.created_at),
        }
    }
}
