//! Errors of the coordinator's operations.

use acequia_core::control::{ControlError, InviteRejection, LoginRejection};
use acequia_core::{DeviceId, DeviceName, GroupId, InviteId, NetmapVersion, OrgDomain, UserId};
use acequia_policy::{CompileError, PolicyError};

use crate::keys::KeyError;
use crate::model::{GroupName, UserName};
use crate::store::StoreError;

/// Why a coordinator operation failed.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The database failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The organization key file failed.
    #[error(transparent)]
    Key(#[from] KeyError),
    /// The operating system could not provide randomness.
    #[error("no randomness available")]
    Randomness(#[source] getrandom::Error),
    /// `init` has not run on this database.
    #[error("no organization in the database; run `acequia-coordinator init` first")]
    NotInitialized,
    /// `init` already ran on this database.
    #[error("the database already holds organization {domain}")]
    AlreadyInitialized {
        /// Its domain.
        domain: OrgDomain,
    },
    /// The key file holds another organization's key.
    #[error("the key file does not belong to organization {domain}")]
    ForeignKey {
        /// Domain of the organization in the database.
        domain: OrgDomain,
    },
    /// The configured domain differs from the stored one.
    #[error("configured domain {configured} does not match the organization's {stored}")]
    DomainMismatch {
        /// From the configuration.
        configured: OrgDomain,
        /// From the database.
        stored: OrgDomain,
    },
    /// No user matches.
    #[error("no user `{0}`")]
    UnknownUser(String),
    /// No group matches.
    #[error("no group `{0}`")]
    UnknownGroup(String),
    /// No device matches.
    #[error("no device `{0}`")]
    UnknownDevice(String),
    /// No invite has this id.
    #[error("no invite {0}")]
    UnknownInvite(InviteId),
    /// Another user has the name.
    #[error("user name `{0}` is taken")]
    UserNameTaken(UserName),
    /// Another user is bound to the provider account.
    #[error("{provider} account {subject} belongs to another user")]
    IdentityTaken {
        /// Provider name.
        provider: String,
        /// Account subject.
        subject: String,
    },
    /// Another group has the name.
    #[error("group name `{0}` is taken")]
    GroupNameTaken(GroupName),
    /// Another live device has the name.
    #[error("device name `{0}` is taken")]
    DeviceNameTaken(DeviceName),
    /// Another live device uses the public key.
    #[error("the device public key is already registered")]
    DeviceKeyTaken,
    /// The device was revoked.
    #[error("device {0} is revoked")]
    DeviceRevoked(DeviceId),
    /// The invite cannot be redeemed.
    #[error("invite rejected: {0:?}")]
    InviteRejected(InviteRejection),
    /// The invite has already been revoked.
    #[error("invite {0} is already revoked")]
    InviteAlreadyRevoked(InviteId),
    /// The operation needs a placeholder user.
    #[error("user {0} is not a placeholder")]
    NotPlaceholder(UserId),
    /// A placeholder cannot absorb another placeholder.
    #[error("user {0} is a placeholder; merge into a member")]
    PlaceholderTarget(UserId),
    /// The person holds roles; only an owner may act on their account and
    /// devices.
    #[error("user {0} holds roles; only an owner may change them")]
    RoleHolder(UserId),
    /// The person holds roles; they are taken away (a role change, approved
    /// like any other) before the account is deleted.
    #[error("user {0} holds roles; take them away first")]
    HoldsRoles(UserId),
    /// The group holds a person with roles, directly, through a device or
    /// through a nested group; only an owner may rename or delete it.
    #[error("group {0} holds a role holder; only an owner may change it")]
    GroupHoldsRoleHolder(GroupId),
    /// Rules name the group or user being deleted: deleting it would change
    /// who they match without a reviewed rule change. The rules are edited
    /// first.
    #[error("named by rules: {}", rules.join(", "))]
    NamedByRules {
        /// Names of the rules (ids for rules without one).
        rules: Vec<String>,
    },
    /// A bulk revocation without a criterion would be every device.
    #[error("choose which devices: no criterion was given")]
    EmptySelection,
    /// The change would leave the organization without an owner.
    #[error("the organization needs at least one owner")]
    LastOwner,
    /// Configuration in use names the person being erased.
    #[error(
        "still named by {}",
        mentions.iter().map(ToString::to_string).collect::<Vec<_>>().join(", ")
    )]
    InUse {
        /// What names them.
        mentions: Vec<crate::Mention>,
    },
    /// The user still owns live devices.
    #[error("user {user} owns {count} live device(s); revoke or move them first")]
    UserOwnsDevices {
        /// The user.
        user: UserId,
        /// How many.
        count: u32,
    },
    /// Nesting would make a group its own ancestor.
    #[error("nesting {child} in {parent} would create a cycle")]
    GroupCycle {
        /// Group to nest.
        child: GroupId,
        /// Intended parent.
        parent: GroupId,
    },
    /// The policy text was rejected.
    #[error("invalid policy")]
    InvalidPolicy(#[source] PolicyError),
    /// The policy could not be evaluated over the directory.
    #[error("cannot evaluate the policy")]
    Compile(#[source] CompileError),
    /// A netmap acknowledgement names a version the device was never sent.
    #[error("device {device} acknowledged unknown netmap version {}", version.0)]
    UnknownNetmapVersion {
        /// The device.
        device: DeviceId,
        /// The version it acknowledged.
        version: NetmapVersion,
    },
    /// A blocklist was given without a valid URL or hash.
    #[error("invalid blocklist: {0}")]
    InvalidBlocklist(&'static str),
    /// A posture report breaks the protocol's bounds.
    #[error("invalid posture report: {0}")]
    InvalidPosture(&'static str),
    /// The device is not waiting for approval (approved, rejected or
    /// revoked already).
    #[error("device {0} is not waiting for approval")]
    NotPending(DeviceId),
    /// The device waits for approval: it has no netmap.
    #[error("device {0} waits for approval")]
    AwaitingApproval(DeviceId),
    /// The device's person has to prove it is theirs: it has no netmap.
    #[error("device {0} has to be renewed by its person")]
    ReauthenticationRequired(DeviceId),
    /// The person is suspended: their devices have no netmap and they
    /// register, sign in and administer nothing.
    #[error("user {0} is suspended")]
    UserSuspended(UserId),
    /// The organization's directory decides about this person's access.
    #[error("the organization's directory manages user {0}")]
    UserManagedByDirectory(UserId),
    /// The organization's directory decides who is in this group.
    #[error("the organization's directory decides who is in group {0}")]
    GroupManagedByDirectory(GroupId),
    /// A directory is connected already.
    #[error("a directory is connected already; disconnect it first")]
    DirectoryConnected,
    /// No directory is connected.
    #[error("no directory is connected")]
    NoDirectory,
    /// A re-authentication setting that makes no sense.
    #[error("{0}")]
    InvalidReauthentication(&'static str),
    /// The invite needs someone other than its author to approve its
    /// devices.
    #[error("the author of device {0}'s invite cannot approve it")]
    InviteAuthorApproval(DeviceId),
    /// An invite names more groups than allowed.
    #[error("an invite names at most {max} groups")]
    TooManyInviteGroups {
        /// The limit.
        max: usize,
    },
    /// A provider login or a registration without an invite was refused.
    #[error("login refused: {0}")]
    Login(LoginRejection),
    /// Webhook secrets need integrations.key, which this replica was not
    /// given.
    #[error("no integrations key; webhooks need integrations.key in the state directory")]
    NoIntegrationsKey,
    /// integrations.key is not the key the other replicas use.
    #[error(
        "integrations.key does not match the key of the other replicas; copy theirs into the state directory"
    )]
    IntegrationsKeyMismatch,
    /// Replicas are running while an operation needs every replica
    /// stopped (re-sealing under a new integrations key).
    #[error("{count} replica(s) are registered as running; stop every replica first")]
    ReplicasRunning {
        /// Replicas with a recent heartbeat.
        count: usize,
    },
    /// A webhook secret did not open with integrations.key.
    #[error("a webhook secret does not open with integrations.key")]
    Unseal(#[from] crate::keys::UnsealError),
    /// An event could not be encoded.
    #[error("cannot encode an event")]
    Event(#[source] serde_json::Error),
    /// This replica keeps no analytics store.
    #[error("this coordinator keeps no analytics")]
    AnalyticsOff,
    /// An analytics report breaks the protocol's bounds.
    #[error("invalid analytics report: {0}")]
    InvalidAnalytics(String),
}

impl Error {
    /// What a node is told when its request failed with this error. Details
    /// of internal failures stay in the coordinator's logs.
    #[must_use]
    pub fn control_error(&self) -> ControlError {
        match self {
            Self::InviteRejected(reason) => ControlError::InviteRejected(*reason),
            Self::DeviceNameTaken(name) => ControlError::DeviceNameTaken { name: name.clone() },
            Self::DeviceKeyTaken => ControlError::DeviceKeyTaken,
            Self::UnknownNetmapVersion { .. }
            | Self::InvalidPosture(_)
            | Self::AnalyticsOff
            | Self::InvalidAnalytics(_) => ControlError::UnexpectedMessage,
            Self::DeviceRevoked(_) => ControlError::NotAuthenticated,
            Self::Login(reason) => ControlError::EnrollRejected(*reason),
            Self::Store(_)
            | Self::NoIntegrationsKey
            | Self::IntegrationsKeyMismatch
            | Self::ReplicasRunning { .. }
            | Self::Unseal(_)
            | Self::Event(_)
            | Self::Key(_)
            | Self::Randomness(_)
            | Self::NotInitialized
            | Self::AlreadyInitialized { .. }
            | Self::ForeignKey { .. }
            | Self::DomainMismatch { .. }
            | Self::UnknownUser(_)
            | Self::UnknownGroup(_)
            | Self::UnknownDevice(_)
            | Self::UnknownInvite(_)
            | Self::UserNameTaken(_)
            | Self::IdentityTaken { .. }
            | Self::GroupNameTaken(_)
            | Self::InviteAlreadyRevoked(_)
            | Self::NotPlaceholder(_)
            | Self::PlaceholderTarget(_)
            | Self::UserOwnsDevices { .. }
            | Self::RoleHolder(_)
            | Self::HoldsRoles(_)
            | Self::GroupHoldsRoleHolder(_)
            | Self::NamedByRules { .. }
            | Self::LastOwner
            | Self::GroupCycle { .. }
            | Self::InvalidPolicy(_)
            | Self::Compile(_)
            | Self::InvalidBlocklist(_)
            | Self::NotPending(_)
            | Self::AwaitingApproval(_)
            | Self::ReauthenticationRequired(_)
            | Self::UserSuspended(_)
            | Self::UserManagedByDirectory(_)
            | Self::GroupManagedByDirectory(_)
            | Self::DirectoryConnected
            | Self::NoDirectory
            | Self::InvalidReauthentication(_)
            | Self::InviteAuthorApproval(_)
            | Self::EmptySelection
            | Self::InUse { .. }
            | Self::TooManyInviteGroups { .. } => ControlError::Internal,
        }
    }
}
