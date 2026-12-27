//! Requests, replies and events.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use acequia_core::control::admin::{AdminCall, AdminError, AdminReply, Notice};
use acequia_core::control::{
    DnsFilterLock, EnrollVia, EnrollmentInfo, LoginLinked, LoginProof, LoginRejection, LoginStart,
    LoginStarted, Reauthentication, Suspension,
};
use acequia_core::{
    CoordinatorEndpoint, CoordinatorKey, DeviceId, DeviceName, InviteCode, InviteLink, OpenLink,
    OrgDomain, OrgId, OrgName, OrgPublicKey, OutboundMode, ParseLinkError, PostureReport,
    PostureRequired,
};
use serde::{Deserialize, Serialize};

use crate::diagnostics::{Diagnostics, DiagnosticsRequest};
use crate::dns_history::{DnsHistoryPage, DnsHistoryQuery};

mod networks;

pub use self::networks::{
    MAX_NETWORKS, NetworkError, NetworkInfo, NetworkLabel, NetworkLabelError, NetworkState,
    Networks, SwitchConfirmation, SwitchProgress, SwitchStep, UNREACHABLE_AFTER_SECS,
};

/// What a request does, which decides who may send it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// Reads state: every local user.
    Read,
    /// Changes state: administrators and the operator.
    Change,
    /// Registers the device (an invite code or link, open enrollment or a
    /// provider login, and the enrollment queries leading to them): every
    /// local user while the device has no identity, no registration is
    /// under way and no administrator designated an operator, and the user
    /// who registers becomes the operator; otherwise as [`Access::Change`].
    Register,
    /// Decides who else may change state (the operator account):
    /// administrators only, so the operator cannot hand its rights on.
    Admin,
    /// Acts as the device's owner towards the coordinator (admin calls) or
    /// reads what the coordinator tells that person (notices, posture):
    /// administrators and the operator. The coordinator then authorizes
    /// admin calls by the device owner's roles.
    Account,
}

/// A request to the service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// The node's state ([`Reply::Status`]).
    Status,
    /// A page of the netmap's peers, sorted by name ([`Reply::Peers`]).
    Peers {
        /// Peers to skip.
        offset: u32,
        /// Peers to return, at most [`crate::MAX_PEERS_PAGE`].
        limit: u32,
    },
    /// The DNS stub and system integration ([`Reply::Dns`]).
    Dns,
    /// The latest service log lines ([`Reply::Logs`]).
    Logs {
        /// Lines to return, at most [`crate::MAX_LOG_LINES`].
        lines: u16,
    },
    /// Connect: start the control session and bring the tunnel up.
    Up,
    /// Disconnect: stop the session and remove the tunnel, routes and DNS.
    Down,
    /// Register this device with an invite code.
    Login(Box<Login>),
    /// Remove the active network without asking its coordinator to revoke
    /// the device: [`Request::RemoveNetwork`] of the active network with
    /// `leave: false`.
    Logout,
    /// Set or clear the operator account, the non-administrator user
    /// allowed to change state.
    SetOperator {
        /// The account; `None` clears it.
        user: Option<OperatorName>,
    },
    /// Change preferences; fields left `None` keep their value.
    SetPreferences(PreferencesUpdate),
    /// One call of the coordinator's admin API, made over the device's
    /// control session as the device's owner ([`Reply::Admin`]).
    Admin(Box<AdminCall>),
    /// The posture checks the coordinator asks for and the last report
    /// sent ([`Reply::Posture`]).
    Posture,
    /// The exit nodes this device may use ([`Reply::ExitNodes`]).
    ExitNodes,
    /// What an invite link would join, and how it relates to this
    /// device's registration, without contacting anyone
    /// ([`Reply::Invite`]).
    InspectInvite(Box<InviteLink>),
    /// Register this device with an invite link: the coordinator address
    /// and both keys come from the link.
    Join(Box<Join>),
    /// How the organization lets devices join and its sign-in providers
    /// ([`Reply::Enrollment`]): over the session when registered, else
    /// with one short connection to the target.
    Enrollment(Box<EnrollTarget>),
    /// Starts a provider login ([`Reply::LoginStarted`]): the app opens the
    /// page and gets the code back through its own callback.
    LoginStart(Box<LoginStartRequest>),
    /// Registers this device without an invite: open enrollment or a
    /// finished provider login. Slow outcomes arrive like a login's
    /// ([`Status::login`], [`Status::enroll_error`]).
    Enroll(Box<EnrollRequest>),
    /// Links the identity of a finished provider login to the owner of
    /// this registered device: a guest account becomes the person's
    /// ([`Reply::Linked`]).
    LinkLogin(Box<LoginProof>),
    /// The saved networks ([`Reply::Networks`]).
    Networks,
    /// Make another saved network the active one: answered
    /// [`Reply::NeedsConfirmation`] when `confirmed` is false and the
    /// switch stops an exit node in use or lets the kill switch block
    /// internet meanwhile, otherwise [`Reply::Switching`] once it started
    /// (its steps arrive as [`Event::SwitchProgress`]).
    SwitchNetwork {
        /// The network.
        id: OrgId,
        /// The person confirmed what the switch affects.
        confirmed: bool,
    },
    /// Go back to the network a switch under way left.
    CancelSwitch,
    /// Rename a saved network locally.
    RenameNetwork {
        /// The network.
        id: OrgId,
        /// Its new local name.
        label: NetworkLabel,
    },
    /// Forget a saved network: its key, identity, netmap and preferences.
    RemoveNetwork {
        /// The network.
        id: OrgId,
        /// Ask its coordinator to revoke this device first (best effort:
        /// the local removal happens anyway).
        leave: bool,
    },
    /// Check now whether a network waiting for approval was approved
    /// (at most once a minute per network); the outcome arrives as
    /// [`Event::NetworksChanged`].
    CheckNetwork {
        /// The network.
        id: OrgId,
    },
    /// Send one echo to a peer through the tunnel and wait for its answer
    /// ([`Reply::Pong`]).
    Ping {
        /// The peer.
        peer: DeviceId,
    },
    /// The tunnel's counters ([`Reply::Metrics`]): local diagnostics,
    /// never sent anywhere.
    Metrics,
    /// A diagnostics report to send to an administrator or to support
    /// ([`Reply::Diagnostics`]), redacted as
    /// [`crate::diagnostics`] describes.
    Diagnostics(DiagnosticsRequest),
    /// A page of the names the DNS filter blocked on this device
    /// ([`Reply::DnsHistory`]); kept on the device only.
    DnsHistory(DnsHistoryQuery),
    /// Forget the names the DNS filter blocked, in memory and on disk.
    ClearDnsHistory,
    /// Start or stop recording the names the DNS filter blocks (on by
    /// default); stopping also forgets what was recorded.
    RecordDnsHistory {
        /// Record them.
        record: bool,
    },
    /// What this device sends its organization's analytics
    /// ([`Reply::AnalyticsPreview`]).
    AnalyticsPreview,
    /// Updates of acequia as the service knows them ([`Reply::Updates`]).
    Updates,
    /// Read the release manifest now, at most once a minute; answered
    /// [`Reply::Updates`] at once, the outcome arrives as
    /// [`Event::UpdatesChanged`].
    CheckUpdates,
    /// Download, verify and install the available version `version`;
    /// answered once accepted. The service restarts when it is installed.
    InstallUpdate {
        /// The version the person saw: a newer one found meanwhile is not
        /// installed instead.
        version: String,
    },
    /// Whether the person has to prove the device is theirs again, and by
    /// when ([`Reply::Reauthentication`]).
    Reauthentication,
    /// Whether the device's person is suspended in the active network
    /// ([`Reply::Suspension`]).
    Suspension,
    /// Whether the local network stays reachable while an exit node is in
    /// use ([`Reply::LocalNetwork`]).
    LocalNetwork,
    /// Keep the local network reachable while an exit node is in use, or
    /// send that traffic into the tunnel too. Kept for every network.
    SetLocalNetwork {
        /// Reachable.
        allowed: bool,
    },
    /// The lists the active network's filter applies, in words
    /// ([`Reply::DnsLists`]).
    DnsLists,
    /// The DNS rules in force on the device now ([`Reply::DnsRules`]).
    DnsRules,
    /// Whether the organization keeps the DNS filter on
    /// ([`Reply::DnsFilterLock`]).
    DnsFilterLock,
    /// Look at every posture check of this device now, asked for by a rule
    /// or not ([`Reply::DeviceChecks`]). The coordinator is told only of
    /// those its rules ask for, as always, and at once.
    DeviceChecks,
    /// Stop the service itself, as when the person quits the app: it comes
    /// back when the app opens or the computer starts, connected if it was.
    /// Refused where the app could not start it again.
    StopService,
}

impl Request {
    /// Who may send this request.
    #[must_use]
    pub const fn access(&self) -> Access {
        match self {
            Self::Status
            | Self::Peers { .. }
            | Self::Dns
            | Self::Logs { .. }
            | Self::ExitNodes
            | Self::InspectInvite(_)
            | Self::Networks
            | Self::CheckNetwork { .. }
            | Self::Ping { .. }
            | Self::Metrics
            | Self::Diagnostics(_)
            | Self::Updates
            | Self::Reauthentication
            | Self::Suspension
            | Self::LocalNetwork
            | Self::DnsFilterLock => Access::Read,
            Self::Login(_)
            | Self::Join(_)
            | Self::Enrollment(_)
            | Self::LoginStart(_)
            | Self::Enroll(_) => Access::Register,
            Self::Up
            | Self::Down
            | Self::StopService
            | Self::Logout
            | Self::SetPreferences(_)
            | Self::SetLocalNetwork { .. }
            | Self::SwitchNetwork { .. }
            | Self::CancelSwitch
            | Self::RenameNetwork { .. }
            | Self::RemoveNetwork { .. }
            | Self::CheckUpdates => Access::Change,
            Self::SetOperator { .. } | Self::InstallUpdate { .. } => Access::Admin,
            Self::Admin(_)
            | Self::Posture
            | Self::DeviceChecks
            | Self::LinkLogin(_)
            | Self::DnsHistory(_)
            | Self::ClearDnsHistory
            | Self::RecordDnsHistory { .. }
            | Self::DnsLists
            | Self::DnsRules
            | Self::AnalyticsPreview => Access::Account,
        }
    }

    /// What this request would turn off while the organization keeps the
    /// connection of the active network `active` on
    /// ([`Status::locked`]): disconnecting, logging out, removing the
    /// active network, switching to (or joining and activating) another
    /// one, or stopping the system resolver from using the stub. `None`
    /// for everything else, including adding a network without switching
    /// and removing a dormant one.
    #[must_use]
    pub fn locked_action(&self, active: Option<OrgId>) -> Option<LockedAction> {
        match self {
            Self::Down | Self::StopService => Some(LockedAction::Disconnect),
            Self::Logout => Some(LockedAction::Logout),
            Self::RemoveNetwork { id, .. } if Some(*id) == active => {
                Some(LockedAction::RemoveNetwork)
            }
            Self::SwitchNetwork { id, .. } if Some(*id) != active => {
                Some(LockedAction::SwitchNetwork)
            }
            Self::Login(login) if login.activate => Some(LockedAction::SwitchNetwork),
            Self::Join(join) if join.activate => Some(LockedAction::SwitchNetwork),
            Self::Enroll(enroll) if enroll.activate => Some(LockedAction::SwitchNetwork),
            Self::SetPreferences(update) if update.accept_dns == Some(false) => {
                Some(LockedAction::SystemDns)
            }
            _ => None,
        }
    }

    /// Largest encoding of this request the service accepts.
    #[must_use]
    pub const fn max_len(&self) -> usize {
        match self {
            Self::Admin(_) => crate::MAX_ADMIN_REQUEST_BYTES,
            _ => crate::MAX_REQUEST_BYTES,
        }
    }

    /// Short name for logs (never the request's content).
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Peers { .. } => "peers",
            Self::Dns => "dns",
            Self::Logs { .. } => "logs",
            Self::Up => "up",
            Self::Down => "down",
            Self::Login(_) => "login",
            Self::Logout => "logout",
            Self::SetOperator { .. } => "set-operator",
            Self::SetPreferences(_) => "set-preferences",
            Self::Admin(_) => "admin",
            Self::Posture => "posture",
            Self::ExitNodes => "exit-nodes",
            Self::InspectInvite(_) => "inspect-invite",
            Self::Join(_) => "join",
            Self::Enrollment(_) => "enrollment",
            Self::LoginStart(_) => "login-start",
            Self::Enroll(_) => "enroll",
            Self::LinkLogin(_) => "link-login",
            Self::Networks => "networks",
            Self::SwitchNetwork { .. } => "switch-network",
            Self::CancelSwitch => "cancel-switch",
            Self::RenameNetwork { .. } => "rename-network",
            Self::RemoveNetwork { .. } => "remove-network",
            Self::CheckNetwork { .. } => "check-network",
            Self::Ping { .. } => "ping",
            Self::Metrics => "metrics",
            Self::Diagnostics(_) => "diagnostics",
            Self::DnsHistory(_) => "dns-history",
            Self::ClearDnsHistory => "clear-dns-history",
            Self::RecordDnsHistory { .. } => "record-dns-history",
            Self::AnalyticsPreview => "analytics-preview",
            Self::Updates => "updates",
            Self::CheckUpdates => "check-updates",
            Self::InstallUpdate { .. } => "install-update",
            Self::Reauthentication => "reauthentication",
            Self::Suspension => "suspension",
            Self::LocalNetwork => "local-network",
            Self::SetLocalNetwork { .. } => "set-local-network",
            Self::DnsLists => "dns-lists",
            Self::DnsRules => "dns-rules",
            Self::DnsFilterLock => "dns-filter-lock",
            Self::DeviceChecks => "device-checks",
            Self::StopService => "stop-service",
        }
    }
}

/// Which coordinator a device that is not registered asks; a registered
/// device always uses its own.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct EnrollTarget {
    /// An open join link: the coordinators and both keys come from it.
    pub link: Option<OpenLink>,
    /// A coordinator by address and key; default: the service's
    /// configuration.
    pub coordinator: Option<CoordinatorTarget>,
    /// Organization key to expect; a coordinator presenting another one
    /// is refused.
    pub org_key: Option<OrgPublicKey>,
}

impl EnrollTarget {
    /// The target `link` names once its coordinator resolved to `address`.
    #[must_use]
    pub fn resolved(link: &OpenLink, address: SocketAddr) -> Self {
        Self {
            link: None,
            coordinator: Some(CoordinatorTarget {
                address,
                key: link.coordinator_key(),
            }),
            org_key: Some(link.org_key()),
        }
    }
}

/// Starts a provider login.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoginStartRequest {
    /// Where, when not registered.
    pub target: EnrollTarget,
    /// The provider, the app's callback, state and PKCE challenge.
    pub start: LoginStart,
}

/// Registers without an invite.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollRequest {
    /// Where.
    pub target: EnrollTarget,
    /// Open enrollment or a finished provider login.
    pub via: EnrollVia,
    /// Device name to ask for; default: the service's `device_name`.
    pub name: Option<DeviceName>,
    /// Make the new network the active one once registered (ignored for
    /// the first network, which always becomes active; a network waiting
    /// for approval never does).
    pub activate: bool,
}

/// How the organization lets devices join.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrollmentView {
    /// The mode, the providers and whether self-enrolled devices wait for
    /// approval.
    pub info: EnrollmentInfo,
    /// The organization domain the coordinator presented.
    pub domain: OrgDomain,
    /// The organization key the coordinator presented.
    pub org_key: OrgPublicKey,
}

/// Registration with an invite code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Login {
    /// The code an admin issued.
    pub code: InviteCode,
    /// Device name to ask for; default: the service's `device_name`.
    pub name: Option<DeviceName>,
    /// Coordinator to register with; default: the service's configuration.
    pub coordinator: Option<CoordinatorTarget>,
    /// Organization key to expect; a coordinator presenting another one is
    /// refused before the code is sent. `None`: whatever key the
    /// coordinator (pinned by its transport key) presents.
    pub org_key: Option<OrgPublicKey>,
    /// Make the new network the active one once registered (ignored for
    /// the first network, which always becomes active; a network waiting
    /// for approval never does).
    pub activate: bool,
}

/// Registration with an invite link.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Join {
    /// The link (it carries the invite code: a secret).
    pub link: InviteLink,
    /// Device name to ask for; default: the service's `device_name`.
    pub name: Option<DeviceName>,
    /// Make the new network the active one once registered ("Agregar y
    /// cambiar"); otherwise it is saved and the active network stays
    /// ("Agregar sin cambiar").
    pub activate: bool,
}

impl Join {
    /// The login this join amounts to once the link's coordinator
    /// resolved to `address`.
    #[must_use]
    pub fn login(self, address: SocketAddr) -> Login {
        Login {
            code: self.link.code().clone(),
            name: self.name,
            coordinator: Some(CoordinatorTarget {
                address,
                key: self.link.coordinator_key(),
            }),
            org_key: Some(self.link.org_key()),
            activate: self.activate,
        }
    }
}

/// What an invite link joins, for a confirmation screen. Everything but
/// [`InvitePreview::membership`] comes from the link itself and is only
/// as trustworthy as where the link came from: the keys are what joining
/// pins, the domain is the link's claim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvitePreview {
    /// The organization's display name, as the link claims it.
    pub name: Option<OrgName>,
    /// The organization domain the link names.
    pub domain: OrgDomain,
    /// The organization its key identifies.
    pub org: OrgId,
    /// The organization key joining pins.
    pub org_key: OrgPublicKey,
    /// The coordinator transport key joining pins.
    pub coordinator_key: CoordinatorKey,
    /// Where the coordinators listen, in the order tried.
    pub coordinators: Vec<CoordinatorEndpoint>,
    /// How the link relates to this device's registration.
    pub membership: Membership,
}

/// How an invite link relates to this device's registrations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Membership {
    /// No network is active: joining is possible.
    None,
    /// A registration is in progress.
    Registering,
    /// The link's organization is already a saved network (E06): one
    /// registration per organization.
    Member {
        /// This device's name there.
        name: DeviceName,
    },
    /// Another network is active (E05): joining adds the link's network,
    /// switching to it or not as the person chooses.
    Other {
        /// The active network's domain.
        domain: OrgDomain,
    },
    /// The device keeps as many networks as it may (N20): one has to be
    /// removed before this one can be added.
    TooManyNetworks {
        /// Networks saved.
        saved: u8,
        /// The most a device keeps.
        limit: u8,
    },
}

impl Membership {
    /// How the network of `org` relates to a device in `login` state
    /// keeping `networks`.
    #[must_use]
    pub fn of(org: OrgId, login: &LoginState, networks: &Networks) -> Self {
        if let Some(saved) = networks.get(org) {
            return Self::Member {
                name: saved.device_name.clone(),
            };
        }
        if let Some(JoinError::TooManyNetworks { saved, limit }) =
            JoinError::limit(networks.networks.len())
        {
            return Self::TooManyNetworks { saved, limit };
        }
        match login {
            LoginState::LoggedOut => Self::None,
            LoginState::Registering => Self::Registering,
            LoginState::LoggedIn(device) if device.id.org() == org => Self::Member {
                name: device.name.clone(),
            },
            LoginState::LoggedIn(device) => Self::Other {
                domain: device.domain.clone(),
            },
        }
    }

    /// Whether a device in this state may join with the link.
    ///
    /// # Errors
    ///
    /// [`JoinError::AlreadyMember`] when the link's organization is
    /// already saved, [`JoinError::TooManyNetworks`] at the limit.
    pub fn admits_join(self) -> Result<(), JoinError> {
        match self {
            Self::None | Self::Registering | Self::Other { .. } => Ok(()),
            Self::Member { name } => Err(JoinError::AlreadyMember { name }),
            Self::TooManyNetworks { saved, limit } => {
                Err(JoinError::TooManyNetworks { saved, limit })
            }
        }
    }
}

/// Why joining with an invite failed: one variant per error screen of
/// design/invites.md (E01 to E08).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum JoinError {
    /// E01: the invite expired.
    #[error("the invitation expired")]
    Expired,
    /// E02: the invite has no uses left.
    #[error("the invitation was already used")]
    UsedUp,
    /// E03: an admin revoked the invite.
    #[error("the invitation was revoked")]
    Revoked,
    /// E04: the coordinator answered with another key than the link pins.
    #[error("{0}")]
    KeyMismatch(Box<PinMismatch>),
    /// E05: this device already belongs to another network.
    #[error("this device belongs to {domain}; leave it before joining another network")]
    OtherNetwork {
        /// The network it belongs to.
        domain: OrgDomain,
    },
    /// E06: this device is already in the link's network.
    #[error("this device is already in this network as {name}")]
    AlreadyMember {
        /// Its name there.
        name: DeviceName,
    },
    /// E07: the link is damaged, or the coordinator knows no such invite.
    #[error("the invitation link is damaged or unknown")]
    Damaged,
    /// E08: the link is from a newer format.
    #[error("the invitation link is from a newer acequia; update this app")]
    NewerVersion,
    /// N20: the device keeps as many networks as it may; nothing was sent.
    #[error("this device already keeps {saved} of {limit} networks; remove one first")]
    TooManyNetworks {
        /// Networks saved.
        saved: u8,
        /// The most a device keeps ([`MAX_NETWORKS`]).
        limit: u8,
    },
}

impl JoinError {
    /// The refusal of a new network while `saved` networks are kept, if
    /// any.
    #[must_use]
    pub fn limit(saved: usize) -> Option<Self> {
        (saved >= MAX_NETWORKS).then(|| Self::TooManyNetworks {
            saved: u8::try_from(saved).unwrap_or(u8::MAX),
            limit: u8::try_from(MAX_NETWORKS).unwrap_or(u8::MAX),
        })
    }
}

/// Which pinned key the coordinator did not match, with what was
/// expected and, where the handshake reveals it, what came instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PinMismatch {
    /// The transport handshake failed against the pinned coordinator key
    /// (the key presented instead is not exposed by the handshake).
    Coordinator {
        /// The key the link pins.
        expected: CoordinatorKey,
    },
    /// The coordinator's hello presented another organization key.
    Organization {
        /// The organization whose key the link pins.
        expected: OrgId,
        /// The organization whose key the coordinator presented.
        received: OrgId,
    },
}

impl fmt::Display for PinMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Coordinator { .. } => {
                f.write_str("the coordinator's key does not match the invitation")
            }
            Self::Organization { .. } => f.write_str(
                "the coordinator belongs to another organization than the invitation names",
            ),
        }
    }
}

impl From<&ParseLinkError> for JoinError {
    fn from(error: &ParseLinkError) -> Self {
        if error.is_newer_version() {
            Self::NewerVersion
        } else {
            Self::Damaged
        }
    }
}

impl InvitePreview {
    /// The preview of `link` for a device in `login` state keeping
    /// `networks`.
    #[must_use]
    pub fn new(link: &InviteLink, login: &LoginState, networks: &Networks) -> Self {
        let org = link.org_key().org_id();
        let membership = Membership::of(org, login, networks);
        Self {
            name: link.name().cloned(),
            domain: link.domain().clone(),
            org,
            org_key: link.org_key(),
            coordinator_key: link.coordinator_key(),
            coordinators: link.coordinators().to_vec(),
            membership,
        }
    }
}

/// Where the coordinator listens and the transport key to pin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoordinatorTarget {
    /// UDP address.
    pub address: SocketAddr,
    /// The coordinator's transport key.
    pub key: CoordinatorKey,
}

/// A local account name: 1 to 64 ASCII letters, digits, `.`, `_`, `-`,
/// `@`, `$` or `\` (Windows `DOMAIN\user`), not starting with `-`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct OperatorName(String);

/// The account name is not acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("account names are 1-64 ASCII letters, digits, `.`, `_`, `-`, `@`, `$` or `\\`")]
pub struct OperatorNameError;

impl OperatorName {
    /// Longest accepted name.
    pub const MAX_LEN: usize = 64;

    /// The name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for OperatorName {
    type Error = OperatorNameError;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        let valid = (1..=Self::MAX_LEN).contains(&name.len())
            && !name.starts_with('-')
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-@$\\".contains(&b));
        if valid {
            Ok(Self(name))
        } else {
            Err(OperatorNameError)
        }
    }
}

impl TryFrom<&str> for OperatorName {
    type Error = OperatorNameError;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        Self::try_from(name.to_owned())
    }
}

impl From<OperatorName> for String {
    fn from(name: OperatorName) -> Self {
        name.0
    }
}

impl fmt::Display for OperatorName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Preferences to change.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreferencesUpdate {
    /// Point the system resolver at the stub.
    pub accept_dns: Option<bool>,
    /// Exit node to route the Internet through.
    pub exit_node: Option<ExitNode>,
}

/// Exit node selection. A device is accepted only when the netmap lists
/// it among the exit nodes this device may use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitNode {
    /// No exit node.
    None,
    /// Route through this device.
    Device(DeviceId),
}

/// Current preferences.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Preferences {
    /// Whether the system resolver is pointed at the stub.
    pub accept_dns: bool,
    /// Selected exit node, if any.
    pub exit_node: Option<DeviceId>,
}

/// The service's answer.
pub type Response = Result<Reply, IpcError>;

/// A successful answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    /// For [`Request::Status`].
    Status(Box<Status>),
    /// For [`Request::Peers`].
    Peers(PeerPage),
    /// For [`Request::Dns`].
    Dns(Box<DnsStatus>),
    /// For [`Request::Logs`], oldest first.
    Logs(Vec<String>),
    /// A change was accepted.
    Done,
    /// For [`Request::Admin`]: what the coordinator answered.
    Admin(Box<AdminReply>),
    /// For [`Request::Posture`].
    Posture(Box<PostureState>),
    /// For [`Request::ExitNodes`], sorted by name.
    ExitNodes(Vec<ExitNodeInfo>),
    /// For [`Request::InspectInvite`].
    Invite(Box<InvitePreview>),
    /// For [`Request::Enrollment`].
    Enrollment(Box<EnrollmentView>),
    /// For [`Request::LoginStart`].
    LoginStarted(Box<LoginStarted>),
    /// For [`Request::LinkLogin`].
    Linked(LoginLinked),
    /// For [`Request::Networks`].
    Networks(Box<Networks>),
    /// For [`Request::SwitchNetwork`] without `confirmed`: what the switch
    /// affects; send it again with `confirmed` to go ahead.
    NeedsConfirmation(Box<SwitchConfirmation>),
    /// For [`Request::SwitchNetwork`]: the switch started (or the network
    /// is already the active one).
    Switching,
    /// For [`Request::Ping`].
    Pong(Pong),
    /// For [`Request::Metrics`]; `None` while the tunnel is down.
    Metrics(Option<Box<TunnelMetrics>>),
    /// For [`Request::Diagnostics`].
    Diagnostics(Box<Diagnostics>),
    /// For [`Request::DnsHistory`].
    DnsHistory(Box<DnsHistoryPage>),
    /// For [`Request::AnalyticsPreview`].
    AnalyticsPreview(Box<crate::analytics::AnalyticsPreview>),
    /// For [`Request::Updates`] and [`Request::CheckUpdates`].
    Updates(Box<crate::updates::UpdateStatus>),
    /// For [`Request::Reauthentication`].
    Reauthentication(Reauthentication),
    /// For [`Request::Suspension`].
    Suspension(Suspension),
    /// For [`Request::LocalNetwork`].
    LocalNetwork(LocalNetwork),
    /// For [`Request::DnsLists`].
    DnsLists(Vec<crate::dns_history::DnsListInfo>),
    /// For [`Request::DnsRules`].
    DnsRules(Vec<crate::dns_history::DnsRuleInfo>),
    /// For [`Request::DnsFilterLock`].
    DnsFilterLock(DnsFilterLock),
    /// For [`Request::DeviceChecks`]: what the device could tell in
    /// [`DEVICE_CHECKS_WAIT`](crate::DEVICE_CHECKS_WAIT); a check left out
    /// is unknown.
    DeviceChecks(Box<PostureReport>),
}

/// The network the device is connected to while an exit node is in use:
/// its private addresses only, public ones always go through the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalNetwork {
    /// Its devices (printers, file servers, the router) are reachable.
    pub allowed: bool,
    /// [`Request::SetLocalNetwork`] works here: not on a phone, whose
    /// system sends everything into the tunnel.
    pub adjustable: bool,
}

/// Counters of the tunnel since it came up, for `acequia status
/// --metrics`. Counts only: no address, name or peer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelMetrics {
    /// Packets handed to the data plane.
    pub packets_sent: u64,
    /// Packets received from peers and written to the device.
    pub packets_received: u64,
    /// IP bytes handed to the data plane.
    pub bytes_sent: u64,
    /// IP bytes received from peers and written to the device.
    pub bytes_received: u64,
    /// GSO super-packets read from the device and split.
    pub segmented: u64,
    /// Packets of exit users forwarded towards the internet.
    pub forwarded: u64,
    /// DNS queries answered by the stub inside the tunnel.
    pub local_dns: u64,
    /// Packets dropped, by reason.
    pub drops: Drops,
    /// Bytes waiting in the gate for a peer's introduction or lookup.
    pub gate_held_bytes: u64,
    /// Flows in the connection table.
    pub conntrack_flows: u64,
    /// Data-plane sessions dialed, by outcome.
    pub dials: Dials,
    /// Peers of the netmap by the path packets take now.
    pub paths: PathCounts,
}

/// Packets the tunnel dropped, by reason.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Drops {
    /// Outbound packets to no peer.
    pub unroutable: u64,
    /// Frames or packets that could not be parsed.
    pub malformed: u64,
    /// Inbound packets with wrong addresses for their sender.
    pub rejected: u64,
    /// Inbound packets the filter dropped.
    pub filtered: u64,
    /// Frames the device refused.
    pub write_errors: u64,
    /// Outbound packets dropped while waiting for a peer.
    pub held: u64,
    /// Exit packets refused (destination not public, too many flows).
    pub exit_refused: u64,
    /// DNS queries to the stub dropped (queue full).
    pub local_dns: u64,
    /// Packets from keys the view does not hold.
    pub unknown_sender: u64,
    /// Packets to peers the view does not hold.
    pub not_allowed: u64,
    /// Packets dropped while a session was being dialed.
    pub pending: u64,
    /// Packets the transport refused to send.
    pub send: u64,
}

/// Data-plane sessions this node dialed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Dials {
    /// Opened directly.
    pub direct: u64,
    /// Opened through the relay.
    pub relayed: u64,
    /// Reached the peer neither way.
    pub failed: u64,
}

/// Peers by the path packets to them take now.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathCounts {
    /// A direct session.
    pub direct: u32,
    /// A session through the relay.
    pub relayed: u32,
    /// No session.
    pub none: u32,
}

/// How a [`Request::Ping`] went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pong {
    /// The round trip of the echo; `None` when no answer came within
    /// [`crate::PING_WAIT`] (the peer is offline, does not answer echoes,
    /// or its rules do not let them in).
    pub rtt: Option<Duration>,
    /// How packets to the peer travel now.
    pub path: PeerPath,
}

/// An exit node this device may use.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitNodeInfo {
    /// Its id.
    pub id: DeviceId,
    /// Its name.
    pub name: DeviceName,
    /// Whether it has a session with the coordinator.
    pub online: bool,
    /// Whether this device sends its internet traffic through it.
    pub selected: bool,
}

/// Exit nodes as this device uses and serves them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitStatus {
    /// Where this device's internet traffic goes.
    pub using: ExitUse,
    /// Whether this device forwards other devices' internet traffic.
    pub serving: ExitServing,
}

/// Where this device's internet traffic goes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitUse {
    /// Directly (no exit node selected).
    #[default]
    Direct,
    /// Through this exit node.
    Active {
        /// The exit node.
        exit: DeviceId,
    },
    /// The selected exit node cannot be used now (offline, or the
    /// netmap no longer lists it).
    Unavailable {
        /// The exit node.
        exit: DeviceId,
        /// Whether internet traffic is blocked meanwhile (kill switch) or
        /// goes directly.
        blocked: bool,
    },
}

/// Whether this device forwards other devices' internet traffic.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExitServing {
    /// Not configured as an exit node.
    #[default]
    Off,
    /// Forwarding for these many exit users (zero until an admin approves
    /// the advertisement and a rule names users).
    Forwarding {
        /// Exit users in the netmap.
        users: u32,
        /// The forwarding backend in use (`nftables`, `iptables`, ...).
        backend: String,
    },
    /// Forwarding could not be set up.
    Failed {
        /// Why.
        reason: String,
    },
}

/// Posture reporting as the service does it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostureState {
    /// What the coordinator asks this device to report (empty when no
    /// rule could require anything, or no session).
    pub required: PostureRequired,
    /// The last report the service sent, if any. Checks it could not
    /// determine on this system are left out (they count as unmet).
    pub reported: Option<PostureReport>,
}

/// Why the service refused a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum IpcError {
    /// Changes need an administrator or the operator (registering a
    /// device nobody registered does not, see [`Access::Register`]).
    #[error("permission denied: only an administrator or this device's operator may change it")]
    Denied,
    /// The request did not decode or a field was invalid.
    #[error("malformed request")]
    Malformed,
    /// The request was larger than [`crate::MAX_REQUEST_BYTES`].
    #[error("request too large")]
    TooLarge,
    /// The request speaks another protocol version.
    #[error("protocol version not supported; the service speaks version {supported}")]
    UnsupportedVersion {
        /// The version the service speaks.
        supported: u32,
    },
    /// An argument is out of range or missing.
    #[error("invalid request: {0}")]
    Invalid(String),
    /// The device has no identity yet.
    #[error("not logged in")]
    NotLoggedIn,
    /// The device is already registered; log out first.
    #[error("already logged in; log out first")]
    AlreadyLoggedIn,
    /// The service did not take the request in time.
    #[error("the service is busy")]
    Busy,
    /// The change failed.
    #[error("{0}")]
    Failed(String),
    /// The coordinator refused an admin call.
    #[error("the coordinator refused: {0}")]
    Admin(AdminError),
    /// No control session is identified with the coordinator right now
    /// (down, logged out or reconnecting); nothing was sent.
    #[error("not connected to the coordinator")]
    Offline,
    /// The coordinator did not answer in time; the call may or may not
    /// have been applied.
    #[error("the coordinator did not answer in time")]
    Timeout,
    /// The answer does not fit in one IPC message.
    #[error("the answer is too large")]
    ReplyTooLarge,
    /// Joining with an invite link is refused (design/invites.md E05,
    /// E06); failures after the request was accepted arrive in
    /// [`Status::join_error`].
    #[error(transparent)]
    Join(JoinError),
    /// The coordinator refused a login call or a registration without an
    /// invite.
    #[error("the coordinator refused: {0}")]
    Login(LoginRejection),
    /// A saved-network request was refused.
    #[error(transparent)]
    Network(NetworkError),
    /// The organization keeps this connection on ([`Status::locked`]), or
    /// the DNS filter ([`Request::DnsFilterLock`]):
    /// only the machine's administrators may do this.
    #[error("your organization does not allow it: {0}")]
    Locked(LockedAction),
    /// The request is a variant this service does not know: the app or
    /// the command line is newer than the service (docs/compatibility.md).
    #[error("this request needs a newer acequia service")]
    Unsupported,
}

/// What a connection lock refuses ([`IpcError::Locked`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum LockedAction {
    /// `down`, or stopping the service.
    #[error("disconnecting")]
    Disconnect,
    /// `logout`.
    #[error("logging out")]
    Logout,
    /// Removing the active network.
    #[error("removing this network")]
    RemoveNetwork,
    /// Switching to another network, or joining one and switching to it.
    #[error("switching to another network")]
    SwitchNetwork,
    /// Stopping the system resolver from using the stub (DNS filtering).
    #[error("turning DNS filtering off")]
    SystemDns,
}

/// The node's state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    /// Service version.
    pub version: String,
    /// Registration.
    pub login: LoginState,
    /// Whether the node should be connected (`up`).
    pub want_up: bool,
    /// The control session.
    pub session: SessionState,
    /// The tunnel interface.
    pub tunnel: TunnelState,
    /// The netmap held, if any.
    pub netmap: Option<NetmapInfo>,
    /// Packet counters of the tunnel since it came up.
    pub traffic: Traffic,
    /// Preferences.
    pub preferences: Preferences,
    /// The operator account, if one is set: the account an administrator
    /// designated, or the local account that registered the device
    /// (`uid <n>` on Unix, its SID on Windows).
    pub operator: Option<String>,
    /// The last error worth showing, if any.
    pub last_error: Option<String>,
    /// Why the last registration with an invite failed (design/invites.md
    /// E01 to E04 and E07), until the next one starts; registrations that
    /// fail for other reasons leave it empty and say why in `last_error`.
    pub join_error: Option<JoinError>,
    /// Why the last registration without an invite was refused, until the
    /// next one starts.
    pub enroll_error: Option<LoginRejection>,
    /// Exit nodes.
    pub exit: ExitStatus,
    /// The active saved network, if any.
    pub network: Option<OrgId>,
    /// The switch under way, until its target is up.
    pub switch: Option<SwitchProgress>,
    /// The organization of the active network keeps this connection on
    /// ("Conexión bloqueada"): disconnecting and the other changes of
    /// [`Request::locked_action`] are refused to all but the machine's
    /// administrators, and the service brings the tunnel up when it
    /// starts.
    pub locked: bool,
}

impl Status {
    /// A node that never registered, down and idle: what a phone shows
    /// before its tunnel has ever run.
    #[must_use]
    pub fn unregistered(version: &str) -> Self {
        Self {
            version: version.to_owned(),
            login: LoginState::LoggedOut,
            want_up: false,
            session: SessionState::Idle,
            tunnel: TunnelState::Down,
            netmap: None,
            traffic: Traffic::default(),
            preferences: Preferences {
                accept_dns: true,
                exit_node: None,
            },
            operator: None,
            last_error: None,
            join_error: None,
            enroll_error: None,
            exit: ExitStatus::default(),
            network: None,
            switch: None,
            locked: false,
        }
    }
}

/// Registration state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LoginState {
    /// No identity: `login` with an invite code.
    LoggedOut,
    /// Redeeming an invite code.
    Registering,
    /// Registered.
    LoggedIn(Box<SelfDevice>),
}

/// This device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelfDevice {
    /// Its id.
    pub id: DeviceId,
    /// Its name.
    pub name: DeviceName,
    /// The organization domain.
    pub domain: OrgDomain,
    /// Its overlay IPv6 address.
    pub ipv6: Ipv6Addr,
    /// Its IPv4 alias, once a netmap assigned one.
    pub ipv4: Option<Ipv4Addr>,
    /// The coordinator it registered with.
    pub coordinator: SocketAddr,
}

/// Control session state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SessionState {
    /// No session (down or logged out).
    Idle,
    /// Connecting or reconnecting.
    Connecting,
    /// Authenticated; netmap updates arrive.
    Connected,
    /// The connection ended; reconnecting after a backoff.
    Disconnected {
        /// Why.
        reason: String,
    },
    /// The session ended for good.
    Stopped {
        /// Why.
        reason: String,
    },
    /// Registered with an invitation that requires approval: connected to
    /// the coordinator, outside the network until a people admin or an
    /// owner approves the device (design/invites.md, O6).
    PendingApproval,
}

/// Tunnel interface state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TunnelState {
    /// No interface.
    Down,
    /// The interface is up with its addresses and routes.
    Up {
        /// Interface name.
        interface: String,
    },
    /// Bringing the interface up failed.
    Failed {
        /// Why.
        reason: String,
    },
}

/// The node's view: the netmap held plus its on-demand peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetmapInfo {
    /// Version.
    pub version: u64,
    /// Peers in the view: the netmap's and the on-demand ones.
    pub peers: u32,
    /// Peers in the view only through an on-demand pair.
    pub on_demand: u32,
    /// Peers online now.
    pub online: u32,
    /// Inbound rules, including those of devices that connected in.
    pub rules: u32,
    /// Whether the netmap carries the peers this node may connect to or
    /// the node looks them up when it needs them.
    pub outbound: OutboundMode,
}

/// Packet counters of the tunnel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Traffic {
    /// Packets sent to peers.
    pub sent: u64,
    /// Packets received from peers and delivered.
    pub received: u64,
    /// Outbound packets to no peer.
    pub unroutable: u64,
    /// Inbound packets the filter dropped.
    pub filtered: u64,
    /// Inbound packets with wrong addresses for their sender.
    pub rejected: u64,
    /// Malformed packets.
    pub malformed: u64,
    /// Outbound packets dropped while waiting for a peer to be looked up
    /// or connected.
    pub held_dropped: u64,
    /// Packets of exit users forwarded towards the internet.
    pub forwarded: u64,
    /// Packets of exit users refused (destination not public, too many
    /// flows).
    pub exit_refused: u64,
}

/// One page of peers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerPage {
    /// Netmap version the page comes from.
    pub netmap_version: u64,
    /// Peers in the netmap.
    pub total: u32,
    /// Index of the first peer of the page.
    pub offset: u32,
    /// The peers.
    pub peers: Vec<PeerInfo>,
}

/// A peer as the node sees it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    /// Its id.
    pub id: DeviceId,
    /// Its name.
    pub name: DeviceName,
    /// Its fully qualified mesh name, when its organization's domain is
    /// known.
    pub fqdn: Option<String>,
    /// Its overlay IPv6 address.
    pub ipv6: Ipv6Addr,
    /// Its IPv4 alias on this node.
    pub ipv4: Option<Ipv4Addr>,
    /// Whether it has a session with the coordinator.
    pub online: bool,
    /// Whether it is known through an on-demand pair (looked up, or it
    /// connected to the node) rather than the netmap.
    pub on_demand: bool,
    /// Its owner's name, when the netmap names it (devices of other
    /// organizations never disclose their owner).
    pub owner: Option<String>,
    /// Names of the groups it belongs to, directly or through its owner,
    /// sorted.
    pub groups: Vec<String>,
    /// How packets to it travel now.
    pub path: PeerPath,
    /// The data plane's smoothed round trip to it, once measured.
    pub rtt: Option<Duration>,
}

/// How packets to a peer travel.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeerPath {
    /// No session with it now (it is dialed on the next packet).
    #[default]
    None,
    /// Straight to it.
    Direct,
    /// Through the coordinator's relay.
    Relayed,
}

/// DNS state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsStatus {
    /// Where the stub listens, while the tunnel is up.
    pub stub: Option<SocketAddr>,
    /// The system resolver integration.
    pub system: SystemDns,
    /// The organization domain.
    pub domain: Option<OrgDomain>,
    /// Mesh names served.
    pub names: u32,
    /// Where names outside the mesh go.
    pub upstreams: Vec<SocketAddr>,
    /// Pinned blocklists.
    pub blocklists: Vec<BlocklistStatus>,
    /// Counters since the service started.
    pub stats: DnsStats,
}

/// The system resolver integration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum SystemDns {
    /// Not configured: tunnel down, or the `accept_dns` preference or the
    /// service configuration turns it off.
    Off,
    /// The system resolver sends mesh names to the stub.
    Configured {
        /// The resolver backend.
        backend: String,
    },
    /// The system resolver could not be configured.
    Unavailable {
        /// Why.
        reason: String,
    },
}

/// One pinned blocklist, as every local user may read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlocklistStatus {
    /// Where it is served from, `scheme://host[:port]`: never its path,
    /// query or user info, which may hold access tokens.
    pub origin: String,
    /// Whether the pinned content is loaded.
    pub loaded: bool,
    /// Blocking rules, when loaded.
    pub rules: u64,
    /// Why it is not loaded, if it failed.
    pub error: Option<String>,
}

/// DNS stub counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsStats {
    /// Queries handled.
    pub queries: u64,
    /// Answered from the mesh zones.
    pub mesh: u64,
    /// Blocked.
    pub blocked: u64,
    /// Of `blocked`, those in the last 24 hours (the current hour and the
    /// 23 before it).
    pub blocked_last_day: u64,
    /// Answered from the cache.
    pub cache_hits: u64,
    /// Forwarded upstream.
    pub forwarded: u64,
    /// Forwarded queries no upstream answered.
    pub upstream_failures: u64,
}

/// Event topics a subscriber asks for.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent topics a subscriber may combine freely"
)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Topics {
    /// [`Event::State`] on every state change.
    pub state: bool,
    /// [`Event::Peers`] when the peers or their online state change.
    pub peers: bool,
    /// [`Event::Notice`] for every coordinator notice and
    /// [`Event::NameBlocked`] ([`Access::Account`]).
    pub notices: bool,
    /// [`Event::Posture`] when what the coordinator asks for or what was
    /// reported changes ([`Access::Account`]).
    pub posture: bool,
}

impl Topics {
    /// Who may subscribe to these topics.
    #[must_use]
    pub const fn access(self) -> Access {
        if self.notices || self.posture {
            Access::Account
        } else {
            Access::Read
        }
    }

    /// Whether any topic is asked for.
    #[must_use]
    pub const fn any(self) -> bool {
        self.state || self.peers || self.notices || self.posture
    }

    /// Every topic asked for by `self` or `other`: what a node serving
    /// several subscriptions of one app over a single channel (the mobile
    /// tunnel) must publish.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self {
            state: self.state || other.state,
            peers: self.peers || other.peers,
            notices: self.notices || other.notices,
            posture: self.posture || other.posture,
        }
    }

    /// Whether a subscriber to these topics receives `event`.
    #[must_use]
    pub const fn wants(self, event: &Event) -> bool {
        match event {
            Event::State(_)
            | Event::NetworkSwitched { .. }
            | Event::SwitchProgress(_)
            | Event::NetworksChanged(_)
            | Event::AnalyticsChanged(_)
            | Event::UpdatesChanged(_)
            | Event::Reauthentication(_)
            | Event::Suspension(_)
            | Event::DnsFilterLock(_) => self.state,
            Event::Peers { .. } => self.peers,
            Event::Notice(_) | Event::NameBlocked(_) => self.notices,
            Event::Posture(_) => self.posture,
        }
    }
}

/// What subscribers receive. The subscription's snapshot is the first event
/// of each topic asked for, in the order state, peers, posture (notices have
/// no snapshot: the app reads requests and posture when it opens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// The node's state changed.
    State(Box<Status>),
    /// The peers changed; fetch them with [`Request::Peers`].
    Peers {
        /// Netmap version.
        netmap_version: u64,
        /// Peers in the netmap.
        total: u32,
        /// Peers online.
        online: u32,
    },
    /// The coordinator pushed a notice to this device.
    Notice(Box<Notice>),
    /// Posture reporting changed.
    Posture(Box<PostureState>),
    /// Another network became the active one (`to: None`: the active
    /// network was removed and none is active). Sent to state
    /// subscribers.
    NetworkSwitched {
        /// The network left.
        from: Option<OrgId>,
        /// The network now active.
        to: Option<OrgId>,
    },
    /// A switch moved to its next step. Sent to state subscribers.
    SwitchProgress(SwitchProgress),
    /// The saved networks changed (added, removed, renamed, a state such
    /// as an approval). Sent to state subscribers.
    NetworksChanged(Box<Networks>),
    /// The active network's organization changed what it collects. Sent
    /// to state subscribers.
    AnalyticsChanged(Box<crate::analytics::AnalyticsChange>),
    /// What is known about updates changed. Sent to state subscribers.
    UpdatesChanged(Box<crate::updates::UpdateStatus>),
    /// The active network asks for the person's proof by another time, or
    /// no longer, or stopped waiting for it. Sent to state subscribers.
    Reauthentication(Reauthentication),
    /// The device's person was suspended in the active network, or no
    /// longer is. Sent to state subscribers.
    Suspension(Suspension),
    /// A list that tells people blocked a name on this device. Sent to
    /// notice subscribers ([`Access::Account`]).
    NameBlocked(Box<crate::dns_history::BlockedByList>),
    /// The active network's organization keeps the DNS filter on, or no
    /// longer does. Sent to state subscribers.
    DnsFilterLock(DnsFilterLock),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operator_names_are_validated() {
        for good in ["alice", "a", "svc$", "CORP\\bob", "bob@example", "x.y_z-1"] {
            assert!(OperatorName::try_from(good).is_ok(), "{good}");
        }
        let long = "a".repeat(OperatorName::MAX_LEN + 1);
        for bad in ["", "-rf", "a b", "a/b", "a\nb", "ñ", long.as_str()] {
            assert_eq!(OperatorName::try_from(bad), Err(OperatorNameError), "{bad}");
        }
    }

    #[test]
    fn operator_names_are_validated_on_decode() {
        let bytes = crate::codec::encode(&Request::SetOperator {
            user: Some(OperatorName("x".to_owned())),
        })
        .unwrap();
        // Same message with the name replaced by "a b".
        let mut bad = bytes[..bytes.len() - 2].to_vec();
        bad.extend_from_slice(&[3, b'a', b' ', b'b']);
        assert_eq!(
            crate::codec::decode::<Request>(&bad, crate::MAX_REQUEST_BYTES),
            Err(crate::CodecError::Malformed)
        );
    }

    #[test]
    fn reads_and_changes_are_classified() {
        assert_eq!(Request::Status.access(), Access::Read);
        assert_eq!(Request::Logs { lines: 1 }.access(), Access::Read);
        assert_eq!(Request::Up.access(), Access::Change);
        assert_eq!(Request::Logout.access(), Access::Change);
        // The blocked names reveal browsing: the operator's, not anyone's.
        let page = crate::dns_history::DnsHistoryQuery {
            offset: 0,
            limit: 10,
            search: None,
        };
        assert_eq!(Request::DnsHistory(page).access(), Access::Account);
        assert_eq!(Request::ClearDnsHistory.access(), Access::Account);
        assert_eq!(
            Request::RecordDnsHistory { record: false }.access(),
            Access::Account
        );
        assert_eq!(
            Request::Enrollment(Box::default()).access(),
            Access::Register
        );
        assert_eq!(Request::SetOperator { user: None }.access(), Access::Admin);
        assert_eq!(
            Request::SetPreferences(PreferencesUpdate::default()).access(),
            Access::Change
        );
        assert_eq!(
            Request::SetLocalNetwork { allowed: true }.access(),
            Access::Change
        );
        assert_eq!(
            Request::Admin(Box::new(AdminCall::WhoAmI)).access(),
            Access::Account
        );
        assert_eq!(Request::Posture.access(), Access::Account);
        let state = Topics {
            state: true,
            peers: true,
            ..Topics::default()
        };
        assert_eq!(state.access(), Access::Read);
        for topics in [
            Topics {
                notices: true,
                ..state
            },
            Topics {
                posture: true,
                ..Topics::default()
            },
        ] {
            assert_eq!(topics.access(), Access::Account);
        }
    }

    fn invite_link(org_secret: u8) -> InviteLink {
        InviteLink::new(
            InviteCode::generate(acequia_core::LocalId::from([1; 16])).unwrap(),
            None,
            OrgDomain::try_from("acme.example").unwrap(),
            acequia_core::OrgSigningKey::from_secret(&[org_secret; 32]).public_key(),
            vec!["vpn.acme.example:7447".parse().unwrap()],
            CoordinatorKey::from([2; 32]),
        )
        .unwrap()
    }

    #[test]
    fn invite_links_are_inspected_by_anyone_and_joined_by_registrars() {
        let link = invite_link(7);
        assert_eq!(
            Request::InspectInvite(Box::new(link.clone())).access(),
            Access::Read
        );
        let join = Request::Join(Box::new(Join {
            link: link.clone(),
            name: None,
            activate: true,
        }));
        assert_eq!(join.access(), Access::Register);
        let bytes = crate::codec::encode(&join).unwrap();
        assert!(bytes.len() < crate::MAX_REQUEST_BYTES);
        assert_eq!(
            crate::codec::decode::<Request>(&bytes, crate::MAX_REQUEST_BYTES).unwrap(),
            join
        );
        // The secret never shows in what gets logged.
        assert!(!format!("{join:?}").contains(&link.code().to_string()));
        let login = Join {
            link: link.clone(),
            name: None,
            activate: false,
        }
        .login("192.0.2.1:7447".parse().unwrap());
        assert!(!login.activate);
        assert_eq!(login.org_key, Some(link.org_key()));
        assert_eq!(login.coordinator.unwrap().key, link.coordinator_key());
        assert_eq!(&login.code, link.code());
    }

    #[test]
    fn previews_tell_how_a_link_relates_to_the_registration() {
        let link = invite_link(7);
        let device = |org_secret: u8, domain: &str| {
            let org = acequia_core::OrgSigningKey::from_secret(&[org_secret; 32])
                .public_key()
                .org_id();
            LoginState::LoggedIn(Box::new(SelfDevice {
                id: DeviceId::new(org, acequia_core::LocalId::from([3; 16])),
                name: DeviceName::try_from("laptop").unwrap(),
                domain: OrgDomain::try_from(domain).unwrap(),
                ipv6: Ipv6Addr::LOCALHOST,
                ipv4: None,
                coordinator: "192.0.2.1:7447".parse().unwrap(),
            }))
        };
        let none = Networks::default();
        let preview = InvitePreview::new(&link, &LoginState::LoggedOut, &none);
        assert_eq!(preview.membership, Membership::None);
        assert_eq!(preview.org, link.org_key().org_id());
        assert_eq!(preview.coordinators, link.coordinators());
        assert_eq!(
            InvitePreview::new(&link, &LoginState::Registering, &none).membership,
            Membership::Registering
        );
        assert_eq!(
            InvitePreview::new(&link, &device(7, "acme.example"), &none).membership,
            Membership::Member {
                name: DeviceName::try_from("laptop").unwrap()
            }
        );
        // Same claimed domain, other key: another organization, which
        // joining adds.
        let other = InvitePreview::new(&link, &device(8, "acme.example"), &none).membership;
        assert_eq!(
            other,
            Membership::Other {
                domain: OrgDomain::try_from("acme.example").unwrap()
            }
        );
        assert_eq!(other.admits_join(), Ok(()));
        // A dormant saved network of the link's organization is E06.
        let saved = Networks {
            networks: vec![NetworkInfo {
                id: link.org_key().org_id(),
                label: NetworkLabel::try_from("Trabajo").unwrap(),
                org_name: None,
                domain: OrgDomain::try_from("acme.example").unwrap(),
                account: None,
                device_name: DeviceName::try_from("portatil").unwrap(),
                state: NetworkState::Dormant,
                last_active: None,
                attention: false,
                coordinator: "192.0.2.1:7447".parse().unwrap(),
                added: 1_000,
                checked: None,
                revoked_at: None,
            }],
            active: None,
        };
        let member = InvitePreview::new(&link, &device(8, "home.example"), &saved).membership;
        assert_eq!(
            member.admits_join(),
            Err(JoinError::AlreadyMember {
                name: DeviceName::try_from("portatil").unwrap()
            })
        );
    }

    #[test]
    fn network_requests_are_classified() {
        let id = acequia_core::OrgSigningKey::from_secret(&[4; 32])
            .public_key()
            .org_id();
        assert_eq!(Request::Networks.access(), Access::Read);
        assert_eq!(Request::CheckNetwork { id }.access(), Access::Read);
        for change in [
            Request::SwitchNetwork {
                id,
                confirmed: false,
            },
            Request::CancelSwitch,
            Request::RenameNetwork {
                id,
                label: NetworkLabel::try_from("Casa").unwrap(),
            },
            Request::RemoveNetwork { id, leave: true },
        ] {
            assert_eq!(change.access(), Access::Change, "{}", change.name());
            let bytes = crate::codec::encode(&change).unwrap();
            assert_eq!(
                crate::codec::decode::<Request>(&bytes, crate::MAX_REQUEST_BYTES).unwrap(),
                change
            );
        }
    }

    #[test]
    fn admin_requests_have_a_larger_bound() {
        assert_eq!(Request::Status.max_len(), crate::MAX_REQUEST_BYTES);
        assert_eq!(
            Request::Admin(Box::new(AdminCall::Roles)).max_len(),
            crate::MAX_ADMIN_REQUEST_BYTES
        );
        let request = Request::Admin(Box::new(AdminCall::Rules {
            filter: acequia_core::control::admin::RuleFilter::All,
            query: "web".to_owned(),
            cursor: 0,
        }));
        let bytes = crate::codec::encode(&request).unwrap();
        assert_eq!(
            crate::codec::decode::<Request>(&bytes, crate::MAX_ADMIN_REQUEST_BYTES).unwrap(),
            request
        );
    }

    #[test]
    fn peers_pings_and_networks_round_trip() {
        let org = acequia_core::OrgSigningKey::from_secret(&[3; 32])
            .public_key()
            .org_id();
        let id = DeviceId::new(org, acequia_core::LocalId::from([4; 16]));
        let peer = PeerInfo {
            id,
            name: DeviceName::try_from("db").unwrap(),
            fqdn: Some("db.acme.example".to_owned()),
            ipv6: acequia_core::OrgPrefix::device_address(id),
            ipv4: Some(Ipv4Addr::new(100, 64, 0, 9)),
            online: true,
            on_demand: false,
            owner: Some("ana".to_owned()),
            groups: vec!["devs".to_owned(), "ñandú".to_owned()],
            path: PeerPath::Relayed,
            rtt: Some(Duration::from_micros(1_250)),
        };
        let page: Response = Ok(Reply::Peers(PeerPage {
            netmap_version: 3,
            total: 1,
            offset: 0,
            peers: vec![peer],
        }));
        let pong: Response = Ok(Reply::Pong(Pong {
            rtt: Some(Duration::from_millis(12)),
            path: PeerPath::Direct,
        }));
        let silent: Response = Ok(Reply::Pong(Pong {
            rtt: None,
            path: PeerPath::None,
        }));
        let networks: Response = Ok(Reply::Networks(Box::new(Networks {
            networks: vec![NetworkInfo {
                id: org,
                label: NetworkLabel::try_from("Trabajo").unwrap(),
                org_name: None,
                domain: OrgDomain::try_from("acme.example").unwrap(),
                account: Some("ana".to_owned()),
                device_name: DeviceName::try_from("portatil").unwrap(),
                state: NetworkState::Revoked,
                last_active: Some(5),
                attention: false,
                coordinator: "[2001:db8::1]:7447".parse().unwrap(),
                added: 1,
                checked: Some(2),
                revoked_at: Some(3),
            }],
            active: None,
        })));
        for response in [page, pong, silent, networks] {
            let bytes = crate::codec::encode(&response).unwrap();
            assert_eq!(
                crate::codec::decode::<Response>(&bytes, crate::MAX_MESSAGE_BYTES as usize)
                    .unwrap(),
                response
            );
        }
        let echo = Request::Ping { peer: id };
        assert_eq!(echo.access(), Access::Read);
        let bytes = crate::codec::encode(&echo).unwrap();
        assert_eq!(
            crate::codec::decode::<Request>(&bytes, crate::MAX_REQUEST_BYTES).unwrap(),
            echo
        );
    }
}
