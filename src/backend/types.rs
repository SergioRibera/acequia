//! Data the screens show. Shapes follow the boards and, for access rules,
//! the implementation contract of `design/policy-editor.md`.

use std::fmt;

use acequia_core::ClientVersion;
use acequia_i18n::t;

pub use acequia_core::control::{Reauthentication, Suspension};

mod analytics;
mod asks;
mod collected;
mod dns_lists;
mod dns_rules;
mod integrations;
mod networks;
mod scim;

pub use acequia_ipc::SessionEnd;
pub use analytics::*;
pub use asks::*;
pub use collected::{Collected, CollectedDomain, collected, collected_text, rise_text};
pub use dns_lists::*;
pub use dns_rules::*;
pub use integrations::*;
pub use networks::*;
pub use scim::*;

macro_rules! ids {
    ($($name:ident),*) => {$(
        #[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Default)]
        pub struct $name(pub u32);
    )*};
}

ids!(
    DeviceId, UserId, GroupId, RuleId, RequestId, InviteId, ShareId, TokenId, WebhookId, AskId
);

/// Seconds elapsed since an event, rendered as "hace 2 h" or "2 h ago".
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct Ago(pub u64);

impl fmt::Display for Ago {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = self.0;
        match s {
            0..=59 => f.write_str(t!("ago-now")),
            60..=3_599 => f.write_str(&t!("ago-minutes", n = s / 60)),
            3_600..=86_399 => f.write_str(&t!("ago-hours", n = s / 3_600)),
            86_400..=172_799 => f.write_str(t!("ago-yesterday")),
            _ => f.write_str(&t!("ago-days", n = s / 86_400)),
        }
    }
}

/// Kind of device, which picks its icon.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum DeviceKind {
    #[default]
    Laptop,
    Server,
    Phone,
}

/// How a peer is reached right now. Each state has its own shape; a
/// latency or a time is shown only when it was measured.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PeerPath {
    /// A session straight to it.
    Direct {
        latency_ms: Option<u32>,
    },
    /// A session through a relay.
    Relay {
        region: Option<String>,
        latency_ms: Option<u32>,
    },
    /// Online with the coordinator; no session with it yet (the first
    /// packet opens one).
    Online,
    Connecting,
    Offline {
        since: Option<Ago>,
    },
    Blocked,
    /// Nothing is known about how it is reached (a directory listing).
    Unknown,
}

impl PeerPath {
    #[must_use]
    pub const fn reachable(&self) -> bool {
        matches!(
            self,
            Self::Direct { .. } | Self::Relay { .. } | Self::Online
        )
    }
}

/// One row of the peer list.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Peer {
    pub id: DeviceId,
    pub name: String,
    pub kind: DeviceKind,
    pub owner: String,
    pub groups: Vec<String>,
    pub this_device: bool,
    pub path: PeerPath,
}

/// Everything the device screen shows.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PeerDetail {
    pub peer: Peer,
    /// Empty when unknown.
    pub os: String,
    /// When it was last seen, when known.
    pub seen: Option<Ago>,
    pub fqdn: String,
    pub ipv6: String,
    pub ipv4: Option<String>,
    /// What the viewer may use on it, e.g. "TCP 22, 443".
    pub access: Option<PeerAccess>,
    /// Whether the viewer may reach it at all, when known (without the
    /// ports and rule, which members are not told).
    pub allowed: Option<bool>,
    /// The viewer's groups, named when explaining a block.
    pub my_groups: Vec<String>,
    /// Why the posture blocks access, when it does.
    pub posture_block: Option<SelfExplanation>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PeerAccess {
    pub ports: String,
    pub rule_from: String,
    pub rule_to: String,
}

/// State of the connection card.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Connection {
    Connected,
    Connecting {
        peers: u32,
    },
    /// Tunnel up, coordinator unreachable: known peers keep working.
    Degraded,
    Disconnected,
    ServiceDown {
        retry_in: u32,
    },
    /// The coordinator ended this device's session for good.
    SessionEnded(SessionEnd),
}

impl Connection {
    #[must_use]
    pub const fn wants_up(&self) -> bool {
        matches!(
            self,
            Self::Connected | Self::Connecting { .. } | Self::Degraded
        )
    }
}

/// Where this device stands with an organization.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Enrollment {
    /// No network joined yet: onboarding.
    None,
    /// Registered, waiting for an admin (O6).
    Pending {
        device: String,
        code: String,
    },
    Enrolled,
    /// The desktop service is not installed (O7).
    ServiceMissing,
}

/// The status block at the top of Red.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts the service reports, each with a screen of its own"
)]
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Status {
    pub enrollment: Enrollment,
    pub connection: Connection,
    pub org: String,
    pub device: String,
    pub ipv6: String,
    pub initials: String,
    pub exit_node: Option<ExitChoice>,
    /// The exit node is gone and this device keeps internet traffic from
    /// leaving without it (the kill switch).
    pub internet_blocked: bool,
    /// Names the DNS filter blocked in the last 24 hours, when known.
    pub dns_blocked_day: Option<u32>,
    pub dns_active: bool,
    /// Present when the viewer holds an admin role.
    pub admin: Option<AdminRoles>,
    pub pending_approvals: u32,
    pub version: String,
    /// While a registration waits for the coordinator or the device is not
    /// connected yet: the last error the node met (it keeps retrying).
    pub registration_problem: Option<String>,
    /// The organization keeps this connection on ("Conexión bloqueada"):
    /// disconnecting, logging out and leaving the network are refused.
    pub locked: bool,
    /// Whether the organization asks this device's person to sign in
    /// again, and by when.
    pub reauthentication: Reauthentication,
    /// This device's person is suspended: it stays registered and outside
    /// the network until an administrator restores their access.
    pub suspended: bool,
    /// The organization keeps the DNS filter on.
    pub dns_filter_locked: bool,
}

/// How often devices prove their person again, as owners set it, and the
/// devices close to losing access or past it.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct ReauthSettings {
    /// Days between proofs; 0 is off.
    pub period_days: u16,
    /// Days people are told in advance.
    pub warning_days: u16,
    /// Devices of people without a sign-in provider expire too, and an
    /// admin renews them; otherwise they never expire.
    pub admin_renews: bool,
    pub exempt_groups: Vec<GroupId>,
    /// Devices exempt by name (set from the coordinator).
    pub exempt_devices: u32,
    /// Sign-in providers of the network.
    pub providers: u32,
    /// The devices due soonest.
    pub devices: Vec<ReauthDevice>,
}

/// A device about to lose access, or without it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ReauthDevice {
    pub id: DeviceId,
    pub name: String,
    pub owner: String,
    /// When it loses access (Unix seconds).
    pub due: i64,
    pub expired: bool,
}

/// Roles the viewer holds (design/policy-editor.md 3.1).
#[expect(
    clippy::struct_excessive_bools,
    reason = "a person may hold any combination of the four roles"
)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct AdminRoles {
    pub owner: bool,
    pub network: bool,
    pub people: bool,
    pub auditor: bool,
}

impl AdminRoles {
    #[must_use]
    pub const fn can_change_rules(self) -> bool {
        self.owner || self.network
    }
    #[must_use]
    pub const fn can_change_people(self) -> bool {
        self.owner || self.people
    }
}

/// An exit node the member may pick.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ExitChoice {
    pub id: DeviceId,
    pub name: String,
    pub region: String,
    pub path: PeerPath,
}

/// What keeps the DNS filter on against its person's will.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DnsKeptBy {
    /// The connection lock.
    Connection,
    /// "Nadie puede apagar el filtro".
    Filter,
}

/// The DNS tab.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DnsInfo {
    pub enabled: bool,
    /// The organization keeps it on, and how; `None` when the person may
    /// turn it off.
    pub kept_on: Option<DnsKeptBy>,
    pub policy_group: String,
    pub lists: u32,
    /// Blocked in the last 24 hours.
    pub blocked_day: u32,
    /// Blocked and handled since the filter started.
    pub blocked: u32,
    pub queries: u32,
    /// What the filter blocked on this device, newest first: the first
    /// few names and whether they are recorded. `None` when this person
    /// may not read them (another account's device) or the service keeps
    /// none.
    pub history: Option<DnsHistory>,
    /// What a rule lets this person or device through to.
    pub allowed: Vec<AllowedName>,
}

/// The names the DNS filter blocked on this device, kept on the device
/// only.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct DnsHistory {
    /// Blocked names are recorded ("Guardar lo bloqueado").
    pub recording: bool,
    /// Names recorded in all.
    pub total: u32,
    /// Newest first.
    pub names: Vec<BlockedDomain>,
}

/// One name the filter blocked.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct BlockedDomain {
    pub domain: String,
    /// What blocked it.
    pub blocked_by: BlockedBy,
    /// Why the organization blocks it; may be empty.
    pub reason: String,
    /// An administrator can be asked for it.
    pub asks: bool,
    /// When it stops being blocked, in Unix seconds.
    pub until: Option<i64>,
    /// Since it was last blocked.
    pub when: Ago,
    /// Times blocked.
    pub count: u64,
}

/// What blocked a name.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum BlockedBy {
    /// A list of the organization, by its name (by where it is served
    /// from until that is known).
    List(String),
    /// A rule of this device (browsers' own DNS servers).
    Local,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Account {
    pub name: String,
    pub email: Option<String>,
    pub provider: Option<String>,
    pub initials: String,
    pub guest: bool,
    pub devices: u32,
    pub providers: Vec<String>,
}

impl Account {
    /// Whether no provider's account is behind it yet, so its person can
    /// link one: guests, and members an administrator or the first
    /// invitation created.
    #[must_use]
    pub const fn unlinked(&self) -> bool {
        self.guest || (self.email.is_none() && self.provider.is_none())
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MyDevice {
    pub id: DeviceId,
    pub name: String,
    pub kind: DeviceKind,
    pub os: String,
    pub this_device: bool,
    pub key_expires_days: Option<u32>,
    pub path: PeerPath,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Diagnostics {
    pub service: String,
    pub service_ok: bool,
    pub coordinator: String,
    /// The NAT in front of the device, when known.
    pub nat: Option<String>,
    /// The last problem the node met, if any.
    pub last_error: Option<String>,
    pub interface: String,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CoordinatorInfo {
    pub domain: String,
    pub providers: Vec<String>,
    pub invites_allowed: bool,
    /// Devices may join without an invite, as guests.
    pub open: bool,
}

/// What an invite link joins, read without contacting anyone.
///
/// The person must recognise the network before joining: a link can point
/// at any coordinator, and only the keys are checked, so the domain is the
/// link's claim and the fingerprint is what an admin can confirm.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct InviteInfo {
    /// The organization's display name, as the link claims it (never
    /// "verified").
    pub name: Option<String>,
    /// The organization domain the link names.
    pub domain: String,
    /// Short fingerprint of the organization joining pins, in groups of
    /// four hex digits (`3f9a 0c12 77de 41b0`).
    pub fingerprint: String,
    /// Coordinator endpoints (`host:port`), in the order tried.
    pub coordinators: Vec<String>,
    /// Short fingerprint of the coordinator key joining pins.
    pub coordinator_fingerprint: String,
    /// The invite's selector (`aq-rs3bbeap`), safe to show and log.
    pub invite: String,
    /// How the link relates to this device's registration.
    pub membership: InviteMembership,
}

/// How an invite link relates to this device's registration.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum InviteMembership {
    /// Not registered: the link can be joined.
    None,
    /// A registration is in progress.
    Registering,
    /// Already in the link's network, as this device name.
    Member { device: String },
    /// Another network (this domain) is active (E05): joining adds the
    /// link's network, switching to it or not.
    Other { domain: String },
    /// As many networks are saved as a device keeps (N20).
    TooMany { saved: u32, limit: u32 },
}

/// Why joining with an invite failed: one variant per error board of
/// design/invites.md.
#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
pub enum JoinProblem {
    /// E01.
    #[error("{}", t!("error-join-expired"))]
    Expired,
    /// E02.
    #[error("{}", t!("error-join-used-up"))]
    UsedUp,
    /// E03.
    #[error("{}", t!("error-join-revoked"))]
    Revoked,
    /// E04: the coordinator answered with another key; fingerprints as
    /// [`InviteInfo::fingerprint`].
    #[error("{}", t!("error-join-key-mismatch"))]
    KeyMismatch {
        key: PinnedKey,
        expected: String,
        /// Not known when the handshake failed (coordinator key).
        received: Option<String>,
    },
    /// E05.
    #[error("{}", t!("error-join-other-network", domain = domain))]
    OtherNetwork { domain: String },
    /// E06.
    #[error("{}", t!("error-join-already-member", device = device))]
    AlreadyMember { device: String },
    /// E07: the link is damaged, or the coordinator knows no such invite.
    #[error("{}", t!("error-join-damaged"))]
    Damaged,
    /// E08.
    #[error("{}", t!("error-join-newer-version"))]
    NewerVersion,
    /// N20: as many networks are saved as a device keeps.
    #[error("{}", t!("error-join-too-many-networks", limit = limit))]
    TooManyNetworks { saved: u32, limit: u32 },
    /// The coordinator did not register the device within the app's wait;
    /// `reason` is the last error the node met while retrying.
    #[error("{}", t!("error-join-no-answer"))]
    NoAnswer { reason: Option<String> },
}

/// Which key of an invite link did not match.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PinnedKey {
    /// The coordinator's transport key.
    Coordinator,
    /// The organization key.
    Organization,
}

/// An invite link the operating system handed to the app (see
/// [`super::links`]).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IncomingInvite {
    /// The link as received; pass it to `inspect_invite` and `join`. It
    /// carries the invite secret: never log or display it whole.
    pub link: String,
    /// Where it came from, when the platform says.
    pub source: Option<String>,
}

/// One device posture check (design/policy-editor.md 2.7).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
pub enum PostureCheck {
    OsCurrent,
    DiskEncrypted,
    ScreenLock,
    Firewall,
    ClientVersion,
}

impl PostureCheck {
    pub const ALL: [Self; 5] = [
        Self::OsCurrent,
        Self::DiskEncrypted,
        Self::ScreenLock,
        Self::Firewall,
        Self::ClientVersion,
    ];

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::OsCurrent => t!("backend-system-up-to-date"),
            Self::DiskEncrypted => t!("backend-disk-encrypted"),
            Self::ScreenLock => t!("backend-screen-lock"),
            Self::Firewall => t!("backend-system-firewall-on"),
            Self::ClientVersion => t!("backend-acequia-version"),
        }
    }

    /// Lower-case form used inside sentences.
    #[must_use]
    pub fn phrase(self) -> &'static str {
        match self {
            Self::OsCurrent => t!("backend-system-up-to-date-2"),
            Self::DiskEncrypted => t!("backend-disk-encrypted-2"),
            Self::ScreenLock => t!("backend-screen-lock-2"),
            Self::Firewall => t!("backend-firewall-on"),
            Self::ClientVersion => t!("backend-acequia-up-to-date"),
        }
    }

    /// What the person does to meet it.
    #[must_use]
    pub fn how_to(self) -> &'static str {
        match self {
            Self::OsCurrent => t!("backend-install-system-s-pending-updates"),
            Self::DiskEncrypted => t!("backend-encrypt-system-disk-luks-filevault-or"),
            Self::ScreenLock => t!("backend-turn-on-screen-lock-with-password"),
            Self::Firewall => t!("backend-turn-on-system-firewall"),
            Self::ClientVersion => t!("backend-update-acequia"),
        }
    }
}

/// This app's version, the minimum a new version requirement asks for.
#[must_use]
pub fn app_version() -> ClientVersion {
    env!("CARGO_PKG_VERSION").parse().unwrap_or_default()
}

/// Why the member cannot reach something (P28).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SelfExplanation {
    pub target: String,
    pub unmet: Vec<PostureCheck>,
    pub how_to: String,
    pub schedule: Option<String>,
}

/// Something the app tells the person (OS notification or snackbar).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Notice {
    pub id: String,
    pub title: String,
    pub body: String,
    pub action: Option<String>,
    pub link: String,
    pub channel: NoticeChannel,
}

/// Where a [`Notice`] goes (design/policy-editor.md 3.4).
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum NoticeChannel {
    /// The person must act or loses something: an OS notification even
    /// while the app is open.
    Os,
    /// An OS notification when the app is in the background, a snackbar
    /// otherwise.
    #[default]
    Adaptive,
    /// Feedback inside the app only.
    Snackbar,
    /// The phone's tunnel already told the OS; a snackbar when the person
    /// turned notifications off.
    Tunnel,
}

// ---------------------------------------------------------------- admin

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct AdminOverview {
    pub approvals: u32,
    pub active_invites: u32,
    pub users: u32,
    pub groups: u32,
    pub rules: u32,
    pub requests: u32,
    /// Lists the DNS profiles hold, each counted once.
    pub dns_lists: u32,
    /// Relays and coordinators with a warning; `None` when the backend
    /// does not know.
    pub infra_warnings: Option<u32>,
    /// Identity providers; `None` when the backend cannot list them.
    pub providers: Option<u32>,
    /// Federated organizations; `None` when federation is not offered.
    pub federations: Option<u32>,
    /// Asks of members without an answer; `None` when the viewer does not
    /// see them.
    pub asks: Option<u32>,
    /// Approved exit nodes.
    pub exit_nodes: u32,
    pub shares: u32,
}

/// Something the interface offers only when the backend can do it. A
/// control whose feature is missing is hidden or disabled with a reason,
/// never shown working.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Feature {
    /// "Acceso a mi red local" while using an exit node (M13).
    LocalNetwork,
    /// "Pedir acceso" to a peer (M12).
    RequestAccess,
    /// Asking an admin to unblock a domain (M14).
    RequestUnblock,
    /// "Aprobar a miembros con cuenta" (A03, A04).
    ApproveMembers,
    /// Suspending and reactivating a person (A09).
    SuspendUser,
    /// "Pedir que la actualice" on an out-of-date request (P15).
    AskUpdate,
    /// Installing the service from the app (O7).
    InstallService,
    /// Identity providers (A19, A20).
    IdentityProviders,
    /// Adding and changing identity providers, and whether people may join
    /// without one, from the app (A20).
    EditIdentityProviders,
    /// Federation with other organizations (A21, A22).
    Federation,
    /// API tokens and webhooks (design/integrations.md, page 10).
    Integrations,
    /// Organization analytics (docs/analytics.md).
    Analytics,
    /// The organization's directory over SCIM (S01 to S12).
    Scim,
}

/// Organization settings (owners change them).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OrgSettings {
    /// Posture reports older than this many hours count as failing.
    pub posture_stale_hours: u32,
    /// Change requests expire after this many days.
    pub request_expiry_days: u32,
    /// People admins may create API tokens of their own role.
    pub people_admins_create_tokens: bool,
    /// "Conexión bloqueada": members cannot turn their connection off.
    pub lock_connection: bool,
    /// The lock leaves out whoever holds a role.
    pub lock_exempts_admins: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceApproval {
    pub device: DeviceId,
    pub name: String,
    pub kind: DeviceKind,
    pub via: String,
    pub when: Ago,
    pub code: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InviteUses {
    One,
    Many(u32),
    Unlimited,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InviteState {
    Active,
    Used,
    Expired,
    Revoked,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Invite {
    pub id: InviteId,
    pub code: String,
    /// The invite link (code, coordinator and keys in one URL, for a QR
    /// code or a tap), only right after creation and only when the
    /// coordinator has public endpoints configured. A secret, like `code`.
    pub link: Option<String>,
    pub target: String,
    pub groups: Vec<String>,
    pub used: u32,
    pub uses: InviteUses,
    pub expires_days: i32,
    pub state: InviteState,
    pub needs_approval: bool,
}

/// Whose devices an invite registers (I01 and I02).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum InviteFor {
    /// A new placeholder user with this name; it keeps its devices when
    /// the person later signs in.
    NewPerson(String),
    /// Someone already in the network.
    Existing(UserId),
    /// A fresh anonymous guest per use.
    Guest,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewInvite {
    pub target: InviteFor,
    /// Groups the registered devices join (I03).
    pub groups: Vec<GroupId>,
    pub uses: InviteUses,
    pub expires_days: u32,
    pub needs_approval: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UserState {
    Active,
    Guest,
    Suspended,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UserSummary {
    pub id: UserId,
    pub name: String,
    pub email: Option<String>,
    pub initials: String,
    pub devices: u32,
    pub admin: bool,
    pub groups: Vec<String>,
    pub state: UserState,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct UserDetail {
    pub summary: UserSummary,
    pub provider: Option<String>,
    pub since: String,
    pub invite: Option<String>,
    pub joined: Ago,
    pub devices: Vec<MyDevice>,
}

/// A person joining or leaving a group.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MembershipChange {
    pub group: GroupId,
    pub user: UserId,
    pub join: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GroupSummary {
    pub id: GroupId,
    pub name: String,
    pub people: u32,
    pub devices: u32,
    pub rules: u32,
    /// Only an owner may hand this group out (it holds admin roles).
    pub owner_only: bool,
}

/// Part of a list, with whether there may be more after it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub more: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct GroupDetail {
    pub summary: GroupSummary,
    pub zone: String,
    /// The first people and devices in it, by name.
    pub members: Vec<String>,
    pub members_total: u32,
    /// Whose directory decides who is in it (S12).
    pub managed_by: Option<String>,
    pub rules: Vec<Rule>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct InfraNode {
    pub name: String,
    pub detail: String,
    pub path: PeerPath,
    pub exit: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Infrastructure {
    pub coordinators: Vec<InfraNode>,
    pub relays: Vec<InfraNode>,
    pub warning: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Provider {
    pub name: String,
    pub detail: String,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct IdentitySettings {
    pub providers: Vec<Provider>,
    pub invites_without_account: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewProvider {
    pub name: String,
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Federation {
    pub domain: String,
    pub detail: String,
    pub active: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FederationPreview {
    pub domain: String,
    pub fingerprint: String,
    pub shareable: Vec<(GroupId, String)>,
}

// ---------------------------------------------------------- access rules

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Effect {
    #[default]
    Allow,
    Block,
}

/// What a selector can name (contract 9.1 `Target`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Target {
    Org {
        name: String,
        devices: u32,
    },
    Group {
        id: GroupId,
        name: String,
        people: u32,
        devices: u32,
    },
    User {
        id: UserId,
        name: String,
        devices: u32,
    },
    Device {
        id: DeviceId,
        name: String,
        owner: String,
    },
    OwnDevices,
    Internet {
        exit: DeviceId,
        name: String,
        online: bool,
        place: String,
    },
    Shared {
        share: ShareId,
        name: String,
        partner: String,
        ports: String,
    },
    /// A reference whose entity no longer exists.
    Missing {
        name: String,
    },
}

impl Target {
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::Org { .. } => t!("backend-whole-organization").into(),
            Self::Group { name, .. }
            | Self::User { name, .. }
            | Self::Device { name, .. }
            | Self::Shared { name, .. } => name.clone(),
            Self::OwnDevices => t!("backend-their-own-devices").into(),
            Self::Internet { name, .. } => t!("backend-internet-through", name = name),
            Self::Missing { name } => t!("backend-deleted", name = name),
        }
    }

    #[must_use]
    pub const fn kind(&self) -> TargetKind {
        match self {
            Self::Group { .. } => TargetKind::Groups,
            Self::User { .. } => TargetKind::People,
            Self::Device { .. } => TargetKind::Devices,
            _ => TargetKind::All,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum TargetKind {
    #[default]
    All,
    Groups,
    People,
    Devices,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PickScope {
    Who,
    Reaches,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Selector {
    pub any_of: Vec<Target>,
    pub except: Vec<Target>,
}

impl Selector {
    /// Takes one out, counting the exceptions after everyone else.
    pub fn remove(&mut self, index: usize) {
        if index < self.any_of.len() {
            self.any_of.remove(index);
        } else if index - self.any_of.len() < self.except.len() {
            self.except.remove(index - self.any_of.len());
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Protocol {
    Tcp,
    Udp,
    Icmp,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PortRange {
    pub protocol: Protocol,
    pub from: u32,
    pub to: u32,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Schedule {
    /// Monday first.
    pub days: [bool; 7],
    pub from: (u8, u8),
    pub to: (u8, u8),
    pub zone: String,
}

impl Schedule {
    /// As the coordinator takes it.
    #[must_use]
    pub fn to_spec(&self) -> acequia_core::control::admin::ScheduleSpec {
        let days = self
            .days
            .iter()
            .enumerate()
            .filter(|(_, on)| **on)
            .fold(0u8, |bits, (bit, _)| bits | (1 << bit));
        let minutes = |(h, m): (u8, u8)| u16::from(h) * 60 + u16::from(m);
        acequia_core::control::admin::ScheduleSpec {
            days,
            from: minutes(self.from),
            to: minutes(self.to),
            zone: self.zone.clone(),
        }
    }
}

impl From<&acequia_core::control::admin::ScheduleSpec> for Schedule {
    fn from(spec: &acequia_core::control::admin::ScheduleSpec) -> Self {
        let mut days = [false; 7];
        for (bit, day) in days.iter_mut().enumerate() {
            *day = spec.days & (1 << bit) != 0;
        }
        let time = |minutes: u16| {
            (
                u8::try_from(minutes / 60).unwrap_or(0),
                u8::try_from(minutes % 60).unwrap_or(0),
            )
        };
        Self {
            days,
            from: time(spec.from),
            to: time(spec.to),
            zone: spec.zone.clone(),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RuleKind {
    Visual,
    Advanced,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PendingAction {
    Enable,
    Disable,
    Edit,
    Delete,
}

impl PendingAction {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Enable => t!("backend-pending-turn-on"),
            Self::Disable => t!("backend-pending-turn-off"),
            Self::Edit => t!("backend-pending-edit"),
            Self::Delete => t!("backend-pending-delete"),
        }
    }
}

/// Contract 9.1 `Rule`, with the counts the list shows.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Rule {
    pub id: RuleId,
    pub name: String,
    pub description: String,
    pub effect: Effect,
    pub enabled: bool,
    pub who: Selector,
    pub reaches: Selector,
    pub ports: Vec<PortRange>,
    pub schedule: Option<Schedule>,
    pub requires: Vec<PostureCheck>,
    /// The oldest acequia [`PostureCheck::ClientVersion`] takes, when
    /// `requires` has it.
    pub client_version: ClientVersion,
    pub kind: RuleKind,
    pub source: Option<String>,
    pub version: u64,
    pub devices: u32,
    pub pending: Option<(RequestId, PendingAction)>,
    /// Set when a reference no longer exists.
    pub error: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum RuleFilter {
    #[default]
    All,
    Blocks,
    Errors,
    Pending,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RuleList {
    pub rules: Vec<Rule>,
    pub requests_to_approve: u32,
    pub read_only: bool,
    pub single_admin: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SearchHit {
    pub target: Target,
    pub detail: String,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SearchResults {
    pub hits: Vec<SearchHit>,
    pub total: u32,
    pub shortcuts: Vec<SearchHit>,
    pub exits: Vec<SearchHit>,
    pub partners: Vec<SearchHit>,
}

/// One change per request and version (contract 9.1 `Change`).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Change {
    RuleCreate(Box<Rule>),
    RuleUpdate { before: Box<Rule>, after: Box<Rule> },
    RuleDelete(Box<Rule>),
    RuleEnable { rule: Box<Rule>, enabled: bool },
    Undo { version: u64 },
    Restore { version: u64 },
}

impl Change {
    /// The rule the review card shows.
    #[must_use]
    pub fn rule(&self) -> Option<&Rule> {
        match self {
            Self::RuleCreate(rule)
            | Self::RuleDelete(rule)
            | Self::RuleUpdate { after: rule, .. }
            | Self::RuleEnable { rule, .. } => Some(rule),
            Self::Undo { .. } | Self::Restore { .. } => None,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Warning {
    NoEffect {
        covered_by: String,
    },
    Overridden {
        by: String,
    },
    NoDeviceMeetsRequirements,
    PeerBudget {
        device: String,
        peers: u32,
        cap: u32,
    },
    TooManyExceptions,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Impact {
    pub gain: u32,
    pub lose: u32,
    pub connected_losing: u32,
    pub updated: u32,
    pub max_outbound: Option<(String, u32, i32)>,
    pub examples: Vec<(String, String, String)>,
    pub warnings: Vec<Warning>,
    pub wins_over: Vec<Rule>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Field {
    Who,
    Reaches,
    Ports,
    Schedule,
    Name,
    /// The names of a DNS rule.
    Domains,
    /// When a DNS rule ends.
    Until,
    /// A webhook's URL.
    Url,
    /// A webhook's events.
    Events,
    /// A token's scopes.
    Scopes,
    /// A token's client networks.
    Networks,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct FieldError {
    pub field: Field,
    pub message: String,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DiffRow {
    pub field: String,
    pub before: String,
    pub after: String,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Preview {
    pub impact: Impact,
    pub errors: Vec<FieldError>,
    pub diff: Vec<DiffRow>,
    /// Approval applies: the role has more than one member.
    pub needs_approval: bool,
    pub approvers: Vec<(String, String)>,
    pub role: String,
    pub role_members: u32,
    pub base_version: u64,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Submitted {
    Applied {
        version: u64,
    },
    Requested {
        id: RequestId,
        approver: String,
    },
    /// An existing request now asks for the edited change; approvers are
    /// told again.
    Updated {
        id: RequestId,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Mailbox {
    #[default]
    ToApprove,
    Mine,
    Closed,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RequestStatus {
    Pending,
    Approved,
    Rejected,
    Withdrawn,
    Expired,
    Stale,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ChangeRequest {
    pub id: RequestId,
    pub author: String,
    pub author_initials: String,
    pub when: Ago,
    pub summary: String,
    pub status: RequestStatus,
    pub gain: u32,
    pub lose: u32,
    pub mine: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RequestDetail {
    pub request: ChangeRequest,
    pub note: String,
    pub change: Change,
    pub diff: Vec<DiffRow>,
    pub impact: Impact,
    pub current_version: u64,
    /// Moves with every update by the author; approving or rejecting
    /// names the one reviewed.
    pub revision: u64,
    /// For stale requests: what the newer version did to the same field.
    pub stale: Option<StaleInfo>,
    pub decided_by: Option<String>,
    pub reason: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StaleInfo {
    pub by: String,
    pub version: u64,
    pub today: DiffRow,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Moment {
    Now,
    At(String),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Verdict {
    Allowed,
    BlockedByRule,
    NoRule,
    NotNow,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Condition {
    Met(String),
    OutsideSchedule(String),
    Unmet(String),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Explanation {
    pub verdict: Verdict,
    pub summary: String,
    pub deciding: Vec<Rule>,
    pub overridden: Vec<Rule>,
    pub path: Vec<String>,
    pub conditions: Vec<Condition>,
    pub moment_label: String,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub enum HistoryFilter {
    #[default]
    All,
    Mine,
    Rule(RuleId),
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PolicyVersion {
    pub version: u64,
    pub author: String,
    pub when: String,
    pub summary: String,
    pub approver: Option<String>,
    pub note: Option<String>,
    pub lose: u32,
    pub gain: u32,
    pub current: bool,
    pub rule: Option<Rule>,
    pub requested_at: String,
    pub approved_at: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Role {
    Owner,
    NetworkAdmin,
    PeopleAdmin,
    Auditor,
}

impl Role {
    pub const ALL: [Self; 4] = [
        Self::Owner,
        Self::NetworkAdmin,
        Self::PeopleAdmin,
        Self::Auditor,
    ];

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Owner => t!("backend-owner"),
            Self::NetworkAdmin => t!("backend-network-admin"),
            Self::PeopleAdmin => t!("backend-people-admin"),
            Self::Auditor => t!("backend-auditor"),
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RoleSummary {
    pub role: Role,
    pub description: String,
    pub members: u32,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RoleMember {
    pub user: UserId,
    pub name: String,
    pub initials: String,
    pub detail: String,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RoleDetail {
    pub role: Role,
    pub members: Vec<RoleMember>,
    pub permissions: Vec<String>,
    pub can_assign: bool,
}

/// Where an exit node's advertisement stands.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ExitApproval {
    /// Waiting for a network admin (a new region asks again).
    Pending,
    /// Rules may name it.
    Approved,
    /// Turned down; it stays rejected until a new region is advertised.
    Rejected,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ExitNodeAdmin {
    pub device: DeviceId,
    pub name: String,
    pub detail: String,
    pub approval: ExitApproval,
    pub online: bool,
    pub latency_ms: Option<u32>,
    pub users_now: u32,
    pub rules: u32,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Share {
    pub id: ShareId,
    pub group: String,
    pub partner: String,
    pub ports: String,
    pub enabled: bool,
    pub pending: bool,
    pub offered: bool,
    pub devices: u32,
    pub used_by: String,
}

/// One check as a device last reported it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PostureItem {
    pub check: PostureCheck,
    pub detail: String,
    /// `None`: not reported, or only a rule can tell (the version).
    pub meets: Option<bool>,
}

/// One check of this device, looked at now.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceCheck {
    pub check: PostureCheck,
    /// `None` when this device cannot tell; a rule counts that as unmet.
    pub meets: Option<bool>,
    /// A rule that covers this device asks for it.
    pub required: bool,
    /// The version it has and the one asked for.
    pub detail: Option<String>,
}

impl DeviceCheck {
    /// Keeps a rule from applying to this device.
    #[must_use]
    pub fn fails(&self) -> bool {
        self.required && self.meets != Some(true)
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DevicePosture {
    pub device: String,
    pub items: Vec<PostureItem>,
    /// `None`: it never reported.
    pub reported: Option<Ago>,
    /// Too old to count: every requirement fails until the next one.
    pub stale: bool,
}
