//! Control protocol between a node and the coordinator, carried over a
//! reliable zudp stream.
//!
//! Every frame is an [`Envelope`]: the protocol version as a varint, then the
//! message in [postcard](https://docs.rs/postcard) encoding. Decoding checks
//! the version before touching the body, so a peer speaking an unknown
//! version gets a typed [`DecodeError::UnsupportedVersion`], never a garbled
//! message.
//!
//! A session starts with the hello exchange, always encoded at
//! [`ProtocolVersion::HELLO`] with a layout that never changes: the node
//! sends [`ClientHello`] with the versions it speaks, the coordinator answers
//! [`ServerHello`] with the version both use from then on (or
//! [`ControlError::UnsupportedVersion`]). The node then either redeems an
//! invite ([`RedeemInvite`] → [`Registration`]) or authenticates as a known
//! device ([`Authenticate`] → [`AuthResult`]), and the coordinator streams
//! netmap snapshots and deltas that the node acknowledges. An update too
//! large for one frame arrives as a transfer of [`NetmapChunk`]s carrying a
//! [`NetmapPayload`], each acknowledged with [`ChunkAck`].
//!
//! Liveness: the node sends [`Keepalive`] probes and the coordinator echoes
//! each one back; the coordinator never probes, it closes sessions that stay
//! silent past its timeout.

pub mod admin;
pub mod analytics;
mod chunk;
mod codec;
mod device_keys;
mod dns_filter_lock;
mod dns_lists;
pub mod login;
mod on_demand;
mod reauth;
mod replica;
mod suspension;

use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

pub use chunk::{CHUNK_SIZE, NetmapChunk, NetmapPayload, PayloadError, TransferId, split};
pub use codec::{DecodeError, EncodeError, Envelope, Message, decode_value, encode_value};

pub use device_keys::{NextDeviceKey, NextDeviceKeyAnswer, RotateDeviceKey};
pub use dns_filter_lock::DnsFilterLock;
pub use dns_lists::{DnsLevel, DnsListNote, DnsLists, DnsRule, DnsRules, DnsTelling};
pub use login::{
    AppState, Enroll, EnrollVia, EnrollmentInfo, EnrollmentMode, LoginCall, LoginCode, LoginLinked,
    LoginProof, LoginRedirect, LoginRejection, LoginReply, LoginRequest, LoginResponse, LoginStart,
    LoginStarted, PkceChallenge, PkceVerifier, ProviderId, ProviderInfo, ProviderName,
};
pub use on_demand::{
    Connect, ConnectOutcome, ConnectResult, Forget, HeldPair, Incoming, Lookup, LookupAnswer,
    LookupKey, LookupResult, OnDemand, OnDemandPeer, RequestId,
};
pub use reauth::Reauthentication;
pub use replica::{
    RelayClient, RelayIntroduction, RelayedFrame, ReplicaId, ReplicaMessage, SessionClaim,
    Spending, SpendingLimit,
};
pub use suspension::Suspension;

use crate::{
    CoordinatorEndpoint, CoordinatorKey, DeviceId, DeviceName, DevicePublicKey, InviteCode, Netmap,
    NetmapDelta, NetmapVersion, OrgDomain, OrgPublicKey, PostureReport, PostureRequired,
    SignedDeviceRecord, UserId,
};

/// Version of the control protocol.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct ProtocolVersion(pub u16);

impl ProtocolVersion {
    /// The first protocol version.
    pub const V1: Self = Self(1);
    /// Version the hello exchange is always encoded at.
    pub const HELLO: Self = Self::V1;
    /// Versions this build speaks.
    pub const SUPPORTED: VersionRange = VersionRange {
        min: Self::V1,
        max: Self::V1,
    };
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "v{}", self.0)
    }
}

/// Inclusive range of protocol versions.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct VersionRange {
    /// Oldest version spoken.
    pub min: ProtocolVersion,
    /// Newest version spoken.
    pub max: ProtocolVersion,
}

impl VersionRange {
    /// Whether `version` lies in the range.
    #[must_use]
    pub fn contains(&self, version: ProtocolVersion) -> bool {
        self.min <= version && version <= self.max
    }

    /// Newest version both ranges contain.
    #[must_use]
    pub fn negotiate(&self, other: &Self) -> Option<ProtocolVersion> {
        let newest = self.max.min(other.max);
        (newest >= self.min.max(other.min)).then_some(newest)
    }
}

impl fmt::Display for VersionRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}..={}", self.min, self.max)
    }
}

/// Messages a node sends to the coordinator.
///
/// `Hello` must stay the first variant: its tag is part of the frozen hello
/// layout.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum ClientMessage {
    /// Opens the session.
    Hello(ClientHello),
    /// Registers this device with an invite code.
    Redeem(RedeemInvite),
    /// Resumes as an already registered device.
    Authenticate(Authenticate),
    /// Confirms a netmap version was applied.
    Ack(NetmapAck),
    /// Asks for a full snapshot.
    Resync(ResyncRequest),
    /// Reports the device's current underlay endpoints.
    Endpoints(EndpointReport),
    /// Liveness probe or its echo.
    Keepalive(Keepalive),
    /// Confirms one chunk of a transfer arrived.
    ChunkAck(ChunkAck),
    /// Asks to be introduced to a peer.
    Connect(Connect),
    /// Resolves a peer the node does not hold.
    Lookup(Lookup),
    /// Ends on-demand pairs.
    Forget(Forget),
    /// An admin call ([`admin`]).
    Admin(Box<admin::AdminRequest>),
    /// The device's posture.
    Posture(PostureReport),
    /// A login call ([`login`]); answered with [`ServerMessage::Login`].
    Login(Box<LoginRequest>),
    /// Registers this device without an invite: open enrollment or a
    /// finished provider login ([`ServerMessage::Registered`]).
    Enroll(Box<Enroll>),
    /// The device leaves the organization: the coordinator revokes it
    /// (the session's transport key proved it is this device), answers
    /// [`ServerMessage::Left`] and ends the session. Sent only on an
    /// identified session.
    Leave,
    /// Closed hours of analytics, oldest first; answered with
    /// [`ServerMessage::AnalyticsAck`] once stored. Sent only to a
    /// coordinator that pushed an [`ServerMessage::AnalyticsPolicy`].
    AnalyticsReport(analytics::AnalyticsReport),
    /// The key this device moves to; answered with
    /// [`ServerMessage::NextDeviceKeyAnswer`]. Sent only to a coordinator
    /// that asked with [`ServerMessage::RotateDeviceKey`].
    NextDeviceKey(NextDeviceKey),
}

/// Messages the coordinator sends to a node.
///
/// `Hello` and `Error` must stay the first two variants: their tags are part
/// of the frozen hello layout.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum ServerMessage {
    /// Answers [`ClientHello`].
    Hello(Box<ServerHello>),
    /// A request failed.
    Error(ControlError),
    /// Answers [`RedeemInvite`]: the device is registered.
    Registered(Box<Registration>),
    /// Answers [`Authenticate`]. [`AuthResult::Rejected`] also arrives
    /// unasked when the device is revoked during a session, which then
    /// ends.
    Auth(AuthResult),
    /// Full netmap: on first sync, after a resync request, or when the node's
    /// version is unknown.
    Snapshot(Box<Netmap>),
    /// Changes since the version the node acknowledged.
    Delta(Box<NetmapDelta>),
    /// Current underlay endpoints of one peer. Session state, not part of the
    /// versioned netmap.
    PeerEndpoints(PeerEndpoints),
    /// Liveness probe or its echo.
    Keepalive(Keepalive),
    /// Part of a snapshot or delta too large for one frame.
    Chunk(NetmapChunk),
    /// Answers [`Connect`].
    ConnectResult(ConnectResult),
    /// Answers [`Lookup`].
    LookupResult(LookupResult),
    /// A device connects to the node.
    Incoming(Box<Incoming>),
    /// On-demand pairs changed or ended.
    OnDemand(OnDemand),
    /// Answers [`ClientMessage::Admin`].
    Admin(Box<admin::AdminResponse>),
    /// Something the node's user should hear about.
    Notice(Box<admin::Notice>),
    /// The posture checks to report, and how often; sent after
    /// authentication and whenever they change.
    PostureRequired(PostureRequired),
    /// The replica holding the session relays data-plane sessions; sent
    /// after registration or authentication.
    Relay(RelayOffer),
    /// Where the device stands with the organization's admins: sent after
    /// registration or authentication while it waits for approval
    /// ([`Approval::Pending`]: no netmap, relay or peers until then), and
    /// once an admin approves it ([`Approval::Approved`]: the netmap
    /// follows). A rejection is [`AuthRejection::NotApproved`].
    Approval(Approval),
    /// Answers [`ClientMessage::Login`].
    Login(Box<LoginResponse>),
    /// Answers [`ClientMessage::Leave`]: the device is revoked; the
    /// session ends.
    Left,
    /// The public control endpoints of the organization's coordinators,
    /// where the node reconnects when the replica holding its session goes
    /// away; sent after identification and whenever the set changes.
    Coordinators(CoordinatorList),
    /// The coordinator key the organization is rotating to: the node keeps
    /// it next to the pinned one and accepts either from now on, so it
    /// reaches the replicas once they serve with it. Sent after
    /// identification while a rotation is under way.
    NextCoordinatorKey(NextCoordinatorKey),
    /// What the organization collects; sent after identification and
    /// whenever it changes. Older nodes skip it and never report.
    AnalyticsPolicy(analytics::AnalyticsPolicy),
    /// Answers [`ClientMessage::AnalyticsReport`]: its hours are stored.
    AnalyticsAck(analytics::AnalyticsAck),
    /// The access rule behind each inbound rule the node holds; sent
    /// while the organization collects policy analytics, after each change.
    /// Older nodes skip it.
    RuleTags(analytics::RuleTags),
    /// The device's key is due to be replaced. Older nodes skip it and
    /// keep their key.
    RotateDeviceKey(RotateDeviceKey),
    /// Answers [`ClientMessage::NextDeviceKey`].
    NextDeviceKeyAnswer(NextDeviceKeyAnswer),
    /// When the device must prove its person again. Older nodes skip it;
    /// an expired one also gets an empty netmap.
    Reauthentication(Reauthentication),
    /// The device's person was suspended, or no longer is. Older nodes skip
    /// it; a suspended one also gets an empty netmap.
    Suspension(Suspension),
    /// The lists the node's DNS filter applies, in words. Older nodes skip
    /// it and block without explaining.
    DnsLists(DnsLists),
    /// The DNS rules for the node. Older nodes skip it and apply their
    /// netmap's lists at all hours: they block more, never less.
    DnsRules(DnsRules),
    /// Which rules of the [`ServerMessage::DnsRules`] that follows tell
    /// the person when they block a name; rules without this message
    /// before them tell nothing. Older nodes skip it.
    DnsTelling(DnsTelling),
    /// Whether the person may turn the DNS filter off. Older nodes skip it
    /// and let them.
    DnsFilterLock(DnsFilterLock),
}

/// The transport key the coordinators move to
/// ([`ServerMessage::NextCoordinatorKey`]). It arrives over the session the
/// pinned key authenticated, so it is as trustworthy as that key.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NextCoordinatorKey {
    /// The new key.
    pub key: CoordinatorKey,
}

/// The public control endpoints of an organization's coordinators
/// ([`ServerMessage::Coordinators`]), the sending replica's first. They
/// share the coordinator key the node pinned.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct CoordinatorList {
    /// Endpoints in the order to try them; a node keeps at most
    /// [`CoordinatorList::MAX`].
    pub endpoints: Vec<CoordinatorEndpoint>,
}

impl CoordinatorList {
    /// Endpoints a node keeps from one list; the rest are ignored.
    pub const MAX: usize = 16;
}

/// Whether an admin admitted the device ([`ServerMessage::Approval`]).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
pub enum Approval {
    /// Registered with an invitation that requires approval; nobody
    /// decided yet.
    Pending,
    /// Part of the network.
    #[default]
    Approved,
}

/// First message of a session.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ClientHello {
    /// Protocol versions the node speaks.
    pub versions: VersionRange,
}

/// The coordinator's answer to [`ClientHello`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ServerHello {
    /// Version both sides use for the rest of the session.
    pub version: ProtocolVersion,
    /// Organization key; a registered node checks it against the key it
    /// pinned at registration.
    pub org_key: OrgPublicKey,
    /// Organization domain.
    pub domain: OrgDomain,
}

/// Registers the sending device with an invite code.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RedeemInvite {
    /// The code an admin issued.
    pub code: InviteCode,
    /// Host name the device asks for.
    pub name: DeviceName,
    /// The device's data-plane public key.
    pub public_key: DevicePublicKey,
    /// Outbound peers the node accepts ahead of time (see
    /// [`Authenticate::outbound_budget`]).
    pub outbound_budget: u32,
}

/// The device's identity after redeeming an invite.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Registration {
    /// The device record, signed by the organization.
    pub record: SignedDeviceRecord,
    /// User the device is registered under (a placeholder until its owner
    /// logs in).
    pub owner: UserId,
    /// Organization key to pin.
    pub org_key: OrgPublicKey,
    /// Organization domain, the DNS suffix of every device.
    pub domain: OrgDomain,
}

/// Resumes a session as a registered device. The transport authenticates the
/// device's static key; the coordinator checks it matches this device.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Authenticate {
    /// The device.
    pub device: DeviceId,
    /// Netmap version the node holds, if any, so the coordinator can answer
    /// with a delta instead of a snapshot.
    pub netmap: Option<NetmapVersion>,
    /// Outbound peers the node accepts ahead of time, from its own
    /// configuration; the coordinator caps it with its own. A node that
    /// may connect to more devices gets a lazy netmap
    /// ([`crate::OutboundMode::Lazy`]).
    pub outbound_budget: u32,
    /// The on-demand pairs the node held when its last session ended; the
    /// coordinator revalidates them before anything else.
    pub on_demand: Vec<HeldPair>,
}

/// Outcome of [`Authenticate`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum AuthResult {
    /// The device may join; netmap updates follow.
    Accepted {
        /// Current signed record (its name may have changed).
        record: Box<SignedDeviceRecord>,
        /// Current owner.
        owner: UserId,
    },
    /// The device may not join.
    Rejected(AuthRejection),
}

/// Why a device was not authenticated.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum AuthRejection {
    /// No such device in this organization.
    UnknownDevice,
    /// The device was revoked by an admin.
    Revoked,
    /// The session key is not the device's registered key.
    KeyMismatch,
    /// An admin turned the device away while it waited for approval.
    NotApproved,
}

/// Why an invite could not be redeemed. Unknown ids and wrong secrets are
/// indistinguishable on purpose.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum InviteRejection {
    /// No invite matches the code.
    Invalid,
    /// The invite expired.
    Expired,
    /// The invite has no uses left.
    Exhausted,
    /// An admin revoked the invite.
    Revoked,
}

/// Acknowledges that the node applied a netmap version.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NetmapAck {
    /// Version now held.
    pub version: NetmapVersion,
}

/// Asks for a full snapshot.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ResyncRequest {
    /// Version the node holds, if any.
    pub have: Option<NetmapVersion>,
    /// Why the node asks.
    pub reason: ResyncReason,
}

/// Why a node asked for a snapshot.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum ResyncReason {
    /// A delta did not apply ([`crate::ApplyError`]).
    ApplyFailed,
    /// The node lost its state (restart, reinstall).
    StateLost,
    /// A user or admin asked for it.
    Requested,
}

/// Current underlay endpoints of the sending device, for hole punching.
/// Session state: never persisted or logged, so `Debug` hides the addresses.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndpointReport {
    /// Public and local `IP:port` pairs the device listens on.
    pub endpoints: Vec<SocketAddr>,
}

impl fmt::Debug for EndpointReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EndpointReport")
            .field("endpoints", &self.endpoints.len())
            .finish()
    }
}

/// Current underlay endpoints of one peer. `Debug` hides the addresses.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEndpoints {
    /// The peer.
    pub peer: DeviceId,
    /// Its endpoints; empty when it went offline.
    pub endpoints: Vec<SocketAddr>,
}

impl fmt::Debug for PeerEndpoints {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerEndpoints")
            .field("peer", &self.peer)
            .field("endpoints", &self.endpoints.len())
            .finish()
    }
}

/// Acknowledges one chunk, so the coordinator sends the next ones.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ChunkAck {
    /// The transfer.
    pub transfer: TransferId,
    /// The chunk received.
    pub index: u32,
}

/// Where the node's data plane reaches the zudp relay of the replica
/// holding its control session, the fallback path to peers it cannot reach
/// directly. The relay authenticates with the coordinator key the node
/// pinned, and admits only devices with a session on that replica.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RelayOffer {
    /// UDP port on the host the control session reached.
    pub port: u16,
}

/// Liveness probe; the receiver echoes `seq` back.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Keepalive {
    /// Sequence number chosen by the sender of the probe.
    pub seq: u64,
}

/// A request the coordinator refused.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize, thiserror::Error)]
pub enum ControlError {
    /// No protocol version in common.
    #[error("no common protocol version; the coordinator speaks {supported}")]
    UnsupportedVersion {
        /// Versions the coordinator speaks.
        supported: VersionRange,
    },
    /// The invite code was not accepted.
    #[error("invite rejected: {0:?}")]
    InviteRejected(InviteRejection),
    /// Another live device already has this name.
    #[error("device name `{name}` is taken")]
    DeviceNameTaken {
        /// The requested name.
        name: DeviceName,
    },
    /// Another live device already uses this public key.
    #[error("the device key is already registered")]
    DeviceKeyTaken,
    /// The message needs an authenticated session.
    #[error("not authenticated")]
    NotAuthenticated,
    /// The session already registered or authenticated a device.
    #[error("session already authenticated")]
    AlreadyAuthenticated,
    /// The message was not expected in the session's state.
    #[error("unexpected message")]
    UnexpectedMessage,
    /// The coordinator failed; the node should retry later.
    #[error("coordinator error; retry later")]
    Internal,
    /// The key in [`RedeemInvite`] is not the static key the transport
    /// authenticated for this session.
    #[error("the device key is not the session key")]
    KeyMismatch,
    /// [`Enroll`] was refused.
    #[error("enrollment refused: {0}")]
    EnrollRejected(LoginRejection),
}

#[cfg(test)]
mod tests;
