//! The node side of the acequia control protocol.
//!
//! A [`Session`] keeps one device connected to its organization's
//! coordinator over zudp: it pins the coordinator's key, runs the hello
//! exchange, registers with an invite code or authenticates as a known
//! device, holds the device's [`Netmap`] (applying snapshots and deltas,
//! acknowledging each version, asking for a snapshot when a delta does not
//! apply, reassembling updates that arrive in chunks), reports the device's
//! underlay endpoints and surfaces everything as [`Event`]s. It reconnects
//! with exponential backoff until it is stopped or the coordinator refuses
//! the device.
//!
//! # Peers on demand
//!
//! The netmap carries only the devices this node may connect to, and only
//! while they fit the node's budget ([`SessionConfig::outbound_budget`]);
//! above it the netmap is lazy ([`acequia_core::OutboundMode::Lazy`]) and
//! the node resolves peers with [`Session::lookup`]. Devices that connect
//! to this node arrive as [`Event::Incoming`]. [`Session::connect`] asks the
//! coordinator to introduce the node to a peer (it hands the peer an
//! [`Incoming`] and answers with the peer's endpoints).
//!
//! Peers made this way are on-demand pairs: session state, never written
//! anywhere by the coordinator. The session keeps them (bounded by
//! [`SessionConfig::max_on_demand`]), drops pairs idle for
//! [`SessionConfig::on_demand_idle`] (traffic reported with
//! [`Session::touch`] keeps them alive), re-declares them after every
//! reconnection, and reports every change as [`Event::OnDemand`]. A pair the
//! coordinator ends (the policy changed, the device was revoked) must be
//! torn down at once, like a peer a netmap delta removes.
//!
//! # Administration, notices and posture
//!
//! Admin screens call the coordinator through the session:
//! [`Session::admin`] sends any [`AdminCall`] (what a proxy such as the
//! desktop service relaying the app's IPC requests uses), and one typed
//! method per call ([`Session::rules`], [`Session::submit`],
//! [`Session::approve`], [`Session::explain`], ...) wraps it. The
//! coordinator authorises every call by the roles of the device's owner;
//! refusals arrive as [`AdminCallError::Refused`]. Calls are answered only
//! while connected ([`RequestError::Disconnected`] otherwise).
//!
//! Pushes that are not netmap events (requests to approve, decisions,
//! posture failing or fixed, exit nodes, new policy versions) arrive on
//! [`Session::notices`], a broadcast every subscriber gets; the app picks
//! an OS notification or a snackbar. The coordinator says which posture
//! checks it wants through [`Session::posture_required`]; the device
//! reports them with [`Session::report_posture`], and the last report is
//! sent again first thing after every reconnection.
//!
//! The device's X25519 static key is its identity: the transport proves it
//! to the coordinator, which checks it is the key the device registered.
//!
//! Callers persist what they need across restarts: the
//! [`Credentials::Device`] built from [`Event::Registered`] and, optionally,
//! the last netmap and on-demand pairs ([`Held`]) so the next start resumes
//! with a delta.

mod admin;
mod backoff;
pub mod dormant;
mod driver;
pub mod enroll;
#[cfg(feature = "fuzzing")]
#[doc(hidden)]
pub mod fuzzing;
mod keys;
mod on_demand;
mod reassembly;
mod resolve;
mod socket;
mod state;
mod targets;

use std::collections::BTreeSet;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use acequia_core::control::admin::{AdminCall, AdminError, AdminReply, Notice};
use acequia_core::control::analytics::{AnalyticsPolicy, AnalyticsReport, HourStamp, RuleTags};
use acequia_core::control::{
    Approval, AuthRejection, ConnectOutcome, ControlError, DecodeError, DnsFilterLock, DnsLists,
    DnsRules, EncodeError, EnrollVia, Incoming, LoginCall, LoginLinked, LoginProof, LoginRejection,
    LoginReply, LookupKey, OnDemand, OnDemandPeer, PeerEndpoints, Reauthentication, Registration,
    Suspension,
};
use acequia_core::{
    ApplyError, CoordinatorEndpoint, CoordinatorKey, DeviceId, DeviceName, DevicePublicKey,
    InviteCode, Netmap, OrgPublicKey, Peer, PeerChanges, SignedDeviceRecord, StaticKeypair, UserId,
};
use acequia_core::{PostureReport, PostureRequired};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

pub use self::resolve::{CoordinatorResolver, DEFAULT_RESOLVE_TIMEOUT, ResolveError};
pub use self::socket::{SocketHook, UnderlaySocket};

/// Default [`SessionConfig::outbound_budget`] on desktop and server
/// operating systems.
///
/// Sized from the measured per-peer cost (see the decision log): about
/// 1.7 kB of node memory steady and 6.6 µs of batched signature checking
/// per peer, so 20 000 peers cost about 33 MB and 0.13 s per full snapshot
/// (on the reference machine); snapshots that large travel in chunks.
pub const DESKTOP_OUTBOUND_BUDGET: u32 = 20_000;

/// Default [`SessionConfig::outbound_budget`] on Android and iOS.
///
/// The iOS packet tunnel extension reserves 10 MB for netmap-derived
/// state, sized against the snapshot replacement peak (the frame, the old
/// and the new netmap and DNS records at once, plus aliases), measured at
/// about 3.4 kB per peer.
pub const MOBILE_OUTBOUND_BUDGET: u32 = 2_900;

/// The default outbound budget of the platform this is built for.
#[must_use]
pub const fn default_outbound_budget() -> u32 {
    if cfg!(any(target_os = "android", target_os = "ios")) {
        MOBILE_OUTBOUND_BUDGET
    } else {
        DESKTOP_OUTBOUND_BUDGET
    }
}

/// Where and how to reach the coordinator.
#[derive(Clone, Debug)]
pub struct SessionConfig {
    /// The coordinator's UDP address, tried first.
    pub coordinator: SocketAddr,
    /// The organization's other coordinators, tried in order when the
    /// current one cannot be reached or its connection ends. The session
    /// adds the endpoints the coordinator lists
    /// ([`acequia_core::control::ServerMessage::Coordinators`]) and stays on
    /// whichever one answers; [`Session::coordinators`] has the current
    /// list for the host to keep.
    pub coordinators: Vec<CoordinatorEndpoint>,
    /// The coordinator's transport key; handshakes with any other key
    /// (but [`Self::next_coordinator_key`]) fail.
    pub coordinator_key: CoordinatorKey,
    /// The key the organization is rotating to, when a coordinator
    /// announced one ([`Event::NextCoordinatorKey`]): accepted as well, and
    /// once a coordinator presents it, it replaces
    /// [`Self::coordinator_key`] ([`Event::CoordinatorKeyChanged`]).
    pub next_coordinator_key: Option<CoordinatorKey>,
    /// This device's static key pair.
    pub keypair: StaticKeypair,
    /// The key pair the device was moving to when it last stopped
    /// ([`Session::rotate_key`]): tried first.
    pub next_keypair: Option<StaticKeypair>,
    /// The key pair before [`Self::keypair`]: tried last, for a coordinator
    /// restored to before the device replaced it.
    pub previous_keypair: Option<StaticKeypair>,
    /// Interval between keepalive probes.
    pub keepalive: Duration,
    /// Silence from the coordinator after which the session reconnects.
    pub timeout: Duration,
    /// How long the transport handshake may take.
    pub handshake_timeout: Duration,
    /// First delay before reconnecting; doubled after each failed attempt.
    pub backoff_initial: Duration,
    /// Longest delay between reconnection attempts.
    pub backoff_max: Duration,
    /// Events buffered before the session waits for the consumer.
    pub events: usize,
    /// Largest netmap update, in encoded bytes, the session reassembles
    /// from chunks; a larger transfer is refused before any of it is
    /// buffered, so a coordinator cannot make the node allocate without
    /// limit.
    pub max_netmap_bytes: usize,
    /// Outbound peers this node accepts ahead of time. The coordinator caps
    /// it with its own limit; a node that may connect to more devices gets
    /// a lazy netmap and looks peers up.
    pub outbound_budget: u32,
    /// On-demand pairs held at most; the least recently used one is
    /// forgotten to make room.
    pub max_on_demand: usize,
    /// An on-demand pair without traffic for this long is forgotten.
    pub on_demand_idle: Duration,
    /// How long a lookup that found nothing is answered from memory.
    pub negative_lookup_ttl: Duration,
    /// Small receive buffers and one decryption thread for the control
    /// socket (zudp's `RecvBufferSizes::compact`), for memory-limited
    /// processes such as the iOS packet tunnel extension.
    pub compact: bool,
    /// Runs on every control socket once it is bound: how the host keeps
    /// it out of a tunnel that holds the default route.
    pub socket_hook: Option<SocketHook>,
    /// Local address the control socket binds when it is of the
    /// coordinator's family (a host choosing one of its addresses); the
    /// unspecified address otherwise, so the routing table picks.
    pub local_address: Option<IpAddr>,
}

/// Default for [`SessionConfig::max_netmap_bytes`]: room for a netmap of
/// a few hundred thousand peers.
pub const DEFAULT_MAX_NETMAP_BYTES: usize = 64 * 1024 * 1024;

impl SessionConfig {
    /// Defaults for reaching the coordinator at `coordinator` with key
    /// `coordinator_key` as the device holding `keypair`.
    #[must_use]
    pub fn new(
        coordinator: SocketAddr,
        coordinator_key: CoordinatorKey,
        keypair: StaticKeypair,
    ) -> Self {
        Self {
            coordinator,
            coordinators: Vec::new(),
            coordinator_key,
            next_coordinator_key: None,
            keypair,
            next_keypair: None,
            previous_keypair: None,
            keepalive: Duration::from_secs(15),
            timeout: Duration::from_secs(45),
            handshake_timeout: Duration::from_secs(5),
            backoff_initial: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            events: 64,
            max_netmap_bytes: DEFAULT_MAX_NETMAP_BYTES,
            outbound_budget: default_outbound_budget(),
            max_on_demand: 4_096,
            on_demand_idle: Duration::from_mins(30),
            negative_lookup_ttl: Duration::from_secs(30),
            compact: cfg!(any(target_os = "android", target_os = "ios")),
            socket_hook: None,
            local_address: None,
        }
    }
}

/// Who the device is to the coordinator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credentials {
    /// Register with an invite code (first start).
    Invite {
        /// The code an admin issued.
        code: InviteCode,
        /// The host name the device asks for.
        name: DeviceName,
        /// The organization key to expect (from an invite link): a
        /// coordinator presenting another one is refused before the code
        /// is sent.
        org_key: Option<OrgPublicKey>,
    },
    /// Register without an invite: open enrollment or a finished provider
    /// login ([`enroll`]).
    Enroll {
        /// How.
        via: EnrollVia,
        /// The host name the device asks for.
        name: DeviceName,
        /// The organization key to expect: a coordinator presenting another
        /// one is refused before anything is sent.
        org_key: Option<OrgPublicKey>,
    },
    /// A registered device.
    Device {
        /// Its id.
        device: DeviceId,
        /// The organization key pinned at registration; a coordinator
        /// presenting another one is refused.
        org_key: OrgPublicKey,
    },
}

/// What a device held when it last stopped, to resume from.
#[derive(Clone, Debug, Default)]
pub struct Held {
    /// The last netmap: the coordinator then answers with a delta. Shared
    /// with the caller, which usually keeps it too: a delta copies it only
    /// while both still hold it.
    pub netmap: Option<Arc<Netmap>>,
    /// The on-demand pairs: re-declared and revalidated at once.
    pub on_demand: Vec<OnDemandPeer>,
}

/// What the session reports.
#[derive(Debug)]
pub enum Event {
    /// The invite was redeemed. Persist the device id and organization key
    /// (as [`Credentials::Device`]): later sessions authenticate with them.
    Registered(Box<Registration>),
    /// The device is authenticated; netmap updates follow.
    Connected {
        /// Its current signed record.
        record: Box<SignedDeviceRecord>,
        /// Its current owner.
        owner: UserId,
    },
    /// Where the device stands with the organization's admins, after
    /// [`Event::Connected`]: [`Approval::Pending`] while it waits for an
    /// admin (no netmap, relay or peers until then; it stays connected and
    /// is told again after every reconnection), [`Approval::Approved`] once
    /// an admin approved it during the session (the netmap follows). A
    /// device approved while offline is simply connected next time; one
    /// turned away stops with [`Stop::Rejected`]
    /// ([`AuthRejection::NotApproved`]).
    Approval(Approval),
    /// The netmap changed.
    Netmap {
        /// The netmap now held.
        netmap: Arc<Netmap>,
        /// The peers a delta touched; `None` for a snapshot, after which
        /// everything derived from the netmap must be rebuilt.
        changes: Option<PeerChanges>,
    },
    /// A device connects to this node: admit its key with the rules given
    /// (plus the netmap's), punch towards its endpoints. It is now an
    /// inbound on-demand pair.
    Incoming(Box<Incoming>),
    /// On-demand pairs changed: added by a lookup, updated or ended by the
    /// coordinator, forgotten when idle or to make room. Removed pairs are
    /// torn down at once.
    OnDemand(OnDemand),
    /// A peer's current underlay endpoints; empty when it went offline.
    PeerEndpoints(PeerEndpoints),
    /// The coordinator relays data-plane sessions at this address (its
    /// host, with the coordinator key): the fallback path to peers the
    /// node cannot reach directly. Sent after every identification.
    Relay(SocketAddr),
    /// The coordinators announced the key they are rotating to: keep it
    /// with the network and pass it back as
    /// [`SessionConfig::next_coordinator_key`]; it is accepted from now on.
    NextCoordinatorKey(CoordinatorKey),
    /// A coordinator authenticated with the announced next key: it is the
    /// pinned key now (replace the one kept with the network) and the old
    /// one is no longer accepted. Comes before the identification events of
    /// that connection.
    CoordinatorKeyChanged(CoordinatorKey),
    /// The device's key is due to be replaced: make a key pair, keep it
    /// where a crash cannot lose it, then hand it to
    /// [`Session::rotate_key`]. Until then nothing changes.
    KeyRotationDue {
        /// How long peers and relays go on accepting the old key after the
        /// device moved.
        overlap: Duration,
    },
    /// The coordinator does not take this next key (another device has
    /// it): throw it away. The current one stays.
    NextKeyRefused(DevicePublicKey),
    /// The coordinator accepted the device with this key, one of those in
    /// the configuration or handed to [`Session::rotate_key`]: it is the
    /// device's key now, the one used so far becomes the previous one.
    /// Comes before the [`Event::Connected`] of that connection.
    DeviceKeyChanged(DevicePublicKey),
    /// Where the proof that the device is its person's stands: when it
    /// expires, or that it has (then it stays connected without a netmap
    /// until its person signs in, [`Session::link_login`], or an admin
    /// renews it). Assume nothing is due after every [`Event::Connected`]
    /// until this says otherwise.
    Reauthentication(Reauthentication),
    /// The device's person was suspended (it stays connected without a
    /// netmap), or no longer is. Assume they are not after every
    /// [`Event::Connected`] until this says otherwise.
    Suspension(Suspension),
    /// Whether the device's DNS filter stays on, whatever its person wants.
    /// Sent once after each connection and when it changes.
    DnsFilterLock(DnsFilterLock),
    /// The connection ended; the session reconnects after a backoff.
    Disconnected(Disconnect),
    /// The session ended for good; no more events follow.
    Stopped(Stop),
}

/// Why a connection ended (the session reconnects).
#[derive(Debug, thiserror::Error)]
pub enum Disconnect {
    /// The transport failed or could not connect.
    #[error("transport failed")]
    Transport(#[source] Arc<zudp::Error>),
    /// The coordinator stayed silent past the timeout.
    #[error("the coordinator stopped answering")]
    Timeout,
    /// The coordinator closed the session or answered with an error worth
    /// retrying ([`ControlError::Internal`] and the like).
    #[error("the coordinator ended the session: {0}")]
    Refused(ControlError),
    /// The coordinator sent something this node cannot accept.
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
    /// A frame could not be decoded.
    #[error("malformed control frame")]
    Decode(#[source] Arc<DecodeError>),
    /// A snapshot failed verification.
    #[error("the coordinator sent an invalid netmap")]
    InvalidNetmap(#[source] ApplyError),
    /// The coordinator started a netmap transfer larger than
    /// [`SessionConfig::max_netmap_bytes`].
    #[error("netmap of {size} bytes exceeds the limit of {limit}")]
    NetmapTooLarge {
        /// Announced size.
        size: u64,
        /// The configured limit.
        limit: usize,
    },
}

/// Why a session ended for good.
#[derive(Debug, thiserror::Error)]
pub enum Stop {
    /// [`Session::shutdown`] was called or the handle dropped.
    #[error("stopped")]
    Shutdown,
    /// The coordinator presented a transport key other than the pinned one.
    #[error("the coordinator's key does not match the pinned key")]
    CoordinatorKeyMismatch,
    /// The coordinator belongs to another organization.
    #[error("the coordinator's organization key does not match the pinned one")]
    OrgKeyMismatch {
        /// The organization key the coordinator presented.
        presented: Box<OrgPublicKey>,
    },
    /// The coordinator refused the device.
    #[error("the coordinator rejected the device: {0:?}")]
    Rejected(AuthRejection),
    /// The coordinator refused the registration or protocol for good.
    #[error("the coordinator refused: {0}")]
    Refused(ControlError),
    /// A control message could not be encoded (a bug).
    #[error("cannot encode a control message")]
    Encode(#[source] EncodeError),
}

/// The session ended; the command was not delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the control session has ended")]
pub struct SessionEnded;

/// Why a [`Session::connect`] or [`Session::lookup`] got no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RequestError {
    /// The session ended.
    #[error("the control session has ended")]
    Ended,
    /// Not connected to the coordinator right now, or the connection ended
    /// before the answer came; retry once reconnected.
    #[error("not connected to the coordinator")]
    Disconnected,
    /// The coordinator limits this node's requests or on-demand pairs;
    /// retry later.
    #[error("the coordinator is limiting requests")]
    Limited,
    /// Too many requests are waiting for an answer.
    #[error("too many requests in flight")]
    Busy,
}

impl From<SessionEnded> for RequestError {
    fn from(_: SessionEnded) -> Self {
        Self::Ended
    }
}

/// The answer to [`Session::connect`]. `Debug` hides the endpoints.
#[derive(Clone, PartialEq, Eq)]
pub struct ConnectReply {
    /// What happened.
    pub outcome: ConnectOutcome,
    /// The peer's endpoints, when delivered and known; more arrive as
    /// [`Event::PeerEndpoints`].
    pub endpoints: Vec<SocketAddr>,
}

impl fmt::Debug for ConnectReply {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectReply")
            .field("outcome", &self.outcome)
            .field("endpoints", &self.endpoints.len())
            .finish()
    }
}

type ConnectWaiter = oneshot::Sender<Result<ConnectReply, RequestError>>;
type LookupWaiter = oneshot::Sender<Result<Option<Box<Peer>>, RequestError>>;
type AdminWaiter = oneshot::Sender<Result<Result<AdminReply, AdminError>, RequestError>>;
type LoginWaiter = oneshot::Sender<Result<Result<LoginReply, LoginRejection>, RequestError>>;
type AnalyticsWaiter = oneshot::Sender<Result<HourStamp, RequestError>>;

/// Notices kept for a subscriber that falls behind; older ones are lost
/// (the subscriber sees [`broadcast::error::RecvError::Lagged`]).
const NOTICE_BUFFER: usize = 64;

/// Why a posture report was not sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PostureReportError {
    /// The session ended.
    #[error(transparent)]
    Ended(#[from] SessionEnded),
    /// More values than there are checks.
    #[error("a report carries at most one value per check")]
    TooManyValues,
    /// The same check twice.
    #[error("a check is reported twice")]
    Repeated,
}

/// Why an admin call gave no reply.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AdminCallError {
    /// The request could not be sent or answered.
    #[error(transparent)]
    Request(#[from] RequestError),
    /// The coordinator refused it.
    #[error(transparent)]
    Refused(#[from] AdminError),
    /// The coordinator answered with a reply of another call (a bug on
    /// one side).
    #[error("the coordinator answered with an unexpected reply")]
    UnexpectedReply,
}

/// Why a login call gave no reply.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum LoginCallError {
    /// The request could not be sent or answered.
    #[error(transparent)]
    Request(#[from] RequestError),
    /// The coordinator refused it.
    #[error(transparent)]
    Refused(#[from] LoginRejection),
    /// The coordinator answered with a reply of another call.
    #[error("the coordinator answered with an unexpected reply")]
    UnexpectedReply,
}

/// What the handle asks of the session task.
#[derive(Debug)]
enum Command {
    Endpoints(Vec<SocketAddr>),
    Resync,
    Connect(DeviceId, ConnectWaiter),
    Lookup(LookupKey, LookupWaiter),
    Forget(Vec<DeviceId>),
    Touch(Vec<DeviceId>),
    Admin(Box<AdminCall>, AdminWaiter),
    Login(Box<LoginCall>, LoginWaiter),
    Posture(PostureReport),
    Analytics(AnalyticsReport, AnalyticsWaiter),
    ReapplySocketHook(oneshot::Sender<()>),
    RotateKey(StaticKeypair),
    Shutdown,
}

/// The DNS rules for the device ([`Session::dns_rules`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeDnsRules {
    /// The rules.
    pub rules: Arc<DnsRules>,
    /// Positions of the ones that tell the person when a name of theirs
    /// blocks; none from a coordinator that does not say.
    pub telling: BTreeSet<usize>,
}

/// Handle to a running control session.
#[derive(Debug)]
pub struct Session {
    commands: mpsc::Sender<Command>,
    task: JoinHandle<()>,
    notices: broadcast::Sender<Notice>,
    required: watch::Receiver<PostureRequired>,
    coordinators: watch::Receiver<Vec<CoordinatorEndpoint>>,
    connected: watch::Receiver<Option<SocketAddr>>,
    analytics: watch::Receiver<Option<AnalyticsPolicy>>,
    rule_tags: watch::Receiver<Option<Arc<RuleTags>>>,
    dns_lists: watch::Receiver<Option<Arc<DnsLists>>>,
    dns_rules: watch::Receiver<Option<Arc<NodeDnsRules>>>,
}

impl Session {
    /// Starts the session on the current tokio runtime. `netmap` is the
    /// netmap the device held when it last stopped, if any: the coordinator
    /// then answers with a delta.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime.
    #[must_use]
    pub fn start(
        config: SessionConfig,
        credentials: Credentials,
        netmap: Option<Netmap>,
    ) -> (Self, mpsc::Receiver<Event>) {
        Self::resume(
            config,
            credentials,
            Held {
                netmap: netmap.map(Arc::new),
                on_demand: Vec::new(),
            },
        )
    }

    /// [`Session::start`], resuming from everything the device held: its
    /// netmap and its on-demand pairs.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime.
    #[must_use]
    pub fn resume(
        config: SessionConfig,
        credentials: Credentials,
        held: Held,
    ) -> (Self, mpsc::Receiver<Event>) {
        let (events, receiver) = mpsc::channel(config.events.max(1));
        let (commands, inbox) = mpsc::channel(64);
        let (notices, _) = broadcast::channel(NOTICE_BUFFER);
        let (required_tx, required) = watch::channel(PostureRequired::default());
        let targets = targets::Targets::new(config.coordinator, &config.coordinators);
        let (coordinators_tx, coordinators) = watch::channel(targets.endpoints());
        let (connected_tx, connected) = watch::channel(None);
        let (analytics_tx, analytics) = watch::channel(None);
        let (rule_tags_tx, rule_tags) = watch::channel(None);
        let (dns_lists_tx, dns_lists) = watch::channel(None);
        let (dns_rules_tx, dns_rules) = watch::channel(None);
        let outlets = driver::Outlets {
            notices: notices.clone(),
            required: required_tx,
            coordinators: coordinators_tx,
            connected: connected_tx,
            analytics: analytics_tx,
            rule_tags: rule_tags_tx,
            dns_lists: dns_lists_tx,
            dns_rules: dns_rules_tx,
        };
        let driver = driver::Driver::new(config, credentials, held, events, inbox, outlets);
        let task = tokio::spawn(driver.run());
        (
            Self {
                commands,
                task,
                notices,
                required,
                coordinators,
                connected,
                analytics,
                rule_tags,
                dns_lists,
                dns_rules,
            },
            receiver,
        )
    }

    /// The organization's coordinators as this session knows them, in the
    /// order it tries them: the configured ones and those the coordinator
    /// listed. Keep them with the identity and pass them back in
    /// [`SessionConfig::coordinators`], so a restart can reach another
    /// replica when the first one is gone.
    #[must_use]
    pub fn coordinators(&self) -> watch::Receiver<Vec<CoordinatorEndpoint>> {
        self.coordinators.clone()
    }

    /// The address of the coordinator the session is connected to, `None`
    /// between connections.
    #[must_use]
    pub fn connected_coordinator(&self) -> watch::Receiver<Option<SocketAddr>> {
        self.connected.clone()
    }

    /// Reports the device's current underlay endpoints (sent now when
    /// connected, and again after every reconnection).
    ///
    /// # Errors
    ///
    /// [`SessionEnded`] when the session stopped.
    pub async fn report_endpoints(&self, endpoints: Vec<SocketAddr>) -> Result<(), SessionEnded> {
        self.command(Command::Endpoints(endpoints)).await
    }

    /// Asks the coordinator for a full snapshot.
    ///
    /// # Errors
    ///
    /// [`SessionEnded`] when the session stopped.
    pub async fn resync(&self) -> Result<(), SessionEnded> {
        self.command(Command::Resync).await
    }

    /// Runs [`SessionConfig::socket_hook`] again on the live control
    /// socket, for instance after the host started keeping sockets out of
    /// the tunnel. Returns once it ran, or at once while disconnected (the
    /// next socket gets the hook when it is bound).
    ///
    /// # Errors
    ///
    /// [`SessionEnded`] when the session stopped.
    pub async fn reapply_socket_hook(&self) -> Result<(), SessionEnded> {
        let (reply, done) = oneshot::channel();
        self.command(Command::ReapplySocketHook(reply)).await?;
        done.await.map_err(|_| SessionEnded)
    }

    /// Moves the device to `next` (after [`Event::KeyRotationDue`]):
    /// announces it, opens a second connection with it and drops the first
    /// once that one is authenticated ([`Event::DeviceKeyChanged`]). The
    /// key must already be stored: the coordinator may accept it and the
    /// answer be lost. Does nothing while disconnected.
    ///
    /// # Errors
    ///
    /// [`SessionEnded`] when the session stopped.
    pub async fn rotate_key(&self, next: StaticKeypair) -> Result<(), SessionEnded> {
        self.command(Command::RotateKey(next)).await
    }

    /// Asks the coordinator to introduce this node to `peer`: the peer's
    /// session gets an [`Incoming`] with this node's entry and the last
    /// endpoints reported, and the answer carries the peer's endpoints.
    /// Call it on the first packet of a new pair, whether the peer is in
    /// the netmap or was looked up.
    ///
    /// # Errors
    ///
    /// [`RequestError`] when no answer can come.
    pub async fn connect(&self, peer: DeviceId) -> Result<ConnectReply, RequestError> {
        let (reply, answer) = oneshot::channel();
        self.command(Command::Connect(peer, reply)).await?;
        answer.await.map_err(|_| RequestError::Disconnected)?
    }

    /// Resolves a device this node may connect to by name (in its own
    /// organization), overlay address or id: from the netmap or the
    /// on-demand pairs when held, otherwise from the coordinator, which
    /// answers only for devices this node may connect to. A peer found this
    /// way becomes an on-demand pair (reported as [`Event::OnDemand`]).
    /// `Ok(None)` when no such device exists or it may not be reached (the
    /// two are indistinguishable); negative answers are kept for
    /// [`SessionConfig::negative_lookup_ttl`].
    ///
    /// # Errors
    ///
    /// [`RequestError`] when no answer can come.
    pub async fn lookup(&self, key: LookupKey) -> Result<Option<Peer>, RequestError> {
        let (reply, answer) = oneshot::channel();
        self.command(Command::Lookup(key, reply)).await?;
        let found = answer.await.map_err(|_| RequestError::Disconnected)??;
        Ok(found.map(|peer| *peer))
    }

    /// Ends the on-demand pairs with `peers` here and on the coordinator.
    ///
    /// # Errors
    ///
    /// [`SessionEnded`] when the session stopped.
    pub async fn forget(&self, peers: Vec<DeviceId>) -> Result<(), SessionEnded> {
        self.command(Command::Forget(peers)).await
    }

    /// Reports traffic with `peers`, so their on-demand pairs are not
    /// forgotten as idle.
    ///
    /// # Errors
    ///
    /// [`SessionEnded`] when the session stopped.
    pub async fn touch(&self, peers: Vec<DeviceId>) -> Result<(), SessionEnded> {
        self.command(Command::Touch(peers)).await
    }

    /// Subscribes to the coordinator's [`Notice`]s: requests to approve,
    /// decisions, posture and access changes, exit nodes, new policy
    /// versions. Every subscriber gets every notice that arrives after it
    /// subscribed; one that falls more than 64 behind loses the oldest.
    /// The desktop service forwards them to the app over IPC, where the
    /// app picks an OS notification or a snackbar.
    #[must_use]
    pub fn notices(&self) -> broadcast::Receiver<Notice> {
        self.notices.subscribe()
    }

    /// The posture checks the coordinator wants reported and how often;
    /// empty until it says (and whenever no rule could require any). Watch
    /// it, collect those checks and send them with
    /// [`Session::report_posture`] now, every interval and when a value
    /// changes.
    #[must_use]
    pub fn posture_required(&self) -> watch::Receiver<PostureRequired> {
        self.required.clone()
    }

    /// What the organization collects, as the coordinator last pushed it;
    /// `None` until it does (a coordinator without analytics never does,
    /// and nothing is reported to it then).
    #[must_use]
    pub fn analytics_policy(&self) -> watch::Receiver<Option<AnalyticsPolicy>> {
        self.analytics.clone()
    }

    /// The access rule behind each inbound rule the node holds, as the
    /// coordinator last pushed it (only while it collects policy
    /// analytics); `None` until it does.
    #[must_use]
    pub fn rule_tags(&self) -> watch::Receiver<Option<Arc<RuleTags>>> {
        self.rule_tags.clone()
    }

    /// The lists the device's DNS filter applies, in words; `None` until a
    /// coordinator that sends them did. One that does also serves their
    /// content ([`AdminCall::DnsListPart`]).
    #[must_use]
    pub fn dns_lists(&self) -> watch::Receiver<Option<Arc<DnsLists>>> {
        self.dns_lists.clone()
    }

    /// The DNS rules for the device, once the coordinator sent them; `None`
    /// with one that only pins lists in the netmap. A value arrives with
    /// each session, with the coordinator's time, and whenever the rules
    /// change.
    #[must_use]
    pub fn dns_rules(&self) -> watch::Receiver<Option<Arc<NodeDnsRules>>> {
        self.dns_rules.clone()
    }

    /// Sends closed analytics hours and waits until the coordinator stored
    /// them (it answers once they are durable); returns the last hour it
    /// acknowledged. One report at a time: a new one gives up waiting for
    /// the previous.
    ///
    /// # Errors
    ///
    /// [`RequestError::Disconnected`] when not connected or the connection
    /// ended before the acknowledgement (the hours are sent again later),
    /// [`RequestError::Ended`] when the session ended.
    pub async fn report_analytics(
        &self,
        report: AnalyticsReport,
    ) -> Result<HourStamp, RequestError> {
        let (reply, answer) = oneshot::channel();
        self.command(Command::Analytics(report, reply))
            .await
            .map_err(|_stopped| RequestError::Ended)?;
        answer.await.map_err(|_dropped| RequestError::Ended)?
    }

    /// Reports the device's posture: sent now when connected, and again
    /// first thing after every reconnection (so a device waking up is
    /// judged on fresh values).
    ///
    /// # Errors
    ///
    /// [`PostureReportError`] when the report breaks the protocol's bounds
    /// (nothing is sent) or the session stopped.
    pub async fn report_posture(&self, report: PostureReport) -> Result<(), PostureReportError> {
        if report.values.len() > acequia_core::MAX_POSTURE_VALUES {
            return Err(PostureReportError::TooManyValues);
        }
        let kinds: std::collections::BTreeSet<_> =
            report.values.iter().map(|value| value.kind()).collect();
        if kinds.len() != report.values.len() {
            return Err(PostureReportError::Repeated);
        }
        self.command(Command::Posture(report)).await?;
        Ok(())
    }

    /// Sends one admin call and waits for its answer. The typed methods
    /// ([`Session::who_am_i`], [`Session::rules`], ...) wrap it; this is
    /// what a proxy (the desktop service relaying the app's calls) uses.
    /// Calls are answered only while connected.
    ///
    /// # Errors
    ///
    /// [`AdminCallError::Request`] when no answer can come,
    /// [`AdminCallError::Refused`] when the coordinator refused.
    pub async fn admin(&self, call: AdminCall) -> Result<AdminReply, AdminCallError> {
        let (reply, answer) = oneshot::channel();
        self.command(Command::Admin(Box::new(call), reply))
            .await
            .map_err(RequestError::from)?;
        let answer = answer.await.map_err(|_| RequestError::Disconnected)??;
        Ok(answer?)
    }

    /// Sends one login call over the identified session (how devices may
    /// join, starting a provider login, linking its identity to the
    /// device's owner) and waits for its answer.
    ///
    /// # Errors
    ///
    /// [`LoginCallError::Request`] when no answer can come,
    /// [`LoginCallError::Refused`] when the coordinator refused.
    pub async fn login(&self, call: LoginCall) -> Result<LoginReply, LoginCallError> {
        let (reply, answer) = oneshot::channel();
        self.command(Command::Login(Box::new(call), reply))
            .await
            .map_err(RequestError::from)?;
        let answer = answer.await.map_err(|_| RequestError::Disconnected)??;
        Ok(answer?)
    }

    /// Links the identity of a finished provider login to the owner of
    /// this device: a guest account becomes (or merges into) the person's
    /// account.
    ///
    /// # Errors
    ///
    /// As [`Session::login`].
    pub async fn link_login(&self, proof: LoginProof) -> Result<LoginLinked, LoginCallError> {
        match self.login(LoginCall::Finish(proof)).await? {
            LoginReply::Linked(linked) => Ok(linked),
            LoginReply::Enrollment(_) | LoginReply::Started(_) => {
                Err(LoginCallError::UnexpectedReply)
            }
        }
    }

    /// Stops the session and waits for its task.
    pub async fn shutdown(self) {
        let _ended = self.commands.send(Command::Shutdown).await;
        if let Err(error) = self.task.await {
            tracing::error!(%error, "control session task failed");
        }
    }

    async fn command(&self, command: Command) -> Result<(), SessionEnded> {
        self.commands.send(command).await.map_err(|_| SessionEnded)
    }
}
