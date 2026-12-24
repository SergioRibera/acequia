//! The control server: nodes connect over zudp, run the hello exchange,
//! register or authenticate, and then receive netmap snapshots and deltas,
//! acknowledge them, report their underlay endpoints and get their peers'
//! endpoints pushed.
//!
//! # Transport
//!
//! One zudp socket with `security` on: every session is a Noise XX
//! handshake under the coordinator's X25519 transport key, which nodes pin.
//! The remote static key the handshake proved is the device's
//! [`acequia_core::DevicePublicKey`]: a registration must carry that key,
//! and an authentication succeeds only when the device's registered key is
//! the session's. Control frames are [`Envelope`]s, sent as opaque bytes on
//! zudp's reliable, ordered default stream, so the acequia codec stays the
//! only definition of the wire format.
//!
//! # Tasks
//!
//! [`Server::run`] owns the socket and routes each received frame to the
//! session task of its peer (one per handshake, bounded queue). Sessions
//! end on a protocol error, a rejection, revocation, silence past the
//! session timeout, a transport disconnect or shutdown. Background tasks
//! poll the directory revision, refresh blocklist sources when due and prune
//! the change log. When the revision moves, only the sessions of the nodes
//! the changes may affect (as the netmap cache reports them) sync; when that
//! is not known, every session does.
//!
//! # Replicas
//!
//! Replicas share the database and talk over links. Netmap updates work
//! across replicas because every replica polls the shared revision and
//! applies the change log to its own cache. Every replica registers its
//! control address in the database (no device data, a heartbeat and an
//! expiry) and links to the others over zudp on its control socket: a peer
//! whose handshake proves the coordinator key is another replica, since
//! only replicas hold that key. Of two replicas, the one with the smaller
//! id dials. Over the links they exchange which devices' sessions each
//! holds (memory only), so [`Router::deliver`] reaches a session on any
//! replica and endpoints reach peers wherever their session is.

mod relay;
mod router;
mod session;
mod sources;

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use acequia_core::control::{
    ClientMessage, CoordinatorList, DecodeError, Envelope, ProtocolVersion, ReplicaId,
    ReplicaMessage, ServerMessage, SpendingLimit,
};
use acequia_core::{
    CoordinatorEndpoint, CoordinatorKey, DeviceId, DevicePublicKey, OrgId, StaticKeypair,
};

use acequia_dns::Fetcher;
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use zudp::{Keypair, PeerAddr, PeerEvent, RawBytes, Zudp, ZudpSocket};

pub use relay::{DEFAULT_RELAY_PORT, RelayBudget};
#[doc(hidden)]
pub use router::measure_router;
pub use router::{DeliverError, Router};
use router::{LinkEndpoints, LinkQueues};

use crate::keys::TransportKeyFile;
use crate::limits::SHARE_INTERVAL;
use crate::model::Clock;
use crate::{
    Affected, BLOCKLIST_REFRESH_INTERVAL, CHANGES_RETAINED, Coordinator, Dispatch, LiveReplica,
    RefreshScope,
};
use session::{Input, Session, SessionId};
use sources::Source;

/// Sends what one replica link carries.
struct LinkWriter {
    sender: zudp::ZudpSender,
    peer: PeerAddr,
    send_timeout: Duration,
    home: Option<OrgId>,
}

/// Relayed frames sealed and handed to the kernel together.
const RELAYED_AT_ONCE: usize = 64;

impl LinkWriter {
    /// Sends relayed frames as they come, each in one unreliable datagram:
    /// tunneled packets are never retransmitted. Ends with the link.
    async fn relay(&self, mut frames: mpsc::Receiver<ReplicaMessage>) {
        let mut batch = Vec::with_capacity(RELAYED_AT_ONCE);
        while frames.recv_many(&mut batch, RELAYED_AT_ONCE).await > 0 {
            let encoded: Vec<RawBytes> = batch
                .drain(..)
                .filter_map(|message| {
                    Envelope::new(ProtocolVersion::V1, message)
                        .encode(self.home)
                        .inspect_err(
                            |error| tracing::error!(%error, "cannot encode a relayed frame"),
                        )
                        .ok()
                })
                .map(|frame| RawBytes(Bytes::from(frame)))
                .collect();
            if let Err(error) = self.sender.send_unreliable_whole(encoded, self.peer).await {
                // The link's own writer notices a transport that is gone.
                tracing::debug!(%error, "relayed frames not sent to a replica");
            }
        }
    }

    /// Sends `messages` in order; false once the link must close.
    async fn send_all(&self, messages: Vec<ReplicaMessage>) -> bool {
        for message in messages {
            let frame = match Envelope::new(ProtocolVersion::V1, message).encode(self.home) {
                Ok(frame) if frame.len() <= MAX_FRAME => frame,
                Ok(frame) => {
                    tracing::error!(bytes = frame.len(), "replica message too large; not sent");
                    continue;
                }
                Err(error) => {
                    tracing::error!(%error, "cannot encode a replica message");
                    continue;
                }
            };
            // A stalled replica fills the link queue behind this send: the
            // link is dropped and redialed instead.
            let sent = tokio::time::timeout(
                self.send_timeout,
                self.sender.send_stream(
                    RawBytes(Bytes::from(frame)),
                    self.peer,
                    zudp::DEFAULT_STREAM,
                ),
            )
            .await;
            if !matches!(sent, Ok(Ok(()))) {
                return false;
            }
        }
        true
    }
}

/// UDP port `serve` listens on by default.
pub const DEFAULT_PORT: u16 = 7447;

/// Largest control frame a session sends. zudp reassembles at most 1 024
/// fragments of about one MTU, so a larger message would never arrive.
pub const MAX_FRAME: usize = 1_000_000;

/// Reliable frames in flight per stream (zudp keeps each until the node
/// acknowledges it, and never sends past the node's window): room for the
/// chunk window of a netmap transfer and the pushes around it.
const SENT_BUFFER_FRAMES: usize = 8_192;

/// Failed redemptions (unknown or wrong invite codes) one source may make
/// per [`REDEEM_WINDOW`]; past it, its redemptions are refused before the
/// database is read.
pub const REDEEM_FAILURES: u32 = 10;
/// Window of [`REDEEM_FAILURES`].
pub const REDEEM_WINDOW: Duration = Duration::from_mins(10);

/// Window of the per-source limits on registrations without an invite and
/// on provider logins.
pub const ENROLL_WINDOW: Duration = Duration::from_hours(1);

/// Longest wait for the transport to take the `Close` notices at shutdown.
const CLOSE_WAIT: Duration = Duration::from_secs(2);

/// How often due blocklist sources are looked for.
const BLOCKLIST_CHECK_INTERVAL: Duration = Duration::from_hours(1);
/// How often the change log is pruned to [`CHANGES_RETAINED`] revisions.
const PRUNE_INTERVAL: Duration = Duration::from_hours(24);
/// How often a replica looks for due webhook deliveries.
const WEBHOOK_POLL: Duration = Duration::from_secs(1);

/// How often the sockets' own counters are copied into the metrics.
const SOCKET_SAMPLE: Duration = Duration::from_secs(5);

/// Limits and timers of the control server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerConfig {
    /// UDP address to listen on.
    pub listen: SocketAddr,
    /// Concurrent sessions. When full, a handshake evicts the oldest
    /// session that has not identified a device yet, or is dropped when
    /// every session has.
    pub max_sessions: usize,
    /// Sessions that have not registered or authenticated a device yet;
    /// a new one beyond it evicts the oldest.
    pub max_unidentified: usize,
    /// Unidentified sessions from one source (IPv4 `/24`, IPv6 `/56`); a
    /// new one beyond it evicts that source's oldest.
    pub unidentified_per_source: usize,
    /// Time from the handshake to a registered or authenticated device.
    pub auth_timeout: Duration,
    /// Silence after which a session is closed.
    pub session_timeout: Duration,
    /// Interval between checks of the directory revision.
    pub revision_poll: Duration,
    /// Frames and pushes queued per session before it counts as overloaded
    /// and is closed.
    pub session_queue: usize,
    /// How long a session stays open after its last message (an error or a
    /// rejection) so the node receives it.
    pub linger: Duration,
    /// Address other replicas reach this one at; by default the listening
    /// address when it names one host. Without one, this replica links to
    /// no other.
    pub advertise: Option<SocketAddr>,
    /// This replica's public control endpoint, registered with it and
    /// listed to nodes so they can reconnect to it when another replica
    /// goes away.
    pub advertise_public: Option<CoordinatorEndpoint>,
    /// Public control endpoints every replica lists to nodes after the
    /// live replicas' own (`[invite] endpoints`).
    pub public_coordinators: Vec<CoordinatorEndpoint>,
    /// Interval between heartbeats in the replica registry, which is also
    /// when missing links are dialed.
    pub replica_heartbeat: Duration,
    /// Silence after which a replica's registration is deleted.
    pub replica_expiry: Duration,
    /// Transport silence after which zudp drops a peer (a node or a
    /// replica link); zudp probes every third of it.
    pub peer_timeout: Duration,
    /// Longest wait for room in a node's or replica's reliable stream
    /// (zudp's flow control): a peer that makes none for this long is
    /// stalled and its session or link is closed.
    pub send_timeout: Duration,
    /// Most outbound peers a netmap carries ahead of time; caps the budget
    /// each node declares.
    pub max_outbound: u32,
    /// On-demand pairs kept per session.
    pub max_on_demand: usize,
    /// Lookups and connects per second a session may make, sustained.
    pub requests_per_sec: u32,
    /// Lookups and connects a session may make in a burst.
    pub request_burst: u32,
    /// Interval between sweeps of expired requests and stale posture
    /// reports. Schedule boundaries are checked every `revision_poll`.
    pub sweep_interval: Duration,
    /// UDP port of the data-plane relay on the listening address (0: any
    /// free port); `None` runs no relay. Nodes with a session here may
    /// reach each other through it when no direct path works.
    pub relay: Option<u16>,
    /// How much the relay carries.
    pub relay_budget: RelayBudget,
    /// How long an approved exit node may be without a control session
    /// before network admins are told it is down (`ExitNodeDown`); it
    /// coming back after that is told as `ExitNodeUp`.
    pub exit_down_after: Duration,
    /// Registrations without an invite (open joins and provider logins)
    /// one source (IPv4 `/24`, IPv6 `/56`) may attempt per hour.
    pub enrollments_per_source: u32,
    /// Provider logins one source may start per hour.
    pub logins_per_source: u32,
    /// Interval between flushes of received analytics reports.
    pub analytics_flush: Duration,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), DEFAULT_PORT),
            max_sessions: 10_000,
            max_unidentified: 1_024,
            unidentified_per_source: 64,
            auth_timeout: Duration::from_secs(10),
            session_timeout: Duration::from_secs(60),
            revision_poll: Duration::from_secs(1),
            session_queue: 64,
            linger: Duration::from_secs(2),
            advertise: None,
            advertise_public: None,
            public_coordinators: Vec::new(),
            replica_heartbeat: Duration::from_secs(10),
            replica_expiry: Duration::from_secs(30),
            peer_timeout: Duration::from_secs(30),
            send_timeout: Duration::from_secs(10),
            max_outbound: 20_000,
            max_on_demand: 4_096,
            requests_per_sec: 20,
            request_burst: 100,
            sweep_interval: Duration::from_secs(60),
            relay: None,
            relay_budget: RelayBudget::default(),
            exit_down_after: Duration::from_secs(300),
            enrollments_per_source: 10,
            logins_per_source: 60,
            analytics_flush: Duration::from_secs(60),
        }
    }
}

/// Why the server could not start or stopped.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    /// The UDP socket could not be bound.
    #[error("cannot listen on {addr}")]
    Bind {
        /// The address.
        addr: SocketAddr,
        /// What zudp reported.
        #[source]
        source: zudp::Error,
    },
    /// The bound address could not be read.
    #[error("cannot read the listening address")]
    LocalAddr(#[source] zudp::Error),
    /// The zudp engine stopped.
    #[error("the transport stopped")]
    Transport(#[source] zudp::Error),
    /// No randomness for the replica id.
    #[error("cannot draw a replica id")]
    Randomness(#[source] getrandom::Error),
    /// The relay's UDP socket could not be bound.
    #[error("cannot run the relay on {addr}")]
    Relay {
        /// The address.
        addr: SocketAddr,
        /// What zudp reported.
        #[source]
        source: zudp::Error,
    },
}

/// Counters of a running server.
#[derive(Debug, Default)]
pub struct ServerStats {
    sessions: AtomicUsize,
    rejected_sessions: AtomicU64,
    evicted_sessions: AtomicU64,
    revision_syncs: AtomicU64,
    endpoint_reports: AtomicU64,
}

impl ServerStats {
    /// Sessions open now.
    #[must_use]
    pub fn sessions(&self) -> usize {
        self.sessions.load(Ordering::Relaxed)
    }

    /// Handshakes dropped because the server was full.
    #[must_use]
    pub fn rejected_sessions(&self) -> u64 {
        self.rejected_sessions.load(Ordering::Relaxed)
    }

    /// Unidentified sessions closed to make room for newer ones.
    #[must_use]
    pub fn evicted_sessions(&self) -> u64 {
        self.evicted_sessions.load(Ordering::Relaxed)
    }

    /// Syncs sessions ran because the directory revision moved (not the
    /// first sync of a session, nor resyncs the node asked for).
    #[must_use]
    pub fn revision_syncs(&self) -> u64 {
        self.revision_syncs.load(Ordering::Relaxed)
    }

    /// Endpoint reports applied (pushed to watchers), after each session's
    /// rate coalesced the rest.
    #[must_use]
    pub fn endpoint_reports(&self) -> u64 {
        self.endpoint_reports.load(Ordering::Relaxed)
    }
}

/// What every session shares.
struct Shared<C> {
    coordinator: Arc<Coordinator<C>>,
    router: Arc<Router>,
    config: ServerConfig,
    sender: zudp::ZudpSender,
    stats: Arc<ServerStats>,
    /// Who may use the relay, when this replica runs one.
    relay: Option<Arc<relay::RelayClients>>,
    /// Approved exit nodes this replica told network admins are down.
    exits_down: std::sync::Mutex<std::collections::HashSet<DeviceId>>,
    /// Failed redemptions per source.
    redemptions: Arc<sources::FailureLimit>,
    /// Registrations without an invite per source.
    enrollments: Arc<sources::RateLimit>,
    /// Provider logins started per source.
    logins: Arc<sources::RateLimit>,
    /// The public control endpoints listed to nodes; replaced (never
    /// changed in place) when the live replicas change.
    coordinators: std::sync::RwLock<Arc<CoordinatorList>>,
    /// The key the coordinators rotate to, while a rotation is under way:
    /// announced to nodes. Replicas link only to replicas holding the same
    /// key, so links between replicas restarted with the new key and those
    /// not yet restarted wait for the restart to finish.
    next_key: std::sync::RwLock<Option<CoordinatorKey>>,
    /// When this replica last asked a device to replace its key because of
    /// its age.
    rotation_at: std::sync::Mutex<Option<tokio::time::Instant>>,
}

impl<C> Shared<C> {
    fn new(
        coordinator: Arc<Coordinator<C>>,
        router: Arc<Router>,
        config: ServerConfig,
        sender: zudp::ZudpSender,
        stats: Arc<ServerStats>,
        relay: Option<Arc<relay::RelayClients>>,
    ) -> Arc<Self> {
        let limits = router.limits();
        let redemptions = Arc::new(sources::FailureLimit::new(
            REDEEM_FAILURES,
            REDEEM_WINDOW,
            limits.reporter(SpendingLimit::Redemptions),
        ));
        limits.join(SpendingLimit::Redemptions, &redemptions);
        let per_source = |limit, max| {
            let counter = Arc::new(sources::RateLimit::new(
                max,
                ENROLL_WINDOW,
                limits.reporter(limit),
            ));
            limits.join(limit, &counter);
            counter
        };
        let enrollments = per_source(SpendingLimit::Enrollments, config.enrollments_per_source);
        let logins = per_source(SpendingLimit::Logins, config.logins_per_source);
        let coordinators = std::sync::RwLock::new(Arc::new(coordinator_list(&config, &[])));
        Arc::new(Self {
            coordinator,
            router,
            config,
            sender,
            stats,
            relay,
            exits_down: std::sync::Mutex::default(),
            redemptions,
            enrollments,
            logins,
            coordinators,
            next_key: std::sync::RwLock::new(None),
            rotation_at: std::sync::Mutex::new(None),
        })
    }

    /// Whether another device may be asked to replace its key now: one a
    /// second, since each replacement is a directory change every peer
    /// hears of.
    fn rotation_turn(&self) -> bool {
        let mut last = self
            .rotation_at
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let turn = last.is_none_or(|at| at.elapsed() >= Duration::from_secs(1));
        if turn {
            *last = Some(tokio::time::Instant::now());
        }
        turn
    }

    /// The key the coordinators rotate to, if a rotation is under way.
    fn next_key(&self) -> Option<CoordinatorKey> {
        match self.next_key.read() {
            Ok(key) => *key,
            Err(poisoned) => *poisoned.into_inner(),
        }
    }

    fn set_next_key(&self, key: Option<CoordinatorKey>) {
        let mut current = match self.next_key.write() {
            Ok(current) => current,
            Err(poisoned) => poisoned.into_inner(),
        };
        if *current != key {
            if let Some(key) = key {
                tracing::info!(next = %key, "rotating the coordinator key; announcing the next one");
            } else {
                tracing::info!("no coordinator key rotation under way");
            }
            *current = key;
        }
    }

    /// The list nodes are told now.
    fn coordinator_list(&self) -> Arc<CoordinatorList> {
        match self.coordinators.read() {
            Ok(list) => Arc::clone(&list),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Lists this replica's public endpoint, the other live replicas' and
    /// the configured ones, once each; keeps the current list when nothing
    /// changed, so sessions do not send it again.
    fn set_coordinators(&self, others: &[LiveReplica]) {
        let list = coordinator_list(&self.config, others);
        let mut current = match self.coordinators.write() {
            Ok(current) => current,
            Err(poisoned) => poisoned.into_inner(),
        };
        if **current != list {
            *current = Arc::new(list);
        }
    }
}

/// What a replica lists to nodes: its own public endpoint first, then the
/// other live replicas' (in id order), then `public_coordinators`.
fn coordinator_list(config: &ServerConfig, others: &[LiveReplica]) -> CoordinatorList {
    let mut endpoints: Vec<CoordinatorEndpoint> = Vec::new();
    let candidates = config
        .advertise_public
        .iter()
        .chain(others.iter().filter_map(|replica| replica.public.as_ref()))
        .chain(config.public_coordinators.iter());
    for endpoint in candidates {
        if endpoints.len() < CoordinatorList::MAX && !endpoints.contains(endpoint) {
            endpoints.push(endpoint.clone());
        }
    }
    CoordinatorList { endpoints }
}

/// A bound control server.
pub struct Server<C> {
    coordinator: Arc<Coordinator<C>>,
    socket: ZudpSocket<RawBytes>,
    config: ServerConfig,
    fetcher: Option<Fetcher>,
    stats: Arc<ServerStats>,
    router: Arc<Router>,
    /// The coordinator key's public half: the key replica links prove.
    replica_key: [u8; 32],
    relay: Option<relay::Relay>,
    /// Where the key of a rotation under way lives, read at start and
    /// every heartbeat.
    next_key_file: Option<TransportKeyFile>,
}

impl<C> std::fmt::Debug for Server<C> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Server")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl<C: Clock + 'static> Server<C> {
    /// Binds the zudp listener with the coordinator's transport `key`.
    ///
    /// # Errors
    ///
    /// [`ServeError::Bind`] when the address cannot be bound.
    pub async fn bind(
        coordinator: Arc<Coordinator<C>>,
        key: &StaticKeypair,
        config: ServerConfig,
    ) -> Result<Self, ServeError> {
        let keypair = Keypair {
            public: *key.public(),
            private: *key.secret(),
        };
        let socket = Zudp::default()
            .bind_ip(config.listen.ip())
            .port(config.listen.port())
            .security(keypair)
            .peer_timeout(config.peer_timeout)
            .keepalive_interval(config.peer_timeout / 3)
            .sent_buffer(SENT_BUFFER_FRAMES)
            // Room for handshakes the session limit is about to turn away.
            .max_peers(
                config
                    .max_sessions
                    .saturating_add(config.max_sessions / 8 + 16),
            )
            .listen::<RawBytes>()
            .await
            .map_err(|source| ServeError::Bind {
                addr: config.listen,
                source,
            })?;
        let replica = ReplicaId::random().map_err(ServeError::Randomness)?;
        let router = Arc::new(Router::new(replica));
        let relay = match config.relay {
            None => None,
            Some(port) => {
                let addr = SocketAddr::new(config.listen.ip(), port);
                let settings = relay::RelaySettings {
                    addr,
                    max_clients: config.max_sessions.saturating_add(16),
                    peer_timeout: config.peer_timeout,
                    budget: config.relay_budget,
                };
                let keypair = Keypair {
                    public: *key.public(),
                    private: *key.secret(),
                };
                let relay = relay::Relay::bind(
                    keypair,
                    settings,
                    Arc::clone(&router),
                    Arc::clone(coordinator.metrics()),
                )
                .await
                .map_err(|source| ServeError::Relay { addr, source })?;
                let mut relay = relay;
                coordinator.metrics().relay_runs_with(config.relay_budget);
                let recorder = Arc::clone(&coordinator);
                let replica = router.replica().0;
                relay.set_recorder(Arc::new(move |usage| {
                    recorder.record_relay(replica, usage);
                }));
                Some(relay)
            }
        };
        Ok(Self {
            coordinator,
            socket,
            config,
            fetcher: None,
            stats: Arc::default(),
            router,
            replica_key: *key.public(),
            relay,
            next_key_file: None,
        })
    }

    /// Announces the key in `file` to nodes while the file exists ([`TransportKeyFile::next`]); the
    /// file is read at start and every heartbeat.
    #[must_use]
    pub fn with_next_key_file(mut self, file: TransportKeyFile) -> Self {
        self.next_key_file = Some(file);
        self
    }

    /// Also refreshes blocklist sources when due, downloading with `fetcher`.
    #[must_use]
    pub fn with_blocklist_refresh(mut self, fetcher: Fetcher) -> Self {
        self.fetcher = Some(fetcher);
        self
    }

    /// The address the listener is bound to.
    ///
    /// # Errors
    ///
    /// [`ServeError::LocalAddr`].
    pub fn local_addr(&self) -> Result<SocketAddr, ServeError> {
        self.socket.local_addr().map_err(ServeError::LocalAddr)
    }

    /// Live counters.
    #[must_use]
    pub fn stats(&self) -> Arc<ServerStats> {
        Arc::clone(&self.stats)
    }

    /// The router of this replica's sessions and links.
    #[must_use]
    pub fn router(&self) -> Arc<Router> {
        Arc::clone(&self.router)
    }

    /// The address the relay is bound to, when this replica runs one.
    ///
    /// # Errors
    ///
    /// [`ServeError::LocalAddr`].
    pub fn relay_addr(&self) -> Result<Option<SocketAddr>, ServeError> {
        self.relay
            .as_ref()
            .map(relay::Relay::local_addr)
            .transpose()
            .map_err(ServeError::LocalAddr)
    }

    /// The address other replicas reach this one at, if any.
    fn advertised(&self) -> Option<SocketAddr> {
        self.config.advertise.or_else(|| {
            self.socket
                .local_addr()
                .ok()
                .filter(|addr| !addr.ip().is_unspecified())
        })
    }

    /// Serves nodes until `shutdown` completes, then closes every session.
    ///
    /// # Errors
    ///
    /// [`ServeError::Transport`] when the zudp engine stops on its own.
    #[expect(
        clippy::too_many_lines,
        reason = "every background task of a replica starts here, in order"
    )]
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<(), ServeError> {
        let advertised = self.advertised();
        let Self {
            coordinator,
            mut socket,
            config,
            fetcher,
            stats,
            router,
            replica_key,
            relay,
            next_key_file,
        } = self;
        let mut background = JoinSet::new();
        let relay_clients = relay.as_ref().map(relay::Relay::clients);
        let (relay_stop, relay_stopped) = tokio::sync::oneshot::channel::<()>();
        let relay_task = relay.map(|relay| {
            tokio::spawn(relay.run(async {
                let _ = relay_stopped.await;
            }))
        });
        if let Some(fetcher) = fetcher {
            background.spawn(refresh_blocklists(Arc::clone(&coordinator), fetcher));
        }
        background.spawn(prune_changes(Arc::clone(&coordinator)));

        let mut events = socket.events();
        let shared = Shared::new(
            coordinator,
            router,
            config,
            socket.sender(),
            Arc::clone(&stats),
            relay_clients,
        );
        if let Some(file) = next_key_file {
            shared.set_next_key(read_next_key(&file));
            background.spawn(watch_next_key(Arc::clone(&shared), file));
        }
        background.spawn(watch_revision(Arc::clone(&shared)));
        background.spawn(maintain(Arc::clone(&shared)));
        if shared.coordinator.analytics_store().is_some() {
            background.spawn(flush_analytics(Arc::clone(&shared)));
            background.spawn(maintain_analytics(Arc::clone(&shared)));
        }
        background.spawn(share_spent(Arc::clone(&shared.router)));
        background.spawn(deliver_webhooks(Arc::clone(&shared)));
        let (dialed, mut dials) = mpsc::channel(16);
        if let Some(address) = advertised {
            background.spawn(heartbeat(Arc::clone(&shared), address, dialed));
        } else {
            tracing::info!(
                "no address to advertise (serve.advertise); not linking to other replicas"
            );
        }
        let mut dispatcher = Dispatcher {
            shared,
            stats,
            sessions: HashMap::new(),
            unidentified: BTreeMap::new(),
            tasks: JoinSet::new(),
            next_id: 0,
            links: HashMap::new(),
            link_writers: JoinSet::new(),
            replica_key,
        };
        tracing::info!("control server running");
        let mut shutdown = std::pin::pin!(shutdown);
        let mut sample = sample_ticks();
        let result = loop {
            // Events before frames: zudp emits `Migrated` before it delivers
            // frames from the new address, and a frame handled first would
            // open a second session for a peer that only moved.
            tokio::select! {
                biased;
                () = &mut shutdown => break Ok(()),
                event = events.recv() => match event {
                    Ok(event) => dispatcher.event(&event),
                    Err(error) => break Err(ServeError::Transport(error)),
                },
                packet = socket.recv() => match packet {
                    Ok(packet) => dispatcher.frame(&socket, packet.from, packet.msg.0),
                    Err(error) => break Err(ServeError::Transport(error)),
                },
                Some(ended) = dispatcher.tasks.join_next() => dispatcher.ended(ended),
                Some(peer) = dials.recv() => dispatcher.dialed(&socket, peer),
                // Finished writers only need reaping; their links are gone.
                Some(_) = dispatcher.link_writers.join_next() => {}
                _ = sample.tick() => dispatcher.sample(&socket),
            }
        };
        dispatcher.close_all().await;
        let _ = relay_stop.send(());
        if let Some(task) = relay_task
            && let Err(error) = task.await
        {
            tracing::error!(%error, "the relay task failed");
        }
        // Every node and replica hears at once that this one is gone
        // (authenticated `Close`), instead of waiting for its timeout.
        let _late = tokio::time::timeout(CLOSE_WAIT, socket.close()).await;
        background.shutdown().await;
        if advertised.is_some() {
            let replica = dispatcher.shared.router.replica();
            if let Err(error) = dispatcher.shared.coordinator.forget_replica(replica).await {
                tracing::warn!(%error, "cannot unregister this replica");
            }
        }
        tracing::info!("control server stopped");
        result
    }
}

/// Owns the session table: creates sessions on handshakes, routes frames
/// to them and forgets them when they end.
struct Dispatcher<C> {
    shared: Arc<Shared<C>>,
    stats: Arc<ServerStats>,
    sessions: HashMap<PeerAddr, Slot>,
    /// Sessions that had not identified a device when last looked at,
    /// oldest first (ids grow).
    unidentified: BTreeMap<SessionId, Pending>,
    tasks: JoinSet<(PeerAddr, SessionId)>,
    next_id: u64,
    /// Replica links, with their writer tasks: reliable messages, and
    /// relayed frames.
    links: HashMap<PeerAddr, [tokio::task::AbortHandle; 2]>,
    /// The writer tasks; dropping the set aborts them.
    link_writers: JoinSet<()>,
    replica_key: [u8; 32],
}

/// A session as the dispatcher holds it.
struct Slot {
    id: SessionId,
    inbox: mpsc::Sender<Input>,
}

/// A session not identified yet.
struct Pending {
    peer: PeerAddr,
    source: Source,
    /// Set by the session once a device registered or authenticated.
    identified: Arc<AtomicBool>,
}

/// Ticks at which a socket's own counters are copied into the metrics.
fn sample_ticks() -> tokio::time::Interval {
    let mut ticks = tokio::time::interval(SOCKET_SAMPLE);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticks
}

impl<C: Clock + 'static> Dispatcher<C> {
    /// Copies the control socket's counters into the metrics.
    fn sample(&self, socket: &ZudpSocket<RawBytes>) {
        self.shared
            .coordinator
            .metrics()
            .sample_control_socket(socket.engine_stats());
    }

    fn frame(&mut self, socket: &ZudpSocket<RawBytes>, peer: PeerAddr, frame: Bytes) {
        if !self.sessions.contains_key(&peer) && !self.links.contains_key(&peer) {
            // Frames can overtake the `Connected` event.
            let Some(key) = socket.peer_remote_static_key(peer) else {
                return;
            };
            self.open(peer, key);
        }
        if self.links.contains_key(&peer) {
            let home = Some(self.shared.coordinator.org_id());
            match Envelope::<ReplicaMessage>::decode(&frame, home) {
                Ok(envelope) => self.link_message(peer, envelope.message),
                // A newer replica during a rolling upgrade: what this build
                // does not know it cannot act on; the link goes on.
                Err(DecodeError::Unsupported { index, .. }) => {
                    tracing::debug!(index, "replica message newer than this build; skipped");
                }
                Err(error) => {
                    tracing::warn!(%error, "malformed frame on a replica link; dropping it");
                    self.close_link(peer);
                }
            }
            return;
        }
        let Some(slot) = self.sessions.get(&peer) else {
            return;
        };
        if let Err(mpsc::error::TrySendError::Full(_)) = slot.inbox.try_send(Input::Frame(frame)) {
            tracing::warn!(session = %slot.id, "session queue full; closing it");
            self.shared
                .coordinator
                .metrics()
                .sessions_refused
                .inc(["queue_full"]);
            self.drop_session(peer);
        }
    }

    /// Relayed traffic goes to the relay's own task, so it holds up neither
    /// sessions nor what replicas tell each other; the router takes the
    /// rest.
    fn link_message(&self, peer: PeerAddr, message: ReplicaMessage) {
        match message {
            ReplicaMessage::Relayed(_)
            | ReplicaMessage::RelayIntroduce(_)
            | ReplicaMessage::RelayUnreachable { .. } => {
                if let Some(relay) = &self.shared.relay {
                    relay.hand(peer, message);
                }
            }
            message => self.shared.router.link_message(peer, message),
        }
    }

    fn event(&mut self, event: &PeerEvent) {
        match *event {
            PeerEvent::Connected { addr, key } => {
                if let Some(key) = key
                    && !self.sessions.contains_key(&addr)
                    && !self.links.contains_key(&addr)
                {
                    self.open(addr, key);
                }
            }
            PeerEvent::Reset { addr, key } => {
                // A new handshake from the same address: a new session.
                self.sessions.remove(&addr);
                self.forget_link(addr);
                if let Some(key) = key {
                    self.open(addr, key);
                }
            }
            PeerEvent::Migrated { from, to } if self.links.contains_key(&from) => {
                // Replicas do not roam; the link is redialed.
                self.close_link(from);
                let _known = self.shared.sender.remove_peer(to);
            }
            PeerEvent::Migrated { from, to } => {
                if let Some(slot) = self.sessions.remove(&from) {
                    // An unidentified session moves with its entry, so it
                    // keeps counting against the budgets (now under its new
                    // source) and stays evictable.
                    if let Some(pending) = self.unidentified.get_mut(&slot.id) {
                        pending.peer = to;
                        pending.source = Source::from(to);
                    }
                    if slot.inbox.try_send(Input::Migrated(to)).is_ok() {
                        self.sessions.insert(to, slot);
                    } else {
                        self.drop_session(to);
                    }
                }
            }
            PeerEvent::Disconnected { addr, .. } => {
                // Dropping the inbox ends the session task.
                self.sessions.remove(&addr);
                self.forget_link(addr);
            }
            // Relayed paths do not apply to coordinator sessions; future
            // zudp events need nothing from the session table.
            _ => {}
        }
    }

    fn open(&mut self, peer: PeerAddr, key: [u8; 32]) {
        if key == self.replica_key {
            self.open_link(peer);
            return;
        }
        if !self.make_room(Source::from(peer)) {
            self.stats.rejected_sessions.fetch_add(1, Ordering::Relaxed);
            self.shared
                .coordinator
                .metrics()
                .sessions_refused
                .inc(["full"]);
            tracing::warn!("session limit reached; dropping a handshake");
            let _known = self.shared.sender.remove_peer(peer);
            return;
        }
        self.next_id += 1;
        let id = SessionId(self.next_id);
        let (inbox, input) = mpsc::channel(self.shared.config.session_queue);
        let identified = Arc::new(AtomicBool::new(false));
        self.unidentified.insert(
            id,
            Pending {
                peer,
                source: Source::from(peer),
                identified: Arc::clone(&identified),
            },
        );
        let session = Session::new(
            id,
            peer,
            DevicePublicKey::from_bytes(key),
            Arc::clone(&self.shared),
            inbox.downgrade(),
            identified,
            input,
        );
        self.tasks.spawn(async move {
            let peer = session.run().await;
            (peer, id)
        });
        self.sessions.insert(peer, Slot { id, inbox });
        self.shared.coordinator.metrics().handshakes.inc();
        self.stats
            .sessions
            .store(self.sessions.len(), Ordering::Relaxed);
        tracing::debug!(session = %id, "session opened");
    }

    /// Makes room for a session from `source`: evicts the oldest
    /// unidentified session of that source past its cap, the oldest
    /// unidentified one past the budget of unidentified sessions, and the
    /// oldest unidentified one when every session slot is taken. False
    /// when every session identified a device and none is left.
    fn make_room(&mut self, source: Source) -> bool {
        let sessions = &self.sessions;
        self.unidentified.retain(|id, pending| {
            !pending.identified.load(Ordering::Relaxed)
                && sessions
                    .get(&pending.peer)
                    .is_some_and(|slot| slot.id == *id)
        });
        let shared = Arc::clone(&self.shared);
        let config = &shared.config;
        let same: Vec<SessionId> = self
            .unidentified
            .iter()
            .filter(|(_, pending)| pending.source == source)
            .map(|(&id, _)| id)
            .collect();
        if same.len() >= config.unidentified_per_source.max(1) {
            self.evict(same[0]);
        }
        if self.unidentified.len() >= config.max_unidentified.max(1)
            && let Some(&oldest) = self.unidentified.keys().next()
        {
            self.evict(oldest);
        }
        if self.sessions.len() < config.max_sessions {
            return true;
        }
        match self.unidentified.keys().next() {
            Some(&oldest) => {
                self.evict(oldest);
                true
            }
            None => false,
        }
    }

    /// Closes the unidentified session `id`.
    fn evict(&mut self, id: SessionId) {
        if let Some(pending) = self.unidentified.remove(&id) {
            self.stats.evicted_sessions.fetch_add(1, Ordering::Relaxed);
            self.shared
                .coordinator
                .metrics()
                .sessions_refused
                .inc(["evicted"]);
            tracing::debug!(session = %id, "unidentified session evicted for a newer one");
            self.drop_session(pending.peer);
        }
    }

    /// Closes the session of `peer` now.
    fn drop_session(&mut self, peer: PeerAddr) {
        self.sessions.remove(&peer);
        let _known = self.shared.sender.remove_peer(peer);
        self.stats
            .sessions
            .store(self.sessions.len(), Ordering::Relaxed);
    }

    fn ended(&mut self, ended: Result<(PeerAddr, SessionId), tokio::task::JoinError>) {
        match ended {
            Ok((peer, id)) => {
                match self.sessions.get(&peer) {
                    // A newer session of the same peer keeps its transport.
                    Some(slot) if slot.id != id => {}
                    Some(_) => self.drop_session(peer),
                    None => {
                        let _known = self.shared.sender.remove_peer(peer);
                    }
                }
                tracing::debug!(session = %id, "session closed");
            }
            Err(error) => {
                tracing::error!(%error, "session task failed");
                // Its slot has no task left: drop slots whose inbox closed.
                self.sessions.retain(|_, slot| !slot.inbox.is_closed());
            }
        }
        self.stats
            .sessions
            .store(self.sessions.len(), Ordering::Relaxed);
    }

    /// A peer this replica dialed is up; it is a link if it proved the
    /// coordinator key (the dial pinned nothing, so check).
    fn dialed(&mut self, socket: &ZudpSocket<RawBytes>, peer: PeerAddr) {
        if self.links.contains_key(&peer) || self.sessions.contains_key(&peer) {
            return;
        }
        match socket.peer_remote_static_key(peer) {
            Some(key) if key == self.replica_key => self.open_link(peer),
            Some(_) => {
                tracing::warn!("a registered replica address answered with another key");
                let _known = self.shared.sender.remove_peer(peer);
            }
            None => {}
        }
    }

    /// Starts the link with another replica at `peer`: a writer task that
    /// sends what the router queues, and the router's hello.
    fn open_link(&mut self, peer: PeerAddr) {
        if self.links.contains_key(&peer) {
            return;
        }
        let (out, mut queue) = mpsc::channel::<ReplicaMessage>(router::LINK_QUEUE);
        let (relayed, frames) = mpsc::channel(router::RELAY_QUEUE);
        let endpoints = Arc::new(LinkEndpoints::default());
        let writer = || LinkWriter {
            sender: self.shared.sender.clone(),
            peer,
            send_timeout: self.shared.config.send_timeout,
            home: Some(self.shared.coordinator.org_id()),
        };
        let relay_writer = writer();
        let relay_task = self
            .link_writers
            .spawn(async move { relay_writer.relay(frames).await });
        let writer = writer();
        let due = Arc::clone(&endpoints);
        let task = self.link_writers.spawn(async move {
            loop {
                // Queued messages go first, so a device's endpoints never
                // overtake the claim that announced its session.
                let messages = tokio::select! {
                    biased;
                    message = queue.recv() => match message {
                        Some(message) => vec![message],
                        None => break,
                    },
                    () = due.ready() => due.take(),
                };
                if !writer.send_all(messages).await {
                    break;
                }
            }
            // The router dropped the link, or the transport failed.
            let _known = writer.sender.remove_peer(peer);
        });
        self.links.insert(peer, [task, relay_task]);
        self.shared
            .coordinator
            .metrics()
            .replica_links
            .set_count(self.links.len());
        self.shared.router.link_up(
            peer,
            LinkQueues {
                out,
                endpoints,
                relayed,
            },
        );
        tracing::debug!("replica link opened");
    }

    /// The transport of a link is gone.
    fn forget_link(&mut self, peer: PeerAddr) {
        if let Some(writers) = self.links.remove(&peer) {
            for writer in writers {
                writer.abort();
            }
            self.shared.router.link_down(peer);
            self.shared
                .coordinator
                .metrics()
                .replica_links
                .set_count(self.links.len());
        }
    }

    /// Ends a link now.
    fn close_link(&mut self, peer: PeerAddr) {
        self.forget_link(peer);
        let _known = self.shared.sender.remove_peer(peer);
    }

    async fn close_all(&mut self) {
        let links: Vec<PeerAddr> = self.links.keys().copied().collect();
        for peer in links {
            self.close_link(peer);
        }
        let peers: Vec<PeerAddr> = self.sessions.drain().map(|(peer, _)| peer).collect();
        self.tasks.shutdown().await;
        for peer in peers {
            let _known = self.shared.sender.remove_peer(peer);
        }
        self.stats.sessions.store(0, Ordering::Relaxed);
    }
}

/// Polls the organization's revision. Every replica polls the shared
/// database, so a write on any replica reaches the sessions of all of them
/// within one interval. When it moved, the sessions of the nodes the
/// changes may affect are told to sync; every session is when the affected
/// nodes cannot be told (the netmap cache failed), since syncing a node
/// whose netmap did not change only costs a transaction.
async fn watch_revision<C: Clock + 'static>(shared: Arc<Shared<C>>) {
    let coordinator = &shared.coordinator;
    let mut ticks = tokio::time::interval(shared.config.revision_poll);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut seen: Option<u64> = None;
    loop {
        ticks.tick().await;
        let revision = match coordinator.org().await {
            Ok(org) => org.revision,
            Err(error) => {
                tracing::warn!(%error, "cannot read the directory revision");
                continue;
            }
        };
        let metrics = coordinator.metrics();
        metrics
            .revision_database
            .set(i64::try_from(revision).unwrap_or(i64::MAX));
        let Some(after) = seen.filter(|&after| after < revision) else {
            if seen.is_none() {
                // Sessions sync when they start, but a slow database may
                // answer this first read after a session synced and the
                // directory moved again: those here sync once more.
                shared.router.netmap_changed(&Affected::All);
            }
            seen = Some(seen.map_or(revision, |seen| seen.max(revision)));
            metrics
                .revision_applied
                .set(i64::try_from(seen.unwrap_or(revision)).unwrap_or(i64::MAX));
            continue;
        };
        let (through, affected) = match coordinator.affected_since(after).await {
            Ok(answer) => answer,
            Err(error) => {
                tracing::warn!(%error, "cannot tell which netmaps changed; syncing every session");
                (revision, Affected::All)
            }
        };
        // Analytics settings are not in the change log: read them again
        // whenever the revision moves (their changes bump it).
        if let Err(error) = coordinator.refresh_analytics_policy().await {
            tracing::warn!(%error, "cannot read the analytics settings");
        }
        let told = shared.router.netmap_changed(&affected);
        tracing::debug!(after, through, told, "directory revision moved");
        seen = Some(through.max(revision));
        metrics.revision_wakes.inc();
        metrics
            .revision_applied
            .set(i64::try_from(through.max(revision)).unwrap_or(i64::MAX));
    }
}

/// Flushes received analytics reports every `analytics_flush`: one
/// transaction, then every report in it is acknowledged.
async fn flush_analytics<C: Clock + 'static>(shared: Arc<Shared<C>>) {
    let mut ticks = tokio::time::interval(shared.config.analytics_flush);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        if let Err(error) = shared.coordinator.flush_analytics().await {
            tracing::warn!(%error, "cannot store analytics reports; their nodes send them again");
        }
        let replica = shared.router.replica().0;
        if let Err(error) = shared.coordinator.record_control_health(replica).await {
            tracing::warn!(%error, "cannot record this replica's day");
        }
    }
}

/// Rolls analytics days up, applies retention and keeps the pin history,
/// hourly (each pass is idempotent).
async fn maintain_analytics<C: Clock + 'static>(shared: Arc<Shared<C>>) {
    let mut ticks = tokio::time::interval(ANALYTICS_MAINTENANCE);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        match shared.coordinator.maintain_analytics().await {
            Ok(report) => tracing::debug!(?report, "analytics maintained"),
            Err(error) => tracing::warn!(%error, "cannot maintain the analytics store"),
        }
    }
}

/// Tells the other replicas what callers spent here.
async fn share_spent(router: Arc<Router>) {
    let mut ticks = tokio::time::interval(SHARE_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        router.share_spent();
    }
}

/// Interval between passes of analytics upkeep.
const ANALYTICS_MAINTENANCE: Duration = Duration::from_secs(3_600);

/// Moves the schedule epoch at each boundary (one replica wins it),
/// expires change requests and turns stale posture reports into failing
/// ones, pushing what people should hear.
async fn maintain<C: Clock + 'static>(shared: Arc<Shared<C>>) {
    let coordinator = &shared.coordinator;
    let mut ticks = tokio::time::interval(shared.config.revision_poll);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut last_sweep = tokio::time::Instant::now();
    loop {
        ticks.tick().await;
        if let Err(error) = coordinator.advance_schedule().await {
            tracing::warn!(%error, "cannot advance the schedule epoch");
        }
        if let Err(error) = coordinator.end_dns_rules().await {
            tracing::warn!(%error, "cannot turn off the DNS rules that ended");
        }
        if last_sweep.elapsed() < shared.config.sweep_interval {
            continue;
        }
        last_sweep = tokio::time::Instant::now();
        match coordinator.expire_requests().await {
            Ok(notices) => deliver_notices(&shared, notices).await,
            Err(error) => tracing::warn!(%error, "cannot expire change requests"),
        }
        match coordinator.sweep_postures().await {
            Ok(notices) => deliver_notices(&shared, notices).await,
            Err(error) => tracing::warn!(%error, "cannot sweep posture reports"),
        }
        if let Err(error) = coordinator.sweep_reauthentication().await {
            tracing::warn!(%error, "cannot sweep re-authentication");
        }
        if let Err(error) = coordinator.sweep_tokens().await {
            tracing::warn!(%error, "cannot sweep API tokens");
        }
        match coordinator.sweep_scim().await {
            Ok(notices) => deliver_notices(&shared, notices).await,
            Err(error) => tracing::warn!(%error, "cannot sweep the directory connection"),
        }
        if let Err(error) = coordinator.sweep_records().await {
            tracing::warn!(%error, "cannot delete records past their retention");
        }
        match coordinator.sweep_webhooks().await {
            Ok(notices) => deliver_notices(&shared, notices).await,
            Err(error) => tracing::warn!(%error, "cannot sweep webhooks"),
        }
    }
}

/// Attempts due webhook deliveries every second, on every replica: the
/// claim decides which replica sends each one.
async fn deliver_webhooks<C: Clock + 'static>(shared: Arc<Shared<C>>) {
    let mut ticks = tokio::time::interval(WEBHOOK_POLL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        match shared.coordinator.deliver_webhooks().await {
            Ok(round) => {
                let deliveries = &shared.coordinator.metrics().webhook_deliveries;
                deliveries.add(["succeeded"], round.succeeded as u64);
                deliveries.add(
                    ["failed"],
                    round.attempted.saturating_sub(round.succeeded) as u64,
                );
                deliver_notices(&shared, round.notices).await;
            }
            Err(error) => tracing::warn!(%error, "cannot deliver webhooks"),
        }
    }
}

/// Pushes each notice to the devices of its audience, on whatever replica
/// their sessions are. Devices without a session miss it: notices are not
/// stored (the app reads requests and posture when it opens).
async fn deliver_notices<C: Clock>(shared: &Shared<C>, notices: Vec<Dispatch>) {
    for dispatch in notices {
        let devices = match shared.coordinator.audience(&dispatch.audience).await {
            Ok(devices) => devices,
            Err(error) => {
                tracing::warn!(%error, "cannot resolve who a notice is for");
                continue;
            }
        };
        for device in devices {
            let message = ServerMessage::Notice(Box::new(dispatch.notice.clone()));
            // Offline and overloaded sessions miss it.
            let result = match shared.router.deliver(device, message) {
                Ok(()) => "delivered",
                Err(_) => "missed",
            };
            shared.coordinator.metrics().notices.inc([result]);
            let kind = notice_kind(&dispatch.notice);
            let delivered = i64::from(result == "delivered");
            shared.coordinator.count_fact(
                acequia_core::control::admin::Dataset::AdminNotices,
                (kind, ""),
                &[delivered, 1 - delivered],
            );
        }
    }
}

/// A notice's kind for analytics: the event's variant (`RequestCreated`,
/// `PostureFailing`, …), never its content.
fn notice_kind(notice: &acequia_core::control::admin::Notice) -> &'static str {
    use acequia_core::control::admin::Notice;
    match notice {
        Notice::Admin(event) => crate::metrics::variant_name(event),
        Notice::Access(event) => crate::metrics::variant_name(event),
        other @ Notice::PolicyChanged { .. } => crate::metrics::variant_name(other),
    }
}

/// Tells network admins an approved exit node came or went; whether
/// anyone was told.
async fn tell_exit_presence<C: Clock>(shared: &Shared<C>, device: DeviceId, up: bool) -> bool {
    match shared.coordinator.exit_presence(device, up).await {
        Ok(notices) => {
            let told = !notices.is_empty();
            deliver_notices(shared, notices).await;
            told
        }
        Err(error) => {
            tracing::warn!(%device, %error, "cannot tell exit-node presence");
            false
        }
    }
}

/// Keeps this replica registered at `address` and dials the live replicas
/// it has no link to and whose id is larger (the other side dials the
/// rest), handing every dialed peer to the dispatcher.
/// The public half of the next key in `file`, or `None` when there is no
/// rotation under way or the file cannot be used (logged).
fn read_next_key(file: &TransportKeyFile) -> Option<CoordinatorKey> {
    match file.load_if_present() {
        Ok(key) => key.map(|key| key.coordinator_key()),
        Err(error) => {
            tracing::warn!(%error, "cannot read the next coordinator key; not announcing it");
            None
        }
    }
}

/// Follows the next key's file, so a rotation starts and is given up
/// without restarting the replica.
async fn watch_next_key<C: Clock + 'static>(shared: Arc<Shared<C>>, file: TransportKeyFile) {
    let mut ticks = tokio::time::interval(shared.config.replica_heartbeat);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        shared.set_next_key(read_next_key(&file));
    }
}

async fn heartbeat<C: Clock + 'static>(
    shared: Arc<Shared<C>>,
    address: SocketAddr,
    dialed: mpsc::Sender<PeerAddr>,
) {
    let me = shared.router.replica();
    let mut ticks = tokio::time::interval(shared.config.replica_heartbeat);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    tracing::info!(replica = %me, "registering as a replica");
    loop {
        ticks.tick().await;
        let live = match shared
            .coordinator
            .heartbeat_replica(
                me,
                address,
                shared.config.advertise_public.as_ref(),
                shared.config.replica_expiry,
            )
            .await
        {
            Ok(live) => live,
            Err(error) => {
                tracing::warn!(%error, "replica heartbeat failed");
                continue;
            }
        };
        shared.set_coordinators(&live);
        // `live` lists the others; this replica is live too.
        shared
            .coordinator
            .metrics()
            .replicas
            .set_count(live.len() + 1);
        for LiveReplica {
            id: replica,
            address: at,
            ..
        } in live
        {
            if replica <= me || shared.router.is_linked(replica) {
                continue;
            }
            let attempt =
                tokio::time::timeout(shared.config.peer_timeout, shared.sender.connect(at)).await;
            match attempt {
                Ok(Ok(peer)) => {
                    if dialed.send(peer).await.is_err() {
                        return;
                    }
                }
                // Registered addresses are not secret, but there is no need
                // to log them either.
                Ok(Err(_)) | Err(_) => {
                    tracing::debug!(%replica, "cannot reach a registered replica");
                }
            }
        }
    }
}

async fn refresh_blocklists<C: Clock>(coordinator: Arc<Coordinator<C>>, fetcher: Fetcher) {
    let mut ticks = tokio::time::interval(BLOCKLIST_CHECK_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = ticks.tick() => {}
            () = coordinator.blocklists_due() => {}
        }
        let scope = RefreshScope::Due(BLOCKLIST_REFRESH_INTERVAL);
        let result = match coordinator.refresh_blocklists(&fetcher, scope).await {
            Ok(report) if report.changed() => {
                tracing::info!("blocklist pins changed");
                "changed"
            }
            Ok(_) => "unchanged",
            Err(error) => {
                tracing::warn!(%error, "blocklist refresh failed");
                "failed"
            }
        };
        coordinator.metrics().blocklist_refreshes.inc([result]);
    }
}

async fn prune_changes<C: Clock>(coordinator: Arc<Coordinator<C>>) {
    let mut ticks = tokio::time::interval(PRUNE_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        if let Err(error) = coordinator.prune_changes(CHANGES_RETAINED).await {
            tracing::warn!(%error, "cannot prune the change log");
        }
    }
}

/// Encodes `message` at `version` with the ids of `home` relative to it,
/// refusing frames too large to arrive.
fn encode(
    version: acequia_core::control::ProtocolVersion,
    message: ServerMessage,
    home: OrgId,
) -> Option<Bytes> {
    match Envelope::new(version, message).encode(Some(home)) {
        Ok(frame) if frame.len() <= MAX_FRAME => Some(Bytes::from(frame)),
        Ok(frame) => {
            tracing::error!(
                bytes = frame.len(),
                "control message exceeds the largest frame; not sent"
            );
            None
        }
        Err(error) => {
            tracing::error!(%error, "cannot encode a control message");
            None
        }
    }
}

/// Decodes one client frame, ids of `home` relative to it.
fn decode(
    frame: &[u8],
    home: OrgId,
) -> Result<Envelope<ClientMessage>, acequia_core::control::DecodeError> {
    Envelope::decode(frame, Some(home))
}
