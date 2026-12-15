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
//! Replicas share only the database. Netmap updates work across replicas
//! because every replica polls the shared revision and applies the change
//! log to its own cache. Endpoints and other
//! session messages go through [`Router::deliver`], which reaches only the
//! sessions this replica holds; nodes whose sessions sit on different
//! replicas do not exchange endpoints yet.

mod router;
mod session;

use std::collections::HashMap;
use std::future::Future;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

use acequia_core::control::{ClientMessage, Envelope, ServerMessage};
use acequia_core::{DevicePublicKey, StaticKeypair};
use acequia_dns::Fetcher;
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use zudp::{Keypair, PeerAddr, PeerEvent, RawBytes, Zudp, ZudpSocket};

pub use router::{DeliverError, Router};

use crate::model::Clock;
use crate::{Affected, BLOCKLIST_REFRESH_INTERVAL, CHANGES_RETAINED, Coordinator, RefreshScope};
use session::{Input, Session, SessionId};

/// UDP port `serve` listens on by default.
pub const DEFAULT_PORT: u16 = 7447;

/// Largest control frame a session sends. zudp reassembles at most 1 024
/// fragments of about one MTU, so a larger message would never arrive.
pub const MAX_FRAME: usize = 1_000_000;

/// Frames per stream kept for retransmission. zudp drops them by age (10 s),
/// not on delivery, and a frame evicted early can never be retransmitted:
/// room for a chunked snapshot of about 10 MB sent within that age.
const SENT_BUFFER_FRAMES: usize = 8_192;

/// How often due blocklist sources are looked for.
const BLOCKLIST_CHECK_INTERVAL: Duration = Duration::from_hours(1);
/// How often the change log is pruned to [`CHANGES_RETAINED`] revisions.
const PRUNE_INTERVAL: Duration = Duration::from_hours(24);

/// Limits and timers of the control server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerConfig {
    /// UDP address to listen on.
    pub listen: SocketAddr,
    /// Concurrent sessions; handshakes beyond it are dropped.
    pub max_sessions: usize,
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
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), DEFAULT_PORT),
            max_sessions: 10_000,
            auth_timeout: Duration::from_secs(10),
            session_timeout: Duration::from_secs(60),
            revision_poll: Duration::from_secs(1),
            session_queue: 64,
            linger: Duration::from_secs(2),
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
}

/// Counters of a running server.
#[derive(Debug, Default)]
pub struct ServerStats {
    sessions: AtomicUsize,
    rejected_sessions: AtomicU64,
    revision_syncs: AtomicU64,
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

    /// Syncs sessions ran because the directory revision moved (not the
    /// first sync of a session, nor resyncs the node asked for).
    #[must_use]
    pub fn revision_syncs(&self) -> u64 {
        self.revision_syncs.load(Ordering::Relaxed)
    }
}

/// What every session shares.
struct Shared<C> {
    coordinator: Arc<Coordinator<C>>,
    router: Router,
    config: ServerConfig,
    sender: zudp::ZudpSender,
    stats: Arc<ServerStats>,
}

/// A bound control server.
pub struct Server<C> {
    coordinator: Arc<Coordinator<C>>,
    socket: ZudpSocket<RawBytes>,
    config: ServerConfig,
    fetcher: Option<Fetcher>,
    stats: Arc<ServerStats>,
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
        Ok(Self {
            coordinator,
            socket,
            config,
            fetcher: None,
            stats: Arc::default(),
        })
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

    /// Serves nodes until `shutdown` completes, then closes every session.
    ///
    /// # Errors
    ///
    /// [`ServeError::Transport`] when the zudp engine stops on its own.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<(), ServeError> {
        let Self {
            coordinator,
            mut socket,
            config,
            fetcher,
            stats,
        } = self;
        let mut background = JoinSet::new();
        if let Some(fetcher) = fetcher {
            background.spawn(refresh_blocklists(Arc::clone(&coordinator), fetcher));
        }
        background.spawn(prune_changes(Arc::clone(&coordinator)));

        let mut events = socket.events();
        let shared = Arc::new(Shared {
            coordinator,
            router: Router::default(),
            config,
            sender: socket.sender(),
            stats: Arc::clone(&stats),
        });
        background.spawn(watch_revision(Arc::clone(&shared)));
        let mut dispatcher = Dispatcher {
            shared,
            stats,
            sessions: HashMap::new(),
            tasks: JoinSet::new(),
            next_id: 0,
        };
        tracing::info!("control server running");
        let mut shutdown = std::pin::pin!(shutdown);
        let result = loop {
            tokio::select! {
                () = &mut shutdown => break Ok(()),
                packet = socket.recv() => match packet {
                    Ok(packet) => dispatcher.frame(&socket, packet.from, packet.msg.0),
                    Err(error) => break Err(ServeError::Transport(error)),
                },
                event = events.recv() => match event {
                    Ok(event) => dispatcher.event(&event),
                    Err(error) => break Err(ServeError::Transport(error)),
                },
                Some(ended) = dispatcher.tasks.join_next() => dispatcher.ended(ended),
            }
        };
        dispatcher.close_all().await;
        background.shutdown().await;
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
    tasks: JoinSet<(PeerAddr, SessionId)>,
    next_id: u64,
}

/// A session as the dispatcher holds it.
struct Slot {
    id: SessionId,
    inbox: mpsc::Sender<Input>,
}

impl<C: Clock + 'static> Dispatcher<C> {
    fn frame(&mut self, socket: &ZudpSocket<RawBytes>, peer: PeerAddr, frame: Bytes) {
        if !self.sessions.contains_key(&peer) {
            // Frames can overtake the `Connected` event.
            let Some(key) = socket.peer_remote_static_key(peer) else {
                return;
            };
            self.open(peer, key);
        }
        let Some(slot) = self.sessions.get(&peer) else {
            return;
        };
        if let Err(mpsc::error::TrySendError::Full(_)) = slot.inbox.try_send(Input::Frame(frame)) {
            tracing::warn!(session = %slot.id, "session queue full; closing it");
            self.drop_session(peer);
        }
    }

    fn event(&mut self, event: &PeerEvent) {
        match *event {
            PeerEvent::Connected { addr, key } => {
                if let Some(key) = key
                    && !self.sessions.contains_key(&addr)
                {
                    self.open(addr, key);
                }
            }
            PeerEvent::Reset { addr, key } => {
                // A new handshake from the same address: a new session.
                self.sessions.remove(&addr);
                if let Some(key) = key {
                    self.open(addr, key);
                }
            }
            PeerEvent::Migrated { from, to } => {
                if let Some(slot) = self.sessions.remove(&from) {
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
            }
            // Relayed paths do not apply to coordinator sessions; future
            // zudp events need nothing from the session table.
            _ => {}
        }
    }

    fn open(&mut self, peer: PeerAddr, key: [u8; 32]) {
        if self.sessions.len() >= self.shared.config.max_sessions {
            self.stats.rejected_sessions.fetch_add(1, Ordering::Relaxed);
            tracing::warn!("session limit reached; dropping a handshake");
            let _known = self.shared.sender.remove_peer(peer);
            return;
        }
        self.next_id += 1;
        let id = SessionId(self.next_id);
        let (inbox, input) = mpsc::channel(self.shared.config.session_queue);
        let session = Session::new(
            id,
            peer,
            DevicePublicKey::from_bytes(key),
            Arc::clone(&self.shared),
            inbox.downgrade(),
            input,
        );
        self.tasks.spawn(async move {
            let peer = session.run().await;
            (peer, id)
        });
        self.sessions.insert(peer, Slot { id, inbox });
        self.stats
            .sessions
            .store(self.sessions.len(), Ordering::Relaxed);
        tracing::debug!(session = %id, "session opened");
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

    async fn close_all(&mut self) {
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
    // Sessions sync when they start; only later moves matter.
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
        let Some(after) = seen.filter(|&after| after < revision) else {
            seen = Some(seen.map_or(revision, |seen| seen.max(revision)));
            continue;
        };
        let (through, affected) = match coordinator.affected_since(after).await {
            Ok(answer) => answer,
            Err(error) => {
                tracing::warn!(%error, "cannot tell which netmaps changed; syncing every session");
                (revision, Affected::All)
            }
        };
        let told = shared.router.netmap_changed(&affected);
        tracing::debug!(after, through, told, "directory revision moved");
        seen = Some(through.max(revision));
    }
}

async fn refresh_blocklists<C: Clock>(coordinator: Arc<Coordinator<C>>, fetcher: Fetcher) {
    let mut ticks = tokio::time::interval(BLOCKLIST_CHECK_INTERVAL);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        ticks.tick().await;
        let scope = RefreshScope::Due(BLOCKLIST_REFRESH_INTERVAL);
        match coordinator.refresh_blocklists(&fetcher, scope).await {
            Ok(report) => {
                if report.changed() {
                    tracing::info!("blocklist pins changed");
                }
            }
            Err(error) => tracing::warn!(%error, "blocklist refresh failed"),
        }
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

/// Encodes `message` at `version`, refusing frames too large to arrive.
fn encode(
    version: acequia_core::control::ProtocolVersion,
    message: ServerMessage,
) -> Option<Bytes> {
    match Envelope::new(version, message).encode() {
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

/// Decodes one client frame.
fn decode(frame: &[u8]) -> Result<Envelope<ClientMessage>, acequia_core::control::DecodeError> {
    Envelope::decode(frame)
}
