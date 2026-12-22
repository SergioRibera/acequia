//! The zudp data plane: one secure zudp socket per node, separate from the
//! control session, carrying tunneled IP packets as unreliable encrypted
//! datagrams (never reliable streams).
//!
//! # Who may talk to the node
//!
//! The socket runs Noise IK only ([`HandshakeMode::IkOnly`]): it answers
//! nobody who does not already hold the node's static key, so scanners
//! learn nothing. Its key allowlist ([`KeyPolicy::AllowList`]) holds exactly
//! the keys of the peers the daemon allows ([`DataPlane::allow_peer`] /
//! [`DataPlane::revoke_peer`], driven by the effective view: netmap peers,
//! on-demand pairs, devices that connected in) plus the coordinator key for
//! the relay. A revoked key's sessions end at once on both sides
//! (authenticated `Close`).
//!
//! # Attribution
//!
//! A received packet belongs to the peer whose static key authenticated
//! the session it arrived on, never to the address it came from: a relayed
//! handle names the key itself, a direct one is resolved through the
//! session table (`peer_remote_static_key`), and the key is mapped to the
//! device the daemon allowed with it. Packets from any other key are
//! dropped before they reach the engine.
//!
//! # Paths
//!
//! Peers are reached by static key. The first packet to a peer without a
//! session starts a dial (packets wait in a small bounded queue meanwhile):
//! the endpoints the coordinator reported for it are tried directly at once
//! (`connect_with_key`); zudp keeps one session per remote key, so every
//! dial returns that session's handle, which carries the packets.
//! When none answers, the coordinator's relay carries the session
//! (`connect_via`). While a session goes through the relay both ends look
//! for a direct path under it: they approve hole punching (the public
//! addresses the relay sees) and probe the endpoints the peer reported
//! (`probe_paths`: addresses of a shared LAN, which the relay never names),
//! at once, whenever the peer's endpoints or the network change, and with
//! growing waits otherwise. Sessions a peer opens
//! towards the node are used for replies as they are. Failed dials back
//! off per peer.
//!
//! Endpoints the node reports are its data-plane port on the address its
//! routing table uses towards the coordinator; addresses behind NAT are
//! found by the relay's introductions.
//!
//! # Underlay sockets
//!
//! The host's [`SocketHook`] (from [`Attach::socket_hook`]) runs on the
//! data socket once it is bound, on every socket that replaces it after a
//! network change, and again on the live one when the host asks
//! ([`DataPlane::reapply_socket_hook`]): that is how a tunnel holding the
//! default route keeps the data plane's datagrams out of itself.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};
use std::time::Duration;

use ::zudp::{
    DisconnectReason, HandshakeMode, KeyPolicy, Keypair, Packet, Path, PeerAddr, PeerEvent,
    RawBytes, RecvBufferSizes, Zudp, ZudpSender, ZudpSocket,
};
use acequia_core::control::PeerEndpoints;
use acequia_core::{DeviceId, DevicePublicKey};
use acequia_session::SocketHook;
use bytes::{Bytes, BytesMut};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::{Attach, DataPlane, PacketIo, PacketIoError, RelayTarget};
use crate::packet::PeerBatch;

/// Packets held per peer while its session is being set up.
const PENDING_PER_PEER: usize = 32;
/// Dial requests queued; a full queue drops the request (the next packet
/// asks again).
const DIAL_QUEUE: usize = 256;
/// Endpoints of one peer tried directly.
const MAX_DIRECT: usize = 8;
/// First wait before probing a relayed peer's endpoints again.
const PROBE_MIN: Duration = Duration::from_secs(30);
/// Longest wait between probes of a peer that stays relayed.
const PROBE_MAX: Duration = Duration::from_secs(300);
/// Local endpoints reported, the most the coordinator keeps per device
/// (interfaces are listed only on desktop).
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
const MAX_LOCAL_ENDPOINTS: usize = 16;
/// Endpoints kept for peers the daemon has not allowed yet.
const MAX_UNALLOWED_ENDPOINTS: usize = 4096;
/// First wait before dialing a peer again after a failed dial.
const RETRY_MIN: Duration = Duration::from_secs(1);
/// Longest wait between dials of an unreachable peer.
const RETRY_MAX: Duration = Duration::from_secs(30);
/// Longest wait between attempts to reach the relay.
const RELAY_RETRY_MAX: Duration = Duration::from_secs(30);
/// How long [`DataPlane::reapply_socket_hook`] waits for the receive pump
/// to run the hook on the live socket.
const REAPPLY_WAIT: Duration = Duration::from_secs(1);

/// Settings of the zudp data plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZudpSettings {
    /// UDP port (0: any free port).
    pub port: u16,
    /// Small receive buffers (about 0.1 MiB instead of 1.3 MiB, no UDP
    /// GRO), for memory-limited processes; more CPU per datagram under
    /// load.
    pub compact: bool,
    /// Threads decrypting large receive batches; `None`: zudp's default
    /// (one per core, up to 4).
    pub decrypt_threads: Option<NonZeroUsize>,
    /// How long a direct or relayed handshake may take.
    pub handshake_timeout: Duration,
    /// Interval between keepalives of an idle session (they also keep NAT
    /// mappings open); a peer silent for three of them is dropped.
    pub keepalive: Duration,
    /// Sessions at once (peers, the relay).
    pub max_sessions: usize,
}

impl Default for ZudpSettings {
    fn default() -> Self {
        Self {
            port: 0,
            compact: false,
            decrypt_threads: None,
            handshake_timeout: Duration::from_secs(2),
            keepalive: Duration::from_secs(10),
            max_sessions: 65_536,
        }
    }
}

/// The zudp data plane; [`DataPlane::attach`] binds one socket per node.
#[derive(Debug, Clone, Default)]
pub struct ZudpDataPlane {
    settings: ZudpSettings,
}

impl ZudpDataPlane {
    /// A data plane with `settings`.
    #[must_use]
    pub const fn new(settings: ZudpSettings) -> Self {
        Self { settings }
    }
}

/// Counters of one node's data plane.
#[derive(Debug, Default)]
pub struct ZudpStats {
    /// Packets received from keys the view does not hold (none expected:
    /// the allowlist refuses them; a race with a revocation at most).
    pub dropped_unknown: AtomicU64,
    /// Packets to peers the view does not hold.
    pub dropped_not_allowed: AtomicU64,
    /// Packets dropped while waiting for a session (queue full, or the dial
    /// failed).
    pub dropped_pending: AtomicU64,
    /// Packets the transport refused to send.
    pub dropped_send: AtomicU64,
    /// Sessions opened directly by this node.
    pub direct_dials: AtomicU64,
    /// Sessions opened by this node through the relay.
    pub relayed_dials: AtomicU64,
    /// Dials that reached the peer neither way.
    pub failed_dials: AtomicU64,
}

/// What the node knows about one allowed peer.
#[derive(Debug)]
struct Slot {
    key: [u8; 32],
    /// The session packets to the peer take.
    route: Option<PeerAddr>,
    endpoints: Vec<SocketAddr>,
    pending: VecDeque<Bytes>,
    dialing: bool,
    /// No dial before this instant (after failed dials).
    retry_at: Option<Instant>,
    retry_wait: Duration,
    /// When to look for a direct path next, while the route is relayed.
    probe_at: Option<Instant>,
    probe_wait: Duration,
}

impl Slot {
    fn new(key: [u8; 32], endpoints: Vec<SocketAddr>) -> Self {
        Self {
            key,
            route: None,
            endpoints,
            pending: VecDeque::new(),
            dialing: false,
            retry_at: None,
            retry_wait: RETRY_MIN,
            probe_at: None,
            probe_wait: PROBE_MIN,
        }
    }

    /// Looks for a direct path at once, if the route is relayed; whether
    /// there is anything to do.
    fn probe_soon(&mut self) -> bool {
        let relayed = self.route.is_some_and(|route| route.is_relayed());
        self.probe_at = relayed.then(Instant::now);
        self.probe_wait = PROBE_MIN;
        relayed
    }
}

#[derive(Debug, Default)]
struct Table {
    peers: HashMap<DeviceId, Slot>,
    by_key: HashMap<[u8; 32], DeviceId>,
    /// Endpoints reported for peers before the daemon allowed them.
    unallowed: HashMap<DeviceId, Vec<SocketAddr>>,
}

impl Table {
    /// Forgets that `key` authenticates `peer`; false (and nothing
    /// changes) when it belongs to another device, whose sessions must
    /// then be left alone.
    fn release_key(&mut self, key: [u8; 32], peer: DeviceId) -> bool {
        if self.by_key.get(&key) != Some(&peer) {
            return false;
        }
        self.by_key.remove(&key);
        true
    }
}

/// What the tasks and the engine's pumps share.
struct Shared {
    sender: ZudpSender,
    port: u16,
    bind: IpAddr,
    coordinator: SocketAddr,
    table: RwLock<Table>,
    relay: watch::Sender<Option<RelayTarget>>,
    /// Where the session with the relay currently is (it follows the relay
    /// when its address as seen from here changes); `None` while down.
    relay_at: Mutex<Option<SocketAddr>>,
    /// Wakes the relay task (network change, relay session lost).
    relay_check: Notify,
    /// Wakes the task probing relayed peers ([`Slot::probe_at`] moved).
    probe_check: Notify,
    dials: mpsc::Sender<DeviceId>,
    handshake_timeout: Duration,
    stats: Arc<ZudpStats>,
    /// Runs on every underlay socket of the data plane.
    socket_hook: Option<SocketHook>,
    /// Asks the receive pump, which holds the socket, to run the hook on
    /// it again; `reapplied` gets an answer each time it did.
    reapply: Notify,
    reapplied: Mutex<Vec<tokio::sync::oneshot::Sender<()>>>,
}

impl std::fmt::Debug for Shared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shared")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl Shared {
    /// Runs the hook on `socket` and answers whoever asked.
    fn reapply_on(&self, socket: &ZudpSocket<RawBytes>) {
        if let Some(hook) = &self.socket_hook
            && let Err(error) = socket.configure_socket(|handle| hook.apply_zudp(handle))
        {
            tracing::warn!(%error, "cannot set the host's options on the data socket");
        }
        let waiting = std::mem::take(
            &mut *self
                .reapplied
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        for done in waiting {
            let _gone = done.send(());
        }
    }

    fn read(&self) -> RwLockReadGuard<'_, Table> {
        self.table.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn write(&self) -> RwLockWriteGuard<'_, Table> {
        self.table.write().unwrap_or_else(PoisonError::into_inner)
    }

    fn relay_key(&self) -> Option<[u8; 32]> {
        self.relay.borrow().map(|relay| *relay.key.as_bytes())
    }

    /// Asks for a dial of `peer` unless one runs or it backs off.
    fn want_dial(&self, table: &mut Table, peer: DeviceId) {
        let Some(slot) = table.peers.get_mut(&peer) else {
            return;
        };
        if slot.dialing || slot.retry_at.is_some_and(|at| Instant::now() < at) {
            return;
        }
        if self.dials.try_send(peer).is_ok() {
            slot.dialing = true;
        }
    }

    /// `peer` is reached through `route` now; the packets it held go out.
    async fn routed(&self, peer: DeviceId, route: PeerAddr) {
        let pending: Vec<RawBytes> = {
            let mut table = self.write();
            let Some(slot) = table.peers.get_mut(&peer) else {
                return;
            };
            slot.route = Some(route);
            slot.dialing = false;
            slot.retry_at = None;
            slot.retry_wait = RETRY_MIN;
            if slot.probe_soon() {
                self.probe_check.notify_one();
            }
            slot.pending.drain(..).map(RawBytes).collect()
        };
        if !pending.is_empty()
            && self
                .sender
                .send_unreliable_many(pending, route)
                .await
                .is_err()
        {
            self.stats.dropped_send.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A dial of `peer` failed: its held packets are dropped and the next
    /// dial waits.
    fn unreachable(&self, peer: DeviceId) {
        let mut table = self.write();
        let Some(slot) = table.peers.get_mut(&peer) else {
            return;
        };
        let dropped = slot.pending.len() as u64;
        slot.pending.clear();
        slot.dialing = false;
        slot.retry_at = Some(Instant::now() + slot.retry_wait);
        slot.retry_wait = (slot.retry_wait * 2).min(RETRY_MAX);
        self.stats
            .dropped_pending
            .fetch_add(dropped, Ordering::Relaxed);
        self.stats.failed_dials.fetch_add(1, Ordering::Relaxed);
    }

    /// Forgets `route` wherever packets took it (the session ended).
    fn forget_route(&self, route: PeerAddr) {
        let mut table = self.write();
        for slot in table.peers.values_mut() {
            if slot.route == Some(route) {
                slot.route = None;
            }
        }
    }

    /// Whether packets on `route` go straight to the peer: a session opened
    /// through the relay keeps its relayed handle once it moved to a direct
    /// path.
    fn is_direct(&self, route: PeerAddr) -> bool {
        !route.is_relayed() || matches!(self.sender.peer_path(route), Some(Path::Direct(_)))
    }

    /// Probes the endpoints of the relayed peers whose time has come;
    /// when the next one is due.
    fn probe_due(&self) -> Option<Instant> {
        let now = Instant::now();
        let mut table = self.write();
        let mut next: Option<Instant> = None;
        for slot in table.peers.values_mut() {
            let (Some(route), Some(at)) = (slot.route, slot.probe_at) else {
                continue;
            };
            if !route.is_relayed() {
                slot.probe_at = None;
                continue;
            }
            let at = if at > now {
                at
            } else {
                if self.is_direct(route) {
                    // Should the path fall back to the relay, look again
                    // soon.
                    slot.probe_wait = PROBE_MIN;
                } else {
                    let candidates: Vec<SocketAddr> =
                        dialable_endpoints(&slot.endpoints, self.bind).collect();
                    if let Err(error) = self.sender.probe_paths(route, &candidates) {
                        tracing::debug!(%error, "direct path not probed");
                    }
                }
                let at = now + slot.probe_wait;
                slot.probe_wait = (slot.probe_wait * 2).min(PROBE_MAX);
                slot.probe_at = Some(at);
                at
            };
            next = Some(next.map_or(at, |next| next.min(at)));
        }
        next
    }

    /// Opens a session with `peer`: directly at its endpoints, all at once,
    /// then through the relay.
    async fn dial(self: Arc<Self>, peer: DeviceId) {
        let Some((key, endpoints)) = self.read().peers.get(&peer).map(|slot| {
            let endpoints: Vec<SocketAddr> = dialable_endpoints(&slot.endpoints, self.bind)
                .take(MAX_DIRECT)
                .collect();
            (slot.key, endpoints)
        }) else {
            return;
        };
        // Every dial returns the handle of the one session zudp keeps with
        // `key`, which may name another address than the one dialed.
        let mut direct = JoinSet::new();
        for endpoint in endpoints {
            let sender = self.sender.clone();
            let wait = self.handshake_timeout;
            direct.spawn(async move {
                tokio::time::timeout(wait, sender.connect_with_key(endpoint, key)).await
            });
        }
        while let Some(attempt) = direct.join_next().await {
            if let Ok(Ok(Ok(route))) = attempt {
                direct.abort_all();
                // A session the peer opened through the relay meanwhile is
                // the one every dial of its key returns.
                let counter = if route.is_relayed() {
                    &self.stats.relayed_dials
                } else {
                    &self.stats.direct_dials
                };
                counter.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(%peer, relayed = route.is_relayed(), "data-plane session");
                self.routed(peer, route).await;
                return;
            }
        }
        if let Some(relay) = self.relay_at() {
            let attempt =
                tokio::time::timeout(self.handshake_timeout, self.sender.connect_via(relay, key))
                    .await;
            if let Ok(Ok(route)) = attempt {
                // Both ends approve punching; zudp moves the session to a
                // direct path when the NATs let it.
                if let Err(error) = self.sender.punch(route) {
                    tracing::debug!(%error, "hole punching not started");
                }
                self.stats.relayed_dials.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(%peer, "relayed data-plane session");
                self.routed(peer, route).await;
                return;
            }
        }
        tracing::debug!(%peer, "peer not reachable on the data plane");
        self.unreachable(peer);
    }

    /// A session with `key` is up at `addr` (opened by either end).
    async fn connected(&self, addr: PeerAddr, key: [u8; 32]) {
        if self.relay_key() == Some(key) {
            if let PeerAddr::Direct(at) = addr
                && self.relay.borrow().is_some_and(|relay| relay.address == at)
            {
                self.relay_moved(Some(at));
            }
            return;
        }
        let peer = {
            let table = self.read();
            let Some(&peer) = table.by_key.get(&key) else {
                return;
            };
            // A relayed session with an allowed peer: approve punching
            // from this end too.
            if addr.is_relayed()
                && let Err(error) = self.sender.punch(addr)
            {
                tracing::debug!(%error, "hole punching not approved");
            }
            if table
                .peers
                .get(&peer)
                .is_some_and(|slot| slot.route.is_some() && !slot.dialing)
            {
                return;
            }
            peer
        };
        self.routed(peer, addr).await;
    }

    fn relay_at(&self) -> Option<SocketAddr> {
        *self.relay_at.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The relay session is at `at` now (`None`: down).
    fn relay_moved(&self, at: Option<SocketAddr>) {
        *self.relay_at.lock().unwrap_or_else(PoisonError::into_inner) = at;
        if let Some(at) = at {
            // Sessions peers open through the relay arrive from where the
            // relay is now.
            self.sender.accept_relayed_from(at);
        }
    }

    fn migrated(&self, from: PeerAddr, to: PeerAddr) {
        if let (PeerAddr::Direct(from), PeerAddr::Direct(to)) = (from, to)
            && self.relay_at() == Some(from)
        {
            self.relay_moved(Some(to));
        }
        let mut table = self.write();
        for slot in table.peers.values_mut() {
            if slot.route == Some(from) {
                slot.route = Some(to);
            }
        }
    }

    /// The session at `addr` ended. One replaced by a newer session with
    /// the same key ([`DisconnectReason::Replaced`]) is announced before
    /// the newer one's `Connected`, which then takes its place as the
    /// route.
    fn disconnected(&self, addr: PeerAddr, reason: DisconnectReason) {
        if reason == DisconnectReason::Replaced {
            tracing::debug!(%addr, "data-plane session replaced by a newer one with its key");
        }
        if let PeerAddr::Direct(at) = addr
            && self.relay_at() == Some(at)
        {
            self.relay_moved(None);
            self.relay_check.notify_one();
        }
        self.forget_route(addr);
    }
}

/// The reported `endpoints` worth dialing from a socket bound to `bind`.
fn dialable_endpoints(
    endpoints: &[SocketAddr],
    bind: IpAddr,
) -> impl Iterator<Item = SocketAddr> + '_ {
    endpoints
        .iter()
        .copied()
        .filter(move |endpoint| dialable(*endpoint, bind))
}

/// Whether a reported endpoint is worth dialing from a socket bound to
/// `bind`.
fn dialable(endpoint: SocketAddr, bind: IpAddr) -> bool {
    let ip = endpoint.ip();
    endpoint.port() != 0
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
        && (bind.is_unspecified() || bind.is_ipv4() == ip.is_ipv4())
}

/// The receive side: only one pump reads at a time.
struct Receiver {
    socket: ZudpSocket<RawBytes>,
    packets: Vec<Packet<RawBytes>>,
    /// Packets of `packets` already handed out.
    next: usize,
}

/// One node's zudp data plane.
pub struct ZudpIo {
    receiver: tokio::sync::Mutex<Receiver>,
    shared: Arc<Shared>,
    tasks: Vec<tokio::task::AbortHandle>,
}

impl std::fmt::Debug for ZudpIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZudpIo")
            .field("port", &self.shared.port)
            .finish_non_exhaustive()
    }
}

impl Drop for ZudpIo {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl ZudpIo {
    /// The UDP port the data plane listens on.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.shared.port
    }

    /// Live counters.
    #[must_use]
    pub fn stats(&self) -> Arc<ZudpStats> {
        Arc::clone(&self.shared.stats)
    }

    /// Whether the session with the relay is up.
    #[must_use]
    pub fn relay_up(&self) -> bool {
        self.shared.relay_at().is_some()
    }

    /// Whether packets to `peer` currently go through the relay (`None`:
    /// no session).
    #[must_use]
    pub fn relayed(&self, peer: DeviceId) -> Option<bool> {
        self.shared
            .read()
            .peers
            .get(&peer)
            .and_then(|slot| slot.route)
            .map(|route| !self.shared.is_direct(route))
    }

    /// Ends every session (authenticated `Close`), so peers drop them at
    /// once instead of by timeout.
    pub async fn close(&self) {
        self.receiver.lock().await.socket.close().await;
    }
}

impl super::PeerPaths for ZudpIo {
    fn path(&self, peer: DeviceId) -> super::PathInfo {
        let route = self
            .shared
            .read()
            .peers
            .get(&peer)
            .and_then(|slot| slot.route);
        let Some(route) = route else {
            return super::PathInfo::default();
        };
        super::PathInfo {
            path: if self.shared.is_direct(route) {
                acequia_ipc::PeerPath::Direct
            } else {
                acequia_ipc::PeerPath::Relayed
            },
            rtt: self.shared.sender.peer_srtt(route),
        }
    }

    fn counters(&self) -> super::DataPlaneCounters {
        let stats = &self.shared.stats;
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        super::DataPlaneCounters {
            dropped_unknown: get(&stats.dropped_unknown),
            dropped_not_allowed: get(&stats.dropped_not_allowed),
            dropped_pending: get(&stats.dropped_pending),
            dropped_send: get(&stats.dropped_send),
            direct_dials: get(&stats.direct_dials),
            relayed_dials: get(&stats.relayed_dials),
            failed_dials: get(&stats.failed_dials),
        }
    }
}

impl PacketIo for ZudpIo {
    async fn recv_many(&self, batch: &mut PeerBatch) -> Result<(), PacketIoError> {
        let mut receiver = self.receiver.lock().await;
        let Receiver {
            socket,
            packets,
            next,
        } = &mut *receiver;
        loop {
            if *next >= packets.len() {
                packets.clear();
                *next = 0;
                let limit = batch.free_slots().max(1);
                // `recv_many` loses nothing when cancelled: it only waits
                // on a channel and appends to `packets` once it returns.
                tokio::select! {
                    outcome = socket.recv_many(packets, limit) => {
                        outcome.map_err(|_| PacketIoError::Closed)?;
                    }
                    () = self.shared.reapply.notified() => {
                        self.shared.reapply_on(socket);
                        continue;
                    }
                }
            }
            let mut appended = false;
            let mut unrouted: Vec<(DeviceId, PeerAddr)> = Vec::new();
            {
                let table = self.shared.read();
                // Consecutive packets usually share a sender: resolve it once.
                let mut last: Option<(PeerAddr, Option<DeviceId>)> = None;
                while let Some(packet) = packets.get(*next) {
                    let device = match last {
                        Some((from, device)) if from == packet.from => device,
                        _ => {
                            let key = match packet.from {
                                PeerAddr::Relayed { key, .. } => Some(key),
                                PeerAddr::Direct(_) => socket.peer_remote_static_key(packet.from),
                            };
                            let device = key.and_then(|key| table.by_key.get(&key).copied());
                            if let Some(device) = device
                                && table
                                    .peers
                                    .get(&device)
                                    .is_some_and(|slot| slot.route.is_none())
                            {
                                unrouted.push((device, packet.from));
                            }
                            last = Some((packet.from, device));
                            device
                        }
                    };
                    let Some(device) = device else {
                        self.shared
                            .stats
                            .dropped_unknown
                            .fetch_add(1, Ordering::Relaxed);
                        *next += 1;
                        continue;
                    };
                    if batch.push(device, &packet.msg.0).is_err() {
                        if batch.is_empty() {
                            // Larger than the whole batch: never fits.
                            *next += 1;
                            continue;
                        }
                        break;
                    }
                    appended = true;
                    *next += 1;
                }
            }
            // Replies go back on the session a peer opened towards us.
            for (device, from) in unrouted {
                self.shared.routed(device, from).await;
            }
            if appended {
                return Ok(());
            }
        }
    }

    fn send_many(
        &self,
        batch: &PeerBatch,
    ) -> impl Future<Output = Result<(), PacketIoError>> + Send {
        // Runs of packets to one peer, each copied once into one buffer
        // (zudp copies it again into the buffer it seals in).
        let mut routed: Vec<(PeerAddr, Vec<RawBytes>)> = Vec::new();
        {
            let shared = &self.shared;
            let mut unrouted: Vec<(DeviceId, Vec<Bytes>)> = Vec::new();
            {
                let table = shared.read();
                for (peer, packets) in runs(batch) {
                    match table.peers.get(&peer) {
                        Some(Slot {
                            route: Some(route), ..
                        }) => routed.push((*route, packets.into_iter().map(RawBytes).collect())),
                        Some(_) => unrouted.push((peer, packets)),
                        None => {
                            shared
                                .stats
                                .dropped_not_allowed
                                .fetch_add(packets.len() as u64, Ordering::Relaxed);
                        }
                    }
                }
            }
            if !unrouted.is_empty() {
                let mut table = shared.write();
                for (peer, packets) in unrouted {
                    if let Some(slot) = table.peers.get_mut(&peer) {
                        for packet in packets {
                            if slot.pending.len() < PENDING_PER_PEER {
                                slot.pending.push_back(packet);
                            } else {
                                shared.stats.dropped_pending.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    shared.want_dial(&mut table, peer);
                }
            }
        }
        let shared = Arc::clone(&self.shared);
        async move {
            for (route, packets) in routed {
                let count = packets.len() as u64;
                match shared.sender.send_unreliable_many(packets, route).await {
                    Ok(()) => {}
                    Err(::zudp::Error::EngineStopped { .. } | ::zudp::Error::ChannelClosed) => {
                        return Err(PacketIoError::Closed);
                    }
                    Err(_) => {
                        // The session ended under the packets (closed,
                        // timed out, removed): dial again on the next ones.
                        shared
                            .stats
                            .dropped_send
                            .fetch_add(count, Ordering::Relaxed);
                        shared.forget_route(route);
                    }
                }
            }
            Ok(())
        }
    }
}

/// The packets of `batch` grouped into runs of one peer, each run copied
/// into one shared buffer.
fn runs(batch: &PeerBatch) -> Vec<(DeviceId, Vec<Bytes>)> {
    let mut runs = Vec::new();
    let mut packets = batch.iter().peekable();
    while let Some((peer, first)) = packets.next() {
        let mut lens = vec![first.len()];
        let mut buf = BytesMut::with_capacity(first.len() * 4);
        buf.extend_from_slice(first);
        while let Some((_, packet)) = packets.next_if(|(next, _)| *next == peer) {
            lens.push(packet.len());
            buf.extend_from_slice(packet);
        }
        let mut buf = buf.freeze();
        let run = lens.into_iter().map(|len| buf.split_to(len)).collect();
        runs.push((peer, run));
    }
    runs
}

impl DataPlane for ZudpDataPlane {
    type Io = ZudpIo;

    fn attach(
        &self,
        attach: Attach<'_>,
    ) -> impl Future<Output = Result<ZudpIo, PacketIoError>> + Send {
        let settings = self.settings;
        let keypair = Keypair {
            public: *attach.keypair.public(),
            private: *attach.keypair.secret(),
        };
        let coordinator = attach.coordinator;
        let socket_hook = attach.socket_hook.cloned();
        async move { bind(settings, keypair, coordinator, socket_hook).await }
    }

    /// Every usable address of the host's interfaces in the socket's
    /// family (istmo's endpoint candidates: up, not loopback, not this
    /// process's tunnel, global before private), read anew on each call:
    /// the daemon asks after every network change. The source address the
    /// routing table picks towards the coordinator stands in when the
    /// interfaces cannot be listed.
    fn local_endpoints(&self, io: &ZudpIo) -> Vec<SocketAddr> {
        let shared = &io.shared;
        if !shared.bind.is_unspecified() {
            return vec![SocketAddr::new(shared.bind, shared.port)];
        }
        #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
        if let Some(endpoints) = interface_endpoints(shared.bind, shared.port) {
            return endpoints;
        }
        route_source(shared.coordinator, shared.socket_hook.as_ref())
            .map(|ip| vec![SocketAddr::new(ip, shared.port)])
            .unwrap_or_default()
    }

    fn peer_endpoints(&self, io: &ZudpIo, update: &PeerEndpoints) {
        let mut table = io.shared.write();
        if let Some(slot) = table.peers.get_mut(&update.peer) {
            if slot.endpoints != update.endpoints {
                slot.endpoints.clone_from(&update.endpoints);
                if slot.probe_soon() {
                    io.shared.probe_check.notify_one();
                }
            }
            // New endpoints are worth a dial before the backoff ends.
            slot.retry_at = None;
        } else if update.endpoints.is_empty() {
            table.unallowed.remove(&update.peer);
        } else if table.unallowed.len() < MAX_UNALLOWED_ENDPOINTS
            || table.unallowed.contains_key(&update.peer)
        {
            table
                .unallowed
                .insert(update.peer, update.endpoints.clone());
        }
    }

    fn allow_peer(&self, io: &ZudpIo, peer: DeviceId, key: DevicePublicKey) -> bool {
        let key = *key.as_bytes();
        let shared = &io.shared;
        let replaced = {
            let mut table = shared.write();
            // A key authenticates one device: packets on its sessions are
            // attributed to that device alone.
            if table.by_key.get(&key).is_some_and(|owner| *owner != peer) {
                tracing::debug!(%peer, "key still allowed for another device; not allowed yet");
                return false;
            }
            let endpoints = table.unallowed.remove(&peer).unwrap_or_default();
            let replaced = match table.peers.get_mut(&peer) {
                Some(slot) if slot.key == key => return true,
                Some(slot) => {
                    let old = slot.key;
                    *slot = Slot::new(key, std::mem::take(&mut slot.endpoints));
                    Some(old)
                }
                None => {
                    table.peers.insert(peer, Slot::new(key, endpoints));
                    None
                }
            };
            let replaced = replaced.filter(|old| table.release_key(*old, peer));
            table.by_key.insert(key, peer);
            replaced
        };
        if let Some(old) = replaced {
            let _was_allowed = shared.sender.revoke_key(old);
        }
        if let Err(error) = shared.sender.allow_key(key) {
            tracing::error!(%error, "cannot allow a peer's key on the data plane");
        }
        true
    }

    fn revoke_peer(&self, io: &ZudpIo, peer: DeviceId) {
        let shared = &io.shared;
        let key = {
            let mut table = shared.write();
            table.unallowed.remove(&peer);
            let Some(slot) = table.peers.remove(&peer) else {
                return;
            };
            if !table.release_key(slot.key, peer) {
                return;
            }
            slot.key
        };
        // Its sessions end now, on both sides.
        if let Err(error) = shared.sender.revoke_key(key) {
            tracing::error!(%error, "cannot revoke a peer's key on the data plane");
        }
    }

    fn set_relay(&self, io: &ZudpIo, relay: Option<RelayTarget>) {
        let shared = &io.shared;
        if let Some(relay) = relay {
            if let Err(error) = shared.sender.allow_key(*relay.key.as_bytes()) {
                tracing::error!(%error, "cannot allow the relay's key on the data plane");
            }
            shared.sender.accept_relayed_from(relay.address);
        }
        shared.relay.send_if_modified(|current| {
            let changed = *current != relay;
            *current = relay;
            changed
        });
    }

    fn network_changed(&self, io: &ZudpIo) {
        let shared = &io.shared;
        shared.relay_check.notify_one();
        for slot in shared.write().peers.values_mut() {
            slot.probe_soon();
        }
        shared.probe_check.notify_one();
    }

    /// Hands the request to the receive pump, which holds the socket, and
    /// waits up to [`REAPPLY_WAIT`] for it.
    async fn reapply_socket_hook(&self, io: &ZudpIo) {
        let shared = &io.shared;
        if shared.socket_hook.is_none() {
            return;
        }
        let (done, ran) = tokio::sync::oneshot::channel();
        shared
            .reapplied
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(done);
        shared.reapply.notify_one();
        if tokio::time::timeout(REAPPLY_WAIT, ran).await.is_err() {
            tracing::warn!("the data socket did not take the host's options in time");
        }
    }
}

/// The source address the routing table picks towards `target` (no packet
/// is sent), for a socket the host's hook ran on like the data socket.
fn route_source(target: SocketAddr, hook: Option<&SocketHook>) -> Option<IpAddr> {
    let any: IpAddr = if target.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let probe = std::net::UdpSocket::bind(SocketAddr::new(any, 0)).ok()?;
    if let Some(hook) = hook {
        #[cfg(unix)]
        let borrowed = std::os::fd::AsFd::as_fd(&probe);
        #[cfg(windows)]
        let borrowed = std::os::windows::io::AsSocket::as_socket(&probe);
        hook.apply(borrowed).ok()?;
    }
    probe.connect(target).ok()?;
    let ip = probe.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then_some(ip)
}

async fn bind(
    settings: ZudpSettings,
    keypair: Keypair,
    coordinator: SocketAddr,
    socket_hook: Option<SocketHook>,
) -> Result<ZudpIo, PacketIoError> {
    let bind: IpAddr = if coordinator.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    let mut builder = Zudp::default()
        .bind_ip(bind)
        .port(settings.port)
        .security(keypair)
        .handshake_mode(HandshakeMode::IkOnly)
        .key_policy(KeyPolicy::AllowList)
        .handshake_timeout(settings.handshake_timeout)
        .keepalive_interval(settings.keepalive)
        .max_peers(settings.max_sessions);
    if let Some(hook) = &socket_hook {
        builder = hook.install(builder);
    }
    if settings.compact {
        builder = builder.recv_buffers(RecvBufferSizes::compact());
    }
    if let Some(threads) = settings.decrypt_threads {
        builder = builder.decrypt_threads(threads);
    }
    let socket = builder
        .listen::<RawBytes>()
        .await
        .map_err(|error| PacketIoError::Io(std::io::Error::other(error)))?;
    let port = socket
        .local_addr()
        .map_err(|error| PacketIoError::Io(std::io::Error::other(error)))?
        .port();
    let (dials, requests) = mpsc::channel(DIAL_QUEUE);
    let (relay, relay_target) = watch::channel(None);
    let shared = Arc::new(Shared {
        sender: socket.sender(),
        port,
        bind,
        coordinator,
        table: RwLock::default(),
        relay,
        relay_at: Mutex::new(None),
        relay_check: Notify::new(),
        probe_check: Notify::new(),
        dials,
        handshake_timeout: settings.handshake_timeout,
        stats: Arc::default(),
        socket_hook,
        reapply: Notify::new(),
        reapplied: Mutex::default(),
    });
    let tasks = vec![
        tokio::spawn(dialer(Arc::clone(&shared), requests)).abort_handle(),
        tokio::spawn(watch_events(Arc::clone(&shared), socket.events())).abort_handle(),
        tokio::spawn(keep_relay(Arc::clone(&shared), relay_target)).abort_handle(),
        tokio::spawn(probe_relayed(Arc::clone(&shared))).abort_handle(),
    ];
    tracing::info!(port, "data plane listening");
    Ok(ZudpIo {
        receiver: tokio::sync::Mutex::new(Receiver {
            socket,
            packets: Vec::new(),
            next: 0,
        }),
        shared,
        tasks,
    })
}

/// Runs the dials the send path asks for, each in its own task.
async fn dialer(shared: Arc<Shared>, mut requests: mpsc::Receiver<DeviceId>) {
    let mut running = JoinSet::new();
    loop {
        tokio::select! {
            request = requests.recv() => match request {
                Some(peer) => {
                    running.spawn(Arc::clone(&shared).dial(peer));
                }
                None => return,
            },
            Some(_) = running.join_next(), if !running.is_empty() => {}
        }
    }
}

/// Follows sessions as zudp reports them.
async fn watch_events(shared: Arc<Shared>, mut events: ::zudp::PeerEvents) {
    loop {
        let Ok(event) = events.recv().await else {
            return;
        };
        match event {
            PeerEvent::Connected {
                addr,
                key: Some(key),
            }
            | PeerEvent::Reset {
                addr,
                key: Some(key),
            } => shared.connected(addr, key).await,
            PeerEvent::Migrated { from, to } => shared.migrated(from, to),
            PeerEvent::Disconnected { addr, reason } => shared.disconnected(addr, reason),
            // A relayed session changes paths under a stable handle.
            PeerEvent::PathChanged { path, .. } => {
                tracing::debug!(
                    direct = matches!(path, Path::Direct(_)),
                    "relayed session changed path"
                );
            }
            // Sessions without a key do not exist on a secure socket.
            _ => {}
        }
    }
}

/// Looks for direct paths to the peers reached through the relay.
async fn probe_relayed(shared: Arc<Shared>) {
    loop {
        match shared.probe_due() {
            Some(at) => tokio::select! {
                () = tokio::time::sleep_until(at) => {}
                () = shared.probe_check.notified() => {}
            },
            None => shared.probe_check.notified().await,
        }
    }
}

/// Keeps a session with the relay while one is offered: it carries the
/// sessions of peers this node cannot reach directly, and the sessions
/// they open towards it.
async fn keep_relay(shared: Arc<Shared>, mut target: watch::Receiver<Option<RelayTarget>>) {
    let mut wait = Duration::from_secs(1);
    loop {
        let relay = *target.borrow_and_update();
        if let Some(relay) = relay
            && shared.relay_at().is_none()
        {
            let attempt = tokio::time::timeout(
                shared.handshake_timeout,
                shared
                    .sender
                    .connect_with_key(relay.address, *relay.key.as_bytes()),
            )
            .await;
            if let Ok(Ok(at)) = attempt {
                if let PeerAddr::Direct(at) = at {
                    shared.relay_moved(Some(at));
                }
                wait = Duration::from_secs(1);
                tracing::debug!("relay session up");
            } else {
                tracing::debug!("relay not reachable; retrying");
                tokio::select! {
                    () = tokio::time::sleep(wait) => {}
                    changed = target.changed() => if changed.is_err() { return },
                }
                wait = (wait * 2).min(RELAY_RETRY_MAX);
                continue;
            }
        }
        tokio::select! {
            changed = target.changed() => if changed.is_err() { return },
            () = shared.relay_check.notified() => {}
        }
    }
}

/// The data-plane port on every usable interface address of the socket's
/// family (istmo's endpoint candidates: global before private, no
/// link-local, not the tunnel); `None` when the interfaces cannot be
/// listed or none qualifies. Android and iOS have no interface listing;
/// the route's source stands in there.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn interface_endpoints(bind: IpAddr, port: u16) -> Option<Vec<SocketAddr>> {
    use istmo_vpn::desktop::{CandidateFilter, NetworkInterfaces};

    let filter = CandidateFilter::default()
        .ipv4(bind.is_ipv4())
        .ipv6(bind.is_ipv6());
    match NetworkInterfaces::snapshot() {
        Ok(interfaces) => {
            let mut endpoints: Vec<SocketAddr> = interfaces
                .endpoint_candidates(filter)
                .iter()
                .map(|candidate| candidate.socket_addr(port))
                .collect();
            endpoints.dedup();
            endpoints.truncate(MAX_LOCAL_ENDPOINTS);
            (!endpoints.is_empty()).then_some(endpoints)
        }
        Err(error) => {
            tracing::debug!(%error, "cannot list interfaces; reporting the route's source");
            None
        }
    }
}
