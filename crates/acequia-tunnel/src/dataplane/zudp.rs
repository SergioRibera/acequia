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
//! The socket serves IPv4 and IPv6 at once, whichever the coordinator is
//! reached over: behind a carrier's NAT the IPv4 way often only exists
//! through the relay, while both ends have an IPv6 address of their own.
//! Endpoints the node reports are its data-plane port on its interfaces'
//! addresses, or on phones on the ones its routing table uses towards the
//! internet, after the public one of [`ZudpSettings::public_endpoint`];
//! addresses behind NAT are found by the relay's introductions.
//!
//! # Keys that are replaced
//!
//! A socket has one static key, so a node that moves to a new key
//! ([`DataPlane::rotate`]) opens a second socket with it and keeps the
//! first for a while: packets take the session of either, the new key's
//! once there is one. A peer whose key changes is reached through the old
//! key's session until the new key has one, both attributed to it; the old
//! key is revoked shortly after, or after [`RETIRING_MAX`] at the latest.
//! A node with a fixed port gets it back once the old socket is gone.
//!
//! # Underlay sockets
//!
//! The host's [`SocketHook`] (from [`Attach::socket_hook`]) runs on the
//! data socket once it is bound, on every socket that replaces it after a
//! network change, and again on the live one when the host asks
//! ([`DataPlane::reapply_socket_hook`]): that is how a tunnel holding the
//! default route keeps the data plane's datagrams out of itself.

use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{
    Arc, Mutex, OnceLock, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard, Weak,
};
use std::time::Duration;

use ::zudp::{
    DisconnectReason, HandshakeMode, KeyPolicy, Keypair, Packet, Path, PeerAddr, PeerEvent,
    RawBytes, RecvBufferSizes, Zudp, ZudpSender, ZudpSocket,
};
use acequia_core::control::PeerEndpoints;
use acequia_core::{DeviceId, DevicePublicKey, StaticKeypair};
use acequia_session::SocketHook;
use bytes::{Bytes, BytesMut};
use tokio::sync::{Notify, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

use super::{Attach, DataPlane, PacketIo, PacketIoError, RelayTarget};
use crate::packet::{PeerBatch, flow_of};

/// Packets held per peer while its session is being set up.
const PENDING_PER_PEER: usize = 32;
/// Dial requests queued; a full queue drops the request (the next packet
/// asks again).
const DIAL_QUEUE: usize = 256;
/// Endpoints of one peer tried directly.
const MAX_DIRECT: usize = 8;
/// Endpoints one dial tries in all, those that arrive while it runs
/// included.
const MAX_DIALED: usize = 16;
/// How long a dial tries the direct ways alone before the relay joins in.
/// Longer than a handshake takes on most direct paths, so those rarely start
/// relayed; short enough not to be noticed where only the relay works.
const RELAY_AFTER: Duration = Duration::from_millis(250);
/// Silence after which a path that carries traffic counts as dead: longer than
/// a roaming phone or a busy radio stays quiet, far shorter than the three
/// keepalives an idle session is given.
const DEAD_PATH_AFTER: Duration = Duration::from_secs(3);
/// First wait before probing a relayed peer's endpoints again.
const PROBE_MIN: Duration = Duration::from_secs(30);
/// Longest wait between probes of a peer that stays relayed.
const PROBE_MAX: Duration = Duration::from_secs(300);
/// Local endpoints reported, the most the coordinator keeps per device
/// (interfaces are listed only on desktop).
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

/// Where the data socket binds: every address of both families.
const UNSPECIFIED_BOTH: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);
/// Addresses of the documentation ranges, for asking the routing table
/// which source it uses towards the internet: nothing is sent there.
const INTERNET: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
];

/// How long a peer's old key still counts once its new one has a session.
const RETIRING_SOON: Duration = Duration::from_secs(5);
/// How long a peer's old key counts when its new one gets no session.
const RETIRING_MAX: Duration = Duration::from_secs(60);
/// How long the socket on a temporary port stays once the one on the fixed
/// port took its place.
const PORT_OVERLAP: Duration = Duration::from_secs(5);
/// How long the fixed port may take to be free again.
const PORT_WAIT: Duration = Duration::from_secs(2);
/// How long ending the sessions of a replaced socket may take.
const CLOSE_WAIT: Duration = Duration::from_secs(1);

/// Settings of the zudp data plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZudpSettings {
    /// UDP port (0: any free port).
    pub port: u16,
    /// Address peers reach the port at when no interface has it: a port
    /// published by a container engine or forwarded by a router. Reported
    /// before the interfaces' addresses.
    pub public_endpoint: Option<SocketAddr>,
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
            public_endpoint: None,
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
    /// The key it had before, while its session still counts.
    retiring: Option<Retiring>,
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

/// A peer's replaced key.
#[derive(Debug)]
struct Retiring {
    key: [u8; 32],
    route: Option<PeerAddr>,
    /// When it is revoked.
    until: Instant,
}

impl Slot {
    /// The session packets to the peer take now.
    fn way(&self) -> Option<PeerAddr> {
        self.route
            .or_else(|| self.retiring.as_ref().and_then(|old| old.route))
    }

    /// The session of `key`, one of the peer's.
    fn route_of(&self, key: [u8; 32]) -> Option<PeerAddr> {
        if key == self.key {
            return self.route;
        }
        self.retiring
            .as_ref()
            .filter(|old| old.key == key)
            .and_then(|old| old.route)
    }

    fn new(key: [u8; 32], endpoints: Vec<SocketAddr>) -> Self {
        Self {
            key,
            retiring: None,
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
    /// Endpoints of a peer being dialed changed.
    endpoint_news: Notify,
    dials: mpsc::Sender<DeviceId>,
    handshake_timeout: Duration,
    stats: Arc<ZudpStats>,
    /// Runs on every underlay socket of the data plane.
    socket_hook: Option<SocketHook>,
    /// Wakes the task revoking replaced keys ([`Retiring::until`] moved).
    retire_check: Notify,
    /// The socket with the node's newer key, once there is one.
    successor: OnceLock<Weak<Self>>,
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

    /// `peer` is reached through `route`, a session of its `key`, now; the
    /// packets it held go out.
    async fn routed(&self, peer: DeviceId, route: PeerAddr, key: [u8; 32]) {
        let pending: Vec<RawBytes> = {
            let mut table = self.write();
            let Some(slot) = table.peers.get_mut(&peer) else {
                return;
            };
            if slot.key == key {
                slot.route = Some(route);
                slot.dialing = false;
                slot.retry_at = None;
                slot.retry_wait = RETRY_MIN;
                if let Some(old) = &mut slot.retiring {
                    old.until = old.until.min(Instant::now() + RETIRING_SOON);
                    self.retire_check.notify_one();
                }
                if slot.probe_soon() {
                    self.probe_check.notify_one();
                }
            } else if let Some(old) = slot.retiring.as_mut().filter(|old| old.key == key) {
                old.route = Some(route);
            } else {
                // Dialed before the peer's key changed.
                return;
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

    /// Forgets `route` wherever packets took it (the session ended). A
    /// peer that ended the session of a key being replaced, its own or the
    /// node's, has the new one: that one is dialed at once.
    fn forget_route(&self, route: PeerAddr) {
        let successor = self.successor.get().and_then(Weak::upgrade);
        let mut table = self.write();
        let mut lost = Vec::new();
        for (peer, slot) in &mut table.peers {
            if slot.route == Some(route) {
                slot.route = None;
                if successor.is_some() {
                    lost.push(*peer);
                }
            }
            if let Some(old) = &mut slot.retiring
                && old.route == Some(route)
            {
                old.route = None;
                old.until = Instant::now();
                self.retire_check.notify_one();
                lost.push(*peer);
            }
        }
        if let Some(successor) = successor {
            drop(table);
            successor.dial_now(&lost);
        } else {
            self.dial_locked(&mut table, &lost);
        }
    }

    /// Dials those of `peers` without a session, whatever they back off.
    fn dial_now(&self, peers: &[DeviceId]) {
        self.dial_locked(&mut self.write(), peers);
    }

    fn dial_locked(&self, table: &mut Table, peers: &[DeviceId]) {
        for peer in peers {
            let Some(slot) = table.peers.get_mut(peer) else {
                continue;
            };
            if slot.route.is_none() {
                slot.retry_at = None;
                slot.retry_wait = RETRY_MIN;
                self.want_dial(table, *peer);
            }
        }
    }

    /// Revokes the replaced keys whose time came; when the next one's
    /// does.
    fn retire_due(&self) -> Option<Instant> {
        let now = Instant::now();
        let mut next: Option<Instant> = None;
        let mut due = Vec::new();
        {
            let mut table = self.write();
            for (peer, slot) in &mut table.peers {
                if let Some(old) = slot.retiring.take_if(|old| old.until <= now) {
                    due.push((*peer, old.key));
                } else if let Some(old) = &slot.retiring {
                    next = Some(next.map_or(old.until, |next| next.min(old.until)));
                }
            }
            due.retain(|(peer, key)| table.release_key(*key, *peer));
        }
        for (_, key) in due {
            self.revoke(key);
        }
        next
    }

    /// Ends the sessions of `key`, on both sides, and refuses new ones.
    fn revoke(&self, key: [u8; 32]) {
        if let Err(error) = self.sender.revoke_key(key) {
            tracing::error!(%error, "cannot revoke a peer's key on the data plane");
        }
    }

    fn allow(&self, key: [u8; 32]) {
        if let Err(error) = self.sender.allow_key(key) {
            tracing::error!(%error, "cannot allow a peer's key on the data plane");
        }
    }

    /// Knows and allows what `other`, the socket it replaces, does.
    fn take_after(&self, other: &Self) {
        let mut table = self.write();
        {
            let known = other.read();
            for (peer, slot) in &known.peers {
                self.allow(slot.key);
                table.by_key.insert(slot.key, *peer);
                table
                    .peers
                    .insert(*peer, Slot::new(slot.key, slot.endpoints.clone()));
            }
            table.unallowed.clone_from(&known.unallowed);
        }
        drop(table);
        let relay = *other.relay.borrow();
        self.offer_relay(relay);
    }

    /// Lets go of the peers without a session: a socket on its way out
    /// only serves those it has.
    fn keep_connected_peers(&self) {
        let gone: Vec<[u8; 32]> = {
            let mut table = self.write();
            let gone: Vec<(DeviceId, [u8; 32])> = table
                .peers
                .iter()
                .filter(|(_, slot)| slot.way().is_none())
                .map(|(peer, slot)| (*peer, slot.key))
                .collect();
            for (peer, key) in &gone {
                table.peers.remove(peer);
                table.release_key(*key, *peer);
            }
            table.unallowed = HashMap::new();
            table.peers.shrink_to_fit();
            table.by_key.shrink_to_fit();
            gone.into_iter().map(|(_, key)| key).collect()
        };
        for key in gone {
            self.revoke(key);
        }
    }

    fn offer_relay(&self, relay: Option<RelayTarget>) {
        if let Some(relay) = relay {
            self.allow(*relay.key.as_bytes());
            self.sender.accept_relayed_from(relay.address);
        }
        self.relay.send_if_modified(|current| {
            let changed = *current != relay;
            *current = relay;
            changed
        });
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

    /// The endpoints of `peer` a dial of its `key` has not `tried`, up to
    /// [`MAX_DIRECT`] at a time and [`MAX_DIALED`] in all; they count as
    /// tried now.
    fn untried(
        &self,
        peer: DeviceId,
        key: [u8; 32],
        tried: &mut HashSet<SocketAddr>,
    ) -> Vec<SocketAddr> {
        let table = self.read();
        let Some(slot) = table.peers.get(&peer).filter(|slot| slot.key == key) else {
            return Vec::new();
        };
        let room = MAX_DIALED.saturating_sub(tried.len()).min(MAX_DIRECT);
        let fresh: Vec<SocketAddr> = dialable_endpoints(&slot.endpoints, self.bind)
            .filter(|endpoint| !tried.contains(endpoint))
            .take(room)
            .collect();
        tried.extend(&fresh);
        fresh
    }

    /// Opens a session with `peer`: directly at its endpoints, all at once,
    /// and through the relay too when none answered within [`RELAY_AFTER`].
    /// The first that answers carries the packets; a relayed session then
    /// moves to a direct path when there is one.
    async fn dial(self: Arc<Self>, peer: DeviceId) {
        let Some(key) = self.read().peers.get(&peer).map(|slot| slot.key) else {
            return;
        };
        // Every dial returns the handle of the one session zudp keeps with
        // `key`, which may name another address than the one dialed.
        let mut dials = JoinSet::new();
        let mut tried = HashSet::new();
        let mut relay_after = std::pin::pin!(tokio::time::sleep(RELAY_AFTER));
        let mut relay_tried = false;
        loop {
            // Listening before the endpoints are read: news in between is
            // not missed.
            let mut news = std::pin::pin!(self.endpoint_news.notified());
            news.as_mut().enable();
            for endpoint in self.untried(peer, key, &mut tried) {
                let sender = self.sender.clone();
                let wait = self.handshake_timeout;
                dials.spawn(async move {
                    tokio::time::timeout(wait, sender.connect_with_key(endpoint, key)).await
                });
            }
            if !relay_tried && (dials.is_empty() || relay_after.is_elapsed()) {
                relay_tried = true;
                if let Some(relay) = self.relay_at() {
                    let sender = self.sender.clone();
                    let wait = self.handshake_timeout;
                    dials.spawn(async move {
                        tokio::time::timeout(wait, sender.connect_via(relay, key)).await
                    });
                }
            }
            let attempt = tokio::select! {
                attempt = dials.join_next() => match attempt {
                    Some(attempt) => attempt,
                    None => break,
                },
                () = &mut relay_after, if !relay_tried => continue,
                // A peer that replaced its key moves to another port, and
                // where to arrives after the key: the dial under way goes
                // there too instead of waiting for the old one to fail.
                () = news => continue,
            };
            if let Ok(Ok(Ok(route))) = attempt {
                dials.abort_all();
                self.opened(peer, route, key).await;
                return;
            }
        }
        tracing::debug!(%peer, "peer not reachable on the data plane");
        self.unreachable(peer);
    }

    /// A dial of `peer` opened a session, or found the one the peer opened
    /// meanwhile.
    async fn opened(&self, peer: DeviceId, route: PeerAddr, key: [u8; 32]) {
        let counter = if route.is_relayed() {
            // Both ends approve punching; zudp moves the session to a
            // direct path when the NATs let it.
            if let Err(error) = self.sender.punch(route) {
                tracing::debug!(%error, "hole punching not started");
            }
            &self.stats.relayed_dials
        } else {
            &self.stats.direct_dials
        };
        counter.fetch_add(1, Ordering::Relaxed);
        tracing::debug!(%peer, relayed = route.is_relayed(), "data-plane session");
        self.routed(peer, route, key).await;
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
                .is_some_and(|slot| slot.route_of(key).is_some() && !slot.dialing)
            {
                return;
            }
            peer
        };
        self.routed(peer, addr, key).await;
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
            if let Some(old) = &mut slot.retiring
                && old.route == Some(from)
            {
                old.route = Some(to);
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
        && (bind == UNSPECIFIED_BOTH || bind.is_ipv4() == ip.is_ipv4())
}

/// The receive side: only one pump reads at a time.
struct Receiver {
    socket: ZudpSocket<RawBytes>,
    packets: Vec<Packet<RawBytes>>,
    /// Packets of `packets` already handed out.
    next: usize,
}

impl Receiver {
    /// Waits until packets are there to hand out. Loses nothing when
    /// cancelled: it only waits on a channel and appends to `packets` once
    /// that returns.
    async fn ready(&mut self, shared: &Shared, limit: usize) -> Result<(), PacketIoError> {
        while self.next >= self.packets.len() {
            self.packets.clear();
            self.next = 0;
            tokio::select! {
                outcome = self.socket.recv_many(&mut self.packets, limit) => {
                    outcome.map_err(|_| PacketIoError::Closed)?;
                }
                () = shared.reapply.notified() => shared.reapply_on(&self.socket),
            }
        }
        Ok(())
    }

    /// Hands out what is there as long as `batch` has room; whether
    /// anything was.
    async fn deliver(&mut self, shared: &Shared, batch: &mut PeerBatch) -> bool {
        let mut appended = false;
        let mut unrouted: Vec<(DeviceId, PeerAddr, [u8; 32])> = Vec::new();
        {
            let table = shared.read();
            // Consecutive packets usually share a sender: resolve it once.
            let mut last: Option<(PeerAddr, Option<DeviceId>)> = None;
            while let Some(packet) = self.packets.get(self.next) {
                let device = match last {
                    Some((from, device)) if from == packet.from => device,
                    _ => {
                        let key = match packet.from {
                            PeerAddr::Relayed { key, .. } => Some(key),
                            PeerAddr::Direct(_) => self.socket.peer_remote_static_key(packet.from),
                        };
                        let known = key.and_then(|key| Some((*table.by_key.get(&key)?, key)));
                        if let Some((device, key)) = known
                            && table
                                .peers
                                .get(&device)
                                .is_some_and(|slot| slot.route_of(key).is_none())
                        {
                            unrouted.push((device, packet.from, key));
                        }
                        let device = known.map(|(device, _)| device);
                        last = Some((packet.from, device));
                        device
                    }
                };
                let Some(device) = device else {
                    shared.stats.dropped_unknown.fetch_add(1, Ordering::Relaxed);
                    self.next += 1;
                    continue;
                };
                if batch.push(device, &packet.msg.0).is_err() {
                    if batch.is_empty() {
                        // Larger than the whole batch: never fits.
                        self.next += 1;
                        continue;
                    }
                    break;
                }
                appended = true;
                self.next += 1;
            }
        }
        // Replies go back on the session a peer opened towards us.
        for (device, from, key) in unrouted {
            shared.routed(device, from, key).await;
        }
        appended
    }
}

/// One socket, with one key of the node.
struct End {
    receiver: tokio::sync::Mutex<Receiver>,
    shared: Arc<Shared>,
    tasks: Vec<tokio::task::AbortHandle>,
}

impl Drop for End {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

impl End {
    /// Tells every peer the session is over, once the receive pump let go
    /// of the socket.
    async fn close(&self) {
        let closed = tokio::time::timeout(CLOSE_WAIT, async {
            self.receiver.lock().await.socket.close().await;
        });
        if closed.await.is_err() {
            tracing::debug!("a data socket was dropped without telling every peer");
        }
    }
}

/// The node's sockets.
#[derive(Clone)]
struct Ends {
    current: Arc<End>,
    /// The one it replaced, while peers move over.
    previous: Option<Arc<End>>,
}

impl Ends {
    fn all(&self) -> impl Iterator<Item = &Arc<Shared>> {
        std::iter::once(&self.current)
            .chain(&self.previous)
            .map(|end| &end.shared)
    }

    /// The session packets to `peer` take, and the socket it is on.
    fn way(&self, peer: DeviceId) -> Option<(&Arc<Shared>, PeerAddr)> {
        self.all().find_map(|shared| {
            let route = shared.read().peers.get(&peer).and_then(Slot::way)?;
            Some((shared, route))
        })
    }
}

/// What every socket of the node is opened with.
#[derive(Clone)]
struct Binding {
    settings: ZudpSettings,
    coordinator: SocketAddr,
    socket_hook: Option<SocketHook>,
    stats: Arc<ZudpStats>,
    endpoints_changed: Option<Arc<Notify>>,
}

impl Binding {
    fn endpoints_changed(&self) {
        if let Some(host) = &self.endpoints_changed {
            host.notify_one();
        }
    }
}

/// One node's zudp data plane.
pub struct ZudpIo {
    ends: Arc<watch::Sender<Ends>>,
    binding: Binding,
    /// The task that ends the replaced socket.
    retiring: Mutex<Option<tokio::task::AbortHandle>>,
}

impl std::fmt::Debug for ZudpIo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ZudpIo")
            .field("port", &self.port())
            .finish_non_exhaustive()
    }
}

impl Drop for ZudpIo {
    fn drop(&mut self) {
        self.stop_retiring();
    }
}

impl ZudpIo {
    fn ends(&self) -> Ends {
        self.ends.borrow().clone()
    }

    fn current(&self) -> Arc<Shared> {
        Arc::clone(&self.ends.borrow().current.shared)
    }

    fn stop_retiring(&self) {
        let task = self
            .retiring
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            task.abort();
        }
    }

    /// The UDP port the data plane listens on.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.ends.borrow().current.shared.port
    }

    /// Live counters.
    #[must_use]
    pub fn stats(&self) -> Arc<ZudpStats> {
        Arc::clone(&self.binding.stats)
    }

    /// Whether the session with the relay is up.
    #[must_use]
    pub fn relay_up(&self) -> bool {
        self.current().relay_at().is_some()
    }

    /// Whether packets to `peer` currently go through the relay (`None`:
    /// no session).
    #[must_use]
    pub fn relayed(&self, peer: DeviceId) -> Option<bool> {
        self.ends()
            .way(peer)
            .map(|(shared, route)| !shared.is_direct(route))
    }

    /// Whether the socket with the node's previous key is still open.
    #[must_use]
    pub fn replacing(&self) -> bool {
        self.ends.borrow().previous.is_some()
    }

    /// Ends every session (authenticated `Close`), so peers drop them at
    /// once instead of by timeout.
    pub async fn close(&self) {
        self.stop_retiring();
        let ends = self.ends();
        ends.current.receiver.lock().await.socket.close().await;
        if let Some(previous) = ends.previous {
            previous.receiver.lock().await.socket.close().await;
        }
    }

    /// Moves to a socket with `keypair`; the current one goes on for
    /// `overlap`.
    async fn rotate(
        &self,
        keypair: &StaticKeypair,
        overlap: Duration,
    ) -> Result<(), PacketIoError> {
        self.stop_retiring();
        let Ends { current, previous } = self.ends();
        // The key before the last one is not waited for any longer.
        if let Some(previous) = previous {
            self.ends.send_modify(|ends| ends.previous = None);
            previous.close().await;
        }
        if self.binding.settings.compact {
            current.shared.keep_connected_peers();
        }
        // The current socket has the fixed port, if there is one.
        let next = Arc::new(open(&self.binding, keypair, 0).await?);
        next.shared.take_after(&current.shared);
        let _first = current.shared.successor.set(Arc::downgrade(&next.shared));
        self.ends.send_replace(Ends {
            current: Arc::clone(&next),
            previous: Some(Arc::clone(&current)),
        });
        tracing::info!("data plane moved to the device's new key");
        let task = tokio::spawn(retire_socket(
            Arc::clone(&self.ends),
            self.binding.clone(),
            keypair.clone(),
            overlap,
        ));
        *self.retiring.lock().unwrap_or_else(PoisonError::into_inner) = Some(task.abort_handle());
        Ok(())
    }
}

/// Ends the replaced socket after `overlap`, then takes the fixed port
/// again, if there is one: a third socket, with the same key as the
/// second, whose sessions replace that one's.
async fn retire_socket(
    ends: Arc<watch::Sender<Ends>>,
    binding: Binding,
    keypair: StaticKeypair,
    overlap: Duration,
) {
    tokio::time::sleep(overlap).await;
    end_previous(&ends).await;
    binding.endpoints_changed();
    tracing::debug!("the socket with the device's previous key is closed");
    let port = binding.settings.port;
    if port == 0 {
        return;
    }
    let deadline = Instant::now() + PORT_WAIT;
    let settled = loop {
        match open(&binding, &keypair, port).await {
            Ok(end) => break Arc::new(end),
            Err(_) if Instant::now() < deadline => {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(error) => {
                tracing::warn!(
                    port,
                    error = %crate::error_chain(&error),
                    "cannot listen on the configured port again; staying on another until the next start"
                );
                return;
            }
        }
    };
    let temporary = Arc::clone(&ends.borrow().current);
    settled.shared.take_after(&temporary.shared);
    // Both have the same key: the relay keeps the session of one.
    temporary.shared.offer_relay(None);
    let connected: Vec<DeviceId> = temporary
        .shared
        .read()
        .peers
        .iter()
        .filter(|(_, slot)| slot.way().is_some())
        .map(|(peer, _)| *peer)
        .collect();
    let _first = temporary
        .shared
        .successor
        .set(Arc::downgrade(&settled.shared));
    ends.send_replace(Ends {
        current: Arc::clone(&settled),
        previous: Some(temporary),
    });
    settled.shared.dial_now(&connected);
    binding.endpoints_changed();
    tokio::time::sleep(PORT_OVERLAP).await;
    end_previous(&ends).await;
    binding.endpoints_changed();
}

async fn end_previous(ends: &watch::Sender<Ends>) {
    let mut ended = None;
    ends.send_modify(|ends| ended = ends.previous.take());
    if let Some(ended) = ended {
        ended.close().await;
    }
}

impl super::PeerPaths for ZudpIo {
    fn path(&self, peer: DeviceId) -> super::PathInfo {
        let ends = self.ends();
        let Some((shared, route)) = ends.way(peer) else {
            return super::PathInfo::default();
        };
        super::PathInfo {
            path: if shared.is_direct(route) {
                acequia_ipc::PeerPath::Direct
            } else {
                acequia_ipc::PeerPath::Relayed
            },
            rtt: shared.sender.peer_srtt(route),
        }
    }

    fn counters(&self) -> super::DataPlaneCounters {
        let stats = &self.binding.stats;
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
        let mut changes = self.ends.subscribe();
        loop {
            let ends = changes.borrow_and_update().clone();
            let limit = batch.free_slots().max(1);
            // Another pump may hold the sockets for as long as nothing
            // arrives; it lets go when they change.
            let mut current = tokio::select! {
                receiver = ends.current.receiver.lock() => receiver,
                moved = changes.changed() => {
                    moved.map_err(|_| PacketIoError::Closed)?;
                    continue;
                }
            };
            let Some(previous) = &ends.previous else {
                tokio::select! {
                    ready = current.ready(&ends.current.shared, limit) => ready?,
                    moved = changes.changed() => {
                        moved.map_err(|_| PacketIoError::Closed)?;
                        continue;
                    }
                }
                if current.deliver(&ends.current.shared, batch).await {
                    return Ok(());
                }
                continue;
            };
            let mut older = tokio::select! {
                receiver = previous.receiver.lock() => receiver,
                moved = changes.changed() => {
                    moved.map_err(|_| PacketIoError::Closed)?;
                    continue;
                }
            };
            let appended = tokio::select! {
                ready = current.ready(&ends.current.shared, limit) => {
                    ready?;
                    current.deliver(&ends.current.shared, batch).await
                }
                Ok(()) = older.ready(&previous.shared, limit) => {
                    older.deliver(&previous.shared, batch).await
                }
                moved = changes.changed() => {
                    moved.map_err(|_| PacketIoError::Closed)?;
                    continue;
                }
            };
            if appended {
                return Ok(());
            }
        }
    }

    fn send_many(
        &self,
        batch: &PeerBatch,
    ) -> impl Future<Output = Result<(), PacketIoError>> + Send {
        let ends = self.ends();
        // Runs of packets to one peer, each copied once into one buffer
        // (zudp copies it again into the buffer it seals in).
        let mut routed: Vec<(Arc<Shared>, PeerAddr, Vec<RawBytes>)> = Vec::new();
        {
            let shared = &ends.current.shared;
            let older = ends.previous.as_ref().map(|end| &end.shared);
            let raw = |packets: Vec<Bytes>| packets.into_iter().map(RawBytes).collect();
            // Those without a session of the keys in use now; the packets
            // that no other session took wait for it.
            let mut unrouted: Vec<(DeviceId, Vec<Bytes>)> = Vec::new();
            {
                let table = shared.read();
                for (peer, packets) in runs(batch) {
                    let Some(slot) = table.peers.get(&peer) else {
                        shared
                            .stats
                            .dropped_not_allowed
                            .fetch_add(packets.len() as u64, Ordering::Relaxed);
                        continue;
                    };
                    if let Some(route) = slot.way() {
                        routed.push((Arc::clone(shared), route, raw(packets)));
                        if slot.route.is_none() {
                            unrouted.push((peer, Vec::new()));
                        }
                    } else if let Some(older) = older
                        && let Some(route) = older.read().peers.get(&peer).and_then(Slot::way)
                    {
                        routed.push((Arc::clone(older), route, raw(packets)));
                        unrouted.push((peer, Vec::new()));
                    } else {
                        unrouted.push((peer, packets));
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
        async move {
            for (shared, route, packets) in routed {
                let count = packets.len() as u64;
                match shared.sender.send_unreliable_many(packets, route).await {
                    Ok(()) => {}
                    Err(::zudp::Error::EngineStopped { .. } | ::zudp::Error::ChannelClosed)
                        if Arc::ptr_eq(&shared, &ends.current.shared) =>
                    {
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
        let binding = Binding {
            settings: self.settings,
            coordinator: attach.coordinator,
            socket_hook: attach.socket_hook.cloned(),
            stats: Arc::default(),
            endpoints_changed: attach.endpoints_changed.cloned(),
        };
        let keypair = attach.keypair.clone();
        async move {
            let current = open(&binding, &keypair, binding.settings.port).await?;
            Ok(ZudpIo {
                ends: Arc::new(watch::Sender::new(Ends {
                    current: Arc::new(current),
                    previous: None,
                })),
                binding,
                retiring: Mutex::new(None),
            })
        }
    }

    fn rotate(
        &self,
        io: &ZudpIo,
        keypair: &StaticKeypair,
        overlap: Duration,
    ) -> impl Future<Output = Result<(), PacketIoError>> + Send {
        let keypair = keypair.clone();
        async move { io.rotate(&keypair, overlap).await }
    }

    /// Every usable address of the host's interfaces, of both families in
    /// turns (istmo's endpoint candidates: up, not loopback, not this
    /// process's tunnel, global before private), read anew on each call:
    /// the daemon asks after every network change. The source addresses the
    /// routing table picks towards the coordinator and the internet stand
    /// in when the interfaces cannot be listed. While the node's key is being replaced
    /// the addresses of the socket with the new one come first.
    fn local_endpoints(&self, io: &ZudpIo) -> Vec<SocketAddr> {
        let ends = io.ends();
        let mut endpoints: Vec<SocketAddr> = self
            .settings
            .public_endpoint
            .into_iter()
            .chain(ends.all().flat_map(|end| endpoints(end)))
            .collect();
        endpoints.truncate(MAX_LOCAL_ENDPOINTS);
        endpoints
    }

    fn peer_endpoints(&self, io: &ZudpIo, update: &PeerEndpoints) {
        for shared in io.ends().all() {
            shared.peer_endpoints(update);
        }
    }

    fn allow_peer(&self, io: &ZudpIo, peer: DeviceId, key: DevicePublicKey) -> bool {
        let ends = io.ends();
        if let Some(previous) = &ends.previous {
            previous.shared.allow_peer(peer, *key.as_bytes());
        }
        ends.current.shared.allow_peer(peer, *key.as_bytes())
    }

    fn revoke_peer(&self, io: &ZudpIo, peer: DeviceId) {
        for shared in io.ends().all() {
            shared.revoke_peer(peer);
        }
    }

    fn set_relay(&self, io: &ZudpIo, relay: Option<RelayTarget>) {
        for shared in io.ends().all() {
            shared.offer_relay(relay);
        }
    }

    fn network_changed(&self, io: &ZudpIo) {
        for shared in io.ends().all() {
            shared.relay_check.notify_one();
            for slot in shared.write().peers.values_mut() {
                slot.probe_soon();
            }
            shared.probe_check.notify_one();
        }
    }

    /// Hands the request to the receive pump, which holds the socket, and
    /// waits up to [`REAPPLY_WAIT`] for it.
    async fn reapply_socket_hook(&self, io: &ZudpIo) {
        if io.binding.socket_hook.is_none() {
            return;
        }
        let ends = io.ends();
        let mut asked = Vec::new();
        for shared in ends.all() {
            let (done, ran) = tokio::sync::oneshot::channel();
            shared
                .reapplied
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(done);
            shared.reapply.notify_one();
            asked.push(ran);
        }
        let all = async {
            for ran in asked {
                let _gone = ran.await;
            }
        };
        if tokio::time::timeout(REAPPLY_WAIT, all).await.is_err() {
            tracing::warn!("the data socket did not take the host's options in time");
        }
    }
}

impl Shared {
    fn peer_endpoints(&self, update: &PeerEndpoints) {
        let mut table = self.write();
        if let Some(slot) = table.peers.get_mut(&update.peer) {
            if slot.endpoints != update.endpoints {
                slot.endpoints.clone_from(&update.endpoints);
                if slot.dialing {
                    self.endpoint_news.notify_waiters();
                }
                if slot.probe_soon() {
                    self.probe_check.notify_one();
                }
            }
            // New endpoints are worth a dial before the backoff ends.
            slot.retry_at = None;
            if slot.retiring.is_some() && slot.route.is_none() {
                self.want_dial(&mut table, update.peer);
            }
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

    fn allow_peer(&self, peer: DeviceId, key: [u8; 32]) -> bool {
        let mut gone = Vec::new();
        {
            let mut table = self.write();
            // A key authenticates one device: packets on its sessions are
            // attributed to that device alone. One that device replaced is
            // free.
            if let Some(owner) = table.by_key.get(&key).copied()
                && owner != peer
            {
                let replaced = table
                    .peers
                    .get_mut(&owner)
                    .and_then(|slot| slot.retiring.take_if(|old| old.key == key));
                if replaced.is_none() {
                    tracing::debug!(%peer, "key still allowed for another device; not allowed yet");
                    return false;
                }
                table.by_key.remove(&key);
                gone.push(key);
            }
            let endpoints = table.unallowed.remove(&peer).unwrap_or_default();
            let mut released = Vec::new();
            match table.peers.get_mut(&peer) {
                Some(slot) if slot.key == key => return true,
                Some(slot) => {
                    let mut moved = Slot::new(key, std::mem::take(&mut slot.endpoints));
                    moved.pending = std::mem::take(&mut slot.pending);
                    let mut old = std::mem::replace(slot, moved);
                    let before = old.retiring.take();
                    if let Some(route) = old.route {
                        // Its packets go on through the session it has
                        // until the new key has one.
                        slot.retiring = Some(Retiring {
                            key: old.key,
                            route: Some(route),
                            until: Instant::now() + RETIRING_MAX,
                        });
                    } else {
                        released.push(old.key);
                    }
                    released.extend(
                        before
                            .map(|before| before.key)
                            .filter(|before| *before != key),
                    );
                }
                None => {
                    table.peers.insert(peer, Slot::new(key, endpoints));
                }
            }
            released.retain(|old| table.release_key(*old, peer));
            gone.extend(released);
            table.by_key.insert(key, peer);
        }
        for old in gone {
            self.revoke(old);
        }
        self.allow(key);
        let mut table = self.write();
        if table
            .peers
            .get(&peer)
            .is_some_and(|slot| slot.retiring.is_some())
        {
            self.retire_check.notify_one();
            self.want_dial(&mut table, peer);
        }
        true
    }

    fn revoke_peer(&self, peer: DeviceId) {
        let keys: Vec<[u8; 32]> = {
            let mut table = self.write();
            table.unallowed.remove(&peer);
            let Some(slot) = table.peers.remove(&peer) else {
                return;
            };
            std::iter::once(slot.key)
                .chain(slot.retiring.map(|old| old.key))
                .filter(|key| table.release_key(*key, peer))
                .collect()
        };
        // Its sessions end now, on both sides.
        for key in keys {
            self.revoke(key);
        }
    }
}

/// The addresses peers may reach the socket of `shared` at.
fn endpoints(shared: &Shared) -> Vec<SocketAddr> {
    if !shared.bind.is_unspecified() {
        return vec![SocketAddr::new(shared.bind, shared.port)];
    }
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    if let Some(endpoints) = interface_endpoints(shared.bind, shared.port) {
        return endpoints;
    }
    let hook = shared.socket_hook.as_ref();
    let towards_internet = INTERNET
        .into_iter()
        .filter(|ip| shared.bind == UNSPECIFIED_BOTH || shared.bind.is_ipv4() == ip.is_ipv4())
        .map(|ip| SocketAddr::new(ip, shared.port));
    let mut found: Vec<SocketAddr> = std::iter::once(shared.coordinator)
        .chain(towards_internet)
        .filter_map(|target| route_source(target, hook))
        .filter(|ip| !ip.is_loopback() || shared.coordinator.ip().is_loopback())
        .map(|ip| SocketAddr::new(ip, shared.port))
        .collect();
    let mut seen = HashSet::new();
    found.retain(|endpoint| seen.insert(*endpoint));
    by_turns(found)
}

/// `endpoints` with the families taking turns, IPv4 first: a peer tries the
/// first few, and neither family should fill them.
fn by_turns(endpoints: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let (v4, v6): (Vec<_>, Vec<_>) = endpoints.into_iter().partition(SocketAddr::is_ipv4);
    let longest = v4.len().max(v6.len());
    (0..longest)
        .flat_map(|at| [v4.get(at), v6.get(at)])
        .flatten()
        .copied()
        .collect()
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

/// Opens a socket with `keypair` on `port` (0: any), for IPv4 and IPv6; in
/// the coordinator's family alone where the system has no IPv6.
async fn open(binding: &Binding, keypair: &StaticKeypair, port: u16) -> Result<End, PacketIoError> {
    match open_at(binding, keypair, UNSPECIFIED_BOTH, port).await {
        Err(error) if binding.coordinator.is_ipv4() => {
            let end = open_at(binding, keypair, Ipv4Addr::UNSPECIFIED.into(), port).await?;
            tracing::info!(%error, "no IPv6 on this system; the data plane is on IPv4 alone");
            Ok(end)
        }
        outcome => outcome,
    }
}

/// Opens a socket bound to `bind`.
async fn open_at(
    binding: &Binding,
    keypair: &StaticKeypair,
    bind: IpAddr,
    port: u16,
) -> Result<End, PacketIoError> {
    let Binding {
        settings,
        coordinator,
        socket_hook,
        stats,
        endpoints_changed: _,
    } = binding.clone();
    let mut builder = Zudp::default()
        .bind_ip(bind)
        .port(port)
        .security(Keypair {
            public: *keypair.public(),
            private: *keypair.secret(),
        })
        .handshake_mode(HandshakeMode::IkOnly)
        .key_policy(KeyPolicy::AllowList)
        .handshake_timeout(settings.handshake_timeout)
        .keepalive_interval(settings.keepalive)
        .dead_path_after(DEAD_PATH_AFTER)
        .fair_queue(flow_of)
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
        endpoint_news: Notify::new(),
        dials,
        handshake_timeout: settings.handshake_timeout,
        stats,
        socket_hook,
        retire_check: Notify::new(),
        successor: OnceLock::new(),
        reapply: Notify::new(),
        reapplied: Mutex::default(),
    });
    let tasks = vec![
        tokio::spawn(dialer(Arc::clone(&shared), requests)).abort_handle(),
        tokio::spawn(watch_events(Arc::clone(&shared), socket.events())).abort_handle(),
        tokio::spawn(keep_relay(Arc::clone(&shared), relay_target)).abort_handle(),
        tokio::spawn(probe_relayed(Arc::clone(&shared))).abort_handle(),
        tokio::spawn(retire_keys(Arc::clone(&shared))).abort_handle(),
    ];
    tracing::info!(port, "data plane listening");
    Ok(End {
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

/// Revokes the keys peers replaced once their time came.
async fn retire_keys(shared: Arc<Shared>) {
    loop {
        match shared.retire_due() {
            Some(at) => tokio::select! {
                () = tokio::time::sleep_until(at) => {}
                () = shared.retire_check.notified() => {}
            },
            None => shared.retire_check.notified().await,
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
/// families (istmo's endpoint candidates: global before private, no
/// link-local, not the tunnel); `None` when the interfaces cannot be
/// listed or none qualifies. Android and iOS have no interface listing;
/// the route's source stands in there.
#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn interface_endpoints(bind: IpAddr, port: u16) -> Option<Vec<SocketAddr>> {
    use istmo_vpn::desktop::{CandidateFilter, NetworkInterfaces};

    let filter = CandidateFilter::default()
        .ipv4(bind == UNSPECIFIED_BOTH || bind.is_ipv4())
        .ipv6(bind.is_ipv6());
    match NetworkInterfaces::snapshot() {
        Ok(interfaces) => {
            let mut endpoints: Vec<SocketAddr> = interfaces
                .endpoint_candidates(filter)
                .iter()
                .map(|candidate| candidate.socket_addr(port))
                .collect();
            endpoints.dedup();
            let mut endpoints = by_turns(endpoints);
            endpoints.truncate(MAX_LOCAL_ENDPOINTS);
            (!endpoints.is_empty()).then_some(endpoints)
        }
        Err(error) => {
            tracing::debug!(%error, "cannot list interfaces; reporting the route's source");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_take_turns_by_family() {
        let at = |text: &str| -> SocketAddr { text.parse().unwrap() };
        let sorted = by_turns(vec![
            at("[2a0f::1]:9"),
            at("[2a0f::2]:9"),
            at("[2a0f::3]:9"),
            at("192.0.2.1:9"),
        ]);
        assert_eq!(
            sorted,
            [
                at("192.0.2.1:9"),
                at("[2a0f::1]:9"),
                at("[2a0f::2]:9"),
                at("[2a0f::3]:9"),
            ]
        );
    }

    #[test]
    fn only_a_socket_of_both_families_dials_both() {
        let v4: SocketAddr = "192.0.2.1:9".parse().unwrap();
        let v6: SocketAddr = "[2a0f::1]:9".parse().unwrap();
        assert!(dialable(v4, UNSPECIFIED_BOTH) && dialable(v6, UNSPECIFIED_BOTH));
        let ipv4_alone = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        assert!(dialable(v4, ipv4_alone) && !dialable(v6, ipv4_alone));
    }
}
