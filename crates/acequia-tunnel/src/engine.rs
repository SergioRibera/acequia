//! The packet engine: moves packets between one TUN queue and the data
//! plane.
//!
//! One outbound pump per queue reads its [`QueueReader`] (istmo's desktop
//! TUN queue, or the mobile tunnel device), one inbound pump writes through
//! its [`QueueWriter`].
//! Frames are bare IP packets or, with Linux offloads, a virtio-net header
//! plus a packet that may be a GSO super-packet ([`FrameFormat`]).
//!
//! Outbound (TUN → peers): read frames until the queue is empty, route each
//! by destination address ([`Addressing::route`]), record it in connection
//! tracking, complete partial checksums or split GSO super-packets
//! ([`segment`]) straight into a [`PeerBatch`], and send the batch.
//!
//! Inbound (peers → TUN): receive a batch, check and translate every packet
//! in place ([`Addressing::inbound`]), admit it through connection tracking
//! or the netmap rules ([`InboundFilter`]), coalesce what survives
//! ([`Coalescer`]) and write one frame per group (one per packet without
//! offloads).
//!
//! Netmap-derived state is swapped atomically by [`Engine::update`]; each
//! packet sees one consistent snapshot.
//!
//! Traffic outside the mesh follows [`ExitMode`] ([`Engine::set_exit`]):
//! to the exit node in use, or, on an exit node, forwarded for its users
//! ([`crate::exit`]).
//!
//! With a gate ([`Engine::with_gate`]), the first packets of a new pair wait
//! until the coordinator has introduced it, and a lazy node's packets to an
//! unknown address of its organization wait for the lookup ([`gate`]); the
//! daemon's answers release them ([`Engine::connected`],
//! [`Engine::looked_up`]). On the other side, a packet that got here before
//! the rule that came with its introduction waits for it ([`early`]).
//!
//! [`Engine::ping`] sends an `ICMPv6` echo from the node to a peer through the
//! same path as the device's packets (gate, connection tracking, data
//! plane) and takes the matching reply out of the inbound path ([`probe`]).
//!
//! With a stub inside the tunnel ([`Engine::with_local_dns`], Android and
//! iOS), UDP queries to the stub's port 53 leave the outbound path for
//! [`LocalDns`](crate::dns::LocalDns) instead of going to a peer.

mod accounting;
mod early;
mod gate;
mod probe;
mod queue;

use std::collections::HashSet;
use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv6Addr};
use std::ops::Range;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::{Duration, Instant};

use acequia_core::{AliasTable, DeviceId, Netmap, OrgPrefix, OutboundMode};
use tokio::sync::{Notify, mpsc};

pub use self::accounting::{Collecting, Drained};
use self::early::{Early, EarlyPacket};
use self::gate::{Decision, Gate, Released};
pub use self::gate::{GateConfig, LARGE_FRAME, PeerRequest};
use self::probe::Probes;
pub use self::queue::{FrameFormat, QueueReader, QueueWriter};
use crate::dataplane::{PacketIo, PacketIoError};
use crate::dns::LocalQuery;
use crate::exit::{ExitFlows, ExitMode, FlowTimeouts};
use crate::filter::{Conntrack, ConntrackConfig, FlowScope, InboundFilter, Verdict};
use crate::packet::gro::MAX_IOV;
use crate::packet::gso::{GsoKind, MAX_FRAME, VNET_HDR_LEN, complete_checksum, segment};
use acequia_core::control::analytics::{SCOPE_EXIT_SERVE, SCOPE_EXIT_USE, SCOPE_MESH};

use crate::packet::{Coalescer, IpHeader, PeerBatch, TransportOf as _, VirtioNetHdr};
use crate::translate::{Addressing, Delivery, ExitRole, Rejected, outside_mesh};

/// Why a pump stopped.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// Reading the TUN device failed.
    #[error("TUN device failed")]
    Tun(#[source] io::Error),
    /// The data plane failed.
    #[error(transparent)]
    DataPlane(PacketIoError),
    /// The queue lays frames out differently than the engine was built for.
    #[error("TUN queue frames are {queue:?}, the engine expects {engine:?}")]
    FrameFormat {
        /// The engine's.
        engine: FrameFormat,
        /// The queue's.
        queue: FrameFormat,
    },
}

/// Counters, read with [`Engine::stats`].
#[derive(Debug, Default)]
struct Counters {
    sent: AtomicU64,
    sent_bytes: AtomicU64,
    received_bytes: AtomicU64,
    segmented: AtomicU64,
    received: AtomicU64,
    unroutable: AtomicU64,
    malformed: AtomicU64,
    rejected: AtomicU64,
    filtered: AtomicU64,
    write_errors: AtomicU64,
    held_dropped: AtomicU64,
    forwarded: AtomicU64,
    exit_refused: AtomicU64,
    local_dns: AtomicU64,
    local_dns_dropped: AtomicU64,
}

/// Snapshot of the engine counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EngineStats {
    /// Packets handed to the data plane.
    pub sent: u64,
    /// IP bytes of those packets.
    pub sent_bytes: u64,
    /// IP bytes of the packets written to the device.
    pub received_bytes: u64,
    /// GSO super-packets read from the device and split into `sent`
    /// packets. Zero when the device has no offloads or a qdisc split them
    /// before the device.
    pub segmented: u64,
    /// Packets accepted from the data plane and written to the device.
    pub received: u64,
    /// Outbound packets not from the node or to no peer.
    pub unroutable: u64,
    /// Frames or packets that could not be parsed.
    pub malformed: u64,
    /// Inbound packets with wrong addresses for their sender.
    pub rejected: u64,
    /// Inbound packets the filter dropped.
    pub filtered: u64,
    /// Frames the device refused.
    pub write_errors: u64,
    /// Outbound packets dropped by the gate: no room to wait, or nobody
    /// found at their address.
    pub held_dropped: u64,
    /// Packets of exit users forwarded towards the internet.
    pub forwarded: u64,
    /// Packets of exit users refused: a destination that is not public, or
    /// too many flows.
    pub exit_refused: u64,
    /// DNS queries handed to the stub inside the tunnel.
    pub local_dns: u64,
    /// DNS queries to the stub inside the tunnel dropped because its queue
    /// was full.
    pub local_dns_dropped: u64,
}

/// Netmap-derived state, replaced as a whole.
#[derive(Debug)]
struct NodeState {
    node: DeviceId,
    addressing: Addressing,
    filter: InboundFilter,
    /// The organization's prefix, when the node looks peers up on demand.
    lazy: Option<OrgPrefix>,
    /// The devices whose internet traffic this node forwards, when it is
    /// an approved exit node.
    exit_users: HashSet<DeviceId>,
}

/// Where an outbound frame goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// To this peer, now.
    Peer(DeviceId, VirtioNetHdr),
    /// The gate keeps it until the coordinator answers.
    Held,
    /// A query to the stub inside the tunnel, handed to it.
    Local,
    /// Dropped (and counted).
    Dropped,
}

/// Packet engine of one node. Shared by the outbound and inbound pumps of
/// every TUN queue.
#[derive(Debug)]
pub struct Engine {
    frames: FrameFormat,
    state: RwLock<Arc<NodeState>>,
    conntrack: Mutex<Conntrack>,
    gate: Option<Mutex<Gate>>,
    early: Mutex<Early>,
    /// The rules changed while packets waited in `early`.
    recheck: Notify,
    exit: RwLock<Arc<ExitMode>>,
    exit_flows: Mutex<ExitFlows>,
    local_dns: RwLock<Option<mpsc::Sender<LocalQuery>>>,
    probes: Probes,
    batch: BatchSize,
    counters: Counters,
    /// What analytics collects now, and what it gathered.
    collect: accounting::Collect,
    volumes: accounting::Volumes,
    accounting: Mutex<accounting::Accounting>,
}

/// How large the packet batches between the engine and the data plane
/// are: each pump holds one, and released packets get one of their own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BatchSize {
    /// Bytes of packets.
    pub bytes: usize,
    /// Packets.
    pub packets: usize,
}

impl Default for BatchSize {
    /// Room for GSO super-packets split into many segments.
    fn default() -> Self {
        Self {
            bytes: PeerBatch::DEFAULT_BYTES,
            packets: PeerBatch::DEFAULT_PACKETS,
        }
    }
}

impl BatchSize {
    /// Batches for a device that hands out one MTU-sized packet per read
    /// (no offloads), as on Android and iOS: 64 packets.
    #[must_use]
    pub const fn small() -> Self {
        Self {
            bytes: 64 * 2048,
            packets: 64,
        }
    }

    fn batch(self) -> PeerBatch {
        PeerBatch::new(self.bytes, self.packets)
    }
}

/// Flows every exit user together may hold: sixteen users at the default
/// share.
const EXIT_FLOWS_TOTAL: usize = 16 * crate::exit::DEFAULT_MAX_FLOWS_PER_USER;

impl Engine {
    /// Engine for `netmap`, with `aliases` synced to it, moving frames laid
    /// out as `frames` (the TUN device's).
    #[must_use]
    pub fn new(
        netmap: &Netmap,
        aliases: &AliasTable,
        frames: FrameFormat,
        conntrack: ConntrackConfig,
    ) -> Self {
        Self {
            frames,
            state: RwLock::new(Arc::new(NodeState::new(netmap, aliases))),
            conntrack: Mutex::new(Conntrack::new(conntrack)),
            gate: None,
            early: Mutex::default(),
            recheck: Notify::new(),
            exit: RwLock::default(),
            exit_flows: Mutex::new(ExitFlows::new(EXIT_FLOWS_TOTAL, FlowTimeouts::default())),
            local_dns: RwLock::new(None),
            probes: Probes::default(),
            batch: BatchSize::default(),
            counters: Counters::default(),
            collect: accounting::Collect::default(),
            volumes: accounting::Volumes::default(),
            accounting: Mutex::default(),
        }
    }

    /// What the engine counts for analytics from now on.
    pub fn set_collecting(&self, collecting: Collecting) {
        self.collect.set(collecting);
    }

    /// What it counted since the last call, raw ([`Drained::resolve`]).
    #[must_use]
    pub fn drain_accounting(&self) -> Drained {
        self.accounting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain(&self.volumes)
    }

    /// Holds the first packets of each new pair (and, on a lazy node,
    /// packets to unknown addresses of the organization) and asks for the
    /// pair on `requests`; the answers come back through
    /// [`Engine::connected`], [`Engine::looked_up`] and
    /// [`Engine::admitted`].
    #[must_use]
    pub fn with_gate(mut self, config: GateConfig, requests: mpsc::Sender<PeerRequest>) -> Self {
        self.gate = Some(Mutex::new(Gate::new(config, requests)));
        self
    }

    /// Uses batches of `batch` instead of the default (1 MiB, 256 packets
    /// per pump).
    #[must_use]
    pub const fn with_batch(mut self, batch: BatchSize) -> Self {
        self.batch = batch;
        self
    }

    /// Hands UDP queries to the stub's port 53 to `queries` instead of
    /// routing them, for a stub answering inside the tunnel
    /// ([`LocalDns`](crate::dns::LocalDns)); a full queue drops the query
    /// (the client retries).
    #[must_use]
    pub fn with_local_dns(self, queries: mpsc::Sender<LocalQuery>) -> Self {
        self.set_local_dns(Some(queries));
        self
    }

    /// Where queries to the stub go from now on (a new stub for a new
    /// device); `None` routes them like any packet.
    pub fn set_local_dns(&self, queries: Option<mpsc::Sender<LocalQuery>>) {
        *self
            .local_dns
            .write()
            .unwrap_or_else(PoisonError::into_inner) = queries;
    }

    /// Applies a new netmap (and the alias table synced to it). Tracked
    /// flows survive: a peer that leaves the netmap is unroutable anyway.
    pub fn update(&self, netmap: &Netmap, aliases: &AliasTable) {
        let next = Arc::new(NodeState::new(netmap, aliases));
        if let Some(mut gate) = self.gate() {
            gate.retain(|peer| netmap.peers.contains_key(&peer));
            gate.forget_unknown();
        }
        self.exit_flows()
            .retain_users(|user| next.exit_users.contains(&user));
        *self.state.write().unwrap_or_else(PoisonError::into_inner) = next;
        if !self.early().is_empty() {
            self.recheck.notify_one();
        }
    }

    /// Where traffic outside the mesh goes from now on.
    pub fn set_exit(&self, mode: ExitMode) {
        if mode.serve.is_none() {
            self.exit_flows().retain_users(|_| false);
        }
        *self.exit.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(mode);
    }

    /// Exit users holding flows through this exit node now.
    #[must_use]
    pub fn exit_users_active(&self) -> usize {
        self.exit_flows().users()
    }

    /// Where traffic outside the mesh goes now.
    #[must_use]
    pub fn exit(&self) -> Arc<ExitMode> {
        Arc::clone(&self.exit.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn exit_flows(&self) -> MutexGuard<'_, ExitFlows> {
        self.exit_flows
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The coordinator answered the connect to `peer` (`introduced`: the
    /// peer admits the node now); the packets held for it are sent.
    ///
    /// # Errors
    ///
    /// [`EngineError::DataPlane`] when sending failed as a whole.
    pub async fn connected<P: PacketIo>(
        &self,
        io: &P,
        peer: DeviceId,
        introduced: bool,
    ) -> Result<(), EngineError> {
        let released = self
            .gate()
            .map(|mut gate| gate.connected(peer, introduced, Instant::now()));
        self.release(io, released).await
    }

    /// `peer` connected to the node: replies go without an introduction.
    pub fn admitted(&self, peer: DeviceId) {
        if let Some(mut gate) = self.gate() {
            gate.admitted(peer);
        }
    }

    /// The coordinator reported `peer` gone, back or at other endpoints: it
    /// may have forgotten the node, which asks to be introduced again.
    pub fn peer_moved(&self, peer: DeviceId) {
        if let Some(mut gate) = self.gate() {
            gate.peer_moved(peer);
        }
    }

    /// The lookup of `addr` ended. When `found`, the engine already holds
    /// the device ([`Engine::update`]) and the packets held for the address
    /// are routed again; otherwise they are dropped.
    ///
    /// # Errors
    ///
    /// [`EngineError::DataPlane`] when sending failed as a whole.
    pub async fn looked_up<P: PacketIo>(
        &self,
        io: &P,
        addr: Ipv6Addr,
        found: bool,
    ) -> Result<(), EngineError> {
        let released = self
            .gate()
            .map(|mut gate| gate.looked_up(addr, found, Instant::now()));
        self.release(io, released).await
    }

    /// Releases the packets that waited too long: those for a peer whose
    /// connect is unanswered are sent, those for an address nobody was
    /// found at are dropped, and so are those no rule admitted. Call it
    /// about once a second.
    ///
    /// # Errors
    ///
    /// [`EngineError::DataPlane`] when sending failed as a whole.
    pub async fn sweep<P: PacketIo>(&self, io: &P) -> Result<(), EngineError> {
        let now = Instant::now();
        let refused = self.early().take_expired(now);
        self.count_early(&refused, accounting::Admitted::Dropped);
        let released = self.gate().map(|mut gate| gate.sweep(now));
        self.release(io, released).await
    }

    /// Sends one `ICMPv6` echo from the node to `peer` through the tunnel's
    /// own path (waiting for the coordinator's introduction like any first
    /// packet) and waits up to `wait` for the reply; `None` when none came,
    /// the peer is not routable, or too many echoes are in flight.
    ///
    /// # Errors
    ///
    /// [`EngineError::DataPlane`] when sending failed as a whole.
    pub async fn ping<P: PacketIo>(
        &self,
        io: &P,
        peer: DeviceId,
        wait: Duration,
    ) -> Result<Option<Duration>, EngineError> {
        let node = self.snapshot().node;
        let Some(echo) = self.probes.start(node, peer) else {
            return Ok(None);
        };
        let mut frame = vec![0u8; self.header_len()];
        if let Some(header) = frame.get_mut(..VNET_HDR_LEN) {
            header.copy_from_slice(&VirtioNetHdr::PLAIN.encode()[..VNET_HDR_LEN]);
        }
        frame.extend_from_slice(echo.packet());
        let sent_at = Instant::now();
        match self.route_frame(&mut frame, sent_at) {
            Route::Peer(to, _) => {
                let mut batch = PeerBatch::new(frame.len(), 1);
                let packet = frame.get(self.header_len()..).unwrap_or_default();
                if batch.push(to, packet).is_ok() {
                    self.flush(io, &mut batch).await?;
                }
            }
            Route::Held => {}
            Route::Local | Route::Dropped => return Ok(None),
        }
        Ok(echo
            .answered(wait)
            .await
            .map(|at| at.saturating_duration_since(sent_at)))
    }

    /// Flows in the connection table now.
    #[must_use]
    pub fn flows(&self) -> usize {
        self.conntrack().len()
    }

    /// Bytes the gate holds now for peers being introduced or looked up.
    #[must_use]
    pub fn held_bytes(&self) -> usize {
        self.gate().map_or(0, |gate| gate.held_bytes())
    }

    /// The peers that carried traffic (either way) since the last call.
    #[must_use]
    pub fn take_touched(&self) -> Vec<DeviceId> {
        self.gate()
            .map(|mut gate| gate.take_touched())
            .unwrap_or_default()
    }

    /// Counters so far.
    #[must_use]
    pub fn stats(&self) -> EngineStats {
        let c = &self.counters;
        let get = |counter: &AtomicU64| counter.load(Ordering::Relaxed);
        EngineStats {
            sent: get(&c.sent),
            sent_bytes: get(&c.sent_bytes),
            received_bytes: get(&c.received_bytes),
            segmented: get(&c.segmented),
            received: get(&c.received),
            unroutable: get(&c.unroutable),
            malformed: get(&c.malformed),
            rejected: get(&c.rejected),
            filtered: get(&c.filtered),
            write_errors: get(&c.write_errors),
            held_dropped: get(&c.held_dropped),
            forwarded: get(&c.forwarded),
            exit_refused: get(&c.exit_refused),
            local_dns: get(&c.local_dns),
            local_dns_dropped: get(&c.local_dns_dropped),
        }
    }

    fn snapshot(&self) -> Arc<NodeState> {
        Arc::clone(&self.state.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn conntrack(&self) -> MutexGuard<'_, Conntrack> {
        self.conntrack
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn early(&self) -> MutexGuard<'_, Early> {
        self.early.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn gate(&self) -> Option<MutexGuard<'_, Gate>> {
        self.gate
            .as_ref()
            .map(|gate| gate.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Bytes before the IP packet in a frame.
    const fn header_len(&self) -> usize {
        match self.frames {
            FrameFormat::VirtioNet => VNET_HDR_LEN,
            FrameFormat::Ip => 0,
        }
    }

    /// The virtio header of a frame; a bare packet needs no offload work.
    fn frame_header(&self, frame: &[u8]) -> Option<VirtioNetHdr> {
        match self.frames {
            FrameFormat::VirtioNet => VirtioNetHdr::decode(frame).ok(),
            FrameFormat::Ip => Some(VirtioNetHdr::PLAIN),
        }
    }

    /// Checks and routes one frame read from the device. Completes a
    /// partial checksum in place; returns the peer and the virtio header,
    /// or whether the gate kept the frame.
    pub fn route_frame(&self, frame: &mut [u8], now: Instant) -> Route {
        let Some(hdr) = self.frame_header(frame) else {
            bump(&self.counters.malformed);
            return Route::Dropped;
        };
        let offset = self.header_len();
        let Some(header) = frame
            .get(offset..)
            .and_then(|packet| IpHeader::parse(packet).ok())
        else {
            bump(&self.counters.malformed);
            return Route::Dropped;
        };
        let local_dns = self
            .local_dns
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(queries) = local_dns
            && let Some(query) = frame
                .get(offset..)
                .and_then(|packet| LocalQuery::from_packet(&header, packet))
        {
            let counter = match queries.try_send(query) {
                Ok(()) => &self.counters.local_dns,
                Err(_) => &self.counters.local_dns_dropped,
            };
            bump(counter);
            return Route::Local;
        }
        let state = self.snapshot();
        let exit = self.exit();
        // Peers met through an exit relation hold each other already: no
        // introduction to wait for.
        let (peer, track, gated) = match state.addressing.route(&header) {
            Ok(peer) => {
                let exit_pair = exit.via == Some(peer)
                    || (exit.serve.is_some() && state.exit_users.contains(&peer));
                (peer, Some(FlowScope::Mesh), !exit_pair)
            }
            Err(Rejected::NoRoute) if outside_mesh(header.dst) => match exit.via {
                Some(via) if state.addressing.from_node(&header) => {
                    (via, Some(FlowScope::Internet), false)
                }
                _ => {
                    bump(&self.counters.unroutable);
                    return Route::Dropped;
                }
            },
            Err(Rejected::NoRoute) => return self.route_unknown(&state, &header, frame, now),
            Err(Rejected::NotFromNode)
                if exit.serve.is_some()
                    && let Some(user) = state.addressing.route_return(&header)
                    && state.exit_users.contains(&user) =>
            {
                // A reply the kernel forwarded back to an exit user.
                (user, None, false)
            }
            Err(_) => {
                bump(&self.counters.unroutable);
                return Route::Dropped;
            }
        };
        if gated && let Some(mut gate) = self.gate() {
            let opens = frame
                .get(offset..)
                .is_some_and(|packet| accounting::opens_flow(&header, packet));
            match gate.toward_peer(peer, opens, frame, now) {
                Decision::Send => {}
                decision => return self.gated(decision),
            }
        }
        let Some(packet) = frame.get_mut(offset..) else {
            return Route::Dropped;
        };
        if let Some(scope) = track {
            self.conntrack().outbound(peer, scope, &header, packet, now);
        }
        if hdr.gso == GsoKind::None && complete_checksum(&hdr, packet).is_err() {
            bump(&self.counters.malformed);
            return Route::Dropped;
        }
        if self.collect.any() {
            let scope = match track {
                Some(FlowScope::Mesh) => SCOPE_MESH,
                Some(FlowScope::Internet) => SCOPE_EXIT_USE,
                None => SCOPE_EXIT_SERVE,
            };
            self.volumes.add(
                scope,
                accounting::protocol_class(&header),
                false,
                packet.len(),
            );
            if self.collect.get().pairs && track == Some(FlowScope::Mesh) {
                let opens = accounting::opens_flow(&header, packet);
                self.accounting
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .outbound(peer, packet.len(), opens);
            }
        }
        Route::Peer(peer, hdr)
    }

    /// A frame to an address no peer holds: a lazy node looks it up when it
    /// lies inside the organization's prefix.
    fn route_unknown(
        &self,
        state: &NodeState,
        header: &IpHeader,
        frame: &[u8],
        now: Instant,
    ) -> Route {
        if let (Some(home), IpAddr::V6(dst)) = (state.lazy, header.dst)
            && home.contains(dst)
            && let Some(mut gate) = self.gate()
        {
            return self.gated(gate.toward_unknown(dst, frame, now));
        }
        bump(&self.counters.unroutable);
        Route::Dropped
    }

    fn gated(&self, decision: Decision) -> Route {
        match decision {
            Decision::Held => Route::Held,
            Decision::Drop | Decision::Send => {
                bump(&self.counters.held_dropped);
                Route::Dropped
            }
        }
    }

    /// Checks, translates and filters inbound packets in place, keeping
    /// those that may reach the node.
    #[expect(
        clippy::too_many_lines,
        reason = "one pass over the batch: checks, translation, filter and counting"
    )]
    pub fn admit_inbound(&self, batch: &mut PeerBatch, now: Instant) {
        let state = self.snapshot();
        let exit = self.exit();
        let mut conntrack = self.conntrack();
        let mut gate = self.gate();
        let mut flows = exit.serve.as_ref().map(|_| self.exit_flows());
        // Packets of one peer arrive together: record it once per run.
        let mut last_touched = None;
        let mut held = false;
        let collecting = self.collect.get();
        let collects = collecting.traffic || collecting.policy;
        let mut seen: Vec<accounting::Inbound> = Vec::new();
        batch.retain_mut(|peer, packet, len| {
            let role = ExitRole {
                is_exit: exit.via == Some(peer),
                forwards: exit.serve.is_some() && state.exit_users.contains(&peer),
            };
            let (header, delivery) = match state.addressing.inbound_as(peer, packet, role) {
                Ok(classified) => classified,
                Err(Rejected::Malformed) => {
                    bump(&self.counters.malformed);
                    return false;
                }
                Err(_) => {
                    bump(&self.counters.rejected);
                    return false;
                }
            };
            // Drop link-layer padding past the IP length.
            *len = header.total_len;
            let packet = &packet[..header.total_len];
            let tracked = |conntrack: &mut Conntrack, scope: FlowScope| {
                conntrack.inbound(peer, scope, &header, packet, now) == Verdict::Tracked
            };
            let mut how = None;
            let admitted = match delivery {
                Delivery::Mesh => {
                    let transport = header.transport(packet);
                    let admitted = if tracked(&mut conntrack, FlowScope::Mesh) {
                        how = Some(accounting::Admitted::Reply);
                        true
                    } else if state.filter.admits(peer, transport)
                        // An exit node answers its users' DNS queries.
                        || (role.forwards && is_dns(transport))
                    {
                        how = Some(accounting::Admitted::Rule);
                        true
                    } else if gate.is_some()
                        && accounting::opens_flow(&header, packet)
                        && self.early().hold(peer, transport, packet, now)
                    {
                        // Counted once it gets in or its time is over.
                        held = true;
                        return false;
                    } else {
                        how = Some(accounting::Admitted::Dropped);
                        false
                    };
                    if collects {
                        seen.push(accounting::Inbound {
                            peer,
                            transport,
                            admitted: how.unwrap_or(accounting::Admitted::Dropped),
                            opens: accounting::opens_flow(&header, packet),
                        });
                    }
                    admitted
                }
                // Only replies to what the node opened come back through
                // its exit node, whatever the exit node's own rules.
                Delivery::Internet => {
                    let admitted = tracked(&mut conntrack, FlowScope::Internet);
                    if admitted {
                        how = Some(accounting::Admitted::Exit);
                    }
                    admitted
                }
                Delivery::Forward => {
                    let forwarded = match (&exit.serve, flows.as_mut()) {
                        (Some(policy), Some(flows)) => {
                            policy.destinations.admits(header.dst)
                                && flows
                                    .admit(peer, &header, packet, policy.max_flows_per_user, now)
                                    .is_ok()
                        }
                        _ => false,
                    };
                    if forwarded {
                        bump(&self.counters.forwarded);
                    } else {
                        bump(&self.counters.exit_refused);
                        return false;
                    }
                    true
                }
            };
            if admitted && self.probes.answers(peer, &header, packet, now) {
                // The reply to the node's own echo: never the device's.
                return false;
            }
            if admitted && collecting.traffic {
                let scope = match delivery {
                    Delivery::Mesh => SCOPE_MESH,
                    Delivery::Internet => SCOPE_EXIT_USE,
                    Delivery::Forward => SCOPE_EXIT_SERVE,
                };
                self.volumes.add(
                    scope,
                    accounting::protocol_class(&header),
                    true,
                    header.total_len,
                );
                if how == Some(accounting::Admitted::Exit) {
                    seen.push(accounting::Inbound {
                        peer,
                        transport: header.transport(packet),
                        admitted: accounting::Admitted::Exit,
                        opens: false,
                    });
                }
            }
            if !admitted {
                bump(&self.counters.filtered);
            } else if last_touched != Some(peer)
                && let Some(gate) = gate.as_mut()
            {
                gate.touch(peer, now);
                last_touched = Some(peer);
            }
            admitted
        });
        drop(conntrack);
        if held && !Arc::ptr_eq(&state, &self.snapshot()) {
            // The rules changed after this batch was checked.
            self.recheck.notify_one();
        }
        if !seen.is_empty() {
            self.accounting
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .inbound(collecting, &seen);
        }
    }

    /// Puts in `batch` the early packets the rules admit now.
    fn admit_early(&self, batch: &mut PeerBatch, now: Instant) {
        let state = self.snapshot();
        let admitted = self
            .early()
            .take_admitted(now, |peer, transport| state.filter.admits(peer, transport));
        for early in &admitted {
            if batch.push(early.peer, &early.packet).is_err() {
                bump(&self.counters.filtered);
            }
            if let Some(mut gate) = self.gate() {
                gate.touch(early.peer, now);
            }
        }
        self.count_early(&admitted, accounting::Admitted::Rule);
    }

    /// Counts early packets once it is known what became of them.
    fn count_early(&self, packets: &[EarlyPacket], how: accounting::Admitted) {
        if packets.is_empty() {
            return;
        }
        let collecting = self.collect.get();
        if how == accounting::Admitted::Dropped {
            self.counters
                .filtered
                .fetch_add(packets.len() as u64, Ordering::Relaxed);
        } else if collecting.traffic {
            for early in packets {
                if let Ok(header) = IpHeader::parse(&early.packet) {
                    let class = accounting::protocol_class(&header);
                    self.volumes
                        .add(SCOPE_MESH, class, true, early.packet.len());
                }
            }
        }
        if collecting.traffic || collecting.policy {
            let seen: Vec<accounting::Inbound> = packets
                .iter()
                .map(|early| accounting::Inbound {
                    peer: early.peer,
                    transport: early.transport,
                    admitted: how,
                    opens: true,
                })
                .collect();
            self.accounting
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .inbound(collecting, &seen);
        }
    }

    fn check_format(&self, queue: FrameFormat) -> Result<(), EngineError> {
        if queue == self.frames {
            Ok(())
        } else {
            Err(EngineError::FrameFormat {
                engine: self.frames,
                queue,
            })
        }
    }

    /// Moves packets from the queue `tun` reads to `io` until either fails:
    /// waits for a frame, takes every frame queued behind it, then sends
    /// the batch.
    ///
    /// # Errors
    ///
    /// [`EngineError`] from the device or the data plane, or a queue of
    /// another frame format.
    pub async fn run_outbound<R: QueueReader, P: PacketIo>(
        &self,
        tun: &mut R,
        io: &P,
    ) -> Result<(), EngineError> {
        self.check_format(tun.frame_format())?;
        let mut frame = vec![0u8; MAX_FRAME];
        let mut batch = self.batch.batch();
        let mut ranges: Vec<Range<usize>> = Vec::with_capacity(self.batch.packets);
        loop {
            let mut len = tun.recv(&mut frame).await.map_err(EngineError::Tun)?;
            loop {
                if let Some(frame) = frame.get_mut(..len) {
                    self.push_frame(io, &mut batch, &mut ranges, frame).await?;
                }
                match tun.try_recv(&mut frame).map_err(EngineError::Tun)? {
                    Some(next) => len = next,
                    None => break,
                }
            }
            self.flush(io, &mut batch).await?;
        }
    }

    /// Moves packets from `io` to the queue `tun` writes until either
    /// fails; returns `Ok` when the data plane closes.
    ///
    /// # Errors
    ///
    /// [`EngineError::DataPlane`] for data plane failures other than
    /// closing, or a queue of another frame format.
    pub async fn run_inbound<W: QueueWriter, P: PacketIo>(
        &self,
        tun: &W,
        io: &P,
    ) -> Result<(), EngineError> {
        self.check_format(tun.frame_format())?;
        let mut batch = self.batch.batch();
        let mut coalescer = Coalescer::new(tun.coalesce());
        loop {
            batch.clear();
            let received = {
                // Kept across rechecks: dropping it could lose packets.
                let mut receiving = pin!(io.recv_many(&mut batch));
                loop {
                    tokio::select! {
                        received = &mut receiving => break received,
                        () = self.recheck.notified() => {
                            let mut early = BatchSize::small().batch();
                            self.admit_early(&mut early, Instant::now());
                            self.deliver(tun, &mut coalescer, &early).await;
                        }
                    }
                }
            };
            match received {
                Ok(()) => {}
                Err(PacketIoError::Closed) => return Ok(()),
                Err(error) => return Err(EngineError::DataPlane(error)),
            }
            self.admit_inbound(&mut batch, Instant::now());
            self.deliver(tun, &mut coalescer, &batch).await;
        }
    }

    /// Writes admitted packets to the device, coalesced when it takes
    /// super-packets.
    async fn deliver<W: QueueWriter>(&self, tun: &W, coalescer: &mut Coalescer, batch: &PeerBatch) {
        self.counters
            .received
            .fetch_add(batch.len() as u64, Ordering::Relaxed);
        self.counters
            .received_bytes
            .fetch_add(batch.bytes() as u64, Ordering::Relaxed);
        match self.frames {
            FrameFormat::VirtioNet => {
                coalescer.plan(batch);
                for frame in 0..coalescer.frames() {
                    let mut slices = [IoSlice::new(&[]); MAX_IOV];
                    let used = coalescer.io_slices(batch, frame, &mut slices);
                    self.write(tun, &slices[..used]).await;
                }
            }
            FrameFormat::Ip => {
                for (_, packet) in batch.iter() {
                    self.write(tun, &[IoSlice::new(packet)]).await;
                }
            }
        }
    }

    /// Writes one frame; the OS refusing it (interface down, bad GSO
    /// metadata, a full Wintun ring) must not stop the node.
    async fn write<W: QueueWriter>(&self, tun: &W, frame: &[IoSlice<'_>]) {
        if let Err(error) = tun.send_vectored(frame).await {
            tracing::debug!(%error, "TUN write failed");
            bump(&self.counters.write_errors);
        }
    }

    /// Sends frames the gate released, routing each again.
    async fn release<P: PacketIo>(
        &self,
        io: &P,
        released: Option<Released>,
    ) -> Result<(), EngineError> {
        let Some(released) = released else {
            return Ok(());
        };
        self.counters
            .held_dropped
            .fetch_add(released.dropped as u64, Ordering::Relaxed);
        if released.frames.is_empty() {
            return Ok(());
        }
        let mut batch = self.batch.batch();
        let mut ranges = Vec::with_capacity(self.batch.packets);
        for mut frame in released.frames {
            self.push_frame(io, &mut batch, &mut ranges, &mut frame)
                .await?;
        }
        self.flush(io, &mut batch).await
    }

    /// Routes one frame read from the device into `batch` (split when it is
    /// a GSO super-packet), flushing to `io` whenever the batch fills.
    async fn push_frame<P: PacketIo>(
        &self,
        io: &P,
        batch: &mut PeerBatch,
        ranges: &mut Vec<Range<usize>>,
        frame: &mut [u8],
    ) -> Result<(), EngineError> {
        let Route::Peer(peer, hdr) = self.route_frame(frame, Instant::now()) else {
            return Ok(());
        };
        let Some(packet) = frame.get(self.header_len()..) else {
            return Ok(());
        };
        if hdr.gso == GsoKind::None {
            if batch.push(peer, packet).is_err() {
                self.flush(io, batch).await?;
                if batch.push(peer, packet).is_err() {
                    bump(&self.counters.malformed);
                }
            }
            return Ok(());
        }
        bump(&self.counters.segmented);
        let mut from = 0;
        loop {
            ranges.clear();
            let slots = batch.free_slots();
            let result = segment(&hdr, packet, batch.spare_mut(), from, |range| {
                let take = ranges.len() < slots;
                if take {
                    ranges.push(range);
                }
                take
            });
            let done = match result {
                Ok(done) => done,
                Err(error) => {
                    tracing::debug!(%error, "dropping malformed GSO frame");
                    bump(&self.counters.malformed);
                    break;
                }
            };
            // Segments are back to back from the start of the spare area.
            for range in ranges.iter() {
                if batch.commit(peer, 0..range.len()).is_err() {
                    break;
                }
            }
            let Some(next) = done.resume else {
                break;
            };
            if ranges.is_empty() && batch.is_empty() {
                // Not even one segment fits an empty batch.
                bump(&self.counters.malformed);
                break;
            }
            self.flush(io, batch).await?;
            from = next;
        }
        if batch.spare_len() < MAX_FRAME || !batch.has_slot() {
            self.flush(io, batch).await?;
        }
        Ok(())
    }

    async fn flush<P: PacketIo>(&self, io: &P, batch: &mut PeerBatch) -> Result<(), EngineError> {
        if batch.is_empty() {
            return Ok(());
        }
        io.send_many(batch).await.map_err(EngineError::DataPlane)?;
        self.counters
            .sent
            .fetch_add(batch.len() as u64, Ordering::Relaxed);
        self.counters
            .sent_bytes
            .fetch_add(batch.bytes() as u64, Ordering::Relaxed);
        batch.clear();
        Ok(())
    }
}

impl NodeState {
    fn new(netmap: &Netmap, aliases: &AliasTable) -> Self {
        Self {
            node: netmap.node,
            addressing: Addressing::new(netmap, aliases),
            filter: InboundFilter::new(netmap),
            lazy: (netmap.outbound == OutboundMode::Lazy)
                .then(|| OrgPrefix::from(netmap.node.org())),
            exit_users: netmap.access.exit_users.iter().copied().collect(),
        }
    }
}

/// DNS over UDP or TCP.
const fn is_dns(transport: acequia_core::Transport) -> bool {
    matches!(
        transport,
        acequia_core::Transport::Udp(53) | acequia_core::Transport::Tcp(53)
    )
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests;
