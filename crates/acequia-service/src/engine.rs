//! The packet engine: moves packets between one TUN queue and the data
//! plane.
//!
//! Outbound (TUN → peers): read frames until the queue is empty, route each
//! by destination address ([`Addressing::route`]), record it in connection
//! tracking, complete partial checksums or split GSO super-packets
//! ([`segment`]) straight into a [`PeerBatch`], and send the batch.
//!
//! Inbound (peers → TUN): receive a batch, check and translate every packet
//! in place ([`Addressing::inbound`]), admit it through connection tracking
//! or the netmap rules ([`InboundFilter`]), coalesce what survives
//! ([`Coalescer`]) and write one frame per group.
//!
//! Netmap-derived state is swapped atomically by [`Engine::update`]; each
//! packet sees one consistent snapshot.
//!
//! With a gate ([`Engine::with_gate`]), the first packets of a new pair wait
//! until the coordinator has introduced it, and a lazy node's packets to an
//! unknown address of its organization wait for the lookup ([`gate`]); the
//! daemon's answers release them ([`Engine::connected`],
//! [`Engine::looked_up`]).

mod gate;

use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv6Addr};
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, RwLock};
use std::time::Instant;

use acequia_core::{AliasTable, DeviceId, Netmap, OrgPrefix, OutboundMode};
use tokio::sync::mpsc;

use self::gate::{Decision, Gate, Released};
pub use self::gate::{GateConfig, PeerRequest};
use crate::dataplane::{PacketIo, PacketIoError};
use crate::filter::{Conntrack, ConntrackConfig, InboundFilter, Verdict};
use crate::packet::gro::MAX_IOV;
use crate::packet::gso::{GsoKind, MAX_FRAME, VNET_HDR_LEN, complete_checksum, segment};
use crate::packet::{Coalescer, IpHeader, PeerBatch, VirtioNetHdr};
use crate::translate::{Addressing, Rejected};
use crate::tun::TunIo;

/// Why a pump stopped.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    /// Reading the TUN device failed.
    #[error("TUN device failed")]
    Tun(#[source] io::Error),
    /// The data plane failed.
    #[error(transparent)]
    DataPlane(PacketIoError),
}

/// Counters, read with [`Engine::stats`].
#[derive(Debug, Default)]
struct Counters {
    sent: AtomicU64,
    received: AtomicU64,
    unroutable: AtomicU64,
    malformed: AtomicU64,
    rejected: AtomicU64,
    filtered: AtomicU64,
    write_errors: AtomicU64,
    held_dropped: AtomicU64,
}

/// Snapshot of the engine counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EngineStats {
    /// Packets handed to the data plane.
    pub sent: u64,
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
}

/// Netmap-derived state, replaced as a whole.
#[derive(Debug)]
struct NodeState {
    addressing: Addressing,
    filter: InboundFilter,
    /// The organization's prefix, when the node looks peers up on demand.
    lazy: Option<OrgPrefix>,
}

/// Where an outbound frame goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Route {
    /// To this peer, now.
    Peer(DeviceId, VirtioNetHdr),
    /// The gate keeps it until the coordinator answers.
    Held,
    /// Dropped (and counted).
    Dropped,
}

/// Packet engine of one node. Shared by the outbound and inbound pumps of
/// every TUN queue.
#[derive(Debug)]
pub struct Engine {
    state: RwLock<Arc<NodeState>>,
    conntrack: Mutex<Conntrack>,
    gate: Option<Mutex<Gate>>,
    counters: Counters,
}

impl Engine {
    /// Engine for `netmap`, with `aliases` synced to it.
    #[must_use]
    pub fn new(netmap: &Netmap, aliases: &AliasTable, conntrack: ConntrackConfig) -> Self {
        Self {
            state: RwLock::new(Arc::new(NodeState::new(netmap, aliases))),
            conntrack: Mutex::new(Conntrack::new(conntrack)),
            gate: None,
            counters: Counters::default(),
        }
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

    /// Applies a new netmap (and the alias table synced to it). Tracked
    /// flows survive: a peer that leaves the netmap is unroutable anyway.
    pub fn update(&self, netmap: &Netmap, aliases: &AliasTable) {
        let next = Arc::new(NodeState::new(netmap, aliases));
        if let Some(mut gate) = self.gate() {
            gate.retain(|peer| netmap.peers.contains_key(&peer));
            gate.forget_unknown();
        }
        *self.state.write().unwrap_or_else(PoisonError::into_inner) = next;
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
    ///
    /// # Errors
    ///
    /// [`EngineError::DataPlane`] when sending failed as a whole.
    pub async fn admitted<P: PacketIo>(&self, io: &P, peer: DeviceId) -> Result<(), EngineError> {
        let released = self.gate().map(|mut gate| gate.admitted(peer));
        self.release(io, released).await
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
    /// found at are dropped. Call it about once a second.
    ///
    /// # Errors
    ///
    /// [`EngineError::DataPlane`] when sending failed as a whole.
    pub async fn sweep<P: PacketIo>(&self, io: &P) -> Result<(), EngineError> {
        let released = self.gate().map(|mut gate| gate.sweep(Instant::now()));
        self.release(io, released).await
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
            received: get(&c.received),
            unroutable: get(&c.unroutable),
            malformed: get(&c.malformed),
            rejected: get(&c.rejected),
            filtered: get(&c.filtered),
            write_errors: get(&c.write_errors),
            held_dropped: get(&c.held_dropped),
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

    fn gate(&self) -> Option<MutexGuard<'_, Gate>> {
        self.gate
            .as_ref()
            .map(|gate| gate.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Checks and routes one frame read from the device. Completes a
    /// partial checksum in place; returns the peer and the virtio header,
    /// or whether the gate kept the frame.
    pub fn route_frame(&self, frame: &mut [u8], now: Instant) -> Route {
        let Ok(hdr) = VirtioNetHdr::decode(frame) else {
            bump(&self.counters.malformed);
            return Route::Dropped;
        };
        let Some(header) = frame
            .get(VNET_HDR_LEN..)
            .and_then(|packet| IpHeader::parse(packet).ok())
        else {
            bump(&self.counters.malformed);
            return Route::Dropped;
        };
        let state = self.snapshot();
        let peer = match state.addressing.route(&header) {
            Ok(peer) => peer,
            Err(Rejected::NoRoute) => return self.route_unknown(&state, &header, frame, now),
            Err(_) => {
                bump(&self.counters.unroutable);
                return Route::Dropped;
            }
        };
        if let Some(mut gate) = self.gate() {
            match gate.toward_peer(peer, frame, now) {
                Decision::Send => {}
                decision => return self.gated(decision),
            }
        }
        let Some(packet) = frame.get_mut(VNET_HDR_LEN..) else {
            return Route::Dropped;
        };
        self.conntrack().outbound(peer, &header, packet, now);
        if hdr.gso == GsoKind::None && complete_checksum(&hdr, packet).is_err() {
            bump(&self.counters.malformed);
            return Route::Dropped;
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
    pub fn admit_inbound(&self, batch: &mut PeerBatch, now: Instant) {
        let state = self.snapshot();
        let mut conntrack = self.conntrack();
        let mut gate = self.gate();
        batch.retain_mut(|peer, packet, len| {
            let header = match state.addressing.inbound(peer, packet) {
                Ok(header) => header,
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
            let admitted = conntrack.inbound(peer, &header, packet, now) == Verdict::Tracked
                || state.filter.admits(peer, header.transport(packet));
            if !admitted {
                bump(&self.counters.filtered);
            } else if let Some(gate) = gate.as_mut() {
                gate.touch(peer);
            }
            admitted
        });
    }

    /// Moves packets from `tun` to `io` until either fails.
    ///
    /// # Errors
    ///
    /// [`EngineError`] from the device or the data plane.
    pub async fn run_outbound<T: TunIo, P: PacketIo>(
        &self,
        tun: &T,
        io: &P,
    ) -> Result<(), EngineError> {
        let mut frame = vec![0u8; MAX_FRAME];
        let mut batch = PeerBatch::default();
        let mut ranges: Vec<Range<usize>> = Vec::with_capacity(PeerBatch::DEFAULT_PACKETS);
        loop {
            tun.readable().await.map_err(EngineError::Tun)?;
            while let Some(len) = tun.try_read(&mut frame).map_err(EngineError::Tun)? {
                let Some(frame) = frame.get_mut(..len) else {
                    continue;
                };
                self.push_frame(io, &mut batch, &mut ranges, frame).await?;
            }
            self.flush(io, &mut batch).await?;
        }
    }

    /// Moves packets from `io` to `tun` until either fails; returns `Ok`
    /// when the data plane closes.
    ///
    /// # Errors
    ///
    /// [`EngineError::DataPlane`] for data plane failures other than
    /// closing.
    pub async fn run_inbound<T: TunIo, P: PacketIo>(
        &self,
        tun: &T,
        io: &P,
    ) -> Result<(), EngineError> {
        let mut batch = PeerBatch::default();
        let mut coalescer = Coalescer::new(tun.coalesce());
        loop {
            batch.clear();
            match io.recv_many(&mut batch).await {
                Ok(()) => {}
                Err(PacketIoError::Closed) => return Ok(()),
                Err(error) => return Err(EngineError::DataPlane(error)),
            }
            self.admit_inbound(&mut batch, Instant::now());
            coalescer.plan(&batch);
            self.counters
                .received
                .fetch_add(batch.len() as u64, Ordering::Relaxed);
            for frame in 0..coalescer.frames() {
                let mut slices = [IoSlice::new(&[]); MAX_IOV];
                let used = coalescer.io_slices(&batch, frame, &mut slices);
                if let Err(error) = tun.write_frame(&slices[..used]).await {
                    // The kernel refusing one frame (interface down, bad
                    // GSO metadata) must not stop the node.
                    tracing::debug!(%error, "TUN write failed");
                    bump(&self.counters.write_errors);
                }
            }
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
        let mut batch = PeerBatch::default();
        let mut ranges = Vec::with_capacity(PeerBatch::DEFAULT_PACKETS);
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
        let packet = &frame[VNET_HDR_LEN..];
        if hdr.gso == GsoKind::None {
            if batch.push(peer, packet).is_err() {
                self.flush(io, batch).await?;
                if batch.push(peer, packet).is_err() {
                    bump(&self.counters.malformed);
                }
            }
            return Ok(());
        }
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
        batch.clear();
        Ok(())
    }
}

impl NodeState {
    fn new(netmap: &Netmap, aliases: &AliasTable) -> Self {
        Self {
            addressing: Addressing::new(netmap, aliases),
            filter: InboundFilter::new(netmap),
            lazy: (netmap.outbound == OutboundMode::Lazy)
                .then(|| OrgPrefix::from(netmap.node.org())),
        }
    }
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests;
