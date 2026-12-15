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

use std::io::{self, IoSlice};
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Instant;

use acequia_core::{AliasTable, DeviceId, Netmap};

use crate::dataplane::{PacketIo, PacketIoError};
use crate::filter::{Conntrack, ConntrackConfig, InboundFilter, Verdict};
use crate::packet::gro::MAX_IOV;
use crate::packet::gso::{GsoKind, MAX_FRAME, VNET_HDR_LEN, complete_checksum, segment};
use crate::packet::{Coalescer, IpHeader, PeerBatch, VirtioNetHdr};
use crate::translate::Addressing;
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
}

/// Netmap-derived state, replaced as a whole.
#[derive(Debug)]
struct NodeState {
    addressing: Addressing,
    filter: InboundFilter,
}

/// Packet engine of one node. Shared by the outbound and inbound pumps of
/// every TUN queue.
#[derive(Debug)]
pub struct Engine {
    state: RwLock<Arc<NodeState>>,
    conntrack: Mutex<Conntrack>,
    counters: Counters,
}

impl Engine {
    /// Engine for `netmap`, with `aliases` synced to it.
    #[must_use]
    pub fn new(netmap: &Netmap, aliases: &AliasTable, conntrack: ConntrackConfig) -> Self {
        Self {
            state: RwLock::new(Arc::new(NodeState::new(netmap, aliases))),
            conntrack: Mutex::new(Conntrack::new(conntrack)),
            counters: Counters::default(),
        }
    }

    /// Applies a new netmap (and the alias table synced to it). Tracked
    /// flows survive: a peer that leaves the netmap is unroutable anyway.
    pub fn update(&self, netmap: &Netmap, aliases: &AliasTable) {
        let next = Arc::new(NodeState::new(netmap, aliases));
        *self.state.write().unwrap_or_else(PoisonError::into_inner) = next;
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
        }
    }

    fn snapshot(&self) -> Arc<NodeState> {
        Arc::clone(&self.state.read().unwrap_or_else(PoisonError::into_inner))
    }

    fn conntrack(&self) -> std::sync::MutexGuard<'_, Conntrack> {
        self.conntrack
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Checks and routes one frame read from the device. Completes a
    /// partial checksum in place; returns the peer and the virtio header.
    pub fn route_frame(&self, frame: &mut [u8], now: Instant) -> Option<(DeviceId, VirtioNetHdr)> {
        let Ok(hdr) = VirtioNetHdr::decode(frame) else {
            bump(&self.counters.malformed);
            return None;
        };
        let packet = frame.get_mut(VNET_HDR_LEN..)?;
        let Ok(header) = IpHeader::parse(packet) else {
            bump(&self.counters.malformed);
            return None;
        };
        let Ok(peer) = self.snapshot().addressing.route(&header) else {
            bump(&self.counters.unroutable);
            return None;
        };
        self.conntrack().outbound(peer, &header, packet, now);
        if hdr.gso == GsoKind::None && complete_checksum(&hdr, packet).is_err() {
            bump(&self.counters.malformed);
            return None;
        }
        Some((peer, hdr))
    }

    /// Checks, translates and filters inbound packets in place, keeping
    /// those that may reach the node.
    pub fn admit_inbound(&self, batch: &mut PeerBatch, now: Instant) {
        let state = self.snapshot();
        let mut conntrack = self.conntrack();
        batch.retain_mut(|peer, packet, len| {
            let header = match state.addressing.inbound(peer, packet) {
                Ok(header) => header,
                Err(crate::translate::Rejected::Malformed) => {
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
                let Some((peer, hdr)) = self.route_frame(frame, Instant::now()) else {
                    continue;
                };
                let packet = &frame[VNET_HDR_LEN..];
                if hdr.gso == GsoKind::None {
                    if batch.push(peer, packet).is_err() {
                        self.flush(io, &mut batch).await?;
                        if batch.push(peer, packet).is_err() {
                            bump(&self.counters.malformed);
                        }
                    }
                    continue;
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
                    for range in &ranges {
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
                    self.flush(io, &mut batch).await?;
                    from = next;
                }
                if batch.spare_len() < MAX_FRAME || !batch.has_slot() {
                    self.flush(io, &mut batch).await?;
                }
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
        }
    }
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

#[cfg(test)]
mod tests;
