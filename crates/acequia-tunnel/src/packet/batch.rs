//! [`PeerBatch`]: packets addressed by peer, stored back to back in one
//! reusable buffer, so the hot path does not allocate per packet.

use std::ops::Range;

use acequia_core::DeviceId;
use istmo_vpn::packet::Packets;

/// A batch of IP packets, each tagged with the peer it goes to (outbound)
/// or came from (inbound).
///
/// The buffer is allocated once at full size and reused: [`PeerBatch::clear`]
/// only resets the cursor. Writers fill [`PeerBatch::spare_mut`] in place and
/// [`PeerBatch::commit`] what they wrote, so data is copied once from the
/// TUN device or the decryption output.
#[derive(Debug)]
pub struct PeerBatch {
    buf: Vec<u8>,
    cursor: usize,
    slots: Vec<Slot>,
    max_packets: usize,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    start: usize,
    len: usize,
    peer: DeviceId,
}

/// The batch has no room for another packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("packet batch is full")]
pub struct BatchFull;

impl PeerBatch {
    /// Default buffer size: room for a few 64 KiB GSO super-packets while
    /// they are split, or a few hundred MTU-sized packets.
    pub const DEFAULT_BYTES: usize = 1 << 20;
    /// Default packet count per batch.
    pub const DEFAULT_PACKETS: usize = 256;

    /// Batch of `bytes` bytes holding at most `packets` packets.
    #[must_use]
    pub fn new(bytes: usize, packets: usize) -> Self {
        Self {
            buf: vec![0; bytes],
            cursor: 0,
            slots: Vec::with_capacity(packets),
            max_packets: packets,
        }
    }

    /// Number of packets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    /// Bytes of its packets.
    #[must_use]
    pub fn bytes(&self) -> usize {
        self.slots.iter().map(|slot| slot.len).sum()
    }

    /// Whether the batch holds no packet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Whether another packet slot is available.
    #[must_use]
    pub fn has_slot(&self) -> bool {
        self.slots.len() < self.max_packets
    }

    /// Packet slots left.
    #[must_use]
    pub fn free_slots(&self) -> usize {
        self.max_packets.saturating_sub(self.slots.len())
    }

    /// Bytes left for packets.
    #[must_use]
    pub fn spare_len(&self) -> usize {
        self.buf.len() - self.cursor
    }

    /// Drops every packet, keeping the buffer.
    pub fn clear(&mut self) {
        self.cursor = 0;
        self.slots.clear();
    }

    /// Copies `packet` in as a packet of `peer`.
    ///
    /// # Errors
    ///
    /// [`BatchFull`] when the packet count or the buffer is exhausted.
    pub fn push(&mut self, peer: DeviceId, packet: &[u8]) -> Result<(), BatchFull> {
        let spare = self.spare_mut().get_mut(..packet.len()).ok_or(BatchFull)?;
        spare.copy_from_slice(packet);
        self.commit(peer, 0..packet.len())
    }

    /// The unused part of the buffer, to write packets into before
    /// [`PeerBatch::commit`]ting them.
    pub fn spare_mut(&mut self) -> &mut [u8] {
        &mut self.buf[self.cursor..]
    }

    /// Records `range` of [`PeerBatch::spare_mut`] as a packet of `peer`
    /// and moves the cursor past it. Bytes of the spare area before
    /// `range.start` are skipped (e.g. a virtio header).
    ///
    /// # Errors
    ///
    /// [`BatchFull`] when no slot is left or `range` lies outside the spare
    /// area.
    pub fn commit(&mut self, peer: DeviceId, range: Range<usize>) -> Result<(), BatchFull> {
        if !self.has_slot() || range.start > range.end || range.end > self.spare_len() {
            return Err(BatchFull);
        }
        self.slots.push(Slot {
            start: self.cursor + range.start,
            len: range.len(),
            peer,
        });
        self.cursor += range.end;
        Ok(())
    }

    /// Packets with their peer.
    pub fn iter(&self) -> impl ExactSizeIterator<Item = (DeviceId, &[u8])> + '_ {
        self.slots
            .iter()
            .map(|slot| (slot.peer, &self.buf[slot.start..slot.start + slot.len]))
    }

    /// Packet `index`.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<(DeviceId, &[u8])> {
        let slot = self.slots.get(index)?;
        Some((slot.peer, &self.buf[slot.start..slot.start + slot.len]))
    }

    /// Keeps the packets `keep` returns `true` for, in order; `keep` may
    /// rewrite a packet in place and shorten it by returning its new length
    /// through the `&mut usize`. No packet data moves.
    pub fn retain_mut(&mut self, mut keep: impl FnMut(DeviceId, &mut [u8], &mut usize) -> bool) {
        let buf = &mut self.buf;
        self.slots.retain_mut(|slot| {
            let mut len = slot.len;
            let packet = &mut buf[slot.start..slot.start + slot.len];
            let kept = keep(slot.peer, packet, &mut len);
            slot.len = len.min(slot.len);
            kept
        });
    }
}

impl Default for PeerBatch {
    fn default() -> Self {
        Self::new(Self::DEFAULT_BYTES, Self::DEFAULT_PACKETS)
    }
}

/// The packets without their peers, as the GRO coalescer reads them. Inline
/// across crates: the coalescer is generic and reads every packet several
/// times per batch.
impl Packets for PeerBatch {
    #[inline]
    fn len(&self) -> usize {
        self.slots.len()
    }

    #[inline]
    fn packet(&self, index: usize) -> Option<&[u8]> {
        let slot = self.slots.get(index)?;
        self.buf.get(slot.start..slot.start + slot.len)
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::{LocalId, OrgId};

    use super::*;

    fn peer(n: u8) -> DeviceId {
        DeviceId::new(OrgId::from([1; 32]), LocalId::from([n; 16]))
    }

    #[test]
    fn push_commit_and_retain() {
        let mut batch = PeerBatch::new(64, 4);
        batch.push(peer(1), b"one").unwrap();
        let spare = batch.spare_mut();
        spare[..4].copy_from_slice(b"hdr!");
        spare[4..7].copy_from_slice(b"two");
        batch.commit(peer(2), 4..7).unwrap();
        batch.push(peer(3), b"three").unwrap();
        assert_eq!(batch.len(), 3);
        assert_eq!(batch.get(1), Some((peer(2), &b"two"[..])));

        batch.retain_mut(|from, packet, len| {
            packet[0] = b'T';
            *len = 2;
            from != peer(2)
        });
        let packets: Vec<_> = batch.iter().collect();
        assert_eq!(packets, vec![(peer(1), &b"Tn"[..]), (peer(3), &b"Th"[..])]);

        batch.clear();
        assert!(batch.is_empty());
        assert_eq!(batch.spare_len(), 64);
    }

    #[test]
    fn full_batches_refuse_packets() {
        let mut batch = PeerBatch::new(8, 1);
        assert_eq!(batch.push(peer(1), &[0; 9]), Err(BatchFull));
        batch.push(peer(1), &[0; 4]).unwrap();
        assert_eq!(batch.push(peer(1), &[0; 1]), Err(BatchFull));
        assert_eq!(batch.commit(peer(1), 0..1), Err(BatchFull));
    }
}
