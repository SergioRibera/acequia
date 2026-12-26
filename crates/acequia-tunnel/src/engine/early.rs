//! Packets that got here before the rule that admits them.
//!
//! The coordinator tells both ends of a new pair at once, and a peer with a
//! session already open sends at once: its first packet can arrive before
//! the node has applied the rules that came with [`Incoming`]. A refused
//! packet that opens a flow waits here for [`HOLD`] and is checked again
//! when the rules change. Only the filter decides whether it gets in; one
//! that no rule admits in time counts as refused.
//!
//! What waits is bounded per sender, in packets and in bytes. Senders are
//! authenticated peers.
//!
//! [`Incoming`]: acequia_core::control::Incoming

use std::time::{Duration, Instant};

use acequia_core::{DeviceId, Transport};

/// How long a packet waits for its rule.
const HOLD: Duration = Duration::from_secs(1);
/// Packets of one sender.
const PER_PEER: usize = 8;
/// Packets of every sender together; with [`BYTES`], one
/// [`BatchSize::small`](super::BatchSize::small) holds them all.
const PACKETS: usize = 64;
/// Bytes of every sender together.
const BYTES: usize = 128 << 10;

/// A packet waiting, already translated to the node's addresses.
#[derive(Debug)]
pub(crate) struct EarlyPacket {
    pub(crate) peer: DeviceId,
    pub(crate) transport: Transport,
    pub(crate) packet: Box<[u8]>,
    since: Instant,
}

/// The packets waiting, oldest first.
#[derive(Debug, Default)]
pub(crate) struct Early {
    packets: Vec<EarlyPacket>,
    bytes: usize,
}

impl Early {
    /// Keeps a copy of a refused packet; false when there is no room.
    pub(crate) fn hold(
        &mut self,
        peer: DeviceId,
        transport: Transport,
        packet: &[u8],
        now: Instant,
    ) -> bool {
        let of_peer = self.packets.iter().filter(|held| held.peer == peer).count();
        if of_peer >= PER_PEER
            || self.packets.len() >= PACKETS
            || self.bytes.saturating_add(packet.len()) > BYTES
        {
            return false;
        }
        self.bytes += packet.len();
        self.packets.push(EarlyPacket {
            peer,
            transport,
            packet: packet.into(),
            since: now,
        });
        true
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.packets.is_empty()
    }

    /// Takes the packets `admits` lets in now, in the order they came.
    pub(crate) fn take_admitted(
        &mut self,
        now: Instant,
        admits: impl Fn(DeviceId, Transport) -> bool,
    ) -> Vec<EarlyPacket> {
        self.take(|held| {
            now.saturating_duration_since(held.since) < HOLD && admits(held.peer, held.transport)
        })
    }

    /// Takes the packets that waited too long.
    pub(crate) fn take_expired(&mut self, now: Instant) -> Vec<EarlyPacket> {
        self.take(|held| now.saturating_duration_since(held.since) >= HOLD)
    }

    fn take(&mut self, leaves: impl Fn(&EarlyPacket) -> bool) -> Vec<EarlyPacket> {
        let taken: Vec<EarlyPacket> = self.packets.extract_if(.., |held| leaves(held)).collect();
        self.bytes -= taken.iter().map(|held| held.packet.len()).sum::<usize>();
        taken
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::NetmapFixture;

    const SSH: Transport = Transport::Tcp(22);

    #[test]
    fn a_packet_waits_for_its_rule_and_no_longer() {
        let fx = NetmapFixture::default();
        let (a, b) = (fx.device(0), fx.device(1));
        let now = Instant::now();
        let mut early = Early::default();
        assert!(early.hold(a, SSH, b"first", now));
        assert!(early.hold(b, SSH, b"other", now));
        assert!(early.hold(a, SSH, b"second", now));

        assert!(early.take_admitted(now, |_, _| false).is_empty());
        let admitted = early.take_admitted(now, |peer, _| peer == a);
        let packets: Vec<&[u8]> = admitted.iter().map(|held| &*held.packet).collect();
        assert_eq!(packets, [b"first".as_slice(), b"second"]);

        assert!(early.take_expired(now).is_empty());
        let late = now + HOLD;
        assert!(early.take_admitted(late, |_, _| true).is_empty());
        assert_eq!(early.take_expired(late).len(), 1);
        assert!(early.is_empty());
        assert_eq!(early.bytes, 0);
    }

    #[test]
    fn what_waits_is_bounded() {
        let fx = NetmapFixture::default();
        let now = Instant::now();
        let mut early = Early::default();
        for _ in 0..PER_PEER {
            assert!(early.hold(fx.device(0), SSH, b"x", now));
        }
        assert!(!early.hold(fx.device(0), SSH, b"x", now));
        assert!(early.hold(fx.device(1), SSH, b"x", now));
        assert!(!early.hold(fx.device(2), SSH, &vec![0; BYTES], now));
    }
}
