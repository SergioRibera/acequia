//! The node's own echoes ([`Engine::ping`](super::Engine::ping)): `ICMPv6`
//! echo requests from the node's overlay address to a peer's, and the
//! replies taken out of the inbound path before they reach the device.
//!
//! Echoes carry the identifier [`IDENT`] and a sequence number per echo;
//! a reply matches only from the peer it went to, with the same sequence.
//! A program on the host pinging with the same identifier and sequence at
//! the same moment could lose that one reply.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use acequia_core::{DeviceId, OrgPrefix};
use tokio::sync::oneshot;

use crate::packet::checksum::Checksum;
use crate::packet::{IpHeader, ip};

/// The echo identifier of the node's own echoes.
pub(crate) const IDENT: u16 = 0x6171;
/// Echoes waiting at once; more are refused.
const MAX_WAITING: usize = 32;
/// `ICMPv6` echo request and reply types.
const ECHO_REQUEST: u8 = 128;
const ECHO_REPLY: u8 = 129;
const PAYLOAD: &[u8] = b"acequia\0";

/// Echoes in flight.
#[derive(Debug, Default)]
pub(super) struct Probes {
    waiting: Mutex<Waiting>,
    /// How many wait, read without the lock on every inbound packet.
    count: AtomicUsize,
}

#[derive(Debug, Default)]
struct Waiting {
    next: u16,
    replies: HashMap<(DeviceId, u16), oneshot::Sender<Instant>>,
}

/// One echo on its way: its packet, and the reply when it comes.
#[derive(Debug)]
pub(super) struct Echo<'a> {
    probes: &'a Probes,
    peer: DeviceId,
    seq: u16,
    packet: Vec<u8>,
    reply: oneshot::Receiver<Instant>,
}

impl Probes {
    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// An echo from `node` to `peer`; `None` when too many wait.
    pub(super) fn start(&self, node: DeviceId, peer: DeviceId) -> Option<Echo<'_>> {
        let mut waiting = self.lock();
        if waiting.replies.len() >= MAX_WAITING {
            return None;
        }
        let seq = waiting.next;
        waiting.next = waiting.next.wrapping_add(1);
        let (answer, reply) = oneshot::channel();
        waiting.replies.insert((peer, seq), answer);
        self.count.store(waiting.replies.len(), Ordering::Relaxed);
        let packet = echo_request(
            OrgPrefix::device_address(node),
            OrgPrefix::device_address(peer),
            seq,
        );
        Some(Echo {
            probes: self,
            peer,
            seq,
            packet,
            reply,
        })
    }

    /// Whether `packet` from `peer` answers a waiting echo; the echo then
    /// gets `now`.
    pub(super) fn answers(
        &self,
        peer: DeviceId,
        header: &IpHeader,
        packet: &[u8],
        now: Instant,
    ) -> bool {
        if self.count.load(Ordering::Relaxed) == 0 || header.protocol != ip::proto::ICMPV6 {
            return false;
        }
        let Some(seq) = reply_seq(header.l4(packet)) else {
            return false;
        };
        let mut waiting = self.lock();
        let Some(answer) = waiting.replies.remove(&(peer, seq)) else {
            return false;
        };
        self.count.store(waiting.replies.len(), Ordering::Relaxed);
        let _gone = answer.send(now);
        true
    }

    fn forget(&self, peer: DeviceId, seq: u16) {
        let mut waiting = self.lock();
        waiting.replies.remove(&(peer, seq));
        self.count.store(waiting.replies.len(), Ordering::Relaxed);
    }
}

impl Echo<'_> {
    /// The IPv6 packet to send.
    pub(super) fn packet(&self) -> &[u8] {
        &self.packet
    }

    /// When the reply arrived, if it did within `wait`.
    pub(super) async fn answered(mut self, wait: Duration) -> Option<Instant> {
        tokio::time::timeout(wait, &mut self.reply)
            .await
            .ok()
            .and_then(Result::ok)
    }
}

impl Drop for Echo<'_> {
    fn drop(&mut self) {
        self.probes.forget(self.peer, self.seq);
    }
}

/// An `ICMPv6` echo request from `src` to `dst` with sequence `seq`.
fn echo_request(src: Ipv6Addr, dst: Ipv6Addr, seq: u16) -> Vec<u8> {
    let mut icmp = Vec::with_capacity(8 + PAYLOAD.len());
    icmp.extend_from_slice(&[ECHO_REQUEST, 0, 0, 0]);
    icmp.extend_from_slice(&IDENT.to_be_bytes());
    icmp.extend_from_slice(&seq.to_be_bytes());
    icmp.extend_from_slice(PAYLOAD);
    let len = u16::try_from(icmp.len()).unwrap_or(u16::MAX);
    let sum = Checksum::default()
        .pseudo_header(
            IpAddr::V6(src),
            IpAddr::V6(dst),
            ip::proto::ICMPV6,
            u32::from(len),
        )
        .add_bytes(&icmp)
        .finish();
    if let Some(field) = icmp.get_mut(2..4) {
        field.copy_from_slice(&sum.to_be_bytes());
    }
    let mut packet = Vec::with_capacity(40 + icmp.len());
    packet.extend_from_slice(&[0x60, 0, 0, 0]);
    packet.extend_from_slice(&len.to_be_bytes());
    packet.extend_from_slice(&[ip::proto::ICMPV6, 64]);
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    packet.extend_from_slice(&icmp);
    packet
}

/// The sequence of an echo reply to [`IDENT`], from its `ICMPv6` message.
fn reply_seq(icmp: &[u8]) -> Option<u16> {
    let (&kind, rest) = icmp.split_first()?;
    let (&code, rest) = rest.split_first()?;
    if kind != ECHO_REPLY || code != 0 {
        return None;
    }
    let ident = u16::from_be_bytes([*rest.get(2)?, *rest.get(3)?]);
    let seq = u16::from_be_bytes([*rest.get(4)?, *rest.get(5)?]);
    (ident == IDENT).then_some(seq)
}

#[cfg(test)]
mod tests {
    use acequia_core::{LocalId, OrgSigningKey};

    use super::*;
    use crate::testing::packets::checksums_valid;

    fn device(n: u8) -> DeviceId {
        let org = OrgSigningKey::from_secret(&[1; 32]).public_key().org_id();
        DeviceId::new(org, LocalId::from([n; 16]))
    }

    /// The reply a peer's kernel sends to `request`.
    fn reply_to(request: &[u8]) -> Vec<u8> {
        let mut reply = request.to_vec();
        let (src, dst) = (reply[8..24].to_vec(), reply[24..40].to_vec());
        reply[8..24].copy_from_slice(&dst);
        reply[24..40].copy_from_slice(&src);
        reply[40] = ECHO_REPLY;
        reply
    }

    #[test]
    fn echoes_are_valid_and_only_their_reply_is_taken() {
        let probes = Probes::default();
        let (node, peer, other) = (device(1), device(2), device(3));
        let echo = probes.start(node, peer).unwrap();
        assert!(checksums_valid(echo.packet()));
        let header = IpHeader::parse(echo.packet()).unwrap();
        assert_eq!(header.src, IpAddr::V6(OrgPrefix::device_address(node)));
        assert_eq!(header.dst, IpAddr::V6(OrgPrefix::device_address(peer)));

        let reply = reply_to(echo.packet());
        let parsed = IpHeader::parse(&reply).unwrap();
        let now = Instant::now();
        // Another peer's identical reply, or the request itself, is not it.
        assert!(!probes.answers(other, &parsed, &reply, now));
        let request = IpHeader::parse(echo.packet()).unwrap();
        assert!(!probes.answers(peer, &request, echo.packet(), now));
        assert!(probes.answers(peer, &parsed, &reply, now));
        // Taken once.
        assert!(!probes.answers(peer, &parsed, &reply, now));
    }

    #[tokio::test]
    async fn an_unanswered_echo_is_forgotten() {
        let probes = Probes::default();
        let echo = probes.start(device(1), device(2)).unwrap();
        let reply = reply_to(echo.packet());
        assert_eq!(echo.answered(Duration::from_millis(10)).await, None);
        let parsed = IpHeader::parse(&reply).unwrap();
        assert!(!probes.answers(device(2), &parsed, &reply, Instant::now()));
        assert_eq!(probes.count.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn too_many_echoes_wait_for_room() {
        let probes = Probes::default();
        let held: Vec<_> = (0..MAX_WAITING)
            .map(|_| probes.start(device(1), device(2)).unwrap())
            .collect();
        assert!(probes.start(device(1), device(2)).is_none());
        drop(held);
        assert!(probes.start(device(1), device(2)).is_some());
    }
}
