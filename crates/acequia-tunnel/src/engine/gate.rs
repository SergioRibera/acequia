//! Holding the first packets of a new pair until the coordinator has
//! introduced it.
//!
//! A peer only admits a device its netmap holds or that connected to it
//! (`Incoming`), so the first packet to a peer asks the coordinator to
//! connect the pair ([`PeerRequest::Connect`]) and waits for the answer.
//! On a lazy node, a packet to an unknown address inside the
//! organization's `/48` asks the coordinator who holds it
//! ([`PeerRequest::Lookup`]) first. Waiting packets are bounded per
//! destination and in destinations, and wait at most
//! [`GateConfig::hold`]: a connect that takes longer lets them through,
//! a lookup that takes longer drops them.
//!
//! The gate also records which peers carried traffic, so their on-demand
//! pairs are not forgotten as idle.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use acequia_core::DeviceId;
use tokio::sync::mpsc;

/// What the gate asks the daemon for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerRequest {
    /// Introduce this node to the peer (the first packet of the pair).
    Connect(DeviceId),
    /// Find the device whose overlay address this is (lazy nodes).
    Lookup(Ipv6Addr),
}

/// Bounds of the gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateConfig {
    /// Packets held per destination; later ones are dropped.
    pub per_destination: usize,
    /// Destinations with held packets; packets to further ones are
    /// dropped.
    pub destinations: usize,
    /// How long packets wait for an answer.
    pub hold: Duration,
    /// Delay before a pair whose connect failed is asked for again, and
    /// before an address that found nothing is looked up again.
    pub retry: Duration,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            per_destination: 32,
            destinations: 256,
            hold: Duration::from_secs(5),
            retry: Duration::from_secs(10),
        }
    }
}

/// What to do with an outbound packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Decision {
    /// Send it now.
    Send,
    /// The gate kept a copy; it comes back when released.
    Held,
    /// Drop it.
    Drop,
}

/// What packets wait for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Waiting {
    Peer(DeviceId),
    Address(Ipv6Addr),
}

#[derive(Debug)]
struct Held {
    since: Instant,
    frames: VecDeque<Vec<u8>>,
}

/// Where a pair stands with the coordinator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Link {
    /// Connect asked at this time, no answer yet.
    Connecting(Instant),
    /// Introduced (or the peer connected to the node).
    Connected,
    /// The last connect failed at this time (offline, denied, no session).
    Failed(Instant),
}

/// Frames released by an answer or a timeout.
#[derive(Debug, Default)]
pub(crate) struct Released {
    /// Frames to route again.
    pub(crate) frames: Vec<Vec<u8>>,
    /// Frames dropped (lookups that found nothing or timed out).
    pub(crate) dropped: usize,
}

/// The gate's state; one per engine.
#[derive(Debug)]
pub(crate) struct Gate {
    config: GateConfig,
    requests: mpsc::Sender<PeerRequest>,
    links: HashMap<DeviceId, Link>,
    held: HashMap<Waiting, Held>,
    /// Addresses whose lookup found nothing, and when.
    unknown: HashMap<Ipv6Addr, Instant>,
    touched: HashSet<DeviceId>,
}

impl Gate {
    pub(crate) fn new(config: GateConfig, requests: mpsc::Sender<PeerRequest>) -> Self {
        Self {
            config,
            requests,
            links: HashMap::new(),
            held: HashMap::new(),
            unknown: HashMap::new(),
            touched: HashSet::new(),
        }
    }

    /// An outbound packet to `peer`, a device the node holds.
    pub(crate) fn toward_peer(&mut self, peer: DeviceId, frame: &[u8], now: Instant) -> Decision {
        self.touched.insert(peer);
        match self.links.get(&peer).copied() {
            Some(Link::Connected) => Decision::Send,
            Some(Link::Failed(at)) => {
                if now.saturating_duration_since(at) >= self.config.retry
                    && self.ask(PeerRequest::Connect(peer))
                {
                    // Retried in the background: the peer may admit the
                    // node already (it holds the node in its netmap).
                    self.links.insert(peer, Link::Failed(now));
                }
                Decision::Send
            }
            Some(Link::Connecting(since)) => {
                if now.saturating_duration_since(since) < self.config.hold {
                    self.hold(Waiting::Peer(peer), frame, now)
                } else {
                    Decision::Send
                }
            }
            None => {
                if !self.ask(PeerRequest::Connect(peer)) {
                    self.links.insert(peer, Link::Failed(now));
                    return Decision::Send;
                }
                self.links.insert(peer, Link::Connecting(now));
                match self.hold(Waiting::Peer(peer), frame, now) {
                    // No room to wait: send it and let the answer come.
                    Decision::Drop => Decision::Send,
                    decision => decision,
                }
            }
        }
    }

    /// An outbound packet to an overlay address no peer holds, inside the
    /// organization's prefix of a lazy node.
    pub(crate) fn toward_unknown(
        &mut self,
        addr: Ipv6Addr,
        frame: &[u8],
        now: Instant,
    ) -> Decision {
        let key = Waiting::Address(addr);
        if self.held.contains_key(&key) {
            return self.hold(key, frame, now);
        }
        if let Some(&at) = self.unknown.get(&addr) {
            if now.saturating_duration_since(at) < self.config.retry {
                return Decision::Drop;
            }
            self.unknown.remove(&addr);
        }
        match self.hold(key, frame, now) {
            Decision::Held if !self.ask(PeerRequest::Lookup(addr)) => {
                self.held.remove(&key);
                Decision::Drop
            }
            decision => decision,
        }
    }

    /// The coordinator answered the connect to `peer`; its held frames go.
    pub(crate) fn connected(&mut self, peer: DeviceId, introduced: bool, now: Instant) -> Released {
        let link = if introduced {
            Link::Connected
        } else {
            Link::Failed(now)
        };
        self.links.insert(peer, link);
        Released {
            frames: self.take(Waiting::Peer(peer)),
            dropped: 0,
        }
    }

    /// `peer` connected to the node: replies need no introduction.
    pub(crate) fn admitted(&mut self, peer: DeviceId) -> Released {
        self.links.insert(peer, Link::Connected);
        Released {
            frames: self.take(Waiting::Peer(peer)),
            dropped: 0,
        }
    }

    /// The lookup of `addr` ended. When something was found, its frames are
    /// routed again (the node now holds the device); otherwise they are
    /// dropped and the address is not looked up again for a while.
    pub(crate) fn looked_up(&mut self, addr: Ipv6Addr, found: bool, now: Instant) -> Released {
        let frames = self.take(Waiting::Address(addr));
        if found {
            Released { frames, dropped: 0 }
        } else {
            self.unknown.insert(addr, now);
            Released {
                frames: Vec::new(),
                dropped: frames.len(),
            }
        }
    }

    /// Releases what waited too long: frames to a peer whose connect is
    /// still unanswered are sent, frames to an unknown address dropped.
    pub(crate) fn sweep(&mut self, now: Instant) -> Released {
        let hold = self.config.hold;
        let expired: Vec<Waiting> = self
            .held
            .iter()
            .filter(|(_, held)| now.saturating_duration_since(held.since) >= hold)
            .map(|(&key, _)| key)
            .collect();
        let mut released = Released::default();
        for key in expired {
            let frames = self.take(key);
            match key {
                Waiting::Peer(_) => released.frames.extend(frames),
                Waiting::Address(_) => released.dropped += frames.len(),
            }
        }
        let retry = self.config.retry;
        self.unknown
            .retain(|_, at| now.saturating_duration_since(*at) < retry);
        released
    }

    /// Keeps only the state of peers `holds` says the node still holds.
    pub(crate) fn retain(&mut self, holds: impl Fn(DeviceId) -> bool) {
        self.links.retain(|&peer, _| holds(peer));
        self.touched.retain(|&peer| holds(peer));
        self.held.retain(|key, _| match key {
            Waiting::Peer(peer) => holds(*peer),
            Waiting::Address(_) => true,
        });
    }

    /// Forgets that an address found nothing (the node's view changed).
    pub(crate) fn forget_unknown(&mut self) {
        self.unknown.clear();
    }

    /// The peers that carried traffic since the last call.
    pub(crate) fn take_touched(&mut self) -> Vec<DeviceId> {
        self.touched.drain().collect()
    }

    pub(crate) fn touch(&mut self, peer: DeviceId) {
        self.touched.insert(peer);
    }

    fn ask(&self, request: PeerRequest) -> bool {
        self.requests.try_send(request).is_ok()
    }

    fn hold(&mut self, key: Waiting, frame: &[u8], now: Instant) -> Decision {
        let full = self.held.len() >= self.config.destinations;
        let held = match self.held.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                if full {
                    return Decision::Drop;
                }
                entry.insert(Held {
                    since: now,
                    frames: VecDeque::new(),
                })
            }
        };
        if held.frames.len() >= self.config.per_destination {
            return Decision::Drop;
        }
        held.frames.push_back(frame.to_vec());
        Decision::Held
    }

    fn take(&mut self, key: Waiting) -> Vec<Vec<u8>> {
        self.held
            .remove(&key)
            .map(|held| held.frames.into())
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::{LocalId, OrgId};

    use super::*;

    fn device(n: u8) -> DeviceId {
        DeviceId::new(OrgId::from([1; 32]), LocalId::from([n; 16]))
    }

    fn gate(config: GateConfig) -> (Gate, mpsc::Receiver<PeerRequest>) {
        let (tx, rx) = mpsc::channel(16);
        (Gate::new(config, tx), rx)
    }

    fn small() -> GateConfig {
        GateConfig {
            per_destination: 2,
            destinations: 2,
            hold: Duration::from_secs(5),
            retry: Duration::from_secs(10),
        }
    }

    #[test]
    fn the_first_packets_wait_for_the_connect_once() {
        let (mut gate, mut asked) = gate(small());
        let now = Instant::now();
        assert_eq!(gate.toward_peer(device(1), b"1", now), Decision::Held);
        assert_eq!(gate.toward_peer(device(1), b"2", now), Decision::Held);
        // Bounded per destination.
        assert_eq!(gate.toward_peer(device(1), b"3", now), Decision::Drop);
        assert_eq!(asked.try_recv(), Ok(PeerRequest::Connect(device(1))));
        assert!(asked.try_recv().is_err(), "asked once");

        let released = gate.connected(device(1), true, now);
        assert_eq!(released.frames, [b"1".to_vec(), b"2".to_vec()]);
        assert_eq!(gate.toward_peer(device(1), b"4", now), Decision::Send);
        assert_eq!(gate.take_touched(), [device(1)]);
    }

    #[test]
    fn destinations_are_bounded_and_a_full_gate_sends_rather_than_waits() {
        let (mut gate, _asked) = gate(small());
        let now = Instant::now();
        assert_eq!(gate.toward_peer(device(1), b"a", now), Decision::Held);
        assert_eq!(
            gate.toward_unknown(Ipv6Addr::LOCALHOST, b"b", now),
            Decision::Held
        );
        // No room for a third destination: a new peer's packet goes out
        // unheld, an unknown address's is dropped.
        assert_eq!(gate.toward_peer(device(2), b"c", now), Decision::Send);
        assert_eq!(
            gate.toward_unknown(Ipv6Addr::UNSPECIFIED, b"d", now),
            Decision::Drop
        );
    }

    #[test]
    fn failed_connects_let_traffic_through_and_retry_later() {
        let (mut gate, mut asked) = gate(small());
        let now = Instant::now();
        gate.toward_peer(device(1), b"1", now);
        let released = gate.connected(device(1), false, now);
        assert_eq!(released.frames.len(), 1);
        asked.try_recv().unwrap();
        assert_eq!(gate.toward_peer(device(1), b"2", now), Decision::Send);
        assert!(asked.try_recv().is_err());
        let later = now + Duration::from_secs(10);
        assert_eq!(gate.toward_peer(device(1), b"3", later), Decision::Send);
        assert_eq!(asked.try_recv(), Ok(PeerRequest::Connect(device(1))));
    }

    #[test]
    fn unanswered_requests_time_out() {
        let (mut gate, _asked) = gate(small());
        let now = Instant::now();
        let addr = Ipv6Addr::LOCALHOST;
        gate.toward_peer(device(1), b"peer", now);
        gate.toward_unknown(addr, b"addr", now);
        assert_eq!(gate.sweep(now + Duration::from_secs(4)).frames.len(), 0);
        let released = gate.sweep(now + Duration::from_secs(5));
        // Frames to the peer go anyway; frames to nobody are dropped.
        assert_eq!(released.frames, [b"peer".to_vec()]);
        assert_eq!(released.dropped, 1);
        // A connect still unanswered past the hold no longer holds.
        assert_eq!(
            gate.toward_peer(device(1), b"x", now + Duration::from_secs(6)),
            Decision::Send
        );
    }

    #[test]
    fn lookups_that_find_nothing_are_not_repeated_for_a_while() {
        let (mut gate, mut asked) = gate(small());
        let now = Instant::now();
        let addr = Ipv6Addr::LOCALHOST;
        assert_eq!(gate.toward_unknown(addr, b"1", now), Decision::Held);
        assert_eq!(gate.toward_unknown(addr, b"2", now), Decision::Held);
        assert_eq!(asked.try_recv(), Ok(PeerRequest::Lookup(addr)));
        assert!(asked.try_recv().is_err());
        let released = gate.looked_up(addr, false, now);
        assert_eq!((released.frames.len(), released.dropped), (0, 2));
        assert_eq!(gate.toward_unknown(addr, b"3", now), Decision::Drop);
        let later = now + Duration::from_secs(10);
        assert_eq!(gate.toward_unknown(addr, b"4", later), Decision::Held);
        let released = gate.looked_up(addr, true, later);
        assert_eq!(released.frames, [b"4".to_vec()]);
    }

    #[test]
    fn a_full_request_queue_never_holds() {
        let (tx, _rx) = mpsc::channel(1);
        let mut gate = Gate::new(small(), tx);
        let now = Instant::now();
        assert_eq!(gate.toward_peer(device(1), b"1", now), Decision::Held);
        // The queue is full: nobody would answer.
        assert_eq!(gate.toward_peer(device(2), b"2", now), Decision::Send);
        assert_eq!(
            gate.toward_unknown(Ipv6Addr::LOCALHOST, b"3", now),
            Decision::Drop
        );
    }

    #[test]
    fn peers_that_connected_in_need_no_introduction() {
        let (mut gate, mut asked) = gate(small());
        let now = Instant::now();
        gate.admitted(device(1));
        assert_eq!(gate.toward_peer(device(1), b"reply", now), Decision::Send);
        assert!(asked.try_recv().is_err());
        gate.retain(|peer| peer != device(1));
        assert_eq!(gate.toward_peer(device(1), b"again", now), Decision::Held);
    }
}
