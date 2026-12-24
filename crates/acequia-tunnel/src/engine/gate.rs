//! Holding the first packets of a new pair until the coordinator has
//! introduced it.
//!
//! A peer only admits a device its netmap holds or that connected to it
//! (`Incoming`), so the first packet to a peer asks the coordinator to
//! connect the pair ([`PeerRequest::Connect`]) and waits for the answer.
//! On a lazy node, a packet to an unknown address inside the
//! organization's `/48` asks the coordinator who holds it
//! ([`PeerRequest::Lookup`]) first. Waiting packets are bounded per
//! destination, in destinations and in bytes (with a separate small cap
//! on GSO super-frames per destination, which reach 64 KiB each), and
//! wait at most
//! [`GateConfig::hold`]: a connect that takes longer lets them through,
//! a lookup that takes longer drops them.
//!
//! An introduction goes one way. A peer that connected to the node got its
//! own; the node still needs one before it opens anything towards that
//! peer. Until then replies leave at once and only packets that open a flow
//! ask and wait. An introduction is asked for again when the peer may have
//! forgotten the node: it restarted ([`Gate::peer_moved`]) or the pair was
//! idle for [`GateConfig::reintroduce`].
//!
//! The gate also records which peers carried traffic, so their on-demand
//! pairs are not forgotten as idle.

use std::collections::VecDeque;
use std::collections::hash_map::Entry;
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use acequia_core::DeviceId;
use foldhash::{HashMap, HashMapExt, HashSet, HashSetExt};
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
    /// Frames larger than [`LARGE_FRAME`] (GSO super-frames) held per
    /// destination; later ones are dropped.
    pub large_per_destination: usize,
    /// Bytes held across every destination (frame lengths); frames that
    /// would exceed it are dropped.
    pub max_bytes: usize,
    /// Destinations with held packets; packets to further ones are
    /// dropped.
    pub destinations: usize,
    /// How long packets wait for an answer.
    pub hold: Duration,
    /// Delay before a pair whose connect failed is asked for again, and
    /// before an address that found nothing is looked up again.
    pub retry: Duration,
    /// Delay before a peer that connected in, and that refused the node, is
    /// asked for again; a new view of the network asks at once.
    pub retry_one_way: Duration,
    /// Idle time after which a pair is introduced again: less than what
    /// peers wait before they forget an idle pair (30 minutes).
    pub reintroduce: Duration,
}

impl Default for GateConfig {
    fn default() -> Self {
        Self {
            per_destination: 32,
            large_per_destination: 2,
            max_bytes: 4 << 20,
            destinations: 256,
            hold: Duration::from_secs(5),
            retry: Duration::from_secs(10),
            retry_one_way: Duration::from_mins(1),
            reintroduce: Duration::from_mins(20),
        }
    }
}

/// Frames above this many bytes carry several packets (GSO super-frames)
/// and count against [`GateConfig::large_per_destination`].
pub const LARGE_FRAME: usize = 4_096;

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
    /// Sum of the frames' lengths.
    bytes: usize,
    /// Frames above [`LARGE_FRAME`].
    large: usize,
}

/// Where a pair stands with the coordinator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Link {
    /// Connect asked at this time, no answer yet.
    Connecting(Instant),
    /// Introduced; the pair last carried traffic at this time.
    Connected(Instant),
    /// The last connect failed at this time (offline, denied, no session).
    Failed(Instant),
    /// The peer connected to the node, which was not introduced to it:
    /// replies go, a packet that opens a flow asks first.
    Admitted,
    /// Introduced once, but the peer may have forgotten it.
    Stale,
    /// Connect asked at `since` while packets already flow: only the ones
    /// opening a flow wait. `admitted`: the peer connected to the node.
    Asking { since: Instant, admitted: bool },
    /// The peer connected to the node, and the node's own connect failed at
    /// this time (a rule that goes one way, usually).
    OneWay(Instant),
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
    /// Sum of [`Held::bytes`].
    held_bytes: usize,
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
            held_bytes: 0,
            unknown: HashMap::new(),
            touched: HashSet::new(),
        }
    }

    /// An outbound packet to `peer`, a device the node holds. `opens`: it
    /// opens a flow, or may (UDP does not say).
    pub(crate) fn toward_peer(
        &mut self,
        peer: DeviceId,
        opens: bool,
        frame: &[u8],
        now: Instant,
    ) -> Decision {
        self.touched.insert(peer);
        match self.links.get(&peer).copied() {
            Some(Link::Connected(used))
                if now.saturating_duration_since(used) < self.config.reintroduce =>
            {
                self.links.insert(peer, Link::Connected(now));
                Decision::Send
            }
            Some(Link::Connected(_) | Link::Stale) => {
                self.ask_flowing(peer, false, opens, frame, now)
            }
            Some(Link::Admitted) if opens => self.ask_flowing(peer, true, opens, frame, now),
            Some(Link::Admitted) => Decision::Send,
            Some(Link::Asking { since, .. }) => {
                if opens && now.saturating_duration_since(since) < self.config.hold {
                    self.hold(Waiting::Peer(peer), frame, now)
                } else {
                    Decision::Send
                }
            }
            Some(Link::OneWay(at)) => {
                if opens
                    && now.saturating_duration_since(at) >= self.config.retry_one_way
                    && self.ask(PeerRequest::Connect(peer))
                {
                    self.links.insert(peer, Link::OneWay(now));
                }
                Decision::Send
            }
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

    /// Asks for the introduction to a peer that packets already flow to.
    fn ask_flowing(
        &mut self,
        peer: DeviceId,
        admitted: bool,
        opens: bool,
        frame: &[u8],
        now: Instant,
    ) -> Decision {
        if !self.ask(PeerRequest::Connect(peer)) {
            // Nobody took the request: the next packet tries again.
            return Decision::Send;
        }
        let since = now;
        self.links.insert(peer, Link::Asking { since, admitted });
        if !opens {
            return Decision::Send;
        }
        match self.hold(Waiting::Peer(peer), frame, now) {
            Decision::Drop => Decision::Send,
            decision => decision,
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
                self.take(key);
                Decision::Drop
            }
            decision => decision,
        }
    }

    /// The coordinator answered the connect to `peer`; its held frames go.
    pub(crate) fn connected(&mut self, peer: DeviceId, introduced: bool, now: Instant) -> Released {
        let admitted = matches!(
            self.links.get(&peer),
            Some(Link::Admitted | Link::Asking { admitted: true, .. } | Link::OneWay(_))
        );
        let link = if introduced {
            Link::Connected(now)
        } else if admitted {
            Link::OneWay(now)
        } else {
            Link::Failed(now)
        };
        self.links.insert(peer, link);
        Released {
            frames: self.take(Waiting::Peer(peer)),
            dropped: 0,
        }
    }

    /// `peer` connected to the node: replies need no introduction, and what
    /// the node opens still does.
    pub(crate) fn admitted(&mut self, peer: DeviceId) {
        let link = match self.links.get(&peer).copied() {
            None | Some(Link::Failed(_)) => Link::Admitted,
            // The answer to the node's own connect is on its way: the
            // frames held go with it.
            Some(Link::Connecting(since) | Link::Asking { since, .. }) => Link::Asking {
                since,
                admitted: true,
            },
            Some(link @ (Link::Connected(_) | Link::Admitted | Link::Stale | Link::OneWay(_))) => {
                link
            }
        };
        self.links.insert(peer, link);
    }

    /// The coordinator reported `peer` gone, back or elsewhere: it may have
    /// restarted, and a device that restarts forgets who connected to it.
    pub(crate) fn peer_moved(&mut self, peer: DeviceId) {
        if let Some(link) = self.links.get_mut(&peer)
            && matches!(link, Link::Connected(_) | Link::Failed(_))
        {
            *link = Link::Stale;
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
        for link in self.links.values_mut() {
            // The rules may have changed with the view.
            if matches!(link, Link::OneWay(_)) {
                *link = Link::Admitted;
            }
        }
        self.touched.retain(|&peer| holds(peer));
        let mut freed = 0;
        self.held.retain(|key, held| {
            let keep = match key {
                Waiting::Peer(peer) => holds(*peer),
                Waiting::Address(_) => true,
            };
            if !keep {
                freed += held.bytes;
            }
            keep
        });
        self.held_bytes = self.held_bytes.saturating_sub(freed);
    }

    /// Forgets that an address found nothing (the node's view changed).
    pub(crate) fn forget_unknown(&mut self) {
        self.unknown.clear();
    }

    /// The peers that carried traffic since the last call.
    pub(crate) fn take_touched(&mut self) -> Vec<DeviceId> {
        self.touched.drain().collect()
    }

    /// An inbound packet of `peer` got in.
    pub(crate) fn touch(&mut self, peer: DeviceId, now: Instant) {
        self.touched.insert(peer);
        if let Some(Link::Connected(used)) = self.links.get_mut(&peer) {
            *used = now;
        }
    }

    fn ask(&self, request: PeerRequest) -> bool {
        self.requests.try_send(request).is_ok()
    }

    fn hold(&mut self, key: Waiting, frame: &[u8], now: Instant) -> Decision {
        if self.held_bytes.saturating_add(frame.len()) > self.config.max_bytes {
            return Decision::Drop;
        }
        let large = frame.len() > LARGE_FRAME;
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
                    bytes: 0,
                    large: 0,
                })
            }
        };
        if held.frames.len() >= self.config.per_destination
            || (large && held.large >= self.config.large_per_destination)
        {
            return Decision::Drop;
        }
        held.frames.push_back(frame.to_vec());
        held.bytes += frame.len();
        held.large += usize::from(large);
        self.held_bytes += frame.len();
        Decision::Held
    }

    fn take(&mut self, key: Waiting) -> Vec<Vec<u8>> {
        let Some(held) = self.held.remove(&key) else {
            return Vec::new();
        };
        self.held_bytes = self.held_bytes.saturating_sub(held.bytes);
        held.frames.into()
    }

    /// Bytes of the frames held.
    pub(crate) fn held_bytes(&self) -> usize {
        debug_assert_eq!(
            self.held_bytes,
            self.held.values().map(|held| held.bytes).sum::<usize>()
        );
        self.held_bytes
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
            ..GateConfig::default()
        }
    }

    /// The largest GSO frame the TUN device hands over: a 64 KiB IP
    /// packet plus the virtio-net header.
    const SUPER_FRAME: usize = 65_545;

    #[test]
    fn gso_super_frames_are_bounded_per_destination_and_in_total() {
        let (tx, _rx) = mpsc::channel(1_024);
        let config = GateConfig::default();
        let mut gate = Gate::new(config, tx);
        let now = Instant::now();
        let frame = vec![0u8; SUPER_FRAME];
        let mut held = 0;
        for n in 0..=255u8 {
            for _ in 0..config.per_destination {
                if gate.toward_peer(device(n), true, &frame, now) == Decision::Held {
                    held += 1;
                }
            }
        }
        assert!(
            gate.held_bytes() <= config.max_bytes,
            "{} B",
            gate.held_bytes()
        );
        assert_eq!(held, config.max_bytes / SUPER_FRAME);
        assert!(
            gate.held
                .values()
                .all(|held| held.large <= config.large_per_destination)
        );

        // Small frames still wait behind the destination's super-frames.
        let (tx, _rx) = mpsc::channel(16);
        let mut gate = Gate::new(config, tx);
        for _ in 0..4 {
            gate.toward_peer(device(1), true, &frame, now);
        }
        assert_eq!(
            gate.toward_peer(device(1), true, &[0; 1_400], now),
            Decision::Held
        );
        assert_eq!(gate.held_bytes(), 2 * SUPER_FRAME + 1_400);

        // Released and dropped frames give their bytes back.
        let released = gate.connected(device(1), true, now);
        assert_eq!(released.frames.len(), 3);
        assert_eq!(gate.held_bytes(), 0);
        gate.toward_peer(device(2), true, &frame, now);
        gate.retain(|peer| peer != device(2));
        assert_eq!(gate.held_bytes(), 0);
    }

    #[test]
    fn the_first_packets_wait_for_the_connect_once() {
        let (mut gate, mut asked) = gate(small());
        let now = Instant::now();
        assert_eq!(gate.toward_peer(device(1), true, b"1", now), Decision::Held);
        assert_eq!(gate.toward_peer(device(1), true, b"2", now), Decision::Held);
        // Bounded per destination.
        assert_eq!(gate.toward_peer(device(1), true, b"3", now), Decision::Drop);
        assert_eq!(asked.try_recv(), Ok(PeerRequest::Connect(device(1))));
        assert!(asked.try_recv().is_err(), "asked once");

        let released = gate.connected(device(1), true, now);
        assert_eq!(released.frames, [b"1".to_vec(), b"2".to_vec()]);
        assert_eq!(gate.toward_peer(device(1), true, b"4", now), Decision::Send);
        assert_eq!(gate.take_touched(), [device(1)]);
    }

    #[test]
    fn destinations_are_bounded_and_a_full_gate_sends_rather_than_waits() {
        let (mut gate, _asked) = gate(small());
        let now = Instant::now();
        assert_eq!(gate.toward_peer(device(1), true, b"a", now), Decision::Held);
        assert_eq!(
            gate.toward_unknown(Ipv6Addr::LOCALHOST, b"b", now),
            Decision::Held
        );
        // No room for a third destination: a new peer's packet goes out
        // unheld, an unknown address's is dropped.
        assert_eq!(gate.toward_peer(device(2), true, b"c", now), Decision::Send);
        assert_eq!(
            gate.toward_unknown(Ipv6Addr::UNSPECIFIED, b"d", now),
            Decision::Drop
        );
    }

    #[test]
    fn failed_connects_let_traffic_through_and_retry_later() {
        let (mut gate, mut asked) = gate(small());
        let now = Instant::now();
        gate.toward_peer(device(1), true, b"1", now);
        let released = gate.connected(device(1), false, now);
        assert_eq!(released.frames.len(), 1);
        asked.try_recv().unwrap();
        assert_eq!(gate.toward_peer(device(1), true, b"2", now), Decision::Send);
        assert!(asked.try_recv().is_err());
        let later = now + Duration::from_secs(10);
        assert_eq!(
            gate.toward_peer(device(1), true, b"3", later),
            Decision::Send
        );
        assert_eq!(asked.try_recv(), Ok(PeerRequest::Connect(device(1))));
    }

    #[test]
    fn unanswered_requests_time_out() {
        let (mut gate, _asked) = gate(small());
        let now = Instant::now();
        let addr = Ipv6Addr::LOCALHOST;
        gate.toward_peer(device(1), true, b"peer", now);
        gate.toward_unknown(addr, b"addr", now);
        assert_eq!(gate.sweep(now + Duration::from_secs(4)).frames.len(), 0);
        let released = gate.sweep(now + Duration::from_secs(5));
        // Frames to the peer go anyway; frames to nobody are dropped.
        assert_eq!(released.frames, [b"peer".to_vec()]);
        assert_eq!(released.dropped, 1);
        // A connect still unanswered past the hold no longer holds.
        assert_eq!(
            gate.toward_peer(device(1), true, b"x", now + Duration::from_secs(6)),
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
        assert_eq!(gate.toward_peer(device(1), true, b"1", now), Decision::Held);
        // The queue is full: nobody would answer.
        assert_eq!(gate.toward_peer(device(2), true, b"2", now), Decision::Send);
        assert_eq!(
            gate.toward_unknown(Ipv6Addr::LOCALHOST, b"3", now),
            Decision::Drop
        );
    }

    #[test]
    fn replies_to_a_peer_that_connected_in_go_and_new_flows_ask() {
        let (mut gate, mut asked) = gate(small());
        let now = Instant::now();
        let peer = device(1);
        gate.admitted(peer);
        assert_eq!(gate.toward_peer(peer, false, b"reply", now), Decision::Send);
        assert!(asked.try_recv().is_err(), "a reply asks nothing");

        assert_eq!(gate.toward_peer(peer, true, b"syn", now), Decision::Held);
        assert_eq!(asked.try_recv(), Ok(PeerRequest::Connect(peer)));
        assert_eq!(gate.toward_peer(peer, false, b"reply", now), Decision::Send);
        // Another device update meanwhile changes nothing.
        gate.admitted(peer);
        assert_eq!(gate.connected(peer, true, now).frames, [b"syn".to_vec()]);
        gate.admitted(peer);
        assert_eq!(gate.toward_peer(peer, true, b"syn", now), Decision::Send);
        assert!(asked.try_recv().is_err(), "introduced once");
    }

    #[test]
    fn a_peer_that_connects_in_meanwhile_does_not_answer_the_nodes_connect() {
        let (mut gate, _asked) = gate(small());
        let now = Instant::now();
        let peer = device(1);
        assert_eq!(gate.toward_peer(peer, true, b"syn", now), Decision::Held);
        gate.admitted(peer);
        assert_eq!(gate.toward_peer(peer, false, b"reply", now), Decision::Send);
        assert_eq!(gate.toward_peer(peer, true, b"syn2", now), Decision::Held);
        assert_eq!(gate.connected(peer, true, now).frames.len(), 2);
    }

    #[test]
    fn a_rule_that_goes_one_way_is_asked_about_rarely() {
        let (mut gate, mut asked) = gate(small());
        let now = Instant::now();
        let peer = device(1);
        gate.admitted(peer);
        gate.toward_peer(peer, true, b"udp", now);
        asked.try_recv().unwrap();
        assert_eq!(gate.connected(peer, false, now).frames.len(), 1);
        let soon = now + Duration::from_secs(59);
        assert_eq!(gate.toward_peer(peer, true, b"udp", soon), Decision::Send);
        assert!(asked.try_recv().is_err());
        let later = now + Duration::from_secs(60);
        assert_eq!(gate.toward_peer(peer, false, b"ack", later), Decision::Send);
        assert!(asked.try_recv().is_err());
        assert_eq!(gate.toward_peer(peer, true, b"udp", later), Decision::Send);
        assert_eq!(asked.try_recv(), Ok(PeerRequest::Connect(peer)));
        // New rules: the next flow asks at once.
        gate.retain(|_| true);
        assert_eq!(gate.toward_peer(peer, true, b"syn", later), Decision::Held);
        assert_eq!(asked.try_recv(), Ok(PeerRequest::Connect(peer)));
    }

    #[test]
    fn a_peer_that_may_have_forgotten_the_node_is_introduced_again() {
        let (mut gate, mut asked) = gate(small());
        let now = Instant::now();
        let peer = device(1);
        gate.toward_peer(peer, true, b"syn", now);
        gate.connected(peer, true, now);
        asked.try_recv().unwrap();

        // It restarted: flows under way go on, and ask.
        gate.peer_moved(peer);
        assert_eq!(gate.toward_peer(peer, false, b"data", now), Decision::Send);
        assert_eq!(asked.try_recv(), Ok(PeerRequest::Connect(peer)));
        assert_eq!(gate.toward_peer(peer, true, b"syn", now), Decision::Held);
        assert_eq!(gate.connected(peer, true, now).frames.len(), 1);

        // Traffic either way keeps the introduction; silence ends it.
        let idle = GateConfig::default().reintroduce;
        let half = now + idle / 2;
        gate.touch(peer, half);
        let used = now + idle;
        assert_eq!(gate.toward_peer(peer, true, b"syn", used), Decision::Send);
        assert!(asked.try_recv().is_err());
        let after = used + idle;
        assert_eq!(gate.toward_peer(peer, true, b"syn", after), Decision::Held);
        assert_eq!(asked.try_recv(), Ok(PeerRequest::Connect(peer)));
    }

    #[test]
    fn a_peer_back_online_is_asked_for_at_once() {
        let (mut gate, mut asked) = gate(small());
        let now = Instant::now();
        let peer = device(1);
        gate.toward_peer(peer, true, b"syn", now);
        gate.connected(peer, false, now);
        asked.try_recv().unwrap();
        gate.peer_moved(peer);
        assert_eq!(gate.toward_peer(peer, true, b"syn", now), Decision::Held);
        assert_eq!(asked.try_recv(), Ok(PeerRequest::Connect(peer)));
    }

    #[test]
    fn a_peer_that_left_starts_over() {
        let (mut gate, _asked) = gate(small());
        let now = Instant::now();
        gate.admitted(device(1));
        gate.retain(|peer| peer != device(1));
        assert_eq!(
            gate.toward_peer(device(1), false, b"x", now),
            Decision::Held
        );
    }
}
