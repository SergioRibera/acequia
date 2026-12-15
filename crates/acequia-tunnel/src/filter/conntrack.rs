//! Minimal connection tracking: flows the node opens are remembered so the
//! peer's replies get in even when no rule admits them.
//!
//! Flows are keyed by peer `DeviceId` (from the authenticated session, not
//! from addresses), family, protocol and ports, so IPv4 alias changes do not
//! matter. Flows to the internet through an exit node are kept apart from
//! mesh flows with the exit node itself, and are keyed by the internet
//! address too: a reply from the exit node, or from another internet host,
//! never passes for one. Only outbound packets create entries, and for TCP only a SYN does:
//! a peer cannot fill the table by connecting to the node, and its traffic
//! to open ports is admitted by rules anyway. Entries expire per state; the
//! table is capped, sweeping expired entries at most once per
//! `sweep_interval` and evicting an arbitrary flow when it is still full.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use acequia_core::DeviceId;
use foldhash::{HashMap, HashMapExt};

use crate::packet::gso::{TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN};
use crate::packet::ip::{IPV4_HEADER, IPV6_HEADER, IpHeader, Ports, proto};

/// Timeouts and size of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConntrackConfig {
    /// Most flows tracked at once.
    pub max_flows: usize,
    /// TCP flow after the SYN, before the peer answers.
    pub tcp_opening: Duration,
    /// Idle TCP flow the peer answered.
    pub tcp_established: Duration,
    /// TCP flow after a FIN or RST.
    pub tcp_closing: Duration,
    /// UDP flow the peer never answered.
    pub udp_unreplied: Duration,
    /// Idle UDP flow the peer answered.
    pub udp_replied: Duration,
    /// ICMP echo exchange.
    pub icmp: Duration,
    /// Shortest time between two sweeps of expired flows.
    pub sweep_interval: Duration,
}

impl Default for ConntrackConfig {
    fn default() -> Self {
        Self {
            max_flows: 65_536,
            tcp_opening: Duration::from_secs(30),
            tcp_established: Duration::from_secs(60 * 60),
            tcp_closing: Duration::from_secs(10),
            udp_unreplied: Duration::from_secs(30),
            udp_replied: Duration::from_secs(180),
            icmp: Duration::from_secs(30),
            sweep_interval: Duration::from_secs(10),
        }
    }
}

/// Whether an inbound packet belongs to a flow the node opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Reply to (or ICMP error about) a tracked outbound flow.
    Tracked,
    /// Not part of a tracked flow: the rules decide.
    Untracked,
}

/// Who is at the other end of a flow with a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowScope {
    /// The peer itself.
    Mesh,
    /// An internet host, through the peer as the node's exit node.
    Internet,
}

/// The far end of a tracked flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Remote {
    Mesh,
    Internet(IpAddr),
}

impl Remote {
    const fn new(scope: FlowScope, addr: IpAddr) -> Self {
        match scope {
            FlowScope::Mesh => Self::Mesh,
            FlowScope::Internet => Self::Internet(addr),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    peer: DeviceId,
    remote_addr: Remote,
    v6: bool,
    protocol: u8,
    /// The node's port (ICMP: echo identifier).
    local: u16,
    /// The peer's port (ICMP: 0).
    remote: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    TcpOpening,
    TcpOpen,
    TcpClosing,
    UdpUnreplied,
    UdpReplied,
    Icmp,
}

#[derive(Debug, Clone, Copy)]
struct Flow {
    state: State,
    expires: Instant,
}

/// The connection table.
#[derive(Debug)]
pub struct Conntrack {
    flows: HashMap<FlowKey, Flow>,
    config: ConntrackConfig,
    next_sweep: Option<Instant>,
}

impl Default for Conntrack {
    fn default() -> Self {
        Self::new(ConntrackConfig::default())
    }
}

/// ICMP echo request and reply types per family.
const ECHO_REQUEST_V4: u8 = 8;
const ECHO_REPLY_V4: u8 = 0;
const ECHO_REQUEST_V6: u8 = 128;
const ECHO_REPLY_V6: u8 = 129;

impl Conntrack {
    /// Empty table.
    #[must_use]
    pub fn new(config: ConntrackConfig) -> Self {
        Self {
            flows: HashMap::new(),
            config,
            next_sweep: None,
        }
    }

    /// Flows tracked.
    #[must_use]
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// Whether no flow is tracked.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Records an outbound packet to `peer` (`FlowScope::Internet`: to the
    /// packet's destination through `peer`).
    pub fn outbound(
        &mut self,
        peer: DeviceId,
        scope: FlowScope,
        header: &IpHeader,
        packet: &[u8],
        now: Instant,
    ) {
        let v6 = header.is_v6();
        let remote = Remote::new(scope, header.dst);
        match (header.protocol, header.ports(packet)) {
            (proto::TCP, Ports::Ports { src, dst }) => {
                let key = FlowKey::new(peer, remote, v6, proto::TCP, src, dst);
                let flags = header.l4(packet).get(13).copied().unwrap_or(0);
                if flags & (TCP_FIN | TCP_RST) != 0 {
                    self.update(key, State::TcpClosing, now);
                } else if flags & (TCP_SYN | TCP_ACK) == TCP_SYN {
                    self.insert(key, State::TcpOpening, now);
                } else if let Some(flow) = self.flows.get(&key).copied() {
                    self.update(key, flow.state, now);
                }
            }
            (proto::UDP, Ports::Ports { src, dst }) => {
                let key = FlowKey::new(peer, remote, v6, proto::UDP, src, dst);
                match self.flows.get(&key) {
                    Some(flow) if flow.state == State::UdpReplied => {
                        self.update(key, State::UdpReplied, now);
                    }
                    _ => self.insert(key, State::UdpUnreplied, now),
                }
            }
            (protocol @ (proto::ICMP | proto::ICMPV6), Ports::Icmp { kind, id })
                if kind == echo_request(v6) =>
            {
                self.insert(
                    FlowKey::new(peer, remote, v6, protocol, id, 0),
                    State::Icmp,
                    now,
                );
            }
            _ => {}
        }
        self.maybe_sweep(now);
    }

    /// Looks up an inbound packet from `peer` (`FlowScope::Internet`: from the
    /// packet's source through `peer`), refreshing the flow it belongs to.
    pub fn inbound(
        &mut self,
        peer: DeviceId,
        scope: FlowScope,
        header: &IpHeader,
        packet: &[u8],
        now: Instant,
    ) -> Verdict {
        let v6 = header.is_v6();
        let remote = Remote::new(scope, header.src);
        let (key, next) = match (header.protocol, header.ports(packet)) {
            (proto::TCP, Ports::Ports { src, dst }) => {
                let key = FlowKey::new(peer, remote, v6, proto::TCP, dst, src);
                let Some(flow) = self.live(&key, now) else {
                    return Verdict::Untracked;
                };
                let flags = header.l4(packet).get(13).copied().unwrap_or(0);
                let next = if flags & (TCP_FIN | TCP_RST) != 0 {
                    State::TcpClosing
                } else if flow.state == State::TcpOpening && flags & TCP_ACK != 0 {
                    State::TcpOpen
                } else {
                    flow.state
                };
                (key, next)
            }
            (proto::UDP, Ports::Ports { src, dst }) => {
                let key = FlowKey::new(peer, remote, v6, proto::UDP, dst, src);
                if self.live(&key, now).is_none() {
                    return Verdict::Untracked;
                }
                (key, State::UdpReplied)
            }
            (protocol @ (proto::ICMP | proto::ICMPV6), Ports::Icmp { kind, id }) => {
                if kind == echo_reply(v6) {
                    let key = FlowKey::new(peer, remote, v6, protocol, id, 0);
                    return self.verdict(&key, now);
                }
                if is_icmp_error(kind, v6) {
                    return self.icmp_error(peer, scope, v6, header.l4(packet), now);
                }
                return Verdict::Untracked;
            }
            _ => return Verdict::Untracked,
        };
        self.update(key, next, now);
        Verdict::Tracked
    }

    /// An ICMP error quoting a packet the node sent to `peer` (or, for
    /// `FlowScope::Internet`, to the quoted destination through `peer`): any
    /// router on the way may send it, so the quoted packet names the flow.
    fn icmp_error(
        &self,
        peer: DeviceId,
        scope: FlowScope,
        v6: bool,
        icmp: &[u8],
        now: Instant,
    ) -> Verdict {
        let Some(quoted) = icmp.get(8..) else {
            return Verdict::Untracked;
        };
        let (protocol, l4, quoted_dst) = if v6 {
            let dst = quoted
                .get(24..40)
                .and_then(|bytes| <[u8; 16]>::try_from(bytes).ok())
                .map(|bytes| IpAddr::V6(Ipv6Addr::from(bytes)));
            (quoted.get(6).copied(), IPV6_HEADER, dst)
        } else {
            let ihl = quoted.first().map_or(0, |b| usize::from(b & 0x0f) * 4);
            let dst = quoted
                .get(16..20)
                .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
                .map(|bytes| IpAddr::V4(Ipv4Addr::from(bytes)));
            (quoted.get(9).copied(), ihl.max(IPV4_HEADER), dst)
        };
        let remote = match (scope, quoted_dst) {
            (FlowScope::Mesh, _) => Remote::Mesh,
            (FlowScope::Internet, Some(dst)) => Remote::Internet(dst),
            (FlowScope::Internet, None) => return Verdict::Untracked,
        };
        let word = |at: usize| {
            quoted
                .get(at..at + 2)
                .map(|w| u16::from_be_bytes([w[0], w[1]]))
        };
        let key = match protocol {
            Some(protocol @ (proto::TCP | proto::UDP)) => {
                let (Some(src), Some(dst)) = (word(l4), word(l4 + 2)) else {
                    return Verdict::Untracked;
                };
                FlowKey::new(peer, remote, v6, protocol, src, dst)
            }
            Some(protocol @ (proto::ICMP | proto::ICMPV6)) => {
                let Some(id) = word(l4 + 4) else {
                    return Verdict::Untracked;
                };
                FlowKey::new(peer, remote, v6, protocol, id, 0)
            }
            _ => return Verdict::Untracked,
        };
        self.verdict(&key, now)
    }

    fn verdict(&self, key: &FlowKey, now: Instant) -> Verdict {
        if self.live(key, now).is_some() {
            Verdict::Tracked
        } else {
            Verdict::Untracked
        }
    }

    fn live(&self, key: &FlowKey, now: Instant) -> Option<Flow> {
        self.flows
            .get(key)
            .copied()
            .filter(|flow| flow.expires > now)
    }

    fn timeout(&self, state: State) -> Duration {
        match state {
            State::TcpOpening => self.config.tcp_opening,
            State::TcpOpen => self.config.tcp_established,
            State::TcpClosing => self.config.tcp_closing,
            State::UdpUnreplied => self.config.udp_unreplied,
            State::UdpReplied => self.config.udp_replied,
            State::Icmp => self.config.icmp,
        }
    }

    /// Updates an existing flow; absent flows stay absent.
    fn update(&mut self, key: FlowKey, state: State, now: Instant) {
        let expires = now + self.timeout(state);
        if let Some(flow) = self.flows.get_mut(&key) {
            *flow = Flow { state, expires };
        }
    }

    fn insert(&mut self, key: FlowKey, state: State, now: Instant) {
        let expires = now + self.timeout(state);
        if !self.flows.contains_key(&key) && self.flows.len() >= self.config.max_flows {
            self.make_room(now);
        }
        self.flows.insert(key, Flow { state, expires });
    }

    fn make_room(&mut self, now: Instant) {
        if self.next_sweep.is_none_or(|at| now >= at) {
            self.sweep(now);
        }
        if self.flows.len() >= self.config.max_flows
            && let Some(victim) = self.flows.keys().next().copied()
        {
            self.flows.remove(&victim);
        }
    }

    fn maybe_sweep(&mut self, now: Instant) {
        if self.next_sweep.is_none_or(|at| now >= at) {
            self.sweep(now);
        }
    }

    fn sweep(&mut self, now: Instant) {
        self.flows.retain(|_, flow| flow.expires > now);
        self.next_sweep = Some(now + self.config.sweep_interval);
    }
}

impl FlowKey {
    const fn new(
        peer: DeviceId,
        remote_addr: Remote,
        v6: bool,
        protocol: u8,
        local: u16,
        remote: u16,
    ) -> Self {
        Self {
            peer,
            remote_addr,
            v6,
            protocol,
            local,
            remote,
        }
    }
}

const fn echo_request(v6: bool) -> u8 {
    if v6 { ECHO_REQUEST_V6 } else { ECHO_REQUEST_V4 }
}

const fn echo_reply(v6: bool) -> u8 {
    if v6 { ECHO_REPLY_V6 } else { ECHO_REPLY_V4 }
}

/// ICMP types that quote the packet that caused them: destination
/// unreachable, time exceeded, parameter problem (and packet too big).
const fn is_icmp_error(kind: u8, v6: bool) -> bool {
    if v6 {
        matches!(kind, 1..=4)
    } else {
        matches!(kind, 3 | 11 | 12)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use acequia_core::{LocalId, OrgId};

    use super::*;
    use crate::testing::packets::{ipv4, ipv6, tcp, udp};

    const US: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
    const THEM: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);

    fn peer(n: u8) -> DeviceId {
        DeviceId::new(OrgId::from([1; 32]), LocalId::from([n; 16]))
    }

    fn out(ct: &mut Conntrack, packet: &[u8], now: Instant) {
        out_as(ct, FlowScope::Mesh, packet, now);
    }

    fn out_as(ct: &mut Conntrack, scope: FlowScope, packet: &[u8], now: Instant) {
        ct.outbound(
            peer(1),
            scope,
            &IpHeader::parse(packet).unwrap(),
            packet,
            now,
        );
    }

    fn back(ct: &mut Conntrack, from: DeviceId, packet: &[u8], now: Instant) -> Verdict {
        back_as(ct, from, FlowScope::Mesh, packet, now)
    }

    fn back_as(
        ct: &mut Conntrack,
        from: DeviceId,
        scope: FlowScope,
        packet: &[u8],
        now: Instant,
    ) -> Verdict {
        ct.inbound(from, scope, &IpHeader::parse(packet).unwrap(), packet, now)
    }

    #[test]
    fn internet_flows_are_apart_from_mesh_flows_and_other_hosts() {
        const WEB: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);
        const OTHER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 9);
        let mut ct = Conntrack::default();
        let t0 = Instant::now();
        // Through the exit node (peer 1) to a web server.
        out_as(
            &mut ct,
            FlowScope::Internet,
            &ipv4(US, WEB, proto::UDP, &udp(40000, 443, b"q")),
            t0,
        );
        let reply = ipv4(WEB, US, proto::UDP, &udp(443, 40000, b"a"));
        assert_eq!(
            back_as(&mut ct, peer(1), FlowScope::Internet, &reply, t0),
            Verdict::Tracked
        );
        // The exit node itself, from the same ports, is not that flow.
        let from_exit = ipv4(THEM, US, proto::UDP, &udp(443, 40000, b"x"));
        assert_eq!(back(&mut ct, peer(1), &from_exit, t0), Verdict::Untracked);
        // Nor is another internet host.
        let elsewhere = ipv4(OTHER, US, proto::UDP, &udp(443, 40000, b"x"));
        assert_eq!(
            back_as(&mut ct, peer(1), FlowScope::Internet, &elsewhere, t0),
            Verdict::Untracked
        );
        // A router's error about the flow names it in the quoted packet.
        let sent = ipv4(US, WEB, proto::UDP, &udp(40000, 443, b"q"));
        let mut unreachable = vec![3, 1, 0, 0, 0, 0, 0, 0];
        unreachable.extend_from_slice(&sent[..28]);
        let error = ipv4(OTHER, US, proto::ICMP, &unreachable);
        assert_eq!(
            back_as(&mut ct, peer(1), FlowScope::Internet, &error, t0),
            Verdict::Tracked
        );
        let mut wrong = vec![3, 1, 0, 0, 0, 0, 0, 0];
        wrong.extend_from_slice(&ipv4(US, OTHER, proto::UDP, &udp(40000, 443, b"q"))[..28]);
        let error = ipv4(OTHER, US, proto::ICMP, &wrong);
        assert_eq!(
            back_as(&mut ct, peer(1), FlowScope::Internet, &error, t0),
            Verdict::Untracked
        );

        // And a mesh flow with the exit node lets no internet host in.
        out(
            &mut ct,
            &ipv4(US, THEM, proto::UDP, &udp(5000, 53, b"q")),
            t0,
        );
        let spoof = ipv4(WEB, US, proto::UDP, &udp(53, 5000, b"a"));
        assert_eq!(
            back_as(&mut ct, peer(1), FlowScope::Internet, &spoof, t0),
            Verdict::Untracked
        );
    }

    #[test]
    fn tcp_replies_follow_a_syn() {
        let mut ct = Conntrack::default();
        let t0 = Instant::now();
        let syn_ack = ipv4(
            THEM,
            US,
            proto::TCP,
            &tcp(22, 40000, 1, TCP_SYN | TCP_ACK, b""),
        );
        assert_eq!(back(&mut ct, peer(1), &syn_ack, t0), Verdict::Untracked);

        // A non-SYN outbound packet does not open a flow.
        out(
            &mut ct,
            &ipv4(US, THEM, proto::TCP, &tcp(40000, 22, 1, TCP_ACK, b"")),
            t0,
        );
        assert!(ct.is_empty());

        out(
            &mut ct,
            &ipv4(US, THEM, proto::TCP, &tcp(40000, 22, 0, TCP_SYN, b"")),
            t0,
        );
        assert_eq!(back(&mut ct, peer(1), &syn_ack, t0), Verdict::Tracked);
        assert_eq!(
            back(&mut ct, peer(2), &syn_ack, t0),
            Verdict::Untracked,
            "other peer"
        );
        let other_port = ipv4(THEM, US, proto::TCP, &tcp(23, 40000, 1, TCP_ACK, b""));
        assert_eq!(back(&mut ct, peer(1), &other_port, t0), Verdict::Untracked);

        // Established: long idle timeout; FIN shortens it.
        let late = t0 + Duration::from_secs(1800);
        assert_eq!(back(&mut ct, peer(1), &syn_ack, late), Verdict::Tracked);
        let fin = ipv4(
            THEM,
            US,
            proto::TCP,
            &tcp(22, 40000, 2, TCP_FIN | TCP_ACK, b""),
        );
        assert_eq!(back(&mut ct, peer(1), &fin, late), Verdict::Tracked);
        let after = late + Duration::from_secs(11);
        assert_eq!(back(&mut ct, peer(1), &syn_ack, after), Verdict::Untracked);
    }

    #[test]
    fn unanswered_syns_expire() {
        let mut ct = Conntrack::default();
        let t0 = Instant::now();
        out(
            &mut ct,
            &ipv4(US, THEM, proto::TCP, &tcp(40000, 22, 0, TCP_SYN, b"")),
            t0,
        );
        let reply = ipv4(
            THEM,
            US,
            proto::TCP,
            &tcp(22, 40000, 1, TCP_SYN | TCP_ACK, b""),
        );
        assert_eq!(
            back(&mut ct, peer(1), &reply, t0 + Duration::from_secs(31)),
            Verdict::Untracked
        );
    }

    #[test]
    fn udp_and_icmp_echo() {
        let mut ct = Conntrack::default();
        let t0 = Instant::now();
        out(
            &mut ct,
            &ipv4(US, THEM, proto::UDP, &udp(5353, 53, b"q")),
            t0,
        );
        let answer = ipv4(THEM, US, proto::UDP, &udp(53, 5353, b"a"));
        assert_eq!(back(&mut ct, peer(1), &answer, t0), Verdict::Tracked);
        // Replied: lives past the unreplied timeout.
        let later = t0 + Duration::from_secs(100);
        assert_eq!(back(&mut ct, peer(1), &answer, later), Verdict::Tracked);

        let us6: Ipv6Addr = "fd00::1".parse().unwrap();
        let them6: Ipv6Addr = "fd00::2".parse().unwrap();
        let request = ipv6(us6, them6, proto::ICMPV6, &[128, 0, 0, 0, 0x12, 0x34, 0, 1]);
        out(&mut ct, &request, t0);
        let reply = ipv6(them6, us6, proto::ICMPV6, &[129, 0, 0, 0, 0x12, 0x34, 0, 1]);
        assert_eq!(back(&mut ct, peer(1), &reply, t0), Verdict::Tracked);
        let wrong_id = ipv6(them6, us6, proto::ICMPV6, &[129, 0, 0, 0, 0x99, 0x34, 0, 1]);
        assert_eq!(back(&mut ct, peer(1), &wrong_id, t0), Verdict::Untracked);
        let request_in = ipv6(them6, us6, proto::ICMPV6, &[128, 0, 0, 0, 0x12, 0x34, 0, 1]);
        assert_eq!(back(&mut ct, peer(1), &request_in, t0), Verdict::Untracked);
    }

    #[test]
    fn icmp_errors_about_tracked_flows() {
        let mut ct = Conntrack::default();
        let t0 = Instant::now();
        let sent = ipv4(US, THEM, proto::UDP, &udp(40000, 9, b"data"));
        out(&mut ct, &sent, t0);
        let mut unreachable = vec![3, 3, 0, 0, 0, 0, 0, 0];
        unreachable.extend_from_slice(&sent[..28]);
        let error = ipv4(THEM, US, proto::ICMP, &unreachable);
        assert_eq!(back(&mut ct, peer(1), &error, t0), Verdict::Tracked);

        let unknown = ipv4(US, THEM, proto::UDP, &udp(40001, 9, b"data"));
        let mut unreachable = vec![3, 3, 0, 0, 0, 0, 0, 0];
        unreachable.extend_from_slice(&unknown[..28]);
        let error = ipv4(THEM, US, proto::ICMP, &unreachable);
        assert_eq!(back(&mut ct, peer(1), &error, t0), Verdict::Untracked);
    }

    #[test]
    fn table_is_capped() {
        let mut ct = Conntrack::new(ConntrackConfig {
            max_flows: 8,
            ..ConntrackConfig::default()
        });
        let t0 = Instant::now();
        for port in 0..100u16 {
            out(
                &mut ct,
                &ipv4(US, THEM, proto::UDP, &udp(port, 53, b"")),
                t0,
            );
            assert!(ct.len() <= 8);
        }
        // Expired flows go first once the sweep interval allows.
        let later = t0 + Duration::from_secs(60);
        out(
            &mut ct,
            &ipv4(US, THEM, proto::UDP, &udp(1000, 53, b"")),
            later,
        );
        assert_eq!(ct.len(), 1);
    }
}
