//! Exit nodes in the packet engine: where a node's internet traffic goes,
//! and what an exit node lets its users reach.
//!
//! - **Using an exit node** ([`ExitMode::via`]): packets from the node's
//!   own address to outside the mesh go to the exit peer; the internet's
//!   replies come back through it and are admitted only by connection
//!   tracking (a reply to a flow the node opened), never by the exit
//!   node's rules. Without an exit node in use, such packets are dropped:
//!   the kill switch is the routes the daemon keeps pointing at the tunnel.
//! - **Being an exit node** ([`ExitMode::serve`]): packets from the
//!   netmap's `exit_users` (re-checked per packet against the device whose
//!   key authenticated the session) to outside the mesh are written to the
//!   tunnel for the kernel to forward with source NAT, when the
//!   destination is public ([`DestinationPolicy`]) and the user holds
//!   fewer than its share of flows ([`ExitFlows`]). Replies leave through
//!   the tunnel to the user without the gate.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

use acequia_core::DeviceId;
pub use istmo_vpn::IpPrefix;

use crate::packet::gso::{TCP_FIN, TCP_RST};
use crate::packet::ip::{IpHeader, Ports, proto};

/// What the engine does with traffic outside the mesh.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExitMode {
    /// The exit node this node's internet traffic goes through; `None`
    /// drops it.
    pub via: Option<DeviceId>,
    /// Forward the internet traffic of this node's exit users.
    pub serve: Option<ForwardPolicy>,
}

/// What an exit node forwards for its users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardPolicy {
    /// Destinations that are not public but users may still reach (the
    /// exit node's LAN, when the organization wants that).
    pub destinations: DestinationPolicy,
    /// Flows each user may hold at once.
    pub max_flows_per_user: usize,
}

impl Default for ForwardPolicy {
    fn default() -> Self {
        Self {
            destinations: DestinationPolicy::default(),
            max_flows_per_user: DEFAULT_MAX_FLOWS_PER_USER,
        }
    }
}

/// Flows per user by default.
pub const DEFAULT_MAX_FLOWS_PER_USER: usize = 4096;

/// Which destinations an exit node forwards to: public addresses, plus
/// the non-public prefixes the configuration allows. Never the mesh's own
/// ranges (the addressing layer does not even offer them).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DestinationPolicy {
    allowed: Vec<IpPrefix>,
}

impl DestinationPolicy {
    /// Public destinations plus `allowed`.
    #[must_use]
    pub fn allowing(allowed: Vec<IpPrefix>) -> Self {
        Self { allowed }
    }

    /// Whether traffic to `addr` may be forwarded.
    #[must_use]
    pub fn admits(&self, addr: IpAddr) -> bool {
        is_public(addr) || self.allowed.iter().any(|prefix| contains(*prefix, addr))
    }
}

/// Whether `prefix` covers `addr`.
#[must_use]
pub fn contains(prefix: IpPrefix, addr: IpAddr) -> bool {
    let len = u32::from(prefix.prefix_len());
    match (prefix.network(), addr) {
        (IpAddr::V4(net), IpAddr::V4(addr)) => {
            let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
            u32::from(addr) & mask == u32::from(net)
        }
        (IpAddr::V6(net), IpAddr::V6(addr)) => {
            let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
            u128::from(addr) & mask == u128::from(net)
        }
        _ => false,
    }
}

/// Whether `addr` is a public unicast address: not private, shared
/// (`100.64.0.0/10`, the mesh), benchmarking (`198.18.0.0/15`), loopback,
/// link-local, multicast, broadcast, unspecified, reserved or a ULA, and
/// not one of the IPv6 ranges that carry IPv4 (NAT64 `64:ff9b::/96` and
/// `64:ff9b:1::/48`, 6to4 `2002::/16`, Teredo `2001::/32`), which would
/// reach IPv4 destinations this check never sees. Documentation ranges
/// count as public (they route nowhere anyway).
#[must_use]
pub fn is_public(addr: IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(addr: Ipv4Addr) -> bool {
    let [a, b, c, _] = addr.octets();
    !(addr.is_private()
        || addr.is_loopback()
        || addr.is_link_local()
        || addr.is_multicast()
        || addr.is_broadcast()
        || addr.is_unspecified()
        || a == 0
        // Shared address space: carrier NAT, and the mesh's aliases.
        || (a == 100 && (b & 0xc0) == 64)
        // IETF protocol assignments.
        || (a == 192 && b == 0 && c == 0)
        // Benchmarking (network devices under test, often internal).
        || (a == 198 && (b & 0xfe) == 18)
        // Reserved for future use.
        || a >= 240)
}

fn is_public_v6(addr: Ipv6Addr) -> bool {
    let [first, second, ..] = addr.segments();
    if let Some(v4) = addr.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    !(addr.is_loopback()
        || addr.is_unspecified()
        || addr.is_multicast()
        // Unique local (every organization's /48 lies here).
        || (first & 0xfe00) == 0xfc00
        // Link-local and the deprecated site-local.
        || (first & 0xffc0) == 0xfe80
        || (first & 0xffc0) == 0xfec0
        // NAT64, well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48).
        || (first == 0x64 && second == 0xff9b)
        // 6to4.
        || first == 0x2002
        // Teredo.
        || (first == 0x2001 && second == 0))
}

/// Why a forwarded packet was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The destination is not public and no allowed prefix covers it.
    Destination,
    /// The user holds as many flows as it may.
    TooManyFlows,
    /// The table holds as many flows as every user together may.
    TableFull,
}

/// Idle time after which a forwarded flow no longer counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowTimeouts {
    /// TCP flow.
    pub tcp: Duration,
    /// TCP flow after a FIN or RST.
    pub tcp_closing: Duration,
    /// UDP flow.
    pub udp: Duration,
    /// Anything else (ICMP).
    pub other: Duration,
}

impl Default for FlowTimeouts {
    fn default() -> Self {
        Self {
            tcp: Duration::from_secs(60 * 60),
            tcp_closing: Duration::from_secs(10),
            udp: Duration::from_secs(180),
            other: Duration::from_secs(30),
        }
    }
}

/// One forwarded flow, as the user sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    dst: IpAddr,
    protocol: u8,
    src_port: u16,
    dst_port: u16,
}

/// The flows each exit user holds, bounding what one user can make the
/// exit node's kernel track (its NAT table) whatever the platform. A flow
/// counts until it has been idle for its timeout; FIN and RST shorten it.
#[derive(Debug)]
pub struct ExitFlows {
    users: HashMap<DeviceId, HashMap<FlowKey, Instant>>,
    total: usize,
    max_total: usize,
    timeouts: FlowTimeouts,
}

impl ExitFlows {
    /// Every user together holds at most `max_total` flows.
    #[must_use]
    pub fn new(max_total: usize, timeouts: FlowTimeouts) -> Self {
        Self {
            users: HashMap::new(),
            total: 0,
            max_total,
            timeouts,
        }
    }

    /// Flows counted now.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.total
    }

    /// Whether no flow is counted.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.total == 0
    }

    /// Counts a packet `user` sends out; refused when it would open a flow
    /// beyond the user's `max` or the table's bound.
    ///
    /// # Errors
    ///
    /// [`Refusal::TooManyFlows`] or [`Refusal::TableFull`].
    pub fn admit(
        &mut self,
        user: DeviceId,
        header: &IpHeader,
        packet: &[u8],
        max: usize,
        now: Instant,
    ) -> Result<(), Refusal> {
        let (src_port, dst_port, closing) = match header.ports(packet) {
            Ports::Ports { src, dst } => {
                let closing = header.protocol == proto::TCP
                    && packet
                        .get(header.l4_offset + 13)
                        .is_some_and(|flags| flags & (TCP_FIN | TCP_RST) != 0);
                (src, dst, closing)
            }
            Ports::Icmp { id, .. } => (id, 0, false),
            Ports::None => (0, 0, false),
        };
        let key = FlowKey {
            dst: header.dst,
            protocol: header.protocol,
            src_port,
            dst_port,
        };
        let timeout = match header.protocol {
            _ if closing => self.timeouts.tcp_closing,
            proto::TCP => self.timeouts.tcp,
            proto::UDP => self.timeouts.udp,
            _ => self.timeouts.other,
        };
        let expires = now + timeout;
        let flows = self.users.entry(user).or_default();
        if let Some(entry) = flows.get_mut(&key) {
            *entry = expires;
            return Ok(());
        }
        if flows.len() >= max {
            let before = flows.len();
            flows.retain(|_, until| *until > now);
            self.total -= before - flows.len();
            if flows.len() >= max {
                return Err(Refusal::TooManyFlows);
            }
        }
        if self.total >= self.max_total {
            self.sweep(now);
            if self.total >= self.max_total {
                return Err(Refusal::TableFull);
            }
        }
        self.users.entry(user).or_default().insert(key, expires);
        self.total += 1;
        Ok(())
    }

    /// Forgets the flows of users that may no longer use the exit node.
    pub fn retain_users(&mut self, keep: impl Fn(DeviceId) -> bool) {
        self.users.retain(|&user, _| keep(user));
        self.total = self.users.values().map(HashMap::len).sum();
    }

    /// Drops expired flows.
    pub fn sweep(&mut self, now: Instant) {
        for flows in self.users.values_mut() {
            flows.retain(|_, until| *until > now);
        }
        self.users.retain(|_, flows| !flows.is_empty());
        self.total = self.users.values().map(HashMap::len).sum();
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use acequia_core::{LocalId, OrgId};

    use super::*;
    use crate::testing::packets::{ipv4, tcp, udp};

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn only_public_destinations_by_default() {
        let policy = DestinationPolicy::default();
        for public in [
            "1.1.1.1",
            "192.0.2.1",
            "198.51.100.2",
            "2606:4700::1111",
            "2001:db8::1",
            "198.17.255.255",
            "198.20.0.1",
            "2001:4860::8888",
        ] {
            assert!(policy.admits(ip(public)), "{public}");
        }
        for private in [
            "10.0.0.1",
            "172.16.5.5",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "224.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "0.1.2.3",
            "192.0.0.8",
            "240.0.0.1",
            "::1",
            "::",
            "fe80::1",
            "fec0::1",
            "fd7a::1",
            "fc00::1",
            "ff02::1",
            "::ffff:192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "64:ff9b::8.8.8.8",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::c0a8:101",
            "2002:c0a8:101::1",
            "2002:808:808::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
        ] {
            assert!(!policy.admits(ip(private)), "{private}");
        }
        // An operator may still allow them explicitly.
        let nat64 = DestinationPolicy::allowing(vec!["64:ff9b::/96".parse().unwrap()]);
        assert!(nat64.admits(ip("64:ff9b::8.8.8.8")));
        let lan = DestinationPolicy::allowing(vec!["192.168.1.0/24".parse().unwrap()]);
        assert!(lan.admits(ip("192.168.1.20")));
        assert!(!lan.admits(ip("192.168.2.20")));
        assert!(!lan.admits(ip("10.0.0.1")));
    }

    #[test]
    fn flows_are_capped_per_user_and_expire() {
        let user = DeviceId::new(OrgId::from([1; 32]), LocalId::from([1; 16]));
        let other = DeviceId::new(OrgId::from([1; 32]), LocalId::from([2; 16]));
        let mut flows = ExitFlows::new(3, FlowTimeouts::default());
        let now = Instant::now();
        let packet = |port: u16| {
            ipv4(
                Ipv4Addr::new(100, 64, 0, 2),
                Ipv4Addr::new(1, 1, 1, 1),
                proto::UDP,
                &udp(port, 53, b"q"),
            )
        };
        let admit = |flows: &mut ExitFlows, who, port, at| {
            let p = packet(port);
            flows.admit(who, &IpHeader::parse(&p).unwrap(), &p, 2, at)
        };
        assert_eq!(admit(&mut flows, user, 1, now), Ok(()));
        assert_eq!(admit(&mut flows, user, 1, now), Ok(()), "same flow");
        assert_eq!(admit(&mut flows, user, 2, now), Ok(()));
        assert_eq!(admit(&mut flows, user, 3, now), Err(Refusal::TooManyFlows));
        assert_eq!(admit(&mut flows, other, 1, now), Ok(()));
        assert_eq!(admit(&mut flows, other, 2, now), Err(Refusal::TableFull));
        let later = now + Duration::from_secs(181);
        assert_eq!(
            admit(&mut flows, user, 3, later),
            Ok(()),
            "idle flows expire"
        );
        // A FIN makes a TCP flow expire soon.
        let fin = ipv4(
            Ipv4Addr::new(100, 64, 0, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            proto::TCP,
            &tcp(4000, 443, 1, TCP_FIN, b""),
        );
        let mut flows = ExitFlows::new(10, FlowTimeouts::default());
        flows
            .admit(user, &IpHeader::parse(&fin).unwrap(), &fin, 1, now)
            .unwrap();
        flows.sweep(now + Duration::from_secs(11));
        assert!(flows.is_empty());
        flows
            .admit(user, &IpHeader::parse(&fin).unwrap(), &fin, 1, now)
            .unwrap();
        flows.retain_users(|id| id != user);
        assert_eq!(flows.len(), 0);
    }
}
