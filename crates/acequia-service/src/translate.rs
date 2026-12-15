//! Addressing at the tunnel boundary: which peer an outbound packet goes to,
//! and what an inbound packet looks like once it reaches the node.
//!
//! - **IPv6** carries identities: a device's address is derived from its
//!   `DeviceId`, the same on every node. Outbound packets must come from the
//!   node's own address; inbound packets must come from the derived address
//!   of the peer whose session delivered them and go to the node's own. No
//!   rewriting.
//! - **IPv4** addresses are per-node aliases ([`AliasTable`]): the same
//!   device has different IPv4 addresses on different nodes, so IPv4
//!   addresses on the wire mean nothing to the receiver. Packets travel as
//!   IPv4 unchanged; the **receiver** rewrites the source to its own alias
//!   of the sending peer (known from the authenticated session, never from
//!   the packet) and the destination to its own IPv4, updating the IP and
//!   transport checksums incrementally and the addresses quoted inside ICMP
//!   errors. The sender only looks up which peer an alias belongs to.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use acequia_core::{AliasTable, DeviceId, Netmap, OrgPrefix};

use crate::packet::checksum::{Adjustment, Checksum};
use crate::packet::ip::{Fragment, IPV4_HEADER, IpHeader, proto};

/// Why a packet does not cross the tunnel boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Rejected {
    /// Not a parseable IP packet.
    #[error("malformed packet")]
    Malformed,
    /// Outbound packet whose source is not the node's address.
    #[error("source is not the node")]
    NotFromNode,
    /// Outbound packet to an address no peer has.
    #[error("no peer has the destination address")]
    NoRoute,
    /// Inbound packet from a device outside the netmap.
    #[error("sender is not a peer")]
    UnknownPeer,
    /// Inbound IPv6 packet whose source is not the sender's address.
    #[error("source does not match the sending peer")]
    Spoofed,
    /// Inbound packet not addressed to the node.
    #[error("destination is not the node")]
    NotForNode,
    /// Inbound IPv4 packet from a peer without an alias (range exhausted).
    #[error("sending peer has no IPv4 alias")]
    NoAlias,
}

/// The node's addresses and its peers', from one netmap and alias table.
#[derive(Debug, Clone)]
pub struct Addressing {
    own_v6: Ipv6Addr,
    own_v4: Option<Ipv4Addr>,
    by_v6: HashMap<Ipv6Addr, DeviceId>,
    by_v4: HashMap<Ipv4Addr, DeviceId>,
    v4_of: HashMap<DeviceId, Ipv4Addr>,
}

impl Addressing {
    /// Addressing for `netmap` with the aliases of `aliases`, which must
    /// have been synced with it ([`AliasTable::sync_netmap`]). The node's
    /// own IPv4 is its own alias.
    #[must_use]
    pub fn new(netmap: &Netmap, aliases: &AliasTable) -> Self {
        let mut by_v6 = HashMap::with_capacity(netmap.peers.len());
        let mut by_v4 = HashMap::with_capacity(netmap.peers.len());
        let mut v4_of = HashMap::with_capacity(netmap.peers.len());
        for &peer in netmap.peers.keys() {
            by_v6.insert(OrgPrefix::device_address(peer), peer);
            if let Some(alias) = aliases.get(peer) {
                by_v4.insert(alias, peer);
                v4_of.insert(peer, alias);
            }
        }
        Self {
            own_v6: OrgPrefix::device_address(netmap.node),
            own_v4: aliases.get(netmap.node),
            by_v6,
            by_v4,
            v4_of,
        }
    }

    /// The node's IPv6 address.
    #[must_use]
    pub const fn own_v6(&self) -> Ipv6Addr {
        self.own_v6
    }

    /// The node's IPv4 address, unless the alias range is exhausted.
    #[must_use]
    pub const fn own_v4(&self) -> Option<Ipv4Addr> {
        self.own_v4
    }

    /// Peer an outbound packet with `header` goes to.
    ///
    /// # Errors
    ///
    /// [`Rejected::NotFromNode`] or [`Rejected::NoRoute`].
    pub fn route(&self, header: &IpHeader) -> Result<DeviceId, Rejected> {
        match (header.src, header.dst) {
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                if src != self.own_v6 {
                    return Err(Rejected::NotFromNode);
                }
                self.by_v6.get(&dst).copied().ok_or(Rejected::NoRoute)
            }
            (IpAddr::V4(src), IpAddr::V4(dst)) => {
                if Some(src) != self.own_v4 {
                    return Err(Rejected::NotFromNode);
                }
                self.by_v4.get(&dst).copied().ok_or(Rejected::NoRoute)
            }
            (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => {
                Err(Rejected::Malformed)
            }
        }
    }

    /// Checks an inbound packet from `peer` and, for IPv4, rewrites its
    /// addresses into the node's alias space in place. Returns the header
    /// as the node sees it.
    ///
    /// # Errors
    ///
    /// [`Rejected`] when the packet must be dropped.
    pub fn inbound(&self, peer: DeviceId, packet: &mut [u8]) -> Result<IpHeader, Rejected> {
        let header = IpHeader::parse(packet).map_err(|_| Rejected::Malformed)?;
        match (header.src, header.dst) {
            (IpAddr::V6(src), IpAddr::V6(dst)) => {
                if !self.by_v6.contains_key(&src) {
                    return Err(Rejected::UnknownPeer);
                }
                if src != OrgPrefix::device_address(peer) {
                    return Err(Rejected::Spoofed);
                }
                if dst != self.own_v6 {
                    return Err(Rejected::NotForNode);
                }
                Ok(header)
            }
            (IpAddr::V4(_), IpAddr::V4(dst)) => {
                if !AliasTable::in_range(dst) {
                    return Err(Rejected::NotForNode);
                }
                let own = self.own_v4.ok_or(Rejected::NotForNode)?;
                let alias = *self.v4_of.get(&peer).ok_or(Rejected::NoAlias)?;
                rewrite_v4(packet, &header, alias, own);
                Ok(IpHeader {
                    src: IpAddr::V4(alias),
                    dst: IpAddr::V4(own),
                    ..header
                })
            }
            (IpAddr::V4(_), IpAddr::V6(_)) | (IpAddr::V6(_), IpAddr::V4(_)) => {
                Err(Rejected::Malformed)
            }
        }
    }
}

/// Rewrites source and destination of an IPv4 packet and every checksum
/// covering them. ICMP errors also get the quoted packet's addresses swapped
/// back into the node's space (the quoted packet is one the node sent, as
/// the peer saw it).
fn rewrite_v4(packet: &mut [u8], header: &IpHeader, src: Ipv4Addr, dst: Ipv4Addr) {
    let mut new = [0u8; 8];
    new[..4].copy_from_slice(&src.octets());
    new[4..].copy_from_slice(&dst.octets());
    let adjust = Adjustment::default().replace(&packet[12..20], &new);
    packet[12..20].copy_from_slice(&new);
    patch(packet, 10, |c| adjust.apply(c));

    if header.fragment == Fragment::Later {
        return;
    }
    let l4 = header.l4_offset;
    let end = header.total_len;
    match header.protocol {
        proto::TCP if end >= l4 + 18 => patch(packet, l4 + 16, |c| adjust.apply(c)),
        proto::UDP if end >= l4 + 8 => patch(packet, l4 + 6, |c| adjust.apply_udp(c)),
        proto::ICMP => rewrite_icmp_error(&mut packet[l4..end], dst, src),
        _ => {}
    }
}

/// `ICMPv4` types that quote the offending packet.
const ICMP_UNREACHABLE: u8 = 3;
const ICMP_TIME_EXCEEDED: u8 = 11;
const ICMP_PARAMETER_PROBLEM: u8 = 12;

/// The quoted packet was sent by the node to the peer: its source becomes
/// the node's address (`own`) and its destination the peer's alias.
fn rewrite_icmp_error(icmp: &mut [u8], own: Ipv4Addr, peer_alias: Ipv4Addr) {
    if !matches!(
        icmp.first(),
        Some(&(ICMP_UNREACHABLE | ICMP_TIME_EXCEEDED | ICMP_PARAMETER_PROBLEM))
    ) || icmp.len() < 8 + IPV4_HEADER
    {
        return;
    }
    let quoted = &mut icmp[8..];
    let ihl = usize::from(quoted[0] & 0x0f) * 4;
    if quoted[0] >> 4 != 4 || ihl < IPV4_HEADER || quoted.len() < ihl {
        return;
    }
    let mut new = [0u8; 8];
    new[..4].copy_from_slice(&own.octets());
    new[4..].copy_from_slice(&peer_alias.octets());
    let adjust = Adjustment::default().replace(&quoted[12..20], &new);
    quoted[12..20].copy_from_slice(&new);
    patch(quoted, 10, |c| adjust.apply(c));
    let first_fragment = u16::from_be_bytes([quoted[6], quoted[7]]).trailing_zeros() >= 13;
    if first_fragment {
        match quoted[9] {
            proto::TCP if quoted.len() >= ihl + 18 => patch(quoted, ihl + 16, |c| adjust.apply(c)),
            proto::UDP if quoted.len() >= ihl + 8 => {
                patch(quoted, ihl + 6, |c| adjust.apply_udp(c));
            }
            _ => {}
        }
    }
    // The ICMP checksum covers the quoted bytes: recompute it (errors are
    // small and rare).
    icmp[2..4].fill(0);
    let csum = Checksum::default().add_bytes(icmp).finish();
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
}

/// Replaces the big-endian checksum at `at` with `update(old)`.
fn patch(bytes: &mut [u8], at: usize, update: impl FnOnce(u16) -> u16) {
    if let Some(field) = bytes.get_mut(at..at + 2) {
        let old = u16::from_be_bytes([field[0], field[1]]);
        field.copy_from_slice(&update(old).to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use acequia_core::{LocalId, OrgId};

    use super::*;
    use crate::test_support::NetmapFixture;
    use crate::test_support::packets::{checksums_valid, ipv4, ipv6, tcp, udp};

    struct World {
        fx: NetmapFixture,
        node: DeviceId,
        peer: DeviceId,
        addressing: Addressing,
        aliases: AliasTable,
    }

    fn world() -> World {
        let fx = NetmapFixture::default();
        let node = fx.device(0);
        let peer = fx.device(1);
        let netmap = fx.netmap(node, &[1, 2]);
        let mut aliases = AliasTable::default();
        aliases.sync_netmap(&netmap, Instant::now());
        World {
            addressing: Addressing::new(&netmap, &aliases),
            fx,
            node,
            peer,
            aliases,
        }
    }

    #[test]
    fn routes_outbound_by_destination() {
        let w = world();
        let own4 = w.aliases.get(w.node).unwrap();
        let peer4 = w.aliases.get(w.peer).unwrap();
        let packet = ipv4(own4, peer4, proto::UDP, &udp(1, 2, b"x"));
        let header = IpHeader::parse(&packet).unwrap();
        assert_eq!(w.addressing.route(&header), Ok(w.peer));

        let own6 = OrgPrefix::device_address(w.node);
        let peer6 = OrgPrefix::device_address(w.peer);
        let packet = ipv6(own6, peer6, proto::UDP, &udp(1, 2, b"x"));
        assert_eq!(
            w.addressing.route(&IpHeader::parse(&packet).unwrap()),
            Ok(w.peer)
        );

        let stranger = OrgPrefix::device_address(w.fx.device(9));
        let packet = ipv6(own6, stranger, proto::UDP, &udp(1, 2, b"x"));
        assert_eq!(
            w.addressing.route(&IpHeader::parse(&packet).unwrap()),
            Err(Rejected::NoRoute)
        );
        let packet = ipv6(peer6, peer6, proto::UDP, &udp(1, 2, b"x"));
        assert_eq!(
            w.addressing.route(&IpHeader::parse(&packet).unwrap()),
            Err(Rejected::NotFromNode)
        );
    }

    #[test]
    fn rewrites_ipv4_into_the_node_alias_space() {
        let w = world();
        // As the peer sent it: its own alias space, unrelated addresses.
        let sender_src = Ipv4Addr::new(100, 99, 1, 1);
        let sender_dst = Ipv4Addr::new(100, 70, 2, 2);
        for l4 in [
            (proto::TCP, tcp(40000, 22, 9, 0x18, b"payload")),
            (proto::UDP, udp(5353, 53, b"query")),
        ] {
            let mut packet = ipv4(sender_src, sender_dst, l4.0, &l4.1);
            let header = w.addressing.inbound(w.peer, &mut packet).unwrap();
            assert_eq!(header.src, IpAddr::V4(w.aliases.get(w.peer).unwrap()));
            assert_eq!(header.dst, IpAddr::V4(w.aliases.get(w.node).unwrap()));
            assert_eq!(IpHeader::parse(&packet).unwrap().src, header.src);
            assert!(checksums_valid(&packet), "protocol {}", l4.0);
        }

        let mut no_checksum = ipv4(sender_src, sender_dst, proto::UDP, &udp(1, 2, b"z"));
        no_checksum[26..28].fill(0);
        w.addressing.inbound(w.peer, &mut no_checksum).unwrap();
        assert_eq!(&no_checksum[26..28], &[0, 0]);

        let mut public = ipv4(
            sender_src,
            Ipv4Addr::new(8, 8, 8, 8),
            proto::UDP,
            &udp(1, 2, b""),
        );
        assert_eq!(
            w.addressing.inbound(w.peer, &mut public),
            Err(Rejected::NotForNode)
        );
    }

    #[test]
    fn rewrites_addresses_quoted_in_icmp_errors() {
        let w = world();
        let own4 = w.aliases.get(w.node).unwrap();
        let peer4 = w.aliases.get(w.peer).unwrap();
        // The peer's view: we are 100.70.2.2 and it is 100.99.1.1.
        let (their_self, their_us) = (Ipv4Addr::new(100, 99, 1, 1), Ipv4Addr::new(100, 70, 2, 2));
        let quoted = ipv4(their_us, their_self, proto::UDP, &udp(40000, 9, b"data"));
        let mut icmp = vec![3, 3, 0, 0, 0, 0, 0, 0];
        icmp.extend_from_slice(&quoted);
        let mut packet = ipv4(their_self, their_us, proto::ICMP, &icmp);
        w.addressing.inbound(w.peer, &mut packet).unwrap();
        assert!(checksums_valid(&packet));
        let inner = &packet[28..];
        assert!(checksums_valid(inner));
        let inner = IpHeader::parse(inner).unwrap();
        assert_eq!(inner.src, IpAddr::V4(own4));
        assert_eq!(inner.dst, IpAddr::V4(peer4));
    }

    #[test]
    fn checks_ipv6_identity() {
        let w = world();
        let own6 = OrgPrefix::device_address(w.node);
        let peer6 = OrgPrefix::device_address(w.peer);
        let other6 = OrgPrefix::device_address(w.fx.device(2));
        let mut ok = ipv6(peer6, own6, proto::UDP, &udp(1, 2, b""));
        let before = ok.clone();
        assert!(w.addressing.inbound(w.peer, &mut ok).is_ok());
        assert_eq!(ok, before);

        let mut spoofed = ipv6(other6, own6, proto::UDP, &udp(1, 2, b""));
        assert_eq!(
            w.addressing.inbound(w.peer, &mut spoofed),
            Err(Rejected::Spoofed)
        );
        let stranger = DeviceId::new(OrgId::from([5; 32]), LocalId::from([5; 16]));
        let mut unknown = ipv6(
            OrgPrefix::device_address(stranger),
            own6,
            proto::UDP,
            &[0; 8],
        );
        assert_eq!(
            w.addressing.inbound(stranger, &mut unknown),
            Err(Rejected::UnknownPeer)
        );
        let mut elsewhere = ipv6(peer6, other6, proto::UDP, &udp(1, 2, b""));
        assert_eq!(
            w.addressing.inbound(w.peer, &mut elsewhere),
            Err(Rejected::NotForNode)
        );
    }
}
