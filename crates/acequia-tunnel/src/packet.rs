//! Packet handling: the per-peer packet batch of the engine and the data
//! plane, and how the inbound filter sees a packet's transport.
//!
//! IP header views, checksums and the GSO/GRO work at the TUN boundary come
//! from istmo ([`istmo_vpn::packet`], re-exported here).

mod batch;

use std::hash::{BuildHasher, Hash, Hasher};

use acequia_core::Transport;
pub use istmo_vpn::packet::{
    CoalesceConfig, Coalescer, Fragment, GsoError, GsoKind, IpHeader, Packets, ParseError, Ports,
    Segmented, VirtioNetHdr, checksum, gro, gso, ip,
};

pub use self::batch::{BatchFull, PeerBatch};

/// The transport of a parsed packet as the inbound filter sees it.
pub trait TransportOf {
    /// The packet's transport. Later fragments of TCP/UDP carry no port
    /// and count as port 0, which only rules covering every port admit.
    fn transport(&self, packet: &[u8]) -> Transport;
}

impl TransportOf for IpHeader {
    fn transport(&self, packet: &[u8]) -> Transport {
        let dst = match self.ports(packet) {
            Ports::Ports { dst, .. } => dst,
            Ports::Icmp { .. } | Ports::None => 0,
        };
        match self.protocol {
            ip::proto::TCP => Transport::Tcp(dst),
            ip::proto::UDP => Transport::Udp(dst),
            ip::proto::ICMP | ip::proto::ICMPV6 => Transport::Icmp,
            other => Transport::Other(other),
        }
    }
}

/// Names the connection an IP packet belongs to, the same for all of its
/// packets in one direction: addresses, protocol and ports. Whatever is not
/// a whole IP packet shares one name.
#[must_use]
pub fn flow_of(packet: &[u8]) -> u64 {
    let Ok(header) = IpHeader::parse(packet) else {
        return 0;
    };
    let mut hasher = foldhash::fast::FixedState::default().build_hasher();
    (header.src, header.dst, header.protocol).hash(&mut hasher);
    match header.ports(packet) {
        Ports::Ports { src, dst } => (src, dst).hash(&mut hasher),
        Ports::Icmp { .. } | Ports::None => {}
    }
    hasher.finish()
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::testing::packets::{ipv4, ipv6, tcp, udp};

    #[test]
    fn a_flow_is_one_connection() {
        let packet = |port, seq| {
            ipv4(
                Ipv4Addr::new(100, 64, 0, 1),
                Ipv4Addr::new(100, 64, 0, 2),
                ip::proto::TCP,
                &tcp(port, 22, seq, 0x10, b"data"),
            )
        };
        assert_eq!(flow_of(&packet(40000, 1)), flow_of(&packet(40000, 5)));
        assert_ne!(flow_of(&packet(40000, 1)), flow_of(&packet(40001, 1)));
        assert_eq!(flow_of(b""), flow_of(b"not a packet"));
    }

    #[test]
    fn transport_of_tcp_and_udp_behind_extension_headers() {
        let packet = ipv4(
            Ipv4Addr::new(100, 64, 0, 1),
            Ipv4Addr::new(100, 64, 0, 2),
            ip::proto::TCP,
            &tcp(40000, 22, 1, 0x02, b""),
        );
        let header = IpHeader::parse(&packet).unwrap();
        assert_eq!(header.transport(&packet), Transport::Tcp(22));

        let mut l4 = vec![ip::proto::UDP, 0, 0, 0, 0, 0, 0, 0];
        l4.extend_from_slice(&udp(1, 53, b"q"));
        let packet = ipv6(
            Ipv6Addr::LOCALHOST,
            Ipv6Addr::LOCALHOST,
            ip::proto::DEST_OPTS,
            &l4,
        );
        let header = IpHeader::parse(&packet).unwrap();
        assert_eq!(header.transport(&packet), Transport::Udp(53));
    }
}
