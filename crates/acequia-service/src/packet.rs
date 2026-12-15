//! Packet handling: the per-peer packet batch of the engine and the data
//! plane, and how the inbound filter sees a packet's transport.
//!
//! IP header views, checksums and the GSO/GRO work at the TUN boundary come
//! from istmo ([`istmo_vpn::desktop::packet`], re-exported here).

mod batch;

use acequia_core::Transport;
pub use istmo_vpn::desktop::packet::{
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

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;
    use crate::test_support::packets::{ipv4, ipv6, tcp, udp};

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
