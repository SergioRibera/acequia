//! Packets built by hand for unit tests, with valid checksums.

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::packet::checksum::Checksum;
use crate::packet::ip::{IPV4_HEADER, IPV6_HEADER, IpHeader, proto};

/// IPv4 packet `src` → `dst` carrying `l4` as `protocol`, with a valid
/// header checksum, DF set and the transport checksum computed when the
/// protocol has one.
pub(crate) fn ipv4(src: Ipv4Addr, dst: Ipv4Addr, protocol: u8, l4: &[u8]) -> Vec<u8> {
    let total = u16::try_from(IPV4_HEADER + l4.len()).unwrap();
    let mut packet = vec![0u8; IPV4_HEADER];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    packet[6] = 0x40;
    packet[8] = 64;
    packet[9] = protocol;
    packet[12..16].copy_from_slice(&src.octets());
    packet[16..20].copy_from_slice(&dst.octets());
    let csum = Checksum::default().add_bytes(&packet).finish();
    packet[10..12].copy_from_slice(&csum.to_be_bytes());
    packet.extend_from_slice(l4);
    fill_l4_checksum(&mut packet);
    packet
}

/// IPv6 packet `src` → `dst` carrying `l4` as `protocol`.
pub(crate) fn ipv6(src: Ipv6Addr, dst: Ipv6Addr, protocol: u8, l4: &[u8]) -> Vec<u8> {
    let payload = u16::try_from(l4.len()).unwrap();
    let mut packet = vec![0u8; IPV6_HEADER];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&payload.to_be_bytes());
    packet[6] = protocol;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&src.octets());
    packet[24..40].copy_from_slice(&dst.octets());
    packet.extend_from_slice(l4);
    fill_l4_checksum(&mut packet);
    packet
}

/// TCP header (20 bytes, no options) plus payload; checksum left zero.
pub(crate) fn tcp(src: u16, dst: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut segment = vec![0u8; 20];
    segment[0..2].copy_from_slice(&src.to_be_bytes());
    segment[2..4].copy_from_slice(&dst.to_be_bytes());
    segment[4..8].copy_from_slice(&seq.to_be_bytes());
    segment[8..12].copy_from_slice(&7u32.to_be_bytes());
    segment[12] = 5 << 4;
    segment[13] = flags;
    segment[14..16].copy_from_slice(&512u16.to_be_bytes());
    segment.extend_from_slice(payload);
    segment
}

/// UDP header plus payload; checksum left zero.
pub(crate) fn udp(src: u16, dst: u16, payload: &[u8]) -> Vec<u8> {
    let len = u16::try_from(8 + payload.len()).unwrap();
    let mut datagram = vec![0u8; 8];
    datagram[0..2].copy_from_slice(&src.to_be_bytes());
    datagram[2..4].copy_from_slice(&dst.to_be_bytes());
    datagram[4..6].copy_from_slice(&len.to_be_bytes());
    datagram.extend_from_slice(payload);
    datagram
}

/// Computes the TCP / UDP / ICMP checksum of a packet in place.
pub(crate) fn fill_l4_checksum(packet: &mut [u8]) {
    let header = IpHeader::parse(packet).unwrap();
    let start = header.l4_offset;
    let len = header.total_len - start;
    let field = match header.protocol {
        proto::TCP => 16,
        proto::UDP => 6,
        proto::ICMP | proto::ICMPV6 => 2,
        _ => return,
    };
    if len < field + 2 {
        return;
    }
    packet[start + field..start + field + 2].fill(0);
    let mut sum = Checksum::default();
    if header.protocol != proto::ICMP {
        sum = sum.pseudo_header(
            header.src,
            header.dst,
            header.protocol,
            u32::try_from(len).unwrap(),
        );
    }
    let mut csum = sum.add_bytes(&packet[start..header.total_len]).finish();
    if header.protocol == proto::UDP && csum == 0 {
        csum = 0xffff;
    }
    packet[start + field..start + field + 2].copy_from_slice(&csum.to_be_bytes());
}

/// Whether every checksum of the packet verifies.
pub(crate) fn checksums_valid(packet: &[u8]) -> bool {
    let header = IpHeader::parse(packet).unwrap();
    if !header.is_v6()
        && Checksum::default()
            .add_bytes(&packet[..header.l4_offset])
            .fold()
            != 0xffff
    {
        return false;
    }
    let l4 = header.l4(packet);
    let sum = if header.protocol == proto::ICMP {
        Checksum::default()
    } else {
        Checksum::default().pseudo_header(
            header.src,
            header.dst,
            header.protocol,
            u32::try_from(l4.len()).unwrap(),
        )
    };
    sum.add_bytes(l4).fold() == 0xffff
}
