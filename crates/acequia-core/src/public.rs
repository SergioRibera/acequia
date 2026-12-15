//! Which underlay addresses are public: what nodes and coordinators let a
//! download connect to, and what an exit node forwards its users to.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Public unicast addresses, decided by allow-list for IPv6.
///
/// IPv4: anything but `0.0.0.0/8`, loopback, private (RFC 1918),
/// link-local (cloud metadata included), shared `100.64.0.0/10` (carrier
/// NAT and the mesh's aliases), IETF protocol assignments `192.0.0.0/24`,
/// documentation, benchmarking `198.18.0.0/15`, multicast, broadcast and
/// reserved `240.0.0.0/4`.
///
/// IPv6: only global unicast `2000::/3` (so never loopback, unspecified,
/// IPv4-compatible, discard, NAT64, unique local (the mesh), link-local,
/// site-local or multicast), minus Teredo `2001::/32` and 6to4
/// `2002::/16` (they tunnel to IPv4 destinations this check never sees)
/// and documentation `2001:db8::/32` and `3fff::/20`. IPv4-mapped
/// addresses are checked as IPv4.
pub trait PublicUnicast {
    /// Whether the address is public unicast.
    fn is_public_unicast(&self) -> bool;
}

impl PublicUnicast for IpAddr {
    fn is_public_unicast(&self) -> bool {
        match self {
            Self::V4(ip) => ip.is_public_unicast(),
            Self::V6(ip) => ip.is_public_unicast(),
        }
    }
}

impl PublicUnicast for Ipv4Addr {
    fn is_public_unicast(&self) -> bool {
        let [a, b, c, _] = self.octets();
        !(a == 0
            || self.is_loopback()
            || self.is_private()
            || self.is_link_local()
            || self.is_multicast()
            || self.is_broadcast()
            || self.is_documentation()
            // Shared address space (100.64.0.0/10): CGNAT and the mesh aliases.
            || (a == 100 && (b & 0xc0) == 64)
            // IETF protocol assignments (192.0.0.0/24).
            || (a == 192 && b == 0 && c == 0)
            // Benchmarking (198.18.0.0/15).
            || (a == 198 && (b & 0xfe) == 18)
            // Reserved (240.0.0.0/4).
            || a >= 240)
    }
}

impl PublicUnicast for Ipv6Addr {
    fn is_public_unicast(&self) -> bool {
        if let Some(mapped) = self.to_ipv4_mapped() {
            return mapped.is_public_unicast();
        }
        let [first, second, ..] = self.segments();
        (first & 0xe000) == 0x2000
            && !(first == 0x2001 && second == 0)
            && !(first == 0x2001 && second == 0x0db8)
            && first != 0x2002
            && !(first == 0x3fff && (second & 0xf000) == 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_global_unicast_is_public() {
        for refused in [
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.8",
            "192.0.2.1",
            "198.51.100.2",
            "203.0.113.9",
            "198.18.0.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::8.8.8.8",
            "100::1",
            "fe80::1",
            "fec0::1",
            "fd12:3456::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "64:ff9b::808:808",
            "64:ff9b:1::1",
            "2001:0:4136:e378::1",
            "2001:db8::1",
            "2002:808:808::1",
            "3fff::1",
            "4000::1",
            "8000::1",
        ] {
            let ip: IpAddr = refused.parse().unwrap();
            assert!(!ip.is_public_unicast(), "{ip} is public");
        }
        for public in [
            "1.1.1.1",
            "100.128.0.1",
            "198.17.255.255",
            "198.20.0.1",
            "2606:4700::1111",
            "2a00:1450::1",
            "2001:4860::8888",
            "3ffe::1",
            "::ffff:1.1.1.1",
        ] {
            let ip: IpAddr = public.parse().unwrap();
            assert!(ip.is_public_unicast(), "{ip} is not public");
        }
    }
}
