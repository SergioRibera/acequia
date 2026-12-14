//! Overlay addressing. Addresses are derived from identifiers, never stored:
//! the organization prefix is an RFC 4193 ULA `/48` whose global id hashes the
//! [`OrgId`], and a device's IPv6 is that prefix plus an 80-bit hash of its
//! [`DeviceId`]. IPv4 is a per-node alias assigned by the client service.

use std::fmt;
use std::net::Ipv6Addr;

use crate::{DeviceId, OrgId};

const PREFIX_CONTEXT: &str = "acequia 2026-12-13 organization ula prefix";
const INTERFACE_CONTEXT: &str = "acequia 2026-12-13 device interface id";

/// Organization ULA prefix: `fd` + 40-bit global id, then a zero subnet id.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OrgPrefix([u8; 6]);

impl OrgPrefix {
    /// Prefix length in bits.
    pub const LEN: u8 = 48;

    /// IPv6 address of `device`. Devices of other organizations keep the
    /// address of their own organization's prefix.
    #[must_use]
    pub fn device_address(device: DeviceId) -> Ipv6Addr {
        let prefix = Self::from(device.org());
        let mut hasher = blake3::Hasher::new_derive_key(INTERFACE_CONTEXT);
        hasher.update(device.org().as_bytes());
        hasher.update(device.local().as_bytes());
        let hash = hasher.finalize();

        // Bits 48..128 (subnet id and interface id) are the 80-bit device hash.
        let mut octets = [0u8; 16];
        octets[..6].copy_from_slice(&prefix.0);
        octets[6..].copy_from_slice(&hash.as_bytes()[..10]);
        Ipv6Addr::from(octets)
    }

    /// The prefix as an address with all host bits zero.
    #[must_use]
    pub fn network(&self) -> Ipv6Addr {
        let mut octets = [0u8; 16];
        octets[..6].copy_from_slice(&self.0);
        Ipv6Addr::from(octets)
    }

    /// Whether `addr` lies inside this prefix.
    #[must_use]
    pub fn contains(&self, addr: Ipv6Addr) -> bool {
        addr.octets()[..6] == self.0
    }
}

impl From<OrgId> for OrgPrefix {
    fn from(org: OrgId) -> Self {
        let hash = blake3::derive_key(PREFIX_CONTEXT, org.as_bytes());
        let mut prefix = [0u8; 6];
        prefix[0] = 0xfd;
        prefix[1..].copy_from_slice(&hash[..5]);
        Self(prefix)
    }
}

impl fmt::Display for OrgPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), Self::LEN)
    }
}

impl fmt::Debug for OrgPrefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "OrgPrefix({self})")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::LocalId;

    #[test]
    fn prefix_is_ula() {
        let prefix = OrgPrefix::from(OrgId::from([3; 32]));
        assert_eq!(prefix.network().octets()[0], 0xfd);
        assert!(prefix.to_string().ends_with("::/48"));
    }

    #[test]
    fn device_address_is_stable_and_inside_its_prefix() {
        let org = OrgId::from([3; 32]);
        let device = DeviceId::new(org, LocalId::from([9; 16]));
        let addr = OrgPrefix::device_address(device);
        assert_eq!(addr, OrgPrefix::device_address(device));
        assert!(OrgPrefix::from(org).contains(addr));

        let other = DeviceId::new(org, LocalId::from([10; 16]));
        assert_ne!(addr, OrgPrefix::device_address(other));
    }
}
