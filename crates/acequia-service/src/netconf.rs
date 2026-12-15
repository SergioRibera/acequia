//! Link, addresses and routes of the tunnel interface.
//!
//! [`LinkConfig::for_node`] derives what the interface needs from the
//! netmap: the node's own IPv6 (`/128`) and IPv4 alias (`/32`), the DNS stub
//! address, a route for the `/48` of every organization in the netmap and
//! one for the alias range `100.64.0.0/10`. The OS layer applies it and
//! removes exactly what it added on shutdown ([`linux::LinkSetup`]).

#[cfg(target_os = "linux")]
pub mod linux;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use acequia_core::{AliasTable, Netmap, OrgPrefix};

/// Default tunnel MTU: a 1500-byte underlay minus zudp's outer IPv6/UDP and
/// encryption overhead, leaving room for the IPv6 minimum of 1280.
pub const DEFAULT_MTU: u32 = 1280;

/// The alias range every IPv4 alias lives in.
pub const ALIAS_RANGE: (Ipv4Addr, u8) = (Ipv4Addr::new(100, 64, 0, 0), 10);

/// One route into the tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Route {
    /// Network address.
    pub network: IpAddr,
    /// Prefix length.
    pub prefix: u8,
}

/// What the tunnel interface must look like.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkConfig {
    /// Interface MTU.
    pub mtu: u32,
    /// Addresses assigned to the interface, each as a host address
    /// (`/128` or `/32`).
    pub addresses: Vec<IpAddr>,
    /// Routes through the interface.
    pub routes: Vec<Route>,
}

impl LinkConfig {
    /// Configuration for the node of `netmap`, with `aliases` synced to it
    /// and the DNS stub listening on `dns` (an address reserved in
    /// `aliases`, or `None` when the stub listens elsewhere).
    #[must_use]
    pub fn for_node(netmap: &Netmap, aliases: &AliasTable, dns: Option<IpAddr>, mtu: u32) -> Self {
        let mut addresses = vec![IpAddr::V6(OrgPrefix::device_address(netmap.node))];
        let own_v4 = aliases.get(netmap.node);
        if let Some(v4) = own_v4 {
            addresses.push(IpAddr::V4(v4));
        }
        addresses.extend(dns);

        let orgs: BTreeSet<_> = std::iter::once(netmap.node.org())
            .chain(netmap.peers.keys().map(acequia_core::Id::org))
            .collect();
        let mut routes: Vec<Route> = orgs
            .into_iter()
            .map(|org| Route {
                network: IpAddr::V6(OrgPrefix::from(org).network()),
                prefix: OrgPrefix::LEN,
            })
            .collect();
        if own_v4.is_some() {
            routes.push(Route {
                network: IpAddr::V4(ALIAS_RANGE.0),
                prefix: ALIAS_RANGE.1,
            });
        }
        Self {
            mtu,
            addresses,
            routes,
        }
    }
}

/// Host prefix length of an address.
#[must_use]
pub const fn host_prefix(addr: IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use acequia_core::{DeviceId, LocalId, OrgId};

    use super::*;
    use crate::test_support::NetmapFixture;

    #[test]
    fn derives_addresses_and_routes_from_the_netmap() {
        let fx = NetmapFixture::default();
        let node = fx.device(0);
        let mut netmap = fx.netmap(node, &[1, 2]);
        // A peer of another organization adds that organization's /48.
        let foreign = DeviceId::new(OrgId::from([4; 32]), LocalId::from([4; 16]));
        netmap
            .peers
            .insert(foreign, fx.peer(3, None, BTreeSet::new()));
        let mut aliases = AliasTable::default();
        let dns = Ipv4Addr::new(100, 100, 100, 100);
        aliases.reserve(dns).unwrap();
        aliases.sync_netmap(&netmap, Instant::now());

        let config = LinkConfig::for_node(&netmap, &aliases, Some(IpAddr::V4(dns)), DEFAULT_MTU);
        assert_eq!(
            config.addresses,
            vec![
                IpAddr::V6(OrgPrefix::device_address(node)),
                IpAddr::V4(aliases.get(node).unwrap()),
                IpAddr::V4(dns),
            ]
        );
        assert_eq!(config.routes.len(), 3);
        assert!(config.routes.contains(&Route {
            network: IpAddr::V6(OrgPrefix::from(foreign.org()).network()),
            prefix: 48,
        }));
        assert!(config.routes.contains(&Route {
            network: IpAddr::V4(Ipv4Addr::new(100, 64, 0, 0)),
            prefix: 10,
        }));
    }
}
