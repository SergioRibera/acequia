//! What the tunnel interface carries, derived from the netmap.
//!
//! [`NodeLink::for_node`] builds istmo's [`LinkConfig`]: the node's own
//! IPv6 (`/128`) and IPv4 alias (`/32`), the DNS stub address, a route for
//! the `/48` of every organization in the netmap and one for the alias
//! range `100.64.0.0/10`, plus the default routes of both families while
//! the node's internet traffic goes through an exit node (istmo installs
//! each as two `/1` halves). istmo's [`LinkSetup`](istmo_vpn::desktop::LinkSetup)
//! applies it on Linux, macOS and Windows and removes exactly what it added.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

use acequia_core::{AliasTable, Netmap, OrgPrefix};
pub use istmo_vpn::desktop::{DEFAULT_MTU, IpPrefix, LinkConfig};

/// The alias range every IPv4 alias lives in.
pub const ALIAS_RANGE: (Ipv4Addr, u8) = (Ipv4Addr::new(100, 64, 0, 0), 10);

/// The interface configuration of a node.
pub trait NodeLink: Sized {
    /// Configuration for the node of `netmap`, with `aliases` synced to it
    /// and the DNS stub listening on `stub` (an address reserved in
    /// `aliases`, or `None` when the stub listens elsewhere);
    /// `full_tunnel` adds the default routes.
    #[must_use]
    fn for_node(
        netmap: &Netmap,
        aliases: &AliasTable,
        stub: Option<IpAddr>,
        full_tunnel: bool,
    ) -> Self;
}

impl NodeLink for LinkConfig {
    fn for_node(
        netmap: &Netmap,
        aliases: &AliasTable,
        stub: Option<IpAddr>,
        full_tunnel: bool,
    ) -> Self {
        let own_v4 = aliases.get(netmap.node);
        let addresses = std::iter::once(IpAddr::V6(OrgPrefix::device_address(netmap.node)))
            .chain(own_v4.map(IpAddr::V4))
            .chain(stub)
            .map(IpPrefix::host);
        let orgs: BTreeSet<_> = std::iter::once(netmap.node.org())
            .chain(netmap.peers.keys().map(acequia_core::Id::org))
            .collect();
        let prefixes = orgs
            .into_iter()
            .map(|org| IpPrefix::new(IpAddr::V6(OrgPrefix::from(org).network()), OrgPrefix::LEN));
        let alias_range = own_v4
            .is_some()
            .then(|| IpPrefix::new(IpAddr::V4(ALIAS_RANGE.0), ALIAS_RANGE.1));
        let defaults = [
            IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            IpPrefix::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0),
        ]
        .into_iter()
        .filter(|_| full_tunnel);
        let config = addresses.fold(Self::default(), Self::address);
        prefixes
            .chain(alias_range)
            .chain(defaults)
            // The lengths are within their family's bits by construction.
            .filter_map(Result::ok)
            .fold(config, Self::route)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Instant;

    use acequia_core::{DeviceId, LocalId, OrgId};

    use super::*;
    use acequia_tunnel::testing::NetmapFixture;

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

        let config = LinkConfig::for_node(&netmap, &aliases, Some(IpAddr::V4(dns)), false);
        assert_eq!(
            config.addresses(),
            [
                IpPrefix::host(IpAddr::V6(OrgPrefix::device_address(node))),
                IpPrefix::host(IpAddr::V4(aliases.get(node).unwrap())),
                IpPrefix::host(IpAddr::V4(dns)),
            ]
        );
        assert_eq!(config.routes().len(), 3);
        assert!(config.routes().contains(
            &IpPrefix::new(IpAddr::V6(OrgPrefix::from(foreign.org()).network()), 48).unwrap()
        ));
        assert!(config.routes().contains(&"100.64.0.0/10".parse().unwrap()));
        let full = LinkConfig::for_node(&netmap, &aliases, Some(IpAddr::V4(dns)), true);
        assert_eq!(full.routes().len(), 5);
        assert!(full.routes().contains(&"0.0.0.0/0".parse().unwrap()));
        assert!(full.routes().contains(&"::/0".parse().unwrap()));
    }
}
