//! Pointing the operating system's resolver at the `acequia-dns` stub.
//!
//! The stub listens on an address of the tunnel interface reserved in the
//! alias table ([`STUB_ADDR`]). The system resolver must send it every name
//! under a mesh domain and every reverse name of the mesh
//! ([`MeshDomains::zones`]); with `default_route` it also gets every other
//! name, so blocklists apply to all lookups.
//!
//! istmo's [`SystemDns`](istmo_vpn::desktop::SystemDns) applies the routing
//! through whatever manages the host's resolver: systemd-resolved,
//! `NetworkManager`, openresolv, Debian resolvconf or a static
//! `/etc/resolv.conf` on Linux, resolver files and the dynamic store on
//! macOS, NRPT rules on Windows. The backend is detected unless the
//! configuration names one ([`DnsBackendChoice`]). Where it cannot route
//! single domains (resolvconf, a static resolv.conf), the stub becomes the
//! default resolver and forwards every other name to the servers that were
//! in effect before.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use acequia_dns::MeshDomains;
pub use istmo_vpn::desktop::{DnsBackend, DnsRouting, SplitFallback};
use serde::{Deserialize, Serialize};

/// Address of the DNS stub on the tunnel interface: inside the alias range
/// (reserved in the alias table) so it needs no route of its own, and the
/// same on every node.
pub const STUB_ADDR: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

/// The stub on [`STUB_ADDR`], port 53 (Windows' NRPT and resolv.conf take
/// no other port).
#[must_use]
pub const fn stub_socket() -> SocketAddr {
    SocketAddr::new(IpAddr::V4(STUB_ADDR), 53)
}

/// The routing that sends the mesh zones to the stub.
pub trait MeshRouting: Sized {
    /// Routing for the stub at `stub` serving `domains`; every name goes
    /// to it with `default_route`, and also on hosts that cannot route
    /// single domains.
    #[must_use]
    fn mesh(stub: SocketAddr, domains: &MeshDomains, default_route: bool) -> Self;
}

impl MeshRouting for DnsRouting {
    fn mesh(stub: SocketAddr, domains: &MeshDomains, default_route: bool) -> Self {
        Self::new(stub)
            .domains_from(domains.zones())
            .default_route(default_route)
            .split_fallback(SplitFallback::DefaultRoute)
    }
}

/// Which system resolver backend to use: detected, or the one named in
/// the configuration (`[dns] backend`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsBackendChoice {
    /// Detected at run time (the default).
    #[default]
    Auto,
    /// systemd-resolved over D-Bus (Linux).
    SystemdResolved,
    /// `NetworkManager` over D-Bus (Linux).
    NetworkManager,
    /// openresolv's `resolvconf` (Linux).
    Openresolv,
    /// Debian's `resolvconf` (Linux).
    DebianResolvconf,
    /// `/etc/resolv.conf` rewritten and restored (Linux).
    ResolvConf,
    /// Resolver files and the dynamic store (macOS).
    Macos,
    /// NRPT rules (Windows).
    Nrpt,
}

impl DnsBackendChoice {
    /// The backend named, `None` for detection.
    #[must_use]
    pub const fn backend(self) -> Option<DnsBackend> {
        match self {
            Self::Auto => None,
            Self::SystemdResolved => Some(DnsBackend::SystemdResolved),
            Self::NetworkManager => Some(DnsBackend::NetworkManager),
            Self::Openresolv => Some(DnsBackend::Openresolv),
            Self::DebianResolvconf => Some(DnsBackend::DebianResolvconf),
            Self::ResolvConf => Some(DnsBackend::ResolvConfFile),
            Self::Macos => Some(DnsBackend::MacSystemConfiguration),
            Self::Nrpt => Some(DnsBackend::WindowsNrpt),
        }
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::{OrgDomain, OrgId};

    use super::*;

    #[test]
    fn routes_every_mesh_zone_to_the_stub() {
        let domains = MeshDomains::new(
            OrgId::from([1; 32]),
            OrgDomain::try_from("acme.example").unwrap(),
        );
        let routing = DnsRouting::mesh(stub_socket(), &domains, false);
        assert_eq!(routing.resolver(), stub_socket());
        assert!(!routing.is_default_route());
        assert_eq!(routing.domains().len(), domains.zones().len());
        assert!(routing.domains().iter().any(|d| d == "acme.example"));
        assert!(routing.domains().iter().any(|d| d == "64.100.in-addr.arpa"));
        assert!(DnsRouting::mesh(stub_socket(), &domains, true).is_default_route());
    }
}
