//! Pointing the operating system's resolver at the `acequia-dns` stub.
//!
//! The stub listens on an address of the tunnel interface reserved in the
//! alias table ([`STUB_ADDR`]). The system resolver must send it every name
//! under a mesh domain and every reverse name of the mesh
//! ([`MeshDomains::zones`]); with [`DnsRouting::default_route`] it also gets
//! every other name, so blocklists apply to all lookups.
//!
//! Linux backends, detected in this order ([`linux::detect`]):
//!
//! 1. **systemd-resolved** (`/etc/resolv.conf` points at `127.0.0.53`):
//!    per-link DNS server and routing domains over D-Bus
//!    ([`linux::ResolvedLink`]). Implemented.
//! 2. **`NetworkManager` without resolved**: `NetworkManager` owns
//!    `/etc/resolv.conf` and ignores unmanaged links; split DNS needs its
//!    dnsmasq plugin or a connection profile for the tunnel. Not
//!    implemented: [`DnsError::Unsupported`].
//! 3. **Plain `/etc/resolv.conf`**: no split DNS is possible; the stub would
//!    become the only nameserver and forward everything else to the
//!    previous servers, restoring the file on shutdown. Not implemented:
//!    [`DnsError::Unsupported`].

#[cfg(target_os = "linux")]
pub mod linux;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use acequia_dns::MeshDomains;

/// Address of the DNS stub on the tunnel interface: inside the alias range
/// (reserved in the alias table) so it needs no route of its own, and the
/// same on every node.
pub const STUB_ADDR: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

/// Why system DNS could not be configured.
#[derive(Debug, thiserror::Error)]
pub enum DnsError {
    /// The system's resolver setup has no implementation yet.
    #[error("system DNS managed by {backend} is not supported yet; {hint}")]
    Unsupported {
        /// What manages DNS.
        backend: &'static str,
        /// What to do meanwhile.
        hint: &'static str,
    },
    /// Talking to systemd-resolved failed.
    #[cfg(target_os = "linux")]
    #[error("systemd-resolved: {op} failed")]
    Resolved {
        /// The D-Bus call.
        op: &'static str,
        /// Cause.
        #[source]
        source: zbus::Error,
    },
    /// The interface index does not fit the D-Bus `int32` argument.
    #[error("interface index {0} out of range")]
    InterfaceIndex(u32),
}

/// What the system resolver must send to the stub.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsRouting {
    /// Where the stub listens.
    pub stub: SocketAddr,
    /// Zones routed to the stub (no trailing dot).
    pub zones: Vec<String>,
    /// Send every name to the stub, not only the mesh zones.
    pub default_route: bool,
}

impl DnsRouting {
    /// Routing for the stub at `stub` serving `domains`.
    #[must_use]
    pub fn new(stub: SocketAddr, domains: &MeshDomains, default_route: bool) -> Self {
        Self {
            stub,
            zones: domains.zones(),
            default_route,
        }
    }

    /// The stub on [`STUB_ADDR`], port 53.
    #[must_use]
    pub fn default_stub() -> SocketAddr {
        SocketAddr::new(IpAddr::V4(STUB_ADDR), 53)
    }
}
