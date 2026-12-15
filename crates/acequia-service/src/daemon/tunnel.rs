//! The tunnel as the daemon runs it: TUN device, link configuration, packet
//! pumps, DNS stub and system DNS, brought up together from a netmap and
//! taken down in reverse order.
//!
//! Linux only for now ([`linux`]); elsewhere [`Tunnel::open`] fails with
//! [`TunnelError::Unsupported`]. The platform pieces stay behind the seams
//! of the crate (`TunIo`, `LinkConfig`, `DnsRouting`, `PacketIo`), so moving
//! them into an istmo desktop VPN plugin only changes [`linux`].

#[cfg(target_os = "linux")]
mod linux;

use std::sync::Arc;

use acequia_core::{AliasTable, Netmap};
use acequia_dns::{MeshDomains, Resolver};
use tokio::sync::mpsc;

#[cfg(target_os = "linux")]
pub(crate) use self::linux::Tunnel;
#[cfg(not(target_os = "linux"))]
pub(crate) use self::unsupported::Tunnel;
use crate::config::TunnelSettings;

/// Why the tunnel could not come up.
#[derive(Debug, thiserror::Error)]
pub(crate) enum TunnelError {
    /// This OS has no tunnel implementation yet.
    #[cfg_attr(target_os = "linux", expect(dead_code, reason = "other OSes only"))]
    #[error("the tunnel is not implemented on this OS yet")]
    Unsupported,
    /// Creating the TUN device failed.
    #[cfg(target_os = "linux")]
    #[error("cannot create the TUN device")]
    Tun(#[source] crate::tun::linux::TunError),
    /// Configuring the interface failed.
    #[cfg(target_os = "linux")]
    #[error("cannot configure the tunnel interface")]
    Link(#[source] crate::netconf::linux::NetconfError),
    /// The DNS stub could not listen on the tunnel.
    #[error("cannot start the DNS stub")]
    Stub(#[source] acequia_dns::ServerError),
}

/// What the system resolver should do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SystemDnsWanted {
    /// Configure it at all.
    pub(crate) configure: bool,
    /// Send every name to the stub.
    pub(crate) default_route: bool,
}

/// What the tunnel is built from.
pub(crate) struct TunnelParams<'a> {
    pub(crate) settings: &'a TunnelSettings,
    /// The effective view: netmap plus on-demand pairs.
    pub(crate) netmap: &'a Netmap,
    pub(crate) aliases: &'a AliasTable,
    pub(crate) domains: &'a MeshDomains,
    pub(crate) resolver: &'a Arc<Resolver>,
    pub(crate) system_dns: SystemDnsWanted,
    /// Where pumps report that they stopped.
    pub(crate) failures: mpsc::Sender<String>,
    /// Where the engine asks for connects and lookups.
    pub(crate) requests: mpsc::Sender<crate::engine::PeerRequest>,
}

#[cfg(not(target_os = "linux"))]
mod unsupported {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use acequia_core::{AliasTable, Netmap};
    use acequia_dns::MeshDomains;
    use acequia_ipc::SystemDns;

    use super::{SystemDnsWanted, TunnelError, TunnelParams};
    use crate::dataplane::PacketIo;
    use crate::engine::Engine;

    /// No tunnel on this OS.
    #[derive(Debug)]
    pub(crate) struct Tunnel<I> {
        engine: Arc<Engine>,
        io: Arc<I>,
    }

    impl<I: PacketIo + 'static> Tunnel<I> {
        pub(crate) async fn open(_params: TunnelParams<'_>, _io: I) -> Result<Self, TunnelError> {
            Err(TunnelError::Unsupported)
        }

        pub(crate) fn interface(&self) -> &str {
            ""
        }

        pub(crate) fn engine(&self) -> &Arc<Engine> {
            &self.engine
        }

        pub(crate) fn io(&self) -> &Arc<I> {
            &self.io
        }

        pub(crate) fn stub(&self) -> Option<SocketAddr> {
            None
        }

        pub(crate) fn system_dns(&self) -> SystemDns {
            SystemDns::Off
        }

        pub(crate) fn upstreams(&self) -> Vec<SocketAddr> {
            Vec::new()
        }

        pub(crate) async fn update(
            &mut self,
            _netmap: &Netmap,
            _aliases: &AliasTable,
            _domains: &MeshDomains,
            _resolver: &acequia_dns::Resolver,
            _wanted: SystemDnsWanted,
        ) -> Result<(), TunnelError> {
            Ok(())
        }

        pub(crate) async fn set_system_dns(
            &mut self,
            _wanted: SystemDnsWanted,
            _domains: &MeshDomains,
            _netmap: &Netmap,
            _resolver: &acequia_dns::Resolver,
        ) {
        }

        pub(crate) async fn close(self) {}
    }
}
