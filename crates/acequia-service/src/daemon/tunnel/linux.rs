//! The Linux tunnel: [`Tun`] with offloads, [`LinkSetup`] over netlink,
//! one outbound and one inbound pump per queue, the stub on
//! [`crate::dns::STUB_ADDR`] and systemd-resolved through [`ResolvedLink`].

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use acequia_core::{AliasTable, Netmap};
use acequia_dns::{MeshDomains, Resolver, Server, ServerConfig, Upstreams};
use acequia_ipc::SystemDns;
use tokio::task::JoinSet;

use super::{SystemDnsWanted, TunnelError, TunnelParams};
use crate::daemon::blocklists::error_chain;
use crate::dataplane::PacketIo;
use crate::dns::linux::ResolvedLink;
use crate::dns::{DnsRouting, STUB_ADDR};
use crate::engine::{Engine, GateConfig};
use crate::filter::ConntrackConfig;
use crate::netconf::LinkConfig;
use crate::netconf::linux::LinkSetup;
use crate::tun::linux::{Tun, TunConfig};

/// A running tunnel.
#[derive(Debug)]
pub(crate) struct Tunnel<I> {
    interface: String,
    mtu: u32,
    link: Option<LinkSetup>,
    link_config: LinkConfig,
    engine: Arc<Engine>,
    io: Arc<I>,
    pumps: JoinSet<()>,
    stub: Option<Server>,
    resolved: Option<ResolvedLink>,
    system_dns: SystemDns,
    zones: Vec<String>,
    system_upstreams: Vec<SocketAddr>,
    upstreams: Vec<SocketAddr>,
}

impl<I: PacketIo + 'static> Tunnel<I> {
    /// Creates the device, configures it, starts the pumps and the stub and
    /// points the system resolver at it. On failure, everything done so far
    /// is undone.
    pub(crate) async fn open(params: TunnelParams<'_>, io: I) -> Result<Self, TunnelError> {
        let tun = Tun::open(&TunConfig {
            name: params.settings.name.clone(),
            queues: params.settings.queues,
            offload: params.settings.offload,
        })
        .map_err(TunnelError::Tun)?;
        let interface = tun.name().to_owned();
        let link_config = LinkConfig::for_node(
            params.netmap,
            params.aliases,
            Some(IpAddr::V4(STUB_ADDR)),
            params.settings.mtu,
        );
        // Dropping `tun` on failure removes the interface.
        let link = LinkSetup::apply(&interface, &link_config)
            .await
            .map_err(TunnelError::Link)?;
        let engine = Arc::new(
            Engine::new(params.netmap, params.aliases, ConntrackConfig::default())
                .with_gate(GateConfig::default(), params.requests.clone()),
        );
        let io = Arc::new(io);
        let mut pumps = JoinSet::new();
        for queue in tun.into_queues() {
            let queue = Arc::new(queue);
            let (e, q, i, report) = (
                Arc::clone(&engine),
                Arc::clone(&queue),
                Arc::clone(&io),
                params.failures.clone(),
            );
            pumps.spawn(async move {
                if let Err(error) = e.run_outbound(&*q, &*i).await {
                    let _ = report.send(error_chain(&error)).await;
                }
            });
            let (e, i, report) = (
                Arc::clone(&engine),
                Arc::clone(&io),
                params.failures.clone(),
            );
            pumps.spawn(async move {
                let reason = match e.run_inbound(&*queue, &*i).await {
                    Ok(()) => "the data plane closed".to_owned(),
                    Err(error) => error_chain(&error),
                };
                let _ = report.send(reason).await;
            });
        }
        let mut tunnel = Self {
            interface,
            mtu: params.settings.mtu,
            link: Some(link),
            link_config,
            engine,
            io,
            pumps,
            stub: None,
            resolved: None,
            system_dns: SystemDns::Off,
            zones: Vec::new(),
            system_upstreams: Vec::new(),
            upstreams: Vec::new(),
        };
        match Server::bind(
            DnsRouting::default_stub(),
            Arc::clone(params.resolver),
            ServerConfig::default(),
        )
        .await
        {
            Ok(stub) => tunnel.stub = Some(stub),
            Err(error) => {
                tunnel.close().await;
                return Err(TunnelError::Stub(error));
            }
        }
        tunnel
            .set_system_dns(
                params.system_dns,
                params.domains,
                params.netmap,
                params.resolver,
            )
            .await;
        tracing::info!(interface = %tunnel.interface, "tunnel up");
        Ok(tunnel)
    }

    pub(crate) fn interface(&self) -> &str {
        &self.interface
    }

    pub(crate) fn engine(&self) -> &Arc<Engine> {
        &self.engine
    }

    pub(crate) fn io(&self) -> &Arc<I> {
        &self.io
    }

    pub(crate) fn stub(&self) -> Option<SocketAddr> {
        self.stub.as_ref().map(Server::local_addr)
    }

    pub(crate) fn system_dns(&self) -> SystemDns {
        self.system_dns.clone()
    }

    pub(crate) fn upstreams(&self) -> Vec<SocketAddr> {
        self.upstreams.clone()
    }

    /// Applies a new netmap: packet engine, interface routes (re-applied
    /// only when they changed), system DNS zones and upstreams.
    ///
    /// # Errors
    ///
    /// [`TunnelError::Link`] when the interface could not be reconfigured;
    /// the tunnel should then be closed.
    pub(crate) async fn update(
        &mut self,
        netmap: &Netmap,
        aliases: &AliasTable,
        domains: &MeshDomains,
        resolver: &Resolver,
        wanted: SystemDnsWanted,
    ) -> Result<(), TunnelError> {
        self.engine.update(netmap, aliases);
        let config = LinkConfig::for_node(netmap, aliases, Some(IpAddr::V4(STUB_ADDR)), self.mtu);
        if config != self.link_config {
            if let Some(link) = self.link.take() {
                link.cleanup().await;
            }
            self.link = Some(
                LinkSetup::apply(&self.interface, &config)
                    .await
                    .map_err(TunnelError::Link)?,
            );
            self.link_config = config;
        }
        if self.resolved.is_some() && domains.zones() != self.zones {
            self.set_system_dns(wanted, domains, netmap, resolver).await;
        } else {
            self.apply_upstreams(netmap, resolver);
        }
        Ok(())
    }

    /// Configures (or reverts) the system resolver for the stub.
    pub(crate) async fn set_system_dns(
        &mut self,
        wanted: SystemDnsWanted,
        domains: &MeshDomains,
        netmap: &Netmap,
        resolver: &Resolver,
    ) {
        if let Some(link) = self.resolved.take() {
            link.revert().await;
        }
        self.system_upstreams.clear();
        self.zones.clear();
        self.system_dns = SystemDns::Off;
        if let (true, Some(stub), Some(link)) = (wanted.configure, self.stub(), &self.link) {
            let routing = DnsRouting::new(stub, domains, wanted.default_route);
            match ResolvedLink::configure(link.index(), &routing).await {
                Ok(configured) => {
                    self.system_upstreams = configured.upstreams().await.unwrap_or_else(|error| {
                        tracing::warn!(%error, "cannot read the system's DNS servers");
                        Vec::new()
                    });
                    self.resolved = Some(configured);
                    self.zones = routing.zones;
                    self.system_dns = SystemDns::Configured {
                        backend: "systemd-resolved".to_owned(),
                    };
                }
                Err(error) => {
                    let reason = error_chain(&error);
                    tracing::warn!(%reason, "system DNS not configured; mesh names resolve only through the stub");
                    self.system_dns = SystemDns::Unavailable { reason };
                }
            }
        }
        self.apply_upstreams(netmap, resolver);
    }

    fn apply_upstreams(&mut self, netmap: &Netmap, resolver: &Resolver) {
        let upstreams = Upstreams::from_node(&netmap.dns, &self.system_upstreams);
        if upstreams.addresses() != self.upstreams.as_slice() {
            self.upstreams = upstreams.addresses().to_vec();
            resolver.set_upstreams(upstreams);
        }
    }

    /// Takes everything down: system DNS, stub, pumps, routes and
    /// addresses, then the device (with the last queue).
    pub(crate) async fn close(mut self) {
        if let Some(link) = self.resolved.take() {
            link.revert().await;
        }
        if let Some(stub) = self.stub.take() {
            stub.shutdown().await;
        }
        self.pumps.abort_all();
        while self.pumps.join_next().await.is_some() {}
        if let Some(link) = self.link.take() {
            link.cleanup().await;
        }
        tracing::info!(interface = %self.interface, "tunnel down");
    }
}
