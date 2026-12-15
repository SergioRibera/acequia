//! The tunnel as the daemon runs it: TUN device, link configuration, packet
//! pumps, DNS stub and system DNS, brought up together from a netmap and
//! taken down in reverse order.
//!
//! The platform pieces are istmo's desktop VPN primitives on Linux, macOS
//! and Windows ([`istmo_vpn::desktop`]): [`Tun`], [`LinkSetup`],
//! [`SystemDns`], and the watchers that report what may need re-applying
//! ([`NetworkMonitor`], [`DnsWatcher`](istmo_vpn::desktop::DnsWatcher)) as
//! [`TunnelEvent`]s. Link and DNS changes are journaled in the state
//! directory ([`Journals`]) so a daemon that died undoes them on its next
//! start.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use acequia_core::{AliasTable, Netmap};
use acequia_dns::{MeshDomains, Resolver, Server, ServerConfig, Upstreams};
use acequia_ipc::SystemDns as SystemDnsState;
use istmo_vpn::desktop::{
    Enforcement, Interface, Journal, LinkError, LinkSetup, NetworkMonitor, Recovered, SystemDns,
    Tun, TunConfig, TunError, TunReader,
};
use tokio::sync::mpsc;
use tokio::task::JoinSet;

use crate::config::TunnelSettings;
use crate::daemon::blocklists::error_chain;
use crate::dataplane::PacketIo;
use crate::dns::{DnsBackendChoice, DnsRouting, MeshRouting as _, STUB_ADDR, stub_socket};
#[cfg(unix)]
use crate::engine::TokioReader;
use crate::engine::{Engine, GateConfig, PeerRequest};
use crate::filter::ConntrackConfig;
use crate::netconf::{LinkConfig, NodeLink as _};

/// Why the tunnel could not come up.
#[derive(Debug, thiserror::Error)]
pub(crate) enum TunnelError {
    /// Creating the TUN device failed.
    #[error("cannot create the TUN device")]
    Tun(#[source] TunError),
    /// A TUN queue could not be registered with the async runtime.
    #[error("cannot register the TUN device with the runtime")]
    Register(#[source] std::io::Error),
    /// Configuring the interface failed.
    #[error("cannot configure the tunnel interface")]
    Link(#[source] LinkError),
    /// The DNS stub could not listen on the tunnel.
    #[error("cannot start the DNS stub")]
    Stub(#[source] acequia_dns::ServerError),
}

/// Something outside the daemon changed what the tunnel relies on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TunnelEvent {
    /// Links, addresses or routes of the host changed: re-check system DNS
    /// and its upstreams, move bypass routes, re-report endpoints.
    Network,
    /// The system resolver configuration may have been rewritten by
    /// someone else (a DHCP client, `NetworkManager`): re-check it.
    Dns,
}

/// Where the link and DNS changes are journaled: the state directory, so
/// a daemon that died undoes them on its next start ([`Journals::recover`]).
#[derive(Debug, Clone)]
pub(crate) struct Journals {
    link: Journal,
    dns: Journal,
}

impl From<&std::path::Path> for Journals {
    fn from(state_dir: &std::path::Path) -> Self {
        Self {
            link: Journal::at(state_dir.join("link.journal")),
            dns: Journal::at(state_dir.join("dns.journal")),
        }
    }
}

impl Journals {
    /// Undoes what a previous run left: routes and addresses on an
    /// interface that outlived it, bypass routes, the system resolver's
    /// configuration.
    pub(crate) async fn recover(&self) {
        match LinkSetup::recover(&self.link).await {
            Ok(recovered) if recovered != Recovered::default() => tracing::info!(
                addresses = recovered.addresses,
                routes = recovered.routes,
                bypass = recovered.bypass,
                "removed the link configuration a previous run left"
            ),
            Ok(_) => {}
            Err(error) => tracing::warn!(
                error = %error_chain(&error),
                "cannot undo the previous run's link configuration"
            ),
        }
        match SystemDns::recover(&self.dns).await {
            Ok(true) => tracing::info!("restored the system DNS a previous run left configured"),
            Ok(false) => {}
            Err(error) => tracing::warn!(
                error = %error_chain(&error),
                "cannot undo the previous run's system DNS"
            ),
        }
    }
}

/// What the system resolver should do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SystemDnsWanted {
    /// Configure it at all.
    pub(crate) configure: bool,
    /// Send every name to the stub.
    pub(crate) default_route: bool,
    /// Who configures it.
    pub(crate) backend: DnsBackendChoice,
}

/// What the tunnel is built from.
pub(crate) struct TunnelParams<'a> {
    pub(crate) settings: &'a TunnelSettings,
    pub(crate) journals: &'a Journals,
    /// The effective view: netmap plus on-demand pairs.
    pub(crate) netmap: &'a Netmap,
    pub(crate) aliases: &'a AliasTable,
    pub(crate) domains: &'a MeshDomains,
    pub(crate) resolver: &'a Arc<Resolver>,
    pub(crate) system_dns: SystemDnsWanted,
    /// Where pumps report that they stopped.
    pub(crate) failures: mpsc::Sender<String>,
    /// Where the engine asks for connects and lookups.
    pub(crate) requests: mpsc::Sender<PeerRequest>,
    /// Where the watchers report changes of the host.
    pub(crate) events: mpsc::Sender<TunnelEvent>,
}

/// System DNS while it is applied.
#[derive(Debug)]
struct AppliedDns {
    dns: SystemDns,
    /// The resolver configuration watcher's task; dropping it stops it.
    watcher: JoinSet<()>,
}

/// A running tunnel.
#[derive(Debug)]
pub(crate) struct Tunnel<I> {
    interface: Interface,
    journals: Journals,
    link: Option<LinkSetup>,
    link_config: LinkConfig,
    engine: Arc<Engine>,
    io: Arc<I>,
    /// Packet pumps and the network monitor; dropping it stops them.
    tasks: JoinSet<()>,
    events: mpsc::Sender<TunnelEvent>,
    stub: Option<Server>,
    dns: Option<AppliedDns>,
    system_dns: SystemDnsState,
    system_upstreams: Vec<SocketAddr>,
    upstreams: Vec<SocketAddr>,
}

impl<I: PacketIo + 'static> Tunnel<I> {
    /// Creates the device, configures it, starts the pumps and the stub and
    /// points the system resolver at it. On failure, everything done so far
    /// is undone.
    pub(crate) async fn open(params: TunnelParams<'_>, io: I) -> Result<Self, TunnelError> {
        let tun = Tun::create(
            &TunConfig::default()
                .name(params.settings.name.clone())
                .mtu(params.settings.mtu)
                .queues(params.settings.queues)
                .offload(params.settings.offload),
        )
        .map_err(TunnelError::Tun)?;
        let frames = tun.frame_format();
        let (interface, queues) = tun.into_parts();
        // Dropping the queues on failure removes the interface.
        let queues = queues
            .into_iter()
            .map(|queue| {
                let (reader, writer) = queue.split();
                pump_reader(reader).map(|reader| (reader, writer))
            })
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(TunnelError::Register)?;
        let link_config =
            LinkConfig::for_node(params.netmap, params.aliases, Some(IpAddr::V4(STUB_ADDR)));
        let link = LinkSetup::apply(&interface, &link_config, params.journals.link.clone())
            .await
            .map_err(TunnelError::Link)?;
        let engine = Arc::new(
            Engine::new(
                params.netmap,
                params.aliases,
                frames,
                ConntrackConfig::default(),
            )
            .with_gate(GateConfig::default(), params.requests.clone()),
        );
        let io = Arc::new(io);
        let mut tasks = JoinSet::new();
        for (mut reader, writer) in queues {
            let (e, i, report) = (
                Arc::clone(&engine),
                Arc::clone(&io),
                params.failures.clone(),
            );
            tasks.spawn(async move {
                if let Err(error) = e.run_outbound(&mut reader, &*i).await {
                    let _ = report.send(error_chain(&error)).await;
                }
            });
            let (e, i, report) = (
                Arc::clone(&engine),
                Arc::clone(&io),
                params.failures.clone(),
            );
            tasks.spawn(async move {
                let reason = match e.run_inbound(&writer, &*i).await {
                    Ok(()) => "the data plane closed".to_owned(),
                    Err(error) => error_chain(&error),
                };
                let _ = report.send(reason).await;
            });
        }
        watch_network(&mut tasks, params.events.clone());
        let mut tunnel = Self {
            interface,
            journals: params.journals.clone(),
            link: Some(link),
            link_config,
            engine,
            io,
            tasks,
            events: params.events.clone(),
            stub: None,
            dns: None,
            system_dns: SystemDnsState::Off,
            system_upstreams: Vec::new(),
            upstreams: Vec::new(),
        };
        match Server::bind(
            stub_socket(),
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
        self.interface.name()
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

    pub(crate) fn system_dns(&self) -> SystemDnsState {
        self.system_dns.clone()
    }

    pub(crate) fn upstreams(&self) -> Vec<SocketAddr> {
        self.upstreams.clone()
    }

    /// Applies a new netmap: packet engine, interface addresses and routes
    /// (only the difference, when they changed), system DNS zones and
    /// upstreams.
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
        let config = LinkConfig::for_node(netmap, aliases, Some(IpAddr::V4(STUB_ADDR)));
        if config != self.link_config
            && let Some(link) = &mut self.link
        {
            link.update(&config).await.map_err(TunnelError::Link)?;
            self.link_config = config;
        }
        let failed = match (&mut self.dns, &self.stub) {
            (Some(applied), Some(stub)) => {
                let routing = DnsRouting::mesh(stub.local_addr(), domains, wanted.default_route);
                if routing.domains() == applied.dns.routing().domains() {
                    None
                } else {
                    applied.dns.update(&routing).await.err()
                }
            }
            _ => None,
        };
        if let Some(error) = failed {
            let reason = error_chain(&error);
            tracing::warn!(%reason, "cannot update system DNS; reverting it");
            self.revert_dns().await;
            self.system_dns = SystemDnsState::Unavailable { reason };
        }
        self.apply_upstreams(netmap, resolver);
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
        self.revert_dns().await;
        if let (true, Some(stub)) = (wanted.configure, self.stub()) {
            let routing = DnsRouting::mesh(stub, domains, wanted.default_route);
            let journal = self.journals.dns.clone();
            let applied = match wanted.backend.backend() {
                Some(backend) => {
                    SystemDns::apply_with(backend, &self.interface, &routing, journal).await
                }
                None => SystemDns::apply(&self.interface, &routing, journal).await,
            };
            match applied {
                Ok(dns) => {
                    self.system_upstreams = read_upstreams(&dns).await;
                    self.system_dns = SystemDnsState::Configured {
                        backend: dns.backend().to_string(),
                    };
                    let mut watcher = JoinSet::new();
                    watch_dns(&mut watcher, &dns, self.events.clone());
                    self.dns = Some(AppliedDns { dns, watcher });
                }
                Err(error) => {
                    let reason = error_chain(&error);
                    tracing::warn!(%reason, "system DNS not configured; mesh names resolve only through the stub");
                    self.system_dns = SystemDnsState::Unavailable { reason };
                }
            }
        }
        self.apply_upstreams(netmap, resolver);
    }

    /// The host changed: system DNS is checked again (and re-applied when
    /// something else rewrote it), the stub's upstreams follow the
    /// system's, and bypass routes follow the default gateway.
    pub(crate) async fn host_changed(
        &mut self,
        event: TunnelEvent,
        netmap: &Netmap,
        resolver: &Resolver,
    ) {
        if let Some(applied) = &mut self.dns {
            match applied.dns.enforce().await {
                Ok(Enforcement::Intact) => {}
                Ok(enforced) => tracing::debug!(?enforced, ?event, "system DNS re-applied"),
                Err(error) => tracing::warn!(
                    error = %error_chain(&error),
                    "cannot re-apply system DNS"
                ),
            }
            self.system_upstreams = read_upstreams(&applied.dns).await;
        }
        self.apply_upstreams(netmap, resolver);
        if event == TunnelEvent::Network
            && let Some(link) = &mut self.link
        {
            // Exit nodes give the link the underlay endpoints to keep out
            // of the tunnel (`LinkSetup::set_bypass`); until then there is
            // nothing to move and this only reads the routing table.
            match link.refresh_bypass().await {
                Ok(true) => tracing::info!("bypass routes moved to the new default gateway"),
                Ok(false) => {}
                Err(error) => tracing::warn!(
                    error = %error_chain(&error),
                    "cannot move the bypass routes"
                ),
            }
        }
    }

    fn apply_upstreams(&mut self, netmap: &Netmap, resolver: &Resolver) {
        let upstreams = Upstreams::from_node(&netmap.dns, &self.system_upstreams);
        if upstreams.addresses() != self.upstreams.as_slice() {
            self.upstreams = upstreams.addresses().to_vec();
            resolver.set_upstreams(upstreams);
        }
    }

    async fn revert_dns(&mut self) {
        if let Some(applied) = self.dns.take() {
            drop(applied.watcher);
            if let Err(error) = applied.dns.revert().await {
                tracing::warn!(
                    error = %error_chain(&error),
                    "cannot restore system DNS; the next start retries"
                );
            }
        }
        self.system_upstreams.clear();
        self.system_dns = SystemDnsState::Off;
    }

    /// Takes everything down: system DNS, stub, routes and addresses, then
    /// the pumps and with them the device.
    pub(crate) async fn close(mut self) {
        self.revert_dns().await;
        if let Some(stub) = self.stub.take() {
            stub.shutdown().await;
        }
        if let Some(link) = self.link.take()
            && let Err(error) = link.cleanup().await
        {
            tracing::warn!(
                error = %error_chain(&error),
                "cannot remove the tunnel's routes; the next start retries"
            );
        }
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
        tracing::info!(interface = %self.interface, "tunnel down");
    }
}

/// The outbound pump's reader: on Unix it waits on tokio's reactor, which
/// keeps wakeups on the runtime's threads (istmo's waits on `async-io`'s
/// thread, which cost about three quarters of the bulk throughput here).
#[cfg(unix)]
fn pump_reader(reader: TunReader) -> std::io::Result<TokioReader> {
    TokioReader::try_from(reader)
}

/// The outbound pump's reader: Wintun's read event, as istmo waits on it.
#[cfg(not(unix))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the same signature as the Unix reader's registration"
)]
fn pump_reader(reader: TunReader) -> std::io::Result<TunReader> {
    Ok(reader)
}

/// The servers the system resolver used besides the stub.
async fn read_upstreams(dns: &SystemDns) -> Vec<SocketAddr> {
    dns.upstreams().await.unwrap_or_else(|error| {
        tracing::warn!(error = %error_chain(&error), "cannot read the system's DNS servers");
        Vec::new()
    })
}

/// Reports host network changes on `events` while `tasks` runs. A full
/// queue already holds a pending event, so one is dropped.
fn watch_network(tasks: &mut JoinSet<()>, events: mpsc::Sender<TunnelEvent>) {
    let mut monitor = match NetworkMonitor::new() {
        Ok(monitor) => monitor,
        Err(error) => {
            tracing::warn!(%error, "network changes will not be followed");
            return;
        }
    };
    tasks.spawn(async move {
        loop {
            if let Err(error) = monitor.changed().await {
                tracing::warn!(%error, "network monitor stopped");
                return;
            }
            if events.try_send(TunnelEvent::Network).is_err() && events.is_closed() {
                return;
            }
        }
    });
}

/// Reports changes of the resolver configuration `dns` wrote.
fn watch_dns(tasks: &mut JoinSet<()>, dns: &SystemDns, events: mpsc::Sender<TunnelEvent>) {
    let mut watcher = match dns.watch() {
        Ok(watcher) => watcher,
        Err(error) => {
            tracing::warn!(%error, "system DNS changes will not be followed");
            return;
        }
    };
    tasks.spawn(async move {
        loop {
            if let Err(error) = watcher.changed().await {
                tracing::warn!(%error, "system DNS watcher stopped");
                return;
            }
            if events.try_send(TunnelEvent::Dns).is_err() && events.is_closed() {
                return;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn journals_live_in_the_state_directory() {
        let journals = Journals::from(std::path::Path::new("/var/lib/acequia-service"));
        assert_eq!(
            journals.link.path(),
            std::path::Path::new("/var/lib/acequia-service/link.journal")
        );
        assert_eq!(
            journals.dns.path(),
            std::path::Path::new("/var/lib/acequia-service/dns.journal")
        );
    }
}
