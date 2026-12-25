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
//!
//! Exit nodes: an exit node's tunnel also turns on forwarding with source
//! NAT (istmo's [`Forwarding`], journaled too) and answers its users' DNS
//! on its overlay address; a tunnel using an exit node
//! ([`Tunnel::route_exit`]) takes the default routes, keeps its own
//! underlay sockets (control session, data plane) out of them by socket
//! ([`UnderlayBypass`], never by destination) and sends DNS to the exit
//! node.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use acequia_core::{AliasTable, DeviceId, Netmap, OrgPrefix};
use acequia_dns::{MeshDomains, Resolver, ResolverConfig, Server, ServerConfig, Upstreams};
use acequia_ipc::{ExitServing, SystemDns as SystemDnsState};
use istmo_vpn::desktop::{
    Enforcement, Forwarding, ForwardingConfig, Interface, IpPrefix, Journal, LinkError, LinkSetup,
    NetworkMonitor, Recovered, RouteGuard, RouteGuardConfig, SocketBypass, SystemDns,
    TokioTunQueue, TokioTunReader, TokioTunWriter, Tun, TunConfig, TunError,
};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinSet;

use super::bypass::UnderlayBypass;
use crate::config::{ExitSettings, TunnelSettings};
use crate::dataplane::PacketIo;
use crate::dns::{DnsBackendChoice, DnsRouting, MeshRouting as _, STUB_ADDR, stub_socket};
use crate::engine::{Engine, FrameFormat, GateConfig, PeerRequest};
use crate::exit::{ExitMode, ForwardPolicy};
use crate::filter::ConntrackConfig;
use crate::netconf::{LinkConfig, NodeLink as _};
use acequia_tunnel::error_chain;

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
    /// The tunnel's own sockets cannot be kept out of its default routes.
    #[error("cannot keep the tunnel's own sockets out of it")]
    Bypass(#[source] LinkError),
    /// The local network's routes cannot be kept from taking traffic out
    /// of the tunnel.
    #[error("cannot keep the local network from taking the tunnel's traffic")]
    Guard(#[source] LinkError),
    /// The DNS stub could not listen on the tunnel.
    #[error("cannot start the DNS stub")]
    Stub(#[source] acequia_dns::ServerError),
    /// Every packet pump had stopped: no TUN queue is left to move to
    /// another network.
    #[error("no TUN queue is left")]
    NoQueue,
}

/// Something outside the daemon changed what the tunnel relies on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TunnelEvent {
    /// Links, addresses or routes of the host changed: re-check system DNS
    /// and its upstreams, follow the default gateway with the socket bypass,
    /// re-report endpoints.
    Network,
    /// The system resolver configuration may have been rewritten by
    /// someone else (a DHCP client, `NetworkManager`): re-check it.
    Dns,
    /// The stub filters names differently: the system forgets the answers
    /// it kept.
    Filter,
}

/// Where the link and DNS changes are journaled: the state directory, so
/// a daemon that died undoes them on its next start ([`Journals::recover`]).
#[derive(Debug, Clone)]
pub(crate) struct Journals {
    link: Journal,
    dns: Journal,
    forward: Journal,
    bypass: Journal,
    guard: Journal,
}

impl From<&std::path::Path> for Journals {
    fn from(state_dir: &std::path::Path) -> Self {
        Self {
            link: Journal::at(state_dir.join("link.journal")),
            dns: Journal::at(state_dir.join("dns.journal")),
            forward: Journal::at(state_dir.join("forward.journal")),
            bypass: Journal::at(state_dir.join("bypass.journal")),
            guard: Journal::at(state_dir.join("guard.journal")),
        }
    }
}

impl Journals {
    /// Undoes what a previous run left: routes and addresses on an
    /// interface that outlived it, bypass routes, the socket bypass's rules
    /// and table, the route guard's, the system resolver's configuration.
    pub(crate) async fn recover(&self) {
        // First, so the host's own routes work again while the rest goes.
        if let Err(error) = RouteGuard::recover(&self.guard).await {
            tracing::warn!(
                error = %error_chain(&error),
                "cannot undo the previous run's route guard"
            );
        }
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
        let had_bypass = self.bypass.path().exists();
        match SocketBypass::recover(&self.bypass).await {
            Ok(()) if had_bypass => {
                tracing::info!("removed the socket bypass a previous run left");
            }
            Ok(()) => {}
            Err(error) => tracing::warn!(
                error = %error_chain(&error),
                "cannot undo the previous run's socket bypass"
            ),
        }
        match Forwarding::recover(&self.forward).await {
            Ok(true) => tracing::info!("removed the forwarding a previous run left"),
            Ok(false) => {}
            Err(error) => tracing::warn!(
                error = %error_chain(&error),
                "cannot undo the previous run's forwarding"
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

/// Where the node's internet traffic goes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ExitRoute {
    /// The exit node it goes through; `None` drops it in the engine.
    pub(crate) via: Option<DeviceId>,
    /// The tunnel takes the default routes (an exit node in use, or the
    /// kill switch holding traffic while it is gone).
    pub(crate) full_tunnel: bool,
    /// The private addresses of the network the host is connected to stay
    /// outside the tunnel meanwhile.
    pub(crate) local_network: bool,
    /// The resolver the stub forwards to instead of the system's.
    pub(crate) dns: Option<SocketAddr>,
}

/// What the local network may take from a tunnel holding the default
/// routes: its private addresses when `allowed`, never a public one nor
/// one of the tunnel's own routes.
fn guard_config(link: &LinkConfig, allowed: bool) -> RouteGuardConfig {
    let config = link
        .routes()
        .iter()
        .filter(|route| !route.is_default())
        .fold(RouteGuardConfig::default(), |config, route| {
            config.tunnel(*route)
        });
    if allowed {
        config.private_direct()
    } else {
        config
    }
}

/// Prefixes of the devices an exit node forwards for: the IPv4 aliases it
/// gives them and every organization's ULA.
const EXIT_SOURCES: [&str; 2] = ["100.64.0.0/10", "fc00::/7"];

/// What the tunnel is built from.
pub(crate) struct TunnelParams<'a> {
    pub(crate) settings: &'a TunnelSettings,
    /// Serving as an exit node.
    pub(crate) exit: &'a ExitSettings,
    pub(crate) journals: &'a Journals,
    /// Keeps the node's own sockets out of the tunnel while it holds the
    /// default routes.
    pub(crate) bypass: &'a UnderlayBypass,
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

/// What a tunnel does as an exit node.
#[derive(Debug)]
struct Serving {
    policy: ForwardPolicy,
    forwarding: Option<Forwarding>,
    /// Answers exit users' DNS on the node's overlay address.
    dns: Option<Server>,
    resolver: Arc<Resolver>,
    /// Configured resolvers; empty: the stub's.
    upstreams: Vec<SocketAddr>,
    state: ExitServing,
}

/// What a running tunnel moves to when the device switches network.
pub(crate) struct Retarget<'a> {
    /// The new network's effective view.
    pub(crate) netmap: &'a Netmap,
    pub(crate) aliases: &'a AliasTable,
    pub(crate) domains: &'a MeshDomains,
    pub(crate) resolver: &'a Resolver,
    pub(crate) system_dns: SystemDnsWanted,
}

/// One half of a TUN queue handed back by a pump that was stopped.
#[derive(Debug)]
enum Half {
    Reader(usize, TokioTunReader),
    Writer(usize, TokioTunWriter),
}

/// A running tunnel.
#[derive(Debug)]
pub(crate) struct Tunnel<I> {
    /// The device whose addresses the interface carries.
    node: DeviceId,
    frames: FrameFormat,
    requests: mpsc::Sender<PeerRequest>,
    failures: mpsc::Sender<String>,
    /// The packet pumps; each hands its queue half back when stopped.
    pumps: JoinSet<Option<Half>>,
    stop_pumps: watch::Sender<bool>,
    interface: Interface,
    journals: Journals,
    bypass: UnderlayBypass,
    /// While the tunnel holds the default routes.
    guard: Option<RouteGuard>,
    link: Option<LinkSetup>,
    link_config: LinkConfig,
    exit_route: ExitRoute,
    serving: Option<Serving>,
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
        let tun = Tun::create(&TunConfig::from(params.settings)).map_err(TunnelError::Tun)?;
        tracing::debug!(
            interface = tun.interface().name(),
            offloads = ?tun.offloads(),
            qdisc_replaced = tun.qdisc_replaced(),
            "TUN device created"
        );
        let frames: FrameFormat = tun.frame_format().into();
        let (interface, queues) = tun.into_parts();
        // Dropping the queues on failure removes the interface.
        let queues = queues
            .into_iter()
            .map(|queue| TokioTunQueue::new(queue).map(TokioTunQueue::split))
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(TunnelError::Register)?;
        let link_config = LinkConfig::for_node(
            params.netmap,
            params.aliases,
            Some(IpAddr::V4(STUB_ADDR)),
            false,
        );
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
        let mut pumps = JoinSet::new();
        let (stop_pumps, _) = watch::channel(false);
        spawn_pumps(
            &mut pumps,
            &stop_pumps,
            queues.into_iter().enumerate().collect(),
            &engine,
            &io,
            &params.failures,
        );
        watch_network(&mut tasks, params.events.clone());
        let mut tunnel = Self {
            node: params.netmap.node,
            frames,
            requests: params.requests.clone(),
            failures: params.failures.clone(),
            pumps,
            stop_pumps,
            interface,
            journals: params.journals.clone(),
            bypass: params.bypass.clone(),
            guard: None,
            link: Some(link),
            link_config,
            exit_route: ExitRoute::default(),
            serving: None,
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
        if params.exit.enabled {
            tunnel.serve_exit(params.exit, params.netmap).await;
        }
        tracing::info!(interface = %tunnel.interface, "tunnel up");
        Ok(tunnel)
    }

    /// Turns on forwarding with source NAT and the DNS forwarder for exit
    /// users. A failure leaves the node a plain mesh member and shows in
    /// [`Tunnel::exit_serving`].
    async fn serve_exit(&mut self, settings: &ExitSettings, netmap: &Netmap) {
        let config = EXIT_SOURCES
            .iter()
            .filter_map(|text| text.parse::<IpPrefix>().ok())
            .fold(ForwardingConfig::default(), ForwardingConfig::source);
        let config = match std::num::NonZeroU32::new(
            u32::try_from(settings.forward.max_flows_per_user).unwrap_or(u32::MAX),
        ) {
            Some(cap) => config.max_flows_per_source(cap),
            None => config,
        };
        let resolver = Arc::new(Resolver::new(
            ResolverConfig::compact(),
            Upstreams::from(Vec::new()),
        ));
        let mut serving = Serving {
            policy: settings.forward.clone(),
            forwarding: None,
            dns: None,
            resolver,
            upstreams: settings.dns_upstreams.clone(),
            state: ExitServing::Off,
        };
        match Forwarding::apply(&self.interface, &config, self.journals.forward.clone()).await {
            Ok(forwarding) => {
                serving.state = ExitServing::Forwarding {
                    users: count(netmap.access.exit_users.len()),
                    backend: forwarding.backend().to_string(),
                };
                serving.forwarding = Some(forwarding);
            }
            Err(error) => {
                let reason = error_chain(&error);
                tracing::error!(%reason, "cannot forward exit users' traffic");
                serving.state = ExitServing::Failed { reason };
                self.serving = Some(serving);
                return;
            }
        }
        let own = SocketAddr::new(IpAddr::V6(OrgPrefix::device_address(netmap.node)), 53);
        match Server::bind(own, Arc::clone(&serving.resolver), exit_dns_limits()).await {
            Ok(server) => serving.dns = Some(server),
            Err(error) => tracing::warn!(
                error = %error_chain(&error),
                "exit users' DNS will not be answered"
            ),
        }
        self.serving = Some(serving);
        self.apply_exit_mode();
        self.apply_exit_upstreams();
    }

    /// Whether the tunnel holds the default routes.
    pub(crate) const fn full_tunnel(&self) -> bool {
        self.exit_route.full_tunnel
    }

    /// Whether and how the tunnel serves as an exit node.
    pub(crate) fn exit_serving(&self) -> ExitServing {
        self.serving
            .as_ref()
            .map_or(ExitServing::Off, |serving| serving.state.clone())
    }

    fn apply_exit_mode(&self) {
        let serve = self
            .serving
            .as_ref()
            .filter(|serving| serving.forwarding.is_some())
            .map(|serving| serving.policy.clone());
        self.engine.set_exit(ExitMode {
            via: self.exit_route.via,
            serve,
        });
    }

    /// The resolvers exit users' queries go to: configured ones, else the
    /// stub's (the host's).
    fn apply_exit_upstreams(&self) {
        let Some(serving) = &self.serving else {
            return;
        };
        let upstreams = if serving.upstreams.is_empty() {
            self.system_upstreams.clone()
        } else {
            serving.upstreams.clone()
        };
        serving.resolver.set_upstreams(Upstreams::from(upstreams));
    }

    /// Starts keeping the node's own sockets out of the tunnel, before it
    /// takes the default routes; true when it was not already, so the
    /// caller runs the socket hook on the live sockets.
    ///
    /// # Errors
    ///
    /// [`TunnelError::Bypass`] when the bypass cannot be installed.
    pub(crate) async fn bypass_sockets(&self) -> Result<bool, TunnelError> {
        if self.bypass.is_active() {
            return Ok(false);
        }
        self.bypass
            .start(&self.interface, self.journals.bypass.clone())
            .await
            .map_err(TunnelError::Bypass)?;
        Ok(true)
    }

    /// Sends the node's internet traffic as `route` says: the default
    /// routes (the caller made the node's own sockets bypass them first,
    /// [`Tunnel::bypass_sockets`]), then the engine and the stub's
    /// upstreams. Leaving an exit node goes the other way round and ends
    /// the socket bypass.
    ///
    /// # Errors
    ///
    /// [`TunnelError::Link`] when the routes could not be changed.
    pub(crate) async fn route_exit(
        &mut self,
        route: ExitRoute,
        netmap: &Netmap,
        aliases: &AliasTable,
        resolver: &Resolver,
    ) -> Result<(), TunnelError> {
        if route == self.exit_route {
            return Ok(());
        }
        let config = LinkConfig::for_node(
            netmap,
            aliases,
            Some(IpAddr::V4(STUB_ADDR)),
            route.full_tunnel,
        );
        self.exit_route = route;
        if !self.exit_route.full_tunnel {
            self.stop_guard().await;
        }
        self.update_link(config).await?;
        if !self.exit_route.full_tunnel {
            self.bypass.stop().await;
        }
        self.apply_exit_mode();
        self.apply_upstreams(netmap, resolver);
        tracing::info!(
            via = ?self.exit_route.via,
            full_tunnel = self.exit_route.full_tunnel,
            "internet route changed"
        );
        Ok(())
    }

    /// Brings the link to `config`, and the route guard with its routes.
    async fn update_link(&mut self, config: LinkConfig) -> Result<(), TunnelError> {
        if let Some(link) = &mut self.link
            && config != self.link_config
        {
            link.update(&config).await.map_err(TunnelError::Link)?;
            self.link_config = config;
        }
        self.guard_routes().await
    }

    /// Keeps the local network's routes from taking traffic out of the
    /// tunnel while it holds the default routes: follows the tunnel's
    /// routes and whether the local network stays reachable.
    async fn guard_routes(&mut self) -> Result<(), TunnelError> {
        if !self.exit_route.full_tunnel {
            return Ok(());
        }
        let config = guard_config(&self.link_config, self.exit_route.local_network);
        if let Some(guard) = &mut self.guard {
            return guard.update(config).await.map_err(TunnelError::Guard);
        }
        let guard = RouteGuard::new(&self.interface, config, self.journals.guard.clone())
            .await
            .map_err(TunnelError::Guard)?;
        self.guard = Some(guard);
        Ok(())
    }

    async fn stop_guard(&mut self) {
        if let Some(guard) = self.guard.take()
            && let Err(error) = guard.cleanup().await
        {
            tracing::warn!(
                error = %error_chain(&error),
                "cannot remove the route guard; the next start retries"
            );
        }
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
        if let Some(serving) = &mut self.serving
            && let ExitServing::Forwarding { users, .. } = &mut serving.state
        {
            *users = count(netmap.access.exit_users.len());
        }
        let config = LinkConfig::for_node(
            netmap,
            aliases,
            Some(IpAddr::V4(STUB_ADDR)),
            self.exit_route.full_tunnel,
        );
        self.update_link(config).await?;
        self.route_dns(domains, wanted).await;
        self.apply_upstreams(netmap, resolver);
        Ok(())
    }

    /// Points the system resolver's split domains at the stub for
    /// `domains`, in place.
    pub(crate) async fn route_dns(&mut self, domains: &MeshDomains, wanted: SystemDnsWanted) {
        let failed = match (&mut self.dns, &self.stub) {
            (Some(applied), Some(stub)) => {
                let routing = DnsRouting::mesh(stub.local_addr(), domains, wanted.default_route);
                if routing == *applied.dns.routing() {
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
    }

    /// The device whose addresses the interface carries.
    pub(crate) const fn node(&self) -> DeviceId {
        self.node
    }

    /// Moves the running tunnel to another network of the device: the
    /// interface, the stub and a held default route stay; the pumps hand
    /// their queues to a new engine over `io` (the data plane with that
    /// network's key), the addresses and routes become the new node's, the
    /// system resolver's split domains follow and an exit node's DNS
    /// forwarder moves to the new overlay address. No exit node is used
    /// until the caller routes internet traffic again
    /// ([`Tunnel::route_exit`]).
    ///
    /// # Errors
    ///
    /// [`TunnelError`] when the interface cannot be reconfigured or no
    /// queue is left; the tunnel should then be closed.
    pub(crate) async fn retarget(&mut self, io: I, to: Retarget<'_>) -> Result<(), TunnelError> {
        self.stop_pumps.send_replace(true);
        let mut readers = std::collections::BTreeMap::new();
        let mut writers = std::collections::BTreeMap::new();
        while let Some(done) = self.pumps.join_next().await {
            match done {
                Ok(Some(Half::Reader(index, reader))) => {
                    readers.insert(index, reader);
                }
                Ok(Some(Half::Writer(index, writer))) => {
                    writers.insert(index, writer);
                }
                // A pump that stopped by itself took its half with it.
                Ok(None) | Err(_) => {}
            }
        }
        let queues: Vec<_> = readers
            .into_iter()
            .filter_map(|(index, reader)| writers.remove(&index).map(|w| (index, (reader, w))))
            .collect();
        if queues.is_empty() {
            return Err(TunnelError::NoQueue);
        }
        self.stop_pumps.send_replace(false);
        self.engine = Arc::new(
            Engine::new(
                to.netmap,
                to.aliases,
                self.frames,
                ConntrackConfig::default(),
            )
            .with_gate(GateConfig::default(), self.requests.clone()),
        );
        self.io = Arc::new(io);
        self.node = to.netmap.node;
        self.exit_route.via = None;
        self.exit_route.dns = None;
        self.apply_exit_mode();
        let config = LinkConfig::for_node(
            to.netmap,
            to.aliases,
            Some(IpAddr::V4(STUB_ADDR)),
            self.exit_route.full_tunnel,
        );
        if config.addresses() != self.link_config.addresses()
            && let Some(link) = &mut self.link
        {
            // The stub's address leaves first and comes back after
            // the new alias, so the node's own alias comes first on the
            // interface again: the source of its traffic. The old alias
            // stays meanwhile, as Linux drops a device's IPv4 routes
            // when its last IPv4 address goes.
            let stub = IpAddr::V4(STUB_ADDR);
            let bare = self
                .link_config
                .addresses()
                .iter()
                .filter(|prefix| !prefix.is_ipv6() && prefix.addr() != stub)
                .fold(
                    LinkConfig::for_node(to.netmap, to.aliases, None, self.exit_route.full_tunnel),
                    |bare, kept| bare.address(*kept),
                );
            link.update(&bare).await.map_err(TunnelError::Link)?;
            self.link_config = bare;
        }
        self.update_link(config).await?;
        spawn_pumps(
            &mut self.pumps,
            &self.stop_pumps,
            queues,
            &self.engine,
            &self.io,
            &self.failures,
        );
        if let Some(serving) = &mut self.serving
            && serving.forwarding.is_some()
        {
            if let Some(dns) = serving.dns.take() {
                dns.shutdown().await;
            }
            let own = SocketAddr::new(IpAddr::V6(OrgPrefix::device_address(to.netmap.node)), 53);
            match Server::bind(own, Arc::clone(&serving.resolver), exit_dns_limits()).await {
                Ok(server) => serving.dns = Some(server),
                Err(error) => tracing::warn!(
                    error = %error_chain(&error),
                    "exit users' DNS will not be answered"
                ),
            }
            if let ExitServing::Forwarding { users, .. } = &mut serving.state {
                *users = count(to.netmap.access.exit_users.len());
            }
        }
        self.apply_exit_mode();
        self.route_dns(to.domains, to.system_dns).await;
        self.apply_upstreams(to.netmap, to.resolver);
        tracing::info!(interface = %self.interface, "tunnel moved to another network");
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
    /// system's, and the socket bypass follows the default gateway. True
    /// when the node's live sockets must get the socket hook again. A
    /// change of the filter only empties the system's DNS cache.
    pub(crate) async fn host_changed(
        &mut self,
        event: TunnelEvent,
        netmap: &Netmap,
        resolver: &Resolver,
    ) -> bool {
        if event == TunnelEvent::Filter {
            if let Some(applied) = &self.dns
                && let Err(error) = applied.dns.flush().await
            {
                tracing::warn!(
                    error = %error_chain(&error),
                    "cannot empty the system's DNS cache"
                );
            }
            return false;
        }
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
        if event != TunnelEvent::Network {
            return false;
        }
        if let Some(guard) = &mut self.guard
            && let Err(error) = guard.refresh().await
        {
            tracing::warn!(
                error = %error_chain(&error),
                "cannot follow the host's routes; the local network may take traffic out of the tunnel"
            );
        }
        self.bypass.refresh().await
    }

    fn apply_upstreams(&mut self, netmap: &Netmap, resolver: &Resolver) {
        self.apply_exit_upstreams();
        let upstreams = match self.exit_route.dns {
            // Through the exit node, so no query leaves outside the tunnel.
            Some(exit) => Upstreams::from(vec![exit]),
            None => Upstreams::from_node(&netmap.dns, &self.system_upstreams),
        };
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
        if let Some(serving) = self.serving.take() {
            if let Some(dns) = serving.dns {
                dns.shutdown().await;
            }
            if let Some(forwarding) = serving.forwarding
                && let Err(error) = forwarding.revert().await
            {
                tracing::warn!(
                    error = %error_chain(&error),
                    "cannot undo forwarding; the next start retries"
                );
            }
        }
        self.stop_guard().await;
        if let Some(link) = self.link.take()
            && let Err(error) = link.cleanup().await
        {
            tracing::warn!(
                error = %error_chain(&error),
                "cannot remove the tunnel's routes; the next start retries"
            );
        }
        self.bypass.stop().await;
        self.pumps.abort_all();
        while self.pumps.join_next().await.is_some() {}
        self.tasks.abort_all();
        while self.tasks.join_next().await.is_some() {}
        tracing::info!(interface = %self.interface, "tunnel down");
    }
}

fn count(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// Listener limits of the exit node's DNS forwarder: every exit user
/// shares it, so fewer queries in flight than the local stub (each holds
/// a parsed upstream answer).
fn exit_dns_limits() -> ServerConfig {
    ServerConfig {
        max_inflight_udp: 128,
        max_tcp_connections: 32,
        ..ServerConfig::default()
    }
}

/// The exit node's resolver for its users: its overlay address, port 53.
pub(crate) fn exit_resolver(exit: DeviceId) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(OrgPrefix::device_address(exit)), 53)
}

/// The servers the system resolver used besides the stub.
async fn read_upstreams(dns: &SystemDns) -> Vec<SocketAddr> {
    dns.upstreams().await.unwrap_or_else(|error| {
        tracing::warn!(error = %error_chain(&error), "cannot read the system's DNS servers");
        Vec::new()
    })
}

/// One outbound and one inbound pump per queue; a pump that stops by
/// itself reports why on `failures`, one stopped through `stop` hands its
/// queue half back instead.
fn spawn_pumps<I: PacketIo + 'static>(
    pumps: &mut JoinSet<Option<Half>>,
    stop: &watch::Sender<bool>,
    queues: Vec<(usize, (TokioTunReader, TokioTunWriter))>,
    engine: &Arc<Engine>,
    io: &Arc<I>,
    failures: &mpsc::Sender<String>,
) {
    for (index, (mut reader, writer)) in queues {
        let (e, i, report) = (Arc::clone(engine), Arc::clone(io), failures.clone());
        let mut stopped = stop.subscribe();
        pumps.spawn(async move {
            let ended = tokio::select! {
                result = e.run_outbound(&mut reader, &*i) => Some(result),
                _ = stopped.wait_for(|stop| *stop) => None,
            };
            match ended {
                None => Some(Half::Reader(index, reader)),
                Some(result) => {
                    if let Err(error) = result {
                        let _ = report.send(error_chain(&error)).await;
                    }
                    None
                }
            }
        });
        let (e, i, report) = (Arc::clone(engine), Arc::clone(io), failures.clone());
        let mut stopped = stop.subscribe();
        pumps.spawn(async move {
            let ended = tokio::select! {
                result = e.run_inbound(&writer, &*i) => Some(result),
                _ = stopped.wait_for(|stop| *stop) => None,
            };
            match ended {
                None => Some(Half::Writer(index, writer)),
                Some(result) => {
                    let reason = match result {
                        Ok(()) => "the data plane closed".to_owned(),
                        Err(error) => error_chain(&error),
                    };
                    let _ = report.send(reason).await;
                    None
                }
            }
        });
    }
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
    fn exit_dns_runs_on_tight_limits() {
        let limits = exit_dns_limits();
        assert!(limits.max_inflight_udp <= 128);
        assert!(limits.rate_limit.is_some());
        let resolver = ResolverConfig::compact();
        assert!(resolver.cache.max_bytes <= 4 << 20);
        assert!(resolver.forward.max_tcp_answer <= 8_192);
    }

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
        assert_eq!(
            journals.bypass.path(),
            std::path::Path::new("/var/lib/acequia-service/bypass.journal")
        );
    }
}
