//! The daemon: one task owning the node's state (identity, preferences,
//! control session, netmap, tunnel), driven by IPC changes and session
//! events, plus the IPC endpoint serving every local user.
//!
//! - **Start** ([`Daemon::start`]): loads the state directory, serves the
//!   IPC endpoint, and when the node is registered and up, brings the
//!   tunnel up from the held netmap (if any) and starts the control session
//!   with it, so the coordinator answers with a delta. The service manager
//!   is told the daemon is ready when this returns.
//! - **Session events** feed the netmap into the alias table, the packet
//!   engine, the inbound filter, the interface routes, the DNS stub's mesh
//!   zones and the blocklist loader ([`Node::apply_netmap`]); peers' online
//!   state comes from their endpoints. Adding calls of the control session
//!   (peers on demand: `connect`, `lookup`) means a new [`Change`] or a new
//!   event arm here, nothing else.
//! - **Shutdown** ([`Daemon::shutdown`]): saves the netmap, stops the
//!   session, reverts system DNS and removes the routes, addresses and
//!   interface.

mod blocklists;
mod tunnel;
mod view;

use std::sync::Arc;
use std::time::{Duration, Instant};

use acequia_core::{AliasTable, DeviceName, Netmap, StaticKeypair};
use acequia_dns::{
    FetchConfig, Fetcher, MeshDomains, MeshZones, Resolver, ResolverConfig, Upstreams,
};
use acequia_ipc::{
    CoordinatorTarget, ExitNode, IpcError, Login, LoginState, OperatorName, Preferences,
    PreferencesUpdate, SessionState, SystemDns, TunnelState,
};
use acequia_session::{Credentials, Event, Session, SessionConfig, Stop};
use istmo_plugins::{EndpointError, SystemServer, UserId};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use self::blocklists::{Blocklists, error_chain};
use self::tunnel::{SystemDnsWanted, Tunnel, TunnelParams};
pub(crate) use self::view::Shared;
use self::view::{Core, DnsCore, self_device};
use crate::config::Settings;
use crate::dataplane::DataPlane;
use crate::dns::STUB_ADDR;
use crate::ipc::{IpcHandler, IpcService, access_policy};
use crate::logs::LogRing;
use crate::state::{Identity, Prefs, StateDir, StateError};

/// Interval at which a changed netmap is written to the state directory.
const SAVE_INTERVAL: Duration = Duration::from_secs(10);
/// Changes queued for the daemon task.
const COMMAND_QUEUE: usize = 16;

/// Why the daemon could not start.
#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    /// The state directory could not be read or created.
    #[error(transparent)]
    State(#[from] StateError),
    /// The IPC endpoint could not be served (another instance runs, or the
    /// socket directory is not usable).
    #[error("cannot serve the IPC endpoint")]
    Endpoint(#[source] EndpointError),
}

/// A change requested over IPC.
#[derive(Debug)]
pub(crate) enum Change {
    Up,
    Down,
    Login(Box<Login>),
    Logout,
    SetOperator(Option<OperatorName>),
    SetPreferences(PreferencesUpdate),
}

/// What the daemon task is asked to do.
#[derive(Debug)]
pub(crate) enum Command {
    Change(Change, oneshot::Sender<Result<(), IpcError>>),
    Shutdown(oneshot::Sender<()>),
}

/// The running daemon.
#[derive(Debug)]
pub struct Daemon {
    commands: mpsc::Sender<Command>,
    shared: Arc<Shared>,
    task: JoinHandle<()>,
    server: SystemServer,
    runtime: Handle,
}

impl Daemon {
    /// Starts the daemon on the current tokio runtime (multi-threaded: IPC
    /// handlers block on it from their own threads).
    ///
    /// # Errors
    ///
    /// [`DaemonError`] when the state directory is unusable or the IPC
    /// endpoint cannot be served.
    pub async fn start<D: DataPlane>(
        settings: Settings,
        data_plane: D,
        logs: Arc<LogRing>,
    ) -> Result<Self, DaemonError> {
        let state = StateDir::from(settings.state_dir.clone());
        state.create()?;
        let identity = state.identity()?;
        let prefs = state.prefs()?;
        let held = match &identity {
            Some(identity) => state.netmap(identity.device).unwrap_or_else(|error| {
                tracing::warn!(error = %error_chain(&error), "held netmap ignored");
                None
            }),
            None => None,
        };
        let operator = resolve_operator(&prefs);

        let resolver = Arc::new(Resolver::new(
            ResolverConfig::default(),
            Upstreams::from(Vec::new()),
        ));
        let core = initial_core(identity.as_ref(), &prefs);
        let shared = Arc::new(Shared::new(core, operator, Arc::clone(&resolver), logs));

        let (commands, inbox) = mpsc::channel(COMMAND_QUEUE);
        let runtime = Handle::current();
        let handler = IpcHandler::new(Arc::clone(&shared), commands.clone(), runtime.clone());
        let mut endpoint = acequia_ipc::endpoint();
        #[cfg(unix)]
        if let Some(directory) = &settings.ipc_directory {
            endpoint = endpoint.with_directory(directory);
        }
        let server = endpoint
            .serve_service(access_policy(), IpcService(handler))
            .map_err(DaemonError::Endpoint)?;
        shared.set_publisher(server.publisher());

        let fetcher = Fetcher::new(FetchConfig::new(settings.cache_dir.join("blocklists")))
            .inspect_err(|error| tracing::warn!(%error, "blocklists will not be downloaded"))
            .ok();
        let blocklists = Blocklists::start(fetcher, Arc::clone(&resolver), Arc::clone(&shared));
        let (failures_tx, failures) = mpsc::channel(8);
        let mut node = Node {
            settings,
            state,
            data_plane,
            shared: Arc::clone(&shared),
            resolver,
            blocklists,
            identity,
            prefs,
            pending: None,
            session: None,
            events: None,
            netmap: None,
            aliases: fresh_aliases(),
            tunnel: None,
            netmap_dirty: false,
            failures_tx,
            failures,
        };
        if node.prefs.want_up && node.identity.is_some() {
            if let Some(held) = held {
                tracing::info!(
                    version = held.version.0,
                    peers = held.peers.len(),
                    "resuming from the held netmap"
                );
                node.apply_netmap(Arc::new(held)).await;
            }
            node.connect();
        } else if let Some(held) = held {
            // Down: keep the netmap for the next `up`, without a tunnel.
            node.apply_netmap(Arc::new(held)).await;
        }
        node.shared.publish_state();
        let task = tokio::spawn(node.run(inbox));
        Ok(Self {
            commands,
            shared,
            task,
            server,
            runtime,
        })
    }

    /// The IPC handler, to answer requests without the socket (tests, an
    /// in-process app).
    #[must_use]
    pub fn handler(&self) -> IpcHandler {
        IpcHandler::new(
            Arc::clone(&self.shared),
            self.commands.clone(),
            self.runtime.clone(),
        )
    }

    /// One-line summary for the service manager, updated on every change.
    #[must_use]
    pub fn status_line(&self) -> watch::Receiver<String> {
        self.shared.status_line()
    }

    /// Whether the IPC endpoint still serves.
    #[must_use]
    pub fn is_serving(&self) -> bool {
        self.server.is_serving()
    }

    /// Saves the netmap, stops the session, takes the tunnel down and stops
    /// serving IPC.
    pub async fn shutdown(self) {
        let (done, stopped) = oneshot::channel();
        if self.commands.send(Command::Shutdown(done)).await.is_ok() {
            let _ = stopped.await;
        }
        if let Err(error) = self.task.await {
            tracing::error!(%error, "daemon task failed");
        }
        drop(self.server);
    }
}

/// The operator account of `prefs`, resolved now.
fn resolve_operator(prefs: &Prefs) -> Option<UserId> {
    let name = prefs.operator.as_ref()?;
    UserId::lookup(name.as_str())
        .inspect_err(|error| {
            tracing::warn!(operator = %name, %error, "the operator account does not resolve; only administrators may change state");
        })
        .ok()
}

/// The read model at start.
fn initial_core(identity: Option<&Identity>, prefs: &Prefs) -> Core {
    Core {
        login: identity.map_or(LoginState::LoggedOut, |identity| {
            LoginState::LoggedIn(Box::new(self_device(identity)))
        }),
        want_up: prefs.want_up,
        session: SessionState::Idle,
        tunnel: TunnelState::Down,
        preferences: preferences(prefs),
        operator: prefs.operator.as_ref().map(ToString::to_string),
        last_error: None,
        dns: DnsCore {
            stub: None,
            system: SystemDns::Off,
            domain: identity.map(|identity| identity.domain.clone()),
            names: 0,
            upstreams: Vec::new(),
            blocklists: Vec::new(),
        },
    }
}

/// An alias table that never hands out the stub's address.
fn fresh_aliases() -> AliasTable {
    let mut aliases = AliasTable::default();
    if let Err(error) = aliases.reserve(STUB_ADDR) {
        tracing::error!(%error, "cannot reserve the DNS stub address in the alias table");
    }
    aliases
}

fn preferences(prefs: &Prefs) -> Preferences {
    Preferences {
        accept_dns: prefs.accept_dns,
        exit_node: prefs.exit_node,
    }
}

/// A login waiting for the coordinator's registration.
#[derive(Debug)]
struct PendingLogin {
    coordinator: CoordinatorTarget,
}

/// What woke the daemon task.
enum Wake {
    Command(Option<Command>),
    Session(Option<Event>),
    TunnelFailed(Option<String>),
    Save,
}

/// The daemon task's state.
struct Node<D: DataPlane> {
    settings: Settings,
    state: StateDir,
    data_plane: D,
    shared: Arc<Shared>,
    resolver: Arc<Resolver>,
    blocklists: Blocklists,
    identity: Option<Identity>,
    prefs: Prefs,
    pending: Option<PendingLogin>,
    session: Option<Session>,
    events: Option<mpsc::Receiver<Event>>,
    netmap: Option<Arc<Netmap>>,
    aliases: AliasTable,
    tunnel: Option<Tunnel<D::Io>>,
    netmap_dirty: bool,
    failures_tx: mpsc::Sender<String>,
    failures: mpsc::Receiver<String>,
}

impl<D: DataPlane> Node<D> {
    async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        let mut save = tokio::time::interval(SAVE_INTERVAL);
        save.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let wake = tokio::select! {
                command = commands.recv() => Wake::Command(command),
                event = next_event(&mut self.events) => Wake::Session(event),
                failure = self.failures.recv() => Wake::TunnelFailed(failure),
                _ = save.tick() => Wake::Save,
            };
            match wake {
                Wake::Command(None) => {
                    self.stop().await;
                    return;
                }
                Wake::Command(Some(Command::Shutdown(done))) => {
                    self.stop().await;
                    let _ = done.send(());
                    return;
                }
                Wake::Command(Some(Command::Change(change, reply))) => {
                    let result = self.change(change).await;
                    let _ = reply.send(result);
                    self.shared.publish_state();
                }
                Wake::Session(event) => self.on_event(event).await,
                Wake::TunnelFailed(reason) => {
                    let reason = reason.unwrap_or_else(|| "the tunnel stopped".to_owned());
                    tracing::warn!(%reason, "tunnel failed; taking it down");
                    self.close_tunnel().await;
                    self.shared.update(|core| {
                        core.tunnel = TunnelState::Failed {
                            reason: reason.clone(),
                        };
                        core.last_error = Some(reason);
                    });
                    self.shared.publish_state();
                }
                Wake::Save => self.save_netmap(),
            }
        }
    }

    async fn change(&mut self, change: Change) -> Result<(), IpcError> {
        match change {
            Change::Up => {
                if self.identity.is_none() && self.pending.is_none() {
                    return Err(IpcError::NotLoggedIn);
                }
                self.set_want_up(true)?;
                self.connect();
                if self.tunnel.is_none()
                    && let Some(netmap) = self.netmap.clone()
                {
                    self.open_tunnel(&netmap).await;
                }
                Ok(())
            }
            Change::Down => {
                self.set_want_up(false)?;
                self.disconnect().await;
                if self.pending.take().is_some() {
                    self.shared
                        .update(|core| core.login = LoginState::LoggedOut);
                }
                Ok(())
            }
            Change::Login(login) => self.login(*login).await,
            Change::Logout => self.logout().await,
            Change::SetOperator(name) => {
                let user = name
                    .as_ref()
                    .map(|name| {
                        UserId::lookup(name.as_str())
                            .map_err(|_| IpcError::Invalid(format!("no local account `{name}`")))
                    })
                    .transpose()?;
                self.prefs.operator.clone_from(&name);
                self.save_prefs()?;
                self.shared.set_operator(user);
                self.shared
                    .update(|core| core.operator = name.as_ref().map(ToString::to_string));
                tracing::info!(operator = ?name.as_ref().map(OperatorName::as_str), "operator changed");
                Ok(())
            }
            Change::SetPreferences(update) => {
                if let Some(exit_node) = update.exit_node {
                    self.prefs.exit_node = match exit_node {
                        ExitNode::None => None,
                        ExitNode::Device(device) => Some(device),
                    };
                }
                let dns_changed = update
                    .accept_dns
                    .is_some_and(|accept| accept != self.prefs.accept_dns);
                if let Some(accept) = update.accept_dns {
                    self.prefs.accept_dns = accept;
                }
                self.save_prefs()?;
                let prefs = preferences(&self.prefs);
                self.shared.update(|core| core.preferences = prefs);
                if dns_changed {
                    self.refresh_system_dns().await;
                }
                Ok(())
            }
        }
    }

    async fn login(&mut self, login: Login) -> Result<(), IpcError> {
        if self.identity.is_some() {
            return Err(IpcError::AlreadyLoggedIn);
        }
        let coordinator = login
            .coordinator
            .or(self.settings.coordinator)
            .ok_or_else(|| {
                IpcError::Invalid(
                    "no coordinator: pass its address and key or set [coordinator] in the service configuration"
                        .to_owned(),
                )
            })?;
        let name = login
            .name
            .or_else(|| self.settings.device_name.clone())
            .ok_or_else(|| {
                IpcError::Invalid(
                    "no device name: pass one or set device_name in the service configuration"
                        .to_owned(),
                )
            })?;
        // A login already in progress is replaced.
        self.disconnect().await;
        let keypair = self.keypair()?;
        self.start_session(
            coordinator,
            keypair,
            Credentials::Invite {
                code: login.code,
                name: name.clone(),
            },
            None,
        );
        self.pending = Some(PendingLogin { coordinator });
        self.set_want_up(true)?;
        self.shared.update(|core| {
            core.login = LoginState::Registering;
            core.last_error = None;
        });
        tracing::info!(name = %name, coordinator = %coordinator.address, "registering with an invite code");
        Ok(())
    }

    async fn logout(&mut self) -> Result<(), IpcError> {
        self.disconnect().await;
        self.pending = None;
        self.state.forget().map_err(|error| failed(&error))?;
        self.identity = None;
        self.netmap = None;
        self.netmap_dirty = false;
        self.aliases = fresh_aliases();
        self.resolver.set_zones(MeshZones::default());
        self.blocklists.pin(&std::collections::BTreeSet::new());
        self.set_want_up(false)?;
        self.shared.clear_netmap();
        self.shared.update(|core| {
            core.login = LoginState::LoggedOut;
            core.last_error = None;
            core.dns.domain = None;
            core.dns.names = 0;
        });
        self.shared.publish_peers();
        tracing::info!("logged out; device identity removed");
        Ok(())
    }

    fn set_want_up(&mut self, up: bool) -> Result<(), IpcError> {
        if self.prefs.want_up != up {
            self.prefs.want_up = up;
            self.save_prefs()?;
        }
        self.shared.update(|core| core.want_up = up);
        Ok(())
    }

    fn save_prefs(&self) -> Result<(), IpcError> {
        self.state
            .save_prefs(&self.prefs)
            .map_err(|error| failed(&error))
    }

    fn keypair(&self) -> Result<StaticKeypair, IpcError> {
        self.state
            .device_key()
            .load_or_create()
            .map_err(|error| failed(&error))
    }

    /// Starts the session of the registered device, unless one runs.
    fn connect(&mut self) {
        if self.session.is_some() {
            return;
        }
        let Some(identity) = &self.identity else {
            return;
        };
        let keypair = match self.keypair() {
            Ok(keypair) => keypair,
            Err(error) => {
                let reason = error.to_string();
                tracing::error!(%reason, "cannot load the device key");
                self.shared.update(|core| core.last_error = Some(reason));
                return;
            }
        };
        let coordinator = CoordinatorTarget {
            address: identity.coordinator,
            key: identity.coordinator_key,
        };
        let credentials = Credentials::Device {
            device: identity.device,
            org_key: identity.org_key,
        };
        let held = self.netmap.as_deref().cloned();
        self.start_session(coordinator, keypair, credentials, held);
    }

    fn start_session(
        &mut self,
        coordinator: CoordinatorTarget,
        keypair: StaticKeypair,
        credentials: Credentials,
        held: Option<Netmap>,
    ) {
        let tuning = self.settings.session;
        let config = SessionConfig {
            keepalive: tuning.keepalive,
            timeout: tuning.timeout,
            backoff_initial: tuning.backoff_initial,
            backoff_max: tuning.backoff_max,
            ..SessionConfig::new(coordinator.address, coordinator.key, keypair)
        };
        let (session, events) = Session::start(config, credentials, held);
        self.session = Some(session);
        self.events = Some(events);
        self.shared
            .update(|core| core.session = SessionState::Connecting);
    }

    /// Stops the session and takes the tunnel down.
    async fn disconnect(&mut self) {
        self.events = None;
        if let Some(session) = self.session.take() {
            session.shutdown().await;
        }
        self.close_tunnel().await;
        self.shared.update(|core| core.session = SessionState::Idle);
    }

    async fn on_event(&mut self, event: Option<Event>) {
        let Some(event) = event else {
            // The session task ended without a stop event.
            self.session = None;
            self.events = None;
            self.shared.update(|core| core.session = SessionState::Idle);
            self.shared.publish_state();
            return;
        };
        match event {
            Event::Registered(registration) => {
                let Some(pending) = self.pending.take() else {
                    tracing::warn!("registration without a pending login ignored");
                    return;
                };
                let identity = Identity {
                    coordinator: pending.coordinator.address,
                    coordinator_key: pending.coordinator.key,
                    device: registration.record.id(),
                    org_key: registration.org_key,
                    domain: registration.domain.clone(),
                    name: registration.record.unverified().name.clone(),
                };
                if let Err(error) = self.state.save_identity(&identity) {
                    tracing::error!(error = %error_chain(&error), "cannot save the device identity");
                }
                tracing::info!(device = %identity.device, name = %identity.name, domain = %identity.domain, "device registered");
                let device = self_device(&identity);
                let domain = identity.domain.clone();
                self.identity = Some(identity);
                self.shared.update(|core| {
                    core.login = LoginState::LoggedIn(Box::new(device));
                    core.dns.domain = Some(domain);
                });
            }
            Event::Connected { record, .. } => {
                let name = record.unverified().name.clone();
                self.rename(name);
                self.shared
                    .update(|core| core.session = SessionState::Connected);
                self.report_endpoints().await;
            }
            Event::Netmap { netmap, .. } => self.apply_netmap(netmap).await,
            // Peers on demand are not wired into the tunnel yet: the netmap
            // carries every outbound peer within the default budget, and
            // devices connecting in are not admitted until they are.
            Event::Incoming(_) => {
                tracing::debug!("incoming connection not handled yet");
                return;
            }
            Event::OnDemand(_) => return,
            Event::PeerEndpoints(update) => {
                if let Some(tunnel) = &self.tunnel {
                    self.data_plane.peer_endpoints(tunnel.io(), &update);
                }
                if self
                    .shared
                    .set_online(update.peer, !update.endpoints.is_empty())
                {
                    self.shared.publish_peers();
                }
                return;
            }
            Event::Disconnected(reason) => {
                let reason = error_chain(&reason);
                tracing::info!(%reason, "control session disconnected; reconnecting");
                self.shared
                    .update(|core| core.session = SessionState::Disconnected { reason });
            }
            Event::Stopped(stop) => self.on_stop(&stop).await,
        }
        self.shared.publish_state();
    }

    async fn on_stop(&mut self, stop: &Stop) {
        self.session = None;
        self.events = None;
        if matches!(stop, Stop::Shutdown) {
            self.shared.update(|core| core.session = SessionState::Idle);
            return;
        }
        let reason = error_chain(stop);
        if self.pending.take().is_some() {
            tracing::warn!(%reason, "login failed");
            let _ = self.set_want_up(false);
            self.shared.update(|core| {
                core.login = LoginState::LoggedOut;
                core.session = SessionState::Idle;
                core.last_error = Some(format!("login failed: {reason}"));
            });
            return;
        }
        tracing::error!(%reason, "the coordinator refused this device; the tunnel is down");
        self.close_tunnel().await;
        self.shared.update(|core| {
            core.session = SessionState::Stopped {
                reason: reason.clone(),
            };
            core.last_error = Some(reason);
        });
    }

    fn rename(&mut self, name: DeviceName) {
        let Some(identity) = &mut self.identity else {
            return;
        };
        if identity.name == name {
            return;
        }
        tracing::info!(from = %identity.name, to = %name, "device renamed by the coordinator");
        identity.name = name.clone();
        if let Err(error) = self.state.save_identity(identity) {
            tracing::error!(error = %error_chain(&error), "cannot save the device identity");
        }
        self.shared.update(|core| {
            if let LoginState::LoggedIn(device) = &mut core.login {
                device.name = name;
            }
        });
    }

    async fn report_endpoints(&self) {
        let (Some(session), Some(tunnel)) = (&self.session, &self.tunnel) else {
            return;
        };
        let endpoints = self.data_plane.local_endpoints(tunnel.io());
        if !endpoints.is_empty() && session.report_endpoints(endpoints).await.is_err() {
            tracing::debug!("endpoints not reported: the session ended");
        }
    }

    fn domains(&self) -> Option<MeshDomains> {
        self.identity
            .as_ref()
            .map(|identity| MeshDomains::new(identity.device.org(), identity.domain.clone()))
    }

    /// Applies a netmap to every consumer.
    async fn apply_netmap(&mut self, netmap: Arc<Netmap>) {
        let Some(identity) = &self.identity else {
            tracing::warn!("netmap before registration ignored");
            return;
        };
        if netmap.node != identity.device {
            tracing::warn!("netmap of another device ignored");
            return;
        }
        let name = identity.name.clone();
        let domain = identity.domain.clone();
        let Some(domains) = self.domains() else {
            return;
        };
        self.aliases.sync_netmap(&netmap, Instant::now());
        let zones = MeshZones::build(&netmap, Some(&name), &domains, &self.aliases);
        let names = u32::try_from(zones.len()).unwrap_or(u32::MAX);
        self.resolver.set_zones(zones);
        self.blocklists.pin(&netmap.dns.blocklists);
        self.shared.set_netmap(&netmap, &self.aliases, &domain);
        self.shared.update(|core| core.dns.names = names);
        self.netmap = Some(Arc::clone(&netmap));
        self.netmap_dirty = true;
        tracing::info!(
            version = netmap.version.0,
            peers = netmap.peers.len(),
            rules = netmap.rules.len(),
            "netmap applied"
        );

        if !self.prefs.want_up {
            return;
        }
        let wanted = self.system_dns_wanted();
        if let Some(tunnel) = &mut self.tunnel {
            let updated = tunnel
                .update(&netmap, &self.aliases, &domains, &self.resolver, wanted)
                .await;
            if let Err(error) = updated {
                let reason = error_chain(&error);
                tracing::error!(%reason, "cannot reconfigure the tunnel; taking it down");
                self.close_tunnel().await;
                self.shared.update(|core| {
                    core.tunnel = TunnelState::Failed {
                        reason: reason.clone(),
                    };
                    core.last_error = Some(reason);
                });
            } else {
                let upstreams = tunnel.upstreams();
                self.shared.update(|core| core.dns.upstreams = upstreams);
            }
        } else {
            self.open_tunnel(&netmap).await;
        }
        self.shared.publish_peers();
    }

    fn system_dns_wanted(&self) -> SystemDnsWanted {
        SystemDnsWanted {
            configure: self.settings.dns.system && self.prefs.accept_dns,
            default_route: self.settings.dns.default_route,
        }
    }

    async fn open_tunnel(&mut self, netmap: &Arc<Netmap>) {
        let (Some(identity), Some(domains)) = (&self.identity, self.domains()) else {
            return;
        };
        let device = identity.device;
        let result = match self.keypair() {
            Err(error) => Err(error.to_string()),
            Ok(keypair) => match self.data_plane.attach(device, &keypair) {
                Err(error) => Err(error_chain(&error)),
                Ok(io) => {
                    let params = TunnelParams {
                        settings: &self.settings.tunnel,
                        netmap,
                        aliases: &self.aliases,
                        domains: &domains,
                        resolver: &self.resolver,
                        system_dns: self.system_dns_wanted(),
                        failures: self.failures_tx.clone(),
                    };
                    Tunnel::open(params, io)
                        .await
                        .map_err(|error| error_chain(&error))
                }
            },
        };
        match result {
            Ok(tunnel) => {
                let interface = tunnel.interface().to_owned();
                let (stub, system, upstreams) =
                    (tunnel.stub(), tunnel.system_dns(), tunnel.upstreams());
                self.shared.set_engine(Some(Arc::clone(tunnel.engine())));
                self.tunnel = Some(tunnel);
                self.shared.update(|core| {
                    core.tunnel = TunnelState::Up { interface };
                    core.dns.stub = stub;
                    core.dns.system = system;
                    core.dns.upstreams = upstreams;
                });
                self.report_endpoints().await;
            }
            Err(reason) => {
                tracing::error!(%reason, "cannot bring the tunnel up");
                self.shared.update(|core| {
                    core.tunnel = TunnelState::Failed {
                        reason: reason.clone(),
                    };
                    core.last_error = Some(reason);
                });
            }
        }
    }

    async fn refresh_system_dns(&mut self) {
        let wanted = self.system_dns_wanted();
        let domains = self.domains();
        let (Some(tunnel), Some(netmap), Some(domains)) = (&mut self.tunnel, &self.netmap, domains)
        else {
            return;
        };
        tunnel
            .set_system_dns(wanted, &domains, netmap, &self.resolver)
            .await;
        let (system, upstreams) = (tunnel.system_dns(), tunnel.upstreams());
        self.shared.update(|core| {
            core.dns.system = system;
            core.dns.upstreams = upstreams;
        });
    }

    async fn close_tunnel(&mut self) {
        if let Some(tunnel) = self.tunnel.take() {
            self.shared.set_engine(None);
            tunnel.close().await;
        }
        // Reports of pumps that stopped meanwhile are stale now.
        while self.failures.try_recv().is_ok() {}
        self.shared.update(|core| {
            if matches!(core.tunnel, TunnelState::Up { .. }) {
                core.tunnel = TunnelState::Down;
            }
            core.dns.stub = None;
            core.dns.system = SystemDns::Off;
        });
    }

    fn save_netmap(&mut self) {
        if !self.netmap_dirty {
            return;
        }
        if let Some(netmap) = &self.netmap
            && let Err(error) = self.state.save_netmap(netmap)
        {
            tracing::warn!(error = %error_chain(&error), "cannot save the netmap");
            return;
        }
        self.netmap_dirty = false;
    }

    async fn stop(&mut self) {
        self.save_netmap();
        self.events = None;
        if let Some(session) = self.session.take() {
            session.shutdown().await;
        }
        self.close_tunnel().await;
        tracing::info!("daemon stopped");
    }
}

/// The next session event, or never when there is no session.
async fn next_event(events: &mut Option<mpsc::Receiver<Event>>) -> Option<Event> {
    match events {
        Some(events) => events.recv().await,
        None => std::future::pending().await,
    }
}

fn failed(error: &StateError) -> IpcError {
    let reason = error_chain(error);
    tracing::error!(%reason, "state change failed");
    IpcError::Failed(reason)
}
