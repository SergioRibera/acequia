//! The node's task: the only writer of its state, driven by the app's
//! changes, session events, the engine's peer requests and timers.

mod networks;

use std::collections::HashSet;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use acequia_core::control::admin::{AdminCall, AdminEvent, AdminReply, Notice};
use acequia_core::control::{
    Approval, DnsFilterLock, Incoming, LookupKey, OnDemandPeer, PeerEndpoints, Reauthentication,
    Suspension,
};
use acequia_core::{
    CoordinatorEndpoint, CoordinatorKey, DeviceId, DeviceName, DevicePublicKey, OrgDomain, OrgId,
    OrgName, OrgPrefix, Peer, StaticKeypair,
};
use acequia_dns::{MeshDomains, MeshLookup, Resolver, Upstreams};
use acequia_ipc::tunnel::StartOptions;
use acequia_ipc::{
    CoordinatorTarget, ExitNode, ExitStatus, ExitUse, IpcError, Login, LoginState, Preferences,
    Request, SessionState, SystemDns, TunnelState,
};
use acequia_session::{
    CoordinatorResolver, Credentials, Event, Held, Session, SessionConfig, Stop,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinSet;

use super::{InterfacePlan, NodeConfig, NodeError, TunnelHost};
use crate::account::PendingJoin;
use crate::dataplane::{Attach, DataPlane, KEY_OVERLAP, RelayTarget};
use crate::dns::{LOCAL_QUERY_QUEUE, LocalDns};
use crate::engine::{Engine, PeerRequest, QueueReader as _};
use crate::exit::ExitMode;
use crate::logs::LogRing;
use crate::mesh::Mesh;
use crate::posture::{DeviceChecks, PostureProbe, report_posture};
use crate::requests::{Answer, Connected, LazyNames, NAME_QUEUE, NameQuery, PeerRequests};
use crate::state::networks::{NetworkStore, SavedNetwork, Standing};
use crate::state::{DeviceKeys, DnsFilterLockFile, Identity, StateDir};
use crate::status::{Core, DnsCore, EventSink, Shared, StandingTold, self_device};
use crate::view::ViewChanges;

/// Interval at which a changed netmap and pairs are written, and traffic
/// is reported to keep on-demand pairs alive.
const SAVE_INTERVAL: Duration = Duration::from_secs(10);
/// Interval at which packets waiting too long for a peer are released.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// How long stopping the control session waits for its task.
const SESSION_STOP_WAIT: Duration = Duration::from_secs(1);
/// Connects and lookups the engine may queue.
const PEER_REQUEST_QUEUE: usize = 256;

/// What the user chose for the device, kept in the state directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Prefs {
    /// Connect while the tunnel runs.
    want_up: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Self { want_up: true }
    }
}

/// The saved `want_up` of the device in `root`; on when unreadable.
pub(super) fn saved_want_up(root: &StateDir) -> bool {
    root.prefs::<Prefs>().map_or(true, |prefs| prefs.want_up)
}

/// The coordinators saved for the network in `state`, tried after the
/// one its identity names; none when the file cannot be read.
fn known_coordinators(state: &StateDir) -> Vec<CoordinatorEndpoint> {
    state.coordinators().unwrap_or_else(|error| {
        tracing::warn!(%error, "the saved coordinators are not used");
        Vec::new()
    })
}

/// The key the network's coordinators announced they rotate to, unless it
/// is `pinned` already; none when the file cannot be read.
pub(super) fn next_coordinator_key(
    state: &StateDir,
    pinned: CoordinatorKey,
) -> Option<CoordinatorKey> {
    state
        .next_coordinator_key()
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "the saved next coordinator key is not used");
            None
        })
        .filter(|next| *next != pinned)
}

/// What the user chose for one network, kept in its directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NetworkPrefs {
    /// Answer every name, not only mesh names (Android sends the stub
    /// every name either way).
    accept_dns: bool,
    /// The exit node of that organization the device's internet traffic
    /// goes through.
    exit_node: Option<DeviceId>,
}

/// The read model of a node that has not connected yet.
fn initial_core(identity: Option<&Identity>, prefs: &Prefs, net: &NetworkPrefs) -> Core {
    Core {
        login: identity.map_or(LoginState::LoggedOut, |identity| {
            LoginState::LoggedIn(Box::new(self_device(identity)))
        }),
        want_up: prefs.want_up,
        session: SessionState::Idle,
        tunnel: TunnelState::Down,
        preferences: preferences(net),
        operator: None,
        last_error: None,
        join_error: None,
        enroll_error: None,
        dns: DnsCore {
            stub: Some(crate::dns::stub_socket()),
            system: SystemDns::Off,
            domain: identity.map(|identity| identity.domain.clone()),
            names: 0,
            upstreams: Vec::new(),
            blocklists: Vec::new(),
        },
        exit: ExitStatus::default(),
        networks: acequia_ipc::Networks::default(),
        switch: None,
        locked: false,
    }
}

/// What the read model shows of `net`.
const fn preferences(net: &NetworkPrefs) -> Preferences {
    Preferences {
        accept_dns: net.accept_dns,
        exit_node: net.exit_node,
    }
}

/// Where the node's internet traffic goes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct ExitRoute {
    /// The exit node it goes through; `None` drops it in the engine.
    via: Option<DeviceId>,
    /// The tunnel takes the default routes (an exit node in use, or the
    /// kill switch holding traffic while it is gone).
    full_tunnel: bool,
}

/// The resolver an exit node answers its users on: its overlay address.
fn exit_resolver(exit: DeviceId) -> SocketAddr {
    SocketAddr::new(IpAddr::V6(OrgPrefix::device_address(exit)), 53)
}

impl Default for NetworkPrefs {
    fn default() -> Self {
        Self {
            accept_dns: true,
            exit_node: None,
        }
    }
}

/// What the node's task is asked to do.
#[derive(Debug)]
pub(super) enum Command {
    /// A change from the app: `Up`, `Down`, `Login`, `Logout`,
    /// `SetPreferences` and the saved-network requests.
    Request(Request, oneshot::Sender<Result<(), IpcError>>),
    /// A join from a link: the login it amounts to, the organization
    /// name the link claims (the new network's label) and the
    /// coordinators it names.
    Join(
        Box<Login>,
        Option<OrgName>,
        Vec<CoordinatorEndpoint>,
        oneshot::Sender<Result<(), IpcError>>,
    ),
    /// A registration without an invite and the coordinators its open
    /// link names (none when it named a coordinator by address).
    Enroll(
        Box<acequia_ipc::EnrollRequest>,
        Vec<CoordinatorEndpoint>,
        oneshot::Sender<Result<(), IpcError>>,
    ),
    Admin(
        Box<AdminCall>,
        oneshot::Sender<Result<AdminReply, IpcError>>,
    ),
    /// A login call relayed for the app.
    Login(
        Box<crate::account::LoginCommand>,
        oneshot::Sender<Result<acequia_ipc::Reply, IpcError>>,
    ),
    NetworkChanged(Vec<SocketAddr>),
    Shutdown(oneshot::Sender<()>),
}

/// The tunnel while it runs.
struct Running<I> {
    engine: Arc<Engine>,
    io: Arc<I>,
    plan: InterfacePlan,
    route: ExitRoute,
    /// The pumps and the stub inside the tunnel; dropping it stops them.
    pumps: JoinSet<()>,
}

pub(super) struct Driver<D: DataPlane, H: TunnelHost> {
    config: NodeConfig,
    /// The state directory: the device's preferences and `networks/`.
    root: StateDir,
    store: NetworkStore,
    /// The saved networks, as `networks/index` holds them.
    saved: Vec<SavedNetwork>,
    /// Domains of the saved networks that are not active: never
    /// forwarded upstream.
    dormant_domains: Vec<(OrgId, OrgDomain)>,
    active: Option<OrgId>,
    /// The active network's directory, or the one of a registration
    /// under way when none is active.
    state: StateDir,
    data_plane: D,
    host: Arc<H>,
    shared: Arc<Shared>,
    mesh: Mesh,
    identity: Option<Identity>,
    prefs: Prefs,
    net: NetworkPrefs,
    /// The coordinator of a login waiting for its registration.
    pending: Option<PendingJoin>,
    /// The organization name the link of that login claims.
    pending_name: Option<OrgName>,
    /// The switch under way, until its target's session is identified.
    switch: Option<networks::SwitchRun>,
    /// A network registering aside while another one stays active.
    adding: JoinSet<networks::Added>,
    /// Checks of dormant networks waiting for approval.
    checks: JoinSet<networks::Checked>,
    /// Best-effort requests to leave removed networks.
    leaving: JoinSet<()>,
    session: Option<Arc<Session>>,
    identified: bool,
    events: Option<mpsc::Receiver<Event>>,
    tunnel: Option<Running<D::Io>>,
    tunnel_state: watch::Sender<TunnelState>,
    relay: Option<SocketAddr>,
    online: HashSet<DeviceId>,
    /// Peers the coordinator reported without endpoints: no session.
    offline: HashSet<DeviceId>,
    posture: Arc<dyn PostureProbe>,
    /// Makes the posture reporter collect and report again now.
    posture_wake: Arc<Notify>,
    #[cfg(feature = "fetch")]
    blocklists: Option<crate::blocklists::Blocklists>,
    system_upstreams: Vec<SocketAddr>,
    dirty: bool,
    /// The coordinators last written to the active network's state.
    saved_coordinators: Vec<CoordinatorEndpoint>,
    /// How long the data plane goes on with the key being replaced.
    key_overlap: Duration,
    /// The data plane's own endpoints changed.
    endpoints_changed: Arc<Notify>,
    /// Whether this session's coordinator said what it asks of the
    /// person, or passed the point where it would have.
    told: StandingTold,
    failures_tx: mpsc::Sender<String>,
    failures: mpsc::Receiver<String>,
    peer_requests_tx: mpsc::Sender<PeerRequest>,
    peer_requests: mpsc::Receiver<PeerRequest>,
    names: mpsc::Receiver<NameQuery>,
    requests: PeerRequests,
    session_tasks: JoinSet<()>,
    admin_calls: JoinSet<()>,
}

/// What woke the task.
enum Wake {
    Command(Option<Command>),
    Session(Option<Event>),
    TunnelFailed(Option<String>),
    PeerRequest(Option<PeerRequest>),
    Name(Option<NameQuery>),
    Answer(Answer),
    Added(Box<networks::Added>),
    Checked(networks::Checked),
    Unreachable,
    CheckPending,
    Endpoints,
    Save,
    Sweep,
}

impl<D: DataPlane, H: TunnelHost> Driver<D, H> {
    pub(super) fn load(
        config: NodeConfig,
        root: StateDir,
        data_plane: D,
        host: Arc<H>,
        sink: Arc<dyn EventSink>,
        logs: Arc<LogRing>,
        tunnel_state: watch::Sender<TunnelState>,
    ) -> Result<Self, NodeError> {
        let prefs: Prefs = root.prefs()?;
        let store = NetworkStore::of(&root);
        store.create()?;
        let saved = store.index()?;
        // Only the active network is loaded: the others stay files (the
        // iOS extension's memory holds one network's netmap).
        let active = store
            .active()?
            .filter(|org| saved.iter().any(|network| network.id == *org));
        let state = active.map_or_else(|| store.joining(), |org| store.network(org));
        let identity = match active {
            Some(_) => state.identity()?,
            None => None,
        };
        let net: NetworkPrefs = match active {
            Some(_) => state.prefs()?,
            None => NetworkPrefs::default(),
        };
        let resolver = Arc::new(Resolver::new(config.resolver, Upstreams::from(Vec::new())));
        let (names_tx, names) = mpsc::channel(NAME_QUEUE);
        resolver.set_mesh_lookup(Some(
            Arc::new(LazyNames::from(names_tx)) as Arc<dyn MeshLookup>
        ));
        let core = initial_core(identity.as_ref(), &prefs, &net);
        let shared = Arc::new(Shared::new(core, Arc::clone(&resolver), logs));
        shared.analytics().set_limits(config.analytics);
        shared.set_sink(sink);
        #[cfg(feature = "fetch")]
        let blocklists = config
            .blocklists
            .as_ref()
            .map(|settings| start_blocklists(settings, &resolver, &shared));
        let posture = host.posture();
        let (failures_tx, failures) = mpsc::channel(8);
        let (peer_requests_tx, peer_requests) = mpsc::channel(PEER_REQUEST_QUEUE);
        let mut driver = Self {
            config,
            root,
            store,
            saved,
            dormant_domains: Vec::new(),
            active,
            state,
            data_plane,
            host,
            shared,
            mesh: Mesh::new(resolver),
            identity,
            prefs,
            net,
            pending: None,
            pending_name: None,
            switch: None,
            adding: JoinSet::new(),
            checks: JoinSet::new(),
            leaving: JoinSet::new(),
            session: None,
            identified: false,
            events: None,
            tunnel: None,
            tunnel_state,
            relay: None,
            online: HashSet::new(),
            offline: HashSet::new(),
            posture,
            posture_wake: Arc::new(Notify::new()),
            #[cfg(feature = "fetch")]
            blocklists,
            system_upstreams: Vec::new(),
            dirty: false,
            saved_coordinators: Vec::new(),
            key_overlap: KEY_OVERLAP,
            endpoints_changed: Arc::new(Notify::new()),
            told: StandingTold::ALL,
            failures_tx,
            failures,
            peer_requests_tx,
            peer_requests,
            names,
            requests: PeerRequests::default(),
            session_tasks: JoinSet::new(),
            admin_calls: JoinSet::new(),
        };
        driver.publish_networks();
        driver.resume_dns_filter_lock();
        driver.load_held();
        driver.follow_dns_history();
        Ok(driver)
    }

    /// The device's checks, read now.
    pub(super) fn device_checks(&self) -> DeviceChecks {
        DeviceChecks::new(Arc::clone(&self.posture), Arc::clone(&self.posture_wake))
    }

    pub(super) fn shared(&self) -> Arc<Shared> {
        Arc::clone(&self.shared)
    }

    /// A login or join the start asked for went nowhere: the device is
    /// logged out again (the start showed it registering) unless a
    /// session is registering or it already belongs to a network.
    fn refused_at_start(&self, reason: String) {
        let registering = self.pending.is_some();
        self.shared.update(|core| {
            if !registering && matches!(core.login, LoginState::Registering) {
                core.login = LoginState::LoggedOut;
            }
            core.last_error = Some(reason);
        });
    }

    /// The netmap and pairs the device held when it last stopped.
    fn load_held(&mut self) {
        let Some(identity) = &self.identity else {
            return;
        };
        let pairs = self
            .state
            .on_demand(identity.device)
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "held on-demand pairs ignored");
                Vec::new()
            });
        if !pairs.is_empty() {
            self.mesh.peers_mut().upsert_pairs(pairs);
        }
        let netmap = self.state.netmap(identity.device).unwrap_or_else(|error| {
            tracing::warn!(%error, "held netmap ignored");
            None
        });
        if let Some(netmap) = netmap {
            let changes = self.mesh.peers_mut().set_netmap(Arc::new(netmap), None);
            self.follow(&changes);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the task's one select over every source and its dispatch"
    )]
    pub(super) async fn run(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        options: StartOptions,
    ) {
        let login = match (options.login, options.join) {
            (Some(login), _) => Some((login, None, Vec::new())),
            (None, Some(join)) => {
                match CoordinatorResolver::default()
                    .resolve(join.link.coordinators())
                    .await
                {
                    Ok(address) => {
                        let name = join.link.name().cloned();
                        let coordinators = join.link.coordinators().to_vec();
                        Some((join.login(address), name, coordinators))
                    }
                    Err(error) => {
                        let reason = crate::error_chain(&error);
                        tracing::warn!(%reason, "join at start refused");
                        self.refused_at_start(reason);
                        None
                    }
                }
            }
            (None, None) => None,
        };
        if let Some((login, name, coordinators)) = login {
            if let Err(error) = self.login(login, name, coordinators).await {
                tracing::warn!(%error, "login at start refused");
                self.refused_at_start(error.to_string());
            }
        } else if self.prefs.want_up && self.identity.is_some() {
            self.connect();
            self.open_tunnel().await;
        }
        self.shared.publish_state();
        let mut save = tokio::time::interval(SAVE_INTERVAL);
        save.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut pending_checks = tokio::time::interval_at(
            tokio::time::Instant::now() + crate::saved::PENDING_CHECK_INTERVAL,
            crate::saved::PENDING_CHECK_INTERVAL,
        );
        pending_checks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let unreachable_at = self.switch.as_ref().and_then(networks::SwitchRun::alarm);
            let wake = tokio::select! {
                command = commands.recv() => Wake::Command(command),
                Some(added) = self.adding.join_next(), if !self.adding.is_empty() => match added {
                    Ok(added) => Wake::Added(Box::new(added)),
                    Err(_) => continue,
                },
                Some(checked) = self.checks.join_next(), if !self.checks.is_empty() => match checked {
                    Ok(checked) => Wake::Checked(checked),
                    Err(_) => continue,
                },
                Some(_) = self.leaving.join_next(), if !self.leaving.is_empty() => continue,
                () = sleep_until(unreachable_at) => Wake::Unreachable,
                _ = pending_checks.tick() => Wake::CheckPending,
                () = self.endpoints_changed.notified() => Wake::Endpoints,
                event = next_event(&mut self.events) => Wake::Session(event),
                failure = self.failures.recv() => Wake::TunnelFailed(failure),
                request = self.peer_requests.recv() => Wake::PeerRequest(request),
                query = self.names.recv() => Wake::Name(query),
                answer = self.requests.next() => Wake::Answer(answer),
                Some(_) = self.admin_calls.join_next(), if !self.admin_calls.is_empty() => continue,
                Some(_) = self.session_tasks.join_next(), if !self.session_tasks.is_empty() => continue,
                _ = save.tick() => Wake::Save,
                _ = sweep.tick() => Wake::Sweep,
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
                Wake::Command(Some(Command::Request(request, reply))) => {
                    let result = self.change(request).await;
                    let _ = reply.send(result);
                    self.shared.publish_state();
                }
                Wake::Command(Some(Command::Join(login, name, coordinators, reply))) => {
                    let result = self.login(*login, name, coordinators).await;
                    let _ = reply.send(result);
                    self.shared.publish_state();
                }
                Wake::Command(Some(Command::Enroll(request, coordinators, reply))) => {
                    let result = self.enroll(*request, coordinators).await;
                    let _ = reply.send(result);
                    self.shared.publish_state();
                }
                Wake::Added(added) => {
                    self.added(*added).await;
                    self.shared.publish_state();
                }
                Wake::Checked(checked) => self.checked(checked),
                Wake::Unreachable => self.unreachable(),
                Wake::CheckPending => self.check_pending(),
                Wake::Endpoints => self.report_endpoints().await,
                Wake::Command(Some(Command::Admin(call, reply))) => self.admin(call, reply),
                Wake::Command(Some(Command::Login(command, reply))) => {
                    self.login_command(*command, reply);
                }
                Wake::Command(Some(Command::NetworkChanged(upstreams))) => {
                    self.network_changed(upstreams).await;
                }
                Wake::Session(event) => self.on_event(event).await,
                Wake::TunnelFailed(reason) => {
                    let reason = reason.unwrap_or_else(|| "the tunnel stopped".to_owned());
                    tracing::warn!(%reason, "tunnel failed");
                    self.close_tunnel();
                    self.set_tunnel(TunnelState::Failed { reason });
                }
                Wake::PeerRequest(Some(request)) => self.on_peer_request(request).await,
                Wake::Name(Some(query)) => self.on_name(query),
                // The senders live as long as the task.
                Wake::PeerRequest(None) | Wake::Name(None) => {}
                Wake::Answer(answer) => self.on_answer(answer).await,
                Wake::Save => {
                    self.settle_standing();
                    self.save();
                    self.touch().await;
                }
                Wake::Sweep => self.sweep().await,
            }
        }
    }

    async fn change(&mut self, request: Request) -> Result<(), IpcError> {
        match request {
            Request::Up => {
                if self.identity.is_none() && self.pending.is_none() {
                    return Err(IpcError::NotLoggedIn);
                }
                self.set_want_up(true)?;
                self.connect();
                if self.tunnel.is_none() {
                    self.open_tunnel().await;
                }
                Ok(())
            }
            Request::Down => {
                self.set_want_up(false)?;
                self.disconnect().await;
                if self.pending.take().is_some() {
                    self.shared
                        .update(|core| core.login = LoginState::LoggedOut);
                }
                Ok(())
            }
            Request::Login(login) => self.login(*login, None, Vec::new()).await,
            Request::Enroll(request) => self.enroll(*request, Vec::new()).await,
            Request::Logout => self.logout().await,
            Request::SwitchNetwork { id, .. } => self.switch_to(id).await,
            Request::CancelSwitch => self.cancel_switch().await,
            Request::RenameNetwork { id, label } => self.rename_network(id, label),
            Request::RemoveNetwork { id, leave } => self.remove_network(id, leave).await,
            Request::CheckNetwork { id } => self.check_network(id),
            Request::SetPreferences(update) => {
                if let Some(exit_node) = update.exit_node {
                    self.net.exit_node = match exit_node {
                        ExitNode::None => None,
                        ExitNode::Device(device) => {
                            if self.identity.is_none() {
                                return Err(IpcError::NotLoggedIn);
                            }
                            if !self.shared.may_use_exit(device) {
                                return Err(IpcError::Invalid(
                                    "not an exit node this device may use".to_owned(),
                                ));
                            }
                            Some(device)
                        }
                    };
                }
                if let Some(accept) = update.accept_dns {
                    self.net.accept_dns = accept;
                }
                self.save_network_prefs()?;
                let prefs = preferences(&self.net);
                self.shared.update(|core| core.preferences = prefs);
                self.apply_exit().await;
                self.apply_upstreams();
                Ok(())
            }
            Request::Status
            | Request::Peers { .. }
            | Request::Dns
            | Request::Logs { .. }
            | Request::SetOperator { .. }
            | Request::Admin(_)
            | Request::Posture
            | Request::DeviceChecks
            | Request::StopService
            | Request::ExitNodes
            // The node resolves the link and sends the login it amounts to.
            | Request::InspectInvite(_)
            | Request::Join(_)
            | Request::Enrollment(_)
            | Request::LoginStart(_)
            | Request::LinkLogin(_)
            | Request::Networks
            | Request::Ping { .. }
            | Request::Metrics
            | Request::Diagnostics(_)
            | Request::DnsHistory(_)
            | Request::DnsLists
            | Request::DnsRules
            | Request::DnsFilterLock
            | Request::ClearDnsHistory
            | Request::RecordDnsHistory { .. }
            | Request::AnalyticsPreview
            | Request::Updates
            | Request::CheckUpdates
            | Request::InstallUpdate { .. }
            | Request::Reauthentication
            | Request::Suspension
            | Request::LocalNetwork
            | Request::SetLocalNetwork { .. } => Err(IpcError::Malformed),
        }
    }

    fn admin(
        &mut self,
        call: Box<AdminCall>,
        reply: oneshot::Sender<Result<AdminReply, IpcError>>,
    ) {
        let session = match &self.session {
            Some(session) if self.identified => Arc::clone(session),
            _ => {
                let _ = reply.send(Err(IpcError::Offline));
                return;
            }
        };
        if self.admin_calls.len() >= acequia_ipc::MAX_ADMIN_IN_FLIGHT {
            let _ = reply.send(Err(IpcError::Busy));
            return;
        }
        self.admin_calls
            .spawn(crate::account::admin(session, call, reply));
    }

    /// Relays a login call: over the session once registered, else on a
    /// connection of its own with the device key.
    fn login_command(
        &mut self,
        command: crate::account::LoginCommand,
        reply: oneshot::Sender<Result<acequia_ipc::Reply, IpcError>>,
    ) {
        // A call about another organization (an open link or a provider of
        // a network being added) goes aside with the key of that
        // registration.
        let other_network = self.identity.as_ref().is_some_and(|identity| {
            command
                .target()
                .and_then(|target| target.org_key)
                .is_some_and(|org_key| org_key != identity.org_key)
        });
        if let Some(identity) = self.identity.as_ref().filter(|_| !other_network) {
            let session = match &self.session {
                Some(session) if self.identified => Arc::clone(session),
                _ => {
                    let _ = reply.send(Err(IpcError::Offline));
                    return;
                }
            };
            let (domain, org_key) = (identity.domain.clone(), identity.org_key);
            self.admin_calls.spawn(crate::account::login_call(
                session,
                domain,
                org_key,
                command.call(),
                reply,
            ));
            return;
        }
        let Some(target) = command.target() else {
            let _ = reply.send(Err(IpcError::NotLoggedIn));
            return;
        };
        let Some(coordinator) = target.coordinator else {
            let _ = reply.send(Err(IpcError::Invalid(
                "no coordinator: the join link carries its address and key".to_owned(),
            )));
            return;
        };
        let org_key = target.org_key;
        let keypair = match self
            .store
            .joining()
            .device_key()
            .load_or_create()
            .map_err(|error| failed(&error))
        {
            Ok(keypair) => keypair,
            Err(error) => {
                let _ = reply.send(Err(error));
                return;
            }
        };
        let config = SessionConfig {
            compact: true,
            socket_hook: self.host.socket_hook(),
            ..SessionConfig::new(coordinator.address, coordinator.key, keypair)
        };
        self.admin_calls.spawn(crate::account::ask_unregistered(
            config,
            org_key,
            command.call(),
            reply,
        ));
    }

    /// Registers without an invite, through `coordinators` once the
    /// first one answered.
    async fn enroll(
        &mut self,
        request: acequia_ipc::EnrollRequest,
        coordinators: Vec<CoordinatorEndpoint>,
    ) -> Result<(), IpcError> {
        self.admits_network(request.target.org_key)?;
        let coordinator = request.target.coordinator.ok_or_else(|| {
            IpcError::Invalid("no coordinator: the join link carries its address and key".into())
        })?;
        let name = request
            .name
            .ok_or_else(|| IpcError::Invalid("no device name".to_owned()))?;
        let org_key = request.target.org_key;
        let credentials = Credentials::Enroll {
            via: request.via,
            name: name.clone(),
            org_key,
        };
        if self.identity.is_some() {
            let pending = PendingJoin {
                coordinator,
                org_key,
            };
            return self.add_aside(&pending, credentials, None, request.activate, coordinators);
        }
        self.disconnect().await;
        let keypair = self.keypair()?;
        self.start_session(
            coordinator,
            &keypair.into(),
            credentials,
            Held::default(),
            coordinators,
        );
        self.pending = Some(PendingJoin {
            coordinator,
            org_key,
        });
        self.pending_name = None;
        self.set_want_up(true)?;
        self.shared.update(|core| {
            core.login = LoginState::Registering;
            core.last_error = None;
            core.join_error = None;
            core.enroll_error = None;
        });
        tracing::info!(name = %name, "registering without an invite");
        Ok(())
    }

    async fn login(
        &mut self,
        login: Login,
        org_name: Option<OrgName>,
        coordinators: Vec<CoordinatorEndpoint>,
    ) -> Result<(), IpcError> {
        self.admits_network(login.org_key)?;
        let coordinator = login.coordinator.ok_or_else(|| {
            IpcError::Invalid("no coordinator: the invite link carries its address and key".into())
        })?;
        let name = login
            .name
            .ok_or_else(|| IpcError::Invalid("no device name".to_owned()))?;
        let credentials = Credentials::Invite {
            code: login.code,
            name: name.clone(),
            org_key: login.org_key,
        };
        let pending = PendingJoin {
            coordinator,
            org_key: login.org_key,
        };
        if self.identity.is_some() {
            return self.add_aside(
                &pending,
                credentials,
                org_name,
                login.activate,
                coordinators,
            );
        }
        self.disconnect().await;
        let keypair = self.keypair()?;
        self.start_session(
            coordinator,
            &keypair.into(),
            credentials,
            Held::default(),
            coordinators,
        );
        self.pending = Some(pending);
        self.pending_name = org_name;
        self.set_want_up(true)?;
        self.shared.update(|core| {
            core.login = LoginState::Registering;
            core.last_error = None;
            core.join_error = None;
        });
        tracing::info!(name = %name, "registering with an invite code");
        Ok(())
    }

    /// Removes the active network without asking its coordinator, or
    /// cancels the first registration under way.
    async fn logout(&mut self) -> Result<(), IpcError> {
        if let Some(active) = self.active {
            return self.remove_network(active, false).await;
        }
        self.disconnect().await;
        self.pending = None;
        self.pending_name = None;
        self.store
            .discard_joining()
            .map_err(|error| failed(&error))?;
        self.leave_network_state();
        self.set_want_up(false)?;
        tracing::info!("registration cancelled");
        Ok(())
    }

    /// Forgets the active network's identity, view and read model: the
    /// device is in no network.
    fn leave_network_state(&mut self) {
        self.identity = None;
        self.state = self.store.joining();
        self.net = NetworkPrefs::default();
        self.mesh.clear();
        self.online.clear();
        self.offline.clear();
        self.dirty = false;
        #[cfg(feature = "fetch")]
        if let Some(lists) = &self.blocklists {
            lists.clear();
        }
        self.shared.clear_netmap();
        self.shared.clear_standing();
        self.shared.update(|core| {
            core.login = LoginState::LoggedOut;
            core.last_error = None;
            core.dns.domain = None;
            core.dns.names = 0;
            core.dns.blocklists = Vec::new();
            core.preferences = preferences(&NetworkPrefs::default());
            core.exit = ExitStatus::default();
        });
        self.shared.publish_peers();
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
        self.root
            .save_prefs(&self.prefs)
            .map_err(|error| failed(&error))
    }

    fn save_network_prefs(&self) -> Result<(), IpcError> {
        if self.active.is_none() {
            return Ok(());
        }
        self.state
            .save_prefs(&self.net)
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
        let keys = match self.state.device_keys() {
            Ok(keys) => keys,
            Err(error) => {
                tracing::error!(%error, "cannot load the device key");
                self.shared
                    .update(|core| core.last_error = Some(error.to_string()));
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
        let held = Held {
            netmap: self.mesh.peers().held().cloned(),
            on_demand: self.mesh.peers().pairs().cloned().collect(),
        };
        let coordinators = known_coordinators(&self.state);
        self.saved_coordinators.clone_from(&coordinators);
        self.start_session(coordinator, &keys, credentials, held, coordinators);
    }

    fn start_session(
        &mut self,
        coordinator: CoordinatorTarget,
        keys: &DeviceKeys,
        credentials: Credentials,
        held: Held,
        coordinators: Vec<CoordinatorEndpoint>,
    ) {
        let config = keys.configure(SessionConfig {
            coordinators,
            next_coordinator_key: next_coordinator_key(&self.state, coordinator.key),
            outbound_budget: self.config.outbound_budget,
            compact: true,
            socket_hook: self.host.socket_hook(),
            ..SessionConfig::new(coordinator.address, coordinator.key, keys.current.clone())
        });
        let (session, events) = Session::resume(config, credentials, held);
        let session = Arc::new(session);
        let shared = Arc::clone(&self.shared);
        self.session_tasks.spawn(crate::account::forward_notices(
            Arc::clone(&session),
            move |notice| shared.publish_notice(notice),
        ));
        self.session_tasks.spawn(report_posture(
            Arc::clone(&session),
            Arc::clone(&self.shared),
            Arc::clone(&self.posture),
            Arc::clone(&self.posture_wake),
        ));
        #[cfg(feature = "fetch")]
        if let Some(lists) = &self.blocklists {
            self.session_tasks.spawn(
                lists
                    .told()
                    .follow(Arc::clone(&session), Arc::clone(&self.shared)),
            );
        }
        self.session_tasks.spawn(crate::analytics::report_analytics(
            Arc::clone(&session),
            Arc::clone(&self.shared),
        ));
        self.session = Some(session);
        self.identified = false;
        self.events = Some(events);
        self.shared
            .update(|core| core.session = SessionState::Connecting);
    }

    async fn disconnect(&mut self) {
        self.stop_session().await;
        self.close_tunnel();
        self.set_tunnel(TunnelState::Down);
        self.shared.update(|core| core.session = SessionState::Idle);
    }

    async fn stop_session(&mut self) {
        self.events = None;
        self.identified = false;
        self.relay = None;
        self.offer_relay();
        self.requests.abort_all().await;
        self.admin_calls.abort_all();
        while self.admin_calls.join_next().await.is_some() {}
        self.session_tasks.abort_all();
        while self.session_tasks.join_next().await.is_some() {}
        self.shared
            .update_posture(|state| state.required = acequia_core::PostureRequired::default());
        if let Some(session) = self.session.take().and_then(|s| Arc::try_unwrap(s).ok()) {
            // A session still dialing an unreachable coordinator ends on
            // its own once its handle is gone; nothing waits for it.
            if tokio::time::timeout(SESSION_STOP_WAIT, session.shutdown())
                .await
                .is_err()
            {
                tracing::debug!("the control session is still dialing; left to end alone");
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per session event, each short"
    )]
    async fn on_event(&mut self, event: Option<Event>) {
        let Some(event) = event else {
            self.session = None;
            self.identified = false;
            self.events = None;
            self.shared.update(|core| core.session = SessionState::Idle);
            self.shared.publish_state();
            return;
        };
        match event {
            Event::Registered(registration) => {
                let Some(PendingJoin { coordinator, .. }) = self.pending.take() else {
                    tracing::warn!("registration without a pending login ignored");
                    return;
                };
                let identity = Identity {
                    coordinator: coordinator.address,
                    coordinator_key: coordinator.key,
                    device: registration.record.id(),
                    org_key: registration.org_key,
                    domain: registration.domain.clone(),
                    name: registration.record.unverified().name.clone(),
                };
                let org_name = self.pending_name.take();
                if let Err(error) = self.adopt_first(&identity, org_name) {
                    tracing::error!(%error, "cannot save the new network");
                }
                // The registering session already knows the link's
                // coordinators; they are kept with the network.
                self.saved_coordinators.clear();
                self.identity = Some(identity.clone());
                self.save_coordinators();
                tracing::info!(device = %identity.device, "device registered");
                let device = self_device(&identity);
                let domain = identity.domain.clone();
                self.identity = Some(identity);
                self.shared.update(|core| {
                    core.login = LoginState::LoggedIn(Box::new(device));
                    core.dns.domain = Some(domain);
                });
            }
            Event::Connected { record, .. } => {
                self.rename(record.unverified().name.clone());
                self.identified = true;
                self.told = StandingTold::NOTHING;
                self.shared
                    .update(|core| core.session = SessionState::Connected);
                // A device that comes back (from sleep or a lost network) is
                // judged on fresh values.
                self.posture_wake.notify_one();
                self.report_endpoints().await;
                self.switch_up();
            }
            Event::Approval(approval) => {
                tracing::info!(?approval, "approval by the organization's admins");
                self.set_active_standing(match approval {
                    Approval::Pending => Standing::Pending,
                    Approval::Approved => Standing::Ready,
                });
                self.shared.update(|core| {
                    core.session = match approval {
                        Approval::Pending => SessionState::PendingApproval,
                        Approval::Approved => SessionState::Connected,
                    };
                });
            }
            Event::Netmap { netmap, changes } => {
                self.settle_standing();
                let Some(identity) = &self.identity else {
                    return;
                };
                if netmap.node != identity.device {
                    tracing::warn!("netmap of another device ignored");
                    return;
                }
                tracing::info!(
                    version = netmap.version.0,
                    peers = netmap.peers.len(),
                    "netmap applied"
                );
                self.set_active_account(netmap.names.account.clone());
                let changes = self.mesh.peers_mut().set_netmap(netmap, changes.as_ref());
                self.apply_view(&changes).await;
            }
            Event::Incoming(incoming) => {
                self.on_incoming(*incoming).await;
                return;
            }
            Event::OnDemand(changes) => {
                let changes = self.mesh.peers_mut().on_demand(changes);
                self.apply_view(&changes).await;
                return;
            }
            Event::PeerEndpoints(update) => {
                if let Some(tunnel) = &self.tunnel {
                    tunnel.engine.peer_moved(update.peer);
                }
                self.peer_endpoints(&update).await;
                return;
            }
            Event::Relay(address) => {
                self.relay = Some(address);
                self.offer_relay();
                return;
            }
            Event::NextCoordinatorKey(key) => {
                if let Err(error) = self.state.save_next_coordinator_key(Some(key)) {
                    tracing::warn!(%error, "cannot save the next coordinator key");
                }
                return;
            }
            Event::CoordinatorKeyChanged(key) => {
                match self.state.adopt_coordinator_key(key) {
                    Ok(Some(identity)) => self.identity = Some(identity),
                    Ok(None) => {}
                    Err(error) => tracing::warn!(%error, "cannot save the new coordinator key"),
                }
                return;
            }
            Event::KeyRotationDue { overlap } => {
                self.key_overlap = overlap;
                self.announce_next_key().await;
                return;
            }
            Event::NextKeyRefused(_) => {
                if let Err(error) = self.state.drop_next_device_key() {
                    tracing::warn!(%error, "the refused device key is not removed");
                }
                return;
            }
            Event::DeviceKeyChanged(key) => {
                self.device_key_changed(key).await;
                return;
            }
            Event::Reauthentication(state) => {
                self.told.reauthentication = true;
                self.reauthentication(state);
            }
            Event::Suspension(state) => {
                self.told.suspension = true;
                self.shared.set_suspension(state);
            }
            Event::DnsFilterLock(state) => self.keep_dns_filter(state),
            Event::Disconnected(reason) => {
                let reason = crate::error_chain(&reason);
                tracing::info!(%reason, "control session disconnected; reconnecting");
                self.identified = false;
                if let Some(run) = &mut self.switch {
                    run.failed_attempt();
                }
                self.shared
                    .update(|core| core.session = SessionState::Disconnected { reason });
            }
            Event::Stopped(stop) => self.on_stop(&stop).await,
        }
        self.shared.publish_state();
    }

    /// The device's key is due to be replaced: the next one is stored
    /// before the coordinator hears of it.
    async fn announce_next_key(&self) {
        let Some(session) = &self.session else {
            return;
        };
        match self.state.prepare_next_device_key() {
            Ok(next) => {
                if session.rotate_key(next).await.is_err() {
                    tracing::debug!("the next device key waits: the session ended");
                }
            }
            Err(error) => {
                tracing::warn!(%error, "cannot store the next device key; keeping this one");
            }
        }
    }

    /// The coordinator accepted the device with another of its keys: the
    /// data plane follows.
    async fn device_key_changed(&mut self, key: DevicePublicKey) {
        let keys = match self.state.adopt_device_key(key) {
            Ok(keys) => keys,
            Err(error) => {
                // The keys on disk still lead back here.
                tracing::error!(%error, "cannot save the device's new key");
                return;
            }
        };
        let Some(tunnel) = &self.tunnel else {
            return;
        };
        let io = Arc::clone(&tunnel.io);
        if let Err(error) = self
            .data_plane
            .rotate(&io, &keys.current, self.key_overlap)
            .await
        {
            tracing::error!(error = %crate::error_chain(&error), "cannot open the data plane with the new key; restarting the tunnel");
            self.close_tunnel();
            self.open_tunnel().await;
        }
    }

    /// A coordinator that asks for the person's proof, or keeps them
    /// suspended, says so before the first netmap of a session: past it,
    /// silence ends an earlier warning.
    fn settle_standing(&mut self) {
        if self.identified && !self.told.suspension {
            self.told.suspension = true;
            self.shared.set_suspension(Suspension::default());
        }
        if self.identified && !self.told.reauthentication {
            self.told.reauthentication = true;
            self.reauthentication(Reauthentication::default());
        }
    }

    /// What the active network asks of the device's person.
    fn reauthentication(&mut self, state: Reauthentication) {
        if state.expired {
            tracing::warn!(
                "this device's person has to sign in again; it is out of the network until then"
            );
            self.set_active_standing(Standing::NeedsLogin);
        } else if self.active_standing() == Some(Standing::NeedsLogin) {
            self.set_active_standing(Standing::Ready);
        }
        self.shared.set_reauthentication(state);
    }

    async fn on_stop(&mut self, stop: &Stop) {
        self.stop_session().await;
        if matches!(stop, Stop::Shutdown) {
            self.shared.update(|core| core.session = SessionState::Idle);
            return;
        }
        let reason = crate::error_chain(stop);
        if let Some(pending) = self.pending.take() {
            tracing::warn!(%reason, "login failed");
            let _ = self.set_want_up(false);
            self.pending_name = None;
            if let Err(error) = self.store.discard_joining() {
                tracing::warn!(%error, "the refused registration's key is not removed");
            }
            self.shared.update(|core| {
                core.login = LoginState::LoggedOut;
                core.session = SessionState::Idle;
                core.last_error = Some(format!("login failed: {reason}"));
                core.join_error = pending.failure(stop);
                core.enroll_error = PendingJoin::enroll_failure(stop);
            });
            return;
        }
        tracing::error!(%reason, "the coordinator refused this device; the tunnel is down");
        if let Stop::Rejected(rejection) = stop {
            self.set_active_standing(crate::saved::refused(*rejection));
        }
        // A switch to a network that refuses the device ends here.
        if self.switch.take().is_some() {
            self.shared.set_switch(None);
        }
        self.close_tunnel();
        self.set_tunnel(TunnelState::Failed {
            reason: reason.clone(),
        });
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
        identity.name = name.clone();
        if let Err(error) = self.state.save_identity(identity) {
            tracing::error!(%error, "cannot save the device identity");
        }
        self.shared.update(|core| {
            if let LoginState::LoggedIn(device) = &mut core.login {
                device.name = name;
            }
        });
    }

    /// The active organization's domain plus every other saved network's:
    /// names under those have no records here (NXDOMAIN) and are never
    /// forwarded upstream. A dormant domain overlapping one already in is
    /// left out.
    fn domains(&self) -> Option<MeshDomains> {
        let identity = self.identity.as_ref()?;
        let mut domains = MeshDomains::new(identity.device.org(), identity.domain.clone());
        for (org, domain) in &self.dormant_domains {
            if *org == identity.device.org() {
                continue;
            }
            if let Err(error) = domains.insert(*org, domain.clone()) {
                tracing::debug!(%error, "a saved network's domain is not held back");
            }
        }
        Some(domains)
    }

    /// Moves the aliases, names and the read model by `changes`.
    fn follow(&mut self, changes: &ViewChanges) {
        if changes.is_empty() {
            return;
        }
        let (Some(identity), Some(domains)) = (&self.identity, self.domains()) else {
            return;
        };
        let Some(names) = self
            .mesh
            .follow(changes, &identity.name, &domains, Instant::now())
        else {
            return;
        };
        let Some(view) = self.mesh.peers().view() else {
            return;
        };
        #[cfg(feature = "fetch")]
        if (changes.rebuilt || changes.netmap)
            && let Some(lists) = &self.blocklists
        {
            lists.pin(&view.dns.blocklists, &view.dns.allowed);
        }
        let peers = self.mesh.peers();
        self.shared
            .set_netmap(view, self.mesh.aliases(), &identity.domain, |id| {
                peers.is_on_demand(id)
            });
        let names = u32::try_from(names).unwrap_or(u32::MAX);
        self.shared.update(|core| core.dns.names = names);
        self.dirty = true;
    }

    /// Moves every consumer of the view by `changes`, bringing the tunnel
    /// up with the first view.
    async fn apply_view(&mut self, changes: &ViewChanges) {
        if changes.is_empty() {
            return;
        }
        self.follow(changes);
        if self.prefs.want_up {
            if self.tunnel.is_some() {
                self.update_tunnel(changes).await;
            } else {
                self.open_tunnel().await;
            }
        }
        self.apply_exit().await;
        self.shared.publish_peers();
    }

    async fn update_tunnel(&mut self, changes: &ViewChanges) {
        let (Some(view), Some(tunnel)) = (self.mesh.peers().view(), &self.tunnel) else {
            return;
        };
        tunnel.engine.update(view, self.mesh.aliases());
        if !self.reconfigure().await {
            return;
        }
        let Some(tunnel) = &self.tunnel else {
            return;
        };
        let io = Arc::clone(&tunnel.io);
        self.mesh.follow_allowed(&self.data_plane, &io, changes);
        self.admit_connected_in(self.mesh.connected_in(changes));
        self.apply_upstreams();
    }

    async fn open_tunnel(&mut self) {
        let (Some(identity), Some(domains)) = (&self.identity, self.domains()) else {
            return;
        };
        let Some(view) = self.mesh.peers().view() else {
            return;
        };
        let keypair = match self.keypair() {
            Ok(keypair) => keypair,
            Err(error) => {
                self.set_tunnel(TunnelState::Failed {
                    reason: error.to_string(),
                });
                return;
            }
        };
        let socket_hook = self.host.socket_hook();
        let io = match self
            .data_plane
            .attach(Attach {
                node: identity.device,
                keypair: &keypair,
                coordinator: identity.coordinator,
                socket_hook: socket_hook.as_ref(),
                endpoints_changed: Some(&self.endpoints_changed),
            })
            .await
        {
            Ok(io) => Arc::new(io),
            Err(error) => {
                let reason = crate::error_chain(&error);
                tracing::error!(%reason, "cannot start the data plane");
                self.set_tunnel(TunnelState::Failed { reason });
                return;
            }
        };
        let (_, route) = self.exit_plan();
        let plan = self.plan(view, &domains, route);
        let (reader, writer) = match self.host.open(&plan).await {
            Ok(device) => device,
            Err(reason) => {
                tracing::error!(%reason, "the OS refused the tunnel");
                self.set_tunnel(TunnelState::Failed { reason });
                return;
            }
        };
        let engine = Arc::new(
            Engine::new(
                view,
                self.mesh.aliases(),
                reader.frame_format(),
                self.config.conntrack,
            )
            .with_gate(self.config.gate, self.peer_requests_tx.clone())
            .with_batch(self.config.batch),
        );
        engine.set_exit(ExitMode {
            via: route.via,
            serve: None,
        });
        let pumps = spawn_pumps(
            reader,
            writer,
            &engine,
            &io,
            self.mesh.resolver(),
            &self.failures_tx,
        );
        self.shared.set_engine(Some(Arc::clone(&engine)));
        self.shared
            .set_probe(Some(crate::status::Running::probe(&engine, &io)));
        self.tunnel = Some(Running {
            engine,
            io: Arc::clone(&io),
            plan,
            route,
            pumps,
        });
        self.mesh.forget_allowed();
        self.mesh.sync_allowed(&self.data_plane, &io);
        self.offer_relay();
        self.admit_connected_in(self.mesh.all_connected_in());
        let backend = self.host.name().to_owned();
        self.shared
            .update(|core| core.dns.system = SystemDns::Configured { backend });
        self.apply_upstreams();
        self.set_tunnel(TunnelState::Up {
            interface: self.host.name().to_owned(),
        });
        self.report_endpoints().await;
        self.apply_exit().await;
        tracing::info!("tunnel up");
    }

    /// The interface plan of `view` with internet traffic routed as
    /// `route` says.
    fn plan(
        &self,
        view: &acequia_core::Netmap,
        domains: &MeshDomains,
        route: ExitRoute,
    ) -> InterfacePlan {
        let plan = InterfacePlan::for_node(
            view,
            self.mesh.aliases(),
            domains,
            self.config.mtu,
            route.full_tunnel,
        );
        match route.via {
            Some(exit) if !self.config.stub_upstreams_in_tunnel => {
                plan.resolving_through(exit_resolver(exit).ip())
            }
            Some(_) | None => plan,
        }
    }

    /// Where the node's internet traffic goes now, and the route for it:
    /// through the selected exit node while the netmap lists it and the
    /// coordinator did not report it gone; otherwise directly, or with the
    /// kill switch, nowhere.
    fn exit_plan(&self) -> (ExitUse, ExitRoute) {
        let Some(exit) = self.net.exit_node else {
            return (ExitUse::Direct, ExitRoute::default());
        };
        let listed = self.mesh.peers().view().is_some_and(|view| {
            view.access.exits.contains(&exit) && view.peers.contains_key(&exit)
        });
        if !listed || self.offline.contains(&exit) {
            let blocked = self.config.kill_switch;
            let route = ExitRoute {
                via: None,
                full_tunnel: blocked,
            };
            return (ExitUse::Unavailable { exit, blocked }, route);
        }
        let route = ExitRoute {
            via: Some(exit),
            full_tunnel: true,
        };
        (ExitUse::Active { exit }, route)
    }

    /// Moves the running tunnel to the current internet route and
    /// interface plan: the engine's exit, and when the plan changed (an
    /// organization appeared, the default routes came or went) the OS
    /// interface, whose new device the pumps move to. False when the OS
    /// refused and the tunnel is down.
    async fn reconfigure(&mut self) -> bool {
        let (Some(view), Some(domains)) = (self.mesh.peers().view(), self.domains()) else {
            return true;
        };
        let (_, route) = self.exit_plan();
        let plan = self.plan(view, &domains, route);
        let Some(tunnel) = &mut self.tunnel else {
            return true;
        };
        if tunnel.route != route {
            tunnel.route = route;
            tunnel.engine.set_exit(ExitMode {
                via: route.via,
                serve: None,
            });
            tracing::info!(
                via = ?route.via,
                full_tunnel = route.full_tunnel,
                "internet route changed"
            );
        }
        if plan == tunnel.plan {
            return true;
        }
        match self.host.open(&plan).await {
            Ok((reader, writer)) => {
                tunnel.pumps = spawn_pumps(
                    reader,
                    writer,
                    &tunnel.engine,
                    &tunnel.io,
                    self.mesh.resolver(),
                    &self.failures_tx,
                );
                tunnel.plan = plan;
                true
            }
            Err(reason) => {
                tracing::error!(%reason, "cannot reconfigure the tunnel");
                self.close_tunnel();
                self.set_tunnel(TunnelState::Failed { reason });
                false
            }
        }
    }

    /// Follows the selected exit node: routes, engine and resolver, and
    /// tells subscribers (with a notice when the exit node in use comes
    /// or goes).
    async fn apply_exit(&mut self) {
        let (using, _) = self.exit_plan();
        if self.tunnel.is_some() && !self.reconfigure().await {
            return;
        }
        self.apply_upstreams();
        let mut notice = None;
        let mut changed = false;
        self.shared.update(|core| {
            notice = match (&core.exit.using, &using) {
                (ExitUse::Active { exit }, ExitUse::Unavailable { exit: same, .. })
                    if exit == same =>
                {
                    Some(AdminEvent::ExitNodeDown { device: *exit })
                }
                (ExitUse::Unavailable { exit, .. }, ExitUse::Active { exit: same })
                    if exit == same =>
                {
                    Some(AdminEvent::ExitNodeUp { device: *exit })
                }
                _ => None,
            };
            changed = core.exit.using != using;
            core.exit.using = using;
        });
        if let Some(event) = notice {
            tracing::info!(?event, "exit node in use changed state");
            self.shared.publish_notice(Notice::Admin(event));
        }
        if changed {
            self.shared.publish_state();
        }
    }

    fn close_tunnel(&mut self) {
        if self.tunnel.take().is_some() {
            self.shared.set_engine(None);
            self.shared.set_probe(None);
        }
        self.mesh.forget_allowed();
        while self.failures.try_recv().is_ok() {}
        while self.peer_requests.try_recv().is_ok() {}
        self.shared.update(|core| core.dns.system = SystemDns::Off);
    }

    fn set_tunnel(&self, state: TunnelState) {
        if let TunnelState::Failed { reason } = &state {
            let reason = reason.clone();
            self.shared.update(|core| core.last_error = Some(reason));
        }
        let shown = state.clone();
        self.shared.update(|core| core.tunnel = shown);
        self.tunnel_state.send_replace(state);
        self.shared.publish_state();
    }

    /// The stub forwards names outside the mesh to the netmap's resolvers
    /// or the underlay's; with `accept_dns` off only mesh names resolve.
    fn apply_upstreams(&self) {
        let via = self.tunnel.as_ref().and_then(|tunnel| tunnel.route.via);
        let upstreams = match (via, self.net.accept_dns, self.mesh.peers().view()) {
            // Through the exit node, so no query leaves outside the tunnel.
            (Some(exit), _, _) if self.config.stub_upstreams_in_tunnel => {
                Upstreams::from(vec![exit_resolver(exit)])
            }
            (_, true, Some(view)) => Upstreams::from_node(&view.dns, &self.system_upstreams),
            _ => Upstreams::from(Vec::new()),
        };
        let addresses = upstreams.addresses().to_vec();
        self.mesh.resolver().set_upstreams(upstreams);
        self.shared.update(|core| core.dns.upstreams = addresses);
    }

    /// Takes whether the organization keeps the DNS filter on, and turns it
    /// on when it does and the person had it off.
    fn keep_dns_filter(&mut self, lock: DnsFilterLock) {
        let file = DnsFilterLockFile {
            locked: lock.locked,
        };
        if !self.shared.set_dns_filter_lock(lock) {
            // Told again by a new session: an administrator of the machine
            // who turned the filter off since is left alone.
            return;
        }
        if let Err(error) = self.state.save_dns_filter_lock(file) {
            tracing::warn!(%error, "the DNS filter lock is not saved");
        }
        if !self.filter_forced_on() {
            return;
        }
        self.apply_upstreams();
        self.shared.publish_state();
    }

    /// Turns the DNS filter on when the organization keeps it on and it is
    /// off; `true` when it was.
    fn filter_forced_on(&mut self) -> bool {
        if !self.shared.dns_filter_lock().locked || self.net.accept_dns {
            return false;
        }
        tracing::info!("the organization keeps the DNS filter on; turning it on");
        self.net.accept_dns = true;
        if let Err(error) = self.save_network_prefs() {
            tracing::warn!(%error, "the DNS filter's state is not saved");
        }
        let prefs = preferences(&self.net);
        self.shared.update(|core| core.preferences = prefs);
        true
    }

    /// Resumes what the active network's organization last said about the
    /// DNS filter.
    fn resume_dns_filter_lock(&mut self) {
        match self.state.dns_filter_lock() {
            Ok(saved) => {
                self.shared.set_dns_filter_lock(DnsFilterLock {
                    locked: saved.unwrap_or_default().locked,
                });
                self.filter_forced_on();
            }
            Err(error) => {
                tracing::warn!(%error, "the saved DNS filter lock cannot be read");
            }
        }
    }

    async fn network_changed(&mut self, upstreams: Vec<SocketAddr>) {
        self.system_upstreams = upstreams;
        self.apply_upstreams();
        if let Some(tunnel) = &self.tunnel {
            self.data_plane.network_changed(&tunnel.io);
        }
        self.report_endpoints().await;
        self.posture_wake.notify_one();
        self.shared.publish_state();
    }

    async fn report_endpoints(&self) {
        let (Some(session), Some(tunnel)) = (&self.session, &self.tunnel) else {
            return;
        };
        let endpoints = self.data_plane.local_endpoints(&tunnel.io);
        if !endpoints.is_empty() && session.report_endpoints(endpoints).await.is_err() {
            tracing::debug!("endpoints not reported: the session ended");
        }
    }

    fn offer_relay(&self) {
        let (Some(tunnel), Some(identity)) = (&self.tunnel, &self.identity) else {
            return;
        };
        let relay = self.relay.map(|address| RelayTarget {
            address,
            key: identity.coordinator_key,
        });
        self.data_plane.set_relay(&tunnel.io, relay);
    }

    async fn peer_endpoints(&mut self, update: &PeerEndpoints) {
        if let Some(tunnel) = &self.tunnel {
            self.data_plane.peer_endpoints(&tunnel.io, update);
        }
        let online = !update.endpoints.is_empty();
        let reachability_changed = if online {
            self.offline.remove(&update.peer)
        } else {
            self.offline.insert(update.peer)
        };
        // The exit node in use may have come or gone.
        if self.net.exit_node == Some(update.peer) && reachability_changed {
            self.apply_exit().await;
        }
        let changed = if online {
            self.online.insert(update.peer)
        } else {
            self.online.remove(&update.peer)
        };
        if changed && self.shared.set_online(update.peer, online) {
            self.shared.publish_peers();
        }
    }

    fn admit_connected_in(&self, peers: Vec<DeviceId>) {
        let Some(tunnel) = &self.tunnel else {
            return;
        };
        for peer in peers {
            tunnel.engine.admitted(peer);
        }
    }

    fn live_session(&self) -> Option<Arc<Session>> {
        self.session.clone().filter(|_| self.identified)
    }

    async fn on_peer_request(&mut self, request: PeerRequest) {
        match request {
            PeerRequest::Connect(peer) => match self.live_session() {
                Some(session) => self.requests.connect(session, peer),
                None => self.connect_answered(peer, false).await,
            },
            PeerRequest::Lookup(addr) => {
                if !self.lookup(LookupKey::Address(addr), None) {
                    self.address_answered(addr, false).await;
                }
            }
        }
    }

    fn on_name(&mut self, query: NameQuery) {
        let home = self.identity.as_ref().map(|identity| identity.device.org());
        if home != Some(query.org) || !self.mesh.peers().is_lazy() {
            let _ = query.reply.send(false);
            return;
        }
        if let Err(reply) = self.lookup_name(query) {
            let _ = reply.send(false);
        }
    }

    fn lookup_name(&mut self, query: NameQuery) -> Result<(), oneshot::Sender<bool>> {
        match self.live_session() {
            Some(session) => {
                self.requests
                    .lookup(session, LookupKey::Name(query.name), Some(query.reply));
                Ok(())
            }
            None => Err(query.reply),
        }
    }

    fn lookup(&mut self, key: LookupKey, reply: Option<oneshot::Sender<bool>>) -> bool {
        let Some(session) = self.live_session().filter(|_| self.mesh.peers().is_lazy()) else {
            return false;
        };
        self.requests.lookup(session, key, reply);
        true
    }

    async fn on_answer(&mut self, answer: Answer) {
        match answer {
            Answer::Connect { peer, result } => {
                let connected = Connected::from_result(peer, result);
                if !connected.endpoints.is_empty() {
                    self.peer_endpoints(&PeerEndpoints {
                        peer,
                        endpoints: connected.endpoints,
                    })
                    .await;
                }
                self.connect_answered(peer, connected.introduced).await;
            }
            Answer::Lookup { key, result, reply } => {
                let found = match result {
                    Ok(Some(peer)) => self.found(*peer).await,
                    Ok(None) => false,
                    Err(error) => {
                        tracing::debug!(%error, "lookup not answered");
                        false
                    }
                };
                if let LookupKey::Address(addr) = key {
                    self.address_answered(addr, found).await;
                }
                if let Some(reply) = reply {
                    let _ = reply.send(found);
                }
            }
        }
    }

    async fn found(&mut self, peer: Peer) -> bool {
        let id = peer.record.id();
        let in_view = |mesh: &Mesh| {
            mesh.peers()
                .view()
                .is_some_and(|view| view.peers.contains_key(&id))
        };
        if in_view(&self.mesh) {
            return true;
        }
        let inbound = self
            .mesh
            .peers()
            .pairs()
            .find(|pair| pair.peer.record.id() == id)
            .and_then(|pair| pair.inbound.clone());
        let changes = self.mesh.peers_mut().upsert_pairs([OnDemandPeer {
            peer,
            outbound: true,
            inbound,
        }]);
        self.apply_view(&changes).await;
        in_view(&self.mesh)
    }

    async fn connect_answered(&self, peer: DeviceId, introduced: bool) {
        if let Some(tunnel) = &self.tunnel
            && let Err(error) = tunnel.engine.connected(&*tunnel.io, peer, introduced).await
        {
            tracing::debug!(%error, "held packets not sent");
        }
    }

    async fn address_answered(&self, addr: Ipv6Addr, found: bool) {
        if let Some(tunnel) = &self.tunnel
            && let Err(error) = tunnel.engine.looked_up(&*tunnel.io, addr, found).await
        {
            tracing::debug!(%error, "held packets not sent");
        }
    }

    async fn on_incoming(&mut self, incoming: Incoming) {
        let peer = incoming.peer.record.id();
        let changes = self.mesh.peers_mut().incoming(&incoming);
        self.apply_view(&changes).await;
        if !incoming.peer.endpoints.is_empty() {
            self.peer_endpoints(&PeerEndpoints {
                peer,
                endpoints: incoming.peer.endpoints,
            })
            .await;
        }
        self.admit_connected_in(vec![peer]);
    }

    async fn touch(&self) {
        let (Some(session), Some(tunnel)) = (&self.session, &self.tunnel) else {
            return;
        };
        let pairs: HashSet<DeviceId> = self
            .mesh
            .peers()
            .pairs()
            .map(|pair| pair.peer.record.id())
            .collect();
        let touched: Vec<DeviceId> = tunnel
            .engine
            .take_touched()
            .into_iter()
            .filter(|peer| pairs.contains(peer))
            .collect();
        if !touched.is_empty() && session.touch(touched).await.is_err() {
            tracing::debug!("traffic not reported: the session ended");
        }
    }

    async fn sweep(&self) {
        if let Some(tunnel) = &self.tunnel
            && let Err(error) = tunnel.engine.sweep(&*tunnel.io).await
        {
            tracing::debug!(%error, "held packets not sent");
        }
    }

    /// Writes the coordinators the session knows when they changed, so a
    /// restart can reach another replica.
    fn save_coordinators(&mut self) {
        let (Some(session), Some(_)) = (&self.session, &self.identity) else {
            return;
        };
        let known = session.coordinators().borrow().clone();
        if known.is_empty() || known == self.saved_coordinators {
            return;
        }
        match self.state.save_coordinators(&known) {
            Ok(()) => self.saved_coordinators = known,
            Err(error) => tracing::warn!(%error, "cannot save the coordinators"),
        }
    }

    /// Binds the DNS history to the active network's directory.
    pub(super) fn follow_dns_history(&self) {
        let dir = self.active.map(|org| self.store.network(org));
        self.shared.analytics().follow(dir.clone());
        self.shared.dns_history().follow(dir);
    }

    fn save(&mut self) {
        self.save_coordinators();
        self.follow_dns_history();
        self.shared.dns_history().save_if_due();
        self.shared.tick_analytics(self.mesh.peers().view());
        if !self.dirty {
            return;
        }
        let (Some(identity), Some(netmap)) = (&self.identity, self.mesh.peers().held()) else {
            return;
        };
        let saved = self.state.save_netmap(netmap).and_then(|()| {
            self.state
                .save_on_demand(identity.device, self.mesh.peers().pairs())
        });
        match saved {
            Ok(()) => self.dirty = false,
            Err(error) => tracing::warn!(%error, "cannot save the netmap"),
        }
    }

    async fn stop(&mut self) {
        self.save();
        self.shared.dns_history().save();
        self.shared.analytics().save();
        self.stop_session().await;
        self.close_tunnel();
        self.set_tunnel(TunnelState::Down);
        tracing::info!("tunnel node stopped");
    }
}

/// The outbound and inbound pumps of one device, and the stub answering
/// inside it.
fn spawn_pumps<R, W, I>(
    mut reader: R,
    writer: W,
    engine: &Arc<Engine>,
    io: &Arc<I>,
    resolver: &Arc<Resolver>,
    failures: &mpsc::Sender<String>,
) -> JoinSet<()>
where
    R: crate::engine::QueueReader + 'static,
    W: crate::engine::QueueWriter + 'static,
    I: crate::dataplane::PacketIo + 'static,
{
    let mut pumps = JoinSet::new();
    let writer = Arc::new(writer);
    let (queries_tx, queries) = mpsc::channel(LOCAL_QUERY_QUEUE);
    engine.set_local_dns(Some(queries_tx));
    pumps.spawn(LocalDns::new(Arc::clone(resolver)).serve(queries, Arc::clone(&writer)));
    let (e, i, report) = (Arc::clone(engine), Arc::clone(io), failures.clone());
    pumps.spawn(async move {
        if let Err(error) = e.run_outbound(&mut reader, &*i).await {
            let _ = report.send(crate::error_chain(&error)).await;
        }
    });
    let (e, i, report) = (Arc::clone(engine), Arc::clone(io), failures.clone());
    pumps.spawn(async move {
        let reason = match e.run_inbound(&*writer, &*i).await {
            Ok(()) => "the data plane closed".to_owned(),
            Err(error) => crate::error_chain(&error),
        };
        let _ = report.send(reason).await;
    });
    pumps
}

/// The blocklist loader, downloading into the configured cache.
#[cfg(feature = "fetch")]
fn start_blocklists(
    settings: &super::BlocklistConfig,
    resolver: &Arc<Resolver>,
    shared: &Arc<Shared>,
) -> crate::blocklists::Blocklists {
    use crate::blocklists::{BlocklistLimits, Blocklists};
    let fetch = acequia_dns::FetchConfig {
        max_bytes: settings.max_list_bytes,
        destinations: if settings.from_private {
            acequia_dns::Destinations::Any
        } else {
            acequia_dns::Destinations::Public
        },
        ..acequia_dns::FetchConfig::new(settings.cache_dir.clone())
    };
    let fetcher = acequia_dns::Fetcher::new(fetch)
        .inspect_err(|error| tracing::warn!(%error, "blocklists will not be downloaded"))
        .ok();
    let shared = Arc::clone(shared);
    let report = Box::new(move |statuses| {
        shared.update(|core| core.dns.blocklists = statuses);
        shared.publish_state();
    });
    Blocklists::start(
        fetcher,
        BlocklistLimits {
            max_rules: settings.max_rules,
        },
        Arc::clone(resolver),
        report,
    )
}

/// Waits until `at`, or never without one.
async fn sleep_until(at: Option<tokio::time::Instant>) {
    match at {
        Some(at) => tokio::time::sleep_until(at).await,
        None => std::future::pending().await,
    }
}

/// The next session event, or never when there is no session.
async fn next_event(events: &mut Option<mpsc::Receiver<Event>>) -> Option<Event> {
    match events {
        Some(events) => events.recv().await,
        None => std::future::pending().await,
    }
}

fn failed(error: &crate::state::StateError) -> IpcError {
    let reason = crate::error_chain(error);
    tracing::error!(%reason, "state change failed");
    IpcError::Failed(reason)
}

#[cfg(test)]
mod golden {
    //! The phone's `prefs` files are frozen like every state file
    //! (docs/compatibility.md).

    use std::path::PathBuf;

    use acequia_core::golden::{self, Form};
    use serde::Serialize;
    use serde::de::DeserializeOwned;

    use super::{NetworkPrefs, Prefs, StateDir};

    fn check<T: Serialize + DeserializeOwned + Default>(fixture: &str, title: &str) {
        let generated = golden::generate::<T>(None);
        let uncovered: Vec<_> = generated
            .uncovered
            .iter()
            .filter(|reason| !reason.starts_with("WireOrg::Home:"))
            .collect();
        assert!(uncovered.is_empty(), "{uncovered:#?}");
        let saved = |value: &T| {
            let dir = tempfile::tempdir().unwrap();
            let state = StateDir::from(dir.path().to_path_buf());
            state.save_prefs(value).unwrap();
            std::fs::read(dir.path().join("prefs")).unwrap()
        };
        let entries: Vec<_> = generated
            .samples
            .iter()
            .map(|sample| (sample.label.clone(), saved(&sample.value)))
            .collect();
        let reencode = |bytes: &[u8]| {
            let dir = tempfile::tempdir().unwrap();
            let state = StateDir::from(dir.path().to_path_buf());
            state.save_prefs(&T::default()).map_err(|e| e.to_string())?;
            std::fs::write(dir.path().join("prefs"), bytes).map_err(|e| e.to_string())?;
            let value: T = state.prefs().map_err(|e| e.to_string())?;
            Ok(saved(&value))
        };
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden")
            .join(fixture);
        golden::check(&path, title, Form::Hex, &entries, &reencode)
            .unwrap_or_else(|report| panic!("{report}"));
    }

    #[test]
    fn phone_prefs_files() {
        check::<Prefs>(
            "phone_prefs.hex",
            "State file `prefs` of the phone's state directory (acequia-prefs v1).",
        );
        check::<NetworkPrefs>(
            "phone_network_prefs.hex",
            "State file `prefs` of a phone network directory (acequia-prefs v1).",
        );
    }
}
