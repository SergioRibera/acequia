//! The daemon: one task owning the node's state (identity, preferences,
//! control session, netmap and on-demand pairs, tunnel), driven by IPC
//! changes and session events, plus the IPC endpoint serving every local
//! user.
//!
//! - **Start** ([`Daemon::start`]): loads the state directory, serves the
//!   IPC endpoint, and when the node is registered and up, brings the
//!   tunnel up from the held netmap and on-demand pairs (if any) and
//!   resumes the control session with them, so the coordinator answers
//!   with a delta and revalidates the pairs. The service manager is told
//!   the daemon is ready when this returns.
//! - **Session events** move the effective view ([`peers::EffectiveView`]:
//!   the held netmap plus the on-demand pairs) and every consumer of it
//!   ([`Node::apply_view`]): the alias table, the packet engine and its
//!   inbound filter, the interface routes, the DNS stub's mesh records, the
//!   data plane's allowlist, the blocklist loader and the peer list; peers'
//!   online state comes from their endpoints.
//! - **Peers on demand** ([`on_demand`]): the engine asks for a connect on
//!   the first packet of each pair and, on a lazy node, for a lookup of
//!   unknown addresses in the organization; the DNS stub asks for unknown
//!   names. Answers come back to this task, which applies them and
//!   releases the held packets. Devices that connect in arrive as
//!   `Incoming` and are admitted with their rules.
//! - **Host changes** ([`tunnel::TunnelEvent`]): while the tunnel is up,
//!   istmo's network monitor and resolver watcher report changes of the
//!   host; system DNS is re-applied when something else rewrote it, the
//!   stub's upstreams follow the system's, the socket bypass follows the
//!   default gateway and the data plane's endpoints are reported again.
//! - **Exit nodes**: the selected exit node (`SetPreferences`, checked
//!   against the netmap's `access.exits`) takes the node's internet
//!   traffic while the netmap lists it and it is online: default routes
//!   through the tunnel, the session's and the data plane's sockets kept
//!   out of them by socket ([`bypass`]: never host routes, which a peer
//!   could aim at any destination by reporting it as its endpoint), the
//!   stub forwarding to the exit node's
//!   resolver and system DNS sending every name to the stub. When it goes
//!   away, traffic goes directly or, with `[exit] kill_switch`, stays
//!   blocked until it is back; users hear `ExitNodeDown` / `ExitNodeUp`.
//!   With `[exit] enabled`, the tunnel also forwards the netmap's
//!   `exit_users` ([`tunnel::Tunnel::route_exit`], [`crate::exit`]).
//! - **The device's owner** ([`account`]): admin calls made over IPC are
//!   relayed over the session (bounded, with a timeout), the coordinator's
//!   notices go to the IPC subscribers allowed to read them, and the
//!   posture checks the coordinator asks for are collected
//!   ([`crate::posture`]) and reported, again after every reconnection and
//!   network change.
//! - **Shutdown** ([`Daemon::shutdown`]): saves the netmap and the pairs,
//!   stops the session, reverts system DNS and removes the routes,
//!   addresses and interface. A daemon that died instead leaves journals
//!   in the state directory; the next start undoes what they list before
//!   anything else ([`tunnel::Journals::recover`]).

mod account;
mod bypass;
mod networks;
mod on_demand;
mod tunnel;
mod view;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use acequia_core::control::admin::{AdminCall, AdminEvent, AdminReply, Notice};
use acequia_core::control::{Approval, DnsFilterLock, PeerEndpoints, Reauthentication, Suspension};
use acequia_core::{
    CoordinatorEndpoint, CoordinatorKey, DeviceId, DeviceName, DevicePublicKey, Netmap, OrgId,
    StaticKeypair,
};
use acequia_dns::{
    FetchConfig, Fetcher, MeshDomains, MeshLookup, Resolver, ResolverConfig, Upstreams,
};
use acequia_ipc::{
    Access, CoordinatorTarget, ExitNode, ExitStatus, ExitUse, IpcError, Login, LoginState,
    NetworkLabel, OperatorName, Preferences, PreferencesUpdate, SessionState, SystemDns,
    TunnelState,
};
use acequia_session::{Credentials, Event, Held, Session, SessionConfig, Stop};
use istmo_plugins::{EndpointError, SystemServer, UserId};
use tokio::runtime::Handle;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

use self::bypass::UnderlayBypass;
use self::tunnel::{
    ExitRoute, Journals, SystemDnsWanted, Tunnel, TunnelEvent, TunnelParams, exit_resolver,
};
pub(crate) use self::view::Shared;
use self::view::{Core, DnsCore, self_device};
use crate::config::Settings;
use crate::dataplane::{Attach, DataPlane, RelayTarget};
use crate::engine::PeerRequest;
use crate::ipc::{Caller, Gate, IpcHandler, IpcService, access_policy};
use crate::logs::LogRing;
use crate::posture::{DeviceChecks, HostPosture, PostureProbe};
use crate::state::{
    AccountId, Identity, NetworkPrefs, NetworkStore, Operator, Prefs, SavedNetwork, StateDir,
    StateError,
};
use crate::update::HostInstaller;
use acequia_tunnel::account::PendingJoin;
use acequia_tunnel::blocklists::{Blocking, BlocklistLimits, Blocklists};
use acequia_tunnel::error_chain;
use acequia_tunnel::mesh::Mesh;
use acequia_tunnel::requests::{Answer, LazyNames, NAME_QUEUE, NameQuery, PeerRequests};
use acequia_tunnel::state::networks::Standing;
use acequia_tunnel::state::{DeviceKeys, DnsFilterLockFile, LocalNetworkFile};
use acequia_tunnel::status::StandingTold;
use acequia_tunnel::update::Updates;
use acequia_tunnel::view::ViewChanges;

/// Interval at which a changed netmap and pairs are written to the state
/// directory, and traffic is reported to keep on-demand pairs alive.
const SAVE_INTERVAL: Duration = Duration::from_secs(10);
/// Interval at which packets waiting too long for a peer are released.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// Changes queued for the daemon task.
const COMMAND_QUEUE: usize = 16;
/// Connects and lookups the engine may queue for the daemon task; the
/// gate lets packets through (or drops them) rather than wait beyond it.
const PEER_REQUEST_QUEUE: usize = 256;
/// Host change reports waiting for the daemon task; one pending report of
/// each kind is enough, as each makes the task re-check everything.
const TUNNEL_EVENT_QUEUE: usize = 3;
/// How long the daemon waits for the session to run the socket hook on its
/// live socket; a session that is not streaming answers at once or once it
/// is.
const REAPPLY_WAIT: Duration = Duration::from_secs(1);
/// How long stopping the control session waits for its task.
const SESSION_STOP_WAIT: Duration = Duration::from_secs(1);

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
    /// Registers the device; the caller is checked again here, where
    /// logins are taken one at a time, and may become the operator. The
    /// name is the organization's from the invite link, if it had one, and
    /// the coordinators are the ones the link named.
    Login(
        Box<Login>,
        Caller,
        Option<acequia_core::OrgName>,
        Vec<CoordinatorEndpoint>,
    ),
    /// Registers without an invite, under the same rule as `Login`, with
    /// the coordinators an open link named.
    Enroll(
        Box<acequia_ipc::EnrollRequest>,
        Caller,
        Vec<CoordinatorEndpoint>,
    ),
    Logout,
    SetOperator(Option<OperatorName>),
    SetPreferences(PreferencesUpdate),
    SetLocalNetwork(bool),
}

/// What the daemon task is asked to do.
#[derive(Debug)]
pub(crate) enum Command {
    Change(Change, oneshot::Sender<Result<(), IpcError>>),
    Admin(
        Box<AdminCall>,
        oneshot::Sender<Result<AdminReply, IpcError>>,
    ),
    /// A login call relayed for the app or the CLI.
    Login(
        Box<acequia_tunnel::account::LoginCommand>,
        oneshot::Sender<Result<acequia_ipc::Reply, IpcError>>,
    ),
    /// A saved-network request.
    Network(NetworkChange, oneshot::Sender<acequia_ipc::Response>),
    Shutdown(oneshot::Sender<()>),
}

/// A saved-network request ([`networks`]).
#[derive(Debug)]
pub(crate) enum NetworkChange {
    Switch { id: OrgId, confirmed: bool },
    Cancel,
    Rename { id: OrgId, label: NetworkLabel },
    Remove { id: OrgId, leave: bool },
    Check { id: OrgId },
}

/// The running daemon.
#[derive(Debug)]
pub struct Daemon {
    commands: mpsc::Sender<Command>,
    shared: Arc<Shared>,
    updates: Arc<Updates>,
    checks: DeviceChecks,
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
        Self::start_with(settings, data_plane, logs, Arc::new(HostPosture)).await
    }

    /// [`Daemon::start`] with the posture the node reports taken from
    /// `posture` instead of the host (tests).
    ///
    /// # Errors
    ///
    /// As [`Daemon::start`].
    #[expect(
        clippy::too_many_lines,
        reason = "the daemon's parts are built in order, each a few lines"
    )]
    pub async fn start_with<D: DataPlane>(
        settings: Settings,
        data_plane: D,
        logs: Arc<LogRing>,
        posture: Arc<dyn PostureProbe>,
    ) -> Result<Self, DaemonError> {
        let root = StateDir::from(settings.state_dir.clone());
        root.create()?;
        let journals = Journals::from(settings.state_dir.as_path());
        journals.recover().await;
        let store = NetworkStore::of(&root);
        let Loaded {
            saved,
            active,
            identity,
            state,
            net,
        } = load_networks(&store)?;
        let prefs = load_prefs(&root, !saved.is_empty())?;
        let local_network = root.local_network()?.unwrap_or_default();
        let (held, held_pairs) = held_view(&state, identity.as_ref());
        let operator = resolve_operator(prefs.operator.as_ref());

        let (resolver, names) = stub_resolver();
        let mut core = initial_core(identity.as_ref(), &prefs, &net);
        core.networks = acequia_tunnel::saved::view(&store, &saved, active);
        let gate = gate_of(&prefs, operator.as_ref(), !saved.is_empty());
        let shared = Arc::new(Shared::new(
            core,
            gate,
            Arc::clone(&resolver),
            logs,
            settings.state_dir.join(crate::CRASH_DIR),
        ));
        shared.set_local_network(local_network.allowed);

        let (commands, inbox) = mpsc::channel(COMMAND_QUEUE);
        let runtime = Handle::current();
        let updates = start_updates(&settings, &shared).await;
        let posture_wake = Arc::new(Notify::new());
        let checks = DeviceChecks::new(Arc::clone(&posture), Arc::clone(&posture_wake));
        let handler = IpcHandler::new(
            Arc::clone(&shared),
            Arc::clone(&updates),
            checks.clone(),
            commands.clone(),
            runtime.clone(),
        );
        let server = serve_ipc(&settings, handler)?;
        shared.set_publisher(server.publisher());
        let (failures_tx, failures) = mpsc::channel(8);
        let (peer_requests_tx, peer_requests) = mpsc::channel(PEER_REQUEST_QUEUE);
        let (tunnel_events_tx, tunnel_events) = mpsc::channel(TUNNEL_EVENT_QUEUE);
        let blocklists = start_blocklists(&settings, &resolver, &shared, tunnel_events_tx.clone());
        let mut node = Node {
            // Before `settings` moves in.
            underlay: UnderlayBypass::new(settings.exit.socket_bypass()),
            settings,
            root,
            store,
            saved,
            active,
            net,
            state,
            journals,
            data_plane,
            shared: Arc::clone(&shared),
            mesh: Mesh::new(resolver),
            blocking: blocklists.blocking(),
            blocklists,
            identity,
            prefs,
            operator,
            pending: None,
            session: None,
            identified: false,
            events: None,
            relay: None,
            offline: HashSet::new(),
            tunnel: None,
            dirty: false,
            saved_coordinators: Vec::new(),
            key_overlap: acequia_tunnel::dataplane::KEY_OVERLAP,
            endpoints_changed: Arc::new(Notify::new()),
            told: StandingTold::ALL,
            failures_tx,
            failures,
            peer_requests_tx,
            peer_requests,
            tunnel_events_tx,
            tunnel_events,
            names,
            requests: PeerRequests::default(),
            session_tasks: JoinSet::new(),
            admin_calls: JoinSet::new(),
            posture,
            posture_wake,
            joining_name: None,
            adding: None,
            asides: JoinSet::new(),
            checks: JoinSet::new(),
            checked: HashMap::new(),
            leaves: JoinSet::new(),
            switch: None,
        };
        if !held_pairs.is_empty() {
            node.mesh.peers_mut().upsert_pairs(held_pairs);
        }
        node.resume_dns_filter_lock();
        if let Some(held) = node.keep_locked_up(held) {
            tracing::info!(
                version = held.version.0,
                peers = held.peers.len(),
                on_demand = node.mesh.peers().pairs().len(),
                "resuming from the held netmap"
            );
            // Down: kept for the next `up`, without a tunnel.
            node.apply_netmap(Arc::new(held), None).await;
        }
        if node.prefs.want_up && node.identity.is_some() {
            node.connect();
        }
        // Before anyone can ask for it.
        node.follow_dns_history();
        node.shared.publish_state();
        let task = tokio::spawn(node.run(inbox));
        Ok(Self {
            commands,
            shared,
            updates,
            checks,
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
            Arc::clone(&self.updates),
            self.checks.clone(),
            self.commands.clone(),
            self.runtime.clone(),
        )
    }

    /// One-line summary for the service manager, updated on every change.
    #[must_use]
    pub fn status_line(&self) -> watch::Receiver<String> {
        self.shared.status_line()
    }

    /// What the node collects for its organization's analytics.
    #[must_use]
    pub fn analytics(&self) -> &acequia_tunnel::analytics::Analytics {
        self.shared.analytics()
    }

    /// Closes the analytics' open hour now, for tests that cannot wait
    /// for the hour boundary.
    #[doc(hidden)]
    pub fn close_analytics_hour(&self) {
        self.shared.close_analytics_hour();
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

/// Serves the IPC endpoint (in `[ipc] directory` when configured).
fn serve_ipc(settings: &Settings, handler: IpcHandler) -> Result<SystemServer, DaemonError> {
    let endpoint = acequia_ipc::endpoint();
    // A socket directory; Windows names pipes instead.
    #[cfg(unix)]
    let endpoint = match &settings.ipc_directory {
        Some(directory) => endpoint.with_directory(directory),
        None => endpoint,
    };
    #[cfg(not(unix))]
    let _ = settings;
    endpoint
        .serve_service(access_policy(), IpcService(handler))
        .map_err(DaemonError::Endpoint)
}

/// The blocklist loader, downloading into the cache directory.
fn start_blocklists(
    settings: &Settings,
    resolver: &Arc<Resolver>,
    shared: &Arc<Shared>,
    events: mpsc::Sender<TunnelEvent>,
) -> Blocklists {
    let fetch = FetchConfig {
        destinations: settings.dns.blocklist_destinations,
        ..FetchConfig::new(settings.cache_dir.join("blocklists"))
    };
    let fetcher = Fetcher::new(fetch)
        .inspect_err(|error| tracing::warn!(%error, "blocklists will not be downloaded"))
        .ok();
    let shared = Arc::clone(shared);
    let report = Box::new(move |statuses| {
        shared.update(|core| core.dns.blocklists = statuses);
        shared.publish_state();
        // A full queue has the daemon busy with the host; answers are kept
        // for a minute at most.
        let _ = events.try_send(TunnelEvent::Filter);
    });
    Blocklists::start(
        fetcher,
        BlocklistLimits::default(),
        Arc::clone(resolver),
        report,
    )
}

/// The update task, with this host's package tool.
async fn start_updates(settings: &Settings, shared: &Arc<Shared>) -> Arc<Updates> {
    let config = settings.update.clone();
    if config.automatic && config.keys.is_empty() {
        tracing::warn!(
            "update.automatic is on, but this build pins no release key: updates are told, not installed"
        );
    }
    let installer = Arc::new(HostInstaller::detect().await);
    Arc::new(Updates::start(
        config,
        installer,
        Arc::clone(shared) as Arc<_>,
    ))
}

/// The saved networks as the daemon starts from them.
struct Loaded {
    saved: Vec<SavedNetwork>,
    active: Option<OrgId>,
    identity: Option<Identity>,
    /// The active network's directory, or the registration's.
    state: StateDir,
    net: NetworkPrefs,
}

/// Reads the saved networks and the active one; a registration under way
/// when the daemon stopped is abandoned.
fn load_networks(store: &NetworkStore) -> Result<Loaded, StateError> {
    store.create()?;
    store.discard_joining()?;
    let saved = store.index()?;
    let mut active = store
        .active()?
        .filter(|id| saved.iter().any(|network| network.id == *id));
    let mut identity = None;
    if let Some(id) = active {
        identity = store.network(id).identity()?;
        if identity.is_none() {
            tracing::warn!(network = %id, "the active network has no identity; none is active");
            active = None;
        }
    }
    let state = active.map_or_else(|| store.joining(), |id| store.network(id));
    let net = if identity.is_some() {
        state.prefs()?
    } else {
        NetworkPrefs::default()
    };
    Ok(Loaded {
        saved,
        active,
        identity,
        state,
        net,
    })
}

/// The netmap and on-demand pairs the registered node held when it last
/// stopped; unreadable ones are ignored.
fn held_view(
    state: &StateDir,
    identity: Option<&Identity>,
) -> (Option<Netmap>, Vec<acequia_core::control::OnDemandPeer>) {
    let Some(identity) = identity else {
        return (None, Vec::new());
    };
    let netmap = state.netmap(identity.device).unwrap_or_else(|error| {
        tracing::warn!(error = %error_chain(&error), "held netmap ignored");
        None
    });
    let pairs = state.on_demand(identity.device).unwrap_or_else(|error| {
        tracing::warn!(error = %error_chain(&error), "held on-demand pairs ignored");
        Vec::new()
    });
    (netmap, pairs)
}

/// The stub's resolver, asking the daemon task for names it does not hold
/// through the returned queue.
fn stub_resolver() -> (Arc<Resolver>, mpsc::Receiver<NameQuery>) {
    let resolver = Arc::new(Resolver::new(
        ResolverConfig::default(),
        Upstreams::from(Vec::new()),
    ));
    let (names_tx, names) = mpsc::channel(NAME_QUEUE);
    resolver.set_mesh_lookup(Some(
        Arc::new(LazyNames::from(names_tx)) as Arc<dyn MeshLookup>
    ));
    (resolver, names)
}

/// The preferences; an operator made by a registration that was under
/// way when the daemon stopped goes with that registration when no
/// network is saved.
fn load_prefs(root: &StateDir, any_saved: bool) -> Result<Prefs, StateError> {
    let mut prefs: Prefs = root.prefs()?;
    if !any_saved && matches!(prefs.operator, Some(Operator::Joined(_))) {
        prefs.operator = None;
        root.save_prefs(&prefs)?;
    }
    Ok(prefs)
}

/// The account of `operator`, resolved now.
fn resolve_operator(operator: Option<&Operator>) -> Option<AccountId> {
    match operator? {
        Operator::Joined(account) => Some(account.clone()),
        Operator::Designated(name) => UserId::lookup(name.as_str())
            .inspect_err(|error| {
                tracing::warn!(operator = %name, %error, "the operator account does not resolve; only administrators may change state");
            })
            .ok()
            .map(|user| AccountId::from(&user)),
    }
}

/// Who may change state: the operator resolved as `operator`, and every
/// local user for registering while the device is not `held` (a saved
/// network, or a registration under way) and no administrator designated
/// an operator.
fn gate_of(prefs: &Prefs, operator: Option<&AccountId>, held: bool) -> Gate {
    Gate {
        operator: operator.cloned(),
        open: !held && !prefs.operator.as_ref().is_some_and(Operator::is_designated),
    }
}

/// The read model at start.
fn initial_core(identity: Option<&Identity>, prefs: &Prefs, net: &NetworkPrefs) -> Core {
    Core {
        login: identity.map_or(LoginState::LoggedOut, |identity| {
            LoginState::LoggedIn(Box::new(self_device(identity)))
        }),
        want_up: prefs.want_up,
        session: SessionState::Idle,
        tunnel: TunnelState::Down,
        preferences: preferences(net),
        operator: prefs.operator.as_ref().map(ToString::to_string),
        last_error: None,
        join_error: None,
        enroll_error: None,
        dns: DnsCore {
            stub: None,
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

fn preferences(net: &NetworkPrefs) -> Preferences {
    Preferences {
        accept_dns: net.accept_dns,
        exit_node: net.exit_node,
    }
}

/// What woke the daemon task.
enum Wake {
    Command(Option<Command>),
    Session(Option<Event>),
    TunnelFailed(Option<String>),
    PeerRequest(Option<PeerRequest>),
    Tunnel(Option<TunnelEvent>),
    Name(Option<NameQuery>),
    Answer(Option<Answer>),
    Save,
    Sweep,
    /// A registration aside ended.
    Aside(Box<networks::AsideDone>),
    /// A check of a dormant network ended.
    Checked(Box<networks::CheckDone>),
    /// The switch under way is not identified in time.
    SwitchDeadline,
    /// Time to check the networks waiting for approval.
    PendingChecks,
    /// The data plane's own endpoints changed.
    Endpoints,
    /// The network's DNS rules or lists changed.
    DnsRules,
}

/// The daemon task's state.
struct Node<D: DataPlane> {
    settings: Settings,
    /// The state directory: what every network shares.
    root: StateDir,
    /// The saved networks on disk.
    store: NetworkStore,
    /// The saved networks, as in `networks/index`.
    saved: Vec<SavedNetwork>,
    /// The active network.
    active: Option<OrgId>,
    /// What was chosen for the active network.
    net: NetworkPrefs,
    /// The active network's directory, or the registration's while none
    /// is active (its key is what a registration binds to).
    state: StateDir,
    journals: Journals,
    data_plane: D,
    shared: Arc<Shared>,
    /// The effective view, aliases, the stub's records and the data
    /// plane's allowlist.
    mesh: Mesh,
    blocklists: Blocklists,
    /// Whether the network blocks names here, which sends every name to
    /// the stub.
    blocking: Blocking,
    identity: Option<Identity>,
    prefs: Prefs,
    /// The operator of `prefs`, resolved.
    operator: Option<AccountId>,
    pending: Option<PendingJoin>,
    /// Shared with the tasks waiting for connects and lookups.
    session: Option<Arc<Session>>,
    /// The session is identified with the coordinator: requests get an
    /// answer now. Otherwise they are answered as failed at once, so held
    /// packets do not wait for a coordinator that is not there.
    identified: bool,
    events: Option<mpsc::Receiver<Event>>,
    /// The data-plane relay the coordinator offered last.
    relay: Option<std::net::SocketAddr>,
    /// Keeps the session's and the data plane's sockets out of the tunnel
    /// while it holds the default routes.
    underlay: UnderlayBypass,
    /// Peers whose last endpoint report was empty: offline.
    offline: HashSet<DeviceId>,
    /// Boxed: most of the size of the futures that hold the daemon.
    tunnel: Option<Box<Tunnel<D::Io>>>,
    /// The netmap or the pairs changed since they were saved.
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
    tunnel_events_tx: mpsc::Sender<TunnelEvent>,
    tunnel_events: mpsc::Receiver<TunnelEvent>,
    names: mpsc::Receiver<NameQuery>,
    /// Connects and lookups waiting for the coordinator.
    requests: PeerRequests,
    /// The notice relay and the posture reporter of the session.
    session_tasks: JoinSet<()>,
    /// Admin calls waiting for the coordinator.
    admin_calls: JoinSet<()>,
    posture: Arc<dyn PostureProbe>,
    /// Makes the posture reporter collect and report again now.
    posture_wake: Arc<Notify>,
    /// The organization name of the invite link the first network is
    /// registering with.
    joining_name: Option<acequia_core::OrgName>,
    /// A network registering aside while another one is active.
    adding: Option<networks::Adding>,
    asides: JoinSet<networks::AsideDone>,
    /// Checks of dormant networks waiting for approval.
    checks: JoinSet<networks::CheckDone>,
    /// When each network was last checked.
    checked: HashMap<OrgId, tokio::time::Instant>,
    /// Devices leaving their organization after their network was removed.
    leaves: JoinSet<()>,
    /// The switch under way.
    switch: Option<networks::SwitchRun>,
}

impl<D: DataPlane> Node<D> {
    async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        let mut save = tokio::time::interval(SAVE_INTERVAL);
        save.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut pending_checks = tokio::time::interval_at(
            tokio::time::Instant::now() + acequia_tunnel::saved::PENDING_CHECK_INTERVAL,
            acequia_tunnel::saved::PENDING_CHECK_INTERVAL,
        );
        pending_checks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let deadline = self.switch.as_ref().and_then(networks::SwitchRun::deadline);
            let wake = tokio::select! {
                Some(done) = self.asides.join_next(), if !self.asides.is_empty() => match done {
                    Ok(done) => Wake::Aside(Box::new(done)),
                    Err(_) => continue,
                },
                Some(done) = self.checks.join_next(), if !self.checks.is_empty() => match done {
                    Ok(done) => Wake::Checked(Box::new(done)),
                    Err(_) => continue,
                },
                Some(_) = self.leaves.join_next(), if !self.leaves.is_empty() => continue,
                () = self.endpoints_changed.notified() => Wake::Endpoints,
                Some(()) = self.blocking.changed() => Wake::DnsRules,
                () = until(deadline) => Wake::SwitchDeadline,
                _ = pending_checks.tick() => Wake::PendingChecks,
                command = commands.recv() => Wake::Command(command),
                event = next_event(&mut self.events) => Wake::Session(event),
                failure = self.failures.recv() => Wake::TunnelFailed(failure),
                request = self.peer_requests.recv() => Wake::PeerRequest(request),
                event = self.tunnel_events.recv() => Wake::Tunnel(event),
                query = self.names.recv() => Wake::Name(query),
                answer = self.requests.next() => Wake::Answer(Some(answer)),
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
                Wake::Command(Some(Command::Change(change, reply))) => {
                    let result = self.change(change).await;
                    self.shared.set_gate(self.gate());
                    let _ = reply.send(result);
                    self.shared.publish_state();
                }
                Wake::Command(Some(Command::Network(change, reply))) => {
                    let _ = reply.send(self.network(change).await);
                }
                Wake::Aside(done) => self.aside_done(*done).await,
                Wake::Checked(done) => self.check_done(*done),
                Wake::SwitchDeadline => self.switch_overdue(),
                Wake::PendingChecks => self.check_pending(),
                Wake::Endpoints => self.report_endpoints().await,
                Wake::DnsRules => self.route_system_dns().await,
                Wake::Command(Some(Command::Admin(call, reply))) => self.admin(call, reply),
                Wake::Command(Some(Command::Login(command, reply))) => {
                    self.login_command(*command, reply);
                }
                Wake::Session(event) => {
                    self.on_event(event).await;
                    self.shared.set_gate(self.gate());
                }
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
                Wake::PeerRequest(Some(request)) => self.on_peer_request(request).await,
                Wake::Name(Some(query)) => self.on_name(query),
                Wake::Tunnel(Some(event)) => self.host_changed(event).await,
                // The senders live as long as the task: never closed.
                Wake::PeerRequest(None)
                | Wake::Tunnel(None)
                | Wake::Name(None)
                | Wake::Answer(None) => {}
                Wake::Answer(Some(answer)) => self.on_answer(answer).await,
                Wake::Save => self.periodic_save().await,
                Wake::Sweep => self.sweep().await,
            }
            self.shared.set_unsettled(self.unsettled());
        }
    }

    async fn periodic_save(&mut self) {
        self.settle_standing();
        self.save();
        self.touch().await;
    }

    /// Whether a restart now would undo something under way: a
    /// registration, or a switch whose target may still come up.
    fn unsettled(&self) -> bool {
        self.pending.is_some()
            || self.adding.is_some()
            || self
                .switch
                .as_ref()
                .is_some_and(|switch| switch.deadline().is_some())
    }

    /// Keeps the local network reachable through an exit node, or not, now
    /// and in every network.
    async fn set_local_network(&mut self, allowed: bool) -> Result<(), IpcError> {
        self.root
            .save_local_network(LocalNetworkFile { allowed })
            .map_err(|error| failed(&error))?;
        self.shared.set_local_network(allowed);
        self.apply_exit().await;
        Ok(())
    }

    async fn change(&mut self, change: Change) -> Result<(), IpcError> {
        match change {
            Change::Up => {
                if self.identity.is_none() && self.pending.is_none() {
                    return Err(IpcError::NotLoggedIn);
                }
                self.set_want_up(true)?;
                self.connect();
                if self.tunnel.is_none() && self.mesh.peers().view().is_some() {
                    self.open_tunnel().await;
                }
                Ok(())
            }
            Change::Down => {
                self.set_want_up(false)?;
                self.disconnect().await;
                if self.pending.is_some() {
                    self.cancel_registration().await;
                }
                self.end_switch();
                Ok(())
            }
            Change::Login(login, caller, name, coordinators) => {
                if !caller.may(Access::Register, &self.gate()) {
                    return Err(IpcError::Denied);
                }
                self.check_room(login.org_key.map(|key| key.org_id()))?;
                if self.identity.is_some() {
                    return self.add_with_invite(*login, name, coordinators).await;
                }
                self.joining_name = name;
                self.login(*login, coordinators).await?;
                self.take_operator(&caller);
                Ok(())
            }
            Change::Enroll(request, caller, coordinators) => {
                if !caller.may(Access::Register, &self.gate()) {
                    return Err(IpcError::Denied);
                }
                self.check_room(request.target.org_key.map(|key| key.org_id()))?;
                if self.identity.is_some() {
                    return self.add_enrolled(*request, coordinators).await;
                }
                self.joining_name = None;
                self.enroll(*request, coordinators).await?;
                self.take_operator(&caller);
                Ok(())
            }
            Change::Logout => self.logout().await,
            Change::SetOperator(name) => {
                if let Some(name) = &name {
                    UserId::lookup(name.as_str())
                        .map_err(|_| IpcError::Invalid(format!("no local account `{name}`")))?;
                }
                self.set_operator(name.map(Operator::Designated))?;
                Ok(())
            }
            Change::SetPreferences(update) => {
                if self.identity.is_none() {
                    return Err(IpcError::NotLoggedIn);
                }
                let exit_changed = update.exit_node.is_some();
                if let Some(exit_node) = update.exit_node {
                    self.net.exit_node = match exit_node {
                        ExitNode::None => None,
                        ExitNode::Device(device) => {
                            if !self.shared.may_use_exit(device) {
                                return Err(IpcError::Invalid(
                                    "not an exit node this device may use".to_owned(),
                                ));
                            }
                            Some(device)
                        }
                    };
                }
                let dns_changed = update
                    .accept_dns
                    .is_some_and(|accept| accept != self.net.accept_dns);
                if let Some(accept) = update.accept_dns {
                    self.net.accept_dns = accept;
                }
                self.save_network_prefs()?;
                let prefs = preferences(&self.net);
                self.shared.update(|core| core.preferences = prefs);
                if dns_changed {
                    self.refresh_system_dns().await;
                }
                if exit_changed {
                    self.apply_exit().await;
                }
                Ok(())
            }
            Change::SetLocalNetwork(allowed) => self.set_local_network(allowed).await,
        }
    }

    /// Relays an admin call over the identified session, or refuses it at
    /// once when there is none or too many are waiting.
    fn admin(
        &mut self,
        call: Box<AdminCall>,
        reply: oneshot::Sender<Result<AdminReply, IpcError>>,
    ) {
        if matches!(*call, AdminCall::ExitAdvertise { .. }) && !self.settings.exit.enabled {
            let _ = reply.send(Err(IpcError::Invalid(
                "this device does not forward exit traffic: set [exit] enabled = true in the service configuration first"
                    .to_owned(),
            )));
            return;
        }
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
            .spawn(acequia_tunnel::account::admin(session, call, reply));
    }

    /// Relays a login call: over the session once registered, else on a
    /// connection of its own with the device key (created now if missing:
    /// the login is bound to it).
    fn login_command(
        &mut self,
        command: acequia_tunnel::account::LoginCommand,
        reply: oneshot::Sender<Result<acequia_ipc::Reply, IpcError>>,
    ) {
        // A target naming another organization or coordinator is a network
        // to add: asked on a connection of its own, with the key the new
        // registration will use.
        let elsewhere = command.target().is_some_and(|target| {
            target.coordinator.is_some()
                || target
                    .org_key
                    .is_some_and(|key| Some(key.org_id()) != self.active)
        });
        if let Some(identity) = self.identity.as_ref().filter(|_| !elsewhere) {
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
            let (domain, org_key) = (identity.domain.clone(), identity.org_key);
            self.admin_calls.spawn(acequia_tunnel::account::login_call(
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
        let Some(coordinator) = target.coordinator.or(self.settings.coordinator) else {
            let _ = reply.send(Err(IpcError::Invalid(
                "no coordinator: pass its address and key or set [coordinator] in the service configuration"
                    .to_owned(),
            )));
            return;
        };
        let org_key = target.org_key;
        let keypair = match self.registration_keypair() {
            Ok(keypair) => keypair,
            Err(error) => {
                let _ = reply.send(Err(error));
                return;
            }
        };
        if self.admin_calls.len() >= acequia_ipc::MAX_ADMIN_IN_FLIGHT {
            let _ = reply.send(Err(IpcError::Busy));
            return;
        }
        let tuning = self.settings.session;
        let config = SessionConfig {
            timeout: tuning.timeout,
            socket_hook: Some(self.underlay.hook()),
            ..SessionConfig::new(coordinator.address, coordinator.key, keypair)
        };
        self.admin_calls
            .spawn(acequia_tunnel::account::ask_unregistered(
                config,
                org_key,
                command.call(),
                reply,
            ));
    }

    /// Registers without an invite: open enrollment or a finished provider
    /// login.
    async fn enroll(
        &mut self,
        request: acequia_ipc::EnrollRequest,
        coordinators: Vec<CoordinatorEndpoint>,
    ) -> Result<(), IpcError> {
        let coordinator = request
            .target
            .coordinator
            .or(self.settings.coordinator)
            .ok_or_else(|| {
                IpcError::Invalid(
                    "no coordinator: pass its address and key or set [coordinator] in the service configuration"
                        .to_owned(),
                )
            })?;
        let name = request
            .name
            .or_else(|| self.settings.device_name.clone())
            .or_else(system_device_name)
            .ok_or_else(|| {
                IpcError::Invalid(
                    "no device name: pass one or set device_name in the service configuration"
                        .to_owned(),
                )
            })?;
        let keypair = self.keypair()?;
        let org_key = request.target.org_key;
        self.shared.update(|core| {
            core.login = LoginState::Registering;
            core.last_error = None;
            core.join_error = None;
            core.enroll_error = None;
        });
        self.disconnect().await;
        self.start_session(
            coordinator,
            &keypair.into(),
            Credentials::Enroll {
                via: request.via,
                name: name.clone(),
                org_key,
            },
            Held::default(),
            coordinators,
        );
        self.pending = Some(PendingJoin {
            coordinator,
            org_key,
        });
        self.set_want_up(true)?;
        tracing::info!(name = %name, coordinator = %coordinator.address, "registering without an invite");
        Ok(())
    }

    async fn login(
        &mut self,
        login: Login,
        coordinators: Vec<CoordinatorEndpoint>,
    ) -> Result<(), IpcError> {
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
            .or_else(system_device_name)
            .ok_or_else(|| {
                IpcError::Invalid(
                    "no device name: pass one or set device_name in the service configuration"
                        .to_owned(),
                )
            })?;
        let keypair = self.keypair()?;
        // Registering before the old session stops: subscribers waiting for
        // the outcome must never see the state of the session it replaces.
        self.shared.update(|core| {
            core.login = LoginState::Registering;
            core.last_error = None;
            core.join_error = None;
            core.enroll_error = None;
        });
        // A login already in progress is replaced.
        self.disconnect().await;
        self.start_session(
            coordinator,
            &keypair.into(),
            Credentials::Invite {
                code: login.code,
                name: name.clone(),
                org_key: login.org_key,
            },
            Held::default(),
            coordinators,
        );
        self.pending = Some(PendingJoin {
            coordinator,
            org_key: login.org_key,
        });
        self.set_want_up(true)?;
        tracing::info!(name = %name, coordinator = %coordinator.address, "registering with an invite code");
        Ok(())
    }

    /// Who may change state now.
    fn gate(&self) -> Gate {
        gate_of(
            &self.prefs,
            self.operator.as_ref(),
            !self.saved.is_empty() || self.pending.is_some() || self.adding.is_some(),
        )
    }

    /// Replaces the operator, saved with the preferences.
    fn set_operator(&mut self, operator: Option<Operator>) -> Result<(), IpcError> {
        self.operator = resolve_operator(operator.as_ref());
        let shown = operator.as_ref().map(ToString::to_string);
        tracing::info!(operator = ?shown, "operator changed");
        self.shared.update(|core| core.operator = shown);
        self.prefs.operator = operator;
        self.save_prefs()
    }

    /// After `caller` started a registration: a user who is neither an
    /// administrator nor the designated operator becomes the operator; an
    /// administrator's registration leaves only a designated operator.
    fn take_operator(&mut self, caller: &Caller) {
        let operator = match &self.prefs.operator {
            Some(Operator::Designated(_)) => return,
            _ if caller.is_admin() => None,
            _ => Some(Operator::Joined(caller.account().clone())),
        };
        if operator == self.prefs.operator {
            return;
        }
        if let Err(error) = self.set_operator(operator) {
            tracing::warn!(%error, "the operator is not saved; it holds until the service stops");
        }
    }

    /// The last registration is gone: so is the operator it made.
    fn forget_joined_operator(&mut self) {
        if !self.saved.is_empty() || !matches!(self.prefs.operator, Some(Operator::Joined(_))) {
            return;
        }
        if let Err(error) = self.set_operator(None) {
            tracing::warn!(%error, "the operator's removal is not saved");
        }
    }

    fn set_want_up(&mut self, up: bool) -> Result<(), IpcError> {
        if self.prefs.want_up != up {
            self.prefs.want_up = up;
            self.save_prefs()?;
        }
        self.shared.update(|core| core.want_up = up);
        Ok(())
    }

    /// Saves what the device shares across networks.
    fn save_prefs(&self) -> Result<(), IpcError> {
        self.root
            .save_prefs(&self.prefs)
            .map_err(|error| failed(&error))
    }

    /// Saves what was chosen for the active network.
    fn save_network_prefs(&self) -> Result<(), IpcError> {
        self.state
            .save_prefs(&self.net)
            .map_err(|error| failed(&error))
    }

    /// The active network's key, or the registration's while none is
    /// active.
    fn keypair(&self) -> Result<StaticKeypair, IpcError> {
        self.state
            .device_key()
            .load_or_create()
            .map_err(|error| failed(&error))
    }

    /// The key a new registration binds to (created now if missing): a
    /// new one for every network.
    fn registration_keypair(&self) -> Result<StaticKeypair, IpcError> {
        self.store
            .joining()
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
                let reason = error_chain(&error);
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
        let next = next_coordinator_key(&self.state, coordinator.key);
        let config = self.session_config(coordinator, keys, coordinators, next);
        let (session, events) = Session::resume(config, credentials, held);
        let session = Arc::new(session);
        let shared = Arc::clone(&self.shared);
        self.session_tasks
            .spawn(acequia_tunnel::account::forward_notices(
                Arc::clone(&session),
                move |notice| shared.publish_notice(notice),
            ));
        self.session_tasks.spawn(account::report_posture(
            Arc::clone(&session),
            Arc::clone(&self.shared),
            Arc::clone(&self.posture),
            Arc::clone(&self.posture_wake),
        ));
        self.session_tasks.spawn(
            self.blocklists
                .told()
                .follow(Arc::clone(&session), Arc::clone(&self.shared)),
        );
        self.session_tasks
            .spawn(acequia_tunnel::analytics::report_analytics(
                Arc::clone(&session),
                Arc::clone(&self.shared),
            ));
        self.session = Some(session);
        self.identified = false;
        self.events = Some(events);
        self.shared
            .update(|core| core.session = SessionState::Connecting);
    }

    /// Keeps the key the coordinators announced they rotate to (`next`),
    /// or adopts the one a coordinator authenticated with (`adopted`).
    fn next_coordinator_key(
        &mut self,
        next: Option<CoordinatorKey>,
        adopted: Option<CoordinatorKey>,
    ) {
        if let Some(key) = next
            && let Err(error) = self.state.save_next_coordinator_key(Some(key))
        {
            tracing::warn!(error = %error_chain(&error), "cannot save the next coordinator key");
        }
        if let Some(key) = adopted {
            match self.state.adopt_coordinator_key(key) {
                Ok(Some(identity)) => self.identity = Some(identity),
                Ok(None) => {}
                Err(error) => tracing::warn!(
                    error = %error_chain(&error),
                    "cannot save the new coordinator key"
                ),
            }
        }
    }

    /// A session with `coordinator` as the holder of `keys`, the organization's other
    /// `coordinators` tried after it, tuned by the configuration.
    fn session_config(
        &self,
        coordinator: CoordinatorTarget,
        keys: &DeviceKeys,
        coordinators: Vec<CoordinatorEndpoint>,
        next_coordinator_key: Option<CoordinatorKey>,
    ) -> SessionConfig {
        let tuning = self.settings.session;
        keys.configure(SessionConfig {
            coordinators,
            next_coordinator_key,
            keepalive: tuning.keepalive,
            timeout: tuning.timeout,
            backoff_initial: tuning.backoff_initial,
            backoff_max: tuning.backoff_max,
            outbound_budget: self.settings.outbound_budget,
            socket_hook: Some(self.underlay.hook()),
            ..SessionConfig::new(coordinator.address, coordinator.key, keys.current.clone())
        })
    }

    /// Stops the session and takes the tunnel down.
    async fn disconnect(&mut self) {
        self.stop_session().await;
        self.close_tunnel().await;
        self.shared.update(|core| core.session = SessionState::Idle);
    }

    /// Stops the session, abandoning the requests waiting for it.
    async fn stop_session(&mut self) {
        self.events = None;
        self.identified = false;
        // The next session (maybe with another coordinator) offers its own.
        self.relay = None;
        self.offer_relay();
        self.requests.abort_all().await;
        self.admin_calls.abort_all();
        while self.admin_calls.join_next().await.is_some() {}
        self.session_tasks.abort_all();
        while self.session_tasks.join_next().await.is_some() {}
        self.shared
            .update_posture(|state| state.required = acequia_core::PostureRequired::default());
        // Every request task is gone, so the handle is no longer shared;
        // were it still, dropping it would end the session anyway.
        if let Some(session) = self.session.take().and_then(|s| Arc::try_unwrap(s).ok()) {
            // A session still dialing takes the stop only once its dial
            // ends; it is not waited for that long.
            if tokio::time::timeout(SESSION_STOP_WAIT, session.shutdown())
                .await
                .is_err()
            {
                tracing::debug!("the control session stops once its dial ends");
            }
        }
    }

    #[expect(clippy::too_many_lines, reason = "one arm per event")]
    async fn on_event(&mut self, event: Option<Event>) {
        let Some(event) = event else {
            // The session task ended without a stop event.
            self.session = None;
            self.identified = false;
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
                if let Err(reason) = self.adopt_first(&pending, &registration) {
                    tracing::warn!(%reason, "registration not kept");
                    self.stop_session().await;
                    self.forget_joined_operator();
                    self.shared.update(|core| {
                        core.login = LoginState::LoggedOut;
                        core.session = SessionState::Idle;
                        core.last_error = Some(reason.to_string());
                        core.join_error = match reason {
                            IpcError::Join(error) => Some(error),
                            _ => None,
                        };
                    });
                    self.shared.publish_state();
                    return;
                }
            }
            Event::Connected { record, .. } => {
                let name = record.unverified().name.clone();
                self.rename(name);
                self.identified = true;
                self.told = StandingTold::NOTHING;
                self.shared
                    .update(|core| core.session = SessionState::Connected);
                self.switch_up().await;
                // A device that comes back (from sleep or a lost network) is
                // judged on fresh values.
                self.posture_wake.notify_one();
                self.report_endpoints().await;
            }
            Event::Approval(approval) => {
                tracing::info!(?approval, "approval by the organization's admins");
                self.shared.update(|core| {
                    core.session = match approval {
                        Approval::Pending => SessionState::PendingApproval,
                        Approval::Approved => SessionState::Connected,
                    };
                });
            }
            Event::Netmap { netmap, changes } => {
                self.settle_standing();
                self.apply_netmap(netmap, changes).await;
            }
            Event::Incoming(incoming) => {
                self.on_incoming(*incoming).await;
                return;
            }
            Event::OnDemand(changes) => {
                tracing::debug!(
                    upserts = changes.upserts.len(),
                    removed = changes.removed.len(),
                    "on-demand pairs changed"
                );
                let changes = self.mesh.peers_mut().on_demand(changes);
                self.apply_view(changes).await;
                return;
            }
            Event::PeerEndpoints(update) => {
                if let Some(tunnel) = &self.tunnel {
                    tunnel.engine().peer_moved(update.peer);
                }
                self.peer_endpoints(&update);
                // The exit node in use may have come or gone.
                if self.net.exit_node.is_some() {
                    self.apply_exit().await;
                }
                return;
            }
            Event::Relay(address) => {
                self.relay = Some(address);
                self.offer_relay();
                return;
            }
            Event::NextCoordinatorKey(key) => {
                self.next_coordinator_key(Some(key), None);
                return;
            }
            Event::CoordinatorKeyChanged(key) => {
                self.next_coordinator_key(None, Some(key));
                return;
            }
            Event::KeyRotationDue { overlap } => {
                self.key_overlap = overlap;
                self.announce_next_key().await;
                return;
            }
            Event::NextKeyRefused(_) => {
                if let Err(error) = self.state.drop_next_device_key() {
                    tracing::warn!(error = %error_chain(&error), "the refused device key is not removed");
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
            Event::DnsFilterLock(state) => self.keep_dns_filter(state).await,
            Event::Disconnected(reason) => {
                let reason = error_chain(&reason);
                tracing::info!(%reason, "control session disconnected; reconnecting");
                self.identified = false;
                self.switch_retrying();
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
            Err(error) => tracing::warn!(
                error = %error_chain(&error),
                "cannot store the next device key; keeping this one"
            ),
        }
    }

    /// The coordinator accepted the device with another of its keys: the
    /// data plane follows.
    async fn device_key_changed(&mut self, key: DevicePublicKey) {
        let keys = match self.state.adopt_device_key(key) {
            Ok(keys) => keys,
            Err(error) => {
                // The keys on disk still lead back here.
                tracing::error!(error = %error_chain(&error), "cannot save the device's new key");
                return;
            }
        };
        let Some(tunnel) = &self.tunnel else {
            return;
        };
        if let Err(error) = self
            .data_plane
            .rotate(tunnel.io(), &keys.current, self.key_overlap)
            .await
        {
            tracing::error!(error = %error_chain(&error), "cannot open the data plane with the new key; restarting the tunnel");
            self.close_tunnel().await;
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
        if let Some(active) = self.active {
            let waits = self
                .saved
                .iter()
                .any(|network| network.id == active && network.standing == Standing::NeedsLogin);
            if state.expired {
                tracing::warn!(
                    "this device's person has to sign in again; it is out of the network until then"
                );
                self.set_standing(active, Standing::NeedsLogin);
            } else if waits {
                self.set_standing(active, Standing::Ready);
            }
        }
        self.shared.set_reauthentication(state);
    }

    async fn on_stop(&mut self, stop: &Stop) {
        self.stop_session().await;
        if matches!(stop, Stop::Shutdown) {
            self.shared.update(|core| core.session = SessionState::Idle);
            return;
        }
        let reason = error_chain(stop);
        if let Some(pending) = self.pending.take() {
            tracing::warn!(%reason, "login failed");
            let _ = self.set_want_up(false);
            if let Err(error) = self.store.discard_joining() {
                tracing::warn!(error = %error_chain(&error), "the failed registration's key is not removed");
            }
            self.forget_joined_operator();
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
        if let (Stop::Rejected(rejection), Some(active)) = (stop, self.active) {
            self.set_standing(active, acequia_tunnel::saved::refused(*rejection));
        }
        self.end_switch();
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

    /// Hands the data plane the relay the coordinator offered.
    fn offer_relay(&self) {
        let (Some(tunnel), Some(identity)) = (&self.tunnel, &self.identity) else {
            return;
        };
        let relay = self.relay.map(|address| RelayTarget {
            address,
            key: identity.coordinator_key,
        });
        self.data_plane.set_relay(tunnel.io(), relay);
    }

    /// A peer's endpoints: to the data plane, and its online flag.
    fn peer_endpoints(&mut self, update: &PeerEndpoints) {
        if update.endpoints.is_empty() {
            self.offline.insert(update.peer);
        } else {
            self.offline.remove(&update.peer);
        }
        if let Some(tunnel) = &self.tunnel {
            self.data_plane.peer_endpoints(tunnel.io(), update);
        }
        if self
            .shared
            .set_online(update.peer, !update.endpoints.is_empty())
        {
            self.shared.publish_peers();
        }
    }

    /// The domains the stub answers for: the active network's, served
    /// from its netmap, and every other saved network's, which get no
    /// records (NXDOMAIN) so their names never reach a public resolver.
    fn domains(&self) -> Option<MeshDomains> {
        let identity = self.identity.as_ref()?;
        let mut domains = MeshDomains::new(identity.device.org(), identity.domain.clone());
        for network in self
            .saved
            .iter()
            .filter(|network| network.id != identity.device.org())
        {
            let Ok(Some(dormant)) = self.store.network(network.id).identity() else {
                continue;
            };
            if let Err(error) = domains.insert(network.id, dormant.domain) {
                tracing::debug!(%error, "a saved network's domain is not held back");
            }
        }
        Some(domains)
    }

    /// Applies a netmap from the session (or the held one at start).
    async fn apply_netmap(
        &mut self,
        netmap: Arc<Netmap>,
        changes: Option<acequia_core::PeerChanges>,
    ) {
        let Some(identity) = &self.identity else {
            tracing::warn!("netmap before registration ignored");
            return;
        };
        if netmap.node != identity.device {
            tracing::warn!("netmap of another device ignored");
            return;
        }
        tracing::info!(
            version = netmap.version.0,
            peers = netmap.peers.len(),
            rules = netmap.rules.len(),
            outbound = ?netmap.outbound,
            "netmap applied"
        );
        self.set_active_account(netmap.names.account.clone());
        let changes = self.mesh.peers_mut().set_netmap(netmap, changes.as_ref());
        self.apply_view(changes).await;
    }

    /// At start: a held netmap whose organization keeps the connection on
    /// brings it up, even when an administrator turned it off before.
    fn keep_locked_up(&mut self, held: Option<Netmap>) -> Option<Netmap> {
        if held.as_ref().is_some_and(|held| held.access.locked) && !self.prefs.want_up {
            tracing::info!("the organization keeps this connection on; bringing it up");
            self.prefs.want_up = true;
            self.shared.update(|core| core.want_up = true);
        }
        held
    }

    /// Takes whether the organization keeps the DNS filter on, and turns it
    /// on when it does and the person had it off.
    async fn keep_dns_filter(&mut self, lock: DnsFilterLock) {
        let file = DnsFilterLockFile {
            locked: lock.locked,
        };
        if !self.shared.set_dns_filter_lock(lock) {
            // Told again by a new session: an administrator of the machine
            // who turned the filter off since is left alone.
            return;
        }
        if let Err(error) = self.state.save_dns_filter_lock(file) {
            tracing::warn!(error = %error_chain(&error), "the DNS filter lock is not saved");
        }
        if !self.filter_forced_on() {
            return;
        }
        self.refresh_system_dns().await;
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
    pub(super) fn resume_dns_filter_lock(&mut self) {
        match self.state.dns_filter_lock() {
            Ok(saved) => {
                self.shared.set_dns_filter_lock(DnsFilterLock {
                    locked: saved.unwrap_or_default().locked,
                });
                self.filter_forced_on();
            }
            Err(error) => {
                tracing::warn!(error = %error_chain(&error), "the saved DNS filter lock cannot be read");
            }
        }
    }

    /// Moves every consumer of the effective view by `changes`.
    async fn apply_view(&mut self, changes: ViewChanges) {
        if changes.is_empty() {
            return;
        }
        let (Some(identity), Some(domains)) = (&self.identity, self.domains()) else {
            return;
        };
        let Some(names) = self
            .mesh
            .follow(&changes, &identity.name, &domains, Instant::now())
        else {
            return;
        };
        let Some(view) = self.mesh.peers().view() else {
            return;
        };
        if changes.rebuilt || changes.netmap {
            self.blocklists.pin(&view.dns.blocklists, &view.dns.allowed);
        }
        let peers = self.mesh.peers();
        self.shared
            .set_netmap(view, self.mesh.aliases(), &identity.domain, |id| {
                peers.is_on_demand(id)
            });
        let names = u32::try_from(names).unwrap_or(u32::MAX);
        self.shared.update(|core| core.dns.names = names);
        self.dirty = true;

        if self.prefs.want_up {
            if self.tunnel.is_some() {
                self.update_tunnel(&changes, &domains).await;
            } else {
                self.open_tunnel().await;
            }
        }
        self.apply_exit().await;
        self.shared.publish_peers();
    }

    /// Where the node's internet traffic goes now, and the route for it.
    fn exit_plan(&self) -> (ExitUse, ExitRoute) {
        // A switch that left an exit node with the kill switch on keeps
        // internet blocked until its target is up.
        let hold = self.switch.as_ref().is_some_and(|switch| switch.hold);
        let local_network = self.shared.local_network();
        let Some(exit) = self.net.exit_node else {
            let route = ExitRoute {
                full_tunnel: hold,
                local_network,
                ..ExitRoute::default()
            };
            return (ExitUse::Direct, route);
        };
        let listed = self.mesh.peers().view().is_some_and(|view| {
            view.access.exits.contains(&exit) && view.peers.contains_key(&exit)
        });
        let blocked = self.settings.exit.kill_switch;
        if !listed || self.offline.contains(&exit) {
            let route = ExitRoute {
                full_tunnel: blocked,
                local_network,
                ..ExitRoute::default()
            };
            return (ExitUse::Unavailable { exit, blocked }, route);
        }
        let route = ExitRoute {
            via: Some(exit),
            full_tunnel: true,
            local_network,
            dns: Some(exit_resolver(exit)),
        };
        (ExitUse::Active { exit }, route)
    }

    /// Moves the tunnel's internet route to the current plan and tells
    /// subscribers (and, when the exit node in use comes or goes, the
    /// device's users through a notice).
    async fn apply_exit(&mut self) {
        let (using, route) = self.exit_plan();
        let full_tunnel = route.full_tunnel;
        let mut failed = None;
        let mut dns_flipped = false;
        if full_tunnel && let Some(tunnel) = &self.tunnel {
            // The session's and the data plane's sockets leave the tunnel
            // before it takes the default routes.
            match tunnel.bypass_sockets().await {
                Ok(true) => self.reapply_socket_hooks().await,
                Ok(false) => {}
                Err(error) => failed = Some(error_chain(&error)),
            }
        }
        if failed.is_none()
            && let (Some(tunnel), Some(view)) = (&mut self.tunnel, self.mesh.peers().view())
        {
            dns_flipped = tunnel.full_tunnel() != full_tunnel;
            if let Err(error) = tunnel
                .route_exit(route, view, self.mesh.aliases(), self.mesh.resolver())
                .await
            {
                failed = Some(error_chain(&error));
            }
        }
        if let Some(reason) = failed {
            tracing::error!(%reason, "cannot route internet traffic; taking the tunnel down");
            self.close_tunnel().await;
            self.shared.update(|core| {
                core.tunnel = TunnelState::Failed {
                    reason: reason.clone(),
                };
                core.last_error = Some(reason);
            });
            self.shared.publish_state();
            return;
        }
        if dns_flipped {
            self.refresh_system_dns().await;
        }
        let serving = self
            .tunnel
            .as_deref()
            .map(Tunnel::exit_serving)
            .unwrap_or_default();
        let mut notice = None;
        let changed = {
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
                changed = core.exit.using != using || core.exit.serving != serving;
                core.exit.using = using.clone();
                core.exit.serving = serving;
            });
            changed
        };
        if let Some(event) = notice {
            tracing::info!(?event, "exit node in use changed state");
            self.shared.publish_notice(Notice::Admin(event));
        }
        if changed {
            self.shared.publish_state();
        }
    }

    /// Hands the view to the running tunnel: engine, routes, allowlist.
    async fn update_tunnel(&mut self, changes: &ViewChanges, domains: &MeshDomains) {
        let moved = match (&self.tunnel, &self.identity) {
            (Some(tunnel), Some(identity)) => tunnel.node() != identity.device,
            _ => false,
        };
        if moved {
            // Another network: same interface, its addresses, routes,
            // engine and data plane.
            self.retarget_tunnel(domains).await;
            return;
        }
        let wanted = self.system_dns_wanted();
        let (Some(tunnel), Some(view)) = (&mut self.tunnel, self.mesh.peers().view()) else {
            return;
        };
        let updated = tunnel
            .update(
                view,
                self.mesh.aliases(),
                domains,
                self.mesh.resolver(),
                wanted,
            )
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
            return;
        }
        let upstreams = tunnel.upstreams();
        self.shared.update(|core| core.dns.upstreams = upstreams);
        if let Some(tunnel) = &self.tunnel {
            self.mesh
                .follow_allowed(&self.data_plane, tunnel.io(), changes);
        }
        self.admit_connected_in(self.mesh.connected_in(changes));
    }

    /// Runs the socket hook again on the live sockets of the session and
    /// the data plane (each waits a bounded time for its owner to run it).
    async fn reapply_socket_hooks(&self) {
        if let Some(tunnel) = &self.tunnel {
            self.data_plane.reapply_socket_hook(tunnel.io()).await;
        }
        if let Some(session) = &self.session
            && tokio::time::timeout(REAPPLY_WAIT, session.reapply_socket_hook())
                .await
                .is_err()
        {
            tracing::warn!("the control socket did not take the host's options in time");
        }
    }

    /// Makes the data plane allow exactly the peers of the view.
    fn sync_allowed(&mut self) {
        if let Some(tunnel) = &self.tunnel {
            self.mesh.sync_allowed(&self.data_plane, tunnel.io());
        }
    }

    /// Lets replies to devices that connected in go without a connect.
    fn admit_connected_in(&self, peers: Vec<DeviceId>) {
        let Some(tunnel) = &self.tunnel else {
            return;
        };
        for peer in peers {
            tunnel.engine().admitted(peer);
        }
    }

    fn system_dns_wanted(&self) -> SystemDnsWanted {
        // Through an exit node every name goes to the stub, which sends it
        // on through the tunnel: nothing leaks to the local network's
        // resolvers. The same while the network blocks names here: those
        // the system asks elsewhere are never filtered.
        let full_tunnel = self.tunnel.as_deref().is_some_and(Tunnel::full_tunnel);
        SystemDnsWanted {
            configure: self.settings.dns.system && self.net.accept_dns,
            default_route: full_tunnel
                || self
                    .settings
                    .dns
                    .default_route
                    .unwrap_or_else(|| self.blocking.now()),
            backend: self.settings.dns.backend,
        }
    }

    /// The host's network or resolver configuration changed under the
    /// running tunnel.
    async fn host_changed(&mut self, event: TunnelEvent) {
        let (Some(tunnel), Some(view)) = (&mut self.tunnel, self.mesh.peers().view()) else {
            return;
        };
        let reapply = tunnel.host_changed(event, view, self.mesh.resolver()).await;
        let (system, upstreams) = (tunnel.system_dns(), tunnel.upstreams());
        self.shared.update(|core| {
            core.dns.system = system;
            core.dns.upstreams = upstreams;
        });
        if reapply {
            if self.switch.is_some() && !self.identified && self.session.is_some() {
                // A switch's session dialing while the bypass was refreshed
                // (the interface's addresses moved) may have bound its
                // socket without the hook and cannot take it until its dial
                // times out: it starts over on a hooked socket instead.
                tracing::debug!("restarting the switch's session on a hooked socket");
                if let Some(tunnel) = &self.tunnel {
                    self.data_plane.reapply_socket_hook(tunnel.io()).await;
                }
                self.stop_session().await;
                self.connect();
            } else {
                self.reapply_socket_hooks().await;
            }
        }
        if event == TunnelEvent::Network {
            // The underlay addresses may have changed with the network.
            if let Some(tunnel) = &self.tunnel {
                self.data_plane.network_changed(tunnel.io());
            }
            self.report_endpoints().await;
            self.posture_wake.notify_one();
        }
    }

    async fn open_tunnel(&mut self) {
        let (Some(identity), Some(domains)) = (&self.identity, self.domains()) else {
            return;
        };
        let Some(view) = self.mesh.peers().view() else {
            return;
        };
        let device = identity.device;
        let result = match self.keypair() {
            Err(error) => Err(error.to_string()),
            Ok(keypair) => match self
                .data_plane
                .attach(Attach {
                    node: device,
                    keypair: &keypair,
                    coordinator: identity.coordinator,
                    socket_hook: Some(&self.underlay.hook()),
                    endpoints_changed: Some(&self.endpoints_changed),
                })
                .await
            {
                Err(error) => Err(error_chain(&error)),
                Ok(io) => {
                    let params = TunnelParams {
                        settings: &self.settings.tunnel,
                        exit: &self.settings.exit,
                        journals: &self.journals,
                        bypass: &self.underlay,
                        netmap: view,
                        aliases: self.mesh.aliases(),
                        domains: &domains,
                        resolver: self.mesh.resolver(),
                        system_dns: self.system_dns_wanted(),
                        failures: self.failures_tx.clone(),
                        requests: self.peer_requests_tx.clone(),
                        events: self.tunnel_events_tx.clone(),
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
                self.shared
                    .set_probe(Some(acequia_tunnel::status::Running::probe(
                        tunnel.engine(),
                        tunnel.io(),
                    )));
                self.tunnel = Some(Box::new(tunnel));
                self.mesh.forget_allowed();
                self.sync_allowed();
                self.offer_relay();
                self.admit_connected_in(self.mesh.all_connected_in());
                self.shared.update(|core| {
                    core.tunnel = TunnelState::Up { interface };
                    core.dns.stub = stub;
                    core.dns.system = system;
                    core.dns.upstreams = upstreams;
                });
                self.report_endpoints().await;
                self.apply_exit().await;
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

    /// Points the system resolver at the stub for the names it should get
    /// now.
    async fn route_system_dns(&mut self) {
        let wanted = self.system_dns_wanted();
        let Some(domains) = self.domains() else {
            return;
        };
        if let Some(tunnel) = &mut self.tunnel {
            tunnel.route_dns(&domains, wanted).await;
            let system = tunnel.system_dns();
            self.shared.update(|core| core.dns.system = system);
        }
    }

    async fn refresh_system_dns(&mut self) {
        let wanted = self.system_dns_wanted();
        let domains = self.domains();
        let (Some(tunnel), Some(view), Some(domains)) =
            (&mut self.tunnel, self.mesh.peers().view(), domains)
        else {
            return;
        };
        tunnel
            .set_system_dns(wanted, &domains, view, self.mesh.resolver())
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
            self.shared.set_probe(None);
            tunnel.close().await;
        }
        self.mesh.forget_allowed();
        // Reports of pumps that stopped meanwhile are stale now.
        while self.failures.try_recv().is_ok() {}
        // So are the requests of its engine and its watchers' reports.
        while self.peer_requests.try_recv().is_ok() {}
        while self.tunnel_events.try_recv().is_ok() {}
        self.shared.update(|core| {
            if matches!(core.tunnel, TunnelState::Up { .. }) {
                core.tunnel = TunnelState::Down;
            }
            core.dns.stub = None;
            core.dns.system = SystemDns::Off;
            core.exit.serving = acequia_ipc::ExitServing::Off;
        });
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
            Err(error) => {
                tracing::warn!(error = %error_chain(&error), "cannot save the coordinators");
            }
        }
    }

    /// Binds the DNS history to the active network's directory.
    pub(crate) fn follow_dns_history(&self) {
        let dir = self.active.map(|org| self.store.network(org));
        self.shared.analytics().follow(dir.clone());
        self.shared.dns_history().follow(dir);
    }

    /// Writes the held netmap and the pairs when they changed.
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
        if let Err(error) = saved {
            tracing::warn!(error = %error_chain(&error), "cannot save the netmap");
            return;
        }
        self.dirty = false;
    }

    async fn stop(&mut self) {
        self.save();
        self.shared.dns_history().save();
        self.shared.analytics().save();
        self.stop_session().await;
        self.close_tunnel().await;
        tracing::info!("daemon stopped");
    }
}

/// Waits until `deadline`, or forever without one.
async fn until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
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

fn failed(error: &StateError) -> IpcError {
    let reason = error_chain(error);
    tracing::error!(%reason, "state change failed");
    IpcError::Failed(reason)
}

/// The device name the OS shows for this machine (istmo's `device_name`:
/// the pretty host name, computer name or host name), made a DNS label:
/// what a join asks for when neither the request nor the configuration
/// names the device.
/// The key the network's coordinators announced they rotate to, unless it
/// is `pinned` already; none when the file cannot be read.
pub(crate) fn next_coordinator_key(
    state: &StateDir,
    pinned: CoordinatorKey,
) -> Option<CoordinatorKey> {
    state
        .next_coordinator_key()
        .unwrap_or_else(|error| {
            tracing::warn!(error = %error_chain(&error), "the saved next coordinator key is not used");
            None
        })
        .filter(|next| *next != pinned)
}

/// The coordinators saved for the network in `state`, tried after the
/// one its identity names; none when the file cannot be read.
pub(crate) fn known_coordinators(state: &StateDir) -> Vec<CoordinatorEndpoint> {
    state.coordinators().unwrap_or_else(|error| {
        tracing::warn!(error = %error_chain(&error), "the saved coordinators are not used");
        Vec::new()
    })
}

fn system_device_name() -> Option<DeviceName> {
    let shown = istmo_plugins::device_name()?;
    let name = DeviceName::from_host_name(&shown);
    if name.is_none() {
        tracing::debug!("the system device name has no usable characters");
    }
    name
}
