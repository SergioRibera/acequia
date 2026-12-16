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
mod blocklists;
mod bypass;
mod on_demand;
mod tunnel;
mod view;

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use acequia_core::control::admin::{AdminCall, AdminEvent, AdminReply, Notice};
use acequia_core::control::{Approval, PeerEndpoints};
use acequia_core::{DeviceId, DeviceName, Netmap, StaticKeypair};
use acequia_dns::{
    FetchConfig, Fetcher, MeshDomains, MeshLookup, Resolver, ResolverConfig, Upstreams,
};
use acequia_ipc::{
    Access, CoordinatorTarget, ExitNode, ExitStatus, ExitUse, IpcError, JoinError, Login,
    LoginState, OperatorName, Preferences, PreferencesUpdate, SessionState, SystemDns, TunnelState,
};
use acequia_session::{Credentials, Event, Held, Session, SessionConfig, Stop};
use istmo_plugins::{EndpointError, SystemServer, UserId};
use tokio::runtime::Handle;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::{JoinHandle, JoinSet};

use self::blocklists::{Blocklists, error_chain};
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
use crate::posture::{HostPosture, PostureProbe};
use crate::state::{AccountId, Identity, Operator, Prefs, StateDir, StateError};
use acequia_tunnel::account::PendingJoin;
use acequia_tunnel::mesh::Mesh;
use acequia_tunnel::requests::{Answer, LazyNames, NAME_QUEUE, NameQuery, PeerRequests};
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
const TUNNEL_EVENT_QUEUE: usize = 2;
/// How long the daemon waits for the session to run the socket hook on its
/// live socket; a session that is not streaming answers at once or once it
/// is.
const REAPPLY_WAIT: Duration = Duration::from_secs(1);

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
    /// logins are taken one at a time, and may become the operator.
    Login(Box<Login>, Caller),
    /// Registers without an invite, under the same rule as `Login`.
    Enroll(Box<acequia_ipc::EnrollRequest>, Caller),
    Logout,
    SetOperator(Option<OperatorName>),
    SetPreferences(PreferencesUpdate),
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
        Self::start_with(settings, data_plane, logs, Arc::new(HostPosture::default())).await
    }

    /// [`Daemon::start`] with the posture the node reports taken from
    /// `posture` instead of the host (tests).
    ///
    /// # Errors
    ///
    /// As [`Daemon::start`].
    pub async fn start_with<D: DataPlane>(
        settings: Settings,
        data_plane: D,
        logs: Arc<LogRing>,
        posture: Arc<dyn PostureProbe>,
    ) -> Result<Self, DaemonError> {
        let state = StateDir::from(settings.state_dir.clone());
        state.create()?;
        let journals = Journals::from(settings.state_dir.as_path());
        journals.recover().await;
        let identity = state.identity()?;
        let prefs = load_prefs(&state, identity.as_ref())?;
        let (held, held_pairs) = held_view(&state, identity.as_ref());
        let operator = resolve_operator(prefs.operator.as_ref());

        let (resolver, names) = stub_resolver();
        let core = initial_core(identity.as_ref(), &prefs);
        let gate = gate_of(&prefs, operator.as_ref(), identity.is_some());
        let shared = Arc::new(Shared::new(core, gate, Arc::clone(&resolver), logs));

        let (commands, inbox) = mpsc::channel(COMMAND_QUEUE);
        let runtime = Handle::current();
        let handler = IpcHandler::new(Arc::clone(&shared), commands.clone(), runtime.clone());
        let endpoint = acequia_ipc::endpoint();
        // A socket directory; Windows names pipes instead.
        #[cfg(unix)]
        let endpoint = match &settings.ipc_directory {
            Some(directory) => endpoint.with_directory(directory),
            None => endpoint,
        };
        let server = endpoint
            .serve_service(access_policy(), IpcService(handler))
            .map_err(DaemonError::Endpoint)?;
        shared.set_publisher(server.publisher());

        let fetch = FetchConfig {
            destinations: settings.dns.blocklist_destinations,
            ..FetchConfig::new(settings.cache_dir.join("blocklists"))
        };
        let fetcher = Fetcher::new(fetch)
            .inspect_err(|error| tracing::warn!(%error, "blocklists will not be downloaded"))
            .ok();
        let blocklists = Blocklists::start(fetcher, Arc::clone(&resolver), Arc::clone(&shared));
        let (failures_tx, failures) = mpsc::channel(8);
        let (peer_requests_tx, peer_requests) = mpsc::channel(PEER_REQUEST_QUEUE);
        let (tunnel_events_tx, tunnel_events) = mpsc::channel(TUNNEL_EVENT_QUEUE);
        let mut node = Node {
            // Before `settings` moves in.
            underlay: UnderlayBypass::new(settings.exit.socket_bypass()),
            settings,
            state,
            journals,
            data_plane,
            shared: Arc::clone(&shared),
            mesh: Mesh::new(resolver),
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
            posture_wake: Arc::new(Notify::new()),
        };
        if !held_pairs.is_empty() {
            node.mesh.peers_mut().upsert_pairs(held_pairs);
        }
        if let Some(held) = held {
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
/// way when the daemon stopped goes with that registration.
fn load_prefs(state: &StateDir, identity: Option<&Identity>) -> Result<Prefs, StateError> {
    let mut prefs: Prefs = state.prefs()?;
    if identity.is_none() && matches!(prefs.operator, Some(Operator::Joined(_))) {
        prefs.operator = None;
        state.save_prefs(&prefs)?;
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
/// local user for registering while the device is not `held` (registered
/// or registering) and no administrator designated an operator.
fn gate_of(prefs: &Prefs, operator: Option<&AccountId>, held: bool) -> Gate {
    Gate {
        operator: operator.cloned(),
        open: !held && !prefs.operator.as_ref().is_some_and(Operator::is_designated),
    }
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
    }
}

fn preferences(prefs: &Prefs) -> Preferences {
    Preferences {
        accept_dns: prefs.accept_dns,
        exit_node: prefs.exit_node,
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
}

/// The daemon task's state.
struct Node<D: DataPlane> {
    settings: Settings,
    state: StateDir,
    journals: Journals,
    data_plane: D,
    shared: Arc<Shared>,
    /// The effective view, aliases, the stub's records and the data
    /// plane's allowlist.
    mesh: Mesh,
    blocklists: Blocklists,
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
    tunnel: Option<Tunnel<D::Io>>,
    /// The netmap or the pairs changed since they were saved.
    dirty: bool,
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
}

impl<D: DataPlane> Node<D> {
    async fn run(mut self, mut commands: mpsc::Receiver<Command>) {
        let mut save = tokio::time::interval(SAVE_INTERVAL);
        save.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
        sweep.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            let wake = tokio::select! {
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
                Wake::Save => {
                    self.save();
                    self.touch().await;
                }
                Wake::Sweep => self.sweep().await,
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
                if self.tunnel.is_none() && self.mesh.peers().view().is_some() {
                    self.open_tunnel().await;
                }
                Ok(())
            }
            Change::Down => {
                self.set_want_up(false)?;
                self.disconnect().await;
                if self.pending.take().is_some() {
                    self.shared
                        .update(|core| core.login = LoginState::LoggedOut);
                    self.forget_joined_operator();
                }
                Ok(())
            }
            Change::Login(login, caller) => {
                if !caller.may(Access::Register, &self.gate()) {
                    return Err(IpcError::Denied);
                }
                self.login(*login).await?;
                self.take_operator(&caller);
                Ok(())
            }
            Change::Enroll(request, caller) => {
                if !caller.may(Access::Register, &self.gate()) {
                    return Err(IpcError::Denied);
                }
                self.enroll(*request).await?;
                self.take_operator(&caller);
                Ok(())
            }
            Change::Logout => {
                self.logout().await?;
                self.forget_joined_operator();
                Ok(())
            }
            Change::SetOperator(name) => {
                if let Some(name) = &name {
                    UserId::lookup(name.as_str())
                        .map_err(|_| IpcError::Invalid(format!("no local account `{name}`")))?;
                }
                self.set_operator(name.map(Operator::Designated))?;
                Ok(())
            }
            Change::SetPreferences(update) => {
                let exit_changed = update.exit_node.is_some();
                if let Some(exit_node) = update.exit_node {
                    self.prefs.exit_node = match exit_node {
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
                if exit_changed {
                    self.apply_exit().await;
                }
                Ok(())
            }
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
        if let Some(identity) = &self.identity {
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
        let keypair = match self.keypair() {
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
    async fn enroll(&mut self, request: acequia_ipc::EnrollRequest) -> Result<(), IpcError> {
        if let Some(identity) = &self.identity {
            return Err(match request.target.org_key {
                Some(org_key) if org_key != identity.org_key => {
                    IpcError::Join(JoinError::OtherNetwork {
                        domain: identity.domain.clone(),
                    })
                }
                Some(_) => IpcError::Join(JoinError::AlreadyMember {
                    name: identity.name.clone(),
                }),
                None => IpcError::AlreadyLoggedIn,
            });
        }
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
            keypair,
            Credentials::Enroll {
                via: request.via,
                name: name.clone(),
                org_key,
            },
            Held::default(),
        );
        self.pending = Some(PendingJoin {
            coordinator,
            org_key,
        });
        self.set_want_up(true)?;
        tracing::info!(name = %name, coordinator = %coordinator.address, "registering without an invite");
        Ok(())
    }

    async fn login(&mut self, login: Login) -> Result<(), IpcError> {
        if let Some(identity) = &self.identity {
            return Err(match login.org_key {
                Some(org_key) if org_key != identity.org_key => {
                    IpcError::Join(JoinError::OtherNetwork {
                        domain: identity.domain.clone(),
                    })
                }
                Some(_) => IpcError::Join(JoinError::AlreadyMember {
                    name: identity.name.clone(),
                }),
                None => IpcError::AlreadyLoggedIn,
            });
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
            keypair,
            Credentials::Invite {
                code: login.code,
                name: name.clone(),
                org_key: login.org_key,
            },
            Held::default(),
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
            self.identity.is_some() || self.pending.is_some(),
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

    /// The registration is gone: so is the operator it made.
    fn forget_joined_operator(&mut self) {
        if !matches!(self.prefs.operator, Some(Operator::Joined(_))) {
            return;
        }
        if let Err(error) = self.set_operator(None) {
            tracing::warn!(%error, "the operator's removal is not saved");
        }
    }

    async fn logout(&mut self) -> Result<(), IpcError> {
        self.disconnect().await;
        self.pending = None;
        self.state.forget().map_err(|error| failed(&error))?;
        self.identity = None;
        self.mesh.clear();
        self.dirty = false;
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
        let held = Held {
            netmap: self.mesh.peers().held().cloned(),
            on_demand: self.mesh.peers().pairs().cloned().collect(),
        };
        self.start_session(coordinator, keypair, credentials, held);
    }

    fn start_session(
        &mut self,
        coordinator: CoordinatorTarget,
        keypair: StaticKeypair,
        credentials: Credentials,
        held: Held,
    ) {
        let tuning = self.settings.session;
        let config = SessionConfig {
            keepalive: tuning.keepalive,
            timeout: tuning.timeout,
            backoff_initial: tuning.backoff_initial,
            backoff_max: tuning.backoff_max,
            outbound_budget: self.settings.outbound_budget,
            socket_hook: Some(self.underlay.hook()),
            ..SessionConfig::new(coordinator.address, coordinator.key, keypair)
        };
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
        self.session = Some(session);
        self.identified = false;
        self.events = Some(events);
        self.shared
            .update(|core| core.session = SessionState::Connecting);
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
            session.shutdown().await;
        }
    }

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
                self.identified = true;
                self.shared
                    .update(|core| core.session = SessionState::Connected);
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
            Event::Netmap { netmap, changes } => self.apply_netmap(netmap, changes).await,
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
                self.peer_endpoints(&update);
                // The exit node in use may have come or gone.
                if self.prefs.exit_node.is_some() {
                    self.apply_exit().await;
                }
                return;
            }
            Event::Relay(address) => {
                self.relay = Some(address);
                self.offer_relay();
                return;
            }
            Event::Disconnected(reason) => {
                let reason = error_chain(&reason);
                tracing::info!(%reason, "control session disconnected; reconnecting");
                self.identified = false;
                self.shared
                    .update(|core| core.session = SessionState::Disconnected { reason });
            }
            Event::Stopped(stop) => self.on_stop(&stop).await,
        }
        self.shared.publish_state();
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

    fn domains(&self) -> Option<MeshDomains> {
        self.identity
            .as_ref()
            .map(|identity| MeshDomains::new(identity.device.org(), identity.domain.clone()))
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
        let changes = self.mesh.peers_mut().set_netmap(netmap, changes.as_ref());
        self.apply_view(changes).await;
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
            self.blocklists.pin(&view.dns.blocklists);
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
        let Some(exit) = self.prefs.exit_node else {
            return (ExitUse::Direct, ExitRoute::default());
        };
        let listed = self.mesh.peers().view().is_some_and(|view| {
            view.access.exits.contains(&exit) && view.peers.contains_key(&exit)
        });
        let blocked = self.settings.exit.kill_switch;
        if !listed || self.offline.contains(&exit) {
            let route = ExitRoute {
                full_tunnel: blocked,
                ..ExitRoute::default()
            };
            return (ExitUse::Unavailable { exit, blocked }, route);
        }
        let route = ExitRoute {
            via: Some(exit),
            full_tunnel: true,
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
            .as_ref()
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
        self.admit_connected_in(self.mesh.connected_in(changes))
            .await;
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
    async fn admit_connected_in(&self, peers: Vec<DeviceId>) {
        let Some(tunnel) = &self.tunnel else {
            return;
        };
        for peer in peers {
            if let Err(error) = tunnel.engine().admitted(&**tunnel.io(), peer).await {
                tracing::debug!(error = %error_chain(&error), "held packets not sent");
            }
        }
    }

    fn system_dns_wanted(&self) -> SystemDnsWanted {
        // Through an exit node every name goes to the stub, which sends it
        // on through the tunnel: nothing leaks to the local network's
        // resolvers.
        let full_tunnel = self.tunnel.as_ref().is_some_and(Tunnel::full_tunnel);
        SystemDnsWanted {
            configure: self.settings.dns.system && self.prefs.accept_dns,
            default_route: self.settings.dns.default_route || full_tunnel,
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
            self.reapply_socket_hooks().await;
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
                self.tunnel = Some(tunnel);
                self.mesh.forget_allowed();
                self.sync_allowed();
                self.offer_relay();
                self.admit_connected_in(self.mesh.all_connected_in()).await;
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

    /// Writes the held netmap and the pairs when they changed.
    fn save(&mut self) {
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
        self.stop_session().await;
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

/// The device name the OS shows for this machine (istmo's `device_name`:
/// the pretty host name, computer name or host name), made a DNS label:
/// what a join asks for when neither the request nor the configuration
/// names the device.
fn system_device_name() -> Option<DeviceName> {
    let shown = istmo_plugins::device_name()?;
    let name = DeviceName::from_host_name(&shown);
    if name.is_none() {
        tracing::debug!("the system device name has no usable characters");
    }
    name
}
