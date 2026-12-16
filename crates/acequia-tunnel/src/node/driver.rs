//! The node's task: the only writer of its state, driven by the app's
//! changes, session events, the engine's peer requests and timers.

use std::collections::HashSet;
use std::net::{Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use acequia_core::control::admin::{AdminCall, AdminReply};
use acequia_core::control::{Approval, Incoming, LookupKey, OnDemandPeer, PeerEndpoints};
use acequia_core::{DeviceId, DeviceName, Peer, StaticKeypair};
use acequia_dns::{MeshDomains, MeshLookup, Resolver, Upstreams};
use acequia_ipc::tunnel::StartOptions;
use acequia_ipc::{
    CoordinatorTarget, ExitNode, ExitStatus, IpcError, JoinError, Login, LoginState, Preferences,
    Request, SessionState, SystemDns, TunnelState,
};
use acequia_session::{
    CoordinatorResolver, Credentials, Event, Held, Session, SessionConfig, Stop,
};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;

use super::{InterfacePlan, NodeConfig, NodeError, TunnelHost};
use crate::account::PendingJoin;
use crate::dataplane::{Attach, DataPlane, RelayTarget};
use crate::dns::{LOCAL_QUERY_QUEUE, LocalDns};
use crate::engine::{Engine, PeerRequest, QueueReader as _};
use crate::logs::LogRing;
use crate::mesh::Mesh;
use crate::requests::{Answer, Connected, LazyNames, NAME_QUEUE, NameQuery, PeerRequests};
use crate::state::{Identity, StateDir};
use crate::status::{Core, DnsCore, EventSink, Shared, self_device};
use crate::view::ViewChanges;

/// Interval at which a changed netmap and pairs are written, and traffic
/// is reported to keep on-demand pairs alive.
const SAVE_INTERVAL: Duration = Duration::from_secs(10);
/// Interval at which packets waiting too long for a peer are released.
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// Connects and lookups the engine may queue.
const PEER_REQUEST_QUEUE: usize = 256;

/// What the user chose, kept in the state directory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Prefs {
    /// Connect while the tunnel runs.
    want_up: bool,
    /// Answer every name, not only mesh names (Android sends the stub
    /// every name either way).
    accept_dns: bool,
}

impl Default for Prefs {
    fn default() -> Self {
        Self {
            want_up: true,
            accept_dns: true,
        }
    }
}

/// What the node's task is asked to do.
#[derive(Debug)]
pub(super) enum Command {
    /// A change from the app: `Up`, `Down`, `Login`, `Logout`,
    /// `SetPreferences`.
    Request(Request, oneshot::Sender<Result<(), IpcError>>),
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
    /// The pumps and the stub inside the tunnel; dropping it stops them.
    pumps: JoinSet<()>,
}

pub(super) struct Driver<D: DataPlane, H: TunnelHost> {
    config: NodeConfig,
    state: StateDir,
    data_plane: D,
    host: Arc<H>,
    shared: Arc<Shared>,
    mesh: Mesh,
    identity: Option<Identity>,
    prefs: Prefs,
    /// The coordinator of a login waiting for its registration.
    pending: Option<PendingJoin>,
    session: Option<Arc<Session>>,
    identified: bool,
    events: Option<mpsc::Receiver<Event>>,
    tunnel: Option<Running<D::Io>>,
    tunnel_state: watch::Sender<TunnelState>,
    relay: Option<SocketAddr>,
    online: HashSet<DeviceId>,
    system_upstreams: Vec<SocketAddr>,
    dirty: bool,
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
    Save,
    Sweep,
}

impl<D: DataPlane, H: TunnelHost> Driver<D, H> {
    pub(super) fn load(
        config: NodeConfig,
        state: StateDir,
        data_plane: D,
        host: Arc<H>,
        sink: Arc<dyn EventSink>,
        logs: Arc<LogRing>,
        tunnel_state: watch::Sender<TunnelState>,
    ) -> Result<Self, NodeError> {
        let identity = state.identity()?;
        let prefs: Prefs = state.prefs()?;
        let resolver = Arc::new(Resolver::new(config.resolver, Upstreams::from(Vec::new())));
        let (names_tx, names) = mpsc::channel(NAME_QUEUE);
        resolver.set_mesh_lookup(Some(
            Arc::new(LazyNames::from(names_tx)) as Arc<dyn MeshLookup>
        ));
        let core = Core {
            login: identity.as_ref().map_or(LoginState::LoggedOut, |identity| {
                LoginState::LoggedIn(Box::new(self_device(identity)))
            }),
            want_up: prefs.want_up,
            session: SessionState::Idle,
            tunnel: TunnelState::Down,
            preferences: Preferences {
                accept_dns: prefs.accept_dns,
                exit_node: None,
            },
            operator: None,
            last_error: None,
            join_error: None,
            enroll_error: None,
            dns: DnsCore {
                stub: Some(crate::dns::stub_socket()),
                system: SystemDns::Off,
                domain: identity.as_ref().map(|identity| identity.domain.clone()),
                names: 0,
                upstreams: Vec::new(),
                blocklists: Vec::new(),
            },
            exit: ExitStatus::default(),
            networks: acequia_ipc::Networks::default(),
            switch: None,
        };
        let shared = Arc::new(Shared::new(core, Arc::clone(&resolver), logs));
        shared.set_sink(sink);
        let (failures_tx, failures) = mpsc::channel(8);
        let (peer_requests_tx, peer_requests) = mpsc::channel(PEER_REQUEST_QUEUE);
        let mut driver = Self {
            config,
            state,
            data_plane,
            host,
            shared,
            mesh: Mesh::new(resolver),
            identity,
            prefs,
            pending: None,
            session: None,
            identified: false,
            events: None,
            tunnel: None,
            tunnel_state,
            relay: None,
            online: HashSet::new(),
            system_upstreams: Vec::new(),
            dirty: false,
            failures_tx,
            failures,
            peer_requests_tx,
            peer_requests,
            names,
            requests: PeerRequests::default(),
            session_tasks: JoinSet::new(),
            admin_calls: JoinSet::new(),
        };
        driver.load_held();
        Ok(driver)
    }

    pub(super) fn shared(&self) -> Arc<Shared> {
        Arc::clone(&self.shared)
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

    pub(super) async fn run(
        mut self,
        mut commands: mpsc::Receiver<Command>,
        options: StartOptions,
    ) {
        let login = match (options.login, options.join) {
            (Some(login), _) => Some(login),
            (None, Some(join)) => {
                match CoordinatorResolver::default()
                    .resolve(join.link.coordinators())
                    .await
                {
                    Ok(address) => Some(join.login(address)),
                    Err(error) => {
                        let reason = crate::error_chain(&error);
                        tracing::warn!(%reason, "join at start refused");
                        self.shared.update(|core| core.last_error = Some(reason));
                        None
                    }
                }
            }
            (None, None) => None,
        };
        if let Some(login) = login {
            if let Err(error) = self.login(login).await {
                tracing::warn!(%error, "login at start refused");
                self.shared
                    .update(|core| core.last_error = Some(error.to_string()));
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
        loop {
            let wake = tokio::select! {
                command = commands.recv() => Wake::Command(command),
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
            Request::Login(login) => self.login(*login).await,
            Request::Enroll(request) => self.enroll(*request).await,
            Request::Logout => self.logout().await,
            Request::SetPreferences(update) => {
                if let Some(ExitNode::Device(_)) = update.exit_node {
                    return Err(IpcError::Invalid(
                        "exit nodes are not available on this device yet".to_owned(),
                    ));
                }
                if let Some(accept) = update.accept_dns {
                    self.prefs.accept_dns = accept;
                    self.save_prefs()?;
                    self.shared
                        .update(|core| core.preferences.accept_dns = accept);
                    self.apply_upstreams();
                }
                Ok(())
            }
            Request::Status
            | Request::Peers { .. }
            | Request::Dns
            | Request::Logs { .. }
            | Request::SetOperator { .. }
            | Request::Admin(_)
            | Request::Posture
            | Request::ExitNodes
            // The node resolves the link and sends the login it amounts to.
            | Request::InspectInvite(_)
            | Request::Join(_)
            | Request::Enrollment(_)
            | Request::LoginStart(_)
            | Request::LinkLogin(_)
            | Request::Networks => Err(IpcError::Malformed),
            Request::CheckNetwork { .. }
            | Request::SwitchNetwork { .. }
            | Request::CancelSwitch
            | Request::RenameNetwork { .. }
            | Request::RemoveNetwork { .. } => Err(IpcError::Invalid(
                "saved networks are not supported on this device yet".to_owned(),
            )),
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
        if let Some(identity) = &self.identity {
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
        let keypair = match self.keypair() {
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

    /// Registers without an invite.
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
        let coordinator = request.target.coordinator.ok_or_else(|| {
            IpcError::Invalid("no coordinator: the join link carries its address and key".into())
        })?;
        let name = request
            .name
            .ok_or_else(|| IpcError::Invalid("no device name".to_owned()))?;
        self.disconnect().await;
        let keypair = self.keypair()?;
        let org_key = request.target.org_key;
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
        self.shared.update(|core| {
            core.login = LoginState::Registering;
            core.last_error = None;
            core.join_error = None;
            core.enroll_error = None;
        });
        tracing::info!(name = %name, "registering without an invite");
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
        let coordinator = login.coordinator.ok_or_else(|| {
            IpcError::Invalid("no coordinator: the invite link carries its address and key".into())
        })?;
        let name = login
            .name
            .ok_or_else(|| IpcError::Invalid("no device name".to_owned()))?;
        self.disconnect().await;
        let keypair = self.keypair()?;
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
        self.shared.update(|core| {
            core.login = LoginState::Registering;
            core.last_error = None;
            core.join_error = None;
        });
        tracing::info!(name = %name, "registering with an invite code");
        Ok(())
    }

    async fn logout(&mut self) -> Result<(), IpcError> {
        self.disconnect().await;
        self.pending = None;
        self.state.forget().map_err(|error| failed(&error))?;
        self.identity = None;
        self.mesh.clear();
        self.online.clear();
        self.dirty = false;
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
        self.start_session(coordinator, keypair, credentials, held);
    }

    fn start_session(
        &mut self,
        coordinator: CoordinatorTarget,
        keypair: StaticKeypair,
        credentials: Credentials,
        held: Held,
    ) {
        let config = SessionConfig {
            outbound_budget: self.config.outbound_budget,
            compact: true,
            socket_hook: self.host.socket_hook(),
            ..SessionConfig::new(coordinator.address, coordinator.key, keypair)
        };
        let (session, events) = Session::resume(config, credentials, held);
        let session = Arc::new(session);
        let shared = Arc::clone(&self.shared);
        self.session_tasks.spawn(crate::account::forward_notices(
            Arc::clone(&session),
            move |notice| shared.publish_notice(notice),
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
        if let Some(session) = self.session.take().and_then(|s| Arc::try_unwrap(s).ok()) {
            session.shutdown().await;
        }
    }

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
                if let Err(error) = self.state.save_identity(&identity) {
                    tracing::error!(%error, "cannot save the device identity");
                }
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
                self.shared
                    .update(|core| core.session = SessionState::Connected);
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
                self.peer_endpoints(&update);
                return;
            }
            Event::Relay(address) => {
                self.relay = Some(address);
                self.offer_relay();
                return;
            }
            Event::Disconnected(reason) => {
                let reason = crate::error_chain(&reason);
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
        let reason = crate::error_chain(stop);
        if let Some(pending) = self.pending.take() {
            tracing::warn!(%reason, "login failed");
            let _ = self.set_want_up(false);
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

    fn domains(&self) -> Option<MeshDomains> {
        self.identity
            .as_ref()
            .map(|identity| MeshDomains::new(identity.device.org(), identity.domain.clone()))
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
        self.shared.publish_peers();
    }

    async fn update_tunnel(&mut self, changes: &ViewChanges) {
        let (Some(view), Some(domains)) = (self.mesh.peers().view(), self.domains()) else {
            return;
        };
        let Some(tunnel) = &mut self.tunnel else {
            return;
        };
        tunnel.engine.update(view, self.mesh.aliases());
        let plan = InterfacePlan::for_node(view, self.mesh.aliases(), &domains, self.config.mtu);
        if plan != tunnel.plan {
            // New addresses or routes (an organization appeared): the OS
            // applies them, and the pumps move to the device it returns.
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
                }
                Err(reason) => {
                    tracing::error!(%reason, "cannot reconfigure the tunnel");
                    self.close_tunnel();
                    self.set_tunnel(TunnelState::Failed { reason });
                    return;
                }
            }
        }
        let io = Arc::clone(&tunnel.io);
        self.mesh.follow_allowed(&self.data_plane, &io, changes);
        self.admit_connected_in(self.mesh.connected_in(changes))
            .await;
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
        let plan = InterfacePlan::for_node(view, self.mesh.aliases(), &domains, self.config.mtu);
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
        let pumps = spawn_pumps(
            reader,
            writer,
            &engine,
            &io,
            self.mesh.resolver(),
            &self.failures_tx,
        );
        self.shared.set_engine(Some(Arc::clone(&engine)));
        self.tunnel = Some(Running {
            engine,
            io: Arc::clone(&io),
            plan,
            pumps,
        });
        self.mesh.forget_allowed();
        self.mesh.sync_allowed(&self.data_plane, &io);
        self.offer_relay();
        self.admit_connected_in(self.mesh.all_connected_in()).await;
        let backend = self.host.name().to_owned();
        self.shared
            .update(|core| core.dns.system = SystemDns::Configured { backend });
        self.apply_upstreams();
        self.set_tunnel(TunnelState::Up {
            interface: self.host.name().to_owned(),
        });
        self.report_endpoints().await;
        tracing::info!("tunnel up");
    }

    fn close_tunnel(&mut self) {
        if self.tunnel.take().is_some() {
            self.shared.set_engine(None);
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
        let upstreams = match (self.prefs.accept_dns, self.mesh.peers().view()) {
            (true, Some(view)) => Upstreams::from_node(&view.dns, &self.system_upstreams),
            _ => Upstreams::from(Vec::new()),
        };
        let addresses = upstreams.addresses().to_vec();
        self.mesh.resolver().set_upstreams(upstreams);
        self.shared.update(|core| core.dns.upstreams = addresses);
    }

    async fn network_changed(&mut self, upstreams: Vec<SocketAddr>) {
        self.system_upstreams = upstreams;
        self.apply_upstreams();
        if let Some(tunnel) = &self.tunnel {
            self.data_plane.network_changed(&tunnel.io);
        }
        self.report_endpoints().await;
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

    fn peer_endpoints(&mut self, update: &PeerEndpoints) {
        if let Some(tunnel) = &self.tunnel {
            self.data_plane.peer_endpoints(&tunnel.io, update);
        }
        let online = !update.endpoints.is_empty();
        let changed = if online {
            self.online.insert(update.peer)
        } else {
            self.online.remove(&update.peer)
        };
        if changed && self.shared.set_online(update.peer, online) {
            self.shared.publish_peers();
        }
    }

    async fn admit_connected_in(&self, peers: Vec<DeviceId>) {
        let Some(tunnel) = &self.tunnel else {
            return;
        };
        for peer in peers {
            if let Err(error) = tunnel.engine.admitted(&*tunnel.io, peer).await {
                tracing::debug!(%error, "held packets not sent");
            }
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
                    });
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
            });
        }
        self.admit_connected_in(vec![peer]).await;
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
        match saved {
            Ok(()) => self.dirty = false,
            Err(error) => tracing::warn!(%error, "cannot save the netmap"),
        }
    }

    async fn stop(&mut self) {
        self.save();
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
