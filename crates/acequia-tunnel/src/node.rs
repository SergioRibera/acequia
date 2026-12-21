//! The tunnel node: the driver of the tunnel core where the OS hands the
//! node a packet device, as Android's `VpnService` (in the app's process)
//! and iOS's packet tunnel provider (an extension of its own) do.
//!
//! One task owns the node: identity and device key in the state directory,
//! the control session, the effective view ([`Mesh`](crate::mesh::Mesh)),
//! the zudp data plane, the engine with its gate and the DNS stub answering
//! inside the tunnel ([`LocalDns`](crate::dns::LocalDns)). What the OS must
//! apply to its tunnel interface comes out of the view as an
//! [`InterfacePlan`]; the host applies it ([`TunnelHost::open`]) and
//! returns the device's reader and writer, which the engine pumps.
//!
//! The app reaches the node with the client service's API
//! ([`acequia_ipc::tunnel`]): [`TunnelNode::app_message`] answers requests
//! and subscriptions, and events go back through
//! [`TunnelHost::send_to_app`]. The read model is the desktop service's
//! ([`crate::status`]).
//!
//! Unlike the desktop service, the node does not serve exit traffic, use
//! an exit node, download blocklists or report posture yet, and the OS
//! owns routes and system DNS. The node's own sockets stay out of the
//! tunnel whatever it routes: the host's [`TunnelHost::socket_hook`]
//! (Android's `VpnService.protect`) runs on the control session's and the
//! data plane's sockets, so a tunnel holding more than mesh prefixes (an
//! exit node) does not carry its own underlay.

mod driver;

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use acequia_core::{AliasTable, Netmap, OrgPrefix};
use acequia_dns::{MeshDomains, ResolverConfig};
use acequia_ipc::tunnel::{ADMIN_WAIT, AppMessage, CHANGE_WAIT, RESOLVE_WAIT, StartOptions};
use acequia_ipc::{
    Event, InvitePreview, IpcError, MAX_ADMIN_REQUEST_BYTES, MAX_LOG_LINES, MAX_PEERS_PAGE, Reply,
    Request, Response, Topics, TunnelState, codec,
};
use acequia_session::{CoordinatorResolver, SocketHook};
use istmo_vpn::IpPrefix;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use self::driver::{Command, Driver};
use crate::dataplane::DataPlane;
use crate::dns::STUB_ADDR;
use crate::engine::{BatchSize, GateConfig, QueueReader, QueueWriter};
use crate::filter::ConntrackConfig;
use crate::logs::LogRing;
use crate::state::{StateDir, StateError};
use crate::status::{Audience, EventSink, Shared};

/// MTU of the tunnel interface: IPv6's minimum, so tunneled packets plus
/// the data plane's overhead fit any underlay without fragmenting.
pub const DEFAULT_MTU: u16 = 1280;

// The app's waits (`acequia_ipc::tunnel::answer_wait`) count on joins and
// enrollments resolving their coordinators within `RESOLVE_WAIT`.
const _: () =
    assert!(acequia_session::DEFAULT_RESOLVE_TIMEOUT.as_millis() <= RESOLVE_WAIT.as_millis());
/// Changes queued for the node's task.
const COMMAND_QUEUE: usize = 16;

/// How the node runs.
#[derive(Debug, Clone)]
pub struct NodeConfig {
    /// The device's preferences and its saved networks (`networks/`:
    /// per network a device key, identity, preferences, held netmap and
    /// pairs).
    pub state_dir: PathBuf,
    /// Outbound peers accepted ahead of time
    /// ([`acequia_session::SessionConfig::outbound_budget`]).
    pub outbound_budget: u32,
    /// MTU of the tunnel interface.
    pub mtu: u16,
    /// Packets held for peers on demand.
    pub gate: GateConfig,
    /// Connection tracking of the inbound filter.
    pub conntrack: ConntrackConfig,
    /// The DNS stub.
    pub resolver: ResolverConfig,
    /// Packet batches of the pumps.
    pub batch: BatchSize,
}

impl NodeConfig {
    /// Settings for a phone: the mobile outbound budget, and the tables
    /// that grow with traffic kept small for iOS's packet tunnel
    /// extension, which the OS ends above about 50 MiB.
    #[must_use]
    pub fn mobile(state_dir: PathBuf) -> Self {
        Self {
            state_dir,
            outbound_budget: acequia_session::MOBILE_OUTBOUND_BUDGET,
            mtu: DEFAULT_MTU,
            gate: GateConfig {
                destinations: 64,
                max_bytes: 1 << 20,
                ..GateConfig::default()
            },
            conntrack: ConntrackConfig {
                max_flows: 8_192,
                ..ConntrackConfig::default()
            },
            resolver: ResolverConfig::compact(),
            batch: BatchSize::small(),
        }
    }
}

/// What the OS tunnel interface must carry for the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfacePlan {
    /// The node's own addresses: its IPv6 (`/128`) and its IPv4 alias
    /// (`/32`).
    pub addresses: Vec<IpPrefix>,
    /// The `/48` of every organization in the view and the alias range
    /// `100.64.0.0/10` (which holds the DNS stub).
    pub routes: Vec<IpPrefix>,
    /// The resolver the OS sends names to: the stub.
    pub dns_server: IpAddr,
    /// The names the stub answers (mesh domains, reverse zones), for hosts
    /// that send only those to it (iOS split DNS). Android sends it every
    /// name and the stub forwards the others.
    pub dns_domains: Vec<String>,
    /// Interface MTU.
    pub mtu: u16,
}

/// The alias range every IPv4 alias lives in.
const ALIAS_RANGE: (Ipv4Addr, u8) = (Ipv4Addr::new(100, 64, 0, 0), 10);

impl InterfacePlan {
    /// The plan for the node of `netmap` (the effective view), with
    /// `aliases` synced to it and its names under `domains`.
    #[must_use]
    pub fn for_node(
        netmap: &Netmap,
        aliases: &AliasTable,
        domains: &MeshDomains,
        mtu: u16,
    ) -> Self {
        let own_v4 = aliases.get(netmap.node);
        let addresses = std::iter::once(IpAddr::V6(OrgPrefix::device_address(netmap.node)))
            .chain(own_v4.map(IpAddr::V4))
            .map(IpPrefix::host)
            .collect();
        let orgs: std::collections::BTreeSet<_> = std::iter::once(netmap.node.org())
            .chain(netmap.peers.keys().map(acequia_core::Id::org))
            .collect();
        let routes = orgs
            .into_iter()
            .map(|org| IpPrefix::new(IpAddr::V6(OrgPrefix::from(org).network()), OrgPrefix::LEN))
            .chain(std::iter::once(IpPrefix::new(
                IpAddr::V4(ALIAS_RANGE.0),
                ALIAS_RANGE.1,
            )))
            // The lengths are within their family's bits by construction.
            .filter_map(Result::ok)
            .collect();
        Self {
            addresses,
            routes,
            dns_server: IpAddr::V4(STUB_ADDR),
            dns_domains: domains.zones(),
            mtu,
        }
    }
}

/// The OS side of the tunnel, implemented by the host (the app's
/// `VpnService` handler on Android, the extension's provider on iOS).
pub trait TunnelHost: Send + Sync + 'static {
    /// Reads packets from the tunnel device.
    type Reader: QueueReader + 'static;
    /// Writes packets to the tunnel device.
    type Writer: QueueWriter + 'static;

    /// What configures the tunnel interface, for the status (`VpnService`,
    /// `NEPacketTunnelProvider`).
    fn name(&self) -> &'static str;

    /// Applies `plan` to the OS tunnel and returns its packet path. Called
    /// again when the plan changes; the previous reader and writer are
    /// dropped once the new ones run.
    fn open(
        &self,
        plan: &InterfacePlan,
    ) -> impl Future<Output = Result<(Self::Reader, Self::Writer), String>> + Send;

    /// Hands an encoded [`Event`] to the app. Undeliverable events may be
    /// dropped: the app reads the status again when it comes back.
    fn send_to_app(&self, event: Vec<u8>);

    /// What keeps the node's own sockets (the control session's and the
    /// data plane's) out of the tunnel: run on every one of them once it
    /// is bound. `None` when the OS keeps them out already (iOS: a packet
    /// tunnel provider's sockets never enter its tunnel).
    fn socket_hook(&self) -> Option<SocketHook> {
        None
    }
}

/// Why the node could not start.
#[derive(Debug, thiserror::Error)]
pub enum NodeError {
    /// The state directory could not be read or created.
    #[error(transparent)]
    State(#[from] StateError),
}

/// The running node.
pub struct TunnelNode {
    commands: mpsc::Sender<Command>,
    shared: Arc<Shared>,
    app: Arc<AppSink>,
    tunnel: watch::Receiver<TunnelState>,
    task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
}

impl fmt::Debug for TunnelNode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelNode").finish_non_exhaustive()
    }
}

impl TunnelNode {
    /// Starts the node on the current tokio runtime: loads the state
    /// directory, resumes the registered device (or registers with
    /// `options.login`) and brings the tunnel up through `host` as soon as
    /// it has a netmap.
    ///
    /// # Errors
    ///
    /// [`NodeError`] when the state directory is unusable.
    pub fn start<D: DataPlane, H: TunnelHost>(
        config: NodeConfig,
        data_plane: D,
        host: H,
        options: StartOptions,
        logs: Arc<LogRing>,
    ) -> Result<Self, NodeError> {
        let state = StateDir::from(config.state_dir.clone());
        state.create()?;
        let host = Arc::new(host);
        let sender = Arc::clone(&host);
        let app = Arc::new(AppSink {
            topics: RwLock::new(Topics::default()),
            send: Box::new(move |bytes| sender.send_to_app(bytes)),
        });
        let (commands, inbox) = mpsc::channel(COMMAND_QUEUE);
        let (tunnel_tx, tunnel) = watch::channel(TunnelState::Down);
        let driver = Driver::load(
            config,
            state,
            data_plane,
            host,
            Arc::clone(&app) as Arc<dyn EventSink>,
            logs,
            tunnel_tx,
        )?;
        let shared = driver.shared();
        let task = tokio::spawn(driver.run(inbox, options));
        Ok(Self {
            commands,
            shared,
            app,
            tunnel,
            task: tokio::sync::Mutex::new(Some(task)),
        })
    }

    /// Waits until the tunnel is up or failed, at most `timeout`; the state
    /// it reached. A node with nothing to bring up (logged out, waiting for
    /// its first netmap) stays [`TunnelState::Down`].
    pub async fn settled(&self, timeout: Duration) -> TunnelState {
        let mut tunnel = self.tunnel.clone();
        let reached = tokio::time::timeout(timeout, async {
            tunnel
                .wait_for(|state| !matches!(state, TunnelState::Down))
                .await
                .map(|state| state.clone())
        })
        .await;
        match reached {
            Ok(Ok(state)) => state,
            Ok(Err(_)) | Err(_) => self.tunnel.borrow().clone(),
        }
    }

    /// The node's status now.
    #[must_use]
    pub fn status(&self) -> acequia_ipc::Status {
        self.shared.status()
    }

    /// The saved networks now.
    #[must_use]
    pub fn networks(&self) -> acequia_ipc::Networks {
        self.shared.networks()
    }

    /// The exit nodes this device may use now.
    #[must_use]
    pub fn exit_nodes(&self) -> Vec<acequia_ipc::ExitNodeInfo> {
        self.shared.exit_nodes()
    }

    /// Turns the device off or on, as `Down` and `Up` from the app do: the
    /// choice is saved, so the next start keeps it.
    ///
    /// # Errors
    ///
    /// [`IpcError`] as the app's request would get it.
    pub async fn set_up(&self, up: bool) -> Result<(), IpcError> {
        let request = if up { Request::Up } else { Request::Down };
        let (reply, answer) = oneshot::channel();
        self.ask(Command::Request(request, reply), answer, CHANGE_WAIT)
            .await
    }

    /// Whether the device saved in `state_dir` was left on: what a start
    /// without options resumes. A device never turned off is on.
    #[must_use]
    pub fn saved_want_up(state_dir: &std::path::Path) -> bool {
        driver::saved_want_up(&StateDir::from(state_dir.to_path_buf()))
    }

    /// Answers a message from the app ([`AppMessage`], encoded): a
    /// [`Response`] to a request, the snapshot to a subscription.
    pub async fn app_message(&self, bytes: &[u8]) -> Vec<u8> {
        let Ok(message) = codec::decode::<AppMessage>(bytes, MAX_ADMIN_REQUEST_BYTES) else {
            return encode_response(&Err(IpcError::Malformed));
        };
        match message {
            AppMessage::Request(request) => encode_response(&self.request(request).await),
            AppMessage::Subscribe(topics) => {
                self.app.set_topics(topics);
                codec::encode(&self.shared.snapshot(topics)).unwrap_or_default()
            }
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one arm per request of the API, each short"
    )]
    async fn request(&self, request: Request) -> Response {
        match request {
            Request::Status => Ok(Reply::Status(Box::new(self.shared.status()))),
            Request::Peers { offset, limit } => {
                if !(1..=MAX_PEERS_PAGE).contains(&limit) {
                    return Err(IpcError::Invalid(format!(
                        "limit must be between 1 and {MAX_PEERS_PAGE}"
                    )));
                }
                Ok(Reply::Peers(self.shared.peers(offset, limit)))
            }
            Request::Dns => Ok(Reply::Dns(Box::new(self.shared.dns()))),
            Request::Logs { lines } => {
                if !(1..=MAX_LOG_LINES).contains(&lines) {
                    return Err(IpcError::Invalid(format!(
                        "lines must be between 1 and {MAX_LOG_LINES}"
                    )));
                }
                Ok(Reply::Logs(self.shared.logs().tail(usize::from(lines))))
            }
            Request::Posture => Ok(Reply::Posture(Box::new(self.shared.posture()))),
            Request::ExitNodes => Ok(Reply::ExitNodes(self.shared.exit_nodes())),
            Request::Ping { peer } => self.shared.ping(peer).await.map(Reply::Pong),
            Request::InspectInvite(link) => Ok(Reply::Invite(Box::new(InvitePreview::new(
                &link,
                &self.shared.status().login,
                &self.shared.networks(),
            )))),
            Request::Networks => Ok(Reply::Networks(Box::new(self.shared.networks()))),
            Request::Join(join) => {
                InvitePreview::new(
                    &join.link,
                    &self.shared.status().login,
                    &self.shared.networks(),
                )
                .membership
                .admits_join()
                .map_err(IpcError::Join)?;
                let address = CoordinatorResolver::default()
                    .resolve(join.link.coordinators())
                    .await
                    .map_err(|error| IpcError::Failed(crate::error_chain(&error)))?;
                let name = join.link.name().cloned();
                let login = Box::new(join.login(address));
                let (reply, answer) = oneshot::channel();
                self.ask(Command::Join(login, name, reply), answer, CHANGE_WAIT)
                    .await
                    .map(|()| Reply::Done)
            }
            Request::SwitchNetwork { .. } => {
                // Phones use no exit node: nothing to confirm.
                let (reply, answer) = oneshot::channel();
                self.ask(Command::Request(request, reply), answer, CHANGE_WAIT)
                    .await
                    .map(|()| Reply::Switching)
            }
            Request::SetOperator { .. } => Err(IpcError::Invalid(
                "a phone has no operator account: the app is the device's owner".to_owned(),
            )),
            Request::Admin(call) => {
                let (reply, answer) = oneshot::channel();
                self.ask(Command::Admin(call, reply), answer, ADMIN_WAIT)
                    .await
                    .map(|reply| Reply::Admin(Box::new(reply)))
            }
            Request::Enrollment(target) => {
                let target = crate::account::resolve_target(*target).await?;
                self.login_command(crate::account::LoginCommand::Enrollment(target))
                    .await
            }
            Request::LoginStart(request) => {
                let target = crate::account::resolve_target(request.target).await?;
                self.login_command(crate::account::LoginCommand::Start(target, request.start))
                    .await
            }
            Request::LinkLogin(proof) => {
                self.login_command(crate::account::LoginCommand::Link(*proof))
                    .await
            }
            Request::Enroll(mut request) => {
                request.target = crate::account::resolve_target(request.target).await?;
                let (reply, answer) = oneshot::channel();
                self.ask(
                    Command::Request(Request::Enroll(request), reply),
                    answer,
                    CHANGE_WAIT,
                )
                .await
                .map(|()| Reply::Done)
            }
            Request::Up
            | Request::Down
            | Request::Login(_)
            | Request::Logout
            | Request::SetPreferences(_)
            | Request::CancelSwitch
            | Request::RenameNetwork { .. }
            | Request::RemoveNetwork { .. }
            | Request::CheckNetwork { .. } => {
                let (reply, answer) = oneshot::channel();
                self.ask(Command::Request(request, reply), answer, CHANGE_WAIT)
                    .await
                    .map(|()| Reply::Done)
            }
        }
    }

    async fn login_command(&self, command: crate::account::LoginCommand) -> Response {
        let (reply, answer) = oneshot::channel();
        self.ask(Command::Login(Box::new(command), reply), answer, ADMIN_WAIT)
            .await
    }

    async fn ask<T>(
        &self,
        command: Command,
        answer: oneshot::Receiver<Result<T, IpcError>>,
        wait: Duration,
    ) -> Result<T, IpcError> {
        let stopping = || IpcError::Failed("the tunnel is stopping".to_owned());
        tokio::time::timeout(wait, async {
            self.commands.send(command).await.map_err(|_| stopping())?;
            answer.await.map_err(|_| stopping())?
        })
        .await
        .map_err(|_| IpcError::Busy)?
    }

    /// The network under the tunnel changed: `upstreams` are its resolvers
    /// (empty when the host cannot tell). Paths to peers are re-checked and
    /// the node's endpoints reported again.
    pub async fn network_changed(&self, upstreams: Vec<SocketAddr>) {
        let _ = self.commands.send(Command::NetworkChanged(upstreams)).await;
    }

    /// Saves the netmap, stops the session and the pumps. Later calls
    /// return at once.
    pub async fn stop(&self) {
        let Some(task) = self.task.lock().await.take() else {
            return;
        };
        let (done, stopped) = oneshot::channel();
        if self.commands.send(Command::Shutdown(done)).await.is_ok() {
            let _ = stopped.await;
        }
        if let Err(error) = task.await {
            tracing::error!(%error, "tunnel node task failed");
        }
    }
}

fn encode_response(response: &Response) -> Vec<u8> {
    codec::encode(response).unwrap_or_else(|error| {
        tracing::error!(%error, "cannot encode a response for the app");
        Vec::new()
    })
}

/// The app as the only subscriber: it chose its topics last, and as the
/// device's owner it may read everything.
struct AppSink {
    topics: RwLock<Topics>,
    send: Box<dyn Fn(Vec<u8>) + Send + Sync>,
}

impl fmt::Debug for AppSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppSink")
            .field("topics", &self.topics)
            .finish_non_exhaustive()
    }
}

impl AppSink {
    fn set_topics(&self, topics: Topics) {
        *self.topics.write().unwrap_or_else(PoisonError::into_inner) = topics;
    }
}

impl EventSink for AppSink {
    fn publish(&self, event: &Event, wants: fn(Topics) -> bool, _audience: Audience) {
        let topics = *self.topics.read().unwrap_or_else(PoisonError::into_inner);
        if !wants(topics) {
            return;
        }
        match codec::encode(event) {
            Ok(bytes) => (self.send)(bytes),
            Err(error) => tracing::error!(%error, "cannot encode an event for the app"),
        }
    }
}

#[cfg(test)]
mod tests;
