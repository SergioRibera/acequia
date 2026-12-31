//! The tunnel node: the driver of the tunnel core where the OS hands the
//! node a packet device, as Android's `VpnService` (in a `:tunnel` process
//! of its own) and iOS's packet tunnel provider (an extension of its own)
//! do.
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
//! Like the desktop service, the node downloads the blocklists its netmap
//! pins (within [`BlocklistConfig`]'s budget), reports the posture checks
//! the coordinator asks for that the host can tell
//! ([`TunnelHost::posture`]) and sends its internet traffic through the
//! exit node the person selects: the interface plan then takes the
//! default routes and every name ([`InterfacePlan::for_node`]), and the
//! stub forwards to the exit node's resolver. Unlike it, the node never
//! serves as an exit node, and the OS owns routes and system DNS. The
//! node's own sockets stay out of the tunnel whatever it routes: the
//! host's [`TunnelHost::socket_hook`] (Android's `VpnService.protect`)
//! runs on the control session's and the data plane's sockets, so a
//! tunnel holding the default routes does not carry its own underlay.
//! Blocklist downloads are not hooked (the HTTP client offers no socket
//! hook): with an exit node in use they go through it, as every other
//! connection of the device does.

mod driver;

use std::fmt;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use acequia_core::{AliasTable, Netmap, OrgPrefix};
use acequia_dns::{MeshDomains, ResolverConfig};
use acequia_ipc::diagnostics::{BuildInfo, PlatformInfo, ProcessExit, crash};
use acequia_ipc::dns_history::{BlockedByList, DnsRuleInfo};
use acequia_ipc::tunnel::{ADMIN_WAIT, AppMessage, CHANGE_WAIT, RESOLVE_WAIT, StartOptions};
use acequia_ipc::{
    DEVICE_CHECKS_WAIT, Event, ExitUse, InvitePreview, IpcError, LocalNetwork, LoginState,
    MAX_ADMIN_REQUEST_BYTES, MAX_LOG_LINES, MAX_PEERS_PAGE, Reply, Request, Response,
    SwitchConfirmation, Topics, TunnelState, codec,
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
use crate::posture::{ClientOnly, DeviceChecks, PostureProbe};
use crate::state::networks::NetworkStore;
use crate::state::{StateDir, StateError};
use crate::status::{Audience, EventSink, HostReport, Shared};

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
    /// Blocklist downloads; `None` leaves pinned lists unloaded.
    pub blocklists: Option<BlocklistConfig>,
    /// While the selected exit node is gone, keep the default routes and
    /// drop internet traffic instead of sending it directly.
    pub kill_switch: bool,
    /// The stub's own upstream sockets enter the tunnel, so it can ask
    /// the exit node's resolver for the device (Android: the app's
    /// sockets follow its own VPN's routes). Where they never do (iOS: a
    /// packet tunnel provider's sockets bypass its tunnel), the OS sends
    /// names to the exit node's resolver itself while one is in use, and
    /// mesh names resolve only by address meanwhile.
    pub stub_upstreams_in_tunnel: bool,
    /// How much of the organization's analytics the node buffers.
    pub analytics: crate::analytics::AnalyticsLimits,
    /// Tells about newer versions of the app; `None` never looks.
    #[cfg(feature = "fetch")]
    pub updates: Option<crate::update::UpdateConfig>,
}

/// Where and how much of the pinned blocklists a node downloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlocklistConfig {
    /// Directory of the verified lists, one file per pinned hash.
    pub cache_dir: PathBuf,
    /// Largest list downloaded, bytes (held whole while it is parsed).
    pub max_list_bytes: u64,
    /// Most rules the stub's filter holds (8 bytes each); `None` takes
    /// every list.
    pub max_rules: Option<usize>,
    /// Lists may come from private addresses (a LAN host, loopback);
    /// otherwise only public ones are contacted.
    pub from_private: bool,
}

impl BlocklistConfig {
    /// The budget of a phone, caching in `cache_dir`. iOS's packet tunnel
    /// extension shares about 50 MiB with the whole node, so a list is at
    /// most 4 MiB and the filter at most 131 072 rules (1 MiB; about
    /// 3 MiB at the peak of a replacement: the old filter, the parsed
    /// lists and the new one). Android hosts the node in the app's
    /// process and takes 32 MiB lists and a million rules (8 MiB).
    #[must_use]
    pub fn phone(cache_dir: PathBuf) -> Self {
        if cfg!(target_os = "ios") {
            Self {
                cache_dir,
                max_list_bytes: 4 << 20,
                max_rules: Some(1 << 17),
                from_private: false,
            }
        } else {
            Self {
                cache_dir,
                max_list_bytes: 32 << 20,
                max_rules: Some(1 << 20),
                from_private: false,
            }
        }
    }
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
            blocklists: None,
            kill_switch: false,
            stub_upstreams_in_tunnel: !cfg!(target_os = "ios"),
            analytics: crate::analytics::AnalyticsLimits::phone(),
            #[cfg(feature = "fetch")]
            updates: None,
        }
    }

    /// Downloads the pinned blocklists as `blocklists` says.
    #[must_use]
    pub fn with_blocklists(mut self, blocklists: BlocklistConfig) -> Self {
        self.blocklists = Some(blocklists);
        self
    }

    /// Looks for newer versions of the app as `updates` says.
    #[cfg(feature = "fetch")]
    #[must_use]
    pub fn with_updates(mut self, updates: crate::update::UpdateConfig) -> Self {
        self.updates = Some(updates);
        self
    }
}

/// What the OS tunnel interface must carry for the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfacePlan {
    /// The node's own addresses: its IPv6 (`/128`) and its IPv4 alias
    /// (`/32`).
    pub addresses: Vec<IpPrefix>,
    /// The `/48` of every organization in the view and the alias range
    /// `100.64.0.0/10` (which holds the DNS stub); with a full tunnel also
    /// the default routes `0.0.0.0/0` and `::/0`.
    pub routes: Vec<IpPrefix>,
    /// The resolver the OS sends names to: the stub.
    pub dns_server: IpAddr,
    /// The names the stub answers (mesh domains, reverse zones), for hosts
    /// that send only those to it (iOS split DNS); empty with a full
    /// tunnel, which sends the stub every name. Android sends it every
    /// name either way and the stub forwards the others.
    pub dns_domains: Vec<String>,
    /// The organizations' domains, which complete names without a dot
    /// (`laptop` for `laptop.corp.example`).
    pub dns_search: Vec<String>,
    /// Interface MTU.
    pub mtu: u16,
}

/// The alias range every IPv4 alias lives in.
const ALIAS_RANGE: (Ipv4Addr, u8) = (Ipv4Addr::new(100, 64, 0, 0), 10);

impl InterfacePlan {
    /// The plan for the node of `netmap` (the effective view), with
    /// `aliases` synced to it and its names under `domains`; a
    /// `full_tunnel` (an exit node in use, or the kill switch holding
    /// internet traffic) takes the default routes and every name.
    #[must_use]
    pub fn for_node(
        netmap: &Netmap,
        aliases: &AliasTable,
        domains: &MeshDomains,
        mtu: u16,
        full_tunnel: bool,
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
            .chain(
                full_tunnel
                    .then(|| {
                        [
                            IpPrefix::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                            IpPrefix::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
                        ]
                    })
                    .into_iter()
                    .flatten(),
            )
            // The lengths are within their family's bits by construction.
            .filter_map(Result::ok)
            .collect();
        Self {
            addresses,
            routes,
            dns_server: IpAddr::V4(STUB_ADDR),
            dns_domains: if full_tunnel {
                Vec::new()
            } else {
                domains.zones()
            },
            dns_search: domains
                .names()
                .map(|name| name.as_str().to_owned())
                .collect(),
            mtu,
        }
    }
}

impl InterfacePlan {
    /// The same plan with the OS sending every name to `resolver` instead
    /// of the stub.
    #[must_use]
    pub fn resolving_through(mut self, resolver: IpAddr) -> Self {
        self.dns_server = resolver;
        self.dns_domains = Vec::new();
        self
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

    /// A list or a rule that asks to tell the person blocked a name; the
    /// app hears of it too while it listens.
    fn name_blocked(&self, blocked: &BlockedByList) {
        let _ = blocked;
    }

    /// What keeps the node's own sockets (the control session's and the
    /// data plane's) out of the tunnel: run on every one of them once it
    /// is bound. `None` when the OS keeps them out already (iOS: a packet
    /// tunnel provider's sockets never enter its tunnel).
    fn socket_hook(&self) -> Option<SocketHook> {
        None
    }

    /// What the host tells about the posture checks the coordinator asks
    /// for; the client's version alone by default.
    fn posture(&self) -> Arc<dyn PostureProbe> {
        Arc::new(ClientOnly)
    }

    /// The platform, for diagnostics reports: the OS and architecture
    /// alone by default.
    fn platform(&self) -> impl Future<Output = PlatformInfo> + Send {
        std::future::ready(PlatformInfo::default())
    }

    /// How earlier runs of the tunnel's process ended, newest first, as
    /// the OS tells (Android); none by default.
    fn process_exits(&self) -> impl Future<Output = Vec<ProcessExit>> + Send {
        std::future::ready(Vec::new())
    }
}

/// Directory of the state directory where the node's process records its
/// crashes ([`acequia_ipc::diagnostics::crash`]); diagnostics reports
/// include them.
pub const CRASH_DIR: &str = "crashes";

/// What the host adds to a diagnostics report, asked anew per report.
type HostReporter = Arc<dyn Fn() -> Pin<Box<dyn Future<Output = HostReport> + Send>> + Send + Sync>;

/// The reporter of `host`, reading crashes from `crash_dir`.
fn reporter<H: TunnelHost>(host: &Arc<H>, crash_dir: PathBuf) -> HostReporter {
    let host = Arc::clone(host);
    Arc::new(move || {
        let host = Arc::clone(&host);
        let crash_dir = crash_dir.clone();
        Box::pin(async move {
            HostReport {
                build: BuildInfo::current("acequia-tunnel", env!("CARGO_PKG_VERSION")),
                platform: host.platform().await,
                crashes: crash::read(&crash_dir),
                exits: host.process_exits().await,
            }
        })
    })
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
    kill_switch: bool,
    shared: Arc<Shared>,
    app: Arc<AppSink>,
    tunnel: watch::Receiver<TunnelState>,
    task: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    reporter: HostReporter,
    checks: DeviceChecks,
    #[cfg(feature = "fetch")]
    updates: Option<crate::update::Updates>,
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
        let crash_dir = config.state_dir.join(CRASH_DIR);
        let reporter = reporter(&host, crash_dir.clone());
        let platform_host = Arc::clone(&host);
        let sender = Arc::clone(&host);
        let teller = Arc::clone(&host);
        let app = Arc::new(AppSink {
            topics: RwLock::new(Topics::default()),
            send: Box::new(move |bytes| sender.send_to_app(bytes)),
            blocked: Box::new(move |blocked| teller.name_blocked(blocked)),
        });
        let (commands, inbox) = mpsc::channel(COMMAND_QUEUE);
        let (tunnel_tx, tunnel) = watch::channel(TunnelState::Down);
        let kill_switch = config.kill_switch;
        #[cfg(feature = "fetch")]
        let updates = config.updates.clone();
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
        let checks = driver.device_checks();
        #[cfg(feature = "fetch")]
        let updates = updates.map(|updates| {
            crate::update::Updates::start(
                updates,
                Arc::new(crate::update::TellOnly),
                Arc::clone(&shared) as Arc<_>,
            )
        });
        {
            use acequia_core::control::analytics::{COMPONENT_TUNNEL, FORM_PHONE, PRODUCT_MOBILE};
            shared
                .analytics()
                .record_start(COMPONENT_TUNNEL, &crate::analytics::crash_times(&crash_dir));
            let analytics = Arc::clone(&shared);
            tokio::spawn(async move {
                let platform = platform_host.platform().await;
                analytics
                    .analytics()
                    .set_inventory(crate::analytics::inventory_facts(
                        &platform,
                        PRODUCT_MOBILE,
                        FORM_PHONE,
                    ));
            });
        }
        // A start that registers is registering from the moment it answers:
        // the app reads the status as soon as the start returns, before the
        // driver resolved the link's coordinators and opened the session.
        if (options.login.is_some() || options.join.is_some())
            && matches!(shared.status().login, LoginState::LoggedOut)
        {
            shared.update(|core| {
                core.login = LoginState::Registering;
                core.last_error = None;
                core.join_error = None;
                core.enroll_error = None;
            });
        }
        let task = tokio::spawn(driver.run(inbox, options));
        Ok(Self {
            commands,
            kill_switch,
            shared,
            app,
            tunnel,
            task: tokio::sync::Mutex::new(Some(task)),
            reporter,
            checks,
            #[cfg(feature = "fetch")]
            updates,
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

    /// What the node collects for its organization's analytics.
    #[must_use]
    pub fn analytics(&self) -> &crate::analytics::Analytics {
        self.shared.analytics()
    }

    /// Closes the analytics' open hour now, for tests that cannot wait
    /// for the hour boundary.
    #[doc(hidden)]
    pub fn close_analytics_hour(&self) {
        self.shared.close_analytics_hour();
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

    /// The DNS rules in force on the device.
    #[must_use]
    pub fn dns_rules(&self) -> Vec<DnsRuleInfo> {
        self.shared.dns_rules()
    }

    /// Whether the active network asks for the person's proof again.
    #[must_use]
    pub fn reauthentication(&self) -> acequia_core::control::Reauthentication {
        self.shared.reauthentication()
    }

    /// Whether the device's person is suspended in the active network.
    #[must_use]
    pub fn suspension(&self) -> acequia_core::control::Suspension {
        self.shared.suspension()
    }

    /// Turns the device off or on, as `Down` and `Up` from the app do: the
    /// choice is saved, so the next start keeps it.
    ///
    /// # Errors
    ///
    /// [`IpcError`] as the app's request would get it.
    pub async fn set_up(&self, up: bool) -> Result<(), IpcError> {
        let request = if up { Request::Up } else { Request::Down };
        self.refuse_locked(&request)?;
        let (reply, answer) = oneshot::channel();
        self.ask(Command::Request(request, reply), answer, CHANGE_WAIT)
            .await
    }

    /// Refuses what would turn the connection or the DNS filter off while
    /// the organization keeps it on: a phone has no administrator to let through, so it is
    /// refused to everyone.
    fn refuse_locked(&self, request: &Request) -> Result<(), IpcError> {
        self.shared
            .refuses(request)
            .map_or(Ok(()), |action| Err(IpcError::Locked(action)))
    }

    /// Whether the organization keeps this connection on.
    #[must_use]
    pub fn locked(&self) -> bool {
        self.shared.locked()
    }

    /// Whether the device saved in `state_dir` was left on: what a start
    /// without options resumes. A device never turned off is on.
    #[must_use]
    pub fn saved_want_up(state_dir: &std::path::Path) -> bool {
        driver::saved_want_up(&StateDir::from(state_dir.to_path_buf()))
    }

    /// The saved networks as the node under `state_dir` answers
    /// `Request::Networks`, read from its files without running it: the
    /// app shows them while its tunnel is stopped. None when the files
    /// cannot be read.
    #[must_use]
    pub fn saved_networks(state_dir: &std::path::Path) -> acequia_ipc::Networks {
        let store = NetworkStore::of(&StateDir::from(state_dir.to_path_buf()));
        let index = store.index().unwrap_or_else(|error| {
            tracing::warn!(%error, "the saved networks cannot be read");
            Vec::new()
        });
        let active = store.active().ok().flatten();
        crate::saved::view(&store, &index, active)
    }

    /// Answers a message from the app ([`AppMessage`], encoded): a
    /// [`Response`] to a request, the snapshot to a subscription.
    pub async fn app_message(&self, bytes: &[u8]) -> Vec<u8> {
        let message = match codec::decode_app_message(bytes, MAX_ADMIN_REQUEST_BYTES) {
            Ok(message) => message,
            // A newer app: say so, keep serving.
            Err(codec::CodecError::Unsupported { .. }) => {
                return encode_response(&Err(IpcError::Unsupported));
            }
            Err(_) => return encode_response(&Err(IpcError::Malformed)),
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
        self.refuse_locked(&request)?;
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
            Request::DeviceChecks => {
                let checks = self.checks.clone();
                tokio::task::spawn_blocking(move || checks.now(DEVICE_CHECKS_WAIT))
                    .await
                    .map(|report| Reply::DeviceChecks(Box::new(report)))
                    .map_err(|error| {
                        tracing::error!(%error, "the device's checks failed");
                        IpcError::Failed("internal error".to_owned())
                    })
            }
            Request::ExitNodes => Ok(Reply::ExitNodes(self.shared.exit_nodes())),
            Request::Ping { peer } => self.shared.ping(peer).await.map(Reply::Pong),
            Request::Metrics => Ok(Reply::Metrics(self.shared.metrics().map(Box::new))),
            // On a phone the app is the device's owner: the history is its.
            Request::DnsHistory(query) => self
                .shared
                .dns_history()
                .page(&query)
                .map(|page| Reply::DnsHistory(Box::new(page))),
            Request::DnsLists => Ok(Reply::DnsLists(self.shared.dns_lists())),
            Request::DnsRules => Ok(Reply::DnsRules(self.dns_rules())),
            Request::ClearDnsHistory => {
                self.shared.dns_history().clear();
                Ok(Reply::Done)
            }
            Request::RecordDnsHistory { record } => {
                self.shared.dns_history().set_recording(record);
                Ok(Reply::Done)
            }
            Request::Reauthentication => {
                Ok(Reply::Reauthentication(self.shared.reauthentication()))
            }
            Request::Suspension => Ok(Reply::Suspension(self.shared.suspension())),
            Request::DnsFilterLock => Ok(Reply::DnsFilterLock(self.shared.dns_filter_lock())),
            Request::LocalNetwork => Ok(Reply::LocalNetwork(LocalNetwork {
                allowed: false,
                adjustable: false,
            })),
            Request::SetLocalNetwork { .. } => Err(IpcError::Invalid(
                "a phone's system sends everything into the tunnel".to_owned(),
            )),
            Request::AnalyticsPreview => Ok(Reply::AnalyticsPreview(Box::new(
                self.shared.analytics().preview(),
            ))),
            Request::Updates => Ok(Reply::Updates(Box::new(self.shared.updates()))),
            Request::CheckUpdates => {
                #[cfg(feature = "fetch")]
                if let Some(updates) = &self.updates {
                    return Ok(Reply::Updates(Box::new(updates.check())));
                }
                Ok(Reply::Updates(Box::new(self.shared.updates())))
            }
            Request::StopService => Err(IpcError::Invalid(
                "a phone's system runs the tunnel".to_owned(),
            )),
            Request::InstallUpdate { .. } => Err(IpcError::Invalid(
                "a phone's system installs updates of its apps".to_owned(),
            )),
            Request::Diagnostics(request) => {
                let host = (self.reporter)().await;
                Ok(Reply::Diagnostics(Box::new(
                    self.shared.diagnostics(request, host),
                )))
            }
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
                let coordinators = join.link.coordinators().to_vec();
                let login = Box::new(join.login(address));
                let (reply, answer) = oneshot::channel();
                self.ask(
                    Command::Join(login, name, coordinators, reply),
                    answer,
                    CHANGE_WAIT,
                )
                .await
                .map(|()| Reply::Done)
            }
            Request::SwitchNetwork { confirmed, .. } => {
                if !confirmed && let Some(confirmation) = self.switch_confirmation() {
                    return Ok(Reply::NeedsConfirmation(Box::new(confirmation)));
                }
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
                let coordinators = request
                    .target
                    .link
                    .as_ref()
                    .map(|link| link.coordinators().to_vec())
                    .unwrap_or_default();
                request.target = crate::account::resolve_target(request.target).await?;
                let (reply, answer) = oneshot::channel();
                self.ask(
                    Command::Enroll(request, coordinators, reply),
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

    /// What switching networks would stop: the exit node in use, and
    /// with the kill switch, internet until the target is up.
    fn switch_confirmation(&self) -> Option<SwitchConfirmation> {
        let status = self.shared.status();
        if matches!(status.tunnel, TunnelState::Down) {
            return None;
        }
        let exit = match status.exit.using {
            ExitUse::Active { exit } | ExitUse::Unavailable { exit, .. } => exit,
            ExitUse::Direct => return None,
        };
        let exit_node = self
            .shared
            .exit_nodes()
            .into_iter()
            .find(|node| node.id == exit)
            .map(|node| node.name);
        Some(SwitchConfirmation {
            exit_node,
            kill_switch_blocks: self.kill_switch,
        })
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
    blocked: Box<dyn Fn(&BlockedByList) + Send + Sync>,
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
        if let Event::NameBlocked(blocked) = event {
            (self.blocked)(blocked);
        }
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
