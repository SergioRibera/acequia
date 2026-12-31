//! The tunnel as the OS runs it on Android and iOS: istmo-vpn's
//! [`TunnelHandler`] serving a [`TunnelNode`].
//!
//! The OS starts the tunnel in a process of its own on Android (istmo's
//! `IstmoVpnService` in `:tunnel`, loading the app's library headless) and
//! in the packet tunnel extension on iOS; both call
//! [`MobileTunnel`]. It starts the node on a tokio runtime of its own (one
//! worker) with the memory-conscious settings ([`NodeConfig::mobile`],
//! compact zudp buffers, one decryption thread), its state in istmo's
//! state directory of that process, and hands it the OS tunnel through
//! [`TunnelClient`]: every [`InterfacePlan`] becomes a [`TunnelConfig`]
//! (`VpnService.Builder` / `NEPacketTunnelNetworkSettings`), the device the
//! OS returns is pumped through istmo's [`TokioTunDevice`] (bare IP
//! packets either way; istmo strips and adds iOS's address-family
//! prefix), and changes of the underlying network (with its resolvers on
//! Android) reach the node.
//!
//! The app shares no memory with it: it talks to the node with
//! [`acequia_ipc::tunnel`] messages through `VpnClient::send_message` /
//! `tunnel_messages` (a binder link on Android), and starts it with
//! encoded [`StartOptions`] (Android always-on and iOS on-demand starts
//! read the VPN profile's configuration instead, which the app saves with
//! the same encoding, or start from the held state when it is empty).
//!
//! Blocklists download into istmo's cache directory of the process
//! (`tunnel/blocklists`) within the phone's budget
//! ([`BlocklistConfig::phone`]); posture comes from istmo-vpn's
//! `device_security` ([`PhoneSecurity`]).

use std::future::Future;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use acequia_core::{CheckKind, PostureValue};

use acequia_i18n::t;
use acequia_ipc::diagnostics::crash::CrashDir;
use acequia_ipc::diagnostics::{Detail, PlatformInfo, ProcessExit};
use acequia_ipc::dns_history::{BlockedByList, DnsRuleInfo};
use acequia_ipc::tunnel::StartOptions;
use acequia_ipc::{MAX_REQUEST_BYTES, TunnelState, codec};
use acequia_session::SocketHook;
use istmo_vpn::{
    DnsConfig, ForegroundNotification, IpNet, LifecycleEvent, StartTrigger, StopReason,
    TokioTunDevice, TunnelClient, TunnelConfig, TunnelError, TunnelHandler,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tracing_subscriber::layer::SubscriberExt as _;

use crate::dataplane::{ZudpDataPlane, ZudpSettings};
use crate::engine::{FrameFormat, QueueReader, QueueWriter};
use crate::logs::{Forward, LogRing};
use crate::node::{BlocklistConfig, CRASH_DIR, InterfacePlan, NodeConfig, TunnelHost, TunnelNode};
use crate::ongoing::{self, OngoingNotice, OngoingTracker};
use crate::packet::CoalesceConfig;
use crate::posture::{PhoneSecurity, PostureProbe, client_version};
use crate::update::UpdateConfig;

/// How long [`TunnelHandler::start`] waits for the tunnel to come up
/// before it reports the tunnel started anyway (it comes up when the
/// coordinator answers).
const START_WAIT: Duration = Duration::from_secs(20);
/// Session name shown by Android for the VPN.
const SESSION: &str = "acequia";
/// How often the ongoing notification follows the node's status: Android
/// rate-limits a package's notification updates, and peer counts that
/// flap are not worth a redraw each.
const NOTIFICATION_EVERY: Duration = Duration::from_secs(2);
/// How long a posture collection waits for the OS to say how the device
/// is protected.
const SECURITY_WAIT: Duration = Duration::from_secs(3);
/// One reading of the device's protection serves every check of one
/// collection.
const SECURITY_FRESH: Duration = Duration::from_secs(5);

/// Blocked names waiting to be told; there are few ([`crate::node`] limits
/// them), and one too many is dropped.
const BLOCKS_WAITING: usize = 16;

/// Tells the person that a name was blocked, given the DNS rules in force:
/// it runs in the tunnel's process, whether or not the app does.
pub type BlockTeller = Arc<dyn Fn(BlockedByList, &[DnsRuleInfo]) + Send + Sync>;

/// Whether the device was left on, as the tunnel saved it: a tunnel the
/// person turned off (from the app or the notification's button) is not
/// started again to answer a read. The app reads it from its own process:
/// istmo gives every process of the app the same directories, and the
/// node replaces the file whole (written aside, then renamed).
#[must_use]
pub fn wants_up() -> bool {
    TunnelNode::saved_want_up(&state_dir())
}

/// The saved networks as the tunnel would answer them, read from its
/// files: the app shows them while the tunnel is stopped (same directories
/// in every process of the app, files replaced whole).
#[must_use]
pub fn saved_networks() -> acequia_ipc::Networks {
    TunnelNode::saved_networks(&state_dir())
}

/// The tunnel's state directory, the same in every process of the app.
fn state_dir() -> std::path::PathBuf {
    istmo_core::path::state_dir().join("tunnel")
}

/// The blocklist cache in this process.
fn cache_dir() -> std::path::PathBuf {
    istmo_core::path::cache_dir()
        .join("tunnel")
        .join("blocklists")
}

/// The ongoing notification showing `notice`: with a "Desconectar"
/// action unless the organization keeps the connection on.
#[must_use]
pub fn foreground(notice: &OngoingNotice) -> ForegroundNotification {
    let mut notification =
        ForegroundNotification::new(ongoing::channel_name(), &notice.title, &notice.text)
            .public_text(ongoing::public_text())
            .since_ms(notice.since_ms)
            .small_icon(ongoing::SMALL_ICON)
            .open_uri(ongoing::OPEN_URI);
    if !notice.locked {
        notification = notification.stop_action(ongoing::stop_action());
    }
    if let Some(big_text) = &notice.big_text {
        notification = notification.big_text(big_text);
    }
    if let Some(network) = &notice.network {
        notification = notification.sub_text(network);
    }
    notification
}

/// The notification a start shows until the node reports its state: the
/// service must be in the foreground from its first moment.
#[must_use]
pub fn connecting_notification() -> ForegroundNotification {
    ForegroundNotification::new(
        ongoing::channel_name(),
        t!("ongoing-connecting"),
        t!("ongoing-one-moment"),
    )
    .public_text(ongoing::public_text())
    .small_icon(ongoing::SMALL_ICON)
    .open_uri(ongoing::OPEN_URI)
    .stop_action(ongoing::stop_action())
}

/// Words the notification in the language the app shows, which it records
/// in the state directory every process of the app shares
/// ([`ongoing::save_language`]); English until the app ran once.
fn follow_language() {
    acequia_i18n::set_language(ongoing::saved_language(&state_dir()).unwrap_or_default());
}

/// Records the language the app shows, for the tunnel's notification.
///
/// # Errors
///
/// When the state directory cannot be written.
pub fn save_language(lang: acequia_i18n::Lang) -> std::io::Result<()> {
    ongoing::save_language(&state_dir(), lang)
}

/// The running node and what follows the OS for it.
struct Running {
    node: Arc<TunnelNode>,
    underlay: JoinHandle<()>,
    notification: JoinHandle<()>,
    blocks: JoinHandle<()>,
}

impl Running {
    fn abort(&self) {
        self.underlay.abort();
        self.notification.abort();
        self.blocks.abort();
    }
}

/// The tunnel handler the host registers with istmo:
/// `hosts: [istmo_vpn::TunnelHandler => acequia_tunnel::mobile::MobileTunnel::default()]`.
#[derive(Default)]
pub struct MobileTunnel {
    runtime: OnceLock<tokio::runtime::Runtime>,
    running: Mutex<Option<Running>>,
    /// The node that answers the app: set as soon as a start made it, so
    /// the app can follow a registration before the start returns.
    serving: Arc<Mutex<Option<Arc<TunnelNode>>>>,
    logs: Arc<LogRing>,
    /// Where log lines also go (logcat).
    forward: Option<Forward>,
    /// Who tells the person about blocked names.
    teller: Option<BlockTeller>,
    /// The process was set up ([`MobileTunnel::set_up_process`]).
    process: OnceLock<()>,
}

impl std::fmt::Debug for MobileTunnel {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MobileTunnel").finish_non_exhaustive()
    }
}

impl MobileTunnel {
    /// The recent log lines the node serves to the app; install
    /// [`LogRing::layer`] in the process's `tracing` subscriber to fill it.
    #[must_use]
    pub fn logs(&self) -> Arc<LogRing> {
        Arc::clone(&self.logs)
    }

    /// The handler, whose process keeps its `INFO` and above lines for the
    /// app and also hands them to `forward` (logcat on Android, where
    /// nothing else would show them once a subscriber is installed).
    #[must_use]
    pub fn forwarding_logs(forward: Forward) -> Self {
        Self {
            forward: Some(forward),
            ..Self::default()
        }
    }

    /// The handler, which also hands `teller` the names blocked by a list
    /// or a rule that asks to tell of them.
    #[must_use]
    pub fn telling_blocks(mut self, teller: BlockTeller) -> Self {
        self.teller = Some(teller);
        self
    }

    /// Sets up the tunnel's process on its first start (never in another
    /// process of the app that only registers the handler): the `tracing`
    /// subscriber filling [`MobileTunnel::logs`], and a panic hook
    /// recording crashes in the tunnel's state directory for the next
    /// diagnostics report.
    fn set_up_process(&self) {
        self.process.get_or_init(|| {
            let mut layer = self.logs.layer();
            if let Some(forward) = &self.forward {
                layer = layer.forwarding(Arc::clone(forward));
            }
            let subscriber = tracing_subscriber::registry().with(layer);
            if tracing::subscriber::set_global_default(subscriber).is_err() {
                // The host installed one first (the iOS extension); keep it.
            }
            CrashDir::new(
                state_dir().join(CRASH_DIR),
                "acequia-tunnel",
                env!("CARGO_PKG_VERSION"),
            )
            .install();
        });
    }

    fn runtime(&self) -> Result<&tokio::runtime::Runtime, TunnelError> {
        if let Some(runtime) = self.runtime.get() {
            return Ok(runtime);
        }
        // One worker: the pumps, the zudp engine and the session hand
        // packets to each other through wakes that stay on one thread. On a
        // phone, two workers cost 10-20 % more CPU per isolated packet and
        // about twice the CPU in a bulk TCP transfer (cross-core wakes).
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("acequia-tunnel")
            .enable_all()
            .build()
            .map_err(|error| TunnelError::Failed(format!("tunnel runtime: {error}")))?;
        Ok(self.runtime.get_or_init(|| runtime))
    }

    fn node(&self) -> Option<Arc<TunnelNode>> {
        self.serving
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl TunnelHandler for MobileTunnel {
    async fn start(&self, trigger: StartTrigger, options: Vec<u8>) -> Result<(), TunnelError> {
        self.set_up_process();
        let client = Arc::new(TunnelClient::acquire().map_err(TunnelError::from)?);
        // Always-on and on-demand starts carry no options.
        let options = match trigger {
            StartTrigger::App => options,
            StartTrigger::AlwaysOn | StartTrigger::OnDemand => client
                .provider_configuration()
                .await
                .map_err(TunnelError::from)?,
        };
        let options = if options.is_empty() {
            StartOptions::default()
        } else {
            codec::decode::<StartOptions>(&options, MAX_REQUEST_BYTES)
                .map_err(|error| TunnelError::InvalidConfig(format!("start options: {error}")))?
        };
        let state_dir = state_dir();
        let logs = Arc::clone(&self.logs);
        let runtime = self.runtime()?;
        let (blocked, blocks) = mpsc::channel(BLOCKS_WAITING);
        let teller = self.teller.clone();
        let host = IstmoHost {
            blocked,
            client: Arc::clone(&client),
            runtime: runtime.handle().clone(),
            socket_hook: protect_hook(&client)?,
            posture: Arc::new(PhoneProbe {
                client: Arc::clone(&client),
                runtime: runtime.handle().clone(),
                last: Mutex::new(None),
            }),
        };
        // The OS started the tunnel by itself (always-on at boot, or again
        // after it killed the process): that is the person's choice of a
        // VPN that is always on.
        let resume_on =
            trigger != StartTrigger::App && options.login.is_none() && options.join.is_none();
        let serving = Arc::clone(&self.serving);
        let started = runtime.spawn(async move {
            let data_plane = ZudpDataPlane::new(ZudpSettings {
                compact: true,
                decrypt_threads: NonZeroUsize::new(1),
                ..ZudpSettings::default()
            });
            let node = Arc::new(TunnelNode::start(
                NodeConfig::mobile(state_dir.clone())
                    .with_blocklists(BlocklistConfig::phone(cache_dir()))
                    .with_updates(UpdateConfig::new(state_dir)),
                data_plane,
                host,
                options,
                logs,
            )?);
            // The app reaches the node from now on, while it settles (a
            // registration can take a while).
            *serving.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&node));
            if resume_on
                && !node.status().want_up
                && let Err(error) = node.set_up(true).await
            {
                tracing::info!(%error, "the device stays off");
            }
            let underlay = tokio::spawn(follow_underlay(Arc::clone(&client), Arc::clone(&node)));
            let notification = tokio::spawn(follow_status(client, Arc::clone(&node)));
            let blocks = tokio::spawn(follow_blocks(blocks, teller, Arc::clone(&node)));
            let state = node.settled(START_WAIT).await;
            Ok::<_, crate::node::NodeError>((node, underlay, notification, blocks, state))
        });
        let (node, underlay, notification, blocks, state) = started
            .await
            .map_err(|error| TunnelError::Failed(format!("tunnel task: {error}")))?
            .map_err(|error| TunnelError::Failed(error.to_string()))?;
        let previous = self
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(Running {
                node,
                underlay,
                notification,
                blocks,
            });
        if let Some(previous) = previous {
            previous.abort();
            previous.node.stop().await;
        }
        match state {
            TunnelState::Failed { reason } => Err(TunnelError::Failed(reason)),
            TunnelState::Up { .. } | TunnelState::Down => Ok(()),
        }
    }

    async fn stop(&self, reason: StopReason) {
        tracing::info!(?reason, "the OS stops the tunnel");
        let running = self
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        self.serving
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let (Some(running), Some(runtime)) = (running, self.runtime.get()) {
            running.abort();
            let node = running.node;
            let _ = runtime
                .spawn(async move {
                    // The app turns the device off before it stops the
                    // tunnel; the notification's "Desconectar" does not, so
                    // the choice is saved here and the next start keeps it.
                    // While the organization keeps the connection on the
                    // choice is refused and stays "on": the app (and
                    // Android's always-on VPN, when set) starts the tunnel
                    // again.
                    if reason == StopReason::Requested
                        && let Err(error) = node.set_up(false).await
                    {
                        if node.locked() {
                            tracing::info!(
                                "the organization keeps this connection on; it stays on"
                            );
                        } else {
                            tracing::warn!(%error, "turning the device off failed");
                        }
                    }
                    node.stop().await;
                })
                .await;
        }
    }

    async fn lifecycle(&self, event: LifecycleEvent) {
        // Waking up usually means another network: re-check paths and
        // report endpoints again. Sleep needs nothing: zudp's keepalives
        // stop with the process's timers.
        if event == LifecycleEvent::Wake
            && let (Some(node), Some(runtime)) = (self.node(), self.runtime.get())
        {
            let _ = runtime
                .spawn(async move { node.network_changed(Vec::new()).await })
                .await;
        }
    }

    async fn app_message(&self, message: Vec<u8>) -> Result<Vec<u8>, TunnelError> {
        let (Some(node), Some(runtime)) = (self.node(), self.runtime.get()) else {
            return Err(TunnelError::NotRunning);
        };
        runtime
            .spawn(async move { node.app_message(&message).await })
            .await
            .map_err(|error| TunnelError::Failed(format!("tunnel task: {error}")))
    }
}

/// Hands the node every change of the underlying network, with its
/// resolvers (Android; iOS reports none and sends only mesh names to the
/// stub).
async fn follow_underlay(client: Arc<TunnelClient>, node: Arc<TunnelNode>) {
    let stream = match client.underlay() {
        Ok(stream) => stream,
        Err(error) => {
            tracing::warn!(%error, "network changes will not be followed");
            return;
        }
    };
    loop {
        match stream.recv_async().await {
            Ok(istmo_core::StreamItem::Event(path)) => {
                if !path.available {
                    continue;
                }
                let upstreams: Vec<SocketAddr> = path
                    .dns_servers
                    .iter()
                    .filter_map(istmo_vpn::IpAddress::ip)
                    .map(|ip| SocketAddr::new(ip, 53))
                    .collect();
                node.network_changed(upstreams).await;
            }
            Ok(_) | Err(_) => return,
        }
    }
}

/// Keeps the ongoing notification in step with the node's status, at
/// most one update every [`NOTIFICATION_EVERY`] and only when its text
/// changes.
async fn follow_status(client: Arc<TunnelClient>, node: Arc<TunnelNode>) {
    let mut tracker = OngoingTracker::default();
    let mut every = tokio::time::interval(NOTIFICATION_EVERY);
    every.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        every.tick().await;
        follow_language();
        let notice = tracker.update(
            &node.status(),
            &node.networks(),
            &node.exit_nodes(),
            node.reauthentication(),
            node.suspension(),
            std::time::Instant::now(),
        );
        if let Some(notice) = notice
            && let Err(error) = client.set_notification(Some(foreground(&notice))).await
        {
            tracing::debug!(%error, "the ongoing notification was not updated");
        }
    }
}

/// Hands blocked names to `teller`, in the language the app shows.
async fn follow_blocks(
    mut blocks: mpsc::Receiver<BlockedByList>,
    teller: Option<BlockTeller>,
    node: Arc<TunnelNode>,
) {
    let Some(teller) = teller else { return };
    while let Some(blocked) = blocks.recv().await {
        follow_language();
        teller(blocked, &node.dns_rules());
    }
}

/// What keeps the node's sockets out of its own tunnel.
///
/// Android: `VpnService.protect` on every socket, synchronously on the
/// thread that binds it (istmo's [`ProtectHandle`](istmo_vpn::ProtectHandle));
/// a socket that cannot be protected fails its bind, so nothing the node
/// sends to the coordinator, the relay or a peer is ever routed into the
/// tunnel. iOS: nothing, a packet tunnel provider's own sockets never
/// enter its tunnel.
///
/// # Errors
///
/// Android: [`TunnelError::Failed`] when the service has not bound istmo's
/// protector (it binds it before starting the handler).
#[cfg(target_os = "android")]
fn protect_hook(client: &TunnelClient) -> Result<Option<SocketHook>, TunnelError> {
    let protect = client
        .protect_handle()
        .map_err(|error| TunnelError::Failed(format!("socket protection: {error}")))?;
    Ok(Some(SocketHook::new(move |socket| {
        protect.protect(socket).map_err(io::Error::from)
    })))
}

/// What keeps the node's sockets out of its own tunnel: nothing outside
/// Android (see the Android version).
#[cfg(not(target_os = "android"))]
#[expect(
    clippy::unnecessary_wraps,
    reason = "one signature with the Android version, which can fail"
)]
const fn protect_hook(_client: &TunnelClient) -> Result<Option<SocketHook>, TunnelError> {
    Ok(None)
}

/// The OS tunnel through istmo-vpn.
struct IstmoHost {
    blocked: mpsc::Sender<BlockedByList>,
    client: Arc<TunnelClient>,
    runtime: tokio::runtime::Handle,
    socket_hook: Option<SocketHook>,
    posture: Arc<dyn PostureProbe>,
}

/// The device's posture as the OS tells the tunnel (istmo-vpn's
/// `device_security`): screen lock, storage encryption and the security
/// patch level; what it does not say stays unknown.
struct PhoneProbe {
    client: Arc<TunnelClient>,
    runtime: tokio::runtime::Handle,
    last: Mutex<Option<(Instant, PhoneSecurity)>>,
}

impl PhoneProbe {
    /// The device's protection now, read at most once per collection.
    /// Called on a blocking thread, which may wait for the runtime.
    fn security(&self) -> PhoneSecurity {
        let mut last = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some((at, security)) = &*last
            && at.elapsed() < SECURITY_FRESH
        {
            return security.clone();
        }
        let read = self.runtime.block_on(tokio::time::timeout(
            SECURITY_WAIT,
            self.client.device_security(),
        ));
        let security = match read {
            Ok(Ok(security)) => PhoneSecurity {
                secure_lock: security.secure_lock,
                storage_encrypted: security.storage_encrypted,
                security_patch: security.security_patch,
            },
            Ok(Err(error)) => {
                tracing::warn!(%error, "the device's protection is unknown");
                PhoneSecurity::default()
            }
            Err(_) => {
                tracing::warn!("the OS did not say how the device is protected in time");
                PhoneSecurity::default()
            }
        };
        *last = Some((Instant::now(), security.clone()));
        security
    }
}

impl PostureProbe for PhoneProbe {
    fn value(&self, check: CheckKind) -> Option<PostureValue> {
        match check {
            CheckKind::ClientVersion => Some(PostureValue::ClientVersion(client_version())),
            CheckKind::Firewall => None,
            CheckKind::OsCurrent | CheckKind::DiskEncrypted | CheckKind::ScreenLock => {
                self.security().value(check, SystemTime::now())
            }
        }
    }
}

impl TunnelHost for IstmoHost {
    type Reader = DeviceReader;
    type Writer = DeviceWriter;

    fn name(&self) -> &'static str {
        if cfg!(target_os = "ios") {
            "NEPacketTunnelProvider"
        } else {
            "VpnService"
        }
    }

    fn open(
        &self,
        plan: &InterfacePlan,
    ) -> impl Future<Output = Result<(DeviceReader, DeviceWriter), String>> + Send {
        let config = tunnel_config(plan);
        let client = Arc::clone(&self.client);
        async move {
            let config = config?;
            let device = client
                .open(config)
                .await
                .map_err(|error| error.to_string())?;
            let framing = device.framing();
            let device = Arc::new(TokioTunDevice::new(device).map_err(|error| error.to_string())?);
            tracing::info!(?framing, "tunnel device open");
            Ok((DeviceReader(Arc::clone(&device)), DeviceWriter(device)))
        }
    }

    fn send_to_app(&self, event: Vec<u8>) {
        let client = Arc::clone(&self.client);
        self.runtime.spawn(async move {
            if let Err(error) = client.send_to_app(event).await {
                tracing::debug!(%error, "event not delivered to the app");
            }
        });
    }

    fn name_blocked(&self, blocked: &BlockedByList) {
        // Full: the person has enough to read already.
        let _dropped = self.blocked.try_send(blocked.clone());
    }

    fn socket_hook(&self) -> Option<SocketHook> {
        self.socket_hook.clone()
    }

    fn posture(&self) -> Arc<dyn PostureProbe> {
        Arc::clone(&self.posture)
    }

    fn platform(&self) -> impl Future<Output = PlatformInfo> + Send {
        let client = Arc::clone(&self.client);
        async move {
            let mut platform = PlatformInfo::default();
            match tokio::time::timeout(SECURITY_WAIT, client.device_security()).await {
                Ok(Ok(security)) => {
                    platform.os_version = security.os_version;
                    platform.details.extend(
                        security
                            .security_patch
                            .map(|patch| Detail::new("security patch", patch)),
                    );
                }
                Ok(Err(error)) => tracing::debug!(%error, "no platform details"),
                Err(_) => tracing::debug!("the OS did not describe the platform in time"),
            }
            platform
        }
    }

    fn process_exits(&self) -> impl Future<Output = Vec<ProcessExit>> + Send {
        let client = Arc::clone(&self.client);
        async move {
            match tokio::time::timeout(SECURITY_WAIT, client.process_exits()).await {
                Ok(Ok(exits)) => exits
                    .into_iter()
                    .map(|exit| ProcessExit {
                        time: exit.timestamp_ms / 1000,
                        process: exit.process,
                        reason: exit.reason,
                        description: exit.description,
                    })
                    .collect(),
                Ok(Err(error)) => {
                    tracing::debug!(%error, "no process exits");
                    Vec::new()
                }
                Err(_) => Vec::new(),
            }
        }
    }
}

/// The OS settings for `plan`.
fn tunnel_config(plan: &InterfacePlan) -> Result<TunnelConfig, String> {
    let net = |prefix: &istmo_vpn::IpPrefix| {
        IpNet::new(prefix.network(), prefix.prefix_len()).map_err(|error| error.to_string())
    };
    let mut builder = TunnelConfig::builder(SESSION).mtu(plan.mtu);
    for address in &plan.addresses {
        builder = builder.address(net(address)?);
    }
    for route in &plan.routes {
        builder = builder.route(net(route)?);
    }
    builder = builder.dns(
        DnsConfig::new([plan.dns_server])
            .match_domains(plan.dns_domains.iter().cloned())
            .search_domains(plan.dns_search.iter().cloned())
            // Reverse zones complete no name.
            .match_domains_no_search(true),
    );
    if cfg!(target_os = "android") {
        // The tunnel is as metered as the network under it.
        builder = builder.metered(false);
    }
    builder.build().map_err(|error| error.to_string())
}

/// The reading side of the OS tunnel device.
#[derive(Debug)]
pub struct DeviceReader(Arc<TokioTunDevice>);

/// The writing side of the OS tunnel device.
#[derive(Debug)]
pub struct DeviceWriter(Arc<TokioTunDevice>);

impl QueueReader for DeviceReader {
    /// istmo hands out bare IP packets whatever the device's framing.
    fn frame_format(&self) -> FrameFormat {
        FrameFormat::Ip
    }

    fn recv(&mut self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
        self.0.recv(buf)
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        self.0.try_recv(buf)
    }
}

impl QueueWriter for DeviceWriter {
    fn frame_format(&self) -> FrameFormat {
        FrameFormat::Ip
    }

    fn coalesce(&self) -> CoalesceConfig {
        CoalesceConfig::default()
    }

    fn send_vectored(&self, frame: &[IoSlice<'_>]) -> impl Future<Output = io::Result<()>> + Send {
        let device = &self.0;
        async move {
            match frame {
                // Bare IP frames come as one slice.
                [one] => device.send(one).await,
                many => {
                    let packet: Vec<u8> = many
                        .iter()
                        .flat_map(|slice| slice.iter().copied())
                        .collect();
                    device.send(&packet).await
                }
            }
        }
    }
}
