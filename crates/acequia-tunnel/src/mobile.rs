//! The tunnel as the OS runs it on Android and iOS: istmo-vpn's
//! [`TunnelHandler`] serving a [`TunnelNode`].
//!
//! The OS starts the tunnel in the app's process on Android (istmo's
//! `IstmoVpnService`) and in the packet tunnel extension on iOS; both call
//! [`MobileTunnel`]. It starts the node on a tokio runtime of its own (two
//! workers) with the memory-conscious settings ([`NodeConfig::mobile`],
//! compact zudp buffers, one decryption thread), its state in istmo's
//! state directory of that process, and hands it the OS tunnel through
//! [`TunnelClient`]: every [`InterfacePlan`] becomes a [`TunnelConfig`]
//! (`VpnService.Builder` / `NEPacketTunnelNetworkSettings`), the device the
//! OS returns is pumped through istmo's [`TokioTunDevice`] (bare IP
//! packets either way; istmo strips and adds iOS's address-family
//! prefix), and changes of the underlying network (with its resolvers on
//! Android) reach the node.
//!
//! The app talks to the node with [`acequia_ipc::tunnel`] messages through
//! `VpnClient::send_message` / `tunnel_messages`, and starts it with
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

use acequia_ipc::tunnel::StartOptions;
use acequia_ipc::{MAX_REQUEST_BYTES, TunnelState, codec};
use acequia_session::SocketHook;
use istmo_vpn::{
    DnsConfig, ForegroundNotification, IpNet, LifecycleEvent, StartTrigger, StopReason,
    TokioTunDevice, TunnelClient, TunnelConfig, TunnelError, TunnelHandler,
};
use tokio::task::JoinHandle;

use crate::dataplane::{ZudpDataPlane, ZudpSettings};
use crate::engine::{FrameFormat, QueueReader, QueueWriter};
use crate::logs::LogRing;
use crate::node::{BlocklistConfig, InterfacePlan, NodeConfig, TunnelHost, TunnelNode};
use crate::ongoing::{self, OngoingNotice, OngoingTracker};
use crate::packet::CoalesceConfig;
use crate::posture::{PhoneSecurity, PostureProbe, client_version};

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

/// This process's running node and the runtime it runs on. An app that
/// hosts the tunnel (Android) reaches it here directly: the VPN plugin's
/// round trip (app, Kotlin, back into this handler) is not needed in one
/// process.
static LOCAL: Mutex<Option<(Arc<TunnelNode>, tokio::runtime::Handle)>> = Mutex::new(None);
/// The node's events for an app in this process.
static LOCAL_EVENTS: OnceLock<tokio::sync::broadcast::Sender<Vec<u8>>> = OnceLock::new();

fn local_events() -> &'static tokio::sync::broadcast::Sender<Vec<u8>> {
    LOCAL_EVENTS.get_or_init(|| tokio::sync::broadcast::channel(256).0)
}

/// The tunnel of this process, for the app hosting it.
pub mod local {
    use std::future::Future;
    use std::sync::{Arc, PoisonError};

    /// Answers an encoded `AppMessage` when this process runs the node;
    /// `None` when it does not (the app then uses the VPN plugin).
    #[must_use]
    pub fn request(message: Vec<u8>) -> Option<impl Future<Output = Option<Vec<u8>>> + Send> {
        let (node, runtime) = super::LOCAL
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|(node, runtime)| (Arc::clone(node), runtime.clone()))?;
        Some(async move {
            runtime
                .spawn(async move { node.app_message(&message).await })
                .await
                .ok()
        })
    }

    /// Whether the device was left on: a tunnel the person turned off
    /// (from the app or the notification's button) is not started again
    /// to answer a read.
    #[must_use]
    pub fn wants_up() -> bool {
        crate::node::TunnelNode::saved_want_up(&super::state_dir())
    }

    /// The node's encoded events from now on, until the receiver is
    /// dropped (a thread forwards them).
    ///
    /// # Errors
    ///
    /// When the forwarding thread cannot start.
    pub fn subscribe() -> std::io::Result<std::sync::mpsc::Receiver<Vec<u8>>> {
        use tokio::sync::broadcast::error::RecvError;
        let mut events = super::local_events().subscribe();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("acequia-tunnel-local-events".into())
            .spawn(move || {
                loop {
                    match events.blocking_recv() {
                        Ok(event) => {
                            if tx.send(event).is_err() {
                                return;
                            }
                        }
                        Err(RecvError::Lagged(_)) => {}
                        Err(RecvError::Closed) => return,
                    }
                }
            })?;
        Ok(rx)
    }
}

/// The tunnel's state directory in this process.
fn state_dir() -> std::path::PathBuf {
    istmo_core::path::state_dir().join("tunnel")
}

/// The blocklist cache in this process.
fn cache_dir() -> std::path::PathBuf {
    istmo_core::path::cache_dir()
        .join("tunnel")
        .join("blocklists")
}

/// The ongoing notification showing `notice`.
#[must_use]
pub fn foreground(notice: &OngoingNotice) -> ForegroundNotification {
    let mut notification =
        ForegroundNotification::new(ongoing::CHANNEL_NAME, &notice.title, &notice.text)
            .public_text(ongoing::PUBLIC_TEXT)
            .since_ms(notice.since_ms)
            .small_icon(ongoing::SMALL_ICON)
            .open_uri(ongoing::OPEN_URI)
            .stop_action(ongoing::STOP_ACTION);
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
    ForegroundNotification::new(ongoing::CHANNEL_NAME, "Conectando", "Un momento")
        .public_text(ongoing::PUBLIC_TEXT)
        .small_icon(ongoing::SMALL_ICON)
        .open_uri(ongoing::OPEN_URI)
        .stop_action(ongoing::STOP_ACTION)
}

/// The running node and what follows the OS for it.
struct Running {
    node: Arc<TunnelNode>,
    underlay: JoinHandle<()>,
    notification: JoinHandle<()>,
}

impl Running {
    fn abort(&self) {
        self.underlay.abort();
        self.notification.abort();
    }
}

/// The tunnel handler the host registers with istmo:
/// `hosts: [istmo_vpn::TunnelHandler => acequia_tunnel::mobile::MobileTunnel::default()]`.
#[derive(Default)]
pub struct MobileTunnel {
    runtime: OnceLock<tokio::runtime::Runtime>,
    running: Mutex<Option<Running>>,
    logs: Arc<LogRing>,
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

    fn runtime(&self) -> Result<&tokio::runtime::Runtime, TunnelError> {
        if let Some(runtime) = self.runtime.get() {
            return Ok(runtime);
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("acequia-tunnel")
            .enable_all()
            .build()
            .map_err(|error| TunnelError::Failed(format!("tunnel runtime: {error}")))?;
        Ok(self.runtime.get_or_init(|| runtime))
    }

    fn node(&self) -> Option<Arc<TunnelNode>> {
        self.running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|running| Arc::clone(&running.node))
    }
}

impl TunnelHandler for MobileTunnel {
    async fn start(&self, trigger: StartTrigger, options: Vec<u8>) -> Result<(), TunnelError> {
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
        let host = IstmoHost {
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
        let started = runtime.spawn(async move {
            let data_plane = ZudpDataPlane::new(ZudpSettings {
                compact: true,
                decrypt_threads: NonZeroUsize::new(1),
                ..ZudpSettings::default()
            });
            let node = Arc::new(TunnelNode::start(
                NodeConfig::mobile(state_dir).with_blocklists(BlocklistConfig::phone(cache_dir())),
                data_plane,
                host,
                options,
                logs,
            )?);
            // The app in this process reaches the node from now on, while
            // it settles (a registration can take a while).
            *LOCAL.lock().unwrap_or_else(PoisonError::into_inner) =
                Some((Arc::clone(&node), tokio::runtime::Handle::current()));
            if resume_on
                && !node.status().want_up
                && let Err(error) = node.set_up(true).await
            {
                tracing::info!(%error, "the device stays off");
            }
            let underlay = tokio::spawn(follow_underlay(Arc::clone(&client), Arc::clone(&node)));
            let notification = tokio::spawn(follow_status(client, Arc::clone(&node)));
            let state = node.settled(START_WAIT).await;
            Ok::<_, crate::node::NodeError>((node, underlay, notification, state))
        });
        let (node, underlay, notification, state) = started
            .await
            .map_err(|error| TunnelError::Failed(format!("tunnel task: {error}")))?
            .map_err(|error| TunnelError::Failed(error.to_string()))?;
        let previous = self
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(Running {
                node: Arc::clone(&node),
                underlay,
                notification,
            });
        *LOCAL.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((node, runtime.handle().clone()));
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
        LOCAL.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let (Some(running), Some(runtime)) = (running, self.runtime.get()) {
            running.abort();
            let node = running.node;
            let _ = runtime
                .spawn(async move {
                    // The app turns the device off before it stops the
                    // tunnel; the notification's "Desconectar" does not, so
                    // the choice is saved here and the next start keeps it.
                    if reason == StopReason::Requested
                        && let Err(error) = node.set_up(false).await
                    {
                        tracing::warn!(%error, "turning the device off failed");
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
        let notice = tracker.update(
            &node.status(),
            &node.networks(),
            &node.exit_nodes(),
            std::time::Instant::now(),
        );
        if let Some(notice) = notice
            && let Err(error) = client.set_notification(Some(foreground(&notice))).await
        {
            tracing::debug!(%error, "the ongoing notification was not updated");
        }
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
        let _ = local_events().send(event.clone());
        let client = Arc::clone(&self.client);
        self.runtime.spawn(async move {
            if let Err(error) = client.send_to_app(event).await {
                tracing::debug!(%error, "event not delivered to the app");
            }
        });
    }

    fn socket_hook(&self) -> Option<SocketHook> {
        self.socket_hook.clone()
    }

    fn posture(&self) -> Arc<dyn PostureProbe> {
        Arc::clone(&self.posture)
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
    builder = builder
        .dns(DnsConfig::new([plan.dns_server]).match_domains(plan.dns_domains.iter().cloned()));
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
