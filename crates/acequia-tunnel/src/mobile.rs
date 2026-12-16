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

use std::future::Future;
use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use acequia_ipc::tunnel::StartOptions;
use acequia_ipc::{MAX_REQUEST_BYTES, TunnelState, codec};
use acequia_session::SocketHook;
use istmo_vpn::{
    DnsConfig, IpNet, LifecycleEvent, StartTrigger, StopReason, TokioTunDevice, TunnelClient,
    TunnelConfig, TunnelError, TunnelHandler,
};
use tokio::task::JoinHandle;

use crate::dataplane::{ZudpDataPlane, ZudpSettings};
use crate::engine::{FrameFormat, QueueReader, QueueWriter};
use crate::logs::LogRing;
use crate::node::{InterfacePlan, NodeConfig, TunnelHost, TunnelNode};
use crate::packet::CoalesceConfig;

/// How long [`TunnelHandler::start`] waits for the tunnel to come up
/// before it reports the tunnel started anyway (it comes up when the
/// coordinator answers).
const START_WAIT: Duration = Duration::from_secs(20);
/// Session name shown by Android for the VPN.
const SESSION: &str = "acequia";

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

/// The running node and what follows the OS for it.
struct Running {
    node: Arc<TunnelNode>,
    underlay: JoinHandle<()>,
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
        let state_dir = istmo_core::path::state_dir().join("tunnel");
        let logs = Arc::clone(&self.logs);
        let runtime = self.runtime()?;
        let host = IstmoHost {
            client: Arc::clone(&client),
            runtime: runtime.handle().clone(),
            socket_hook: protect_hook(&client)?,
        };
        let started = runtime.spawn(async move {
            let data_plane = ZudpDataPlane::new(ZudpSettings {
                compact: true,
                decrypt_threads: NonZeroUsize::new(1),
                ..ZudpSettings::default()
            });
            let node = Arc::new(TunnelNode::start(
                NodeConfig::mobile(state_dir),
                data_plane,
                host,
                options,
                logs,
            )?);
            // The app in this process reaches the node from now on, while
            // it settles (a registration can take a while).
            *LOCAL.lock().unwrap_or_else(PoisonError::into_inner) =
                Some((Arc::clone(&node), tokio::runtime::Handle::current()));
            let underlay = tokio::spawn(follow_underlay(client, Arc::clone(&node)));
            let state = node.settled(START_WAIT).await;
            Ok::<_, crate::node::NodeError>((node, underlay, state))
        });
        let (node, underlay, state) = started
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
            });
        *LOCAL.lock().unwrap_or_else(PoisonError::into_inner) =
            Some((node, runtime.handle().clone()));
        if let Some(previous) = previous {
            previous.underlay.abort();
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
            running.underlay.abort();
            let node = running.node;
            let _ = runtime.spawn(async move { node.stop().await }).await;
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
