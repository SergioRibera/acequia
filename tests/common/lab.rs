//! A one-network lab, all real: a coordinator in this process (SQLite in
//! memory), the phone's tunnel node that the app talks to and a second
//! node standing for a Linux PC, joined over the loopback data plane.
//!
//! The organization is what a person testing acequia at home sets up:
//! one owner (`sergio`) with two devices (`telefono`, the app's, and
//! `pc-lab`), a group `lab` holding the owner with a blocklist pinned, a
//! rule letting the group reach itself, and an invitation not used yet.
//! The app reaches the phone's node through the same messages it sends
//! over istmo's VPN plugin, so every screen shows what a real phone shows.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::time::Duration;

use acequia::backend::BackendHandle;
use acequia::backend::ipc::IpcBackend;
use acequia::backend::tunnel::{OsFuture, OsTunnel, OsTunnelError, SavedDevice, TunnelTransport};
use acequia_coordinator::keys::OrgKeyFile;
use acequia_coordinator::model::{InviteApproval, SystemClock};
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::store::Store;
use acequia_coordinator::{Coordinator, NewInvite, NewInviteTarget};
use acequia_core::control::admin::{Change, Effect, Role, RuleSpec, Selector, Target};
use acequia_core::{
    BlocklistFormat, CoordinatorEndpoint, DeviceId, DeviceName, GroupId, InviteLink, OrgDomain,
    OrgName, OrgPrefix, StaticKeypair, UserId,
};
use acequia_ipc::transport::{BoxFuture, Subscription, Transport, TransportError};
use acequia_ipc::tunnel::{AppMessage, StartOptions};
use acequia_ipc::{
    Client, CoordinatorTarget, Event, LoginState, MAX_ADMIN_REQUEST_BYTES, Reply, Request,
    Response, Topics, TunnelState, codec,
};
use acequia_tunnel::dataplane::LoopbackHub;
use acequia_tunnel::logs::LogRing;
use acequia_tunnel::node::{InterfacePlan, NodeConfig, TunnelHost, TunnelNode};
use acequia_tunnel::packet::{IpHeader, ip};
use acequia_tunnel::testing::flow::{FlowReader, FlowWriter, MemoryHost, PacketFlow};
use acequia_tunnel::testing::packets::ipv6;

const PATIENCE: Duration = Duration::from_secs(20);

/// The lab's domain.
pub const DOMAIN: &str = "lab.example";

/// Who subscribed to a node's events from the app.
#[derive(Default)]
struct Subscribers(Mutex<Vec<mpsc::Sender<Vec<u8>>>>);

impl Subscribers {
    fn add(&self) -> mpsc::Receiver<Vec<u8>> {
        let (tx, rx) = mpsc::channel();
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(tx);
        rx
    }

    fn send(&self, event: &[u8]) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|tx| tx.send(event.to_vec()).is_ok());
    }
}

/// The phone's OS tunnel: packets in memory, events to the app's
/// subscriptions (as Android broadcasts them to every subscription).
struct LabHost {
    memory: MemoryHost,
    subscribers: Arc<Subscribers>,
}

impl TunnelHost for LabHost {
    type Reader = FlowReader;
    type Writer = FlowWriter;

    fn name(&self) -> &'static str {
        "VpnService"
    }

    fn open(
        &self,
        plan: &InterfacePlan,
    ) -> impl std::future::Future<Output = Result<(FlowReader, FlowWriter), String>> + Send {
        self.memory.open(plan)
    }

    fn send_to_app(&self, event: Vec<u8>) {
        self.subscribers.send(&event);
    }
}

/// The app's transport to the phone's node: what `TunnelTransport` does
/// with the VPN plugin, in memory. The node keeps one set of topics for
/// the app, so each subscription sends the union and keeps its own.
pub struct LabTransport {
    node: Arc<TunnelNode>,
    runtime: tokio::runtime::Handle,
    subscribers: Arc<Subscribers>,
    topics: Mutex<Topics>,
}

impl std::fmt::Debug for LabTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LabTransport").finish_non_exhaustive()
    }
}

async fn ask(node: Arc<TunnelNode>, body: Vec<u8>) -> Result<Vec<u8>, TransportError> {
    let request =
        codec::decode::<Request>(&body, MAX_ADMIN_REQUEST_BYTES).map_err(TransportError::new)?;
    let message = codec::encode(&AppMessage::Request(request)).map_err(TransportError::new)?;
    Ok(node.app_message(&message).await)
}

impl Transport for LabTransport {
    fn request(&self, body: &[u8]) -> Result<Vec<u8>, TransportError> {
        self.runtime
            .block_on(ask(Arc::clone(&self.node), body.to_vec()))
    }

    fn request_async(&self, body: Vec<u8>) -> BoxFuture<'_, Result<Vec<u8>, TransportError>> {
        let answer = self.runtime.spawn(ask(Arc::clone(&self.node), body));
        Box::pin(async move { answer.await.map_err(TransportError::new)? })
    }

    fn subscribe(&self, topics: &[u8]) -> Result<Box<dyn Subscription>, TransportError> {
        let topics = codec::decode::<Topics>(topics, 64).map_err(TransportError::new)?;
        let union = {
            let mut union = self.topics.lock().unwrap_or_else(PoisonError::into_inner);
            *union = union.union(topics);
            *union
        };
        let events = self.subscribers.add();
        let message = codec::encode(&AppMessage::Subscribe(union)).map_err(TransportError::new)?;
        let node = Arc::clone(&self.node);
        let snapshot = self
            .runtime
            .block_on(async move { node.app_message(&message).await });
        let snapshot = codec::decode::<Vec<Event>>(&snapshot, 1 << 20)
            .map_err(TransportError::new)?
            .into_iter()
            .filter(|event| topics.wants(event))
            .collect::<Vec<_>>();
        Ok(Box::new(LabEvents {
            snapshot: codec::encode(&snapshot).map_err(TransportError::new)?,
            events: Mutex::new(events),
            topics,
        }))
    }
}

struct LabEvents {
    snapshot: Vec<u8>,
    events: Mutex<mpsc::Receiver<Vec<u8>>>,
    topics: Topics,
}

impl std::fmt::Debug for LabEvents {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LabEvents").finish_non_exhaustive()
    }
}

#[derive(Debug, thiserror::Error)]
#[error("the lab's node stopped")]
struct Stopped;

impl Subscription for LabEvents {
    fn snapshot(&self) -> &[u8] {
        &self.snapshot
    }

    fn recv_timeout(&self, timeout: Duration) -> Result<Option<Vec<u8>>, TransportError> {
        let deadline = std::time::Instant::now() + timeout;
        let events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            match events.recv_timeout(left) {
                Ok(bytes) => {
                    let wanted = codec::decode::<Event>(&bytes, 1 << 20)
                        .is_ok_and(|event| self.topics.wants(&event));
                    if wanted {
                        return Ok(Some(bytes));
                    }
                }
                Err(mpsc::RecvTimeoutError::Timeout) => return Ok(None),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    return Err(TransportError::new(Stopped));
                }
            }
        }
    }

    fn recv_async(&self) -> BoxFuture<'_, Result<Vec<u8>, TransportError>> {
        Box::pin(async move {
            loop {
                if let Some(bytes) = self.recv_timeout(Duration::from_millis(50))? {
                    return Ok(bytes);
                }
            }
        })
    }
}

/// The OS of a phone that starts from nothing: no tunnel runs until the
/// app starts one, which then hosts a node as istmo's tunnel handler does
/// for a start the app asked for (the options as given, the device's
/// saved choice kept).
pub struct LabOs {
    runtime: tokio::runtime::Handle,
    hub: LoopbackHub,
    subscribers: Arc<Subscribers>,
    flow: Arc<PacketFlow>,
    state: std::path::PathBuf,
    node: Mutex<Option<Arc<TunnelNode>>>,
    _dir: tempfile::TempDir,
}

impl std::fmt::Debug for LabOs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LabOs").finish_non_exhaustive()
    }
}

impl LabOs {
    fn running(&self) -> Option<Arc<TunnelNode>> {
        self.node
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl OsTunnel for LabOs {
    fn start(&self, options: Vec<u8>) -> OsFuture<'_, ()> {
        Box::pin(async move {
            if self.running().is_some() {
                return Ok(());
            }
            let options = codec::decode::<StartOptions>(&options, 1 << 20)
                .map_err(|error| OsTunnelError::Failed(error.to_string()))?;
            let host = LabHost {
                memory: MemoryHost(Arc::clone(&self.flow)),
                subscribers: Arc::clone(&self.subscribers),
            };
            let (hub, state) = (self.hub.clone(), self.state.clone());
            let node = self
                .runtime
                .spawn(async move {
                    TunnelNode::start(
                        NodeConfig::mobile(state),
                        hub,
                        host,
                        options,
                        Arc::new(LogRing::default()),
                    )
                })
                .await
                .map_err(|error| OsTunnelError::Failed(error.to_string()))?
                .map_err(|error| OsTunnelError::Failed(error.to_string()))?;
            *self.node.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(node));
            Ok(())
        })
    }

    fn send(&self, message: Vec<u8>) -> OsFuture<'_, Vec<u8>> {
        Box::pin(async move {
            let node = self.running().ok_or(OsTunnelError::NotRunning)?;
            self.runtime
                .spawn(async move { node.app_message(&message).await })
                .await
                .map_err(|error| OsTunnelError::Failed(error.to_string()))
        })
    }

    fn messages(&self) -> Result<mpsc::Receiver<Vec<u8>>, OsTunnelError> {
        Ok(self.subscribers.add())
    }

    fn stop(&self) -> OsFuture<'_, ()> {
        Box::pin(async move {
            let node = self
                .node
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take();
            if let Some(node) = node {
                let _ = self.runtime.spawn(async move { node.stop().await }).await;
            }
            Ok(())
        })
    }

    fn saved(&self) -> SavedDevice {
        SavedDevice {
            registered: self.state.join("networks").join("active").exists(),
            wants_up: TunnelNode::saved_want_up(&self.state),
        }
    }

    fn saved_networks(&self) -> acequia_ipc::Networks {
        TunnelNode::saved_networks(&self.state)
    }
}

/// One tunnel node of the lab.
pub struct LabNode {
    pub tunnel: Arc<TunnelNode>,
    pub flow: Arc<PacketFlow>,
    pub id: DeviceId,
    _dir: tempfile::TempDir,
}

/// The running lab.
pub struct Lab {
    pub runtime: tokio::runtime::Runtime,
    pub coordinator: Arc<Coordinator<SystemClock>>,
    pub target: CoordinatorTarget,
    pub owner: UserId,
    pub group: GroupId,
    pub phone: LabNode,
    pub pc: LabNode,
    subscribers: Arc<Subscribers>,
    hub: LoopbackHub,
    /// Phones started from scratch ([`Lab::fresh_phone`]), stopped with
    /// the lab.
    fresh: Mutex<Vec<Arc<LabOs>>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    _dir: tempfile::TempDir,
}

impl Lab {
    /// Starts the coordinator, registers both devices and sets the
    /// organization up; returns once the phone holds the PC as a peer.
    #[must_use]
    pub fn start() -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .build()
            .expect("a runtime");
        let dir = tempfile::tempdir().expect("a directory");
        let subscribers = Arc::new(Subscribers::default());
        let hub = LoopbackHub::default();
        let (coordinator, target, stop) = runtime.block_on(coordinator(dir.path()));
        let (owner, group, phone, pc) =
            runtime.block_on(organization(&coordinator, target, &hub, &subscribers));
        let lab = Self {
            runtime,
            coordinator,
            target,
            owner,
            group,
            phone,
            pc,
            subscribers,
            hub,
            fresh: Mutex::new(Vec::new()),
            stop: Some(stop),
            _dir: dir,
        };
        lab.answer_echoes();
        lab
    }

    /// The app's backend on the phone.
    #[must_use]
    pub fn backend(&self) -> BackendHandle {
        let transport: Arc<dyn Transport> = Arc::new(LabTransport {
            node: Arc::clone(&self.phone.tunnel),
            runtime: self.runtime.handle().clone(),
            subscribers: Arc::clone(&self.subscribers),
            topics: Mutex::new(Topics::default()),
        });
        BackendHandle(std::rc::Rc::new(IpcBackend::new(Client::from(transport))))
    }

    /// The PC's OS answers every echo it gets, as Linux does.
    fn answer_echoes(&self) {
        let flow = Arc::clone(&self.pc.flow);
        self.runtime.spawn(async move {
            loop {
                let Some(request) = flow
                    .next_written(Duration::from_secs(3600), |packet| {
                        IpHeader::parse(packet).is_ok_and(|header| {
                            header.protocol == ip::proto::ICMPV6
                                && header.l4(packet).first() == Some(&128)
                        })
                    })
                    .await
                else {
                    continue;
                };
                let Ok(header) = IpHeader::parse(&request) else {
                    continue;
                };
                let (std::net::IpAddr::V6(from), std::net::IpAddr::V6(to)) =
                    (header.src, header.dst)
                else {
                    continue;
                };
                let mut l4 = header.l4(&request).to_vec();
                l4[0] = 129;
                flow.inject(ipv6(to, from, ip::proto::ICMPV6, &l4));
            }
        });
    }

    /// Sends `request` to the phone's node from outside the app (the
    /// notification's button, another client).
    pub fn tell_phone(&self, request: Request) -> Response {
        let bytes = codec::encode(&AppMessage::Request(request)).expect("encodes");
        let node = Arc::clone(&self.phone.tunnel);
        let answer = self
            .runtime
            .block_on(async move { node.app_message(&bytes).await });
        codec::decode::<Response>(&answer, 1 << 20).expect("an answer")
    }

    /// A phone that never joined: its tunnel does not run until the app
    /// starts it, exactly as Android's `:tunnel` process. The app reaches
    /// it through the real phone transport; returns its backend and an
    /// invitation link to the lab named "Laboratorio".
    #[must_use]
    /// The app opened again on the last [`fresh_phone`](Self::fresh_phone):
    /// a new transport and backend over the same tunnel state, as after
    /// the app's process was closed.
    pub fn reopen_phone(&self) -> BackendHandle {
        let os = self
            .fresh
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last()
            .cloned()
            .expect("a fresh phone");
        let cache = os.state.with_file_name("tunnel-status");
        let transport: Arc<dyn Transport> =
            TunnelTransport::with(Arc::clone(&os) as Arc<dyn OsTunnel>, cache);
        BackendHandle(std::rc::Rc::new(IpcBackend::new(Client::from(transport))))
    }

    pub fn fresh_phone(&self) -> (BackendHandle, String) {
        let dir = tempfile::tempdir().expect("a directory");
        let os = Arc::new(LabOs {
            runtime: self.runtime.handle().clone(),
            hub: self.hub.clone(),
            subscribers: Arc::new(Subscribers::default()),
            flow: Arc::new(PacketFlow::default()),
            state: dir.path().join("tunnel"),
            node: Mutex::new(None),
            _dir: dir,
        });
        self.fresh
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::clone(&os));
        let cache = os.state.with_file_name("tunnel-status");
        let transport: Arc<dyn Transport> =
            TunnelTransport::with(Arc::clone(&os) as Arc<dyn OsTunnel>, cache);
        let backend = BackendHandle(std::rc::Rc::new(IpcBackend::new(Client::from(transport))));
        let coordinator = Arc::clone(&self.coordinator);
        let group = self.group;
        let (_, code) = self
            .runtime
            .block_on(async move {
                coordinator
                    .create_invite(NewInvite {
                        target: NewInviteTarget::NamedPlaceholder(
                            "nuevo".try_into().expect("a name"),
                        ),
                        max_uses: Some(1),
                        ttl: Duration::from_secs(3600),
                        groups: vec![group],
                        approval: InviteApproval::None,
                    })
                    .await
            })
            .expect("an invitation");
        let link = InviteLink::new(
            code,
            Some(OrgName::try_from("Laboratorio").expect("a name")),
            OrgDomain::try_from(DOMAIN).expect("a domain"),
            self.coordinator.org_key(),
            vec![CoordinatorEndpoint::try_from(self.target.address).expect("an endpoint")],
            self.target.key,
        )
        .expect("a link");
        (backend, link.to_string())
    }

    /// Applies `change` as the coordinator's operator.
    pub fn apply(&self, change: Change) {
        self.runtime
            .block_on(self.coordinator.apply_as_operator(change))
            .expect("the change applies");
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let (phone, pc) = (Arc::clone(&self.phone.tunnel), Arc::clone(&self.pc.tunnel));
        let fresh: Vec<Arc<TunnelNode>> = self
            .fresh
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter_map(|os| os.running())
            .collect();
        self.runtime.block_on(async move {
            let _ = tokio::time::timeout(Duration::from_secs(5), phone.stop()).await;
            let _ = tokio::time::timeout(Duration::from_secs(5), pc.stop()).await;
            for node in fresh {
                let _ = tokio::time::timeout(Duration::from_secs(5), node.stop()).await;
            }
        });
    }
}

async fn coordinator(
    dir: &std::path::Path,
) -> (
    Arc<Coordinator<SystemClock>>,
    CoordinatorTarget,
    tokio::sync::oneshot::Sender<()>,
) {
    let store = Store::connect("sqlite::memory:", 1).await.expect("a store");
    store.migrate().await.expect("migrations");
    let key_file = OrgKeyFile::from(dir.join("coordinator").join("org.key"));
    let coordinator = Arc::new(
        Coordinator::init(
            store,
            OrgDomain::try_from(DOMAIN).expect("a domain"),
            &key_file,
            SystemClock,
        )
        .await
        .expect("an organization"),
    );
    let key = StaticKeypair::generate().expect("a key");
    let server = Server::bind(
        Arc::clone(&coordinator),
        &key,
        ServerConfig {
            listen: "127.0.0.1:0".parse().expect("an address"),
            session_timeout: Duration::from_secs(60),
            revision_poll: Duration::from_millis(50),
            linger: Duration::from_millis(300),
            ..ServerConfig::default()
        },
    )
    .await
    .expect("the server binds");
    let target = CoordinatorTarget {
        address: server.local_addr().expect("an address"),
        key: key.coordinator_key(),
    };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let _ = server
            .run(async {
                let _ = stopped.await;
            })
            .await;
    });
    (coordinator, target, stop)
}

async fn organization(
    coordinator: &Arc<Coordinator<SystemClock>>,
    target: CoordinatorTarget,
    hub: &LoopbackHub,
    subscribers: &Arc<Subscribers>,
) -> (UserId, GroupId, LabNode, LabNode) {
    let owner = coordinator
        .create_user("sergio".try_into().expect("a name"), false, None)
        .await
        .expect("the owner")
        .id;
    coordinator
        .apply_as_operator(Change::RoleSet {
            user: owner,
            role: Role::Owner,
            member: true,
        })
        .await
        .expect("an owner");
    let group = coordinator
        .create_group("lab".try_into().expect("a name"), BTreeSet::new())
        .await
        .expect("the group")
        .id;
    coordinator
        .add_user_to_group(owner, group)
        .await
        .expect("a member");
    coordinator
        .assign_blocklist(
            group,
            "https://lists.example/ads.txt",
            BlocklistFormat::Domains,
            Some(*blake3::hash(b"ads.example\n").as_bytes()),
        )
        .await
        .expect("a blocklist");
    coordinator
        .apply_as_operator(Change::RuleCreate(RuleSpec {
            name: "lab".to_owned(),
            description: "Los equipos del laboratorio se ven entre si".to_owned(),
            effect: Effect::Allow,
            enabled: true,
            who: Selector {
                any_of: vec![Target::Group(group)],
                except: Vec::new(),
            },
            reaches: Selector {
                any_of: vec![Target::Group(group)],
                except: Vec::new(),
            },
            ports: Vec::new(),
            schedule: None,
            requires: Vec::new(),
        }))
        .await
        .expect("the rule");
    // An invitation still waiting for someone.
    coordinator
        .create_invite(NewInvite {
            target: NewInviteTarget::NamedPlaceholder("ana".try_into().expect("a name")),
            max_uses: Some(1),
            ttl: Duration::from_secs(7 * 86_400),
            groups: vec![group],
            approval: InviteApproval::None,
        })
        .await
        .expect("an invitation");
    let pc = node(coordinator, target, hub, owner, "pc-lab", None).await;
    let phone = node(
        coordinator,
        target,
        hub,
        owner,
        "telefono",
        Some(subscribers),
    )
    .await;
    wait_peers(&phone, 1).await;
    wait_peers(&pc, 1).await;
    (owner, group, phone, pc)
}

async fn node(
    coordinator: &Coordinator<SystemClock>,
    target: CoordinatorTarget,
    hub: &LoopbackHub,
    owner: UserId,
    name: &str,
    app: Option<&Arc<Subscribers>>,
) -> LabNode {
    let (_, code) = coordinator
        .create_invite(NewInvite {
            target: NewInviteTarget::User(owner),
            max_uses: Some(1),
            ttl: Duration::from_secs(3600),
            groups: Vec::new(),
            approval: InviteApproval::None,
        })
        .await
        .expect("an invitation");
    let dir = tempfile::tempdir().expect("a directory");
    let flow = Arc::new(PacketFlow::default());
    let host = LabHost {
        memory: MemoryHost(Arc::clone(&flow)),
        subscribers: app.map_or_else(|| Arc::new(Subscribers::default()), Arc::clone),
    };
    let node = TunnelNode::start(
        NodeConfig::mobile(dir.path().join("state")),
        hub.clone(),
        host,
        StartOptions {
            login: Some(acequia_ipc::Login {
                activate: true,
                code,
                name: Some(DeviceName::try_from(name).expect("a name")),
                coordinator: Some(target),
                org_key: None,
            }),
            join: None,
        },
        Arc::new(LogRing::default()),
    )
    .expect("the node starts");
    let node = Arc::new(node);
    let id = registered(&node).await;
    let _ = OrgPrefix::device_address(id);
    LabNode {
        tunnel: node,
        flow,
        id,
        _dir: dir,
    }
}

async fn status(node: &TunnelNode) -> acequia_ipc::Status {
    let bytes = codec::encode(&AppMessage::Request(Request::Status)).expect("encodes");
    let answer = node.app_message(&bytes).await;
    match codec::decode::<Response>(&answer, 1 << 20) {
        Ok(Ok(Reply::Status(status))) => *status,
        other => panic!("not a status: {other:?}"),
    }
}

async fn registered(node: &TunnelNode) -> DeviceId {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        if let LoginState::LoggedIn(me) = status(node).await.login {
            return me.id;
        }
        assert!(tokio::time::Instant::now() < deadline, "never registered");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_peers(node: &LabNode, peers: u32) {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        let status = status(&node.tunnel).await;
        if status.netmap.is_some_and(|netmap| netmap.peers == peers)
            && matches!(status.tunnel, TunnelState::Up { .. })
        {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "never reached {peers} peers: {status:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}
