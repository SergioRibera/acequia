//! The control server end to end: a coordinator `Server` and node
//! `Session`s over loopback UDP. Every test runs on SQLite and on Postgres
//! when `ACEQUIA_TEST_POSTGRES` names a server (`just test-postgres`).

#![expect(
    clippy::unwrap_used,
    reason = "test bodies and helpers outside #[test] functions panic on failures"
)]

#[path = "coordinator/support.rs"]
#[expect(
    dead_code,
    reason = "shared with the coordinator tests; not every helper is used here"
)]
mod support;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use acequia_coordinator::model::UserName;
use acequia_coordinator::server::{DeliverError, Router, Server, ServerConfig, ServerStats};
use acequia_coordinator::{NewInvite, NewInviteTarget};
use acequia_core::control::{
    AuthRejection, AuthResult, Authenticate, ChunkAck, ClientHello, ClientMessage, ControlError,
    Envelope, NetmapChunk, NetmapPayload, ProtocolVersion, RedeemInvite, ResyncReason,
    ResyncRequest, ServerMessage, TransferId, VersionRange,
};
use acequia_core::{
    CoordinatorKey, DeviceId, DeviceName, DevicePublicKey, InviteCode, Netmap, NetmapVersion,
    OrgPublicKey, StaticKeypair,
};
use acequia_session::{Credentials, Event, Session, SessionConfig, Stop};
use bytes::Bytes;
use support::{Db, Harness};
use tokio::sync::{mpsc, oneshot};
use zudp::{Keypair, RawBytes, Zudp, ZudpConn};

macro_rules! on_every_backend {
    ($($name:ident),* $(,)?) => {
        mod sqlite {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    let harness = super::Harness::new(super::Db::Sqlite).await.unwrap();
                    super::$name(harness).await;
                }
            )*
        }
        mod postgres {
            $(
                #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
                async fn $name() {
                    if let Some(harness) = super::Harness::new(super::Db::Postgres).await {
                        super::$name(harness).await;
                    }
                }
            )*
        }
    };
}

on_every_backend!(
    redeem_gives_a_snapshot,
    registrations_and_policy_changes_arrive_as_acked_deltas,
    reconnecting_resumes_from_the_held_netmap,
    revoked_devices_are_kicked_and_rejected,
    a_foreign_key_cannot_authenticate,
    a_wrong_coordinator_key_is_refused,
    endpoints_reach_only_peers_that_may_see_the_device,
    unsupported_versions_are_refused,
    unidentified_sessions_time_out,
    large_netmaps_arrive_in_chunks,
    interrupted_transfers_recover,
    revisions_sync_only_affected_sessions,
    resumed_sessions_exchange_endpoints,
    endpoints_and_messages_cross_replicas,
    nodes_move_between_replicas,
    a_dying_replica_is_forgotten,
);

/// How long a test waits for something that should happen.
const PATIENCE: Duration = Duration::from_secs(60);

/// A running control server.
struct Control {
    addr: SocketAddr,
    /// Silence after which nodes reconnect.
    node_timeout: Duration,
    key: CoordinatorKey,
    stats: Arc<ServerStats>,
    router: Arc<Router>,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl Control {
    async fn start(h: &Harness) -> Self {
        Self::start_with(
            h,
            ServerConfig {
                auth_timeout: Duration::from_secs(10),
                ..test_config()
            },
        )
        .await
    }

    async fn start_with(h: &Harness, config: ServerConfig) -> Self {
        let coordinator = Arc::new(h.replica().await);
        // Every replica of an organization holds the same coordinator key.
        let key = StaticKeypair::from_secret(&[0x42; 32]);
        let server = Server::bind(coordinator, &key, config.clone())
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        let stats = server.stats();
        let router = server.router();
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            server
                .run(async {
                    let _ = stopped.await;
                })
                .await
                .unwrap();
        });
        Self {
            addr,
            node_timeout: config.session_timeout.max(Duration::from_secs(5)),
            key: key.coordinator_key(),
            stats,
            router,
            stop: Some(stop),
            task,
        }
    }

    fn config(&self, keypair: StaticKeypair) -> SessionConfig {
        SessionConfig {
            keepalive: self.node_timeout / 10,
            timeout: self.node_timeout,
            backoff_initial: Duration::from_millis(50),
            backoff_max: Duration::from_millis(200),
            ..SessionConfig::new(self.addr, self.key, keypair)
        }
    }

    /// Waits until the server holds `count` sessions.
    async fn sessions_reach(&self, count: usize) {
        tokio::time::timeout(PATIENCE, async {
            while self.stats.sessions() != count {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the session count never settled");
    }

    async fn stop(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        tokio::time::timeout(PATIENCE, &mut self.task)
            .await
            .unwrap()
            .unwrap();
    }
}

fn test_config() -> ServerConfig {
    ServerConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        // zudp has no close frame: a node that leaves is noticed by silence.
        session_timeout: Duration::from_secs(2),
        revision_poll: Duration::from_millis(50),
        linger: Duration::from_millis(300),
        replica_heartbeat: Duration::from_millis(100),
        peer_timeout: Duration::from_millis(1_500),
        ..ServerConfig::default()
    }
}

/// A node: its session, events and identity.
struct Node {
    session: Session,
    events: mpsc::Receiver<Event>,
    keypair: StaticKeypair,
    device: DeviceId,
    org_key: OrgPublicKey,
    netmap: Arc<Netmap>,
}

impl Node {
    /// Registers a new device with a fresh invite and waits for its first
    /// netmap.
    async fn register(h: &Harness, control: &Control, name: &str) -> Self {
        let code = invite(h).await;
        let keypair = StaticKeypair::generate().unwrap();
        let credentials = Credentials::Invite {
            code,
            name: DeviceName::try_from(name).unwrap(),
        };
        let (session, mut events) =
            Session::start(control.config(keypair.clone()), credentials, None);
        let registration = until(&mut events, |event| match event {
            Event::Registered(registration) => Some(registration),
            _ => None,
        })
        .await;
        let netmap = next_netmap(&mut events).await;
        Self {
            session,
            events,
            keypair,
            device: registration.record.id(),
            org_key: registration.org_key,
            netmap,
        }
    }

    fn credentials(&self) -> Credentials {
        Credentials::Device {
            device: self.device,
            org_key: self.org_key,
        }
    }

    /// Waits until the netmap satisfies `done`.
    async fn netmap_until(&mut self, done: impl Fn(&Netmap) -> bool) -> Arc<Netmap> {
        while !done(&self.netmap) {
            self.netmap = next_netmap(&mut self.events).await;
        }
        Arc::clone(&self.netmap)
    }
}

async fn invite(h: &Harness) -> InviteCode {
    h.admin
        .create_invite(NewInvite {
            target: NewInviteTarget::RandomPlaceholder,
            max_uses: Some(1),
            ttl: Duration::from_hours(1),
        })
        .await
        .unwrap()
        .1
}

/// The first event `pick` accepts, skipping the others.
async fn until<T>(
    events: &mut mpsc::Receiver<Event>,
    mut pick: impl FnMut(Event) -> Option<T>,
) -> T {
    tokio::time::timeout(PATIENCE, async {
        loop {
            let event = events.recv().await.expect("the session ended");
            // A stop is offered to `pick` too; panic only if it was not expected.
            let stop = matches!(event, Event::Stopped(_)).then(|| format!("{event:?}"));
            if let Some(found) = pick(event) {
                return found;
            }
            if let Some(stop) = stop {
                panic!("session stopped: {stop}");
            }
        }
    })
    .await
    .expect("timed out waiting for a session event")
}

async fn next_netmap(events: &mut mpsc::Receiver<Event>) -> Arc<Netmap> {
    until(events, |event| match event {
        Event::Netmap(netmap) => Some(netmap),
        _ => None,
    })
    .await
}

async fn stopped(events: &mut mpsc::Receiver<Event>) -> Stop {
    until(events, |event| match event {
        Event::Stopped(reason) => Some(reason),
        _ => None,
    })
    .await
}

/// Waits until the coordinator holds `version` as `device`'s acknowledged
/// netmap.
async fn acked(h: &Harness, device: DeviceId, version: NetmapVersion) {
    tokio::time::timeout(PATIENCE, async {
        while h.admin.acked_netmap(device).await.unwrap() != Some(version) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the netmap was never acknowledged");
}

const ALLOW_ALL: &str = "permit (principal, action == Acequia::Action::\"connect\", resource);\n";

fn device_permit(from: DeviceId, to: DeviceId) -> String {
    format!(
        "permit (principal == Acequia::Device::\"{from}\", \
         action == Acequia::Action::\"connect\", \
         resource == Acequia::Device::\"{to}\");\n"
    )
}

async fn redeem_gives_a_snapshot(h: Harness) {
    let control = Control::start(&h).await;
    let node = Node::register(&h, &control, "laptop").await;
    assert_eq!(node.netmap.node, node.device);
    assert!(node.netmap.peers.is_empty());
    let device = h.admin.device("laptop").await.unwrap();
    assert_eq!(device.id, node.device);
    assert_eq!(device.public_key, node.keypair.device_key());
    acked(&h, node.device, node.netmap.version).await;
    assert_eq!(control.stats.sessions(), 1);
    node.session.shutdown().await;
    control.stop().await;
}

async fn registrations_and_policy_changes_arrive_as_acked_deltas(h: Harness) {
    let control = Control::start(&h).await;
    h.admin.set_policy(ALLOW_ALL).await.unwrap();
    let mut laptop = Node::register(&h, &control, "laptop").await;
    assert!(laptop.netmap.peers.is_empty());

    // A second device registers: the first gets it pushed.
    let mut server = Node::register(&h, &control, "server").await;
    assert!(server.netmap.peers.contains_key(&laptop.device));
    let netmap = laptop
        .netmap_until(|netmap| netmap.peers.contains_key(&server.device))
        .await;
    acked(&h, laptop.device, netmap.version).await;

    // A policy change removes both from each other.
    h.admin
        .set_policy(&device_permit(laptop.device, laptop.device))
        .await
        .unwrap();
    let netmap = laptop.netmap_until(|netmap| netmap.peers.is_empty()).await;
    server.netmap_until(|netmap| netmap.peers.is_empty()).await;
    acked(&h, laptop.device, netmap.version).await;

    // And back, one direction only: both still see each other.
    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    let laptop_view = laptop
        .netmap_until(|netmap| netmap.peers.contains_key(&server.device))
        .await;
    let server_view = server
        .netmap_until(|netmap| netmap.peers.contains_key(&laptop.device))
        .await;
    assert_eq!(
        laptop_view,
        Arc::new(h.admin.netmap(laptop.device).await.unwrap())
    );
    assert_eq!(
        server_view,
        Arc::new(h.admin.netmap(server.device).await.unwrap())
    );
    acked(&h, server.device, server_view.version).await;

    laptop.session.shutdown().await;
    server.session.shutdown().await;
    control.stop().await;
}

async fn reconnecting_resumes_from_the_held_netmap(h: Harness) {
    let control = Control::start(&h).await;
    h.admin.set_policy(ALLOW_ALL).await.unwrap();
    let laptop = Node::register(&h, &control, "laptop").await;
    let held = Netmap::clone(&laptop.netmap);
    let credentials = laptop.credentials();
    let keypair = laptop.keypair.clone();
    laptop.session.shutdown().await;

    // Changes while the node is away arrive when it comes back.
    let server = Node::register(&h, &control, "server").await;
    let (session, mut events) = Session::start(control.config(keypair), credentials, Some(held));
    let netmap = loop {
        let netmap = next_netmap(&mut events).await;
        if netmap.peers.contains_key(&server.device) {
            break netmap;
        }
    };
    assert_eq!(*netmap, h.admin.netmap(netmap.node).await.unwrap());
    acked(&h, netmap.node, netmap.version).await;
    session.shutdown().await;
    server.session.shutdown().await;
    control.stop().await;
}

async fn revoked_devices_are_kicked_and_rejected(h: Harness) {
    let control = Control::start(&h).await;
    let mut laptop = Node::register(&h, &control, "laptop").await;
    h.admin.revoke_device(laptop.device).await.unwrap();
    assert!(matches!(
        stopped(&mut laptop.events).await,
        Stop::Rejected(AuthRejection::Revoked)
    ));

    let (_session, mut events) = Session::start(
        control.config(laptop.keypair.clone()),
        laptop.credentials(),
        None,
    );
    assert!(matches!(
        stopped(&mut events).await,
        Stop::Rejected(AuthRejection::Revoked)
    ));
    control.stop().await;
}

async fn a_foreign_key_cannot_authenticate(h: Harness) {
    let control = Control::start(&h).await;
    let laptop = Node::register(&h, &control, "laptop").await;
    let impostor = StaticKeypair::generate().unwrap();
    let (_session, mut events) =
        Session::start(control.config(impostor), laptop.credentials(), None);
    assert!(matches!(
        stopped(&mut events).await,
        Stop::Rejected(AuthRejection::KeyMismatch)
    ));
    // The impostor's session closes; the real device's stays.
    control.sessions_reach(1).await;
    laptop.session.shutdown().await;
    control.stop().await;
}

async fn a_wrong_coordinator_key_is_refused(h: Harness) {
    let control = Control::start(&h).await;
    let code = invite(&h).await;
    let config = SessionConfig {
        coordinator_key: StaticKeypair::generate().unwrap().coordinator_key(),
        ..control.config(StaticKeypair::generate().unwrap())
    };
    let credentials = Credentials::Invite {
        code,
        name: DeviceName::try_from("laptop").unwrap(),
    };
    let (_session, mut events) = Session::start(config, credentials, None);
    assert!(matches!(
        stopped(&mut events).await,
        Stop::CoordinatorKeyMismatch
    ));
    // Nothing was registered.
    assert_eq!(h.admin.devices().await.unwrap().len(), 0);
    control.stop().await;
}

async fn endpoints_reach_only_peers_that_may_see_the_device(h: Harness) {
    let control = Control::start(&h).await;
    let mut laptop = Node::register(&h, &control, "laptop").await;
    let mut server = Node::register(&h, &control, "server").await;
    let mut outsider = Node::register(&h, &control, "outsider").await;
    let first: Vec<SocketAddr> = vec!["192.0.2.1:4000".parse().unwrap()];
    laptop
        .session
        .report_endpoints(first.clone())
        .await
        .unwrap();

    // The policy admits laptop → server; the server learns the laptop's
    // endpoints with the netmap that adds it.
    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    let pushed = until(&mut server.events, |event| match event {
        Event::PeerEndpoints(endpoints) => Some(endpoints),
        _ => None,
    })
    .await;
    assert_eq!(pushed.peer, laptop.device);
    assert_eq!(pushed.endpoints, first);

    // A new report reaches the server too.
    let second: Vec<SocketAddr> = vec!["198.51.100.7:4100".parse().unwrap()];
    laptop
        .session
        .report_endpoints(second.clone())
        .await
        .unwrap();
    let pushed = until(&mut server.events, |event| match event {
        Event::PeerEndpoints(endpoints) => Some(endpoints),
        _ => None,
    })
    .await;
    assert_eq!((pushed.peer, pushed.endpoints), (laptop.device, second));

    // The server reports as well; the laptop may be reached by it, so it
    // sees the server's endpoints, and the outsider sees nobody's.
    let third: Vec<SocketAddr> = vec!["203.0.113.9:4200".parse().unwrap()];
    server
        .session
        .report_endpoints(third.clone())
        .await
        .unwrap();
    let pushed = until(&mut laptop.events, |event| match event {
        Event::PeerEndpoints(endpoints) => Some(endpoints),
        _ => None,
    })
    .await;
    assert_eq!((pushed.peer, pushed.endpoints), (server.device, third));

    // The laptop leaves: the server is told it has no endpoints any more.
    laptop.session.shutdown().await;
    let pushed = until(&mut server.events, |event| match event {
        Event::PeerEndpoints(endpoints) => Some(endpoints),
        _ => None,
    })
    .await;
    assert_eq!(pushed.peer, laptop.device);
    assert_eq!(pushed.endpoints, Vec::<SocketAddr>::new());

    tokio::time::sleep(Duration::from_millis(500)).await;
    while let Ok(event) = outsider.events.try_recv() {
        assert!(
            !matches!(event, Event::PeerEndpoints(_)),
            "the outsider received endpoints: {event:?}"
        );
    }
    server.session.shutdown().await;
    outsider.session.shutdown().await;
    control.stop().await;
}

/// A bare zudp client speaking the coordinator's key.
async fn raw_client(control: &Control) -> ZudpConn<RawBytes> {
    let keypair = StaticKeypair::generate().unwrap();
    Zudp::default()
        .bind_ip("127.0.0.1".parse().unwrap())
        .port(0)
        .security(Keypair {
            public: *keypair.public(),
            private: *keypair.secret(),
        })
        .pin_remote_key(*control.key.as_bytes())
        .connect::<RawBytes>(control.addr)
        .await
        .unwrap()
}

async fn raw_receive(conn: &mut ZudpConn<RawBytes>) -> ServerMessage {
    let packet = tokio::time::timeout(PATIENCE, conn.recv())
        .await
        .unwrap()
        .unwrap();
    Envelope::<ServerMessage>::decode(&packet.msg.0)
        .unwrap()
        .message
}

async fn unsupported_versions_are_refused(h: Harness) {
    let control = Control::start(&h).await;
    let refused = ServerMessage::Error(ControlError::UnsupportedVersion {
        supported: ProtocolVersion::SUPPORTED,
    });

    // A hello with no version in common.
    let mut conn = raw_client(&control).await;
    let hello = ClientMessage::Hello(ClientHello {
        versions: VersionRange {
            min: ProtocolVersion(2),
            max: ProtocolVersion(3),
        },
    });
    let frame = Envelope::new(ProtocolVersion::HELLO, hello)
        .encode()
        .unwrap();
    conn.send(RawBytes(Bytes::from(frame))).await.unwrap();
    assert_eq!(raw_receive(&mut conn).await, refused);

    // A frame at a version this build does not speak at all.
    let mut conn = raw_client(&control).await;
    conn.send(RawBytes(Bytes::from_static(&[9, 0, 1])))
        .await
        .unwrap();
    assert_eq!(raw_receive(&mut conn).await, refused);
    control.stop().await;
}

async fn unidentified_sessions_time_out(h: Harness) {
    let control = Control::start_with(
        &h,
        ServerConfig {
            auth_timeout: Duration::from_millis(400),
            ..test_config()
        },
    )
    .await;
    let mut conn = raw_client(&control).await;
    let hello = ClientMessage::Hello(ClientHello {
        versions: ProtocolVersion::SUPPORTED,
    });
    let frame = Envelope::new(ProtocolVersion::HELLO, hello)
        .encode()
        .unwrap();
    conn.send(RawBytes(Bytes::from(frame))).await.unwrap();
    assert!(matches!(
        raw_receive(&mut conn).await,
        ServerMessage::Hello(_)
    ));
    assert_eq!(
        raw_receive(&mut conn).await,
        ServerMessage::Error(ControlError::NotAuthenticated)
    );
    control.sessions_reach(0).await;
    control.stop().await;
}

/// For netmaps of thousands of peers: an unoptimized build spends seconds
/// verifying their signatures, during which the node sends nothing.
fn slow_config() -> ServerConfig {
    ServerConfig {
        session_timeout: Duration::from_secs(60),
        ..test_config()
    }
}

/// Registers `count` devices under one placeholder user, straight through
/// the coordinator.
async fn crowd(h: &Harness, count: u32) {
    let (_, code) = h
        .admin
        .create_invite(NewInvite {
            target: NewInviteTarget::NamedPlaceholder(UserName::try_from("crowd").unwrap()),
            max_uses: None,
            ttl: Duration::from_hours(1),
        })
        .await
        .unwrap();
    for n in 0..count {
        let mut key = [0xc0; 32];
        key[..4].copy_from_slice(&n.to_be_bytes());
        h.admin
            .redeem(&RedeemInvite {
                code: code.clone(),
                name: DeviceName::try_from(format!("peer-{n}")).unwrap(),
                public_key: DevicePublicKey::from(key),
            })
            .await
            .unwrap();
    }
}

async fn large_netmaps_arrive_in_chunks(h: Harness) {
    const PEERS: u32 = 10_000;
    h.admin.set_policy(ALLOW_ALL).await.unwrap();
    crowd(&h, PEERS).await;
    let control = Control::start_with(&h, slow_config()).await;
    let node = Node::register(&h, &control, "laptop").await;
    assert_eq!(node.netmap.peers.len(), usize::try_from(PEERS).unwrap());
    let encoded = NetmapPayload::Snapshot(Netmap::clone(&node.netmap))
        .encode()
        .unwrap();
    assert!(encoded.len() > 1_000_000, "{} bytes", encoded.len());
    assert_eq!(*node.netmap, h.admin.netmap(node.device).await.unwrap());
    acked(&h, node.device, node.netmap.version).await;
    node.session.shutdown().await;
    control.stop().await;
}

/// A raw client authenticated as `device`, before any netmap.
async fn raw_device(
    control: &Control,
    keypair: &StaticKeypair,
    device: DeviceId,
) -> ZudpConn<RawBytes> {
    let mut conn = Zudp::default()
        .bind_ip("127.0.0.1".parse().unwrap())
        .port(0)
        .security(Keypair {
            public: *keypair.public(),
            private: *keypair.secret(),
        })
        .pin_remote_key(*control.key.as_bytes())
        .connect::<RawBytes>(control.addr)
        .await
        .unwrap();
    let hello = ClientMessage::Hello(ClientHello {
        versions: ProtocolVersion::SUPPORTED,
    });
    raw_send(&conn, hello).await;
    assert!(matches!(
        raw_receive(&mut conn).await,
        ServerMessage::Hello(_)
    ));
    let auth = ClientMessage::Authenticate(Authenticate {
        device,
        netmap: None,
    });
    raw_send(&conn, auth).await;
    assert!(matches!(
        raw_receive(&mut conn).await,
        ServerMessage::Auth(AuthResult::Accepted { .. })
    ));
    conn
}

async fn raw_send(conn: &ZudpConn<RawBytes>, message: ClientMessage) {
    let frame = Envelope::new(ProtocolVersion::V1, message)
        .encode()
        .unwrap();
    conn.send(RawBytes(Bytes::from(frame))).await.unwrap();
}

/// The next chunk, skipping anything else.
async fn raw_chunk(conn: &mut ZudpConn<RawBytes>) -> NetmapChunk {
    loop {
        match raw_receive(conn).await {
            ServerMessage::Chunk(chunk) => return chunk,
            ServerMessage::Error(error) => panic!("the coordinator refused: {error}"),
            _ => {}
        }
    }
}

fn chunk_ack(chunk: &NetmapChunk) -> ClientMessage {
    ClientMessage::ChunkAck(ChunkAck {
        transfer: chunk.transfer,
        index: chunk.index,
    })
}

async fn interrupted_transfers_recover(h: Harness) {
    h.admin.set_policy(ALLOW_ALL).await.unwrap();
    crowd(&h, 3_000).await;
    let control = Control::start_with(&h, slow_config()).await;
    let node = Node::register(&h, &control, "laptop").await;
    let expected = Netmap::clone(&node.netmap);
    let credentials = node.credentials();
    let keypair = node.keypair.clone();
    let device = node.device;
    node.session.shutdown().await;

    // A transfer the node walks away from after one chunk: the next
    // session gets the whole netmap.
    let mut conn = raw_device(&control, &keypair, device).await;
    let first = raw_chunk(&mut conn).await;
    assert_eq!(first.index, 0);
    assert!(first.count > 2, "{} chunks", first.count);
    drop(conn);
    let (session, mut events) = Session::start(control.config(keypair.clone()), credentials, None);
    assert_eq!(*next_netmap(&mut events).await, expected);
    session.shutdown().await;

    // A resync in the middle of a transfer: the coordinator gives it up and
    // starts a new one, which completes.
    let mut conn = raw_device(&control, &keypair, device).await;
    let first = raw_chunk(&mut conn).await;
    raw_send(&conn, chunk_ack(&first)).await;
    let resync = ClientMessage::Resync(ResyncRequest {
        have: None,
        reason: ResyncReason::ApplyFailed,
    });
    raw_send(&conn, resync).await;
    let mut chunk = loop {
        let chunk = raw_chunk(&mut conn).await;
        if chunk.transfer != first.transfer {
            break chunk;
        }
    };
    assert_eq!(chunk.index, 0);
    let transfer: TransferId = chunk.transfer;
    assert!(transfer > first.transfer);
    let mut data = Vec::new();
    loop {
        assert_eq!(chunk.transfer, transfer);
        data.extend_from_slice(&chunk.data);
        raw_send(&conn, chunk_ack(&chunk)).await;
        if chunk.index + 1 == chunk.count {
            break;
        }
        chunk = raw_chunk(&mut conn).await;
    }
    let NetmapPayload::Snapshot(netmap) = NetmapPayload::decode(&data).unwrap() else {
        panic!("expected a snapshot");
    };
    assert_eq!(netmap, expected);
    drop(conn);
    control.stop().await;
}

/// Waits until the server ran no revision sync for a while, then returns
/// how many it ran.
async fn revision_syncs_settle(control: &Control) -> u64 {
    tokio::time::timeout(PATIENCE, async {
        loop {
            let before = control.stats.revision_syncs();
            tokio::time::sleep(Duration::from_millis(500)).await;
            if control.stats.revision_syncs() == before {
                return before;
            }
        }
    })
    .await
    .expect("revision syncs never settled")
}

async fn revisions_sync_only_affected_sessions(h: Harness) {
    let control = Control::start(&h).await;
    let mut laptop = Node::register(&h, &control, "laptop").await;
    let mut server = Node::register(&h, &control, "server").await;
    let mut outsider = Node::register(&h, &control, "outsider").await;
    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    laptop
        .netmap_until(|netmap| netmap.peers.contains_key(&server.device))
        .await;
    server
        .netmap_until(|netmap| netmap.peers.contains_key(&laptop.device))
        .await;
    let before = revision_syncs_settle(&control).await;

    // Renaming the server changes its own record and the laptop's peer
    // entry; the outsider's session is not even asked to look.
    h.admin
        .rename_device(server.device, DeviceName::try_from("server2").unwrap())
        .await
        .unwrap();
    let renamed = laptop
        .netmap_until(|netmap| {
            netmap.peers.get(&server.device).is_some_and(|peer| {
                peer.record
                    .verify(&h.trusted())
                    .is_ok_and(|record| record.name.as_str() == "server2")
            })
        })
        .await;
    acked(&h, laptop.device, renamed.version).await;
    assert_eq!(revision_syncs_settle(&control).await - before, 2);
    while let Ok(event) = outsider.events.try_recv() {
        assert!(
            !matches!(event, Event::Netmap(_)),
            "the outsider got a netmap: {event:?}"
        );
    }
    for node in [laptop, server, outsider] {
        node.session.shutdown().await;
    }
    control.stop().await;
}

impl Control {
    /// Ends the replica as a crash would: no goodbye, nothing unregistered.
    async fn kill(self) {
        self.task.abort();
        let _ = self.task.await;
    }

    /// Waits until this replica holds `count` links to others.
    async fn links_reach(&self, count: usize) {
        tokio::time::timeout(PATIENCE, async {
            while self.router.links() != count {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the replica links never settled");
    }
}

/// Two linked replicas over the harness's database.
async fn two_replicas(h: &Harness) -> (Control, Control) {
    let a = Control::start(h).await;
    let b = Control::start(h).await;
    a.links_reach(1).await;
    b.links_reach(1).await;
    (a, b)
}

/// The next endpoints `node` learns for `peer` that equal `expected`.
async fn endpoints_of(node: &mut Node, peer: DeviceId, expected: &[SocketAddr]) {
    until(&mut node.events, |event| match event {
        Event::PeerEndpoints(pushed) if pushed.peer == peer && pushed.endpoints == expected => {
            Some(())
        }
        _ => None,
    })
    .await;
}

/// `node`'s session ended and started again at `control`, holding its
/// last netmap.
async fn resume(node: Node, control: &Control) -> Node {
    let credentials = node.credentials();
    let Node {
        session,
        keypair,
        device,
        org_key,
        netmap,
        ..
    } = node;
    session.shutdown().await;
    let (session, events) = Session::start(
        control.config(keypair.clone()),
        credentials,
        Some(Netmap::clone(&netmap)),
    );
    Node {
        session,
        events,
        keypair,
        device,
        org_key,
        netmap,
    }
}

fn addr(text: &str) -> Vec<SocketAddr> {
    vec![text.parse().unwrap()]
}

/// A laptop on replica `a` and a server on replica `b` that see each other.
async fn split_pair(h: &Harness, a: &Control, b: &Control) -> (Node, Node) {
    h.admin.set_policy(ALLOW_ALL).await.unwrap();
    let mut laptop = Node::register(h, a, "laptop").await;
    let mut server = Node::register(h, b, "server").await;
    let server_id = server.device;
    let laptop_id = laptop.device;
    laptop
        .netmap_until(|netmap| netmap.peers.contains_key(&server_id))
        .await;
    server
        .netmap_until(|netmap| netmap.peers.contains_key(&laptop_id))
        .await;
    (laptop, server)
}

async fn endpoints_and_messages_cross_replicas(h: Harness) {
    let (a, b) = two_replicas(&h).await;
    let (mut laptop, mut server) = split_pair(&h, &a, &b).await;

    laptop
        .session
        .report_endpoints(addr("192.0.2.1:4000"))
        .await
        .unwrap();
    endpoints_of(&mut server, laptop.device, &addr("192.0.2.1:4000")).await;
    server
        .session
        .report_endpoints(addr("198.51.100.7:4100"))
        .await
        .unwrap();
    endpoints_of(&mut laptop, server.device, &addr("198.51.100.7:4100")).await;

    // Any message for a device reaches its session on the other replica.
    assert!(a.router.is_online_elsewhere(server.device));
    let pushed = acequia_core::control::PeerEndpoints {
        peer: laptop.device,
        endpoints: addr("203.0.113.9:4200"),
    };
    a.router
        .deliver(server.device, ServerMessage::PeerEndpoints(pushed))
        .unwrap();
    endpoints_of(&mut server, laptop.device, &addr("203.0.113.9:4200")).await;
    let stranger = DeviceId::new(laptop.device.org(), acequia_core::LocalId::from([7; 16]));
    assert_eq!(
        a.router.deliver(
            stranger,
            ServerMessage::Keepalive(acequia_core::control::Keepalive { seq: 1 })
        ),
        Err(DeliverError::Offline)
    );

    laptop.session.shutdown().await;
    server.session.shutdown().await;
    a.stop().await;
    b.stop().await;
}

async fn nodes_move_between_replicas(h: Harness) {
    let (a, b) = two_replicas(&h).await;
    let (mut laptop, server) = split_pair(&h, &a, &b).await;

    // The server leaves replica b for replica a, next to the laptop.
    let mut server = resume(server, &a).await;
    server
        .session
        .report_endpoints(addr("198.51.100.7:4100"))
        .await
        .unwrap();
    endpoints_of(&mut laptop, server.device, &addr("198.51.100.7:4100")).await;
    assert!(a.router.is_online(server.device));

    // Then the laptop moves to replica b: the server, now on a, still
    // learns its endpoints, over the link.
    let laptop = resume(laptop, &b).await;
    laptop
        .session
        .report_endpoints(addr("192.0.2.1:4000"))
        .await
        .unwrap();
    endpoints_of(&mut server, laptop.device, &addr("192.0.2.1:4000")).await;
    assert!(a.router.is_online_elsewhere(laptop.device));
    assert!(!b.router.is_online_elsewhere(laptop.device));

    laptop.session.shutdown().await;
    server.session.shutdown().await;
    a.stop().await;
    b.stop().await;
}

async fn a_dying_replica_is_forgotten(h: Harness) {
    let (a, b) = two_replicas(&h).await;
    let (mut laptop, server) = split_pair(&h, &a, &b).await;
    server
        .session
        .report_endpoints(addr("198.51.100.7:4100"))
        .await
        .unwrap();
    endpoints_of(&mut laptop, server.device, &addr("198.51.100.7:4100")).await;

    // Replica b dies without a word: once its link times out, the laptop
    // is told the server has no endpoints any more.
    b.kill().await;
    endpoints_of(&mut laptop, server.device, &[]).await;
    a.links_reach(0).await;
    assert!(!a.router.is_online_elsewhere(server.device));
    assert_eq!(
        a.router.deliver(
            server.device,
            ServerMessage::Keepalive(acequia_core::control::Keepalive { seq: 1 })
        ),
        Err(DeliverError::Offline)
    );

    // Its registration expires once its heartbeats stop; replica a keeps
    // its own alive.
    h.clock.advance(60);
    tokio::time::sleep(Duration::from_millis(300)).await;
    let probe = acequia_core::control::ReplicaId([0; 16]);
    let live = h
        .admin
        .heartbeat_replica(probe, a.addr, Duration::from_secs(30))
        .await
        .unwrap();
    assert_eq!(live.len(), 1, "{live:?}");
    h.admin.forget_replica(probe).await.unwrap();

    // The server comes back through replica a.
    let server = resume(server, &a).await;
    server
        .session
        .report_endpoints(addr("198.51.100.8:4100"))
        .await
        .unwrap();
    endpoints_of(&mut laptop, server.device, &addr("198.51.100.8:4100")).await;

    laptop.session.shutdown().await;
    server.session.shutdown().await;
    a.stop().await;
}

async fn resumed_sessions_exchange_endpoints(h: Harness) {
    let control = Control::start(&h).await;
    h.admin.set_policy(ALLOW_ALL).await.unwrap();
    let laptop = Node::register(&h, &control, "laptop").await;
    let mut server = Node::register(&h, &control, "server").await;
    let laptop_id = laptop.device;
    server
        .netmap_until(|netmap| netmap.peers.contains_key(&laptop_id))
        .await;

    // The laptop comes back with the netmap it held: nothing new to send
    // it, yet its session must still know its peers to route endpoints.
    let held = Netmap::clone(&laptop.netmap);
    let credentials = laptop.credentials();
    let keypair = laptop.keypair.clone();
    laptop.session.shutdown().await;
    let (session, mut events) = Session::start(control.config(keypair), credentials, Some(held));
    until(&mut events, |event| match event {
        Event::Connected { .. } => Some(()),
        _ => None,
    })
    .await;
    let reported: Vec<SocketAddr> = vec!["198.51.100.7:4100".parse().unwrap()];
    server
        .session
        .report_endpoints(reported.clone())
        .await
        .unwrap();
    let pushed = until(&mut events, |event| match event {
        Event::PeerEndpoints(endpoints) => Some(endpoints),
        _ => None,
    })
    .await;
    assert_eq!((pushed.peer, pushed.endpoints), (server.device, reported));
    session.shutdown().await;
    server.session.shutdown().await;
    control.stop().await;
}
