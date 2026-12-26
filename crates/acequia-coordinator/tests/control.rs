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
use acequia_coordinator::server::{
    DeliverError, RelayBudget, Router, Server, ServerConfig, ServerStats,
};
use acequia_coordinator::{NewInvite, NewInviteTarget};
use acequia_core::control::{
    AuthRejection, AuthResult, Authenticate, ChunkAck, ClientHello, ClientMessage, ControlError,
    Envelope, NetmapChunk, NetmapPayload, ProtocolVersion, RedeemInvite, ResyncReason,
    ResyncRequest, ServerMessage, TransferId, VersionRange,
};
use acequia_core::control::{ConnectOutcome, LookupKey};
use acequia_core::{
    CoordinatorEndpoint, CoordinatorKey, DeviceId, DeviceName, DevicePublicKey, InviteCode, Netmap,
    NetmapVersion, OrgId, OrgPublicKey, StaticKeypair,
};
use acequia_core::{OrgPrefix, OutboundMode};
use acequia_session::{Credentials, Event, Held, Session, SessionConfig, Stop};
use bytes::Bytes;
use support::{Db, Harness};
use tokio::sync::{mpsc, oneshot};
use zudp::{HandshakeMode, KeyPolicy, Keypair, RawBytes, Zudp, ZudpConn, ZudpSocket};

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
    the_relay_carries_only_related_devices_with_sessions,
    the_relay_keeps_to_its_budget,
    relays_of_two_replicas_carry_only_related_devices,
    sessions_across_relays_move_to_a_direct_path,
    a_dying_replica_takes_its_relay_along,
    a_replaced_key_goes_on_across_relays_for_the_overlap,
    relayed_frames_spend_the_budgets_of_both_replicas,
    a_node_that_leaves_ends_its_session_at_once,
    registrations_and_policy_changes_arrive_as_acked_deltas,
    reconnecting_resumes_from_the_held_netmap,
    revoked_devices_are_kicked_and_rejected,
    a_foreign_key_cannot_authenticate,
    a_wrong_coordinator_key_is_refused,
    endpoints_reach_only_peers_that_may_see_the_device,
    unsupported_versions_are_refused,
    newer_messages_are_refused_without_closing,
    unidentified_sessions_time_out,
    large_netmaps_arrive_in_chunks,
    interrupted_transfers_recover,
    revisions_sync_only_affected_sessions,
    resumed_sessions_exchange_endpoints,
    endpoints_and_messages_cross_replicas,
    nodes_move_between_replicas,
    a_dying_replica_is_forgotten,
    netmaps_over_the_budget_are_lazy,
    lookups_answer_only_within_the_outbound_view,
    denied_and_unknown_pairs_look_alike,
    connects_cross_replicas,
    revoked_pairs_end_at_once_without_a_netmap_delta,
    resumed_sessions_redeclare_their_pairs,
    pairs_reach_neither_database_nor_logs,
    failed_redemptions_are_limited_per_source,
    replicas_count_failed_redemptions_together,
    resync_floods_are_coalesced,
    unidentified_sessions_make_room_for_nodes,
    migrated_unidentified_sessions_stay_on_the_budget,
    endpoint_floods_are_coalesced,
    nodes_fail_over_between_replicas,
);

/// How long a test waits for something that should happen.
const PATIENCE: Duration = Duration::from_secs(60);

/// A running control server.
struct Control {
    addr: SocketAddr,
    /// The data-plane relay, when configured.
    relay: Option<SocketAddr>,
    /// Silence after which nodes reconnect.
    node_timeout: Duration,
    key: CoordinatorKey,
    /// The organization ids travel relative to.
    home: OrgId,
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
        let home = coordinator.org_id();
        // Every replica of an organization holds the same coordinator key.
        let key = StaticKeypair::from_secret(&[0x42; 32]);
        let server = Server::bind(coordinator, &key, config.clone())
            .await
            .unwrap();
        let addr = server.local_addr().unwrap();
        let relay = server.relay_addr().unwrap();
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
            relay,
            node_timeout: config.session_timeout.max(Duration::from_secs(5)),
            key: key.coordinator_key(),
            home,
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
        // Nodes that vanish without a `Close` are noticed by silence.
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
            org_key: None,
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
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::None,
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
        Event::Netmap { netmap, .. } => Some(netmap),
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

/// A node's data-plane socket as the client service builds it: IK only,
/// accepting only allowed keys, relayed sessions only from `relay`.
async fn data_plane(
    node: &Node,
    relay: SocketAddr,
    coordinator: CoordinatorKey,
) -> ZudpSocket<RawBytes> {
    data_plane_with(node, relay, coordinator, true).await
}

/// Like [`data_plane`]; without `punching` relayed traffic stays relayed.
async fn data_plane_with(
    node: &Node,
    relay: SocketAddr,
    coordinator: CoordinatorKey,
    punching: bool,
) -> ZudpSocket<RawBytes> {
    let keypair = Keypair {
        public: *node.keypair.public(),
        private: *node.keypair.secret(),
    };
    let socket = Zudp::default()
        .bind_ip("127.0.0.1".parse().unwrap())
        .security(keypair)
        .handshake_mode(HandshakeMode::IkOnly)
        .key_policy(KeyPolicy::AllowList)
        .accept_relayed_from(relay)
        .punching(punching)
        .handshake_timeout(Duration::from_millis(500))
        .listen::<RawBytes>()
        .await
        .unwrap();
    socket.allow_key(*coordinator.as_bytes()).unwrap();
    socket
}

#[expect(
    clippy::too_many_lines,
    reason = "one scenario: each step starts from the previous one's sessions"
)]
async fn the_relay_carries_only_related_devices_with_sessions(h: Harness) {
    let control = Control::start_with(
        &h,
        ServerConfig {
            relay: Some(0),
            ..test_config()
        },
    )
    .await;
    let relay = control.relay.expect("a relay");
    let mut laptop = Node::register(&h, &control, "laptop").await;
    let mut server = Node::register(&h, &control, "server").await;
    let outsider = Node::register(&h, &control, "outsider").await;
    // Sessions are told where the relay is, on the control session's host.
    let (resumed, mut events) = Session::start(
        control.config(outsider.keypair.clone()),
        outsider.credentials(),
        None,
    );
    let offered = until(&mut events, |event| match event {
        Event::Relay(address) => Some(address),
        _ => None,
    })
    .await;
    assert_eq!(offered, relay);
    resumed.shutdown().await;

    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    laptop
        .netmap_until(|netmap| netmap.peers.contains_key(&server.device))
        .await;

    let coordinator = control.key;
    let mut a = data_plane(&laptop, relay, coordinator).await;
    let mut b = data_plane(&server, relay, coordinator).await;
    let o = data_plane(&outsider, relay, coordinator).await;
    for (socket, peer) in [(&a, &server), (&b, &laptop), (&o, &laptop)] {
        socket.allow_key(*peer.keypair.public()).unwrap();
        socket
            .connect_with_key(relay, *coordinator.as_bytes())
            .await
            .unwrap();
    }
    // Related devices with sessions reach each other through the relay.
    let to_server = a
        .connect_via(relay, *server.keypair.public())
        .await
        .unwrap();
    a.send_unreliable(RawBytes(Bytes::from_static(b"over the relay")), to_server)
        .await
        .unwrap();
    let packet = tokio::time::timeout(PATIENCE, b.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&packet.msg.0[..], b"over the relay");
    assert_eq!(
        packet.from,
        zudp::PeerAddr::Relayed {
            relay,
            key: *laptop.keypair.public()
        }
    );
    b.send_unreliable(RawBytes(Bytes::from_static(b"and back")), packet.from)
        .await
        .unwrap();
    let packet = tokio::time::timeout(PATIENCE, a.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&packet.msg.0[..], b"and back");

    // A device the policy keeps apart is told the target is unreachable.
    assert!(matches!(
        o.connect_via(relay, *laptop.keypair.public()).await,
        Err(zudp::Error::Unreachable { .. })
    ));
    // A key without a control session here gets no answer from the relay.
    let stranger = StaticKeypair::generate().unwrap();
    let stranger = Zudp::default()
        .bind_ip("127.0.0.1".parse().unwrap())
        .security(Keypair {
            public: *stranger.public(),
            private: *stranger.secret(),
        })
        .handshake_timeout(Duration::from_millis(500))
        .listen::<RawBytes>()
        .await
        .unwrap();
    assert!(
        stranger
            .connect_with_key(relay, *coordinator.as_bytes())
            .await
            .is_err()
    );

    // Revoking the server ends its control session, and with it its relay
    // session at once (authenticated `Close`): nobody reaches it through
    // the relay any more. (A path the two punched stays up until the
    // laptop's own allowlist drops the server, which its netmap tells it.)
    let mut events = b.events();
    h.admin.revoke_device(server.device).await.unwrap();
    assert!(matches!(
        stopped(&mut server.events).await,
        Stop::Rejected(AuthRejection::Revoked)
    ));
    tokio::time::timeout(PATIENCE, async {
        loop {
            if let zudp::PeerEvent::Disconnected { addr, reason } = events.recv().await.unwrap()
                && addr == relay
            {
                return reason;
            }
        }
    })
    .await
    .expect("the relay session ended");
    let _known = a.remove_peer(to_server);
    assert!(matches!(
        a.connect_via(relay, *server.keypair.public()).await,
        Err(zudp::Error::Unreachable { .. })
    ));
    laptop.session.shutdown().await;
    outsider.session.shutdown().await;
    control.stop().await;
}

/// Packets of 1 000 bytes that arrive out of 30 Mbit/s sent for a second
/// from one device to another through a relay with `budget`.
async fn relayed_in_a_second(h: &Harness, budget: RelayBudget, names: [&str; 2]) -> usize {
    let control = Control::start_with(h, relaying(budget)).await;
    let arrived = relayed_between(h, [&control, &control], names).await;
    control.stop().await;
    arrived
}

/// A replica that runs a relay with `budget`.
fn relaying(budget: RelayBudget) -> ServerConfig {
    ServerConfig {
        relay: Some(0),
        relay_budget: budget,
        ..test_config()
    }
}

/// [`relayed_in_a_second`], each device on its own replica.
async fn relayed_between(h: &Harness, at: [&Control; 2], names: [&str; 2]) -> usize {
    const PACKETS: usize = 3_750;
    let mut from = Node::register(h, at[0], names[0]).await;
    let to = Node::register(h, at[1], names[1]).await;
    h.admin
        .set_policy(&device_permit(from.device, to.device))
        .await
        .unwrap();
    from.netmap_until(|netmap| netmap.peers.contains_key(&to.device))
        .await;
    let a = relay_client(&from, at[0], &[&to], false).await;
    let mut b = relay_client(&to, at[1], &[&from], false).await;
    let target = dial_relayed(&a, at[0], &to).await;
    let send = async {
        let payload = Bytes::from(vec![7; 1_000]);
        let mut tick = tokio::time::interval(Duration::from_millis(10));
        for burst in 0..100 {
            tick.tick().await;
            let sent = PACKETS * burst / 100;
            for _ in sent..PACKETS * (burst + 1) / 100 {
                a.send_unreliable(RawBytes(payload.clone()), target)
                    .await
                    .unwrap();
            }
        }
    };
    let receive = async {
        let mut arrived = 0;
        while let Ok(Ok(_)) = tokio::time::timeout(Duration::from_secs(1), b.recv()).await {
            arrived += 1;
        }
        arrived
    };
    let ((), arrived) = tokio::join!(send, receive);
    from.session.shutdown().await;
    to.session.shutdown().await;
    arrived
}

/// `node`'s data-plane socket, connected to the relay of `control`, where
/// its session is, and accepting `peers`.
async fn relay_client(
    node: &Node,
    control: &Control,
    peers: &[&Node],
    punching: bool,
) -> ZudpSocket<RawBytes> {
    let relay = control.relay.expect("a relay");
    let socket = data_plane_with(node, relay, control.key, punching).await;
    for peer in peers {
        socket.allow_key(*peer.keypair.public()).unwrap();
    }
    socket
        .connect_with_key(relay, *control.key.as_bytes())
        .await
        .unwrap();
    socket
}

/// A session with `peer` through the relay of `control`. Dialed until it
/// opens: another replica may not have said yet that its relay serves the
/// peer.
async fn dial_relayed(
    socket: &ZudpSocket<RawBytes>,
    control: &Control,
    peer: &Node,
) -> zudp::PeerAddr {
    let relay = control.relay.expect("a relay");
    tokio::time::timeout(PATIENCE, async {
        loop {
            match socket.connect_via(relay, *peer.keypair.public()).await {
                Ok(peer) => return peer,
                Err(zudp::Error::Unreachable { .. } | zudp::Error::HandshakeTimeout { .. }) => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(error) => panic!("{error}"),
            }
        }
    })
    .await
    .expect("the relays never connected the two")
}

/// The payload and sender of the next packet that arrives while `sender`
/// repeats `payload`, since any datagram may be lost.
async fn arrives(
    sender: &ZudpSocket<RawBytes>,
    to: zudp::PeerAddr,
    payload: &'static [u8],
    receiver: &mut ZudpSocket<RawBytes>,
) -> zudp::PeerAddr {
    let repeat = async {
        loop {
            sender
                .send_unreliable(RawBytes(Bytes::from_static(payload)), to)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    let receive = async {
        loop {
            let packet = receiver.recv().await.unwrap();
            if packet.msg.0[..] == *payload {
                return packet.from;
            }
        }
    };
    tokio::time::timeout(PATIENCE, async {
        tokio::select! {
            from = receive => from,
            () = repeat => unreachable!("repeats for ever"),
        }
    })
    .await
    .expect("the packet never arrived")
}

/// Waits for `socket` to report its session with `peer` ended.
async fn ended(events: &mut zudp::PeerEvents, peer: zudp::PeerAddr) -> zudp::DisconnectReason {
    tokio::time::timeout(PATIENCE, async {
        loop {
            if let zudp::PeerEvent::Disconnected { addr, reason } = events.recv().await.unwrap()
                && addr == peer
            {
                return reason;
            }
        }
    })
    .await
    .expect("the session never ended")
}

/// Two linked replicas, each with a relay.
async fn two_relays(h: &Harness) -> (Control, Control) {
    let a = Control::start_with(h, relaying(RelayBudget::default())).await;
    let b = Control::start_with(h, relaying(RelayBudget::default())).await;
    a.links_reach(1).await;
    b.links_reach(1).await;
    (a, b)
}

/// A laptop on `a` that may reach a server on `b`, which holds nothing
/// about the laptop.
async fn one_way_pair(h: &Harness, a: &Control, b: &Control) -> (Node, Node) {
    let mut laptop = Node::register(h, a, "laptop").await;
    let server = Node::register(h, b, "server").await;
    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    laptop
        .netmap_until(|netmap| netmap.peers.contains_key(&server.device))
        .await;
    (laptop, server)
}

async fn relays_of_two_replicas_carry_only_related_devices(h: Harness) {
    let (a, b) = two_relays(&h).await;
    let outsider = Node::register(&h, &a, "outsider").await;
    let (laptop, mut server) = one_way_pair(&h, &a, &b).await;
    let mut from_laptop = relay_client(&laptop, &a, &[&server], false).await;
    let mut from_server = relay_client(&server, &b, &[&laptop], false).await;
    let from_outsider = relay_client(&outsider, &a, &[&server], false).await;

    // Each device goes through its own replica's relay, both ways.
    let to_server = dial_relayed(&from_laptop, &a, &server).await;
    let to_laptop = arrives(&from_laptop, to_server, b"across", &mut from_server).await;
    assert_eq!(
        to_laptop,
        zudp::PeerAddr::Relayed {
            relay: b.relay.expect("a relay"),
            key: *laptop.keypair.public()
        }
    );
    let from = arrives(&from_server, to_laptop, b"and back", &mut from_laptop).await;
    assert_eq!(from, to_server);
    // A full-size packet of the default tunnel MTU too.
    let full: &'static [u8] = &[7; 1_280];
    arrives(&from_laptop, to_server, full, &mut from_server).await;

    // A device the policy keeps apart hears what it would of a stranger.
    let relay = a.relay.expect("a relay");
    for key in [*server.keypair.public(), [9; 32]] {
        from_outsider.allow_key(key).unwrap();
        let refused = from_outsider.connect_via(relay, key).await;
        assert!(
            matches!(refused, Err(zudp::Error::Unreachable { .. })),
            "{refused:?}"
        );
    }

    // Revoking the server ends its relay session at once, and the laptop's
    // session with it as soon as it sends.
    let mut server_events = from_server.events();
    let mut laptop_events = from_laptop.events();
    h.admin.revoke_device(server.device).await.unwrap();
    assert!(matches!(
        stopped(&mut server.events).await,
        Stop::Rejected(AuthRejection::Revoked)
    ));
    ended(&mut server_events, relay_of(&b)).await;
    let send = async {
        // Fails once the session is gone.
        while from_laptop
            .send_unreliable(RawBytes(Bytes::from_static(b"late")), to_server)
            .await
            .is_ok()
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let (reason, ()) = tokio::join!(ended(&mut laptop_events, to_server), send);
    // Its own `Close` through the relays, or the relay's word.
    assert!(
        matches!(
            reason,
            zudp::DisconnectReason::Unreachable | zudp::DisconnectReason::Closed(_)
        ),
        "{reason:?}"
    );
    assert!(matches!(
        from_laptop
            .connect_via(relay, *server.keypair.public())
            .await,
        Err(zudp::Error::Unreachable { .. })
    ));

    laptop.session.shutdown().await;
    outsider.session.shutdown().await;
    a.stop().await;
    b.stop().await;
}

fn relay_of(control: &Control) -> zudp::PeerAddr {
    zudp::PeerAddr::Direct(control.relay.expect("a relay"))
}

async fn sessions_across_relays_move_to_a_direct_path(h: Harness) {
    async fn direct(events: &mut zudp::PeerEvents) -> SocketAddr {
        tokio::time::timeout(PATIENCE, async {
            loop {
                if let zudp::PeerEvent::PathChanged {
                    path: zudp::Path::Direct(at),
                    ..
                } = events.recv().await.unwrap()
                {
                    return at;
                }
            }
        })
        .await
        .expect("the session never left the relays")
    }

    let (a, b) = two_relays(&h).await;
    let (laptop, server) = one_way_pair(&h, &a, &b).await;
    let from_laptop = relay_client(&laptop, &a, &[&server], true).await;
    let from_server = relay_client(&server, &b, &[&laptop], true).await;
    let mut laptop_events = from_laptop.events();
    let mut server_events = from_server.events();
    let _to_server = dial_relayed(&from_laptop, &a, &server).await;
    let (server_at, laptop_at) =
        tokio::join!(direct(&mut laptop_events), direct(&mut server_events));
    assert_eq!(server_at, from_server.local_addr().unwrap());
    assert_eq!(laptop_at, from_laptop.local_addr().unwrap());

    laptop.session.shutdown().await;
    server.session.shutdown().await;
    a.stop().await;
    b.stop().await;
}

async fn a_dying_replica_takes_its_relay_along(h: Harness) {
    let (a, b) = two_relays(&h).await;
    let (laptop, server) = one_way_pair(&h, &a, &b).await;
    let from_laptop = relay_client(&laptop, &a, &[&server], false).await;
    let mut from_server = relay_client(&server, &b, &[&laptop], false).await;
    let to_server = dial_relayed(&from_laptop, &a, &server).await;
    arrives(&from_laptop, to_server, b"across", &mut from_server).await;

    b.kill().await;
    a.links_reach(0).await;
    let _known = from_laptop.remove_peer(to_server);
    assert!(matches!(
        from_laptop
            .connect_via(a.relay.expect("a relay"), *server.keypair.public())
            .await,
        Err(zudp::Error::Unreachable { .. })
    ));

    // The server comes back through the replica that is left, and uses its
    // relay.
    drop(from_server);
    let server = resume(server, &a).await;
    a.sessions_reach(2).await;
    let mut from_server = tokio::time::timeout(PATIENCE, async {
        let relay = a.relay.expect("a relay");
        let socket = data_plane_with(&server, relay, a.key, false).await;
        socket.allow_key(*laptop.keypair.public()).unwrap();
        // The relay answers once the session is identified.
        while socket
            .connect_with_key(relay, *a.key.as_bytes())
            .await
            .is_err()
        {}
        socket
    })
    .await
    .expect("the relay never took the server");
    let to_server = dial_relayed(&from_laptop, &a, &server).await;
    arrives(&from_laptop, to_server, b"again", &mut from_server).await;

    laptop.session.shutdown().await;
    server.session.shutdown().await;
    a.stop().await;
}

async fn a_replaced_key_goes_on_across_relays_for_the_overlap(h: Harness) {
    let (a, b) = two_relays(&h).await;
    let (mut laptop, server) = one_way_pair(&h, &a, &b).await;
    let mut from_laptop = relay_client(&laptop, &a, &[&server], false).await;
    let mut from_server = relay_client(&server, &b, &[&laptop], false).await;
    let to_server = dial_relayed(&from_laptop, &a, &server).await;
    let to_laptop = arrives(&from_laptop, to_server, b"across", &mut from_server).await;

    // The laptop's control session moves to a new key while both ends send
    // through the relays with the old one: a single refusal would end the
    // sessions, and sending would fail.
    h.admin.rotate_device_key(laptop.device).await.unwrap();
    let next = StaticKeypair::generate().unwrap();
    let rotate = async {
        until(&mut laptop.events, |event| {
            matches!(event, Event::KeyRotationDue { .. }).then_some(())
        })
        .await;
        laptop.session.rotate_key(next.clone()).await.unwrap();
        let mut moved = false;
        until(&mut laptop.events, |event| {
            moved |= matches!(event, Event::DeviceKeyChanged(_));
            (moved && matches!(event, Event::Connected { .. })).then_some(())
        })
        .await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    };
    let send = async {
        loop {
            for (socket, peer) in [(&from_laptop, to_server), (&from_server, to_laptop)] {
                socket
                    .send_unreliable(RawBytes(Bytes::from_static(b"meanwhile")), peer)
                    .await
                    .unwrap();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    tokio::select! {
        () = rotate => {}
        () = send => unreachable!("sends for ever"),
    }
    arrives(&from_laptop, to_server, b"old key", &mut from_server).await;
    arrives(&from_server, to_laptop, b"old key back", &mut from_laptop).await;

    // The new key is served too.
    laptop.keypair = next;
    from_server.allow_key(*laptop.keypair.public()).unwrap();
    let renewed = relay_client(&laptop, &a, &[&server], false).await;
    let to_server = dial_relayed(&renewed, &a, &server).await;
    arrives(&renewed, to_server, b"new key", &mut from_server).await;

    laptop.session.shutdown().await;
    server.session.shutdown().await;
    a.stop().await;
    b.stop().await;
}

async fn relayed_frames_spend_the_budgets_of_both_replicas(h: Harness) {
    let default = RelayBudget::default();
    // 5 Mbit/s for a second and its burst are about 780 packets.
    let device = RelayBudget {
        device_mbps: 5,
        ..default
    };
    let total = RelayBudget {
        total_mbps: 5,
        ..default
    };
    for (budgets, names, expected) in [
        ([default, default], ["laptop", "server"], 3_300..3_751),
        ([device, default], ["tablet", "printer"], 300..1_200),
        ([default, total], ["phone", "camera"], 300..1_200),
    ] {
        let a = Control::start_with(&h, relaying(budgets[0])).await;
        let b = Control::start_with(&h, relaying(budgets[1])).await;
        a.links_reach(1).await;
        b.links_reach(1).await;
        let arrived = relayed_between(&h, [&a, &b], names).await;
        assert!(expected.contains(&arrived), "{names:?}: {arrived} arrived");
        a.stop().await;
        b.stop().await;
    }
}

async fn the_relay_keeps_to_its_budget(h: Harness) {
    // The default lets one device send 30 Mbit/s.
    let default = relayed_in_a_second(&h, RelayBudget::default(), ["laptop", "server"]).await;
    assert!(default > 3_600, "{default} of 3 750 packets arrived");
    // 5 Mbit/s for a second and its burst are about 780 packets.
    let small = RelayBudget {
        device_mbps: 5,
        ..RelayBudget::default()
    };
    let small = relayed_in_a_second(&h, small, ["tablet", "printer"]).await;
    assert!((300..1_200).contains(&small), "{small} packets arrived");
}

async fn a_node_that_leaves_ends_its_session_at_once(h: Harness) {
    let control = Control::start(&h).await;
    let node = Node::register(&h, &control, "laptop").await;
    control.sessions_reach(1).await;
    let left = std::time::Instant::now();
    node.session.shutdown().await;
    // The authenticated `Close` arrives long before silence would count.
    control.sessions_reach(0).await;
    assert!(
        left.elapsed() < test_config().peer_timeout / 2,
        "the session ended by timeout, not by the node's close: {:?}",
        left.elapsed()
    );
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

    // And back, one direction only: only the laptop holds the server; the
    // laptop reaches the server on demand.
    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    let laptop_view = laptop
        .netmap_until(|netmap| netmap.peers.contains_key(&server.device))
        .await;
    assert_eq!(
        laptop_view,
        Arc::new(h.admin.netmap(laptop.device).await.unwrap())
    );
    let server_view = Arc::clone(&server.netmap);
    assert!(server_view.peers.is_empty());
    assert!(server_view.same_content(&h.admin.netmap(server.device).await.unwrap()));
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
        org_key: None,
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

    // The policy admits laptop → server; the laptop learns the server's
    // endpoints with the netmap that adds it. The server does not hold the
    // laptop: it learns the laptop's endpoints only when the laptop
    // connects.
    let third: Vec<SocketAddr> = vec!["203.0.113.9:4200".parse().unwrap()];
    server
        .session
        .report_endpoints(third.clone())
        .await
        .unwrap();
    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    let pushed = until(&mut laptop.events, |event| match event {
        Event::PeerEndpoints(endpoints) => Some(endpoints),
        _ => None,
    })
    .await;
    assert_eq!(
        (pushed.peer, pushed.endpoints),
        (server.device, third.clone())
    );

    // Connecting hands the server the laptop's endpoints and answers with
    // the server's.
    let reply = laptop.session.connect(server.device).await.unwrap();
    assert_eq!(reply.outcome, ConnectOutcome::Delivered);
    assert_eq!(reply.endpoints, third);
    let incoming = until(&mut server.events, |event| match event {
        Event::Incoming(incoming) => Some(incoming),
        _ => None,
    })
    .await;
    assert_eq!(incoming.peer.record.id(), laptop.device);
    assert_eq!(incoming.peer.endpoints, first);

    // A new report of the laptop reaches the server now.
    let second: Vec<SocketAddr> = vec!["198.51.100.7:4100".parse().unwrap()];
    laptop
        .session
        .report_endpoints(second.clone())
        .await
        .unwrap();
    endpoints_of(&mut server, laptop.device, &second).await;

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
async fn raw_client(control: &Control) -> Raw {
    raw_client_at(control, control.addr).await
}

/// A raw connection to the coordinator through `addr`.
async fn raw_client_at(control: &Control, addr: SocketAddr) -> Raw {
    let keypair = StaticKeypair::generate().unwrap();
    let conn = Zudp::default()
        .bind_ip("127.0.0.1".parse().unwrap())
        .port(0)
        .security(Keypair {
            public: *keypair.public(),
            private: *keypair.secret(),
        })
        .pin_remote_key(*control.key.as_bytes())
        .connect::<RawBytes>(addr)
        .await
        .unwrap();
    Raw {
        conn,
        home: control.home,
    }
}

/// A raw connection and the organization its frames are relative to.
struct Raw {
    conn: ZudpConn<RawBytes>,
    home: OrgId,
}

async fn raw_receive(raw: &mut Raw) -> ServerMessage {
    let packet = tokio::time::timeout(PATIENCE, raw.conn.recv())
        .await
        .unwrap()
        .unwrap();
    Envelope::<ServerMessage>::decode(&packet.msg.0, Some(raw.home))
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
        .encode(None)
        .unwrap();
    conn.conn.send(RawBytes(Bytes::from(frame))).await.unwrap();
    assert_eq!(raw_receive(&mut conn).await, refused);

    // A frame at a version this build does not speak at all.
    let mut conn = raw_client(&control).await;
    conn.conn
        .send(RawBytes(Bytes::from_static(&[9, 0, 1])))
        .await
        .unwrap();
    assert_eq!(raw_receive(&mut conn).await, refused);
    control.stop().await;
}

/// A message a newer node appended to protocol 1 is refused on its own:
/// the session answers it and goes on (docs/compatibility.md).
async fn newer_messages_are_refused_without_closing(h: Harness) {
    let control = Control::start(&h).await;
    let mut conn = raw_client(&control).await;
    raw_hello(&mut conn).await;
    let appended = acequia_core::shape::enum_variants::<ClientMessage>()
        .unwrap()
        .len();
    let frame = vec![1, u8::try_from(appended).unwrap(), 7, 7];
    conn.conn.send(RawBytes(Bytes::from(frame))).await.unwrap();
    assert_eq!(
        raw_receive(&mut conn).await,
        ServerMessage::Error(ControlError::UnexpectedMessage)
    );
    raw_send(
        &conn,
        ClientMessage::Keepalive(acequia_core::control::Keepalive { seq: 5 }),
    )
    .await;
    assert_eq!(
        raw_receive(&mut conn).await,
        ServerMessage::Keepalive(acequia_core::control::Keepalive { seq: 5 })
    );
    // An admin call a newer node appended is refused with its request id.
    let mut frame = Envelope::new(
        ProtocolVersion::V1,
        ClientMessage::Admin(Box::new(acequia_core::control::admin::AdminRequest {
            id: acequia_core::control::RequestId(41),
            call: acequia_core::control::admin::AdminCall::WhoAmI,
        })),
    )
    .encode(Some(conn.home))
    .unwrap();
    let calls = acequia_core::shape::enum_variants::<acequia_core::control::admin::AdminCall>()
        .unwrap()
        .len();
    *frame.last_mut().unwrap() = u8::try_from(calls).unwrap();
    conn.conn.send(RawBytes(Bytes::from(frame))).await.unwrap();
    let ServerMessage::Admin(answer) = raw_receive(&mut conn).await else {
        panic!("no admin answer");
    };
    assert_eq!(answer.id, acequia_core::control::RequestId(41));
    assert!(matches!(
        answer.result,
        Err(acequia_core::control::admin::AdminError::Invalid(_))
    ));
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
        .encode(None)
        .unwrap();
    conn.conn.send(RawBytes(Bytes::from(frame))).await.unwrap();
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
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::None,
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
                outbound_budget: u32::MAX,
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
        .encode(None)
        .unwrap();
    assert!(encoded.len() > 1_000_000, "{} bytes", encoded.len());
    assert_eq!(*node.netmap, h.admin.netmap(node.device).await.unwrap());
    acked(&h, node.device, node.netmap.version).await;
    node.session.shutdown().await;
    control.stop().await;
}

/// A raw client authenticated as `device`, before any netmap.
async fn raw_device(control: &Control, keypair: &StaticKeypair, device: DeviceId) -> Raw {
    let conn = Zudp::default()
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
    let mut conn = Raw {
        conn,
        home: control.home,
    };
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
        outbound_budget: u32::MAX,
        on_demand: Vec::new(),
    });
    raw_send(&conn, auth).await;
    assert!(matches!(
        raw_receive(&mut conn).await,
        ServerMessage::Auth(AuthResult::Accepted { .. })
    ));
    conn
}

async fn raw_send(conn: &Raw, message: ClientMessage) {
    let frame = Envelope::new(ProtocolVersion::V1, message)
        .encode(Some(conn.home))
        .unwrap();
    conn.conn.send(RawBytes(Bytes::from(frame))).await.unwrap();
}

/// The next chunk, skipping anything else.
async fn raw_chunk(conn: &mut Raw) -> NetmapChunk {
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
    let NetmapPayload::Snapshot(netmap) = NetmapPayload::decode(&data, Some(control.home)).unwrap()
    else {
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
    let server = Node::register(&h, &control, "server").await;
    let mut outsider = Node::register(&h, &control, "outsider").await;
    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    laptop
        .netmap_until(|netmap| netmap.peers.contains_key(&server.device))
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
            !matches!(event, Event::Netmap { .. }),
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
    // its own alive, from its next heartbeat on: a slow disk delays it.
    h.clock.advance(60);
    let probe = acequia_core::control::ReplicaId([0; 16]);
    let addr_elsewhere = SocketAddr::from(([127, 0, 0, 1], 9));
    let deadline = std::time::Instant::now() + PATIENCE;
    loop {
        let live = h
            .admin
            .heartbeat_replica(probe, addr_elsewhere, None, Duration::from_secs(30))
            .await
            .unwrap();
        assert!(live.len() <= 1, "{live:?}");
        if live.len() == 1 {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "replica a never renewed its registration"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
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

impl Node {
    /// Registers a new device whose session declares `budget` outbound
    /// peers, and waits for its first netmap.
    async fn register_budget(h: &Harness, control: &Control, name: &str, budget: u32) -> Self {
        let code = invite(h).await;
        let keypair = StaticKeypair::generate().unwrap();
        let credentials = Credentials::Invite {
            code,
            name: DeviceName::try_from(name).unwrap(),
            org_key: None,
        };
        let config = SessionConfig {
            outbound_budget: budget,
            ..control.config(keypair.clone())
        };
        let (session, mut events) = Session::start(config, credentials, None);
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
}

fn name(text: &str) -> LookupKey {
    LookupKey::Name(DeviceName::try_from(text).unwrap())
}

/// The next on-demand change `node` reports.
async fn on_demand(node: &mut Node) -> acequia_core::control::OnDemand {
    until(&mut node.events, |event| match event {
        Event::OnDemand(changes) => Some(changes),
        _ => None,
    })
    .await
}

async fn netmaps_over_the_budget_are_lazy(h: Harness) {
    h.admin.set_policy(ALLOW_ALL).await.unwrap();
    crowd(&h, 5).await;
    let control = Control::start(&h).await;
    let mut lazy = Node::register_budget(&h, &control, "laptop", 3).await;
    assert_eq!(lazy.netmap.outbound, OutboundMode::Lazy);
    assert!(lazy.netmap.peers.is_empty());
    let eager = Node::register_budget(&h, &control, "desk", 10).await;
    assert_eq!(eager.netmap.outbound, OutboundMode::Ahead);
    assert_eq!(eager.netmap.peers.len(), 6);

    // The lazy node looks peers up; each becomes an on-demand pair.
    let target = h.admin.device("peer-1").await.unwrap().id;
    let found = lazy.session.lookup(name("peer-1")).await.unwrap().unwrap();
    assert_eq!(found.record.id(), target);
    let changes = on_demand(&mut lazy).await;
    assert_eq!(changes.upserts.len(), 1);
    assert!(changes.upserts[0].outbound);
    assert_eq!(changes.upserts[0].peer.record.id(), target);

    // A coordinator cap below the node's budget wins.
    lazy.session.shutdown().await;
    eager.session.shutdown().await;
    control.stop().await;
    let capped = Control::start_with(
        &h,
        ServerConfig {
            max_outbound: 2,
            ..test_config()
        },
    )
    .await;
    let node = Node::register_budget(&h, &capped, "tablet", 100).await;
    assert_eq!(node.netmap.outbound, OutboundMode::Lazy);
    node.session.shutdown().await;
    capped.stop().await;
}

async fn lookups_answer_only_within_the_outbound_view(h: Harness) {
    let control = Control::start(&h).await;
    let laptop = Node::register_budget(&h, &control, "laptop", 0).await;
    let server = Node::register(&h, &control, "server").await;
    let outsider = Node::register(&h, &control, "outsider").await;
    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    // The policy reached the coordinator's cache once the laptop's lazy
    // netmap moved.
    let session = &laptop.session;
    let mut found = None;
    for _ in 0..100 {
        found = session
            .lookup(LookupKey::Device(server.device))
            .await
            .unwrap();
        if found.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(found.unwrap().record.id(), server.device);
    let by_name = session.lookup(name("server")).await.unwrap().unwrap();
    assert_eq!(by_name.record.id(), server.device);
    let address = OrgPrefix::device_address(server.device);
    let by_address = session
        .lookup(LookupKey::Address(address))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(by_address.record.id(), server.device);

    // A device the laptop may not reach looks exactly like one that does
    // not exist.
    assert_eq!(session.lookup(name("outsider")).await.unwrap(), None);
    assert_eq!(session.lookup(name("ghost")).await.unwrap(), None);
    let outsider_address = OrgPrefix::device_address(outsider.device);
    assert_eq!(
        session
            .lookup(LookupKey::Address(outsider_address))
            .await
            .unwrap(),
        None
    );
    // Only the initiating side may look the other up.
    assert_eq!(server.session.lookup(name("laptop")).await.unwrap(), None);

    for node in [laptop, server, outsider] {
        node.session.shutdown().await;
    }
    control.stop().await;
}

async fn denied_and_unknown_pairs_look_alike(h: Harness) {
    let control = Control::start(&h).await;
    let laptop = Node::register(&h, &control, "laptop").await;
    let server = Node::register(&h, &control, "server").await;
    let outsider = Node::register(&h, &control, "outsider").await;
    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    let mut laptop = laptop;
    laptop
        .netmap_until(|netmap| netmap.peers.contains_key(&server.device))
        .await;
    let stranger = DeviceId::new(laptop.device.org(), acequia_core::LocalId::from([7; 16]));
    for (from, to) in [
        (&server, laptop.device),
        (&outsider, server.device),
        (&laptop, stranger),
        (&laptop, laptop.device),
    ] {
        let reply = from.session.connect(to).await.unwrap();
        assert_eq!(reply.outcome, ConnectOutcome::Denied);
        assert_eq!(reply.endpoints, Vec::<SocketAddr>::new());
    }
    // An allowed pair whose target has no session.
    server.session.shutdown().await;
    control.sessions_reach(2).await;
    let reply = laptop.session.connect(server.device).await.unwrap();
    assert_eq!(reply.outcome, ConnectOutcome::Offline);

    // Requests are rate limited per session.
    let limited = Control::start_with(
        &h,
        ServerConfig {
            requests_per_sec: 1,
            request_burst: 2,
            ..test_config()
        },
    )
    .await;
    let mut resumed = resume(laptop, &limited).await;
    until(&mut resumed.events, |event| match event {
        Event::Connected { .. } => Some(()),
        _ => None,
    })
    .await;
    let mut outcomes = Vec::new();
    for _ in 0..4 {
        outcomes.push(resumed.session.connect(stranger).await.unwrap().outcome);
    }
    assert!(outcomes.contains(&ConnectOutcome::Limited), "{outcomes:?}");
    resumed.session.shutdown().await;
    outsider.session.shutdown().await;
    limited.stop().await;
    control.stop().await;
}

async fn connects_cross_replicas(h: Harness) {
    let (a, b) = two_replicas(&h).await;
    let mut laptop = Node::register(&h, &a, "laptop").await;
    let mut server = Node::register(&h, &b, "server").await;
    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    let server_id = server.device;
    laptop
        .netmap_until(|netmap| netmap.peers.contains_key(&server_id))
        .await;
    // The laptop's replica watches the server over the link.
    server
        .session
        .report_endpoints(addr("198.51.100.7:4100"))
        .await
        .unwrap();
    endpoints_of(&mut laptop, server.device, &addr("198.51.100.7:4100")).await;

    laptop
        .session
        .report_endpoints(addr("192.0.2.1:4000"))
        .await
        .unwrap();
    let reply = laptop.session.connect(server.device).await.unwrap();
    assert_eq!(reply.outcome, ConnectOutcome::Delivered);
    assert_eq!(reply.endpoints, addr("198.51.100.7:4100"));
    let incoming = until(&mut server.events, |event| match event {
        Event::Incoming(incoming) => Some(incoming),
        _ => None,
    })
    .await;
    assert_eq!(incoming.peer.record.id(), laptop.device);
    assert_eq!(incoming.peer.endpoints, addr("192.0.2.1:4000"));
    assert!(!incoming.rules.is_empty());

    // The server's replica now watches the laptop over the link.
    laptop
        .session
        .report_endpoints(addr("192.0.2.2:4000"))
        .await
        .unwrap();
    endpoints_of(&mut server, laptop.device, &addr("192.0.2.2:4000")).await;

    laptop.session.shutdown().await;
    server.session.shutdown().await;
    a.stop().await;
    b.stop().await;
}

async fn revoked_pairs_end_at_once_without_a_netmap_delta(h: Harness) {
    let control = Control::start(&h).await;
    let mut laptop = Node::register(&h, &control, "laptop").await;
    let mut server = Node::register(&h, &control, "server").await;
    let outsider = Node::register(&h, &control, "outsider").await;
    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    let server_id = server.device;
    laptop
        .netmap_until(|netmap| netmap.peers.contains_key(&server_id))
        .await;
    assert_eq!(
        laptop.session.connect(server_id).await.unwrap().outcome,
        ConnectOutcome::Delivered
    );
    until(&mut server.events, |event| match event {
        Event::Incoming(incoming) => Some(incoming),
        _ => None,
    })
    .await;

    // A policy change that only touches the server's inbound side: its
    // pair with the laptop ends, its netmap stays as it is.
    h.admin
        .set_policy(&device_permit(outsider.device, server.device))
        .await
        .unwrap();
    let mut netmaps = 0;
    let removed = until(&mut server.events, |event| match event {
        Event::OnDemand(changes) => Some(changes),
        Event::Netmap { .. } => {
            netmaps += 1;
            None
        }
        _ => None,
    })
    .await;
    assert_eq!(removed.removed, vec![laptop.device], "{removed:?}");
    assert_eq!(netmaps, 0, "the server got a netmap delta");

    // Revoking the initiator ends the pair as well.
    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    laptop
        .netmap_until(|netmap| netmap.peers.contains_key(&server_id))
        .await;
    assert_eq!(
        laptop.session.connect(server_id).await.unwrap().outcome,
        ConnectOutcome::Delivered
    );
    until(&mut server.events, |event| match event {
        Event::Incoming(incoming) => Some(incoming),
        _ => None,
    })
    .await;
    h.admin.revoke_device(laptop.device).await.unwrap();
    let removed = on_demand(&mut server).await;
    assert_eq!(removed.removed, vec![laptop.device]);

    for node in [laptop, server, outsider] {
        node.session.shutdown().await;
    }
    control.stop().await;
}

async fn resumed_sessions_redeclare_their_pairs(h: Harness) {
    let control = Control::start(&h).await;
    let mut laptop = Node::register_budget(&h, &control, "laptop", 0).await;
    let server = Node::register(&h, &control, "server").await;
    let outsider = Node::register(&h, &control, "outsider").await;
    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    let mut found = None;
    for _ in 0..100 {
        found = laptop.session.lookup(name("server")).await.unwrap();
        if found.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(found.is_some());
    let mut held = on_demand(&mut laptop).await.upserts;
    // A pair the laptop claims but the policy never allowed.
    held.push(acequia_core::control::OnDemandPeer {
        peer: acequia_core::Peer {
            record: h.admin.device_record(outsider.device).await.unwrap(),
            owner: None,
            groups: std::collections::BTreeSet::new(),
            endpoints: Vec::new(),
        },
        outbound: true,
        inbound: None,
    });

    let credentials = laptop.credentials();
    let netmap = Netmap::clone(&laptop.netmap);
    let keypair = laptop.keypair.clone();
    laptop.session.shutdown().await;
    let config = SessionConfig {
        outbound_budget: 0,
        ..control.config(keypair)
    };
    let (session, mut events) = Session::resume(
        config,
        credentials,
        Held {
            netmap: Some(std::sync::Arc::new(netmap)),
            on_demand: held,
        },
    );
    // Revalidation ends the forged pair at once.
    let first = until(&mut events, |event| match event {
        Event::OnDemand(changes) => Some(changes),
        _ => None,
    })
    .await;
    assert_eq!(first.removed, vec![outsider.device]);
    // The coordinator holds the real one: ending the grant ends it.
    h.admin.set_policy("").await.unwrap();
    let ended = until(&mut events, |event| match event {
        Event::OnDemand(changes) if !changes.removed.is_empty() => Some(changes),
        _ => None,
    })
    .await;
    assert_eq!(ended.removed, vec![server.device]);

    session.shutdown().await;
    server.session.shutdown().await;
    outsider.session.shutdown().await;
    control.stop().await;
}

/// Log lines of every test from the first call on, at every level.
fn captured_logs() -> &'static std::sync::Mutex<Vec<u8>> {
    static LOGS: std::sync::OnceLock<&'static std::sync::Mutex<Vec<u8>>> =
        std::sync::OnceLock::new();
    LOGS.get_or_init(|| {
        let logs: &'static std::sync::Mutex<Vec<u8>> =
            Box::leak(Box::new(std::sync::Mutex::new(Vec::new())));
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || LogWriter(logs))
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
        logs
    })
}

struct LogWriter(&'static std::sync::Mutex<Vec<u8>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

async fn pairs_reach_neither_database_nor_logs(h: Harness) {
    let logs = captured_logs();
    let control = Control::start(&h).await;
    let mut laptop = Node::register_budget(&h, &control, "laptop", 0).await;
    let mut server = Node::register(&h, &control, "server").await;
    h.admin
        .set_policy(&device_permit(laptop.device, server.device))
        .await
        .unwrap();
    let mut found = None;
    for _ in 0..100 {
        found = laptop.session.lookup(name("server")).await.unwrap();
        if found.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(found.is_some());
    on_demand(&mut laptop).await;
    // The replica registers itself in the background, once.
    let rows = tokio::time::timeout(PATIENCE, async {
        loop {
            let rows = h.store.table_rows().await.unwrap();
            if rows.get("replicas").is_some_and(|count| *count > 0) {
                return rows;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the replica never registered");
    let mark = logs.lock().unwrap().len();

    let endpoint = "192.0.2.77:4777";
    laptop
        .session
        .report_endpoints(addr(endpoint))
        .await
        .unwrap();
    server
        .session
        .report_endpoints(addr("198.51.100.77:4777"))
        .await
        .unwrap();
    let reply = laptop.session.connect(server.device).await.unwrap();
    assert_eq!(reply.outcome, ConnectOutcome::Delivered);
    until(&mut server.events, |event| match event {
        Event::Incoming(incoming) => Some(incoming),
        _ => None,
    })
    .await;
    laptop.session.forget(vec![server.device]).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Nothing was written: every table holds the rows it held.
    assert_eq!(h.store.table_rows().await.unwrap(), rows);
    // Nothing about the pair was logged: no endpoint, and no line naming
    // both devices (a device's own syncs may name it, never its peers).
    let logged = String::from_utf8_lossy(&logs.lock().unwrap()[mark..]).into_owned();
    let (one, other) = (
        laptop.device.local().to_string(),
        server.device.local().to_string(),
    );
    for line in logged.lines() {
        assert!(
            !(line.contains(&one) && line.contains(&other)),
            "a log line names the pair: {line}"
        );
        for endpoint in [endpoint, "198.51.100.77"] {
            assert!(
                !line.contains(endpoint),
                "a log line names an endpoint: {line}"
            );
        }
    }
    laptop.session.shutdown().await;
    server.session.shutdown().await;
    control.stop().await;
}

/// Redeems `code` on a fresh raw session and returns the answer.
async fn raw_redeem(control: &Control, code: InviteCode, name: &str) -> ServerMessage {
    let keypair = StaticKeypair::generate().unwrap();
    let conn = Zudp::default()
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
    let mut conn = Raw {
        conn,
        home: control.home,
    };
    raw_send(
        &conn,
        ClientMessage::Hello(ClientHello {
            versions: ProtocolVersion::SUPPORTED,
        }),
    )
    .await;
    assert!(matches!(
        raw_receive(&mut conn).await,
        ServerMessage::Hello(_)
    ));
    raw_send(
        &conn,
        ClientMessage::Redeem(RedeemInvite {
            code,
            name: DeviceName::try_from(name).unwrap(),
            public_key: keypair.device_key(),
            outbound_budget: u32::MAX,
        }),
    )
    .await;
    raw_receive(&mut conn).await
}

/// Guessing invite codes costs a source its redemptions for a while, even
/// with a valid code, before the database is read again.
async fn failed_redemptions_are_limited_per_source(h: Harness) {
    let control = Control::start(&h).await;
    let good = invite(&h).await;
    let wrong = InviteCode::generate(good.id()).unwrap();
    for n in 0..acequia_coordinator::server::REDEEM_FAILURES {
        assert_eq!(
            raw_redeem(&control, wrong.clone(), &format!("guess-{n}")).await,
            ServerMessage::Error(ControlError::InviteRejected(
                acequia_core::control::InviteRejection::Invalid
            ))
        );
    }
    assert_eq!(
        raw_redeem(&control, good, "honest").await,
        ServerMessage::Error(ControlError::Internal)
    );
    control.stop().await;
}

/// Trying another replica gives nobody more guesses.
async fn replicas_count_failed_redemptions_together(h: Harness) {
    let (a, b) = two_replicas(&h).await;
    let good = invite(&h).await;
    let wrong = InviteCode::generate(good.id()).unwrap();
    for n in 0..acequia_coordinator::server::REDEEM_FAILURES {
        let control = if n % 2 == 0 { &a } else { &b };
        assert!(matches!(
            raw_redeem(control, wrong.clone(), &format!("guess-{n}")).await,
            ServerMessage::Error(ControlError::InviteRejected(_))
        ));
    }
    // Each hears of the other's half within a moment. Alone, a replica
    // would still take five more.
    for control in [&a, &b] {
        let mut late = 0;
        while raw_redeem(control, wrong.clone(), "late").await
            != ServerMessage::Error(ControlError::Internal)
        {
            late += 1;
            assert!(late < 4, "a replica counts only its own failures");
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
    assert_eq!(
        raw_redeem(&a, good, "honest").await,
        ServerMessage::Error(ControlError::Internal)
    );
    a.stop().await;
    b.stop().await;
}

/// Snapshots a raw session receives within `window`.
async fn snapshots_within(conn: &mut Raw, window: Duration) -> usize {
    let deadline = tokio::time::Instant::now() + window;
    let mut snapshots = 0;
    while let Ok(Ok(packet)) = tokio::time::timeout_at(deadline, conn.conn.recv()).await {
        let message = Envelope::<ServerMessage>::decode(&packet.msg.0, Some(conn.home))
            .unwrap()
            .message;
        if matches!(message, ServerMessage::Snapshot(_)) {
            snapshots += 1;
        }
    }
    snapshots
}

/// Each `Resync` costs a whole netmap: a flood of them is answered by a
/// few snapshots at once and one more later, not one each.
async fn resync_floods_are_coalesced(h: Harness) {
    let control = Control::start(&h).await;
    let node = Node::register(&h, &control, "laptop").await;
    let keypair = node.keypair.clone();
    let device = node.device;
    node.session.shutdown().await;
    let mut conn = raw_device(&control, &keypair, device).await;
    // The first snapshot of the session.
    assert_eq!(
        snapshots_within(&mut conn, Duration::from_millis(500)).await,
        1
    );
    for _ in 0..20 {
        raw_send(
            &conn,
            ClientMessage::Resync(ResyncRequest {
                have: None,
                reason: ResyncReason::Requested,
            }),
        )
        .await;
    }
    let burst = snapshots_within(&mut conn, Duration::from_secs(1)).await;
    assert!((1..=3).contains(&burst), "{burst} snapshots for 20 resyncs");
    let later = snapshots_within(&mut conn, Duration::from_secs(6)).await;
    assert!(later <= 1, "{later} more snapshots");
    control.stop().await;
}

/// Handshakes that never identify a device cannot hold the session slots:
/// they have a small budget of their own, and the oldest of them makes
/// room when the server is full.
async fn unidentified_sessions_make_room_for_nodes(h: Harness) {
    let control = Control::start_with(
        &h,
        ServerConfig {
            max_sessions: 4,
            max_unidentified: 2,
            unidentified_per_source: 2,
            // Idle handshakes must not leave on their own during the test.
            auth_timeout: Duration::from_secs(60),
            session_timeout: Duration::from_secs(60),
            ..test_config()
        },
    )
    .await;
    let first = Node::register(&h, &control, "first").await;
    let second = Node::register(&h, &control, "second").await;
    let mut idle = Vec::new();
    for _ in 0..4 {
        idle.push(raw_client(&control).await);
    }
    // Two nodes and the two newest idle handshakes.
    control.sessions_reach(4).await;
    let code = invite(&h).await;
    let (third, mut events) = Session::start(
        control.config(StaticKeypair::generate().unwrap()),
        Credentials::Invite {
            code,
            name: DeviceName::try_from("third").unwrap(),
            org_key: None,
        },
        None,
    );
    tokio::time::timeout(
        Duration::from_secs(3),
        until(&mut events, |event| match event {
            Event::Registered(_) => Some(()),
            _ => None,
        }),
    )
    .await
    .expect("a node was turned away by idle handshakes");
    assert_eq!(control.stats.evicted_sessions(), 3);
    third.shutdown().await;
    first.session.shutdown().await;
    second.session.shutdown().await;
    drop(idle);
    control.stop().await;
}

/// An unidentified session that moves to another address (zudp roams it
/// on the first authenticated packet from there) still counts against the
/// budget of unidentified sessions: otherwise idle handshakes that roam
/// once would hold every slot and turn nodes away.
async fn migrated_unidentified_sessions_stay_on_the_budget(h: Harness) {
    let control = Control::start_with(
        &h,
        ServerConfig {
            max_sessions: 4,
            max_unidentified: 2,
            unidentified_per_source: 4,
            auth_timeout: Duration::from_secs(60),
            session_timeout: Duration::from_secs(60),
            ..test_config()
        },
    )
    .await;
    let mut roaming = Vec::new();
    for _ in 0..4 {
        let proxy = RoamingProxy::start(control.addr).await;
        let mut conn = raw_client_at(&control, proxy.addr).await;
        raw_hello(&mut conn).await;
        proxy.roam().await;
        keepalive_after_roaming(&mut conn).await;
        roaming.push((proxy, conn));
    }
    // The two newest roamed handshakes; the older two were evicted.
    control.sessions_reach(2).await;
    assert_eq!(control.stats.evicted_sessions(), 2);
    let node = Node::register(&h, &control, "node").await;
    // Its handshake was unidentified too and evicted the oldest roamed one.
    assert_eq!(control.stats.evicted_sessions(), 3);
    control.sessions_reach(2).await;
    node.session.shutdown().await;
    drop(roaming);
    control.stop().await;
}

/// Sends keepalives on `conn` until one is echoed. The first frame from
/// the new address makes the coordinator check the path and move the
/// session; an answer sent while it still sat at the old address may be
/// lost, so the probe is repeated.
async fn keepalive_after_roaming(conn: &mut Raw) {
    for seq in 1..=10 {
        raw_send(
            conn,
            ClientMessage::Keepalive(acequia_core::control::Keepalive { seq }),
        )
        .await;
        let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
        while let Ok(packet) = tokio::time::timeout_at(deadline, conn.conn.recv()).await {
            let message =
                Envelope::<ServerMessage>::decode(&packet.unwrap().msg.0, Some(conn.home))
                    .unwrap()
                    .message;
            if matches!(message, ServerMessage::Keepalive(_)) {
                return;
            }
        }
    }
    panic!("the coordinator never answered from the new address");
}

/// Sends a hello on `conn` and waits for the answer.
async fn raw_hello(conn: &mut Raw) {
    let hello = ClientMessage::Hello(ClientHello {
        versions: ProtocolVersion::SUPPORTED,
    });
    raw_send(conn, hello).await;
    assert!(matches!(raw_receive(conn).await, ServerMessage::Hello(_)));
}

/// A UDP relay in front of the coordinator whose upstream socket can be
/// replaced, so the coordinator sees the client's session arrive from a
/// new address (a client changing networks).
struct RoamingProxy {
    addr: SocketAddr,
    roam: mpsc::Sender<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl RoamingProxy {
    async fn start(server: SocketAddr) -> Self {
        let front = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = front.local_addr().unwrap();
        let (roam, mut roams) = mpsc::channel::<oneshot::Sender<()>>(1);
        let task = tokio::spawn(async move {
            let mut back = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut client = None;
            let mut up = vec![0; 65_536];
            let mut down = vec![0; 65_536];
            loop {
                tokio::select! {
                    got = front.recv_from(&mut up) => {
                        let Ok((len, from)) = got else { return };
                        client = Some(from);
                        let _sent = back.send_to(&up[..len], server).await;
                    }
                    got = back.recv(&mut down) => {
                        let Ok(len) = got else { return };
                        if let Some(client) = client {
                            let _sent = front.send_to(&down[..len], client).await;
                        }
                    }
                    asked = roams.recv() => {
                        let Some(done) = asked else { return };
                        back = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
                        let _told = done.send(());
                    }
                }
            }
        });
        Self { addr, roam, task }
    }

    /// Sends what follows from a new address.
    async fn roam(&self) {
        let (done, roamed) = oneshot::channel();
        self.roam.send(done).await.unwrap();
        roamed.await.unwrap();
    }
}

impl Drop for RoamingProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A node flooding endpoint reports moves its watchers at the endpoint
/// rate only, and the latest report still reaches them.
async fn endpoint_floods_are_coalesced(h: Harness) {
    let control = Control::start(&h).await;
    let laptop = Node::register(&h, &control, "laptop").await;
    let mut server = Node::register(&h, &control, "server").await;
    let first: Vec<SocketAddr> = vec!["192.0.2.1:4000".parse().unwrap()];
    laptop
        .session
        .report_endpoints(first.clone())
        .await
        .unwrap();
    h.admin
        .set_policy(&device_permit(server.device, laptop.device))
        .await
        .unwrap();
    endpoints_of(&mut server, laptop.device, &first).await;
    let applied = control.stats.endpoint_reports();

    let flood = 200u16;
    for port in 0..flood {
        laptop
            .session
            .report_endpoints(vec![SocketAddr::from(([198, 51, 100, 7], 5000 + port))])
            .await
            .unwrap();
    }
    let last = vec![SocketAddr::from(([198, 51, 100, 7], 5000 + flood - 1))];
    endpoints_of(&mut server, laptop.device, &last).await;
    // The burst left after the first report, plus one coalesced report per
    // second of the flood and the wait.
    let flooded = control.stats.endpoint_reports() - applied;
    assert!(flooded <= 8, "{flooded} reports applied");

    laptop.session.shutdown().await;
    server.session.shutdown().await;
    control.stop().await;
}

/// A loopback address with a UDP port free right now, so a replica can be
/// started (and started again) at an address known beforehand.
fn free_address() -> SocketAddr {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
}

fn public(address: SocketAddr) -> CoordinatorEndpoint {
    CoordinatorEndpoint::try_from(address).unwrap()
}

/// A replica listening at `listen`, advertising it to nodes, with a relay.
fn public_replica(listen: SocketAddr) -> ServerConfig {
    ServerConfig {
        listen,
        advertise_public: Some(public(listen)),
        relay: Some(0),
        ..test_config()
    }
}

/// Waits until `node` is connected to the coordinator at `address`.
async fn connected_to(node: &Node, address: SocketAddr) {
    let mut connected = node.session.connected_coordinator();
    tokio::time::timeout(PATIENCE, connected.wait_for(|now| *now == Some(address)))
        .await
        .expect("the node never connected there")
        .unwrap();
}

async fn nodes_fail_over_between_replicas(h: Harness) {
    let (a_addr, b_addr) = (free_address(), free_address());
    let a = Control::start_with(&h, public_replica(a_addr)).await;
    let b = Control::start_with(&h, public_replica(b_addr)).await;
    a.links_reach(1).await;
    b.links_reach(1).await;

    // The laptop joins through replica a; the server, on b, may connect to
    // it, so the laptop holds the server only as an inbound pair.
    let mut laptop = Node::register(&h, &a, "laptop").await;
    let mut server = Node::register(&h, &b, "server").await;
    h.admin
        .set_policy(&device_permit(server.device, laptop.device))
        .await
        .unwrap();
    let laptop_id = laptop.device;
    server
        .netmap_until(|netmap| netmap.peers.contains_key(&laptop_id))
        .await;
    // Replica a lists both replicas to the laptop.
    let mut known = laptop.session.coordinators();
    tokio::time::timeout(
        PATIENCE,
        known.wait_for(|list| list.contains(&public(a_addr)) && list.contains(&public(b_addr))),
    )
    .await
    .expect("the laptop never learned both replicas")
    .unwrap();
    connected_to(&laptop, a_addr).await;
    server
        .session
        .report_endpoints(addr("198.51.100.7:4100"))
        .await
        .unwrap();
    let reply = server.session.connect(laptop.device).await.unwrap();
    assert_eq!(reply.outcome, ConnectOutcome::Delivered);
    let server_id = server.device;
    until(&mut laptop.events, |event| match event {
        Event::Incoming(incoming) if incoming.peer.record.id() == server_id => Some(()),
        _ => None,
    })
    .await;

    // Replica a crashes: the laptop notices by silence and moves to b,
    // whose relay it is offered, within its timeout and one backoff.
    let crashed = std::time::Instant::now();
    a.kill().await;
    let relay = until(&mut laptop.events, |event| match event {
        Event::Relay(relay) => Some(relay),
        _ => None,
    })
    .await;
    let took = crashed.elapsed();
    assert_eq!(Some(relay), b.relay);
    assert_eq!(
        *laptop.session.connected_coordinator().borrow(),
        Some(b_addr)
    );
    assert!(
        took < b.node_timeout + Duration::from_secs(5),
        "failing over took {took:?}"
    );

    // The pair came along: the server's endpoints still reach the laptop.
    server
        .session
        .report_endpoints(addr("198.51.100.8:4100"))
        .await
        .unwrap();
    endpoints_of(&mut laptop, server.device, &addr("198.51.100.8:4100")).await;
    // So did the netmap: a change arrives as a delta on it.
    let both = format!(
        "{}{}",
        device_permit(server.device, laptop.device),
        device_permit(laptop.device, server.device)
    );
    h.admin.set_policy(&both).await.unwrap();
    let changes = until(&mut laptop.events, |event| match event {
        Event::Netmap { netmap, changes } if netmap.peers.contains_key(&server_id) => Some(changes),
        _ => None,
    })
    .await;
    assert!(
        changes.is_some(),
        "the laptop got a snapshot instead of a delta"
    );

    // Replica a comes back at its address: the laptop stays on b.
    let a = Control::start_with(&h, public_replica(a_addr)).await;
    a.links_reach(1).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    while let Ok(event) = laptop.events.try_recv() {
        assert!(
            !matches!(event, Event::Disconnected(_) | Event::Relay(_)),
            "the laptop moved again: {event:?}"
        );
    }
    assert_eq!(
        *laptop.session.connected_coordinator().borrow(),
        Some(b_addr)
    );

    starts_past_a_dead_coordinator(laptop, b, &a).await;
    server.session.shutdown().await;
    a.stop().await;
}

/// A node starting with a dead coordinator (`dead`, killed here) first and
/// the list it kept reaches the live one, `live`.
async fn starts_past_a_dead_coordinator(laptop: Node, dead: Control, live: &Control) {
    let kept = laptop.session.coordinators().borrow().clone();
    let credentials = laptop.credentials();
    let config = SessionConfig {
        coordinators: kept,
        ..dead.config(laptop.keypair.clone())
    };
    laptop.session.shutdown().await;
    dead.kill().await;
    let (session, mut events) =
        Session::start(config, credentials, Some(Netmap::clone(&laptop.netmap)));
    let relay = until(&mut events, |event| match event {
        Event::Relay(relay) => Some(relay),
        _ => None,
    })
    .await;
    assert_eq!(Some(relay), live.relay);
    assert_eq!(*session.connected_coordinator().borrow(), Some(live.addr));

    session.shutdown().await;
}

/// A server stopped in process while its nodes keep sending, by a crash or
/// by its shutdown, releases its socket (nothing the ended sessions left
/// behind keeps it) and leaves the runtime free: what still arrives is
/// dropped instead of spun on (one thread runs everything here, so a spin
/// would starve the rest).
#[test]
fn a_server_stopped_while_nodes_send_leaves_the_runtime_running() {
    const TICKS: u32 = 50;
    const TICK: Duration = Duration::from_millis(10);
    let (done, outcome) = std::sync::mpsc::channel();
    std::thread::Builder::new()
        .name("stopped-server".into())
        .spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let measured = runtime.block_on(async {
                let h = Harness::new(Db::Sqlite).await.unwrap();
                let mut measured = Vec::new();
                for crash in [true, false] {
                    let control = Control::start(&h).await;
                    let mut nodes = Vec::new();
                    for i in 0..16 {
                        let name = format!("node{i}-{crash}");
                        nodes.push(Node::register(&h, &control, &name).await);
                    }
                    // A few leave first: what their ended sessions leave
                    // behind must not keep the server's socket.
                    for node in nodes.split_off(12) {
                        node.session.shutdown().await;
                    }
                    let sending: Vec<_> = nodes.into_iter().map(keep_reporting).collect();
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    let address = control.addr;
                    if crash {
                        control.kill().await;
                    } else {
                        control.stop().await;
                    }
                    let started = std::time::Instant::now();
                    while std::net::UdpSocket::bind(address).is_err() {
                        assert!(
                            started.elapsed() < Duration::from_secs(5),
                            "the stopped server kept its socket (crash: {crash})"
                        );
                        tokio::time::sleep(Duration::from_millis(20)).await;
                    }
                    // What was in flight reaches the stopped server meanwhile.
                    tokio::time::sleep(Duration::from_millis(200)).await;

                    let started = std::time::Instant::now();
                    let cpu_before = thread_cpu();
                    for _ in 0..TICKS {
                        tokio::time::sleep(TICK).await;
                    }
                    let cpu = thread_cpu().saturating_sub(cpu_before);
                    measured.push((crash, started.elapsed(), cpu));
                    for task in &sending {
                        task.abort();
                    }
                }
                measured
            });
            // A runtime whose tasks spin would not drop either: leave it.
            std::mem::forget(runtime);
            let _ = done.send(measured);
        })
        .unwrap();
    let measured = outcome
        .recv_timeout(PATIENCE * 2)
        .expect("the runtime froze once a server stopped");
    for (crash, elapsed, cpu) in measured {
        let how = if crash { "crashed" } else { "stopped" };
        assert!(
            elapsed < TICK * TICKS * 4,
            "timers ran late once the server {how}: {elapsed:?} for {TICKS} ticks of {TICK:?}"
        );
        assert!(
            cpu < elapsed / 2,
            "the runtime spun once the server {how}: {cpu:?} of CPU in {elapsed:?}"
        );
    }
}

/// Reports a new endpoint every few milliseconds, as long as the session
/// runs, and reads what the node is told.
fn keep_reporting(mut node: Node) -> tokio::task::JoinHandle<Node> {
    tokio::spawn(async move {
        for port in 4000u16.. {
            let endpoints = vec![SocketAddr::from(([192, 0, 2, 1], port))];
            if node.session.report_endpoints(endpoints).await.is_err() {
                break;
            }
            while node.events.try_recv().is_ok() {}
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        node
    })
}

/// CPU time the calling thread has used (user plus system), from
/// `/proc/thread-self/stat` in clock ticks of 10 ms.
fn thread_cpu() -> Duration {
    let stat = std::fs::read_to_string("/proc/thread-self/stat").unwrap();
    // Fields after the command name, which is in parentheses.
    let rest = &stat[stat.rfind(')').unwrap() + 2..];
    let fields: Vec<&str> = rest.split(' ').collect();
    // utime and stime are fields 14 and 15 of the line, 12 and 13 here.
    let ticks: u64 = fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
    Duration::from_millis(ticks * 10)
}
