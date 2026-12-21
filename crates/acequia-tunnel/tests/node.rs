//! Two mobile tunnel nodes and a coordinator in this process: each node
//! registers with an invite, gets its netmap, asks its (in-memory) OS
//! tunnel for the interface, and the nodes exchange packets over the
//! loopback data plane, introduced on demand by the coordinator. Names
//! resolve inside the tunnel and the inbound filter keeps to the policy.
//! The app reaches each node with the service's API. One phone joins
//! with an invite code, the other with an invite link.

#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use acequia_coordinator::keys::OrgKeyFile;
use acequia_coordinator::model::SystemClock;
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::store::Store;
use acequia_coordinator::{Coordinator, NewInvite, NewInviteTarget};
use acequia_core::{
    CoordinatorEndpoint, DeviceId, DeviceName, InviteLink, OrgDomain, OrgPrefix, StaticKeypair,
};
use acequia_ipc::tunnel::{AppMessage, StartOptions};
use acequia_ipc::{
    CoordinatorTarget, Event, LoginState, PeerPath, Reply, Request, Response, Status, Topics,
    TunnelState, codec,
};
use acequia_tunnel::dataplane::LoopbackHub;
use acequia_tunnel::dns::STUB_ADDR;
use acequia_tunnel::logs::LogRing;
use acequia_tunnel::node::{NodeConfig, TunnelNode};
use acequia_tunnel::packet::{IpHeader, Ports, ip};
use acequia_tunnel::testing::flow::{MemoryHost, PacketFlow};
use acequia_tunnel::testing::packets::{ipv4, ipv6, udp};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use tokio::sync::oneshot;

const PATIENCE: Duration = Duration::from_secs(20);

struct Control {
    admin: Arc<Coordinator<SystemClock>>,
    target: CoordinatorTarget,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Control {
    async fn start(dir: &std::path::Path) -> Self {
        let store = Store::connect("sqlite::memory:", 1).await.unwrap();
        store.migrate().await.unwrap();
        let key_file = OrgKeyFile::from(dir.join("coordinator").join("org.key"));
        let admin = Arc::new(
            Coordinator::init(
                store,
                OrgDomain::try_from("acme.example").unwrap(),
                &key_file,
                SystemClock,
            )
            .await
            .unwrap(),
        );
        let key = StaticKeypair::generate().unwrap();
        let server = Server::bind(
            Arc::clone(&admin),
            &key,
            ServerConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                session_timeout: Duration::from_secs(60),
                revision_poll: Duration::from_millis(50),
                linger: Duration::from_millis(300),
                ..ServerConfig::default()
            },
        )
        .await
        .unwrap();
        let target = CoordinatorTarget {
            address: server.local_addr().unwrap(),
            key: key.coordinator_key(),
        };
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
            admin,
            target,
            stop,
            task,
        }
    }

    async fn invite(&self) -> acequia_core::InviteCode {
        self.admin
            .create_invite(NewInvite {
                target: NewInviteTarget::RandomPlaceholder,
                max_uses: Some(1),
                ttl: Duration::from_secs(3600),
                groups: Vec::new(),
                approval: acequia_coordinator::model::InviteApproval::None,
            })
            .await
            .unwrap()
            .1
    }

    async fn link(&self) -> InviteLink {
        InviteLink::new(
            self.invite().await,
            None,
            self.admin.domain().clone(),
            self.admin.org_key(),
            vec![CoordinatorEndpoint::try_from(self.target.address).unwrap()],
            self.target.key,
        )
        .unwrap()
    }

    async fn stop(self) {
        let _ = self.stop.send(());
        let _ = tokio::time::timeout(PATIENCE, self.task).await;
    }
}

struct Phone {
    node: TunnelNode,
    flow: Arc<PacketFlow>,
    _dir: tempfile::TempDir,
}

impl Phone {
    async fn start(control: &Control, hub: &LoopbackHub, name: &str, link: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let flow = Arc::new(PacketFlow::default());
        let name = Some(DeviceName::try_from(name).unwrap());
        let options = if link {
            StartOptions {
                login: None,
                join: Some(acequia_ipc::Join {
                    activate: true,
                    link: control.link().await,
                    name,
                }),
            }
        } else {
            StartOptions {
                login: Some(acequia_ipc::Login {
                    activate: true,
                    code: control.invite().await,
                    name,
                    coordinator: Some(control.target),
                    org_key: None,
                }),
                join: None,
            }
        };
        let node = TunnelNode::start(
            NodeConfig::mobile(dir.path().join("state")),
            hub.clone(),
            MemoryHost(Arc::clone(&flow)),
            options,
            Arc::new(LogRing::default()),
        )
        .unwrap();
        Self {
            node,
            flow,
            _dir: dir,
        }
    }

    async fn request(&self, request: Request) -> Reply {
        let bytes = codec::encode(&AppMessage::Request(request)).unwrap();
        let answer = self.node.app_message(&bytes).await;
        codec::decode::<Response>(&answer, 1 << 20)
            .unwrap()
            .unwrap()
    }

    async fn status(&self) -> Status {
        match self.request(Request::Status).await {
            Reply::Status(status) => *status,
            other => panic!("not a status: {other:?}"),
        }
    }

    /// The device id once registered.
    async fn device(&self) -> DeviceId {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            if let LoginState::LoggedIn(me) = self.status().await.login {
                return me.id;
            }
            assert!(tokio::time::Instant::now() < deadline, "never registered");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Waits until the netmap holds `peers` peers and the tunnel is up.
    async fn wait_peers(&self, peers: u32) {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            let status = self.status().await;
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
}

fn udp_to(packet: &[u8], port: u16) -> bool {
    IpHeader::parse(packet).is_ok_and(|header| {
        header.protocol == ip::proto::UDP
            && matches!(header.ports(packet), Ports::Ports { dst, .. } if dst == port)
    })
}

/// Sends `packet` into `from` until `to` writes a UDP packet to `port`:
/// the first packets of a pair may go before the receiver applied the
/// coordinator's introduction, like datagrams lost on a network.
async fn deliver(from: &PacketFlow, packet: &[u8], to: &PacketFlow, port: u16) -> Option<Vec<u8>> {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while tokio::time::Instant::now() < deadline {
        from.inject(packet.to_vec());
        if let Some(got) = to
            .next_written(Duration::from_millis(200), |packet| udp_to(packet, port))
            .await
        {
            return Some(got);
        }
    }
    None
}

fn dns_query(name: &str, kind: RecordType) -> Vec<u8> {
    let mut message = Message::new(7, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
    message.to_vec().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(clippy::too_many_lines, reason = "one scenario, step by step")]
async fn two_phones_talk_resolve_and_filter_through_the_tunnel_core() {
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let hub = LoopbackHub::default();
    let a = Phone::start(&control, &hub, "phone-a", false).await;
    let b = Phone::start(&control, &hub, "phone-b", true).await;
    let (a_id, b_id) = (a.device().await, b.device().await);

    // a may send UDP to b's port 9999 and echoes only; b may not open
    // anything.
    control
        .admin
        .set_policy(&format!(
            "@protocol(\"udp\")\n@ports(\"9999\")\npermit (principal == Acequia::Device::\"{a_id}\", \
             action == Acequia::Action::\"connect\", resource == Acequia::Device::\"{b_id}\");\n\
             @protocol(\"icmp\")\npermit (principal == Acequia::Device::\"{a_id}\", \
             action == Acequia::Action::\"connect\", resource == Acequia::Device::\"{b_id}\");\n"
        ))
        .await
        .unwrap();
    a.wait_peers(1).await;
    assert!(matches!(
        a.node.settled(PATIENCE).await,
        TunnelState::Up { .. }
    ));

    // The OS was asked for the node's addresses, its organization and the
    // alias range, with the stub as resolver.
    let plan = a.flow.plans().pop().expect("a plan");
    let a_v6 = OrgPrefix::device_address(a_id);
    let b_v6 = OrgPrefix::device_address(b_id);
    assert!(
        plan.addresses
            .iter()
            .any(|p| p.network() == IpAddr::V6(a_v6))
    );
    assert_eq!(plan.dns_server, IpAddr::V4(STUB_ADDR));

    // IPv6 from a to b: the first packet waits for the coordinator to
    // introduce a to b, then arrives.
    let got = deliver(
        &a.flow,
        &ipv6(a_v6, b_v6, ip::proto::UDP, &udp(40000, 9999, b"hello b")),
        &b.flow,
        9999,
    )
    .await
    .expect("b gets a's datagram");
    let header = IpHeader::parse(&got).unwrap();
    assert_eq!(header.src, IpAddr::V6(a_v6));
    assert!(got.ends_with(b"hello b"));

    // b's reply goes back without a rule of its own (connection tracking).
    let reply = deliver(
        &b.flow,
        &ipv6(b_v6, a_v6, ip::proto::UDP, &udp(9999, 40000, b"hello a")),
        &a.flow,
        40000,
    )
    .await
    .expect("a gets b's reply");
    assert!(reply.ends_with(b"hello a"));

    // Another port of b is filtered out.
    a.flow.inject(ipv6(
        a_v6,
        b_v6,
        ip::proto::UDP,
        &udp(40001, 7777, b"not allowed"),
    ));
    assert!(
        b.flow
            .next_written(Duration::from_millis(500), |packet| udp_to(packet, 7777))
            .await
            .is_none(),
        "the filter drops what the policy does not allow"
    );

    // An echo from a crosses the tunnel; b's OS answers it and the reply
    // is taken before it reaches a's OS.
    let (pong, answered) = tokio::join!(a.request(Request::Ping { peer: b_id }), async {
        let request = b
            .flow
            .next_written(PATIENCE, |packet| {
                IpHeader::parse(packet).is_ok_and(|header| {
                    header.protocol == ip::proto::ICMPV6 && header.l4(packet).first() == Some(&128)
                })
            })
            .await
            .expect("b's OS gets the echo");
        let header = IpHeader::parse(&request).unwrap();
        assert_eq!(header.src, IpAddr::V6(a_v6));
        let mut l4 = header.l4(&request).to_vec();
        l4[0] = 129;
        b.flow.inject(ipv6(b_v6, a_v6, ip::proto::ICMPV6, &l4));
    });
    let () = answered;
    match pong {
        Reply::Pong(pong) => {
            assert!(pong.rtt.is_some(), "{pong:?}");
            assert_eq!(pong.path, PeerPath::Direct);
        }
        other => panic!("not a pong: {other:?}"),
    }
    assert!(
        a.flow
            .next_written(Duration::from_millis(300), |packet| {
                IpHeader::parse(packet).is_ok_and(|header| header.protocol == ip::proto::ICMPV6)
            })
            .await
            .is_none(),
        "the reply is the node's, not the OS's"
    );
    // b may not echo a: its echo goes unanswered.
    match b.request(Request::Ping { peer: a_id }).await {
        Reply::Pong(pong) => assert_eq!(pong.rtt, None),
        other => panic!("not a pong: {other:?}"),
    }

    // A query to the stub inside the tunnel is answered as a packet from
    // the stub: b's name, with b's IPv4 alias as a knows it.
    let Some(IpAddr::V4(client)) = plan
        .addresses
        .iter()
        .map(istmo_vpn::IpPrefix::network)
        .find(IpAddr::is_ipv4)
    else {
        panic!("no IPv4 alias in the plan");
    };
    a.flow.inject(ipv4(
        client,
        STUB_ADDR,
        ip::proto::UDP,
        &udp(
            53000,
            53,
            &dns_query("phone-b.acme.example.", RecordType::A),
        ),
    ));
    let answer = a
        .flow
        .next_written(PATIENCE, |packet| udp_to(packet, 53000))
        .await
        .expect("the stub answers inside the tunnel");
    let header = IpHeader::parse(&answer).unwrap();
    assert_eq!(header.src, IpAddr::V4(STUB_ADDR));
    assert_eq!(header.dst, IpAddr::V4(client));
    let message = Message::from_vec(&header.l4(&answer)[8..]).unwrap();
    let alias: Vec<Ipv4Addr> = message
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(a) => Some(a.0),
            _ => None,
        })
        .collect();
    assert_eq!(alias.len(), 1, "{message:?}");
    assert!(alias[0].octets()[0] == 100 && alias[0] != STUB_ADDR);

    // The app subscribes and reads the peers through the same API.
    let snapshot = a
        .node
        .app_message(
            &codec::encode(&AppMessage::Subscribe(Topics {
                state: true,
                peers: true,
                ..Topics::default()
            }))
            .unwrap(),
        )
        .await;
    let snapshot = codec::decode::<Vec<Event>>(&snapshot, 1 << 20).unwrap();
    assert!(matches!(snapshot.first(), Some(Event::State(_))));
    match a
        .request(Request::Peers {
            offset: 0,
            limit: 10,
        })
        .await
    {
        Reply::Peers(page) => {
            assert_eq!(page.peers.len(), 1);
            let peer = &page.peers[0];
            assert_eq!(peer.id, b_id);
            // Its owner by name, from the netmap; the loopback is direct.
            let owner = peer.owner.as_deref().expect("the owner's name");
            assert!(owner.starts_with("guest-"), "{owner}");
            assert_eq!(peer.groups.len(), 0);
            assert_eq!(peer.path, PeerPath::Direct);
        }
        other => panic!("not peers: {other:?}"),
    }
    let traffic = a.status().await.traffic;
    assert!(traffic.sent >= 1 && traffic.received >= 1, "{traffic:?}");

    // Down takes the tunnel down; the app hears about it.
    assert_eq!(a.request(Request::Down).await, Reply::Done);
    assert!(matches!(a.status().await.tunnel, TunnelState::Down));
    assert!(!a.flow.events().is_empty(), "events reach the app");

    a.node.stop().await;
    b.node.stop().await;
    control.stop().await;
}
