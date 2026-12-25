//! Two mobile tunnel nodes and a coordinator in this process: each node
//! registers with an invite, gets its netmap, asks its (in-memory) OS
//! tunnel for the interface, and the nodes exchange packets over the
//! loopback data plane, introduced on demand by the coordinator. Names
//! resolve inside the tunnel and the inbound filter keeps to the policy.
//! The app reaches each node with the service's API. One phone joins
//! with an invite code, the other with an invite link. Phones also
//! download the blocklists their netmap pins within their budget, report
//! the posture their OS tells, and send internet traffic through the exit
//! node they select.

#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use acequia_coordinator::keys::OrgKeyFile;
use acequia_coordinator::model::{GroupName, SystemClock, UserName};
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::store::Store;
use acequia_coordinator::{ClaimTarget, Coordinator, NewInvite, NewInviteTarget};
use acequia_core::control::admin::{
    AdminCall, AdminReply, Change, DNS_LIST_PART_SIZE, DnsGroupFilter, DnsListSource, DnsListSpec,
    DnsRuleSpec, DnsRuleView, Effect, Role, RuleSpec, ScheduleSpec, Selector, Submitted, Target,
};
use acequia_core::{
    BlocklistFormat, CoordinatorEndpoint, DeviceId, DeviceName, DnsListId, GroupId, InviteLink,
    OrgDomain, OrgPrefix, PostureCheck, PostureValue, StaticKeypair,
};
use acequia_ipc::dns_history::DnsRuleInfo;
use acequia_ipc::tunnel::{AppMessage, StartOptions};
use acequia_ipc::{
    CoordinatorTarget, DnsStatus, Event, ExitNode, ExitUse, IpcError, LoginState, PeerPath,
    PreferencesUpdate, Reply, Request, Response, SessionState, Status, Topics, TunnelState, codec,
};
use acequia_tunnel::dataplane::LoopbackHub;
use acequia_tunnel::dns::STUB_ADDR;
use acequia_tunnel::logs::LogRing;
use acequia_tunnel::node::{BlocklistConfig, InterfacePlan, NodeConfig, TunnelHost, TunnelNode};
use acequia_tunnel::packet::{IpHeader, Ports, ip};
use acequia_tunnel::posture::{PhoneSecurity, PostureProbe};
use acequia_tunnel::testing::flow::{MemoryHost, PacketFlow};
use acequia_tunnel::testing::packets::{ipv4, ipv6, udp};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use tokio::sync::oneshot;

const PATIENCE: Duration = Duration::from_secs(60);

struct Control {
    admin: Arc<Coordinator<SystemClock>>,
    target: CoordinatorTarget,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Control {
    async fn start(dir: &std::path::Path) -> Self {
        Self::start_with(dir, false).await
    }

    /// A coordinator; with `analytics`, keeping an analytics store it
    /// flushes every 100 ms.
    async fn start_with(dir: &std::path::Path, analytics: bool) -> Self {
        let store = Store::connect("sqlite::memory:", 1).await.unwrap();
        store.migrate().await.unwrap();
        let key_file = OrgKeyFile::from(dir.join("coordinator").join("org.key"));
        let mut admin = Coordinator::init(
            store,
            OrgDomain::try_from("acme.example").unwrap(),
            &key_file,
            SystemClock,
        )
        .await
        .unwrap();
        if analytics {
            let store =
                acequia_coordinator::analytics::AnalyticsStore::connect("sqlite::memory:", 1)
                    .await
                    .unwrap();
            store.migrate().await.unwrap();
            admin = admin.with_analytics(store);
            admin.refresh_analytics_policy().await.unwrap();
        }
        let admin = Arc::new(admin);
        let key = StaticKeypair::generate().unwrap();
        let server = Server::bind(
            Arc::clone(&admin),
            &key,
            ServerConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                session_timeout: Duration::from_secs(60),
                revision_poll: Duration::from_millis(50),
                linger: Duration::from_millis(300),
                analytics_flush: Duration::from_millis(100),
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

/// The in-memory OS tunnel of a phone whose OS tells `security`.
struct SecuredHost {
    memory: MemoryHost,
    security: PhoneSecurity,
}

struct Told(PhoneSecurity);

impl PostureProbe for Told {
    fn value(&self, check: acequia_core::CheckKind) -> Option<acequia_core::PostureValue> {
        self.0.value(check, std::time::SystemTime::now())
    }
}

impl TunnelHost for SecuredHost {
    type Reader = <MemoryHost as TunnelHost>::Reader;
    type Writer = <MemoryHost as TunnelHost>::Writer;

    fn name(&self) -> &'static str {
        self.memory.name()
    }

    fn open(
        &self,
        plan: &InterfacePlan,
    ) -> impl Future<Output = Result<(Self::Reader, Self::Writer), String>> + Send {
        self.memory.open(plan)
    }

    fn send_to_app(&self, event: Vec<u8>) {
        self.memory.send_to_app(event);
    }

    fn posture(&self) -> Arc<dyn PostureProbe> {
        Arc::new(Told(self.security.clone()))
    }
}

impl Phone {
    async fn start(control: &Control, hub: &LoopbackHub, name: &str, link: bool) -> Self {
        Self::start_with(control, hub, name, link, |_| None, PhoneSecurity::default()).await
    }

    /// A phone whose blocklists download as `blocklists` says (given the
    /// phone's directory) and whose OS tells `security`.
    async fn start_with(
        control: &Control,
        hub: &LoopbackHub,
        name: &str,
        link: bool,
        blocklists: impl FnOnce(&std::path::Path) -> Option<BlocklistConfig>,
        security: PhoneSecurity,
    ) -> Self {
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
        let mut config = NodeConfig::mobile(dir.path().join("state"));
        config.blocklists = blocklists(dir.path());
        // Reports are sent as soon as an hour closes.
        config.analytics.send_delay_max = Duration::ZERO;
        let host = SecuredHost {
            memory: MemoryHost(Arc::clone(&flow)),
            security,
        };
        let node = TunnelNode::start(
            config,
            hub.clone(),
            host,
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

    async fn ask(&self, request: Request) -> Response {
        let bytes = codec::encode(&AppMessage::Request(request)).unwrap();
        let answer = self.node.app_message(&bytes).await;
        codec::decode::<Response>(&answer, 1 << 20).unwrap()
    }

    /// `cdn.tracker.example` was blocked once by the list `origin`, and
    /// clearing forgets it.
    async fn check_blocked_names(&self, origin: &str) {
        let history = self.blocked_names(Some("tracker")).await;
        assert!(history.recording);
        assert_eq!(history.total, 1);
        let blocked = &history.names[0];
        assert_eq!(
            (blocked.name.as_str(), blocked.count),
            ("cdn.tracker.example", 1)
        );
        assert_eq!(
            blocked.blocked_by,
            acequia_ipc::dns_history::DnsBlockSource::List {
                origin: origin.to_owned()
            }
        );
        assert_eq!(self.request(Request::ClearDnsHistory).await, Reply::Done);
        assert_eq!(self.blocked_names(None).await.total, 0);
    }

    /// The names the phone's DNS filter blocked, as the app reads them.
    async fn blocked_names(
        &self,
        search: Option<&str>,
    ) -> acequia_ipc::dns_history::DnsHistoryPage {
        let query = acequia_ipc::dns_history::DnsHistoryQuery {
            offset: 0,
            limit: 10,
            search: search.map(str::to_owned),
        };
        match self.request(Request::DnsHistory(query)).await {
            Reply::DnsHistory(page) => *page,
            other => panic!("{other:?}"),
        }
    }

    async fn request(&self, request: Request) -> Reply {
        let bytes = codec::encode(&AppMessage::Request(request)).unwrap();
        let answer = self.node.app_message(&bytes).await;
        codec::decode::<Response>(&answer, 1 << 20)
            .unwrap()
            .unwrap()
    }

    /// The first blocked name the app was told of.
    fn told_blocked(&self, name: &str) -> Option<acequia_ipc::dns_history::BlockedByList> {
        self.flow
            .events()
            .iter()
            .filter_map(|event| codec::decode::<Event>(event, 1 << 20).ok())
            .find_map(|event| match event {
                Event::NameBlocked(blocked) if blocked.name == name => Some(*blocked),
                _ => None,
            })
    }

    /// Asks the coordinator as the phone's owner.
    async fn admin(&self, call: AdminCall) -> AdminReply {
        match self.request(Request::Admin(Box::new(call))).await {
            Reply::Admin(reply) => *reply,
            other => panic!("{other:?}"),
        }
    }

    /// Submits `change`, which has to apply at once.
    async fn submit(&self, change: Change) {
        let AdminReply::WhoAmI(me) = self.admin(AdminCall::WhoAmI).await else {
            panic!("not an account");
        };
        let reply = self
            .admin(AdminCall::Submit {
                change,
                base_version: me.policy_version,
                note: String::new(),
            })
            .await;
        assert!(
            matches!(reply, AdminReply::Submitted(Submitted::Applied { .. })),
            "{reply:?}"
        );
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

    /// Waits until the status satisfies `done`.
    async fn status_until(&self, what: &str, done: impl Fn(&Status) -> bool) -> Status {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            let status = self.status().await;
            if done(&status) {
                return status;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "never {what}: {status:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Waits until the OS was asked for a plan satisfying `done`.
    async fn plan_until(&self, what: &str, done: impl Fn(&InterfacePlan) -> bool) -> InterfacePlan {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            if let Some(plan) = self.flow.plans().pop()
                && done(&plan)
            {
                return plan;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "never {what}: {:?}",
                self.flow.plans().pop()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The node's own IPv4 alias in its last plan.
    fn own_v4(&self) -> Ipv4Addr {
        self.flow
            .plans()
            .pop()
            .and_then(|plan| {
                plan.addresses
                    .iter()
                    .map(istmo_vpn::IpPrefix::network)
                    .find_map(|addr| match addr {
                        IpAddr::V4(v4) => Some(v4),
                        IpAddr::V6(_) => None,
                    })
            })
            .expect("an IPv4 alias in the plan")
    }

    /// Asks the stub inside the tunnel for `name`'s A records.
    async fn resolve_a(&self, name: &str) -> Vec<Ipv4Addr> {
        let client = self.own_v4();
        self.flow.inject(ipv4(
            client,
            STUB_ADDR,
            ip::proto::UDP,
            &udp(53001, 53, &dns_query(name, RecordType::A)),
        ));
        let answer = self
            .flow
            .next_written(PATIENCE, |packet| udp_to(packet, 53001))
            .await
            .expect("the stub answers inside the tunnel");
        let header = IpHeader::parse(&answer).unwrap();
        let message = Message::from_vec(&header.l4(&answer)[8..]).unwrap();
        message
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(a) => Some(a.0),
                _ => None,
            })
            .collect()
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
    // The counters saw it: packets and bytes both ways, the filter's
    // drop at b, a direct path to the peer. Counts only.
    match a.request(Request::Metrics).await {
        Reply::Metrics(Some(metrics)) => {
            assert!(
                metrics.packets_sent >= 1 && metrics.bytes_sent >= 40,
                "{metrics:?}"
            );
            assert!(metrics.packets_received >= 1, "{metrics:?}");
            assert!(metrics.bytes_received >= 40, "{metrics:?}");
            assert_eq!(metrics.paths.direct, 1, "{metrics:?}");
        }
        other => panic!("no metrics: {other:?}"),
    }
    match b.request(Request::Metrics).await {
        Reply::Metrics(Some(metrics)) => {
            assert!(metrics.drops.filtered >= 1, "{metrics:?}");
        }
        other => panic!("no metrics: {other:?}"),
    }
    // The diagnostics report: the node's counts and paths, no name unless
    // the person asks for them, the recent log lines.
    let diagnostics = |include_names| {
        Request::Diagnostics(acequia_ipc::diagnostics::DiagnosticsRequest {
            include_names,
            log_lines: 100,
        })
    };
    match a.request(diagnostics(false)).await {
        Reply::Diagnostics(report) => {
            assert_eq!(report.build.component, "acequia-tunnel");
            assert_eq!(report.peers.total, 1, "{report:?}");
            assert_eq!(report.peers.paths.direct, 1, "{report:?}");
            assert_eq!(report.peers.named, Vec::new());
            assert_eq!(report.state.device, None);
            assert!(report.metrics.is_some());
            let text = report.to_text();
            assert!(
                !text.contains("phone-a") && !text.contains("phone-b"),
                "{text}"
            );
        }
        other => panic!("no report: {other:?}"),
    }
    match a.request(diagnostics(true)).await {
        Reply::Diagnostics(report) => {
            assert_eq!(report.state.device.as_deref(), Some("phone-a"));
            assert_eq!(report.peers.named.len(), 1);
            assert_eq!(report.peers.named[0].name, "phone-b");
        }
        other => panic!("no report: {other:?}"),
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

impl Phone {
    async fn respond(&self, request: Request) -> Response {
        let bytes = codec::encode(&AppMessage::Request(request)).unwrap();
        let answer = self.node.app_message(&bytes).await;
        codec::decode::<Response>(&answer, 1 << 20).unwrap()
    }

    async fn dns(&self) -> DnsStatus {
        match self.request(Request::Dns).await {
            Reply::Dns(dns) => *dns,
            other => panic!("not DNS: {other:?}"),
        }
    }

    async fn dns_until(&self, what: &str, done: impl Fn(&DnsStatus) -> bool) -> DnsStatus {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            let dns = self.dns().await;
            if done(&dns) {
                return dns;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "never {what}: {dns:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// Serves `body` to every HTTP request on loopback; the URL of a list.
async fn serve_list(body: &'static [u8]) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut request = vec![0; 4096];
                let _ = stream.read(&mut request).await;
                let head = format!(
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(body).await;
            });
        }
    });
    format!("http://{addr}/lists/ads.txt?token=s3cret")
}

fn rule(name: &str, who: Target, to: Target, requires: Vec<PostureCheck>) -> RuleSpec {
    RuleSpec {
        name: name.to_owned(),
        description: String::new(),
        effect: Effect::Allow,
        enabled: true,
        who: Selector {
            any_of: vec![who],
            except: Vec::new(),
        },
        reaches: Selector {
            any_of: vec![to],
            except: Vec::new(),
        },
        ports: Vec::new(),
        schedule: None,
        requires,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phones_load_pinned_blocklists_within_their_budget() {
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let hub = LoopbackHub::default();
    let list: &'static [u8] = b"ads.example\ntracker.example\n";
    let url = serve_list(list).await;
    let budget = |max_rules| {
        move |dir: &std::path::Path| {
            Some(BlocklistConfig {
                cache_dir: dir.join("blocklists"),
                max_list_bytes: 1 << 20,
                max_rules: Some(max_rules),
                from_private: true,
            })
        }
    };
    let roomy = Phone::start_with(
        &control,
        &hub,
        "phone-a",
        false,
        budget(16),
        PhoneSecurity::default(),
    )
    .await;
    let tight = Phone::start_with(
        &control,
        &hub,
        "phone-b",
        true,
        budget(1),
        PhoneSecurity::default(),
    )
    .await;
    let group = control
        .admin
        .create_group(GroupName::try_from("phones").unwrap(), BTreeSet::new())
        .await
        .unwrap();
    for phone in [&roomy, &tight] {
        let device = phone.device().await;
        control
            .admin
            .add_device_to_group(device, group.id)
            .await
            .unwrap();
    }
    control
        .admin
        .assign_blocklist(
            group.id,
            &url,
            BlocklistFormat::Domains,
            Some(*blake3::hash(list).as_bytes()),
        )
        .await
        .unwrap();

    // The roomy phone downloads, verifies and applies the list.
    let dns = roomy
        .dns_until("loaded the list", |dns| {
            dns.blocklists.first().is_some_and(|list| list.loaded)
        })
        .await;
    let status = &dns.blocklists[0];
    assert_eq!(status.rules, 2);
    assert_eq!(status.error, None);
    assert!(!status.origin.contains("s3cret") && !status.origin.contains("lists"));
    roomy
        .status_until("up", |status| {
            matches!(status.tunnel, TunnelState::Up { .. })
        })
        .await;
    assert_eq!(
        roomy.resolve_a("ads.example.").await,
        [Ipv4Addr::UNSPECIFIED]
    );
    assert_eq!(
        roomy.resolve_a("cdn.tracker.example.").await,
        [Ipv4Addr::UNSPECIFIED]
    );
    // The app reads what was blocked, by the list's name (its host and file
    // until someone names it), kept on the phone only.
    let host = status.origin.trim_start_matches("http://");
    roomy.check_blocked_names(&format!("{host}: ads.txt")).await;

    // The tight phone leaves out a list over its budget, and says so.
    let dns = tight
        .dns_until("refused the list", |dns| {
            dns.blocklists
                .first()
                .is_some_and(|list| list.error.is_some())
        })
        .await;
    let status = &dns.blocklists[0];
    assert!(!status.loaded);
    assert!(
        status
            .error
            .as_deref()
            .is_some_and(|error| error.contains("budget of 1")),
        "{status:?}"
    );

    roomy.node.stop().await;
    tight.node.stop().await;
    control.stop().await;
}

/// Names the phone's owner, who joined without one, and lets them run the
/// network.
async fn make_network_admin(control: &Control, phone: &Phone) {
    let AdminReply::WhoAmI(me) = phone.admin(AdminCall::WhoAmI).await else {
        panic!("not an account");
    };
    let member = control
        .admin
        .create_user(UserName::try_from("nora").unwrap(), false, None)
        .await
        .unwrap();
    control
        .admin
        .claim_placeholder(me.user, ClaimTarget::User(member.id))
        .await
        .unwrap();
    control
        .admin
        .apply_as_operator(Change::RoleSet {
            user: member.id,
            role: Role::NetworkAdmin,
            member: true,
        })
        .await
        .unwrap();
}

/// Sends a list's content to the coordinator, in parts.
async fn upload(phone: &Phone, content: &[u8]) -> [u8; 32] {
    let blake3 = *blake3::hash(content).as_bytes();
    let parts = content.chunks(usize::try_from(DNS_LIST_PART_SIZE).unwrap());
    assert!(parts.len() > 1);
    for (index, part) in (0_u32..).zip(parts) {
        let reply = phone
            .admin(AdminCall::DnsListUpload {
                blake3,
                size: u32::try_from(content.len()).unwrap(),
                index,
                data: part.to_vec(),
            })
            .await;
        assert_eq!(reply, AdminReply::Done);
    }
    blake3
}

/// The DNS rules in force on `phone`, once `ready` accepts them.
async fn dns_rules_until(
    phone: &Phone,
    what: &str,
    ready: impl Fn(&[DnsRuleInfo]) -> bool,
) -> Vec<DnsRuleInfo> {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        let Reply::DnsRules(rules) = phone.request(Request::DnsRules).await else {
            panic!("not rules");
        };
        if ready(&rules) {
            return rules;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "never {what}: {rules:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Waits until the phone blocks `name`, or stops blocking it.
async fn blocks_until(phone: &Phone, name: &str, blocked: bool) {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while (phone.resolve_a(name).await == [Ipv4Addr::UNSPECIFIED]) != blocked {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{name}: never blocked = {blocked}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The names a rule holds are told of once the rule says so, and not
/// before.
async fn told_of_a_name_only_if_asked(phone: &Phone) {
    let rule = DnsRuleSpec {
        name: "No games".to_owned(),
        effect: Effect::Block,
        enabled: true,
        who: Selector {
            any_of: vec![Target::Device(phone.device().await)],
            except: Vec::new(),
        },
        lists: Vec::new(),
        names: vec!["games.example".to_owned()],
        block_doh: false,
        schedule: None,
        until: None,
    };
    phone.submit(Change::DnsRuleCreate(rule.clone())).await;
    blocks_until(phone, "games.example.", true).await;
    assert!(
        phone.told_blocked("games.example").is_none(),
        "a quiet rule told"
    );

    let AdminReply::DnsRules(rules) = phone.admin(AdminCall::DnsRules).await else {
        panic!("not rules");
    };
    let id = rules
        .iter()
        .find(|view| view.rule.name == rule.name)
        .unwrap()
        .id;
    let save = Change::DnsRuleSave {
        id: Some(id),
        rule,
        tell: true,
    };
    phone.submit(save).await;
    let deadline = tokio::time::Instant::now() + PATIENCE;
    let told = loop {
        // A name told of is not repeated within the hour.
        phone.resolve_a("www.games.example.").await;
        if let Some(told) = phone.told_blocked("www.games.example") {
            break told;
        }
        assert!(tokio::time::Instant::now() < deadline, "never told");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(told.list.name, "No games");

    phone.submit(Change::DnsRuleDelete { id }).await;
    dns_rules_until(phone, "one rule", |rules| rules.len() == 1).await;
}

/// A rule for the phone lets through one name of the list its group
/// blocks, until it ends by the clock, with no word from the coordinator.
async fn allowed_for_a_while(phone: &Phone, list: DnsListId, group: GroupId) {
    let held = dns_rules_until(phone, "one rule", |rules| rules.len() == 1).await;
    assert_eq!(held[0].lists, ["Office"]);
    assert!(!held[0].allows && !held[0].personal);

    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let until = i64::try_from(seconds).unwrap() + 4;
    phone
        .submit(Change::DnsRuleCreate(DnsRuleSpec {
            name: "Campaign".to_owned(),
            effect: Effect::Allow,
            enabled: true,
            who: Selector {
                any_of: vec![Target::Device(phone.device().await)],
                except: Vec::new(),
            },
            lists: Vec::new(),
            names: vec!["social.example".to_owned()],
            block_doh: false,
            schedule: None,
            until: Some(until),
        }))
        .await;
    let told = dns_rules_until(phone, "allowed", |rules| rules.len() == 2).await;
    let own = told.iter().find(|rule| rule.allows).unwrap();
    assert!(own.personal);
    assert_eq!(own.names, ["social.example"]);
    // By this device's clock, within the second both clocks are read in.
    assert!(own.until.unwrap().abs_diff(until) <= 1);

    blocks_until(phone, "social.example.", false).await;
    blocks_until(phone, "site-1.example.", true).await;
    dns_rules_until(phone, "over", |rules| rules.iter().all(|rule| !rule.allows)).await;
    blocks_until(phone, "social.example.", true).await;

    // Closed at this hour, the group's rule blocks nothing.
    let view = |rules: Vec<DnsRuleView>| {
        rules
            .into_iter()
            .find(|view| view.rule.lists == [list])
            .unwrap()
    };
    let AdminReply::DnsRules(rules) = phone.admin(AdminCall::DnsRules).await else {
        panic!("not rules");
    };
    let own = view(rules);
    assert_eq!(own.rule.who.any_of, [Target::Group(group)]);
    let mut rule = own.rule;
    let minute = u16::try_from(seconds / 60 % (24 * 60)).unwrap();
    rule.schedule = Some(ScheduleSpec {
        days: 0b111_1111,
        from: (minute + 120) % (24 * 60),
        to: (minute + 180) % (24 * 60),
        zone: "Etc/UTC".to_owned(),
    });
    phone
        .submit(Change::DnsRuleUpdate { id: own.id, rule })
        .await;
    dns_rules_until(phone, "closed", <[DnsRuleInfo]>::is_empty).await;
    blocks_until(phone, "site-1.example.", false).await;
}

/// An administrator's phone imports a list from a file, which no address
/// serves: the phone takes the coordinator's copy, blocks its names, shows
/// the list by its name and tells the app what it blocked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_imported_list_reaches_the_phones_from_the_coordinator() {
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let hub = LoopbackHub::default();
    let phone = Phone::start_with(
        &control,
        &hub,
        "phone-a",
        false,
        |dir| {
            Some(BlocklistConfig {
                cache_dir: dir.join("blocklists"),
                max_list_bytes: 1 << 20,
                max_rules: Some(1 << 16),
                from_private: false,
            })
        },
        PhoneSecurity::default(),
    )
    .await;
    let device = phone.device().await;
    let group = control
        .admin
        .create_group(GroupName::try_from("phones").unwrap(), BTreeSet::new())
        .await
        .unwrap();
    control
        .admin
        .add_device_to_group(device, group.id)
        .await
        .unwrap();
    make_network_admin(&control, &phone).await;
    let topics = Topics {
        notices: true,
        ..Topics::default()
    };
    phone
        .node
        .app_message(&codec::encode(&AppMessage::Subscribe(topics)).unwrap())
        .await;

    // More than one part, so the phone has to put it together.
    let mut content = "social.example\n".to_owned();
    for n in 0..12_000 {
        writeln!(content, "site-{n}.example").unwrap();
    }
    let content = content.into_bytes();
    let blake3 = upload(&phone, &content).await;
    phone
        .submit(Change::DnsListCreate(DnsListSpec {
            name: "Office".to_owned(),
            reason: "Not at work".to_owned(),
            source: DnsListSource::File {
                blake3,
                name: "office.txt".to_owned(),
            },
            format: BlocklistFormat::Domains,
            notify: true,
            requests: true,
        }))
        .await;
    let AdminReply::DnsLists(lists) = phone.admin(AdminCall::DnsLists).await else {
        panic!("not lists");
    };
    phone
        .submit(Change::DnsGroupLists {
            group: group.id,
            filter: DnsGroupFilter {
                lists: vec![lists[0].id],
                block_doh: false,
            },
        })
        .await;

    let dns = phone
        .dns_until("loaded the list", |dns| {
            dns.blocklists.first().is_some_and(|list| list.loaded)
        })
        .await;
    assert_eq!(dns.blocklists[0].rules, 12_001);
    phone
        .status_until("up", |status| {
            matches!(status.tunnel, TunnelState::Up { .. })
        })
        .await;
    assert_eq!(
        phone.resolve_a("www.social.example.").await,
        [Ipv4Addr::UNSPECIFIED]
    );
    let page = phone.blocked_names(None).await;
    assert_eq!(
        page.names[0].blocked_by,
        acequia_ipc::dns_history::DnsBlockSource::List {
            origin: "Office".to_owned()
        }
    );
    let told = phone
        .told_blocked("www.social.example")
        .expect("the app is told");
    assert_eq!(told.list.reason, "Not at work");

    told_of_a_name_only_if_asked(&phone).await;
    allowed_for_a_while(&phone, lists[0].id, group.id).await;

    phone.node.stop().await;
    control.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phones_report_the_posture_their_os_tells() {
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let hub = LoopbackHub::default();
    let told = PhoneSecurity {
        secure_lock: Some(true),
        storage_encrypted: Some(false),
        security_patch: Some("2001-01-01".to_owned()),
    };
    let a = Phone::start_with(&control, &hub, "phone-a", false, |_| None, told).await;
    let b = Phone::start(&control, &hub, "phone-b", true).await;
    let (a_id, b_id) = (a.device().await, b.device().await);
    control
        .admin
        .apply_as_operator(Change::RuleCreate(rule(
            "locked phones",
            Target::Device(a_id),
            Target::Device(b_id),
            vec![
                PostureCheck::ScreenLock,
                PostureCheck::DiskEncrypted,
                PostureCheck::OsCurrent,
                PostureCheck::Firewall,
            ],
        )))
        .await
        .unwrap();

    let deadline = tokio::time::Instant::now() + PATIENCE;
    let report = loop {
        let Reply::Posture(posture) = a.request(Request::Posture).await else {
            panic!("not posture");
        };
        if posture.required.checks.len() == 4
            && let Some(report) = posture.reported.clone()
        {
            break report;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "never reported: {posture:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    // What the OS told, and nothing for the firewall a phone has no check
    // for (unmet on the coordinator, never guessed).
    assert_eq!(
        report.values,
        vec![
            PostureValue::OsCurrent(false),
            PostureValue::DiskEncrypted(false),
            PostureValue::ScreenLock(true),
        ]
    );

    a.node.stop().await;
    b.node.stop().await;
    control.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(clippy::too_many_lines, reason = "one scenario, step by step")]
async fn a_phone_sends_internet_traffic_through_its_exit_node() {
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let hub = LoopbackHub::default();
    let a = Phone::start(&control, &hub, "phone-a", false).await;
    let x = Phone::start(&control, &hub, "exit-fra", true).await;
    let (a_id, x_id) = (a.device().await, x.device().await);

    // The exit node advertises itself, the operator approves it and lets
    // a use it.
    x.status_until("connected", |status| {
        status.session == SessionState::Connected
    })
    .await;
    match x
        .request(Request::Admin(Box::new(AdminCall::ExitAdvertise {
            region: "fra".to_owned(),
        })))
        .await
    {
        Reply::Admin(_) => {}
        other => panic!("not advertised: {other:?}"),
    }
    control
        .admin
        .apply_as_operator(Change::ExitNodeApprove {
            device: x_id,
            approve: true,
        })
        .await
        .unwrap();
    control
        .admin
        .apply_as_operator(Change::RuleCreate(rule(
            "a out through fra",
            Target::Device(a_id),
            Target::Internet { exit: x_id },
            Vec::new(),
        )))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        match a.request(Request::ExitNodes).await {
            Reply::ExitNodes(exits) if exits.iter().any(|exit| exit.id == x_id) => break,
            Reply::ExitNodes(_) => {}
            other => panic!("not exit nodes: {other:?}"),
        }
        assert!(tokio::time::Instant::now() < deadline, "x never listed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    a.status_until("up", |status| {
        matches!(status.tunnel, TunnelState::Up { .. })
    })
    .await;
    let direct = a.flow.plans().pop().unwrap();

    // A device that is no exit node is refused.
    assert!(matches!(
        a.respond(Request::SetPreferences(PreferencesUpdate {
            accept_dns: None,
            exit_node: Some(ExitNode::Device(a_id)),
        }))
        .await,
        Err(IpcError::Invalid(_))
    ));

    // Selecting x: default routes and every name to the stub, which asks
    // x's resolver; internet traffic goes to x.
    assert_eq!(
        a.request(Request::SetPreferences(PreferencesUpdate {
            accept_dns: None,
            exit_node: Some(ExitNode::Device(x_id)),
        }))
        .await,
        Reply::Done
    );
    let has_default = |plan: &InterfacePlan| {
        let routes: BTreeSet<String> = plan.routes.iter().map(ToString::to_string).collect();
        routes.contains("0.0.0.0/0") && routes.contains("::/0")
    };
    let full = a.plan_until("full tunnel", has_default).await;
    assert!(full.dns_domains.is_empty(), "{full:?}");
    assert_eq!(full.dns_server, IpAddr::V4(STUB_ADDR));
    assert_eq!(full.addresses, direct.addresses);
    assert!(!has_default(&direct) && !direct.dns_domains.is_empty());
    let status = a
        .status_until("using x", |status| {
            status.exit.using == ExitUse::Active { exit: x_id }
        })
        .await;
    assert_eq!(status.preferences.exit_node, Some(x_id));
    assert_eq!(
        a.dns().await.upstreams,
        [SocketAddr::new(
            IpAddr::V6(OrgPrefix::device_address(x_id)),
            53
        )]
    );
    let x_before = x.status().await.traffic;
    let a_before = a.status().await.traffic;
    let internet = Ipv4Addr::new(198, 51, 100, 7);
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        a.flow.inject(ipv4(
            a.own_v4(),
            internet,
            ip::proto::UDP,
            &udp(40000, 443, b"to the internet"),
        ));
        tokio::time::sleep(Duration::from_millis(50)).await;
        let x_now = x.status().await.traffic;
        if x_now != x_before {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "x never got a's internet traffic: {x_now:?}"
        );
    }
    let a_now = a.status().await.traffic;
    assert!(a_now.sent > a_before.sent, "{a_now:?}");
    assert_eq!(a_now.unroutable, a_before.unroutable, "{a_now:?}");

    // x stops being an exit node: without the kill switch a's traffic
    // goes directly.
    control
        .admin
        .apply_as_operator(Change::ExitNodeApprove {
            device: x_id,
            approve: false,
        })
        .await
        .unwrap();
    a.status_until("x gone", |status| {
        status.exit.using
            == ExitUse::Unavailable {
                exit: x_id,
                blocked: false,
            }
    })
    .await;
    a.plan_until("direct again", |plan| !has_default(plan))
        .await;

    // Off: the preference is cleared.
    assert_eq!(
        a.request(Request::SetPreferences(PreferencesUpdate {
            accept_dns: None,
            exit_node: Some(ExitNode::None),
        }))
        .await,
        Reply::Done
    );
    let status = a.status().await;
    assert_eq!(status.exit.using, ExitUse::Direct);
    assert_eq!(status.preferences.exit_node, None);

    a.node.stop().await;
    x.node.stop().await;
    control.stop().await;
}

/// Sets the organization's connection lock as the server's operator.
async fn lock_connection(control: &Control, enabled: bool) {
    let acequia_core::control::admin::AdminReply::Settings(mut settings) = control
        .admin
        .operator_view(AdminCall::Settings)
        .await
        .unwrap()
    else {
        panic!("settings expected");
    };
    settings.connection_lock.enabled = enabled;
    control
        .admin
        .operator_view(AdminCall::SettingsSet { settings })
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_locked_phone_refuses_to_turn_off() {
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let hub = LoopbackHub::default();
    let phone = Phone::start(&control, &hub, "phone-a", false).await;
    phone.device().await;
    let mut tracker = acequia_tunnel::ongoing::OngoingTracker::default();
    let notice = |status: &Status, tracker: &mut acequia_tunnel::ongoing::OngoingTracker| {
        tracker
            .update(
                status,
                &acequia_ipc::Networks::default(),
                &[],
                acequia_core::control::Reauthentication::default(),
                acequia_core::control::Suspension::default(),
                std::time::Instant::now(),
            )
            .unwrap()
    };
    let status = phone
        .status_until("connected", |s| s.session == SessionState::Connected)
        .await;
    assert!(!notice(&status, &mut tracker).locked);

    lock_connection(&control, true).await;
    let status = phone.status_until("locked", |s| s.locked).await;
    // The notification offers no "Desconectar" and nobody turns it off:
    // not the app, not the OS's stop of the notification.
    assert!(notice(&status, &mut tracker).locked);
    assert_eq!(
        phone.ask(Request::Down).await,
        Err(IpcError::Locked(acequia_ipc::LockedAction::Disconnect))
    );
    assert_eq!(
        phone.ask(Request::Logout).await,
        Err(IpcError::Locked(acequia_ipc::LockedAction::Logout))
    );
    assert_eq!(
        phone.node.set_up(false).await,
        Err(IpcError::Locked(acequia_ipc::LockedAction::Disconnect))
    );
    assert!(phone.status().await.want_up);

    // Released, the person turns it off again.
    lock_connection(&control, false).await;
    phone.status_until("unlocked", |s| !s.locked).await;
    assert_eq!(phone.node.set_up(false).await, Ok(()));
    assert!(!phone.status().await.want_up);

    phone.node.stop().await;
    control.stop().await;
}

/// Sets for whom the DNS filter stays on, as the server's operator.
async fn lock_filter(control: &Control, device: DeviceId, enabled: bool) {
    use acequia_core::control::admin::{DnsFilterLockSpec, Selector, Target};

    let lock = DnsFilterLockSpec {
        enabled,
        who: Selector {
            any_of: vec![Target::Device(device)],
            except: Vec::new(),
        },
    };
    control
        .admin
        .operator_view(AdminCall::DnsFilterLockSet { lock })
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_locked_filter_turns_on_and_stays_on() {
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let hub = LoopbackHub::default();
    let phone = Phone::start(&control, &hub, "phone-a", false).await;
    let device = phone.device().await;
    phone
        .status_until("connected", |s| s.session == SessionState::Connected)
        .await;
    let turn = |on| {
        Request::SetPreferences(PreferencesUpdate {
            accept_dns: Some(on),
            exit_node: None,
        })
    };
    assert_eq!(phone.ask(turn(false)).await, Ok(Reply::Done));
    assert!(!phone.status().await.preferences.accept_dns);

    // It reaches the phone while it is connected, and turns the filter on.
    lock_filter(&control, device, true).await;
    phone
        .status_until("filter on", |s| s.preferences.accept_dns)
        .await;
    assert_eq!(
        phone.ask(turn(false)).await,
        Err(IpcError::Locked(acequia_ipc::LockedAction::SystemDns))
    );
    // Only the filter is kept on.
    assert_eq!(phone.node.set_up(false).await, Ok(()));
    assert_eq!(phone.node.set_up(true).await, Ok(()));
    phone
        .status_until("connected again", |s| s.session == SessionState::Connected)
        .await;

    lock_filter(&control, device, false).await;
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while phone.ask(turn(false)).await != Ok(Reply::Done) {
        assert!(std::time::Instant::now() < deadline, "never released");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    phone.node.stop().await;
    control.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario read top to bottom"
)]
async fn phones_report_blocked_lookups_to_their_organization() {
    use acequia_core::control::admin::AnalyticsSettingsSpec;
    use acequia_core::control::analytics::DnsLevel;

    let dir = tempfile::tempdir().unwrap();
    let control = Control::start_with(dir.path(), true).await;
    control
        .admin
        .apply_as_operator(Change::AnalyticsSettings(AnalyticsSettingsSpec {
            dns: DnsLevel::CountsAndDomains,
            per_device: false,
            retention_days: 90,
            k: 3,
            purpose: "Ver qué bloquea el filtro".to_owned(),
        }))
        .await
        .unwrap();
    // Already in force: the test cannot wait for the next hour (or a day
    // for names).
    control.admin.analytics_settings_from(0).await.unwrap();
    let hub = LoopbackHub::default();
    let list: &'static [u8] = b"ads.example\n";
    let url = serve_list(list).await;
    let lists = |dir: &std::path::Path| {
        Some(BlocklistConfig {
            cache_dir: dir.join("blocklists"),
            max_list_bytes: 1 << 20,
            max_rules: Some(16),
            from_private: true,
        })
    };
    let phone = Phone::start_with(
        &control,
        &hub,
        "phone-a",
        false,
        lists,
        PhoneSecurity::default(),
    )
    .await;
    let group = control
        .admin
        .create_group(GroupName::try_from("phones").unwrap(), BTreeSet::new())
        .await
        .unwrap();
    control
        .admin
        .add_device_to_group(phone.device().await, group.id)
        .await
        .unwrap();
    control
        .admin
        .assign_blocklist(
            group.id,
            &url,
            BlocklistFormat::Domains,
            Some(*blake3::hash(list).as_bytes()),
        )
        .await
        .unwrap();
    phone
        .dns_until("loaded the list", |dns| {
            dns.blocklists.first().is_some_and(|list| list.loaded)
        })
        .await;
    phone
        .status_until("up", |status| {
            matches!(status.tunnel, TunnelState::Up { .. })
        })
        .await;
    // The phone heard what its organization collects.
    let preview = wait_for("the analytics policy", async || {
        match phone.ask(Request::AnalyticsPreview).await {
            Ok(Reply::AnalyticsPreview(preview)) if preview.policy.is_some() => Some(preview),
            _ => None,
        }
    })
    .await;
    assert_eq!(
        preview.policy.as_ref().unwrap().purpose,
        "Ver qué bloquea el filtro"
    );

    assert_eq!(
        phone.resolve_a("ads.example.").await,
        [Ipv4Addr::UNSPECIFIED]
    );
    // What will be sent: the blocked lookup by its list, and the name.
    let preview = match phone.ask(Request::AnalyticsPreview).await {
        Ok(Reply::AnalyticsPreview(preview)) => preview,
        other => panic!("{other:?}"),
    };
    let open = preview.open.unwrap();
    assert_eq!(open.dns().unwrap().lists[0].blocked, 1);
    assert_eq!(open.dns_domains().unwrap().domains[0].name, "ads.example");

    phone.node.close_analytics_hour();
    let store = control.admin.analytics_store().unwrap();
    wait_for("the hour stored", async || {
        (store
            .org_total("analytics_dns_hourly", "blocked")
            .await
            .unwrap()
            >= 1)
            .then_some(())
    })
    .await;
    // Only the blocked name, never another name the phone asked.
    let names = store
        .texts("analytics_dns_domain_daily", "domain")
        .await
        .unwrap();
    assert_ne!(names, Vec::<String>::new());
    assert!(names.iter().all(|name| name == "ads.example"), "{names:?}");
    // Acknowledged: the phone holds nothing more to send.
    wait_for("the ack", async || {
        match phone.ask(Request::AnalyticsPreview).await {
            Ok(Reply::AnalyticsPreview(preview)) if preview.buffered.is_empty() => Some(()),
            _ => None,
        }
    })
    .await;
    phone.node.stop().await;
    control.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_coordinator_without_analytics_gets_no_reports() {
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let hub = LoopbackHub::default();
    let phone = Phone::start(&control, &hub, "phone-a", false).await;
    phone
        .status_until("up", |status| {
            matches!(status.tunnel, TunnelState::Up { .. })
        })
        .await;
    phone.node.close_analytics_hour();
    match phone.ask(Request::AnalyticsPreview).await {
        Ok(Reply::AnalyticsPreview(preview)) => {
            assert!(preview.policy.is_none());
            assert!(preview.open.is_none() && preview.buffered.is_empty());
        }
        other => panic!("{other:?}"),
    }
    phone.node.stop().await;
    control.stop().await;
}

/// Polls `check` until it gives a value, at most [`PATIENCE`].
async fn wait_for<T>(what: &str, check: impl AsyncFn() -> Option<T>) -> T {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        if let Some(value) = check().await {
            return value;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario read top to bottom"
)]
async fn admissions_count_for_the_rule_the_coordinator_tagged() {
    use acequia_core::control::admin::{AnalyticsDomainsSpec, AnalyticsSettingsSpec};
    use acequia_core::control::analytics::{DnsLevel, TrafficLevel};
    use acequia_core::{LocalId, RuleId};

    let dir = tempfile::tempdir().unwrap();
    let control = Control::start_with(dir.path(), true).await;
    control
        .admin
        .apply_as_operator(Change::AnalyticsSettings(AnalyticsSettingsSpec {
            dns: DnsLevel::Counts,
            per_device: false,
            retention_days: 90,
            k: 3,
            purpose: "Ver qué reglas se usan".to_owned(),
        }))
        .await
        .unwrap();
    control
        .admin
        .apply_as_operator(Change::AnalyticsDomains(AnalyticsDomainsSpec {
            connectivity: true,
            traffic: TrafficLevel::Counts,
            policy: true,
        }))
        .await
        .unwrap();
    control.admin.analytics_settings_from(0).await.unwrap();
    let hub = LoopbackHub::default();
    let a = Phone::start(&control, &hub, "phone-a", false).await;
    let b = Phone::start(&control, &hub, "phone-b", true).await;
    let (a_id, b_id) = (a.device().await, b.device().await);
    let rule = RuleId::new(control.admin.org_id(), LocalId::from([7; 16]));
    // a may send UDP to b's port 9999, by a rule b only learns of as an
    // on-demand pair when a connects.
    control
        .admin
        .set_policy(&format!(
            "@rule(\"{rule}\")\n@protocol(\"udp\")\n@ports(\"9999\")\n\
             permit (principal == Acequia::Device::\"{a_id}\", \
             action == Acequia::Action::\"connect\", resource == Acequia::Device::\"{b_id}\");\n"
        ))
        .await
        .unwrap();
    a.wait_peers(1).await;
    let (a_v6, b_v6) = (
        OrgPrefix::device_address(a_id),
        OrgPrefix::device_address(b_id),
    );
    // Datagrams until b's open hour counts them for the rule: the engine
    // counts once the collector's tick turned counting on, and the rule is
    // named once its tag arrived with the pair.
    let port = std::cell::Cell::new(40_000_u16);
    wait_for("an admission counted for the rule", async || {
        port.set(port.get() + 1);
        deliver(
            &a.flow,
            &ipv6(
                a_v6,
                b_v6,
                ip::proto::UDP,
                &udp(port.get(), 9999, b"hello b"),
            ),
            &b.flow,
            9999,
        )
        .await?;
        match b.ask(Request::AnalyticsPreview).await {
            Ok(Reply::AnalyticsPreview(preview)) => preview
                .open
                .as_ref()
                .and_then(|open| open.policy().cloned())
                .filter(|policy| policy.hits.iter().any(|hit| hit.rule == rule)),
            _ => None,
        }
    })
    .await;
    // The served port and the volume are b's too; nothing names a.
    let preview = match b.ask(Request::AnalyticsPreview).await {
        Ok(Reply::AnalyticsPreview(preview)) => preview,
        other => panic!("{other:?}"),
    };
    let open = preview.open.unwrap();
    assert!(
        open.served_ports()
            .is_some_and(|ports| ports.ports.iter().any(|port| port.flows > 0)),
        "{open:?}"
    );
    assert!(open.traffic().is_some_and(|t| t.admitted_rule > 0));
    b.node.close_analytics_hour();
    let store = control.admin.analytics_store().unwrap();
    let rule_key = rule
        .local()
        .as_bytes()
        .iter()
        .fold(String::new(), |mut out, byte| {
            use std::fmt::Write as _;
            let _ = write!(out, "{byte:02x}");
            out
        });
    wait_for("the hit stored", async || {
        store
            .texts("analytics_metric_hourly", "k1")
            .await
            .unwrap()
            .contains(&rule_key)
            .then_some(())
    })
    .await;
    a.node.stop().await;
    b.node.stop().await;
    control.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn phones_report_what_they_are_and_their_starts() {
    use acequia_core::control::admin::{AnalyticsMoreDomainsSpec, AnalyticsSettingsSpec};
    use acequia_core::control::analytics::{
        COMPONENT_TUNNEL, DnsLevel, FORM_PHONE, PRODUCT_MOBILE,
    };

    let dir = tempfile::tempdir().unwrap();
    let control = Control::start_with(dir.path(), true).await;
    control
        .admin
        .apply_as_operator(Change::AnalyticsSettings(AnalyticsSettingsSpec {
            dns: DnsLevel::Off,
            per_device: false,
            retention_days: 90,
            k: 3,
            purpose: "Saber qué versiones hay".to_owned(),
        }))
        .await
        .unwrap();
    control
        .admin
        .apply_as_operator(Change::AnalyticsMoreDomains(AnalyticsMoreDomainsSpec {
            exit: false,
            inventory: true,
        }))
        .await
        .unwrap();
    control.admin.analytics_settings_from(0).await.unwrap();
    let hub = LoopbackHub::default();
    let phone = Phone::start(&control, &hub, "phone-a", false).await;
    let open = wait_for("the inventory in the open hour", async || {
        match phone.ask(Request::AnalyticsPreview).await {
            Ok(Reply::AnalyticsPreview(preview)) => preview
                .open
                .filter(|open| open.inventory().is_some() && open.stability().is_some()),
            _ => None,
        }
    })
    .await;
    let facts = open.inventory().unwrap();
    assert_eq!((facts.form, facts.product), (FORM_PHONE, PRODUCT_MOBILE));
    assert_eq!(facts.client_version, env!("CARGO_PKG_VERSION"));
    let stability = open.stability().unwrap();
    assert_eq!(stability.starts, 1);
    assert_eq!(stability.crashes[0].component, COMPONENT_TUNNEL);
    // Only the inventory domain is on: nothing of the others.
    assert!(open.connectivity().is_none() && open.exit_use().is_none());
    phone.node.close_analytics_hour();
    let store = control.admin.analytics_store().unwrap();
    wait_for("the facts stored", async || {
        store
            .texts("analytics_metric_hourly", "k1")
            .await
            .unwrap()
            .iter()
            .any(|key| key == "form/phone")
            .then_some(())
    })
    .await;
    phone.node.stop().await;
    control.stop().await;
}
