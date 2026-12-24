//! A phone keeping two networks (design/networks.md): two organizations,
//! each with its coordinator in this process and a peer phone, over the
//! loopback data plane. The phone joins one with an invite, adds the
//! other aside without leaving the first, switches back and forth (the OS
//! gets the target's interface plan, traffic reaches only the active
//! network's peer, the dormant network's names are not forwarded), adds a
//! third that waits for approval, and removes a network asking its
//! coordinator to revoke the device.

#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use acequia_coordinator::keys::OrgKeyFile;
use acequia_coordinator::model::{Clock, InviteApproval, SystemClock, Timestamp};
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::store::Store;
use acequia_coordinator::{Coordinator, Enrollment, NewInvite, NewInviteTarget};
use acequia_core::control::admin::{ReauthenticationSpec, WithoutProvider};
use acequia_core::control::{EnrollVia, EnrollmentMode, Reauthentication};
use acequia_core::{
    CoordinatorEndpoint, DeviceId, DeviceName, InviteLink, OpenLink, OrgDomain, OrgId, OrgName,
    OrgPrefix, StaticKeypair,
};
use acequia_ipc::tunnel::{AppMessage, StartOptions};
use acequia_ipc::{
    CoordinatorTarget, EnrollRequest, EnrollTarget, IpcError, Join, LoginState, NetworkError,
    NetworkLabel, NetworkState, Networks, Reply, Request, Response, SessionState, Status,
    TunnelState, codec,
};
use acequia_tunnel::dataplane::LoopbackHub;
use acequia_tunnel::dns::STUB_ADDR;
use acequia_tunnel::logs::LogRing;
use acequia_tunnel::node::{NodeConfig, TunnelNode};
use acequia_tunnel::packet::{IpHeader, Ports, ip};
use acequia_tunnel::testing::flow::{MemoryHost, PacketFlow};
use acequia_tunnel::testing::packets::{ipv4, ipv6, udp};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use tokio::sync::oneshot;

const PATIENCE: Duration = Duration::from_secs(20);

/// The system's clock, moved ahead by a test.
#[derive(Clone, Debug, Default)]
struct TestClock(Arc<AtomicI64>);

impl TestClock {
    fn advance_days(&self, days: i64) {
        self.0.fetch_add(days * 86_400 + 60, Ordering::Relaxed);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp(SystemClock.now().0 + self.0.load(Ordering::Relaxed))
    }
}

struct Control {
    clock: TestClock,
    admin: Arc<Coordinator<TestClock>>,
    target: CoordinatorTarget,
    /// The transport key every replica of the organization holds.
    key: StaticKeypair,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Control {
    async fn start(dir: &std::path::Path, domain: &str) -> Self {
        Self::start_with(dir, domain, Enrollment::default()).await
    }

    /// An organization letting devices join as `enrollment` says.
    async fn start_with(dir: &std::path::Path, domain: &str, enrollment: Enrollment) -> Self {
        let clock = TestClock::default();
        // A file: a database in memory lasts as long as its only connection,
        // which a replica stopped in the middle of a query closes.
        std::fs::create_dir_all(dir.join(domain)).unwrap();
        let file = dir.join(domain).join("coordinator.db");
        let store = Store::connect(&format!("sqlite://{}?mode=rwc", file.display()), 4)
            .await
            .unwrap();
        store.migrate().await.unwrap();
        let key_file = OrgKeyFile::from(dir.join(domain).join("org.key"));
        let admin = Arc::new(
            Coordinator::init(
                store,
                OrgDomain::try_from(domain).unwrap(),
                &key_file,
                clock.clone(),
            )
            .await
            .unwrap()
            .with_enrollment(enrollment),
        );
        // Everyone in the organization reaches everyone.
        admin
            .set_policy("permit (principal, action, resource);\n")
            .await
            .unwrap();
        Self::serve(admin, StaticKeypair::generate().unwrap(), clock).await
    }

    /// Another replica of the same organization: another control server
    /// over the same coordinator, holding the same key.
    async fn replica(&self) -> Self {
        Self::serve(
            Arc::clone(&self.admin),
            self.key.clone(),
            self.clock.clone(),
        )
        .await
    }

    async fn serve(
        admin: Arc<Coordinator<TestClock>>,
        key: StaticKeypair,
        clock: TestClock,
    ) -> Self {
        let server = Server::bind(
            Arc::clone(&admin),
            &key,
            ServerConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                session_timeout: Duration::from_secs(60),
                revision_poll: Duration::from_millis(50),
                sweep_interval: Duration::from_millis(100),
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
            clock,
            admin,
            target,
            key,
            stop,
            task,
        }
    }

    fn org(&self) -> OrgId {
        self.admin.org_key().org_id()
    }

    async fn link(&self, name: &str, approval: InviteApproval) -> InviteLink {
        self.link_via(name, approval, &[self]).await
    }

    /// A link naming the coordinators of `replicas`, in order.
    async fn link_via(
        &self,
        name: &str,
        approval: InviteApproval,
        replicas: &[&Self],
    ) -> InviteLink {
        let code = self
            .admin
            .create_invite(NewInvite {
                target: NewInviteTarget::RandomPlaceholder,
                max_uses: Some(1),
                ttl: Duration::from_secs(3600),
                groups: Vec::new(),
                approval,
            })
            .await
            .unwrap()
            .1;
        InviteLink::new(
            code,
            Some(OrgName::try_from(name).unwrap()),
            self.admin.domain().clone(),
            self.admin.org_key(),
            replicas
                .iter()
                .map(|replica| CoordinatorEndpoint::try_from(replica.target.address).unwrap())
                .collect(),
            self.target.key,
        )
        .unwrap()
    }

    /// An open join link naming the coordinators of `replicas`, in order.
    fn open_link_via(&self, replicas: &[&Self]) -> OpenLink {
        OpenLink::new(
            Some(OrgName::try_from("Acme").unwrap()),
            self.admin.domain().clone(),
            self.admin.org_key(),
            replicas
                .iter()
                .map(|replica| CoordinatorEndpoint::try_from(replica.target.address).unwrap())
                .collect(),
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
    dir: tempfile::TempDir,
}

impl Phone {
    fn start(hub: &LoopbackHub, join: Join) -> Self {
        Self::start_in(hub, tempfile::tempdir().unwrap(), Some(join))
    }

    /// Starts in `dir`, joining with `join` or resuming what `dir` holds.
    fn start_in(hub: &LoopbackHub, dir: tempfile::TempDir, join: Option<Join>) -> Self {
        let flow = Arc::new(PacketFlow::default());
        let node = TunnelNode::start(
            NodeConfig::mobile(dir.path().join("state")),
            hub.clone(),
            MemoryHost(Arc::clone(&flow)),
            StartOptions { login: None, join },
            Arc::new(LogRing::default()),
        )
        .unwrap();
        Self { node, flow, dir }
    }

    /// Stops the node and hands back its state directory.
    async fn halt(self) -> tempfile::TempDir {
        self.node.stop().await;
        self.dir
    }

    async fn answer(&self, request: Request) -> Response {
        let bytes = codec::encode(&AppMessage::Request(request)).unwrap();
        let answer = self.node.app_message(&bytes).await;
        codec::decode::<Response>(&answer, 1 << 20).unwrap()
    }

    async fn request(&self, request: Request) -> Reply {
        self.answer(request).await.unwrap()
    }

    async fn status(&self) -> Status {
        match self.request(Request::Status).await {
            Reply::Status(status) => *status,
            other => panic!("not a status: {other:?}"),
        }
    }

    async fn networks(&self) -> Networks {
        match self.request(Request::Networks).await {
            Reply::Networks(networks) => *networks,
            other => panic!("not networks: {other:?}"),
        }
    }

    /// Waits until `done` holds for the status.
    async fn until(&self, what: &str, done: impl Fn(&Status) -> bool) -> Status {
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

    /// Waits until the saved networks satisfy `done`.
    async fn until_networks(&self, what: &str, done: impl Fn(&Networks) -> bool) -> Networks {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            let networks = self.networks().await;
            if done(&networks) {
                return networks;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "never {what}: {networks:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// The device in the active network once its tunnel is up with
    /// `peers` peers.
    async fn up_with(&self, org: OrgId, peers: u32) -> DeviceId {
        let status = self
            .until("up in the network", |status| {
                status.network == Some(org)
                    && status.switch.is_none()
                    && status.session == SessionState::Connected
                    && status.netmap.is_some_and(|netmap| netmap.peers == peers)
                    && matches!(status.tunnel, TunnelState::Up { .. })
            })
            .await;
        match status.login {
            LoginState::LoggedIn(me) => me.id,
            other => panic!("not logged in: {other:?}"),
        }
    }
}

fn udp_to(packet: &[u8], port: u16) -> bool {
    IpHeader::parse(packet).is_ok_and(|header| {
        header.protocol == ip::proto::UDP
            && matches!(header.ports(packet), Ports::Ports { dst, .. } if dst == port)
    })
}

async fn deliver(from: &PacketFlow, packet: &[u8], to: &PacketFlow, port: u16) -> bool {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while tokio::time::Instant::now() < deadline {
        from.inject(packet.to_vec());
        if to
            .next_written(Duration::from_millis(200), |packet| udp_to(packet, port))
            .await
            .is_some()
        {
            return true;
        }
    }
    false
}

fn join(link: InviteLink, name: &str, activate: bool) -> Join {
    Join {
        link,
        name: Some(DeviceName::try_from(name).unwrap()),
        activate,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreachable_target_shows_and_the_switch_can_be_cancelled() {
    let dir = tempfile::tempdir().unwrap();
    let work = Control::start(dir.path(), "work.example").await;
    let home = Control::start(dir.path(), "home.example").await;
    let hub = LoopbackHub::default();
    let phone = Phone::start(
        &hub,
        join(
            work.link("Trabajo", InviteApproval::None).await,
            "phone",
            true,
        ),
    );
    let at_work = phone.up_with(work.org(), 0).await;
    phone
        .request(Request::Join(Box::new(join(
            home.link("Casa", InviteApproval::None).await,
            "phone",
            false,
        ))))
        .await;
    phone
        .until_networks("saved home", |networks| networks.networks.len() == 2)
        .await;
    let home_org = home.org();
    home.stop().await;

    assert_eq!(
        phone
            .request(Request::SwitchNetwork {
                id: home_org,
                confirmed: false,
            })
            .await,
        Reply::Switching
    );
    let deadline = tokio::time::Instant::now()
        + Duration::from_secs(acequia_ipc::UNREACHABLE_AFTER_SECS)
        + PATIENCE;
    let status = loop {
        let status = phone.status().await;
        if let Some(progress) = status.switch
            && matches!(progress.step, acequia_ipc::SwitchStep::Unreachable { .. })
        {
            break status;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "never unreachable: {status:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let progress = status.switch.unwrap();
    assert_eq!(progress.from, Some(work.org()));
    assert_eq!(progress.to, home_org);
    assert_eq!(status.network, Some(home_org), "never switched back alone");

    assert_eq!(phone.request(Request::CancelSwitch).await, Reply::Done);
    assert_eq!(phone.up_with(work.org(), 0).await, at_work);
    assert!(matches!(
        phone.answer(Request::CancelSwitch).await,
        Err(IpcError::Invalid(_))
    ));

    phone.node.stop().await;
    work.stop().await;
}

fn dns_query(name: &str) -> Vec<u8> {
    let mut message = Message::new(9, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(name).unwrap(),
        RecordType::AAAA,
    ));
    message.to_vec().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(clippy::too_many_lines, reason = "one scenario, step by step")]
async fn a_phone_keeps_two_networks_and_switches_between_them() {
    let dir = tempfile::tempdir().unwrap();
    let work = Control::start(dir.path(), "work.example").await;
    let home = Control::start(dir.path(), "home.example").await;
    let hub = LoopbackHub::default();
    let colleague = Phone::start(
        &hub,
        join(
            work.link("Trabajo", InviteApproval::None).await,
            "colleague",
            true,
        ),
    );
    let family = Phone::start(
        &hub,
        join(
            home.link("Casa", InviteApproval::None).await,
            "family",
            true,
        ),
    );
    let phone = Phone::start(
        &hub,
        join(
            work.link("Trabajo", InviteApproval::None).await,
            "phone",
            true,
        ),
    );

    let colleague_id = colleague.up_with(work.org(), 1).await;
    let family_id = family.up_with(home.org(), 0).await;
    let at_work = phone.up_with(work.org(), 1).await;

    // The first network is saved and active, labelled from the link.
    let networks = phone.networks().await;
    assert_eq!(networks.active, Some(work.org()));
    assert_eq!(networks.networks.len(), 1);
    assert_eq!(networks.networks[0].label.as_str(), "Trabajo");
    assert_eq!(networks.networks[0].state, NetworkState::Active);

    // Adding the second without switching: the device stays at work.
    let added = phone
        .request(Request::Join(Box::new(join(
            home.link("Casa", InviteApproval::None).await,
            "phone",
            false,
        ))))
        .await;
    assert_eq!(added, Reply::Done);
    let networks = phone
        .until_networks("saved the second network", |networks| {
            networks.networks.len() == 2
        })
        .await;
    assert_eq!(networks.active, Some(work.org()));
    let saved_home = networks.get(home.org()).unwrap();
    assert_eq!(saved_home.state, NetworkState::Dormant);
    assert_eq!(saved_home.label.as_str(), "Casa");
    assert_eq!(phone.status().await.network, Some(work.org()));
    // One registration per organization.
    assert!(matches!(
        phone
            .answer(Request::Join(Box::new(join(
                home.link("Casa", InviteApproval::None).await,
                "phone-2",
                false,
            ))))
            .await,
        Err(IpcError::Join(acequia_ipc::JoinError::AlreadyMember { .. }))
    ));

    let work_v6 = OrgPrefix::device_address(at_work);
    let colleague_v6 = OrgPrefix::device_address(colleague_id);
    assert!(
        deliver(
            &phone.flow,
            &ipv6(
                work_v6,
                colleague_v6,
                ip::proto::UDP,
                &udp(40000, 9001, b"hi")
            ),
            &colleague.flow,
            9001,
        )
        .await,
        "the active network's peer is reached"
    );

    // Switching home: the OS gets home's plan, the netmap is home's.
    let plans_before = phone.flow.plans().len();
    assert_eq!(
        phone
            .request(Request::SwitchNetwork {
                id: home.org(),
                confirmed: false,
            })
            .await,
        Reply::Switching
    );
    let at_home = phone.up_with(home.org(), 1).await;
    assert_ne!(at_home, at_work, "one device per network");
    assert_ne!(
        at_home.org(),
        at_work.org(),
        "the device belongs to home now"
    );
    let home_v6 = OrgPrefix::device_address(at_home);
    let plans = phone.flow.plans();
    assert!(plans.len() > plans_before, "the OS tunnel was reconfigured");
    let plan = plans.last().unwrap();
    assert!(
        plan.addresses
            .iter()
            .any(|prefix| prefix.network() == IpAddr::V6(home_v6))
    );
    assert!(
        !plan
            .addresses
            .iter()
            .any(|prefix| prefix.network() == IpAddr::V6(work_v6))
    );
    let networks = phone.networks().await;
    assert_eq!(networks.active, Some(home.org()));
    assert_eq!(
        networks.get(work.org()).unwrap().state,
        NetworkState::Dormant
    );
    assert!(networks.get(work.org()).unwrap().last_active.is_some());

    let family_v6 = OrgPrefix::device_address(family_id);
    assert!(
        deliver(
            &phone.flow,
            &ipv6(
                home_v6,
                family_v6,
                ip::proto::UDP,
                &udp(40001, 9002, b"hola")
            ),
            &family.flow,
            9002,
        )
        .await,
        "home's peer is reached once home is active"
    );
    // Work's peer is not: the dormant network has no data plane.
    phone.flow.inject(ipv6(
        home_v6,
        colleague_v6,
        ip::proto::UDP,
        &udp(40002, 9003, b"not now"),
    ));
    assert!(
        colleague
            .flow
            .next_written(Duration::from_millis(500), |packet| udp_to(packet, 9003))
            .await
            .is_none(),
        "nothing reaches the dormant network"
    );

    // A name of the dormant network is answered here, never forwarded.
    let Some(IpAddr::V4(client)) = plan
        .addresses
        .iter()
        .map(istmo_vpn::IpPrefix::network)
        .find(IpAddr::is_ipv4)
    else {
        panic!("no IPv4 alias in the plan");
    };
    assert!(plan.dns_domains.iter().any(|zone| zone == "work.example"));
    phone.flow.inject(ipv4(
        client,
        STUB_ADDR,
        ip::proto::UDP,
        &udp(53001, 53, &dns_query("colleague.work.example.")),
    ));
    let answer = phone
        .flow
        .next_written(PATIENCE, |packet| udp_to(packet, 53001))
        .await
        .expect("the stub answers");
    let header = IpHeader::parse(&answer).unwrap();
    let message = Message::from_vec(&header.l4(&answer)[8..]).unwrap();
    assert_eq!(message.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(message.answers.len(), 0);

    // And back to work, with the same device as before.
    assert_eq!(
        phone
            .request(Request::SwitchNetwork {
                id: work.org(),
                confirmed: true,
            })
            .await,
        Reply::Switching
    );
    assert_eq!(phone.up_with(work.org(), 1).await, at_work);
    // Switching to the active network changes nothing.
    assert_eq!(
        phone
            .request(Request::SwitchNetwork {
                id: work.org(),
                confirmed: false,
            })
            .await,
        Reply::Switching
    );

    // Renaming is local.
    assert_eq!(
        phone
            .request(Request::RenameNetwork {
                id: home.org(),
                label: NetworkLabel::try_from("Familia").unwrap(),
            })
            .await,
        Reply::Done
    );
    assert_eq!(
        phone
            .networks()
            .await
            .get(home.org())
            .unwrap()
            .label
            .as_str(),
        "Familia"
    );

    // A third network waits for approval: saved as pending, not switched
    // to even when asked, and refused as a switch target.
    let club = Control::start(dir.path(), "club.example").await;
    phone
        .request(Request::Join(Box::new(join(
            club.link("Club", InviteApproval::Required).await,
            "phone",
            true,
        ))))
        .await;
    phone
        .until_networks("saved the pending network", |networks| {
            networks
                .get(club.org())
                .is_some_and(|network| network.state == NetworkState::Pending)
        })
        .await;
    assert_eq!(phone.status().await.network, Some(work.org()));
    assert_eq!(
        phone
            .answer(Request::SwitchNetwork {
                id: club.org(),
                confirmed: true,
            })
            .await,
        Err(IpcError::Network(NetworkError::Pending))
    );
    // Approved: a check finds it and marks it for the switcher.
    let pending = club
        .admin
        .pending_devices()
        .await
        .unwrap()
        .into_iter()
        .next()
        .expect("a device waits");
    club.admin.approve_device(pending.0.id).await.unwrap();
    assert_eq!(
        phone
            .request(Request::CheckNetwork { id: club.org() })
            .await,
        Reply::Done
    );
    let networks = phone
        .until_networks("saw the approval", |networks| {
            networks
                .get(club.org())
                .is_some_and(|network| network.state == NetworkState::Approved)
        })
        .await;
    assert!(networks.get(club.org()).unwrap().attention);
    assert_eq!(
        phone.answer(Request::CheckNetwork { id: club.org() }).await,
        Ok(Reply::Done),
        "an approved network needs no check"
    );

    // Removing home and leaving it: the coordinator revokes the device.
    assert_eq!(
        phone
            .request(Request::RemoveNetwork {
                id: home.org(),
                leave: true,
            })
            .await,
        Reply::Done
    );
    assert!(phone.networks().await.get(home.org()).is_none());
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        let device = home.admin.device(&at_home.to_string()).await.unwrap();
        if device.revoked_at.is_some() {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the coordinator never revoked the device"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // Removing the active network leaves the device in no network.
    assert_eq!(
        phone
            .request(Request::RemoveNetwork {
                id: work.org(),
                leave: false,
            })
            .await,
        Reply::Done
    );
    let status = phone.status().await;
    assert_eq!(status.network, None);
    assert_eq!(status.login, LoginState::LoggedOut);
    assert!(!status.want_up);
    assert_eq!(phone.networks().await.networks.len(), 1);

    for phone in [phone, colleague, family] {
        phone.node.stop().await;
    }
    for control in [work, home, club] {
        control.stop().await;
    }
}

/// A phone restarted while the replica it registered with is down reaches
/// the organization's other replica: it kept the coordinators its invite
/// link named next to its identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restarted_phone_reaches_another_replica() {
    let dir = tempfile::tempdir().unwrap();
    let a = Control::start(dir.path(), "acme.test").await;
    let b = a.replica().await;
    let org = a.org();
    let hub = LoopbackHub::default();
    let link = a.link_via("Acme", InviteApproval::None, &[&a, &b]).await;
    let phone = Phone::start(&hub, join(link, "phone", true));
    phone
        .until("connected through the first replica", |status| {
            status.network == Some(org) && status.session == SessionState::Connected
        })
        .await;
    let state = phone.halt().await;
    let gone = a.target.address;
    a.stop().await;
    // The replica is down once its port is free (its socket closed).
    let started = tokio::time::Instant::now();
    while std::net::UdpSocket::bind(gone).is_err() {
        assert!(
            started.elapsed() < PATIENCE,
            "the stopped replica kept its port"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let phone = Phone::start_in(&hub, state, None);
    phone
        .until("connected through the other replica", |status| {
            status.network == Some(org) && status.session == SessionState::Connected
        })
        .await;
    phone.halt().await;
    b.stop().await;
}

/// A phone that joined an open network from a link keeps every
/// coordinator the link named, so after a restart with the replica it
/// registered with down it reaches the other one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_enrolled_from_an_open_link_reaches_another_replica() {
    let dir = tempfile::tempdir().unwrap();
    let a = Control::start_with(
        dir.path(),
        "open.test",
        Enrollment {
            mode: EnrollmentMode::Open,
            ..Enrollment::default()
        },
    )
    .await;
    let b = a.replica().await;
    let org = a.org();
    let hub = LoopbackHub::default();
    let phone = Phone::start_in(&hub, tempfile::tempdir().unwrap(), None);
    assert_eq!(
        phone
            .request(Request::Enroll(Box::new(EnrollRequest {
                target: EnrollTarget {
                    link: Some(a.open_link_via(&[&a, &b])),
                    coordinator: None,
                    org_key: None,
                },
                via: EnrollVia::Open,
                name: Some(DeviceName::try_from("guest-phone").unwrap()),
                activate: true,
            })))
            .await,
        Reply::Done
    );
    phone
        .until("connected through the first replica", |status| {
            status.network == Some(org) && status.session == SessionState::Connected
        })
        .await;
    let state = phone.halt().await;
    let gone = a.target.address;
    a.stop().await;
    let started = tokio::time::Instant::now();
    while std::net::UdpSocket::bind(gone).is_err() {
        assert!(
            started.elapsed() < PATIENCE,
            "the stopped replica kept its port"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let phone = Phone::start_in(&hub, state, None);
    phone
        .until("connected through the other replica", |status| {
            status.network == Some(org) && status.session == SessionState::Connected
        })
        .await;
    phone.halt().await;
    b.stop().await;
}

/// Waits until the coordinator warns or expired as many devices as `done`
/// asks for.
async fn swept(control: &Control, what: &str, done: impl Fn(u32, u32) -> bool) {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        let view = control.admin.reauthentication().await.unwrap();
        if done(view.warned, view.expired) {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "never {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn asked(phone: &Phone) -> Reauthentication {
    match phone.request(Request::Reauthentication).await {
        Reply::Reauthentication(state) => state,
        other => panic!("not a reauthentication: {other:?}"),
    }
}

/// A dormant network expires the device: switching to it says so, leaving
/// it keeps saying so, and a check finds the device renewed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[expect(clippy::too_many_lines, reason = "one scenario, step by step")]
async fn a_dormant_network_that_expired_the_device_says_so_until_it_is_renewed() {
    let dir = tempfile::tempdir().unwrap();
    let work = Control::start(dir.path(), "work.example").await;
    let home = Control::start(dir.path(), "home.example").await;
    let hub = LoopbackHub::default();
    let family = Phone::start(
        &hub,
        join(
            home.link("Casa", InviteApproval::None).await,
            "family",
            true,
        ),
    );
    let family_id = family.up_with(home.org(), 0).await;
    let phone = Phone::start(
        &hub,
        join(
            work.link("Trabajo", InviteApproval::None).await,
            "phone",
            true,
        ),
    );
    phone.up_with(work.org(), 0).await;
    phone
        .request(Request::Join(Box::new(join(
            home.link("Casa", InviteApproval::None).await,
            "phone",
            false,
        ))))
        .await;
    phone
        .until_networks("saved home", |networks| networks.networks.len() == 2)
        .await;

    home.admin
        .set_reauthentication(&ReauthenticationSpec {
            period_days: 30,
            warning_days: 1,
            without_provider: WithoutProvider::AdminRenews,
            exempt_devices: vec![family_id],
            ..ReauthenticationSpec::default()
        })
        .await
        .unwrap();
    home.clock.advance_days(29);
    swept(&home, "warned", |warned, _| warned == 1).await;
    home.clock.advance_days(2);
    swept(&home, "expired", |_, expired| expired == 1).await;

    let switch = async |id| {
        let request = Request::SwitchNetwork {
            id,
            confirmed: false,
        };
        assert_eq!(phone.request(request).await, Reply::Switching);
    };
    switch(home.org()).await;
    let deadline = tokio::time::Instant::now() + PATIENCE;
    let state = loop {
        let state = asked(&phone).await;
        if state.expired {
            break state;
        }
        assert!(tokio::time::Instant::now() < deadline, "never expired");
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(!state.sign_in, "an invited person has no provider");

    let device = home
        .admin
        .reauthentication()
        .await
        .unwrap()
        .devices
        .first()
        .unwrap()
        .device;

    // Left like this, it asks for the person until a check finds the
    // device renewed.
    let home_org = home.org();
    let home_is = |wanted: NetworkState| {
        move |networks: &Networks| {
            networks
                .get(home_org)
                .is_some_and(|network| network.state == wanted)
        }
    };
    switch(work.org()).await;
    phone.up_with(work.org(), 0).await;
    phone
        .until_networks("asked for the person", home_is(NetworkState::NeedsLogin))
        .await;
    assert_eq!(asked(&phone).await, Reauthentication::default(), "at work");
    home.admin.renew_device(device).await.unwrap();
    phone
        .request(Request::CheckNetwork { id: home.org() })
        .await;
    phone
        .until_networks("ready again", home_is(NetworkState::Dormant))
        .await;
    switch(home.org()).await;
    assert_eq!(phone.up_with(home.org(), 1).await, device);
    assert_eq!(asked(&phone).await, Reauthentication::default());

    phone.node.stop().await;
    family.node.stop().await;
    work.stop().await;
    home.stop().await;
}

/// The phone replaces its key when asked, keeps talking to its peer, and
/// starts with the new key the next time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_replaces_its_key_and_restarts_with_it() {
    let dir = tempfile::tempdir().unwrap();
    let work = Control::start(dir.path(), "work.example").await;
    let hub = LoopbackHub::default();
    let colleague = Phone::start(
        &hub,
        join(
            work.link("Trabajo", InviteApproval::None).await,
            "colleague",
            true,
        ),
    );
    let phone = Phone::start(
        &hub,
        join(
            work.link("Trabajo", InviteApproval::None).await,
            "phone",
            true,
        ),
    );
    let colleague_id = colleague.up_with(work.org(), 1).await;
    let me = phone.up_with(work.org(), 1).await;
    let key = async || work.admin.device(&me.to_string()).await.unwrap().public_key;
    let old = key().await;
    let packet = |port, body: &[u8]| {
        ipv6(
            OrgPrefix::device_address(me),
            OrgPrefix::device_address(colleague_id),
            ip::proto::UDP,
            &udp(40000, port, body),
        )
    };
    assert!(deliver(&phone.flow, &packet(9001, b"before"), &colleague.flow, 9001).await);

    work.admin.rotate_device_key(me).await.unwrap();
    let deadline = tokio::time::Instant::now() + PATIENCE;
    while key().await == old {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the key never changed"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let new = key().await;
    assert!(deliver(&phone.flow, &packet(9002, b"after"), &colleague.flow, 9002).await);
    assert_eq!(phone.up_with(work.org(), 1).await, me);

    let kept = phone.halt().await;
    let phone = Phone::start_in(&hub, kept, None);
    assert_eq!(phone.up_with(work.org(), 1).await, me);
    assert_eq!(key().await, new, "it did not go back to the old key");

    phone.node.stop().await;
    colleague.node.stop().await;
    work.stop().await;
}
