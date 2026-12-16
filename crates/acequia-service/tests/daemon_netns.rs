//! The whole client service in a user + network namespace: a coordinator
//! (in process, SQLite in memory) and the daemon with the in-memory data
//! plane. Logged in through the CLI over the real IPC endpoint, the daemon
//! must bring up the TUN device with its addresses and routes, answer mesh
//! names from the stub on the tunnel, carry packets to a peer, refuse
//! changes from other users, remove everything on `down` and on shutdown,
//! and come back from its held netmap without the coordinator. A daemon
//! that crashed leaves its link journal; the next start removes what it
//! lists. An invite link alone (no coordinator configured) registers the
//! device with the keys it carries, and a link pinning other keys never
//! hands its code to the coordinator. An ordinary local user joins a
//! device nobody holds and operates it until an administrator resets it.
//!
//! Needs `CAP_NET_ADMIN`: `just test-netns` (`unshare -rn`). The system
//! resolver cannot be driven inside the namespace (the host's resolved and
//! `/etc/resolv.conf` are shared with it), so `dns.system` is off here;
//! istmo tests its backends.
#![cfg(target_os = "linux")]
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{FromRawFd as _, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use acequia::cli::Cli;
use acequia_coordinator::keys::OrgKeyFile;
use acequia_coordinator::model::{SystemClock, UserName};
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::store::Store;
use acequia_coordinator::{Coordinator, NewInvite, NewInviteTarget};
use acequia_core::control::RedeemInvite;
use acequia_core::control::admin::{
    AdminCall, AdminError, AdminEvent, AdminReply, Change, Effect, Notice, RequestBox, Role,
    RuleFilter, RuleSpec, Selector, Submitted, Target, Verdict,
};
use acequia_core::{
    CheckKind, CoordinatorEndpoint, DeviceId, DeviceName, DevicePublicKey, InviteCode, InviteLink,
    OrgDomain, OrgPrefix, OrgSigningKey, OutboundMode, PostureCheck, PostureValue, StaticKeypair,
};
use acequia_ipc::{
    Client, Event, IpcError, JoinError, LoginState, PeerInfo, PinMismatch, Reply, Request,
    Response, Status, Topics, TunnelState, codec,
};
use acequia_service::Daemon;
use acequia_service::config::{Config, Paths, SessionTuning, Settings};
use acequia_service::dataplane::{LoopbackHub, LoopbackIo, PacketIo};
use acequia_service::ipc::Caller;
use acequia_service::logs::LogRing;
use acequia_service::packet::PeerBatch;
use acequia_service::packet::ip::IpHeader;
use clap::Parser as _;
use futures_util::TryStreamExt as _;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{Name, RData, RecordType};
use istmo_plugins::UserId;
use istmo_vpn::desktop::Interface;
use rtnetlink::RouteMessageBuilder;
use rtnetlink::packet_route::address::AddressAttribute;
use rtnetlink::packet_route::route::RouteAttribute;
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

const PATIENCE: Duration = Duration::from_secs(30);
const POLICY: &str = "permit (principal, action == Acequia::Action::\"connect\", resource);\n";

/// A coordinator serving on loopback.
struct Control {
    admin: Arc<Coordinator<SystemClock>>,
    addr: SocketAddr,
    key: StaticKeypair,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
}

impl Control {
    async fn start(dir: &Path) -> Self {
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
        admin.set_policy(POLICY).await.unwrap();
        let key = StaticKeypair::generate().unwrap();
        let server = Server::bind(
            Arc::clone(&admin),
            &key,
            ServerConfig {
                listen: "127.0.0.1:0".parse().unwrap(),
                session_timeout: Duration::from_secs(5),
                revision_poll: Duration::from_millis(50),
                linger: Duration::from_millis(300),
                ..ServerConfig::default()
            },
        )
        .await
        .unwrap();
        let addr = server.local_addr().unwrap();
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
            addr,
            key,
            stop,
            task,
        }
    }

    async fn invite(&self) -> String {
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
            .to_string()
    }

    /// A fresh single-use invite as a link to this coordinator.
    async fn link(&self) -> InviteLink {
        let code = self.invite().await.parse::<InviteCode>().unwrap();
        InviteLink::new(
            code,
            Some(acequia_core::OrgName::try_from("Acme").unwrap()),
            self.admin.domain().clone(),
            self.admin.org_key(),
            vec![CoordinatorEndpoint::try_from(self.addr).unwrap()],
            self.key.coordinator_key(),
        )
        .unwrap()
    }

    /// Registers a device that never connects (a peer for the node).
    async fn device(&self, name: &str) -> DeviceId {
        let code = self
            .admin
            .create_invite(NewInvite {
                target: NewInviteTarget::RandomPlaceholder,
                max_uses: Some(1),
                ttl: Duration::from_secs(3600),
                groups: Vec::new(),
                approval: acequia_coordinator::model::InviteApproval::None,
            })
            .await
            .unwrap()
            .1;
        self.admin
            .redeem(&RedeemInvite {
                code,
                name: DeviceName::try_from(name).unwrap(),
                // Distinct per name: live keys are unique.
                public_key: DevicePublicKey::from([name.as_bytes()[0]; 32]),
                outbound_budget: u32::MAX,
            })
            .await
            .unwrap()
            .record
            .id()
    }

    async fn stop(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(PATIENCE, self.task)
            .await
            .unwrap()
            .unwrap();
    }
}

fn settings(root: &Path, control: &Control) -> Settings {
    settings_with(root, control, "")
}

/// [`settings`] with `extra` appended to the configuration file.
fn settings_with(root: &Path, control: &Control, extra: &str) -> Settings {
    settings_from(root, Some(control), extra)
}

/// Settings naming `control` as the default coordinator, or none (logins
/// then need a link), with `extra` appended to the configuration file.
fn settings_from(root: &Path, control: Option<&Control>, extra: &str) -> Settings {
    let paths = Paths {
        config_dir: root.join("etc"),
        state_dir: root.join("state"),
        cache_dir: root.join("cache"),
    };
    let coordinator = control.map_or_else(String::new, |control| {
        format!(
            "[coordinator]\naddress = \"{}\"\nkey = \"{}\"\n",
            control.addr,
            control.key.coordinator_key()
        )
    });
    let config = format!(
        "device_name = \"laptop\"\n{coordinator}\
         [tunnel]\nname = \"aqd%d\"\n[dns]\nsystem = false\n{extra}"
    );
    let file = root.join("config.toml");
    std::fs::write(&file, config).unwrap();
    let mut settings = Config::load(&file, true, acequia_service::config::Overrides::default())
        .unwrap()
        .resolve(&paths)
        .unwrap();
    let ipc = root.join("run");
    std::fs::create_dir_all(&ipc).unwrap();
    settings.ipc_directory = Some(ipc);
    settings.session = SessionTuning {
        keepalive: Duration::from_millis(500),
        timeout: Duration::from_secs(5),
        backoff_initial: Duration::from_millis(50),
        backoff_max: Duration::from_millis(500),
    };
    settings
}

/// Runs a blocking call off the runtime's threads.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(f).await.unwrap()
}

/// Runs the CLI with `args` against the daemon's socket; its output.
async fn cli(run_dir: &Path, args: &[&str]) -> Result<String, acequia::cli::CliError> {
    let mut command_line = vec![
        "acequia".to_owned(),
        "--socket-dir".to_owned(),
        run_dir.display().to_string(),
    ];
    command_line.extend(args.iter().map(|arg| (*arg).to_owned()));
    blocking(move || {
        let mut out = Vec::new();
        acequia::cli::run(Cli::parse_from(command_line), &mut out)
            .map(|()| String::from_utf8(out).unwrap())
    })
    .await
}

async fn fetch_status(client: &Client) -> Status {
    let client = client.clone();
    match blocking(move || client.request(&Request::Status))
        .await
        .unwrap()
    {
        Reply::Status(status) => *status,
        other => panic!("{other:?}"),
    }
}

async fn fetch_peers(client: &Client) -> Vec<PeerInfo> {
    let client = client.clone();
    match blocking(move || {
        client.request(&Request::Peers {
            offset: 0,
            limit: 10,
        })
    })
    .await
    .unwrap()
    {
        Reply::Peers(page) => page.peers,
        other => panic!("{other:?}"),
    }
}

async fn status_until(client: &Client, what: &str, done: impl Fn(&Status) -> bool) -> Status {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        let status = fetch_status(client).await;
        if done(&status) {
            return status;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "never reached: {what}; last status {status:#?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

fn tunnel_up(status: &Status) -> Option<String> {
    match &status.tunnel {
        TunnelState::Up { interface } => Some(interface.clone()),
        _ => None,
    }
}

async fn link_exists(name: &str) -> bool {
    let (connection, handle, _) = rtnetlink::new_connection().unwrap();
    let task = tokio::spawn(connection);
    let found = handle
        .link()
        .get()
        .match_name(name.to_owned())
        .execute()
        .try_next()
        .await
        .is_ok_and(|link| link.is_some());
    task.abort();
    found
}

/// The namespace's loopback starts down; the coordinator listens on it.
async fn loopback_up() {
    let (connection, handle, _) = rtnetlink::new_connection().unwrap();
    let task = tokio::spawn(connection);
    let link = handle
        .link()
        .get()
        .match_name("lo".to_owned())
        .execute()
        .try_next()
        .await
        .unwrap()
        .unwrap();
    handle
        .link()
        .set(
            rtnetlink::LinkUnspec::new_with_index(link.header.index)
                .up()
                .build(),
        )
        .execute()
        .await
        .unwrap();
    task.abort();
}

/// Echoes every packet back with addresses and ports swapped.
async fn mirror(io: LoopbackIo) {
    let mut batch = PeerBatch::default();
    loop {
        batch.clear();
        if io.recv_many(&mut batch).await.is_err() {
            return;
        }
        batch.retain_mut(|_, packet, _| {
            swap(packet);
            true
        });
        if io.send_many(&batch).await.is_err() {
            return;
        }
    }
}

fn swap(packet: &mut [u8]) {
    let Ok(header) = IpHeader::parse(packet) else {
        return;
    };
    let (src, dst, len) = if header.is_v6() {
        (8, 24, 16)
    } else {
        (12, 16, 4)
    };
    let mut tmp = [0u8; 16];
    tmp[..len].copy_from_slice(&packet[src..src + len]);
    packet.copy_within(dst..dst + len, src);
    packet[dst..dst + len].copy_from_slice(&tmp[..len]);
    let l4 = header.l4_offset;
    if matches!(header.protocol, 6 | 17) && packet.len() >= l4 + 4 {
        let mut ports = [0u8; 4];
        ports.copy_from_slice(&packet[l4..l4 + 4]);
        packet[l4..l4 + 2].copy_from_slice(&ports[2..4]);
        packet[l4 + 2..l4 + 4].copy_from_slice(&ports[0..2]);
    }
}

async fn ask(name: &str, qtype: RecordType) -> Message {
    let mut request = Message::new(0x4242, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
    let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    socket
        .send_to(
            &request.to_vec().unwrap(),
            SocketAddr::from(([100, 100, 100, 100], 53)),
        )
        .await
        .unwrap();
    let mut buffer = vec![0u8; 4096];
    let (len, _) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("the stub answers")
        .unwrap();
    Message::from_vec(&buffer[..len]).unwrap()
}

async fn echo(own: IpAddr, peer: IpAddr) {
    let socket = UdpSocket::bind(SocketAddr::new(own, 0)).await.unwrap();
    socket.connect(SocketAddr::new(peer, 9999)).await.unwrap();
    socket.send(b"through the daemon").await.unwrap();
    let mut buf = [0u8; 64];
    let (len, from) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
        .await
        .expect("mirrored datagram")
        .unwrap();
    assert_eq!(&buf[..len], b"through the daemon");
    assert_eq!(from, SocketAddr::new(peer, 9999));
}

/// Logs to the test output, filtered by `RUST_LOG` (nothing by default).
fn logs() {
    let _ = tracing_subscriber::fmt()
        .with_test_writer()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .try_init();
}

async fn within<T>(what: &str, future: impl Future<Output = T>) -> T {
    tokio::time::timeout(PATIENCE, future)
        .await
        .unwrap_or_else(|_| panic!("timed out: {what}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario: each refusal leaves the state the next step needs"
)]
async fn a_link_joins_with_the_keys_it_pins_and_an_impostor_gets_nothing() {
    logs();
    loopback_up().await;
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    // No coordinator in the configuration: everything comes from the link.
    let settings = settings_from(dir.path(), None, "");
    let run_dir: PathBuf = settings.ipc_directory.clone().unwrap();
    let daemon = Daemon::start(
        settings,
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let client = Client::from(acequia_ipc::endpoint().with_directory(&run_dir));
    let link = control.link().await;
    let forge = |coordinator_key, org_key| {
        InviteLink::new(
            link.code().clone(),
            link.name().cloned(),
            link.domain().clone(),
            org_key,
            link.coordinators().to_vec(),
            coordinator_key,
        )
        .unwrap()
        .to_string()
    };

    // Someone in the path answering for the coordinator's address cannot
    // prove the key the link pins: the handshake fails, nothing is sent.
    let impostor = forge(
        StaticKeypair::generate().unwrap().coordinator_key(),
        link.org_key(),
    );
    let error = within("impostor login", cli(&run_dir, &["login", &impostor]))
        .await
        .unwrap_err();
    assert!(
        matches!(&error, acequia::cli::CliError::Login(reason) if reason.contains("key")),
        "{error}"
    );
    assert_eq!(
        fetch_status(&client).await.join_error,
        Some(JoinError::KeyMismatch(Box::new(PinMismatch::Coordinator {
            expected: impostor.parse::<InviteLink>().unwrap().coordinator_key()
        })))
    );
    // A coordinator of another organization behind the right transport
    // key is refused at its hello, before the code is sent.
    let other_key = OrgSigningKey::generate().unwrap().public_key();
    let other_org = forge(link.coordinator_key(), other_key);
    let error = within("other organization", cli(&run_dir, &["login", &other_org]))
        .await
        .unwrap_err();
    assert!(
        matches!(&error, acequia::cli::CliError::Login(reason) if reason.contains("organization")),
        "{error}"
    );
    let status = fetch_status(&client).await;
    assert_eq!(status.login, LoginState::LoggedOut);
    assert_eq!(
        status.join_error,
        Some(JoinError::KeyMismatch(Box::new(
            PinMismatch::Organization {
                expected: other_key.org_id(),
                received: link.org_key().org_id()
            }
        )))
    );

    // The real link: its single-use code was never spent.
    let out = within("login", cli(&run_dir, &["login", &link.to_string()]))
        .await
        .unwrap();
    assert!(
        out.starts_with("network      acme.example (calls itself \"Acme\")\n"),
        "{out}"
    );
    assert!(out.ends_with("logged in as laptop.acme.example\n"), "{out}");
    let status = fetch_status(&client).await;
    let LoginState::LoggedIn(me) = &status.login else {
        panic!("{status:#?}")
    };
    assert_eq!(me.coordinator, control.addr);
    assert_eq!(me.id.org(), link.org_key().org_id());
    assert_eq!(status.join_error, None);

    // The same link again: already a member, nothing spent (E06).
    let again = control.link().await;
    let error = cli(&run_dir, &["login", &again.to_string()])
        .await
        .unwrap_err();
    assert!(
        matches!(
            &error,
            acequia::cli::CliError::Client(acequia_ipc::ClientError::Service(IpcError::Join(
                JoinError::AlreadyMember { name }
            ))) if name.as_str() == "laptop"
        ),
        "{error}"
    );

    // A link of another organization adds a network aside; this one pins
    // a key the coordinator does not present, so nothing is saved and the
    // active network stays.
    let foreign = InviteLink::new(
        control.invite().await.parse().unwrap(),
        None,
        OrgDomain::try_from("other.example").unwrap(),
        OrgSigningKey::generate().unwrap().public_key(),
        link.coordinators().to_vec(),
        link.coordinator_key(),
    )
    .unwrap();
    let error = cli(&run_dir, &["login", &foreign.to_string()])
        .await
        .unwrap_err();
    assert!(
        matches!(&error, acequia::cli::CliError::Login(reason) if reason.contains("organization")),
        "{error}"
    );
    let status = fetch_status(&client).await;
    assert!(matches!(status.login, LoginState::LoggedIn(_)));
    assert_eq!(status.network, Some(link.org_key().org_id()));
    daemon.shutdown().await;
    control.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario: each step starts from the previous one's state"
)]
async fn login_tunnel_dns_down_and_resume() {
    logs();
    loopback_up().await;
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let db = control.device("db").await;

    let hub = LoopbackHub::default();
    let mirror_task = tokio::spawn(mirror(hub.attach(db)));
    let settings = settings(dir.path(), &control);
    let run_dir: PathBuf = settings.ipc_directory.clone().unwrap();
    let daemon = Daemon::start(settings.clone(), hub.clone(), Arc::new(LogRing::default()))
        .await
        .unwrap();
    let client = Client::from(acequia_ipc::endpoint().with_directory(&run_dir));

    // Root of the namespace is an administrator: it logs in through the CLI.
    let code = control.invite().await;
    let out = within("login", cli(&run_dir, &["login", &code]))
        .await
        .unwrap();
    assert_eq!(out, "logged in as laptop.acme.example\n");
    let status = status_until(&client, "tunnel up with the peer", |s| {
        tunnel_up(s).is_some() && s.netmap.is_some_and(|n| n.peers == 1)
    })
    .await;
    let interface = tunnel_up(&status).unwrap();
    assert!(interface.starts_with("aqd"), "{interface}");
    assert!(link_exists(&interface).await);
    let LoginState::LoggedIn(me) = &status.login else {
        panic!("{status:#?}")
    };
    let own_v4 = me.ipv4.expect("own alias");
    let own_v6 = me.ipv6;
    let peers = fetch_peers(&client).await;
    assert_eq!(peers.len(), 1);
    let peer = &peers[0];
    assert_eq!(peer.id, db);
    assert_eq!(peer.fqdn.as_deref(), Some("db.acme.example"));
    let db_v4 = peer.ipv4.expect("peer alias");

    // Addresses and routes are in place: packets reach the peer (mirrored
    // back) over IPv4 aliases and IPv6.
    echo(IpAddr::V4(own_v4), IpAddr::V4(db_v4)).await;
    echo(IpAddr::V6(own_v6), IpAddr::V6(peer.ipv6)).await;

    // The stub on the tunnel answers mesh names.
    let answer = ask("db.acme.example.", RecordType::A).await;
    assert_eq!(answer.answers.len(), 1, "{answer:?}");
    assert_eq!(answer.answers[0].data, RData::A(A(db_v4)));
    let answer = ask("db.acme.example.", RecordType::AAAA).await;
    assert_eq!(answer.answers[0].data, RData::AAAA(AAAA(peer.ipv6)));
    let answer = ask("laptop.acme.example.", RecordType::A).await;
    assert_eq!(answer.answers[0].data, RData::A(A(own_v4)));

    // CLI reads.
    let out = cli(&run_dir, &["status"]).await.unwrap();
    eprintln!("{out}");
    assert!(out.contains("device:      laptop.acme.example"), "{out}");
    assert!(
        out.contains(&format!("tunnel:      up on {interface}")),
        "{out}"
    );
    assert!(out.contains("session:     connected"), "{out}");
    let out = cli(&run_dir, &["peers"]).await.unwrap();
    eprintln!("{out}");
    assert!(out.contains("db.acme.example"), "{out}");
    assert!(out.contains(&db_v4.to_string()), "{out}");
    let out = cli(&run_dir, &["dns", "status"]).await.unwrap();
    eprintln!("{out}");
    assert!(out.contains("stub:        100.100.100.100:53"), "{out}");
    assert!(out.contains("mesh names:  2"), "{out}");

    // Another local user may read but not change anything.
    let handler = daemon.handler();
    let stranger = Caller::new(&UserId::from_uid(4242), false);
    for request in [Request::Down, Request::Logout, Request::Status] {
        let bytes = codec::encode(&request).unwrap();
        let (handler, stranger) = (handler.clone(), stranger.clone());
        let response = blocking(move || handler.handle(&stranger, &bytes)).await;
        let response = codec::decode::<Response>(&response, 1 << 20).unwrap();
        if matches!(request, Request::Status) {
            assert!(response.is_ok());
        } else {
            assert_eq!(response, Err(IpcError::Denied));
        }
    }
    assert!(tunnel_up(&fetch_status(&client).await).is_some());

    // `down` removes the interface with its addresses and routes; the stub
    // address is gone with it.
    assert_eq!(
        cli(&run_dir, &["down"]).await.unwrap(),
        "down: tunnel removed\n"
    );
    status_until(&client, "tunnel down", |s| s.tunnel == TunnelState::Down).await;
    assert!(!link_exists(&interface).await);
    assert!(
        UdpSocket::bind(SocketAddr::new(IpAddr::V4(own_v4), 0))
            .await
            .is_err(),
        "the alias address was removed"
    );
    assert!(
        UdpSocket::bind(SocketAddr::from((Ipv4Addr::new(100, 100, 100, 100), 0)))
            .await
            .is_err(),
        "the stub address was removed"
    );

    // `up` brings it back from the held netmap.
    cli(&run_dir, &["up"]).await.unwrap();
    let status = status_until(&client, "tunnel up again", |s| tunnel_up(s).is_some()).await;
    let interface = tunnel_up(&status).unwrap();
    echo(IpAddr::V4(own_v4), IpAddr::V4(db_v4)).await;

    // Shutdown removes everything too, and keeps the netmap for the next
    // start.
    within("shutdown", daemon.shutdown()).await;
    assert!(!link_exists(&interface).await);

    // Without the coordinator, a restart comes up from the held netmap.
    control.stop().await;
    let daemon = Daemon::start(settings, hub.clone(), Arc::new(LogRing::default()))
        .await
        .unwrap();
    let status = fetch_status(&client).await;
    let interface = tunnel_up(&status).expect("up from the held netmap at start");
    assert_eq!(status.netmap.unwrap().peers, 1);
    echo(IpAddr::V6(own_v6), IpAddr::V6(peer.ipv6)).await;
    let answer = ask("db.acme.example.", RecordType::A).await;
    assert_eq!(answer.answers[0].data, RData::A(A(db_v4)));
    assert_ne!(status.session, acequia_ipc::SessionState::Connected);

    // `logout` forgets the identity and takes the tunnel down.
    cli(&run_dir, &["logout"]).await.unwrap();
    let status = status_until(&client, "logged out", |s| {
        s.login == LoginState::LoggedOut && s.tunnel == TunnelState::Down
    })
    .await;
    assert!(status.netmap.is_none());
    assert!(!link_exists(&interface).await);
    assert!(!dir.path().join("state").join("device.key").exists());
    within("shutdown", daemon.shutdown()).await;
    mirror_task.abort();
}

/// Sends `request` as `caller` through the daemon's handler, as the IPC
/// endpoint does with the peer's credentials.
async fn ask_as(daemon: &Daemon, caller: &Caller, request: Request) -> Response {
    let handler = daemon.handler();
    let caller = caller.clone();
    let bytes = codec::encode(&request).unwrap();
    let response = blocking(move || handler.handle(&caller, &bytes)).await;
    codec::decode::<Response>(&response, 1 << 20).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn a_local_user_joins_and_operates_until_an_administrator_resets() {
    logs();
    loopback_up().await;
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let settings = settings_from(dir.path(), None, "");
    let run_dir: PathBuf = settings.ipc_directory.clone().unwrap();
    let daemon = Daemon::start(
        settings,
        LoopbackHub::default(),
        Arc::new(LogRing::default()),
    )
    .await
    .unwrap();
    let client = Client::from(acequia_ipc::endpoint().with_directory(&run_dir));
    // The namespace maps one uid, so the other accounts are the
    // credentials the endpoint would hand the handler.
    let alice = Caller::new(&UserId::from_uid(4242), false);
    let bob = Caller::new(&UserId::from_uid(4343), false);
    // The coordinator keeps a logged-out device's name, so each join
    // asks for its own.
    let join = |link: InviteLink, name: &str| {
        Request::Join(Box::new(acequia_ipc::Join {
            activate: true,
            link,
            name: Some(DeviceName::try_from(name).unwrap()),
        }))
    };

    // An ordinary user joins a device nobody holds and becomes its
    // operator.
    assert_eq!(
        ask_as(&daemon, &alice, join(control.link().await, "alice-laptop")).await,
        Ok(Reply::Done)
    );
    let status = status_until(&client, "registered and up", |s| {
        matches!(s.login, LoginState::LoggedIn(_)) && tunnel_up(s).is_some()
    })
    .await;
    assert_eq!(status.operator.as_deref(), Some("uid 4242"));
    let out = cli(&run_dir, &["status"]).await.unwrap();
    assert!(out.contains("operator:    uid 4242"), "{out}");

    // Another user reads but changes nothing.
    for request in [
        Request::Down,
        Request::Logout,
        join(control.link().await, "bob-laptop"),
    ] {
        assert_eq!(ask_as(&daemon, &bob, request).await, Err(IpcError::Denied));
    }
    assert!(ask_as(&daemon, &bob, Request::Status).await.is_ok());

    // The operator takes the tunnel down and up again.
    assert_eq!(
        ask_as(&daemon, &alice, Request::Down).await,
        Ok(Reply::Done)
    );
    status_until(&client, "tunnel down", |s| s.tunnel == TunnelState::Down).await;
    assert_eq!(ask_as(&daemon, &alice, Request::Up).await, Ok(Reply::Done));
    status_until(&client, "tunnel up again", |s| tunnel_up(s).is_some()).await;

    // An administrator (root of the namespace, through the CLI) resets
    // the device; then another user joins it and operates it.
    cli(&run_dir, &["logout"]).await.unwrap();
    let status = status_until(&client, "logged out", |s| {
        s.login == LoginState::LoggedOut && s.tunnel == TunnelState::Down
    })
    .await;
    assert_eq!(status.operator, None);
    assert_eq!(
        ask_as(&daemon, &bob, join(control.link().await, "bob-laptop")).await,
        Ok(Reply::Done)
    );
    let status = status_until(&client, "registered by bob", |s| {
        matches!(s.login, LoginState::LoggedIn(_))
    })
    .await;
    assert_eq!(status.operator.as_deref(), Some("uid 4343"));
    assert_eq!(
        ask_as(&daemon, &alice, Request::Down).await,
        Err(IpcError::Denied)
    );
    within("shutdown", daemon.shutdown()).await;
    control.stop().await;
}

/// Duplicates every TUN descriptor this process holds, so the devices
/// outlive whoever opened them, like an interface that survives a crash.
#[expect(
    unsafe_code,
    reason = "`dup` of descriptors this process holds, each copy owned once"
)]
fn hold_tun_devices() -> Vec<OwnedFd> {
    let fds: Vec<RawFd> = std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            std::fs::read_link(entry.path()).is_ok_and(|target| target == Path::new("/dev/net/tun"))
        })
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .collect();
    fds.into_iter()
        .map(|fd| {
            // SAFETY: `fd` was open when listed and `dup` only reads it; a
            // closed one makes `dup` fail, which the assert reports.
            let copy = unsafe { libc::dup(fd) };
            assert!(copy >= 0, "dup: {}", std::io::Error::last_os_error());
            // SAFETY: `copy` was just returned by `dup` and nothing else
            // owns it.
            unsafe { OwnedFd::from_raw_fd(copy) }
        })
        .collect()
}

/// TUN descriptors open in this process.
fn open_tun_devices() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(Result::ok)
        .filter(|entry| {
            std::fs::read_link(entry.path()).is_ok_and(|target| target == Path::new("/dev/net/tun"))
        })
        .count()
}

/// Addresses (not link-local) on the interface with `index`, and the
/// routes acequia adds through it (organization `/48`s and the alias
/// range `/10`).
async fn configured_on(index: u32) -> (usize, usize) {
    let (connection, handle, _) = rtnetlink::new_connection().unwrap();
    let task = tokio::spawn(connection);
    let addresses = handle
        .address()
        .get()
        .set_link_index_filter(index)
        .execute()
        .try_collect::<Vec<_>>()
        .await
        .unwrap()
        .iter()
        .filter(|message| {
            message.attributes.iter().any(|attribute| {
                matches!(attribute, AddressAttribute::Address(addr)
                    if !matches!(addr, IpAddr::V6(v6) if v6.is_unicast_link_local()))
            })
        })
        .count();
    let mut routes = 0;
    for request in [
        RouteMessageBuilder::<Ipv4Addr>::new().build(),
        RouteMessageBuilder::<Ipv6Addr>::new().build(),
    ] {
        routes += handle
            .route()
            .get(request)
            .execute()
            .try_collect::<Vec<_>>()
            .await
            .unwrap()
            .iter()
            .filter(|route| {
                matches!(route.header.destination_prefix_length, 10 | 48)
                    && route.attributes.iter().any(
                        |attribute| matches!(attribute, RouteAttribute::Oif(oif) if *oif == index),
                    )
            })
            .count();
    }
    task.abort();
    (addresses, routes)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn a_restart_undoes_what_a_crashed_daemon_left() {
    logs();
    loopback_up().await;
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let db = control.device("db").await;
    let hub = LoopbackHub::default();
    let mirror_task = tokio::spawn(mirror(hub.attach(db)));
    let settings = settings(dir.path(), &control);
    let run_dir: PathBuf = settings.ipc_directory.clone().unwrap();
    let client = Client::from(acequia_ipc::endpoint().with_directory(&run_dir));

    // The first daemon runs on a runtime of its own, dropped without a
    // shutdown: a crash, as far as the daemon can tell.
    let crashing = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let daemon = crashing
        .spawn(Daemon::start(
            settings.clone(),
            hub.clone(),
            Arc::new(LogRing::default()),
        ))
        .await
        .unwrap()
        .unwrap();
    let code = control.invite().await;
    within("login", cli(&run_dir, &["login", &code]))
        .await
        .unwrap();
    let status = status_until(&client, "tunnel up with the peer", |s| {
        tunnel_up(s).is_some() && s.netmap.is_some_and(|n| n.peers == 1)
    })
    .await;
    let crashed = tunnel_up(&status).unwrap();
    let index = Interface::by_name(&crashed).unwrap().index();
    let journal = dir.path().join("state").join("link.journal");
    assert!(journal.exists(), "link changes are journaled");

    // The interface outlives the daemon with its addresses and routes.
    let held = hold_tun_devices();
    assert!(!held.is_empty());
    drop(daemon);
    crashing.shutdown_background();
    within("the crashed daemon's descriptors closed", async {
        while open_tun_devices() > held.len() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    // Its data plane handle detaches when its tasks are dropped.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(link_exists(&crashed).await);
    let (addresses, routes) = configured_on(index).await;
    assert!(addresses >= 3, "own IPv6, IPv4 alias and stub: {addresses}");
    assert_eq!(routes, 2, "the organization's /48 and the alias range");
    assert!(journal.exists(), "nobody cleaned up");

    // The next start undoes the journal before anything else, then brings
    // the tunnel up on a new interface.
    let daemon = Daemon::start(settings, hub.clone(), Arc::new(LogRing::default()))
        .await
        .unwrap();
    assert_eq!(
        configured_on(index).await,
        (0, 0),
        "the crashed run's addresses and routes are removed"
    );
    let status = status_until(&client, "tunnel up again", |s| tunnel_up(s).is_some()).await;
    let interface = tunnel_up(&status).unwrap();
    assert_ne!(interface, crashed);
    let LoginState::LoggedIn(me) = &status.login else {
        panic!("{status:#?}")
    };
    let peer = &fetch_peers(&client).await[0];
    echo(IpAddr::V6(me.ipv6), IpAddr::V6(peer.ipv6)).await;
    echo(IpAddr::V4(me.ipv4.unwrap()), IpAddr::V4(peer.ipv4.unwrap())).await;

    within("shutdown", daemon.shutdown()).await;
    assert!(!journal.exists(), "a clean shutdown leaves no journal");
    drop(held);
    assert!(!link_exists(&interface).await);
    control.stop().await;
    mirror_task.abort();
}

/// A policy letting `from` connect to `to` only.
fn device_permit(from: DeviceId, to: DeviceId) -> String {
    format!(
        "permit (principal == Acequia::Device::\"{from}\", \
         action == Acequia::Action::\"connect\", \
         resource == Acequia::Device::\"{to}\");\n"
    )
}

/// The node's own device.
async fn me(client: &Client) -> acequia_ipc::SelfDevice {
    match fetch_status(client).await.login {
        LoginState::LoggedIn(me) => *me,
        other => panic!("{other:?}"),
    }
}

async fn peers_until(
    client: &Client,
    what: &str,
    done: impl Fn(&[PeerInfo]) -> bool,
) -> Vec<PeerInfo> {
    let deadline = tokio::time::Instant::now() + PATIENCE;
    loop {
        let peers = fetch_peers(client).await;
        if done(&peers) {
            return peers;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "never reached: {what}; last peers {peers:#?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// An IPv6 UDP packet with a valid checksum.
fn udp6(src: Ipv6Addr, dst: Ipv6Addr, ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
    let udp_len = u16::try_from(8 + payload.len()).unwrap();
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend_from_slice(&udp_len.to_be_bytes());
    packet.extend_from_slice(&[17, 64]);
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    packet.extend_from_slice(&ports.0.to_be_bytes());
    packet.extend_from_slice(&ports.1.to_be_bytes());
    packet.extend_from_slice(&udp_len.to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(payload);
    let mut sum: u32 = 0;
    let mut words = |bytes: &[u8]| {
        for pair in bytes.chunks(2) {
            let word = u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]);
            sum += u32::from(word);
        }
    };
    words(&src.octets());
    words(&dst.octets());
    words(&u32::from(udp_len).to_be_bytes());
    words(&[0, 0, 0, 17]);
    words(&packet[40..]);
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let checksum = match !u16::try_from(sum).unwrap() {
        0 => 0xffff,
        checksum => checksum,
    };
    packet[46..48].copy_from_slice(&checksum.to_be_bytes());
    packet
}

async fn send_raw(io: &LoopbackIo, to: DeviceId, packet: &[u8]) {
    let mut batch = PeerBatch::default();
    batch.push(to, packet).unwrap();
    io.send_many(&batch).await.unwrap();
}

/// Waits for a datagram on `socket`, at most `wait`.
async fn datagram(socket: &UdpSocket, wait: Duration) -> Option<(Vec<u8>, SocketAddr)> {
    let mut buf = [0u8; 256];
    let (len, from) = tokio::time::timeout(wait, socket.recv_from(&mut buf))
        .await
        .ok()?
        .unwrap();
    Some((buf[..len].to_vec(), from))
}

/// A device driven directly through `acequia-session`: its packets go
/// through the hub by hand.
struct Client2 {
    device: DeviceId,
    session: acequia_session::Session,
    events: tokio::sync::mpsc::Receiver<acequia_session::Event>,
}

impl Client2 {
    async fn register(control: &Control, name: &str) -> Self {
        let code = control.invite().await.parse().unwrap();
        let config = acequia_session::SessionConfig {
            keepalive: Duration::from_millis(500),
            backoff_initial: Duration::from_millis(50),
            backoff_max: Duration::from_millis(500),
            ..acequia_session::SessionConfig::new(
                control.addr,
                control.key.coordinator_key(),
                StaticKeypair::generate().unwrap(),
            )
        };
        let (session, mut events) = acequia_session::Session::start(
            config,
            acequia_session::Credentials::Invite {
                code,
                name: DeviceName::try_from(name).unwrap(),
                org_key: None,
            },
            None,
        );
        let device = within("registration", async {
            loop {
                if let Some(acequia_session::Event::Registered(registration)) = events.recv().await
                {
                    return registration.record.id();
                }
            }
        })
        .await;
        Self {
            device,
            session,
            events,
        }
    }

    /// Waits until its netmap holds `peer`.
    async fn holds(&mut self, peer: DeviceId) {
        within("the client's netmap holds the peer", async {
            loop {
                if let Some(acequia_session::Event::Netmap { netmap, .. }) =
                    self.events.recv().await
                    && netmap.peers.contains_key(&peer)
                {
                    return;
                }
            }
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn devices_connecting_in_are_admitted_until_the_policy_ends_the_pair() {
    logs();
    loopback_up().await;
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let hub = LoopbackHub::default();
    let settings = settings(dir.path(), &control);
    let run_dir: PathBuf = settings.ipc_directory.clone().unwrap();
    let daemon = Daemon::start(settings, hub.clone(), Arc::new(LogRing::default()))
        .await
        .unwrap();
    let client = Client::from(acequia_ipc::endpoint().with_directory(&run_dir));
    let code = control.invite().await;
    within("login", cli(&run_dir, &["login", &code]))
        .await
        .unwrap();
    status_until(&client, "tunnel up", |s| tunnel_up(s).is_some()).await;
    let node = me(&client).await;

    // A device that may connect to the node, but not the other way round:
    // the node's netmap never holds it.
    let mut remote = Client2::register(&control, "remote").await;
    let remote_io = hub.attach(remote.device);
    control
        .admin
        .set_policy(&device_permit(remote.device, node.id))
        .await
        .unwrap();
    remote.holds(node.id).await;
    let status = status_until(&client, "the node's netmap without peers", |s| {
        s.netmap.is_some_and(|n| n.peers == 0)
    })
    .await;
    assert_eq!(status.netmap.unwrap().on_demand, 0);

    let remote6 = OrgPrefix::device_address(remote.device);
    let socket = UdpSocket::bind(SocketAddr::new(IpAddr::V6(node.ipv6), 7777))
        .await
        .unwrap();
    // Unannounced, its packets are refused by the data plane.
    let hello = udp6(remote6, node.ipv6, (5555, 7777), b"hello");
    send_raw(&remote_io, node.id, &hello).await;
    assert_eq!(datagram(&socket, Duration::from_millis(500)).await, None);
    assert_eq!(hub.allowed(node.id), Some(Vec::new()));

    // Connecting announces it: the node admits it with its rules.
    let reply = within("connect", remote.session.connect(node.id))
        .await
        .unwrap();
    assert_eq!(
        reply.outcome,
        acequia_core::control::ConnectOutcome::Delivered
    );
    let peers = peers_until(&client, "the remote device admitted", |peers| {
        peers.iter().any(|peer| peer.id == remote.device)
    })
    .await;
    assert!(peers[0].on_demand, "{peers:?}");
    assert_eq!(hub.allowed(node.id), Some(vec![remote.device]));
    let status = fetch_status(&client).await;
    let netmap = status.netmap.unwrap();
    assert_eq!((netmap.peers, netmap.on_demand), (1, 1));
    assert!(netmap.rules >= 1);

    send_raw(&remote_io, node.id, &hello).await;
    let (payload, from) = datagram(&socket, Duration::from_secs(5))
        .await
        .expect("the remote device's datagram");
    assert_eq!(payload, b"hello");
    assert_eq!(from, SocketAddr::new(IpAddr::V6(remote6), 5555));
    // Replies go straight back, without asking the coordinator.
    socket.send_to(b"welcome", from).await.unwrap();
    let mut batch = PeerBatch::default();
    within("the reply", remote_io.recv_many(&mut batch))
        .await
        .unwrap();
    let (sender, packet) = batch.iter().next().unwrap();
    assert_eq!(sender, node.id);
    assert!(packet.ends_with(b"welcome"));

    // The policy no longer lets it connect: the pair ends at once.
    control
        .admin
        .set_policy(&device_permit(node.id, node.id))
        .await
        .unwrap();
    peers_until(&client, "the pair ended", <[PeerInfo]>::is_empty).await;
    assert_eq!(hub.allowed(node.id), Some(Vec::new()));
    send_raw(&remote_io, node.id, &hello).await;
    assert_eq!(datagram(&socket, Duration::from_millis(500)).await, None);

    remote.session.shutdown().await;
    within("shutdown", daemon.shutdown()).await;
    control.stop().await;
}

async fn echo_fails(own: IpAddr, peer: IpAddr) {
    let socket = UdpSocket::bind(SocketAddr::new(own, 0)).await.unwrap();
    socket.connect(SocketAddr::new(peer, 9999)).await.unwrap();
    socket.send(b"nobody there").await.unwrap();
    let mut buf = [0u8; 64];
    assert!(
        tokio::time::timeout(Duration::from_secs(2), socket.recv(&mut buf))
            .await
            .is_err(),
        "nothing comes back"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn lazy_nodes_look_peers_up_by_name_and_address() {
    logs();
    loopback_up().await;
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let db = control.device("db").await;
    let web = control.device("web").await;
    let hub = LoopbackHub::default();
    let mirrors = [
        tokio::spawn(mirror(hub.attach(db))),
        tokio::spawn(mirror(hub.attach(web))),
    ];
    // A budget of nothing: every peer is looked up on demand.
    let settings = settings_with(dir.path(), &control, "[peers]\noutbound_budget = 0\n");
    let run_dir: PathBuf = settings.ipc_directory.clone().unwrap();
    let daemon = Daemon::start(settings.clone(), hub.clone(), Arc::new(LogRing::default()))
        .await
        .unwrap();
    let client = Client::from(acequia_ipc::endpoint().with_directory(&run_dir));
    let code = control.invite().await;
    within("login", cli(&run_dir, &["login", &code]))
        .await
        .unwrap();
    let status = status_until(&client, "a lazy netmap", |s| {
        tunnel_up(s).is_some()
            && s.netmap
                .is_some_and(|n| n.outbound == OutboundMode::Lazy && n.peers == 0)
            && s.session == acequia_ipc::SessionState::Connected
    })
    .await;
    let node = match status.login {
        LoginState::LoggedIn(me) => *me,
        other => panic!("{other:?}"),
    };
    let own_v4 = node.ipv4.unwrap();

    // A name the node does not hold is looked up before the stub answers.
    let answer = ask("db.acme.example.", RecordType::AAAA).await;
    assert_eq!(answer.answers.len(), 1, "{answer:?}");
    let db6 = OrgPrefix::device_address(db);
    assert_eq!(answer.answers[0].data, RData::AAAA(AAAA(db6)));
    let peers = fetch_peers(&client).await;
    assert_eq!(peers.len(), 1);
    assert!(peers[0].on_demand);
    let db4 = peers[0].ipv4.unwrap();
    let answer = ask("db.acme.example.", RecordType::A).await;
    assert_eq!(answer.answers[0].data, RData::A(A(db4)));
    // Names that do not exist stay NXDOMAIN.
    let answer = ask("ghost.acme.example.", RecordType::AAAA).await;
    assert_eq!(
        answer.metadata.response_code,
        hickory_proto::op::ResponseCode::NXDomain
    );
    // Traffic flows: the first packet waits for the connect.
    echo(IpAddr::V6(node.ipv6), IpAddr::V6(db6)).await;
    echo(IpAddr::V4(own_v4), IpAddr::V4(db4)).await;

    // Packets to an unknown address of the organization: looked up, then
    // connected, then delivered.
    let web6 = OrgPrefix::device_address(web);
    echo(IpAddr::V6(node.ipv6), IpAddr::V6(web6)).await;
    let peers = fetch_peers(&client).await;
    assert_eq!(peers.len(), 2, "{peers:?}");
    assert!(peers.iter().all(|peer| peer.on_demand));
    let out = cli(&run_dir, &["peers"]).await.unwrap();
    assert!(out.contains("web.acme.example"), "{out}");
    assert!(out.contains("on demand"), "{out}");
    let out = cli(&run_dir, &["status"]).await.unwrap();
    assert!(out.contains("outbound:    lazy"), "{out}");

    // Revoking the device ends its pair: no name, no traffic, no key.
    control.admin.revoke_device(web).await.unwrap();
    peers_until(&client, "web's pair ended", |peers| {
        peers.len() == 1 && peers[0].id == db
    })
    .await;
    let answer = ask("web.acme.example.", RecordType::AAAA).await;
    assert_eq!(
        answer.metadata.response_code,
        hickory_proto::op::ResponseCode::NXDomain
    );
    assert_eq!(hub.allowed(node.id), Some(vec![db]));
    echo_fails(IpAddr::V6(node.ipv6), IpAddr::V6(web6)).await;

    // A restart re-declares the pairs it held: db resolves at once, and
    // the coordinator knows the pair (revoking db ends it).
    within("shutdown", daemon.shutdown()).await;
    let daemon = Daemon::start(settings, hub.clone(), Arc::new(LogRing::default()))
        .await
        .unwrap();
    let peers = fetch_peers(&client).await;
    assert_eq!(peers.len(), 1);
    assert!(peers[0].id == db && peers[0].on_demand);
    status_until(&client, "connected again", |s| {
        s.session == acequia_ipc::SessionState::Connected
    })
    .await;
    let answer = ask("db.acme.example.", RecordType::AAAA).await;
    assert_eq!(answer.answers[0].data, RData::AAAA(AAAA(db6)));
    echo(IpAddr::V6(node.ipv6), IpAddr::V6(db6)).await;
    control.admin.revoke_device(db).await.unwrap();
    peers_until(&client, "db's pair ended", <[PeerInfo]>::is_empty).await;

    within("shutdown", daemon.shutdown()).await;
    for task in mirrors {
        task.abort();
    }
    control.stop().await;
}

/// Posture as the e2e device reports it: an encrypted disk, nothing else
/// known but the client version.
struct EncryptedDisk;

impl acequia_service::posture::PostureProbe for EncryptedDisk {
    fn value(&self, check: CheckKind) -> Option<PostureValue> {
        match check {
            CheckKind::DiskEncrypted => Some(PostureValue::DiskEncrypted(true)),
            CheckKind::ClientVersion => Some(PostureValue::ClientVersion(
                acequia_service::posture::client_version(),
            )),
            CheckKind::OsCurrent | CheckKind::ScreenLock | CheckKind::Firewall => None,
        }
    }
}

/// An admin call through the daemon's IPC endpoint.
async fn admin_call(
    client: &Client,
    call: AdminCall,
) -> Result<AdminReply, acequia_ipc::ClientError> {
    let client = client.clone();
    blocking(move || client.admin(call)).await
}

/// An admin call through the handler, as `caller`.
async fn admin_as(daemon: &Daemon, caller: Caller, call: AdminCall) -> Result<Reply, IpcError> {
    let handler = daemon.handler();
    let bytes = codec::encode(&Request::Admin(Box::new(call))).unwrap();
    let response = blocking(move || handler.handle(&caller, &bytes)).await;
    codec::decode::<Response>(&response, 1 << 20).unwrap()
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

/// The next notice on `events` that `pick` accepts.
async fn notice_until<T: Send + 'static>(
    events: Arc<acequia_ipc::EventStream>,
    pick: impl Fn(&Notice) -> Option<T> + Send + 'static,
) -> T {
    blocking(move || {
        let deadline = std::time::Instant::now() + PATIENCE;
        while std::time::Instant::now() < deadline {
            if let Some(Event::Notice(notice)) =
                events.recv_timeout(Duration::from_secs(1)).unwrap()
                && let Some(found) = pick(&notice)
            {
                return found;
            }
        }
        panic!("no such notice");
    })
    .await
}

/// Creates the user `name` as an owner and an invitation for them.
async fn owner(control: &Control, name: &str) -> (acequia_core::UserId, InviteCode) {
    let user = control
        .admin
        .create_user(UserName::try_from(name).unwrap(), false, None)
        .await
        .unwrap()
        .id;
    control
        .admin
        .apply_as_operator(Change::RoleSet {
            user,
            role: Role::Owner,
            member: true,
        })
        .await
        .unwrap();
    let (_, code) = control
        .admin
        .create_invite(NewInvite {
            target: NewInviteTarget::User(user),
            max_uses: Some(1),
            ttl: Duration::from_secs(3600),
            groups: Vec::new(),
            approval: acequia_coordinator::model::InviteApproval::None,
        })
        .await
        .unwrap();
    (user, code)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario: each step starts from the previous one's state"
)]
async fn the_operator_administers_through_the_daemon() {
    logs();
    loopback_up().await;
    let dir = tempfile::tempdir().unwrap();
    let control = Control::start(dir.path()).await;
    let db = control.device("db").await;
    let (alice, code) = owner(&control, "alice").await;

    let hub = LoopbackHub::default();
    let settings = settings(dir.path(), &control);
    let run_dir: PathBuf = settings.ipc_directory.clone().unwrap();
    let daemon = Daemon::start_with(
        settings,
        hub.clone(),
        Arc::new(LogRing::default()),
        Arc::new(EncryptedDisk),
    )
    .await
    .unwrap();
    let client = Client::from(acequia_ipc::endpoint().with_directory(&run_dir));
    within("login", cli(&run_dir, &["login", &code.to_string()]))
        .await
        .unwrap();
    let status = status_until(&client, "connected", |s| {
        s.session == acequia_ipc::SessionState::Connected && s.netmap.is_some()
    })
    .await;
    let LoginState::LoggedIn(me) = &status.login else {
        panic!("{status:#?}")
    };
    let laptop = me.id;

    // Notices and posture reach subscribers allowed to act as the
    // device's owner (root of the namespace is an administrator).
    let events = {
        let client = client.clone();
        Arc::new(
            blocking(move || {
                client.subscribe(Topics {
                    notices: true,
                    posture: true,
                    ..Topics::default()
                })
            })
            .await
            .unwrap(),
        )
    };
    assert!(matches!(events.snapshot(), [Event::Posture(_)]));

    // The operator reads who they are and the rules.
    let AdminReply::WhoAmI(who) = admin_call(&client, AdminCall::WhoAmI).await.unwrap() else {
        panic!()
    };
    assert_eq!(who.user, alice);
    assert_eq!(who.device, laptop);
    assert_eq!(who.roles, vec![Role::Owner]);
    let out = cli(&run_dir, &["admin", "rules"]).await.unwrap();
    assert!(out.contains("advanced"), "{out}");
    let AdminReply::Rules { rules, version } = admin_call(
        &client,
        AdminCall::Rules {
            filter: RuleFilter::All,
            query: String::new(),
            cursor: 0,
        },
    )
    .await
    .unwrap() else {
        panic!()
    };
    assert_eq!(rules.len(), 1, "the advanced permit-all");

    // Preview, then submit as the sole owner: applied at once.
    let change = Change::RuleCreate(rule(
        "laptop to db",
        Target::Device(laptop),
        Target::Device(db),
        vec![PostureCheck::DiskEncrypted],
    ));
    let AdminReply::Preview(preview) = admin_call(
        &client,
        AdminCall::Preview {
            change: change.clone(),
            base_version: version,
        },
    )
    .await
    .unwrap() else {
        panic!()
    };
    assert!(!preview.needs_approval);
    let AdminReply::Submitted(Submitted::Applied { version: applied }) = admin_call(
        &client,
        AdminCall::Submit {
            change,
            base_version: version,
            note: "db access".to_owned(),
        },
    )
    .await
    .unwrap() else {
        panic!()
    };
    assert!(applied > version);
    // Invalid changes come back as the coordinator's typed refusal.
    let error = admin_call(
        &client,
        AdminCall::Submit {
            change: Change::RuleCreate(rule(
                "",
                Target::Device(laptop),
                Target::Device(db),
                vec![],
            )),
            base_version: applied,
            note: String::new(),
        },
    )
    .await
    .unwrap_err();
    assert!(
        matches!(&error, acequia_ipc::ClientError::Service(IpcError::Admin(AdminError::Invalid(problems))) if !problems.is_empty()),
        "{error:?}"
    );

    // The rule requires an encrypted disk of the laptop: the coordinator
    // asks for it, the daemon reports it and the coordinator holds it.
    let reported = blocking({
        let client = client.clone();
        move || {
            let deadline = std::time::Instant::now() + PATIENCE;
            loop {
                if let Ok(Reply::Posture(state)) = client.request(&Request::Posture)
                    && let Some(report) = state.reported
                    && state.required.checks.contains(&CheckKind::DiskEncrypted)
                {
                    return report;
                }
                assert!(std::time::Instant::now() < deadline, "never reported");
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    })
    .await;
    assert!(reported.values.contains(&PostureValue::DiskEncrypted(true)));
    let posture = within("posture at the coordinator", async {
        loop {
            if let Ok(AdminReply::Posture(view)) = admin_call(&client, AdminCall::MyPosture).await
                && view.satisfied.contains(&PostureCheck::DiskEncrypted)
            {
                return view;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert_eq!(posture.device, laptop);

    // Explain: the laptop reaches db through the new rule.
    let AdminReply::Explanation(explanation) = admin_call(
        &client,
        AdminCall::Explain {
            from: laptop,
            to: db,
            port: None,
            at: None,
        },
    )
    .await
    .unwrap() else {
        panic!()
    };
    assert_eq!(explanation.verdict, Verdict::Allowed);
    let out = cli(&run_dir, &["admin", "explain", "laptop", "db"])
        .await
        .unwrap();
    assert!(out.contains("allowed"), "{out}");

    // A second owner joins from another device: their change becomes a
    // request the operator is told about and approves.
    let (_bob, bob_code) = owner(&control, "bob").await;
    let (bob_session, mut bob_events) = acequia_session::Session::start(
        acequia_session::SessionConfig::new(
            control.addr,
            control.key.coordinator_key(),
            StaticKeypair::generate().unwrap(),
        ),
        acequia_session::Credentials::Invite {
            code: bob_code,
            name: DeviceName::try_from("bob-phone").unwrap(),
            org_key: None,
        },
        None,
    );
    within("bob connects", async {
        while let Some(event) = bob_events.recv().await {
            if matches!(event, acequia_session::Event::Netmap { .. }) {
                return;
            }
        }
        panic!("bob's session ended");
    })
    .await;
    let base = bob_session.who_am_i().await.unwrap().policy_version;
    let submitted = bob_session
        .submit(
            Change::RuleCreate(rule(
                "db to laptop",
                Target::Device(db),
                Target::Device(laptop),
                vec![],
            )),
            base,
            "the other way too".to_owned(),
        )
        .await
        .unwrap();
    let Submitted::Requested { id, .. } = submitted else {
        panic!("{submitted:?}")
    };
    let notified = notice_until(Arc::clone(&events), move |notice| match notice {
        Notice::Admin(AdminEvent::RequestCreated { id: created, .. }) if *created == id => {
            Some(*created)
        }
        _ => None,
    })
    .await;
    assert_eq!(notified, id);
    let out = cli(&run_dir, &["admin", "requests"]).await.unwrap();
    assert!(out.contains(&id.to_string()), "{out}");
    let AdminReply::Requests(to_approve) = admin_call(
        &client,
        AdminCall::Requests {
            mailbox: RequestBox::ToApprove,
        },
    )
    .await
    .unwrap() else {
        panic!()
    };
    assert_eq!(
        to_approve.iter().map(|r| r.id).collect::<Vec<_>>(),
        vec![id]
    );
    let out = cli(&run_dir, &["admin", "approve", &id.to_string()])
        .await
        .unwrap();
    assert!(out.contains("applied as v"), "{out}");

    // Another OS user is refused before anything reaches the coordinator;
    // once named the operator, the same user gets through.
    let other = Caller::new(&UserId::from_uid(65_534), false);
    assert_eq!(
        admin_as(&daemon, other.clone(), AdminCall::WhoAmI).await,
        Err(IpcError::Denied)
    );
    cli(&run_dir, &["set", "operator", "nobody"]).await.unwrap();
    assert!(matches!(
        admin_as(&daemon, other, AdminCall::WhoAmI).await,
        Ok(Reply::Admin(reply)) if matches!(*reply, AdminReply::WhoAmI(_))
    ));

    bob_session.shutdown().await;
    within("shutdown", daemon.shutdown()).await;
    control.stop().await;
}
