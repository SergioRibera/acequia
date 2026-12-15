//! The whole client service in a user + network namespace: a coordinator
//! (in process, SQLite in memory) and the daemon with the in-memory data
//! plane. Logged in through the CLI over the real IPC endpoint, the daemon
//! must bring up the TUN device with its addresses and routes, answer mesh
//! names from the stub on the tunnel, carry packets to a peer, refuse
//! changes from other users, remove everything on `down` and on shutdown,
//! and come back from its held netmap without the coordinator.
//!
//! Needs `CAP_NET_ADMIN`: `just test-netns` (`unshare -rn`). The system
//! resolver (systemd-resolved) cannot be driven inside the namespace, so
//! `dns.system` is off here; that path is unit-tested in `dns::linux`.
#![cfg(target_os = "linux")]
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use acequia_cli::Cli;
use acequia_coordinator::keys::OrgKeyFile;
use acequia_coordinator::model::SystemClock;
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::store::Store;
use acequia_coordinator::{Coordinator, NewInvite, NewInviteTarget};
use acequia_core::control::RedeemInvite;
use acequia_core::{DeviceId, DeviceName, DevicePublicKey, OrgDomain, StaticKeypair};
use acequia_ipc::{
    Client, IpcError, LoginState, PeerInfo, Reply, Request, Response, Status, TunnelState, codec,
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
            })
            .await
            .unwrap()
            .1
            .to_string()
    }

    /// Registers a device that never connects (a peer for the node).
    async fn device(&self, name: &str) -> DeviceId {
        let code = self
            .admin
            .create_invite(NewInvite {
                target: NewInviteTarget::RandomPlaceholder,
                max_uses: Some(1),
                ttl: Duration::from_secs(3600),
            })
            .await
            .unwrap()
            .1;
        self.admin
            .redeem(&RedeemInvite {
                code,
                name: DeviceName::try_from(name).unwrap(),
                public_key: DevicePublicKey::from([9; 32]),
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
    let paths = Paths {
        config_dir: root.join("etc"),
        state_dir: root.join("state"),
        cache_dir: root.join("cache"),
    };
    let key = control.key.coordinator_key();
    let config = format!(
        "device_name = \"laptop\"\n[coordinator]\naddress = \"{}\"\nkey = \"{key}\"\n\
         [tunnel]\nname = \"aqd%d\"\n[dns]\nsystem = false\n",
        control.addr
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
async fn cli(run_dir: &Path, args: &[&str]) -> Result<String, acequia_cli::CliError> {
    let mut command_line = vec![
        "acequia-cli".to_owned(),
        "--socket-dir".to_owned(),
        run_dir.display().to_string(),
    ];
    command_line.extend(args.iter().map(|arg| (*arg).to_owned()));
    blocking(move || {
        let mut out = Vec::new();
        acequia_cli::run(Cli::parse_from(command_line), &mut out)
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
    let stranger = Caller::new(UserId::from_uid(4242), false);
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
