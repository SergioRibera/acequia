//! Two client service daemons (the real binary, each in its own network
//! namespace) and a coordinator (in process, with its relay) in the
//! namespace between them, which routes like the internet would:
//!
//! ```text
//!   alpha ns          this ns (router; coordinator on 10.255.0.1)      beta ns
//!   10.1.0.2  ── veth ── 10.1.0.1 | 10.2.0.1 ── veth ──  10.2.0.2
//! ```
//!
//! Tunneled packets travel over the zudp data plane between the daemons:
//! ping, UDP and TCP over IPv6 and the IPv4 aliases, mesh names through
//! the stub, a pair formed on demand by the first packet, a port the
//! policy denies, an underlay address change, the relay when the direct
//! path is blocked, and revocation cutting traffic at once. Bulk TCP and
//! UDP round trips are measured.
//!
//! Needs `CAP_NET_ADMIN` and `CAP_SYS_ADMIN` in a user namespace:
//! `just test-netns` (`unshare -rn`), plus `ip`, `nsenter`, `unshare`,
//! `ping` and `iptables` on the `PATH`.
#![cfg(target_os = "linux")]
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use acequia_cli::Cli;
use acequia_coordinator::keys::OrgKeyFile;
use acequia_coordinator::model::SystemClock;
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::store::Store;
use acequia_coordinator::{Coordinator, NewInvite, NewInviteTarget};
use acequia_core::{DeviceId, OrgDomain, StaticKeypair};
use acequia_ipc::{Client, LoginState, PeerInfo, Reply, Request, SelfDevice, Status, TunnelState};
use clap::Parser as _;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use tokio::sync::oneshot;

const PATIENCE: Duration = Duration::from_secs(60);
/// TCP port the policy keeps open in the port test.
const TCP_PORT: u16 = 5201;
/// UDP echo port.
const UDP_PORT: u16 = 9999;
/// Bytes of one bulk TCP run.
const BULK: usize = 64 << 20;
/// Bulk runs measured.
const RUNS: usize = 10;

fn permit(from: DeviceId, to: DeviceId, annotations: &str) -> String {
    format!(
        "{annotations}permit (principal == Acequia::Device::\"{from}\", \
         action == Acequia::Action::\"connect\", \
         resource == Acequia::Device::\"{to}\");\n"
    )
}

/// Runs `program` with `args`; panics with its output when it fails.
fn run(program: &str, args: &[&str]) {
    let output = Command::new(program).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{program} {args:?}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Runs `args` in the network namespace of `pid`.
fn in_ns(pid: u32, args: &[&str]) {
    let pid = pid.to_string();
    let mut all = vec!["-t", pid.as_str(), "-n", "--"];
    all.extend_from_slice(args);
    run("nsenter", &all);
}

/// Runs `f` on a thread inside the network namespace of `pid`: sockets it
/// opens belong there.
fn on_ns_thread<T: Send + 'static>(
    pid: u32,
    f: impl FnOnce() -> T + Send + 'static,
) -> std::thread::JoinHandle<T> {
    std::thread::Builder::new()
        .name(format!("netns-{pid}"))
        .spawn(move || {
            let ns = File::open(format!("/proc/{pid}/ns/net")).unwrap();
            #[expect(unsafe_code, reason = "setns has no safe wrapper in the dependencies")]
            // SAFETY: `ns` is an open namespace descriptor for the whole call;
            // setns only moves this thread, which owns nothing tied to the old
            // namespace yet.
            let moved = unsafe { libc::setns(ns.as_raw_fd(), libc::CLONE_NEWNET) };
            assert_eq!(moved, 0, "setns: {}", std::io::Error::last_os_error());
            f()
        })
        .unwrap()
}

/// [`on_ns_thread`], waited for off the runtime.
async fn in_ns_thread<T: Send + 'static>(pid: u32, f: impl FnOnce() -> T + Send + 'static) -> T {
    tokio::task::spawn_blocking(move || on_ns_thread(pid, f).join().unwrap())
        .await
        .unwrap()
}

fn net_ns(pid: &str) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/ns/net")).ok()
}

/// The coordinator's address: one host, like a server with a public
/// address, whichever way packets reach it.
const COORDINATOR: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 1);

/// The coordinator, listening on [`COORDINATOR`].
struct Control {
    admin: Arc<Coordinator<SystemClock>>,
    port: u16,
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
        let key = StaticKeypair::generate().unwrap();
        let server = Server::bind(
            Arc::clone(&admin),
            &key,
            ServerConfig {
                listen: SocketAddr::new(COORDINATOR.into(), 0),
                revision_poll: Duration::from_millis(50),
                linger: Duration::from_millis(300),
                relay: Some(0),
                ..ServerConfig::default()
            },
        )
        .await
        .unwrap();
        let port = server.local_addr().unwrap().port();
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
            port,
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

    async fn stop(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(PATIENCE, self.task)
            .await
            .unwrap()
            .unwrap();
    }
}

/// One daemon process in its own network namespace.
struct Node {
    name: &'static str,
    pid: u32,
    child: Child,
    run_dir: PathBuf,
    log: PathBuf,
    client: Client,
    _dir: tempfile::TempDir,
}

impl Node {
    /// Starts the daemon for subnet `10.<n>.0.0/24` and wires its namespace
    /// to this one.
    fn start(name: &'static str, n: u8, control: &Control) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let run_dir = dir.path().join("run");
        std::fs::create_dir_all(&run_dir).unwrap();
        let config = dir.path().join("config.toml");
        std::fs::write(
            &config,
            format!(
                "device_name = \"{name}\"\nlog = \"{log}\"\n\
                 cache_dir = \"{cache}\"\n\
                 [coordinator]\naddress = \"{COORDINATOR}:{port}\"\nkey = \"{key}\"\n\
                 [tunnel]\nname = \"aq%d\"\n[dns]\nsystem = false\n\
                 [ipc]\ndirectory = \"{run}\"\n[dataplane]\nkeepalive_secs = 1\n",
                log = std::env::var("MESH_LOG")
                    .unwrap_or_else(|_| "info,acequia_service=debug,zudp=info".to_owned()),
                cache = dir.path().join("cache").display(),
                port = control.port,
                key = control.key.coordinator_key(),
                run = run_dir.display(),
            ),
        )
        .unwrap();
        let log = dir.path().join("daemon.log");
        let child = Command::new("unshare")
            .arg("-n")
            .arg(env!("CARGO_BIN_EXE_acequia-service"))
            .arg("--config")
            .arg(&config)
            .arg("--state-dir")
            .arg(dir.path().join("state"))
            .stdout(Stdio::null())
            .stderr(File::create(&log).unwrap())
            .spawn()
            .unwrap();
        let pid = child.id();
        // `unshare` moves itself into the new namespace before it runs the
        // daemon; the veth may only move there afterwards.
        let ours = net_ns("self");
        let deadline = Instant::now() + PATIENCE;
        while net_ns(&pid.to_string()) == ours {
            assert!(Instant::now() < deadline, "the namespace never appeared");
            std::thread::sleep(Duration::from_millis(5));
        }
        let (outer, inner) = (format!("v{n}o"), format!("v{n}n"));
        let pid_text = pid.to_string();
        run(
            "ip",
            &[
                "link", "add", &outer, "type", "veth", "peer", "name", &inner, "netns", &pid_text,
            ],
        );
        run(
            "ip",
            &["addr", "add", &format!("10.{n}.0.1/24"), "dev", &outer],
        );
        run(
            "ip",
            &["addr", "add", &format!("10.{n}.1.1/24"), "dev", &outer],
        );
        run("ip", &["link", "set", &outer, "up"]);
        in_ns(pid, &["ip", "link", "set", "lo", "up"]);
        in_ns(
            pid,
            &[
                "ip",
                "addr",
                "add",
                &format!("10.{n}.0.2/24"),
                "dev",
                &inner,
            ],
        );
        in_ns(pid, &["ip", "link", "set", &inner, "up"]);
        in_ns(
            pid,
            &[
                "ip",
                "route",
                "add",
                "default",
                "via",
                &format!("10.{n}.0.1"),
            ],
        );
        let client = Client::from(acequia_ipc::endpoint().with_directory(&run_dir));
        Self {
            name,
            pid,
            child,
            run_dir,
            log,
            client,
            _dir: dir,
        }
    }

    async fn cli(&self, args: &[&str]) -> String {
        let mut line = vec![
            "acequia-cli".to_owned(),
            "--socket-dir".to_owned(),
            self.run_dir.display().to_string(),
        ];
        line.extend(args.iter().map(|arg| (*arg).to_owned()));
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            acequia_cli::run(Cli::parse_from(line), &mut out)
                .map(|()| String::from_utf8(out).unwrap())
        })
        .await
        .unwrap()
        .unwrap()
    }

    async fn request(&self, request: Request) -> Reply {
        let client = self.client.clone();
        tokio::task::spawn_blocking(move || client.request(&request))
            .await
            .unwrap()
            .unwrap()
    }

    async fn status(&self) -> Status {
        match self.request(Request::Status).await {
            Reply::Status(status) => *status,
            other => panic!("{other:?}"),
        }
    }

    async fn peers(&self) -> Vec<PeerInfo> {
        match self
            .request(Request::Peers {
                offset: 0,
                limit: 100,
            })
            .await
        {
            Reply::Peers(page) => page.peers,
            other => panic!("{other:?}"),
        }
    }

    /// Waits until the daemon's IPC answers, then logs in.
    async fn login(&self, control: &Control) -> SelfDevice {
        let deadline = Instant::now() + PATIENCE;
        while !self.run_dir.read_dir().unwrap().any(|_| true) {
            assert!(Instant::now() < deadline, "{} never served IPC", self.name);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let code = control.invite().await;
        let out = self.cli(&["login", &code]).await;
        assert_eq!(out, format!("logged in as {}.acme.example\n", self.name));
        let status = self
            .status_until("tunnel up", |s| matches!(s.tunnel, TunnelState::Up { .. }))
            .await;
        match status.login {
            LoginState::LoggedIn(me) => *me,
            other => panic!("{other:?}"),
        }
    }

    async fn status_until(&self, what: &str, done: impl Fn(&Status) -> bool) -> Status {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let status = self.status().await;
            if done(&status) {
                return status;
            }
            assert!(
                Instant::now() < deadline,
                "{}: never reached {what}; {status:#?}\n{}",
                self.name,
                self.logs()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn peers_until(&self, what: &str, done: impl Fn(&[PeerInfo]) -> bool) -> Vec<PeerInfo> {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let peers = self.peers().await;
            if done(&peers) {
                return peers;
            }
            assert!(
                Instant::now() < deadline,
                "{}: never reached {what}; {peers:#?}\n{}",
                self.name,
                self.logs()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    fn logs(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Asks the stub on the tunnel for `name`.
    async fn ask(&self, name: &str, qtype: RecordType) -> Message {
        let name = name.to_owned();
        in_ns_thread(self.pid, move || {
            let mut request = Message::new(0x4242, MessageType::Query, OpCode::Query);
            request.metadata.recursion_desired = true;
            request.add_query(Query::query(Name::from_ascii(&name).unwrap(), qtype));
            let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            socket
                .send_to(&request.to_vec().unwrap(), "100.100.100.100:53")
                .unwrap();
            let mut buffer = vec![0u8; 4096];
            let (len, _) = socket.recv_from(&mut buffer).expect("the stub answers");
            Message::from_vec(&buffer[..len]).unwrap()
        })
        .await
    }

    async fn ping(&self, to: IpAddr) -> bool {
        let pid = self.pid.to_string();
        let to = to.to_string();
        tokio::task::spawn_blocking(move || {
            Command::new("nsenter")
                .args(["-t", &pid, "-n", "--", "ping", "-c", "1", "-W", "2", &to])
                .output()
                .unwrap()
                .status
                .success()
        })
        .await
        .unwrap()
    }

    /// One UDP round trip to the echo server at `to`; its time.
    async fn echo(&self, to: SocketAddr, wait: Duration) -> Option<Duration> {
        in_ns_thread(self.pid, move || udp_round_trip(to, wait)).await
    }

    /// Echo round trips until one succeeds, within `PATIENCE`.
    async fn echo_until(&self, to: SocketAddr, what: &str) -> Duration {
        let deadline = Instant::now() + PATIENCE;
        loop {
            if let Some(rtt) = self.echo(to, Duration::from_millis(500)).await {
                return rtt;
            }
            assert!(
                Instant::now() < deadline,
                "{}: never echoed: {what}\n{}",
                self.name,
                self.logs()
            );
        }
    }

    fn kill(mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn udp_round_trip(to: SocketAddr, wait: Duration) -> Option<Duration> {
    let any: SocketAddr = if to.is_ipv4() {
        "0.0.0.0:0".parse().unwrap()
    } else {
        "[::]:0".parse().unwrap()
    };
    let socket = UdpSocket::bind(any).unwrap();
    socket.set_read_timeout(Some(wait)).unwrap();
    let started = Instant::now();
    socket.send_to(b"echo through the mesh", to).ok()?;
    let mut buf = [0u8; 64];
    let (len, from) = socket.recv_from(&mut buf).ok()?;
    (&buf[..len] == b"echo through the mesh" && from == to).then(|| started.elapsed())
}

/// A UDP echo server and a TCP sink (answers with the byte count when the
/// sender shuts its side) in `pid`'s namespace, until `stop`.
fn serve(pid: u32, stop: Arc<AtomicBool>) -> Vec<std::thread::JoinHandle<()>> {
    let udp_stop = Arc::clone(&stop);
    let udp = on_ns_thread(pid, move || {
        let socket = UdpSocket::bind(("::", UDP_PORT)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut buf = [0u8; 2048];
        while !udp_stop.load(Ordering::Relaxed) {
            if let Ok((len, from)) = socket.recv_from(&mut buf) {
                let _ = socket.send_to(&buf[..len], from);
            }
        }
    });
    let tcp = on_ns_thread(pid, move || {
        let listener = TcpListener::bind(("::", TCP_PORT)).unwrap();
        listener.set_nonblocking(true).unwrap();
        while !stop.load(Ordering::Relaxed) {
            let Ok((mut stream, _)) = listener.accept() else {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            };
            stream.set_nonblocking(false).unwrap();
            std::thread::Builder::new()
                .name("tcp-sink".to_owned())
                .spawn(move || {
                    let mut buf = vec![0u8; 1 << 20];
                    let mut total: u64 = 0;
                    while let Ok(n @ 1..) = stream.read(&mut buf) {
                        total += n as u64;
                    }
                    let _ = stream.write_all(&total.to_be_bytes());
                })
                .unwrap();
        }
    });
    vec![udp, tcp]
}

/// Sends `bytes` over TCP to `to` from `pid`'s namespace; the time until
/// the receiver confirmed every byte, `None` when no connection opened.
async fn bulk(pid: u32, to: SocketAddr, bytes: usize) -> Option<Duration> {
    in_ns_thread(pid, move || {
        let mut stream = TcpStream::connect_timeout(&to, Duration::from_secs(3)).ok()?;
        stream.set_read_timeout(Some(PATIENCE)).unwrap();
        let chunk = vec![0x5a_u8; 256 << 10];
        let started = Instant::now();
        let mut sent = 0;
        while sent < bytes {
            let n = chunk.len().min(bytes - sent);
            stream.write_all(&chunk[..n]).ok()?;
            sent += n;
        }
        stream.shutdown(std::net::Shutdown::Write).ok()?;
        let mut confirmed = [0u8; 8];
        stream.read_exact(&mut confirmed).ok()?;
        assert_eq!(u64::from_be_bytes(confirmed), bytes as u64);
        Some(started.elapsed())
    })
    .await
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

fn gbps(bytes: usize, time: Duration) -> f64 {
    #[expect(clippy::cast_precision_loss, reason = "a rate for humans")]
    let bits = bytes as f64 * 8.0;
    bits / time.as_secs_f64() / 1e9
}

/// `samples` UDP round trips; the median and the 99th percentile in
/// microseconds.
async fn round_trips(node: &Node, to: SocketAddr, samples: usize) -> (f64, f64) {
    let mut rtts: Vec<f64> = in_ns_thread(node.pid, move || {
        (0..samples)
            .filter_map(|_| udp_round_trip(to, Duration::from_secs(1)))
            .map(|rtt| rtt.as_secs_f64() * 1e6)
            .collect()
    })
    .await;
    assert!(rtts.len() * 10 >= samples * 9, "too many round trips lost");
    rtts.sort_by(f64::total_cmp);
    let p99 = rtts[(rtts.len() * 99 / 100).min(rtts.len() - 1)];
    (median(rtts), p99)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario: each step starts from the previous one's state"
)]
async fn two_daemons_over_the_zudp_data_plane() {
    let dir = tempfile::tempdir().unwrap();
    run("ip", &["link", "set", "lo", "up"]);
    run(
        "ip",
        &["addr", "add", &format!("{COORDINATOR}/32"), "dev", "lo"],
    );
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    let control = Control::start(dir.path()).await;
    let alpha = Node::start("alpha", 1, &control);
    let beta = Node::start("beta", 2, &control);
    let me_alpha = alpha.login(&control).await;
    let me_beta = beta.login(&control).await;

    // Alpha may connect to beta, not the other way round: beta's netmap
    // does not hold alpha until alpha's first packet makes it a pair.
    control
        .admin
        .set_policy(&permit(me_alpha.id, me_beta.id, ""))
        .await
        .unwrap();
    let peers = alpha
        .peers_until("beta in the netmap", |peers| {
            peers
                .iter()
                .any(|peer| peer.id == me_beta.id && peer.online)
        })
        .await;
    let beta_peer = peers
        .into_iter()
        .find(|peer| peer.id == me_beta.id)
        .unwrap();
    let beta_v4 = beta_peer.ipv4.expect("beta's alias on alpha");
    let beta_v6 = beta_peer.ipv6;
    assert!(beta.peers().await.is_empty(), "beta holds no peer yet");

    let stop = Arc::new(AtomicBool::new(false));
    let servers = serve(beta.pid, Arc::clone(&stop));

    // The first packet forms the pair: beta admits alpha's key, the
    // sessions come up directly, replies flow back.
    let started = Instant::now();
    assert!(alpha.ping(IpAddr::V6(beta_v6)).await, "{}", alpha.logs());
    eprintln!(
        "first ping (connect, incoming, handshake) {:?}",
        started.elapsed()
    );
    let peers = beta
        .peers_until("alpha connected in", |peers| {
            peers.iter().any(|peer| peer.id == me_alpha.id)
        })
        .await;
    assert!(peers[0].on_demand, "{peers:#?}");
    assert!(alpha.ping(IpAddr::V4(beta_v4)).await);

    // UDP and TCP over IPv6 and the IPv4 alias.
    let v6_echo = SocketAddr::new(beta_v6.into(), UDP_PORT);
    let v4_echo = SocketAddr::new(beta_v4.into(), UDP_PORT);
    alpha.echo_until(v6_echo, "IPv6").await;
    alpha.echo_until(v4_echo, "IPv4 alias").await;
    let v6_tcp = SocketAddr::new(beta_v6.into(), TCP_PORT);
    let v4_tcp = SocketAddr::new(beta_v4.into(), TCP_PORT);
    assert!(bulk(alpha.pid, v6_tcp, 1 << 20).await.is_some());
    assert!(bulk(alpha.pid, v4_tcp, 1 << 20).await.is_some());

    // Mesh names resolve on alpha's stub.
    let answer = alpha.ask("beta.acme.example.", RecordType::AAAA).await;
    assert!(
        answer
            .answers
            .iter()
            .any(|record| record.data == RData::AAAA(beta_v6.into())),
        "{answer:?}"
    );
    let answer = alpha.ask("beta.acme.example.", RecordType::A).await;
    assert!(
        answer
            .answers
            .iter()
            .any(|record| record.data == RData::A(beta_v4.into())),
        "{answer:?}"
    );

    // Measurements over the direct path.
    let mut runs = Vec::new();
    for _ in 0..RUNS {
        let time = bulk(alpha.pid, v6_tcp, BULK).await.expect("bulk run");
        runs.push(gbps(BULK, time));
    }
    let (rtt, p99) = round_trips(&alpha, v6_echo, 1000).await;
    eprintln!(
        "direct: bulk TCP {} MiB x {RUNS}: median {:.2} Gb/s (runs {runs:.2?}); \
         UDP round trip median {rtt:.0} µs, p99 {p99:.0} µs",
        BULK >> 20,
        median(runs.clone()),
    );
    // The underlay without the tunnel, for scale: the same measurement
    // between the two namespaces' own addresses.
    let underlay_echo = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)), UDP_PORT);
    let underlay_tcp = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 2, 0, 2)), TCP_PORT);
    let mut plain = Vec::new();
    for _ in 0..RUNS {
        let time = bulk(alpha.pid, underlay_tcp, BULK)
            .await
            .expect("plain run");
        plain.push(gbps(BULK, time));
    }
    let (plain_rtt, plain_p99) = round_trips(&alpha, underlay_echo, 1000).await;
    eprintln!(
        "underlay: bulk TCP median {:.2} Gb/s (runs {plain:.2?}); \
         UDP round trip median {plain_rtt:.0} µs, p99 {plain_p99:.0} µs",
        median(plain.clone()),
    );

    // The policy narrows to TCP on one port: UDP and ICMP are dropped by
    // beta's filter, the TCP port still works.
    control
        .admin
        .set_policy(&permit(
            me_alpha.id,
            me_beta.id,
            &format!("@protocol(\"tcp\")\n@ports(\"{TCP_PORT}\")\n"),
        ))
        .await
        .unwrap();
    let deadline = Instant::now() + PATIENCE;
    while alpha
        .echo(v6_echo, Duration::from_millis(300))
        .await
        .is_some()
    {
        assert!(Instant::now() < deadline, "UDP never denied");
    }
    assert!(!alpha.ping(IpAddr::V6(beta_v6)).await, "ICMP denied");
    assert!(
        bulk(alpha.pid, v6_tcp, 1 << 20).await.is_some(),
        "TCP {TCP_PORT} allowed"
    );
    control
        .admin
        .set_policy(&permit(me_alpha.id, me_beta.id, ""))
        .await
        .unwrap();
    alpha
        .echo_until(v6_echo, "after the policy opened again")
        .await;

    // Alpha's underlay address changes (a new network): its sessions move
    // to the new address after a path check and traffic carries on.
    in_ns(
        alpha.pid,
        &["ip", "addr", "add", "10.1.1.2/24", "dev", "v1n"],
    );
    in_ns(
        alpha.pid,
        &["ip", "addr", "del", "10.1.0.2/24", "dev", "v1n"],
    );
    in_ns(
        alpha.pid,
        &["ip", "route", "replace", "default", "via", "10.1.1.1"],
    );
    let moved = Instant::now();
    alpha.echo_until(v6_echo, "after the address change").await;
    eprintln!("traffic after the address change in {:?}", moved.elapsed());

    // The direct path is blocked between the two networks: sessions time
    // out and come back through the coordinator's relay (punching cannot
    // get through either).
    run(
        "iptables",
        &[
            "-I",
            "FORWARD",
            "-s",
            "10.1.0.0/16",
            "-d",
            "10.2.0.0/16",
            "-j",
            "DROP",
        ],
    );
    run(
        "iptables",
        &[
            "-I",
            "FORWARD",
            "-s",
            "10.2.0.0/16",
            "-d",
            "10.1.0.0/16",
            "-j",
            "DROP",
        ],
    );
    assert!(
        underlay_rtt_lost(&alpha, underlay_echo).await,
        "the direct path is blocked"
    );
    let blocked = Instant::now();
    let deadline = Instant::now() + PATIENCE;
    while alpha
        .echo(v6_echo, Duration::from_millis(500))
        .await
        .is_none()
    {
        assert!(
            Instant::now() < deadline,
            "never through the relay\n--- alpha\n{}\n--- beta\n{}",
            alpha.logs(),
            beta.logs()
        );
    }
    eprintln!("traffic through the relay after {:?}", blocked.elapsed());
    let (relay_rtt, relay_p99) = round_trips(&alpha, v6_echo, 200).await;
    let relayed = bulk(alpha.pid, v6_tcp, 4 << 20)
        .await
        .expect("bulk through the relay");
    eprintln!(
        "relayed: UDP round trip median {relay_rtt:.0} µs, p99 {relay_p99:.0} µs; \
         bulk TCP 4 MiB {:.3} Gb/s (relay budget 4 MB/s per client)",
        gbps(4 << 20, relayed)
    );

    // Revoking alpha cuts its traffic at once: beta drops the pair and its
    // key (the session is closed, not left to time out), alpha's own
    // session is refused.
    let revoked = Instant::now();
    control.admin.revoke_device(me_alpha.id).await.unwrap();
    let deadline = Instant::now() + PATIENCE;
    while alpha
        .echo(v6_echo, Duration::from_millis(100))
        .await
        .is_some()
    {
        assert!(Instant::now() < deadline, "traffic never stopped");
    }
    eprintln!(
        "traffic stopped {:?} after the revocation",
        revoked.elapsed()
    );
    beta.peers_until("alpha gone", <[PeerInfo]>::is_empty).await;
    alpha
        .status_until("alpha refused", |s| {
            !matches!(s.tunnel, TunnelState::Up { .. })
        })
        .await;
    assert!(
        !beta.logs().contains("10.1."),
        "beta logged an underlay address"
    );
    assert!(
        !alpha.logs().contains("10.2."),
        "alpha logged an underlay address"
    );

    stop.store(true, Ordering::Relaxed);
    for server in servers {
        server.join().unwrap();
    }
    alpha.kill();
    beta.kill();
    control.stop().await;
}

/// Whether a round trip between the underlay addresses fails.
async fn underlay_rtt_lost(node: &Node, to: SocketAddr) -> bool {
    node.echo(to, Duration::from_millis(500)).await.is_none()
}
