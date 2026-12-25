//! What the namespace tests share: a coordinator in this namespace, client
//! service daemons each in a network namespace of its own wired to it,
//! servers inside those namespaces, and the measurements.
#![allow(
    dead_code,
    reason = "each test binary uses its own part of the shared helpers"
)]

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::AsRawFd as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::{Duration, Instant};

use acequia::cli::Cli;
use acequia_coordinator::keys::OrgKeyFile;
use acequia_coordinator::model::{Clock, SystemClock, Timestamp};
use acequia_coordinator::server::{Server, ServerConfig};
use acequia_coordinator::store::Store;
use acequia_coordinator::{Coordinator, NewInvite, NewInviteTarget};
use acequia_core::{DeviceId, OrgDomain, StaticKeypair};
use acequia_ipc::{Client, LoginState, PeerInfo, Reply, Request, SelfDevice, Status, TunnelState};
use clap::Parser as _;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};
use tokio::sync::oneshot;

pub(crate) const PATIENCE: Duration = Duration::from_secs(60);
/// TCP port the policy keeps open in the port test.
pub(crate) const TCP_PORT: u16 = 5201;
/// UDP echo port.
pub(crate) const UDP_PORT: u16 = 9999;
/// Bytes of one bulk TCP run.
pub(crate) const BULK: usize = 64 << 20;
/// Bulk runs measured.
pub(crate) const RUNS: usize = 10;

pub(crate) fn permit(from: DeviceId, to: DeviceId, annotations: &str) -> String {
    format!(
        "{annotations}permit (principal == Acequia::Device::\"{from}\", \
         action == Acequia::Action::\"connect\", \
         resource == Acequia::Device::\"{to}\");\n"
    )
}

/// Runs `program` with `args`; panics with its output when it fails.
pub(crate) fn run(program: &str, args: &[&str]) {
    let output = Command::new(program).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{program} {args:?}: {}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Runs `args` in the network namespace of `pid`.
pub(crate) fn in_ns(pid: u32, args: &[&str]) {
    let pid = pid.to_string();
    let mut all = vec!["-t", pid.as_str(), "-n", "--"];
    all.extend_from_slice(args);
    run("nsenter", &all);
}

/// Runs `f` on a thread inside the network namespace of `pid`: sockets it
/// opens belong there.
pub(crate) fn on_ns_thread<T: Send + 'static>(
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
pub(crate) async fn in_ns_thread<T: Send + 'static>(
    pid: u32,
    f: impl FnOnce() -> T + Send + 'static,
) -> T {
    tokio::task::spawn_blocking(move || on_ns_thread(pid, f).join().unwrap())
        .await
        .unwrap()
}

pub(crate) fn net_ns(pid: &str) -> Option<PathBuf> {
    std::fs::read_link(format!("/proc/{pid}/ns/net")).ok()
}

/// The coordinator's address: one host, like a server with a public
/// address, whichever way packets reach it.
pub(crate) const COORDINATOR: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 1);

/// The host's clock, moved forward by as many seconds as a test asks.
#[derive(Clone, Debug, Default)]
pub(crate) struct TestClock(Arc<AtomicI64>);

impl TestClock {
    pub(crate) fn advance(&self, by: Duration) {
        self.0
            .fetch_add(i64::try_from(by.as_secs()).unwrap(), Ordering::Relaxed);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp(SystemClock.now().0 + self.0.load(Ordering::Relaxed))
    }
}

/// The coordinator, listening on [`COORDINATOR`].
pub(crate) struct Control {
    pub(crate) admin: Arc<Coordinator<TestClock>>,
    pub(crate) clock: TestClock,
    pub(crate) port: u16,
    pub(crate) key: StaticKeypair,
    pub(crate) stop: oneshot::Sender<()>,
    pub(crate) task: tokio::task::JoinHandle<()>,
}

impl Control {
    pub(crate) async fn start(dir: &Path) -> Self {
        Self::start_at(dir, COORDINATOR, "acme.example").await
    }

    /// A coordinator of an organization of its own (`domain`), listening
    /// on `address` (which must be local to this namespace).
    pub(crate) async fn start_at(dir: &Path, address: Ipv4Addr, domain: &str) -> Self {
        Self::start_tuned(dir, address, domain, |coordinator| coordinator).await
    }

    /// [`Control::start_at`] with the coordinator changed by `tune` before
    /// it serves.
    pub(crate) async fn start_tuned(
        dir: &Path,
        address: Ipv4Addr,
        domain: &str,
        tune: impl FnOnce(Coordinator<TestClock>) -> Coordinator<TestClock>,
    ) -> Self {
        let clock = TestClock::default();
        let store = Store::connect("sqlite::memory:", 1).await.unwrap();
        store.migrate().await.unwrap();
        let key_file = OrgKeyFile::from(dir.join(format!("coordinator-{domain}")).join("org.key"));
        let admin = Arc::new(tune(
            Coordinator::init(
                store,
                OrgDomain::try_from(domain).unwrap(),
                &key_file,
                clock.clone(),
            )
            .await
            .unwrap(),
        ));
        let key = StaticKeypair::generate().unwrap();
        let server = Server::bind(
            Arc::clone(&admin),
            &key,
            ServerConfig {
                listen: SocketAddr::new(address.into(), 0),
                revision_poll: Duration::from_millis(50),
                sweep_interval: Duration::from_millis(500),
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
            clock,
            port,
            key,
            stop,
            task,
        }
    }

    pub(crate) async fn invite(&self) -> String {
        self.invite_with(acequia_coordinator::model::InviteApproval::None)
            .await
    }

    /// A one-use code whose device waits for approval or not.
    pub(crate) async fn invite_with(
        &self,
        approval: acequia_coordinator::model::InviteApproval,
    ) -> String {
        self.admin
            .create_invite(NewInvite {
                target: NewInviteTarget::RandomPlaceholder,
                max_uses: Some(1),
                ttl: Duration::from_secs(3600),
                groups: Vec::new(),
                approval,
            })
            .await
            .unwrap()
            .1
            .to_string()
    }

    pub(crate) async fn stop(self) {
        let _ = self.stop.send(());
        tokio::time::timeout(PATIENCE, self.task)
            .await
            .unwrap()
            .unwrap();
    }
}

/// One daemon process in its own network namespace (`pid` names a process
/// in it: the daemon, or after [`Node::crash`] a holder).
pub(crate) struct Node {
    pub(crate) name: &'static str,
    pub(crate) pid: u32,
    pub(crate) child: Child,
    pub(crate) run_dir: PathBuf,
    pub(crate) log: PathBuf,
    pub(crate) client: Client,
    /// Keeps the namespace alive across [`Node::restart_after_crash`].
    pub(crate) holder: Option<Child>,
    pub(crate) dir: tempfile::TempDir,
}

impl Node {
    /// Starts the daemon for subnet `10.<n>.0.0/24` and wires its namespace
    /// to this one.
    pub(crate) fn start(name: &'static str, n: u8, control: &Control) -> Self {
        Self::start_with(name, n, control, "")
    }

    /// [`Node::start`] with `extra` appended to the configuration file.
    pub(crate) fn start_with(name: &'static str, n: u8, control: &Control, extra: &str) -> Self {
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
                 [ipc]\ndirectory = \"{run}\"\n[dataplane]\nkeepalive_secs = 1\n{extra}",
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
            holder: None,
            dir,
        }
    }

    /// Kills the daemon the way a crash does (`SIGKILL`: nothing is
    /// cleaned up), keeping its namespace for [`Node::restart`].
    pub(crate) fn crash(&mut self) {
        let pid = self.pid.to_string();
        let holder = Command::new("nsenter")
            .args(["-t", &pid, "-n", "--", "sleep", "3600"])
            .spawn()
            .unwrap();
        let ours = net_ns(&pid);
        let deadline = Instant::now() + PATIENCE;
        while net_ns(&holder.id().to_string()) != ours {
            assert!(Instant::now() < deadline, "the holder never entered");
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        self.pid = holder.id();
        if let Some(mut previous) = self.holder.replace(holder) {
            let _ = previous.kill();
            let _ = previous.wait();
        }
    }

    /// Starts the daemon again after [`Node::crash`], in the same
    /// namespace with the same configuration and state directory.
    pub(crate) fn restart(&mut self) {
        let log = File::options().append(true).open(&self.log).unwrap();
        let holder_pid = self.pid.to_string();
        self.child = Command::new("nsenter")
            .args(["-t", &holder_pid, "-n", "--"])
            .arg(env!("CARGO_BIN_EXE_acequia-service"))
            .arg("--config")
            .arg(self.dir.path().join("config.toml"))
            .arg("--state-dir")
            .arg(self.dir.path().join("state"))
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
    }

    pub(crate) async fn cli(&self, args: &[&str]) -> String {
        let mut line = vec![
            "acequia".to_owned(),
            "--socket-dir".to_owned(),
            self.run_dir.display().to_string(),
        ];
        line.extend(args.iter().map(|arg| (*arg).to_owned()));
        tokio::task::spawn_blocking(move || {
            let mut out = Vec::new();
            acequia::cli::run(Cli::parse_from(line), &mut out)
                .map(|()| String::from_utf8(out).unwrap())
        })
        .await
        .unwrap()
        .unwrap_or_else(|error| panic!("{}: {error:?}\n{}", self.name, self.logs()))
    }

    pub(crate) async fn request(&self, request: Request) -> Reply {
        let client = self.client.clone();
        tokio::task::spawn_blocking(move || client.request(&request))
            .await
            .unwrap()
            .unwrap()
    }

    pub(crate) async fn status(&self) -> Status {
        match self.request(Request::Status).await {
            Reply::Status(status) => *status,
            other => panic!("{other:?}"),
        }
    }

    pub(crate) async fn peers(&self) -> Vec<PeerInfo> {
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
    pub(crate) async fn login(&self, control: &Control) -> SelfDevice {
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

    pub(crate) async fn status_until(&self, what: &str, done: impl Fn(&Status) -> bool) -> Status {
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

    pub(crate) async fn peers_until(
        &self,
        what: &str,
        done: impl Fn(&[PeerInfo]) -> bool,
    ) -> Vec<PeerInfo> {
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

    pub(crate) fn logs(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    /// Asks the stub on the tunnel for `name`.
    pub(crate) async fn ask(&self, name: &str, qtype: RecordType) -> Message {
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

    pub(crate) async fn ping(&self, to: IpAddr) -> bool {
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
    pub(crate) async fn echo(&self, to: SocketAddr, wait: Duration) -> Option<Duration> {
        in_ns_thread(self.pid, move || udp_round_trip(to, wait)).await
    }

    /// Echo round trips until one succeeds, within `PATIENCE`.
    pub(crate) async fn echo_until(&self, to: SocketAddr, what: &str) -> Duration {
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

    /// Stops the daemon now; dropping the node does the same.
    pub(crate) fn kill(self) {
        drop(self);
    }
}

impl Drop for Node {
    /// A test that fails leaves no daemon behind.
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(mut holder) = self.holder.take() {
            let _ = holder.kill();
            let _ = holder.wait();
        }
    }
}

pub(crate) fn udp_round_trip(to: SocketAddr, wait: Duration) -> Option<Duration> {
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
pub(crate) fn serve(pid: u32, stop: Arc<AtomicBool>) -> Vec<std::thread::JoinHandle<()>> {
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
pub(crate) async fn bulk(pid: u32, to: SocketAddr, bytes: usize) -> Option<Duration> {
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

pub(crate) fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    values[values.len() / 2]
}

pub(crate) fn gbps(bytes: usize, time: Duration) -> f64 {
    #[expect(clippy::cast_precision_loss, reason = "a rate for humans")]
    let bits = bytes as f64 * 8.0;
    bits / time.as_secs_f64() / 1e9
}

/// `samples` UDP round trips; the median and the 99th percentile in
/// microseconds.
pub(crate) async fn round_trips(node: &Node, to: SocketAddr, samples: usize) -> (f64, f64) {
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
