//! How long traffic between two devices waits, over a network with delay:
//! the first packet when the direct path works and when only the relay
//! does, and the outage when a direct path dies under a session.
//!
//! ```text
//!   alpha ns  ── 10 ms ──  this ns (router, coordinator, relay)  ── 10 ms ──  beta ns
//! ```
//!
//! Prints one `LAB` line per measurement and compares nothing: run it
//! with `just latency-lab` before and after a change. Timers are the ones
//! of a real installation, not the short ones of the other tests.
#![cfg(target_os = "linux")]
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

mod mesh;

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use acequia_core::DeviceId;
use acequia_ipc::PeerPath;

use self::mesh::{COORDINATOR, Control, Node, PATIENCE, UDP_PORT, in_ns, permit, run, serve};

/// One way between a device and the router.
const DELAY: &str = "10ms";
/// Longest wait for a first packet's answer.
const FIRST: Duration = Duration::from_secs(20);
/// Port of the uploads over a full link.
const UPLOADS: &str = "5301";
/// A pause longer than every timeout of a session.
const REST: Duration = Duration::from_secs(60);

/// Drops everything between the two devices' networks while it lives, as
/// silently as a NAT without a mapping.
struct Blocked;

impl Blocked {
    const RULES: [[&str; 6]; 2] = [
        ["-s", "10.1.0.0/16", "-d", "10.2.0.0/16", "-j", "DROP"],
        ["-s", "10.2.0.0/16", "-d", "10.1.0.0/16", "-j", "DROP"],
    ];

    fn start() -> Self {
        for rule in Self::RULES {
            run("iptables", &[&["-I", "FORWARD"][..], &rule[..]].concat());
        }
        Self
    }
}

impl Drop for Blocked {
    fn drop(&mut self) {
        for rule in Self::RULES {
            // Not `run`: a panic while a failed test unwinds would abort.
            let _ = std::process::Command::new("iptables")
                .args(["-D", "FORWARD"])
                .args(rule)
                .status();
        }
    }
}

struct Lab {
    control: Control,
    alpha: Node,
    beta: Node,
    beta_id: DeviceId,
    echo: SocketAddr,
}

impl Lab {
    async fn start(dir: &std::path::Path) -> Self {
        run("ip", &["link", "set", "lo", "up"]);
        let coordinator = format!("{COORDINATOR}/32");
        run("ip", &["addr", "replace", &coordinator, "dev", "lo"]);
        std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
        let control = Control::start(dir).await;
        let alpha = Node::start("alpha", 1, &control);
        let beta = Node::start("beta", 2, &control);
        let me_alpha = alpha.login(&control).await;
        let me_beta = beta.login(&control).await;
        control
            .admin
            .set_policy(&permit(me_alpha.id, me_beta.id, ""))
            .await
            .unwrap();
        for (node, n) in [(&alpha, 1), (&beta, 2)] {
            let (outer, inner) = (format!("v{n}o"), format!("v{n}n"));
            let netem = ["root", "netem", "delay", DELAY];
            run(
                "tc",
                &[&["qdisc", "add", "dev", &outer][..], &netem[..]].concat(),
            );
            in_ns(
                node.pid,
                &[&["tc", "qdisc", "add", "dev", &inner][..], &netem[..]].concat(),
            );
        }
        Self {
            control,
            alpha,
            beta,
            beta_id: me_beta.id,
            echo: SocketAddr::new(me_beta.ipv6.into(), UDP_PORT),
        }
    }

    /// Both daemons start over: no session is left on either side.
    async fn restart(&mut self) {
        self.alpha.crash();
        self.beta.crash();
        self.beta.restart();
        self.alpha.restart();
        // The other end may still be listed online from before.
        tokio::time::sleep(Duration::from_secs(3)).await;
        let beta = self.beta_id;
        self.alpha
            .peers_until("beta online", |peers| {
                peers.iter().any(|peer| peer.id == beta && peer.online)
            })
            .await;
    }

    async fn path(&self) -> Option<PeerPath> {
        let peers = self.alpha.peers().await;
        peers
            .iter()
            .find(|peer| peer.id == self.beta_id)
            .map(|peer| peer.path)
    }

    async fn first(&self) -> Option<Duration> {
        self.alpha.echo(self.echo, FIRST).await
    }

    /// Cuts the direct path and waits until traffic flows again.
    async fn outage(&self) -> (Duration, Blocked) {
        let blocked = Blocked::start();
        let started = Instant::now();
        while self
            .alpha
            .echo(self.echo, Duration::from_millis(200))
            .await
            .is_none()
        {
            assert!(started.elapsed() < PATIENCE, "{}", self.alpha.logs());
        }
        (started.elapsed(), blocked)
    }

    async fn until_direct(&self) {
        let started = Instant::now();
        while self.path().await != Some(PeerPath::Direct) {
            assert!(started.elapsed() < PATIENCE * 3, "never direct");
            let _ = self.alpha.echo(self.echo, Duration::from_millis(200)).await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// Packets the router has forwarded to and from alpha.
fn packets() -> u64 {
    let table = std::fs::read_to_string("/proc/thread-self/net/dev").unwrap();
    let line = table
        .lines()
        .find_map(|line| line.trim().strip_prefix("v1o:"))
        .unwrap();
    let fields: Vec<u64> = line
        .split_whitespace()
        .map(|field| field.parse().unwrap())
        .collect();
    fields[1] + fields[9]
}

fn report(what: &str, samples: &[Duration]) {
    let mut sorted = samples.to_vec();
    sorted.sort();
    let median = sorted.get(sorted.len() / 2);
    eprintln!("LAB {what}: median {median:.2?} of {samples:.2?}");
}

/// Repetitions of each measurement.
fn runs() -> usize {
    std::env::var("LAB_RUNS").map_or(5, |runs| runs.parse().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, needs CAP_NET_ADMIN: run with `just latency-lab`"]
async fn the_direct_path_works() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::start(dir.path()).await;
    let stop = Arc::new(AtomicBool::new(false));

    let (mut direct, mut warm, mut died) = (Vec::new(), Vec::new(), Vec::new());
    let mut rested = None;
    for _ in 0..runs() {
        lab.restart().await;
        let servers = serve(lab.beta.pid, Arc::clone(&stop));
        direct.push(lab.first().await.expect("a direct answer"));
        assert_eq!(lab.path().await, Some(PeerPath::Direct));
        warm.push(lab.first().await.expect("an answer"));
        if rested.is_none() {
            tokio::time::sleep(REST).await;
            rested = lab.first().await;
        }
        let (outage, _blocked) = lab.outage().await;
        died.push(outage);
        stop.store(true, Ordering::Relaxed);
        for server in servers {
            server.join().unwrap();
        }
        stop.store(false, Ordering::Relaxed);
    }
    report("first packet, direct path", &direct);
    report("next packet", &warm);
    report("packet after a rest", rested.as_slice());
    report("outage, session opened directly", &died);

    lab.alpha.kill();
    lab.beta.kill();
    lab.control.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, needs CAP_NET_ADMIN: run with `just latency-lab`"]
async fn only_the_relay_works_at_first() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::start(dir.path()).await;
    let stop = Arc::new(AtomicBool::new(false));

    let (mut relayed, mut died) = (Vec::new(), Vec::new());
    let mut idle = 0;
    for _ in 0..runs() {
        let blocked = Blocked::start();
        lab.restart().await;
        let servers = serve(lab.beta.pid, Arc::clone(&stop));
        relayed.push(lab.first().await.expect("a relayed answer"));
        drop(blocked);
        lab.until_direct().await;
        if idle == 0 {
            tokio::time::sleep(Duration::from_secs(5)).await;
            let before = packets();
            tokio::time::sleep(Duration::from_secs(30)).await;
            idle = packets() - before;
        }
        let (outage, _blocked) = lab.outage().await;
        died.push(outage);
        stop.store(true, Ordering::Relaxed);
        for server in servers {
            server.join().unwrap();
        }
        stop.store(false, Ordering::Relaxed);
    }
    report("first packet, only the relay works", &relayed);
    report("outage, session moved from the relay", &died);
    eprintln!("LAB packets of an idle device in 30 s: {idle}");

    lab.alpha.kill();
    lab.beta.kill();
    lab.control.stop().await;
}

/// Uploads through links that they fill, and what else waits meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, needs CAP_NET_ADMIN: run with `just latency-lab`"]
async fn a_full_link() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::start(dir.path()).await;
    lab.restart().await;
    let stop = Arc::new(AtomicBool::new(false));
    let servers = serve(lab.beta.pid, Arc::clone(&stop));
    lab.first().await.expect("a direct answer");
    let iperf = |pid: u32, args: &[&str]| {
        std::process::Command::new("nsenter")
            .args(["-t", &pid.to_string(), "-n", "--", "iperf3"])
            .args(args)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    };
    let mut server = iperf(lab.beta.pid, &["-s", "-p", UPLOADS]);
    let to = lab.echo.ip().to_string();

    // With a tenth of a second of queue, and alpha's own 10 ms of delay gone.
    for rate in ["20mbit", "200mbit"] {
        let slow = [
            "tc", "qdisc", "replace", "dev", "v1n", "root", "tbf", "rate", rate, "burst", "64k",
            "latency", "100ms",
        ];
        in_ns(lab.alpha.pid, &slow);
        for streams in ["1", "8"] {
            let upload = iperf(
                lab.alpha.pid,
                &[
                    "-c",
                    &to,
                    "-p",
                    UPLOADS,
                    "--connect-timeout",
                    "5000",
                    "-t",
                    "10",
                    "-O",
                    "2",
                    "-P",
                    streams,
                    "-f",
                    "m",
                ],
            );
            tokio::time::sleep(Duration::from_secs(3)).await;
            let mut waits = Vec::new();
            let measured = Instant::now();
            while measured.elapsed() < Duration::from_secs(7) {
                waits.push(lab.alpha.echo(lab.echo, Duration::from_secs(1)).await);
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let out = tokio::task::spawn_blocking(move || upload.wait_with_output().unwrap())
                .await
                .unwrap();
            let out = String::from_utf8(out.stdout).unwrap();
            let received = out.lines().rfind(|line| line.contains("receiver")).unwrap();
            let lost = waits.iter().filter(|wait| wait.is_none()).count();
            let mut waits: Vec<_> = waits.into_iter().flatten().collect();
            waits.sort();
            eprintln!(
                "LAB {streams} uploads over {rate}: round trip median {:.1?}, 95% {:.1?}, lost {lost}; {received}",
                waits[waits.len() / 2],
                waits[waits.len() * 95 / 100],
            );
        }
    }

    server.kill().unwrap();
    server.wait().unwrap();
    stop.store(true, Ordering::Relaxed);
    for server in servers {
        server.join().unwrap();
    }
    lab.alpha.kill();
    lab.beta.kill();
    lab.control.stop().await;
}

/// Traffic nobody answers over a path that loses one packet in ten per
/// link: the case most easily taken for a dead path.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "a measurement, needs CAP_NET_ADMIN: run with `just latency-lab`"]
async fn a_lossy_path_is_kept() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::start(dir.path()).await;
    lab.restart().await;
    let stop = Arc::new(AtomicBool::new(false));
    let servers = serve(lab.beta.pid, Arc::clone(&stop));
    lab.first().await.expect("a direct answer");

    tokio::time::sleep(Duration::from_secs(5)).await;
    let before = packets();
    tokio::time::sleep(Duration::from_secs(60)).await;
    eprintln!(
        "LAB packets of an idle device in 60 s: {}",
        packets() - before
    );

    for (node, n) in [(&lab.alpha, 1), (&lab.beta, 2)] {
        let (outer, inner) = (format!("v{n}o"), format!("v{n}n"));
        let lossy = ["root", "netem", "delay", DELAY, "loss", "10%"];
        run(
            "tc",
            &[&["qdisc", "replace", "dev", &outer][..], &lossy[..]].concat(),
        );
        in_ns(
            node.pid,
            &[&["tc", "qdisc", "replace", "dev", &inner][..], &lossy[..]].concat(),
        );
    }
    let quiet = SocketAddr::new(lab.echo.ip(), UDP_PORT + 1);
    let sink = mesh::on_ns_thread(lab.beta.pid, move || {
        std::net::UdpSocket::bind(quiet).unwrap()
    })
    .join()
    .unwrap();
    let timed_out = |node: &Node| node.logs().matches("peer timed out").count();
    let before = timed_out(&lab.alpha) + timed_out(&lab.beta);
    mesh::in_ns_thread(lab.alpha.pid, move || {
        let socket = std::net::UdpSocket::bind("[::]:0").unwrap();
        for _ in 0..3000 {
            socket.send_to(b"one way", quiet).unwrap();
            std::thread::sleep(Duration::from_millis(20));
        }
    })
    .await;
    drop(sink);
    let dropped = timed_out(&lab.alpha) + timed_out(&lab.beta) - before;
    eprintln!("LAB sessions given up in 60 s of one-way traffic at 10% loss per link: {dropped}");

    stop.store(true, Ordering::Relaxed);
    for server in servers {
        server.join().unwrap();
    }
    lab.alpha.kill();
    lab.beta.kill();
    lab.control.stop().await;
}
