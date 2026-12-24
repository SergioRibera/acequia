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

mod mesh;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use acequia_coordinator::model::InviteApproval;
use acequia_ipc::{LoginState, PeerInfo, PeerPath, Reply, Request, SessionState, TunnelState};
use hickory_proto::rr::{RData, RecordType};

use self::mesh::{
    BULK, COORDINATOR, Control, Node, PATIENCE, RUNS, TCP_PORT, UDP_PORT, bulk, gbps, in_ns,
    median, permit, round_trips, run, serve,
};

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
        &["addr", "replace", &format!("{COORDINATOR}/32"), "dev", "lo"],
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

    // The service's own echo crosses the direct path; the peer list shows
    // its owner, the path and, once the data plane measured it, the round
    // trip.
    let out = alpha.cli(&["ping", "beta"]).await;
    assert!(
        out.contains("answered in") && out.contains("direct"),
        "{out}"
    );
    let deadline = Instant::now() + PATIENCE;
    loop {
        let peers = alpha.peers().await;
        let seen = peers.iter().find(|peer| peer.id == me_beta.id).unwrap();
        assert!(seen.owner.is_some(), "{seen:?}");
        assert_eq!(seen.path, PeerPath::Direct, "{seen:?}");
        if seen.rtt.is_some() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no round trip measured: {seen:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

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
    match alpha.request(Request::Ping { peer: me_beta.id }).await {
        Reply::Pong(pong) => assert_eq!(pong.rtt, None, "the service's echo is denied too"),
        other => panic!("{other:?}"),
    }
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

/// A device joining with an invitation that requires approval registers
/// and waits: connected to the coordinator, no peer, no traffic, the state
/// and the CLI say so; once an admin approves it, the tunnel comes up and
/// traffic flows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn a_device_waits_for_approval_before_it_joins() {
    let dir = tempfile::tempdir().unwrap();
    run("ip", &["link", "set", "lo", "up"]);
    run(
        "ip",
        &["addr", "replace", &format!("{COORDINATOR}/32"), "dev", "lo"],
    );
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    let control = Control::start(dir.path()).await;
    let gamma = Node::start("gamma", 3, &control);
    let delta = Node::start("delta", 4, &control);
    let me_gamma = gamma.login(&control).await;

    let deadline = Instant::now() + PATIENCE;
    while !delta.run_dir.read_dir().unwrap().any(|_| true) {
        assert!(Instant::now() < deadline, "delta never served IPC");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let code = control.invite_with(InviteApproval::Required).await;
    let out = delta.cli(&["login", &code]).await;
    assert_eq!(out, "logged in as delta.acme.example\n");
    let status = delta
        .status_until("waiting for approval", |s| {
            s.session == SessionState::PendingApproval
        })
        .await;
    let LoginState::LoggedIn(me_delta) = status.login else {
        panic!("{:?}", status.login)
    };
    assert!(
        delta
            .cli(&["status"])
            .await
            .contains("waiting for approval"),
        "{}",
        delta.logs()
    );
    let pending = control.admin.pending_devices().await.unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].0.id, me_delta.id);

    // Delta may connect to gamma once it is part of the network.
    control
        .admin
        .set_policy(&permit(me_delta.id, me_gamma.id, ""))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(delta.peers().await.is_empty(), "a waiting device got peers");
    assert_eq!(delta.status().await.session, SessionState::PendingApproval);
    assert!(!delta.ping(IpAddr::V6(me_gamma.ipv6)).await);

    control.admin.approve_device(me_delta.id).await.unwrap();
    delta
        .status_until("approved, tunnel up", |s| {
            s.session == SessionState::Connected && matches!(s.tunnel, TunnelState::Up { .. })
        })
        .await;
    delta
        .peers_until("gamma in the netmap", |peers| {
            peers
                .iter()
                .any(|peer| peer.id == me_gamma.id && peer.online)
        })
        .await;
    let deadline = Instant::now() + PATIENCE;
    while !delta.ping(IpAddr::V6(me_gamma.ipv6)).await {
        assert!(Instant::now() < deadline, "{}", delta.logs());
    }

    gamma.kill();
    delta.kill();
    control.stop().await;
}

/// A source NAT rule towards the coordinator, removed on drop: the other
/// tests of the recipe run in the same network namespace.
struct SourceNat([String; 10]);

impl SourceNat {
    fn add(lan: &str, coordinator: &str, public: &str) -> Self {
        let rule = Self(
            [
                "-s",
                lan,
                "-d",
                coordinator,
                "-p",
                "udp",
                "-j",
                "SNAT",
                "--to-source",
                public,
            ]
            .map(str::to_owned),
        );
        run("iptables", &rule.args("-A"));
        rule
    }

    fn args<'a>(&'a self, action: &'a str) -> Vec<&'a str> {
        let mut args = vec!["-t", "nat", action, "INPUT"];
        args.extend(self.0.iter().map(String::as_str));
        args
    }
}

impl Drop for SourceNat {
    fn drop(&mut self) {
        // Not `run`: a panic while a failed test unwinds would abort.
        let _ = std::process::Command::new("iptables")
            .args(self.args("-D"))
            .status();
    }
}

/// Two devices of one LAN behind a NAT without hairpin, the coordinator
/// outside: the relay sees both at one public address that leads nowhere
/// from inside. Beta's firewall drops what it did not ask for, so alpha's
/// dials fail and the session starts through the relay; both daemons then
/// probe the addresses the other reported and the session moves to the LAN.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn a_relayed_session_moves_to_the_lan() {
    const PUBLIC: &str = "203.0.113.9";
    let dir = tempfile::tempdir().unwrap();
    run("ip", &["link", "set", "lo", "up"]);
    let coordinator = format!("{COORDINATOR}/32");
    run("ip", &["addr", "replace", &coordinator, "dev", "lo"]);
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    let _nat = ["10.5.0.0/16", "10.6.0.0/16"].map(|lan| SourceNat::add(lan, &coordinator, PUBLIC));
    let control = Control::start(dir.path()).await;
    let alpha = Node::start("alpha", 5, &control);
    let beta = Node::start("beta", 6, &control);
    // Somewhere for answers to the public address to be routed before the
    // NAT rewrites them, and where nothing answers for it.
    run("ip", &["route", "replace", PUBLIC, "dev", "v5o"]);
    for rule in [
        &[
            "-m",
            "conntrack",
            "--ctstate",
            "ESTABLISHED,RELATED",
            "-j",
            "ACCEPT",
        ][..],
        &["-j", "DROP"][..],
    ] {
        let mut args = vec!["iptables", "-A", "INPUT", "-i", "v6n", "-p", "udp"];
        args.extend_from_slice(rule);
        in_ns(beta.pid, &args);
    }
    let me_alpha = alpha.login(&control).await;
    let me_beta = beta.login(&control).await;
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
    let beta_v6 = peers[0].ipv6;
    let stop = Arc::new(AtomicBool::new(false));
    let servers = serve(beta.pid, Arc::clone(&stop));

    let echo = SocketAddr::new(beta_v6.into(), UDP_PORT);
    alpha.echo_until(echo, "through the relay").await;
    let counters = alpha.cli(&["status", "--metrics"]).await;
    eprintln!("{counters}");
    let up = Instant::now();
    let on_the_lan = |id| {
        move |peers: &[PeerInfo]| {
            peers
                .iter()
                .any(|peer| peer.id == id && peer.path == PeerPath::Direct)
        }
    };
    alpha
        .peers_until("beta on the LAN", on_the_lan(me_beta.id))
        .await;
    beta.peers_until("alpha on the LAN", on_the_lan(me_alpha.id))
        .await;
    let moved = up.elapsed();
    eprintln!("relayed session on the LAN after {moved:?}");
    assert!(moved < Duration::from_secs(10), "{moved:?}");
    let (rtt, p99) = round_trips(&alpha, echo, 200).await;
    eprintln!("on the LAN: UDP round trip median {rtt:.0} µs, p99 {p99:.0} µs");

    stop.store(true, Ordering::Relaxed);
    for server in servers {
        server.join().unwrap();
    }
    alpha.kill();
    beta.kill();
    control.stop().await;
}

/// Both devices may open connections to the other. Whoever talks first,
/// the other gets in too; and a device that restarted, which forgot who had
/// connected to it, is reached again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn each_side_opens_connections_whoever_talked_first() {
    let dir = tempfile::tempdir().unwrap();
    run("ip", &["link", "set", "lo", "up"]);
    run(
        "ip",
        &["addr", "replace", &format!("{COORDINATOR}/32"), "dev", "lo"],
    );
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    let control = Control::start(dir.path()).await;
    let alpha = Node::start("alpha", 1, &control);
    let mut beta = Node::start("beta", 2, &control);
    let me_alpha = alpha.login(&control).await;
    let me_beta = beta.login(&control).await;
    control
        .admin
        .set_policy(&format!(
            "{}\n{}",
            permit(me_alpha.id, me_beta.id, ""),
            permit(me_beta.id, me_alpha.id, "")
        ))
        .await
        .unwrap();
    let address = async |node: &Node, of| {
        let peers = node
            .peers_until("the other device online", |peers| {
                peers.iter().any(|peer| peer.id == of && peer.online)
            })
            .await;
        IpAddr::V6(peers.into_iter().find(|peer| peer.id == of).unwrap().ipv6)
    };
    let beta_v6 = address(&alpha, me_beta.id).await;
    let alpha_v6 = address(&beta, me_alpha.id).await;

    assert!(alpha.ping(beta_v6).await, "{}", alpha.logs());
    assert!(
        beta.ping(alpha_v6).await,
        "beta answered alpha first\n--- alpha\n{}\n--- beta\n{}",
        alpha.logs(),
        beta.logs()
    );
    assert!(alpha.ping(beta_v6).await, "{}", alpha.logs());

    beta.crash();
    beta.restart();
    let deadline = Instant::now() + PATIENCE;
    while !alpha.ping(beta_v6).await {
        assert!(
            Instant::now() < deadline,
            "beta restarted and never let alpha in\n--- alpha\n{}\n--- beta\n{}",
            alpha.logs(),
            beta.logs()
        );
    }
    assert!(beta.ping(alpha_v6).await, "{}", beta.logs());

    alpha.kill();
    beta.kill();
    control.stop().await;
}

/// Two devices whose IPv4 way is only the relay (a carrier's NAT) and that
/// both have IPv6 talk directly over it, though the coordinator is on IPv4;
/// without IPv6 the relay carries them again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn ipv6_is_the_direct_way_when_ipv4_has_none() {
    const ALPHA_V6: &str = "2a0f:aaaa:1::2/64";
    const BETA_V6: &str = "2a0f:aaaa:2::2/64";
    let dir = tempfile::tempdir().unwrap();
    run("ip", &["link", "set", "lo", "up"]);
    run(
        "ip",
        &["addr", "replace", &format!("{COORDINATOR}/32"), "dev", "lo"],
    );
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1").unwrap();
    let forwarding = |program: &str, action: &str| {
        run(
            program,
            &[action, "FORWARD", "-i", "v7o", "-o", "v8o", "-j", "DROP"],
        );
        run(
            program,
            &[action, "FORWARD", "-i", "v8o", "-o", "v7o", "-j", "DROP"],
        );
    };
    let control = Control::start(dir.path()).await;
    let alpha = Node::start("alpha", 7, &control);
    let beta = Node::start("beta", 8, &control);
    for (node, n, address) in [(&alpha, 7, ALPHA_V6), (&beta, 8, BETA_V6)] {
        let gateway = address.replace("::2/64", "::1");
        let (outer, inner) = (format!("v{n}o"), format!("v{n}n"));
        run(
            "ip",
            &[
                "addr",
                "add",
                &format!("{gateway}/64"),
                "dev",
                &outer,
                "nodad",
            ],
        );
        in_ns(
            node.pid,
            &["ip", "addr", "add", address, "dev", &inner, "nodad"],
        );
        in_ns(
            node.pid,
            &["ip", "-6", "route", "add", "default", "via", &gateway],
        );
    }
    forwarding("iptables", "-A");
    let me_alpha = alpha.login(&control).await;
    let me_beta = beta.login(&control).await;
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
    let beta_v6 = IpAddr::V6(
        peers
            .iter()
            .find(|peer| peer.id == me_beta.id)
            .unwrap()
            .ipv6,
    );

    assert!(alpha.ping(beta_v6).await, "{}", alpha.logs());
    alpha
        .peers_until("a direct path", |peers| {
            peers
                .iter()
                .any(|peer| peer.id == me_beta.id && peer.path == PeerPath::Direct)
        })
        .await;

    forwarding("ip6tables", "-A");
    let deadline = Instant::now() + PATIENCE;
    while !alpha.ping(beta_v6).await {
        assert!(Instant::now() < deadline, "the relay never took over");
    }
    let peers = alpha.peers().await;
    let seen = peers.iter().find(|peer| peer.id == me_beta.id).unwrap();
    assert_ne!(seen.path, PeerPath::Direct, "{seen:?}");

    forwarding("ip6tables", "-D");
    forwarding("iptables", "-D");
    drop((alpha, beta));
    control.stop().await;
}
