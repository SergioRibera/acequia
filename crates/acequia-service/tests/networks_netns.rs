//! Several saved networks end to end: two coordinators of two
//! organizations in this namespace, the real client service daemon in its
//! own network namespace joining both, and one peer in each:
//!
//! ```text
//!   laptop ns 10.4.0.2 ─┐                 coordinator acme.example 10.255.0.1
//!   alpha ns  10.5.0.2 ─┼─ this ns ─────  coordinator home.example 10.255.0.2
//!   beta ns   10.6.0.2 ─┘                 public echo 192.0.2.1
//! ```
//!
//! Checked: the laptop joins `acme.example`, then adds `home.example`
//! without switching; names of the dormant network get NXDOMAIN from the
//! stub and are never forwarded; traffic reaches only the active
//! network's peer, both ways round as the laptop switches back and forth
//! (the interface stays, its addresses move); the exit node of
//! `acme.example` is used with the kill switch, a switch away asks for
//! confirmation, goes direct in `home.example` and the exit node is used
//! again on the way back; a switch to a coordinator that does not answer
//! shows as unreachable while the kill switch keeps internet blocked, and
//! cancelling goes back; removing `home.example` with "Dar de baja"
//! revokes the device on its coordinator.
//!
//! Needs what `mesh_netns` needs (`just test-netns`) plus `nft` or
//! `iptables` on the exit node's side.
#![cfg(target_os = "linux")]
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

mod mesh;

use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use acequia_core::control::admin::Change;
use acequia_core::{DeviceId, InviteCode, InviteLink, OrgName};
use acequia_ipc::{
    ExitUse, NetworkState, Reply, Request, SwitchConfirmation, SwitchStep, TunnelState,
};
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::RecordType;

use self::mesh::{COORDINATOR, Control, Node, PATIENCE, UDP_PORT, in_ns_thread, permit, run};

const HOME: Ipv4Addr = Ipv4Addr::new(10, 255, 0, 2);
const PUBLIC: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const ECHO_PORT: u16 = 7777;

fn use_exit(from: DeviceId, exit: DeviceId) -> String {
    format!(
        "permit (principal == Acequia::Device::\"{from}\", \
         action == Acequia::Action::\"use_exit\", \
         resource == Acequia::Device::\"{exit}\");\n"
    )
}

/// An invite link of `control`'s organization, listening on `address`.
async fn link(control: &Control, address: Ipv4Addr, name: &str) -> String {
    let code: InviteCode = control.invite().await.parse().unwrap();
    InviteLink::new(
        code,
        Some(OrgName::try_from(name).unwrap()),
        control.admin.domain().clone(),
        control.admin.org_key(),
        vec![format!("{address}:{}", control.port).parse().unwrap()],
        control.key.coordinator_key(),
    )
    .unwrap()
    .to_string()
}

/// A UDP server in this namespace answering with the source it saw.
fn echo_source(stop: Arc<AtomicBool>) -> std::thread::JoinHandle<()> {
    std::thread::Builder::new()
        .name("public-echo".to_owned())
        .spawn(move || {
            let socket = UdpSocket::bind((PUBLIC, ECHO_PORT)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            let mut buf = [0u8; 2048];
            while !stop.load(Ordering::Relaxed) {
                if let Ok((len, from)) = socket.recv_from(&mut buf) {
                    let mut reply = format!("{}|", from.ip()).into_bytes();
                    reply.extend_from_slice(&buf[..len]);
                    let _ = socket.send_to(&reply, from);
                }
            }
        })
        .unwrap()
}

/// What the public echo server saw as the source of one datagram from
/// `node`, within `wait`.
async fn seen_from(node: &Node, wait: Duration) -> Option<IpAddr> {
    in_ns_thread(node.pid, move || {
        let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
        socket.set_read_timeout(Some(wait)).unwrap();
        socket
            .send_to(b"who", SocketAddr::new(PUBLIC.into(), ECHO_PORT))
            .ok()?;
        let mut buf = [0u8; 128];
        let (len, _) = socket.recv_from(&mut buf).ok()?;
        let text = String::from_utf8_lossy(&buf[..len]).into_owned();
        text.strip_suffix("|who")?.parse().ok()
    })
    .await
}

async fn seen_until(node: &Node, expected: Option<IpAddr>, what: &str) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let seen = seen_from(node, Duration::from_millis(500)).await;
        if seen == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{}: {what}: seen as {seen:?}, expected {expected:?}\n{}",
            node.name,
            node.logs()
        );
    }
}

/// Waits until `node`'s IPC answers.
async fn serving(node: &Node) {
    let deadline = Instant::now() + PATIENCE;
    while !node.run_dir.read_dir().unwrap().any(|_| true) {
        assert!(Instant::now() < deadline, "{} never served IPC", node.name);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn networks(node: &Node) -> acequia_ipc::Networks {
    match node.request(Request::Networks).await {
        Reply::Networks(networks) => *networks,
        other => panic!("{other:?}"),
    }
}

/// The address the echo server reaches `peer` at: its overlay IPv6.
fn echo_at(peer: DeviceId) -> SocketAddr {
    SocketAddr::new(
        IpAddr::V6(acequia_core::OrgPrefix::device_address(peer)),
        UDP_PORT,
    )
}

async fn forwarded(node: &Node) -> u64 {
    match node.request(Request::Dns).await {
        Reply::Dns(dns) => dns.stats.forwarded,
        other => panic!("{other:?}"),
    }
}

/// The stub keeps names of a saved network that is not active to itself.
async fn held_back(node: &Node, name: &str) {
    let before = forwarded(node).await;
    let answer = node.ask(name, RecordType::A).await;
    assert_eq!(
        answer.metadata.response_code,
        ResponseCode::NXDomain,
        "{name}: {answer:?}"
    );
    assert_eq!(forwarded(node).await, before, "{name} was forwarded");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end scenario: each step starts from the previous one's state"
)]
async fn a_device_switches_between_two_organizations() {
    let dir = tempfile::tempdir().unwrap();
    run("ip", &["link", "set", "lo", "up"]);
    for address in [COORDINATOR, HOME, PUBLIC] {
        run(
            "ip",
            &["addr", "replace", &format!("{address}/32"), "dev", "lo"],
        );
    }
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    let work = Control::start(dir.path()).await;
    let home = Control::start_at(dir.path(), HOME, "home.example").await;
    let laptop = Node::start_with("laptop", 4, &work, "[exit]\nkill_switch = true\n");
    let alpha = Node::start_with(
        "alpha",
        5,
        &work,
        "[exit]\nenabled = true\nallowed_private = [\"192.0.2.0/24\"]\n",
    );
    let beta = Node::start("beta", 6, &home);
    let stop = Arc::new(AtomicBool::new(false));
    let mut servers = vec![echo_source(Arc::clone(&stop))];
    servers.extend(mesh::serve(alpha.pid, Arc::clone(&stop)));
    servers.extend(mesh::serve(beta.pid, Arc::clone(&stop)));

    let me = laptop.login(&work).await;
    let me_alpha = alpha.login(&work).await;
    serving(&beta).await;
    let beta_link = link(&home, HOME, "Casa").await;
    assert_eq!(
        beta.cli(&["login", &beta_link]).await.lines().last(),
        Some("logged in as beta.home.example")
    );
    let me_beta = beta
        .status_until("beta up", |s| matches!(s.tunnel, TunnelState::Up { .. }))
        .await;
    let acequia_ipc::LoginState::LoggedIn(me_beta) = me_beta.login else {
        panic!("beta logged in");
    };

    // acme.example: the laptop and alpha reach each other; alpha is an
    // exit node the laptop may use.
    assert_eq!(
        alpha.cli(&["exit", "advertise", "--region", "fra"]).await,
        "advertised; a network admin has to approve it\n"
    );
    work.admin
        .apply_as_operator(Change::ExitNodeApprove {
            device: me_alpha.id,
            approve: true,
        })
        .await
        .unwrap();
    work.admin
        .set_policy(&format!(
            "{}{}{}",
            permit(me.id, me_alpha.id, ""),
            permit(me_alpha.id, me.id, ""),
            use_exit(me.id, me_alpha.id)
        ))
        .await
        .unwrap();

    // The laptop adds home.example without leaving acme.example.
    let added = laptop
        .cli(&["login", "--no-switch", &link(&home, HOME, "Casa").await])
        .await;
    assert!(
        added.ends_with("added Casa (home.example) as laptop\n"),
        "{added}"
    );
    let saved = networks(&laptop).await;
    assert_eq!(saved.networks.len(), 2);
    let work_id = work.admin.org_id();
    let home_id = home.admin.org_id();
    assert_eq!(saved.active, Some(work_id));
    assert_eq!(saved.get(home_id).unwrap().state, NetworkState::Dormant);
    let me_home = home.admin.device("laptop").await.unwrap().id;
    assert_ne!(
        me_home.local(),
        me.id.local(),
        "a device of its own in each organization"
    );
    home.admin
        .set_policy(&format!(
            "{}{}",
            permit(me_home, me_beta.id, ""),
            permit(me_beta.id, me_home, "")
        ))
        .await
        .unwrap();

    // Only acme.example's peer is reachable; home.example's names stay
    // home.
    laptop
        .echo_until(echo_at(me_alpha.id), "alpha from acme.example")
        .await;
    assert_eq!(
        laptop
            .echo(echo_at(me_beta.id), Duration::from_millis(500))
            .await,
        None
    );
    held_back(&laptop, "beta.home.example.").await;

    // Through alpha with the kill switch on.
    assert_eq!(
        laptop.cli(&["exit", "use", "alpha"]).await,
        "internet traffic goes through alpha\n"
    );
    seen_until(
        &laptop,
        Some(IpAddr::V4(Ipv4Addr::new(10, 5, 0, 2))),
        "through alpha",
    )
    .await;

    // Switching away asks first: the exit node stops, the kill switch
    // would block internet meanwhile.
    match laptop
        .request(Request::SwitchNetwork {
            id: home_id,
            confirmed: false,
        })
        .await
    {
        Reply::NeedsConfirmation(confirmation) => assert_eq!(
            *confirmation,
            SwitchConfirmation {
                exit_node: Some(me_alpha.name.clone()),
                kill_switch_blocks: true,
            }
        ),
        other => panic!("{other:?}"),
    }
    let interface = |status: &acequia_ipc::Status| match &status.tunnel {
        TunnelState::Up { interface } => interface.clone(),
        other => panic!("{other:?}"),
    };
    let before = interface(&laptop.status().await);
    let started = Instant::now();
    assert_eq!(
        laptop
            .cli(&["network", "switch", "home.example", "--yes"])
            .await,
        "switched to Casa (home.example)\n"
    );
    eprintln!("switch to home.example took {:?}", started.elapsed());
    let status = laptop
        .status_until("home.example up", |s| {
            s.network == Some(home_id) && s.switch.is_none()
        })
        .await;
    assert_eq!(interface(&status), before, "the interface stays");
    let acequia_ipc::LoginState::LoggedIn(device) = &status.login else {
        panic!("logged in to home.example");
    };
    assert_eq!(device.id, me_home);
    laptop
        .echo_until(echo_at(me_beta.id), "beta from home.example")
        .await;
    assert_eq!(
        laptop
            .echo(echo_at(me_alpha.id), Duration::from_millis(500))
            .await,
        None,
        "acme.example is out of reach"
    );
    held_back(&laptop, "alpha.acme.example.").await;
    // No exit node in home.example: direct.
    assert_eq!(status.exit.using, ExitUse::Direct);
    seen_until(
        &laptop,
        Some(IpAddr::V4(Ipv4Addr::new(10, 4, 0, 2))),
        "direct in home.example",
    )
    .await;

    // Back: acme.example's exit node is used again.
    assert_eq!(
        laptop
            .cli(&["network", "switch", "acme.example", "--yes"])
            .await,
        "switched to acme.example (acme.example)\n"
    );
    laptop.echo_until(echo_at(me_alpha.id), "alpha again").await;
    laptop
        .status_until("alpha in use again", |s| {
            s.exit.using == ExitUse::Active { exit: me_alpha.id }
        })
        .await;
    seen_until(
        &laptop,
        Some(IpAddr::V4(Ipv4Addr::new(10, 5, 0, 2))),
        "through alpha again",
    )
    .await;

    // home.example's coordinator stops answering: the switch shows as
    // unreachable and the kill switch keeps internet blocked meanwhile;
    // cancelling goes back.
    run("ip", &["addr", "del", &format!("{HOME}/32"), "dev", "lo"]);
    assert_eq!(
        laptop
            .request(Request::SwitchNetwork {
                id: home_id,
                confirmed: true,
            })
            .await,
        Reply::Switching
    );
    let status = laptop
        .status_until("unreachable", |s| {
            matches!(
                s.switch.map(|switch| switch.step),
                Some(SwitchStep::Unreachable { .. })
            )
        })
        .await;
    assert_eq!(status.network, Some(home_id), "it never reverts by itself");
    assert_eq!(
        seen_from(&laptop, Duration::from_millis(500)).await,
        None,
        "the kill switch holds: {:?} {}\n{}",
        status.exit,
        String::from_utf8_lossy(
            &std::process::Command::new("nsenter")
                .args(["-t", &laptop.pid.to_string(), "-n", "--", "ip", "route"])
                .output()
                .unwrap()
                .stdout
        ),
        laptop.logs()
    );
    assert_eq!(laptop.cli(&["network", "cancel"]).await, "switching back\n");
    laptop
        .status_until("back in acme.example", |s| {
            s.network == Some(work_id) && s.switch.is_none()
        })
        .await;
    seen_until(
        &laptop,
        Some(IpAddr::V4(Ipv4Addr::new(10, 5, 0, 2))),
        "through alpha after cancelling",
    )
    .await;
    run(
        "ip",
        &["addr", "replace", &format!("{HOME}/32"), "dev", "lo"],
    );

    // Removing home.example asks its coordinator to revoke the device.
    assert_eq!(
        laptop.cli(&["network", "remove", "home.example"]).await,
        "removed Casa; the organization was asked to remove this device\n"
    );
    let deadline = Instant::now() + PATIENCE;
    while home
        .admin
        .device(&me_home.to_string())
        .await
        .unwrap()
        .revoked_at
        .is_none()
    {
        assert!(
            Instant::now() < deadline,
            "never revoked\n{}",
            laptop.logs()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(networks(&laptop).await.networks.len(), 1);
    assert!(
        !laptop.logs().contains("10.6.0.2"),
        "the laptop's log names no peer's underlay address"
    );

    stop.store(true, Ordering::Relaxed);
    for server in servers {
        server.join().unwrap();
    }
    for node in [laptop, alpha, beta] {
        node.kill();
    }
    work.stop().await;
    home.stop().await;
}
