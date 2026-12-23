//! A device's key replaced, and its access expired or suspended and given
//! back, end to end: two daemon processes in network namespaces of their own, the
//! coordinator and its relay in this one, traffic over the zudp data plane.
//!
//! Needs `CAP_NET_ADMIN`: `just test-netns` (`unshare -rn`).
#![cfg(target_os = "linux")]
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

mod mesh;

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use acequia_coordinator::KeyRotation;
use acequia_core::DeviceId;
use acequia_core::control::Reauthentication;
use acequia_core::control::admin::{ReauthenticationSpec, WithoutProvider};
use acequia_ipc::{NetworkState, Reply, Request, SelfDevice, SessionState};

use self::mesh::{
    COORDINATOR, Control, Node, PATIENCE, UDP_PORT, on_ns_thread, permit, run, serve,
};

/// How long a replaced key goes on.
const OVERLAP: Duration = Duration::from_secs(3);
/// TCP port of the connection held open meanwhile.
const HELD_PORT: u16 = 5202;

async fn start(dir: &std::path::Path) -> Control {
    run("ip", &["link", "set", "lo", "up"]);
    run(
        "ip",
        &["addr", "replace", &format!("{COORDINATOR}/32"), "dev", "lo"],
    );
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").unwrap();
    Control::start_tuned(dir, COORDINATOR, "acme.example", |coordinator| {
        coordinator.with_key_rotation(KeyRotation {
            every: None,
            overlap: OVERLAP,
        })
    })
    .await
}

async fn permit_both(control: &Control, a: &SelfDevice, b: &SelfDevice) {
    let policy = permit(a.id, b.id, "") + &permit(b.id, a.id, "");
    control.admin.set_policy(&policy).await.unwrap();
}

/// Numbered datagrams from `pid`'s namespace to the echo server at `to`
/// every 5 ms until `stop`: how many were sent and which never came back.
fn echoes(
    pid: u32,
    to: SocketAddr,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<(u32, Vec<u32>)> {
    on_ns_thread(pid, move || {
        let socket = UdpSocket::bind("[::]:0").unwrap();
        socket.connect(to).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        let mut waiting = std::collections::BTreeSet::new();
        let mut sent = 0u32;
        let mut buf = [0u8; 64];
        let mut quiet_since = None;
        loop {
            if stop.load(Ordering::Relaxed) {
                let since = *quiet_since.get_or_insert_with(Instant::now);
                if waiting.is_empty() || since.elapsed() > Duration::from_secs(2) {
                    return (sent, waiting.into_iter().collect());
                }
            } else {
                // A refused datagram counts as lost like any other.
                let _ = socket.send(&sent.to_be_bytes());
                waiting.insert(sent);
                sent += 1;
            }
            if let Ok(len) = socket.recv(&mut buf)
                && let Ok(number) = <[u8; 4]>::try_from(&buf[..len])
            {
                waiting.remove(&u32::from_be_bytes(number));
            }
        }
    })
}

/// A TCP connection from `client` to `server` that says a byte and hears
/// it back every 20 ms until `stop`; how many times it did.
fn conversation(
    client: u32,
    server: u32,
    to: IpAddr,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<u32> {
    let (ready, listening) = std::sync::mpsc::channel();
    drop(on_ns_thread(server, move || {
        let listener = TcpListener::bind(("::", HELD_PORT)).unwrap();
        ready.send(()).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        let mut byte = [0u8; 1];
        while let Ok(1) = stream.read(&mut byte) {
            if stream.write_all(&byte).is_err() {
                break;
            }
        }
    }));
    listening.recv().unwrap();
    on_ns_thread(client, move || {
        let to = SocketAddr::new(to, HELD_PORT);
        let mut stream = TcpStream::connect_timeout(&to, Duration::from_secs(5)).unwrap();
        stream.set_nodelay(true).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut turns = 0;
        let mut byte = [0u8; 1];
        while !stop.load(Ordering::Relaxed) {
            stream.write_all(&[7]).unwrap();
            stream.read_exact(&mut byte).unwrap();
            turns += 1;
            std::thread::sleep(Duration::from_millis(20));
        }
        turns
    })
}

/// Waits until the coordinator knows another key for `device`.
async fn key_changed(control: &Control, device: DeviceId, from: acequia_core::DevicePublicKey) {
    let deadline = Instant::now() + PATIENCE;
    while control
        .admin
        .device(&device.to_string())
        .await
        .unwrap()
        .public_key
        == from
    {
        assert!(Instant::now() < deadline, "the key never changed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Beta's key, then alpha's, is replaced while datagrams and a TCP
/// connection go between them. Nothing is lost, neither daemon loses its
/// session, and a daemon killed afterwards comes back with the new key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn traffic_continues_while_keys_are_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let control = start(dir.path()).await;
    let alpha = Node::start("alpha", 7, &control);
    let mut beta = Node::start("beta", 8, &control);
    let me_alpha = alpha.login(&control).await;
    let me_beta = beta.login(&control).await;
    permit_both(&control, &me_alpha, &me_beta).await;
    let stop_servers = Arc::new(AtomicBool::new(false));
    let servers = serve(beta.pid, Arc::clone(&stop_servers));
    let echo = SocketAddr::new(me_beta.ipv6.into(), UDP_PORT);
    alpha.echo_until(echo, "before the change").await;

    let stop = Arc::new(AtomicBool::new(false));
    let datagrams = echoes(alpha.pid, echo, Arc::clone(&stop));
    let talk = conversation(alpha.pid, beta.pid, me_beta.ipv6.into(), Arc::clone(&stop));
    tokio::time::sleep(Duration::from_secs(1)).await;
    for me in [&me_beta, &me_alpha] {
        let key = control
            .admin
            .device(&me.id.to_string())
            .await
            .unwrap()
            .public_key;
        control.admin.rotate_device_key(me.id).await.unwrap();
        key_changed(&control, me.id, key).await;
        // Past the overlap: only the new key is left.
        tokio::time::sleep(OVERLAP + Duration::from_secs(3)).await;
    }
    stop.store(true, Ordering::Relaxed);
    let (sent, lost) = tokio::task::spawn_blocking(move || datagrams.join().unwrap())
        .await
        .unwrap();
    let turns = tokio::task::spawn_blocking(move || talk.join().unwrap())
        .await
        .unwrap();
    println!("{sent} datagrams, {} lost; {turns} TCP turns", lost.len());
    assert!(
        lost.is_empty(),
        "{} of {sent} datagrams lost: {lost:?}\nalpha: {}\nbeta: {}",
        lost.len(),
        alpha.logs(),
        beta.logs()
    );
    assert!(turns > 200, "the TCP connection stalled: {turns} turns");
    for node in [&alpha, &beta] {
        assert_eq!(node.status().await.session, SessionState::Connected);
        assert!(
            !node.logs().contains("control session disconnected"),
            "{}",
            node.logs()
        );
    }

    stop_servers.store(true, Ordering::Relaxed);
    for server in servers {
        server.join().unwrap();
    }
    beta.crash();
    beta.restart();
    let deadline = Instant::now() + PATIENCE;
    while !alpha.ping(me_beta.ipv6.into()).await {
        assert!(Instant::now() < deadline, "{}", beta.logs());
    }
    alpha.kill();
    beta.kill();
    control.stop().await;
}

async fn asked(node: &Node) -> Reauthentication {
    match node.request(Request::Reauthentication).await {
        Reply::Reauthentication(state) => state,
        other => panic!("{other:?}"),
    }
}

async fn asked_until(node: &Node, what: &str, done: impl Fn(Reauthentication) -> bool) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let state = asked(node).await;
        if done(state) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{}: never {what}: {state:?}\n{}",
            node.name,
            node.logs()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn standing(node: &Node) -> bool {
    match node.request(Request::Networks).await {
        Reply::Networks(networks) => networks
            .networks
            .iter()
            .all(|network| network.state == NetworkState::Active),
        other => panic!("{other:?}"),
    }
}

/// Beta is warned, then loses its access and its traffic while keeping its
/// registration; renewed, it is back with the same name and address and
/// the traffic flows again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn an_expired_device_comes_back_where_it_was() {
    let day = Duration::from_hours(24);
    let dir = tempfile::tempdir().unwrap();
    let control = start(dir.path()).await;
    let alpha = Node::start("alpha", 9, &control);
    let beta = Node::start("beta", 10, &control);
    let me_alpha = alpha.login(&control).await;
    let me_beta = beta.login(&control).await;
    permit_both(&control, &me_alpha, &me_beta).await;
    alpha
        .peers_until("beta online", |peers| {
            peers.iter().any(|p| p.id == me_beta.id && p.online)
        })
        .await;
    let deadline = Instant::now() + PATIENCE;
    while !alpha.ping(me_beta.ipv6.into()).await {
        assert!(Instant::now() < deadline, "{}", alpha.logs());
    }

    // Both people were invited by hand: an admin renews them. Alpha stands
    // for a server and never expires.
    control
        .admin
        .set_reauthentication(&ReauthenticationSpec {
            period_days: 30,
            warning_days: 2,
            without_provider: WithoutProvider::AdminRenews,
            exempt_groups: Vec::new(),
            exempt_devices: vec![me_alpha.id],
        })
        .await
        .unwrap();
    control.clock.advance(29 * day);
    asked_until(&beta, "warned", |state| {
        state.due.is_some() && !state.expired
    })
    .await;
    assert!(beta.cli(&["status"]).await.contains("expires in"));
    assert!(alpha.ping(me_beta.ipv6.into()).await, "warned, not cut off");

    control.clock.advance(3 * day);
    asked_until(&beta, "expired", |state| state.expired).await;
    let status = beta.cli(&["status"]).await;
    assert!(status.contains("access:      expired"), "{status}");
    beta.peers_until("no peers", <[_]>::is_empty).await;
    alpha
        .peers_until("beta gone", |peers| {
            peers.iter().all(|peer| peer.id != me_beta.id)
        })
        .await;
    assert!(!alpha.ping(me_beta.ipv6.into()).await);
    assert!(!beta.ping(me_alpha.ipv6.into()).await);
    assert_eq!(asked(&alpha).await, Reauthentication::default());

    control.admin.renew_device(me_beta.id).await.unwrap();
    asked_until(&beta, "let in", |state| !state.expired).await;
    beta.peers_until("alpha again", |peers| {
        peers.iter().any(|peer| peer.id == me_alpha.id)
    })
    .await;
    assert!(standing(&beta).await);
    let acequia_ipc::LoginState::LoggedIn(back) = beta.status().await.login else {
        panic!("beta is not registered any more")
    };
    assert_eq!(*back, me_beta, "same name, id and addresses");
    let deadline = Instant::now() + PATIENCE;
    while !alpha.ping(me_beta.ipv6.into()).await {
        assert!(Instant::now() < deadline, "{}", beta.logs());
    }

    alpha.kill();
    beta.kill();
    control.stop().await;
}

/// Beta's person is suspended: alpha drops the device and its traffic, and
/// beta says why. Reactivated, it is back with the same name and address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn a_suspended_person_s_device_comes_back_where_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let control = start(dir.path()).await;
    let alpha = Node::start("alpha", 11, &control);
    let beta = Node::start("beta", 12, &control);
    let me_alpha = alpha.login(&control).await;
    let me_beta = beta.login(&control).await;
    permit_both(&control, &me_alpha, &me_beta).await;
    let deadline = Instant::now() + PATIENCE;
    while !alpha.ping(me_beta.ipv6.into()).await {
        assert!(Instant::now() < deadline, "{}", alpha.logs());
    }
    let owner = control
        .admin
        .device(&me_beta.id.to_string())
        .await
        .unwrap()
        .owner;

    control.admin.suspend_user(owner).await.unwrap();
    beta.peers_until("no peers", <[_]>::is_empty).await;
    alpha
        .peers_until("beta gone", |peers| {
            peers.iter().all(|peer| peer.id != me_beta.id)
        })
        .await;
    assert!(!alpha.ping(me_beta.ipv6.into()).await);
    assert!(!beta.ping(me_alpha.ipv6.into()).await);
    let status = beta.cli(&["status"]).await;
    assert!(status.contains("access:      suspended"), "{status}");
    assert_eq!(beta.status().await.session, SessionState::Connected);

    control.admin.reactivate_user(owner).await.unwrap();
    beta.peers_until("alpha again", |peers| {
        peers.iter().any(|peer| peer.id == me_alpha.id)
    })
    .await;
    let status = beta.cli(&["status"]).await;
    assert!(!status.contains("suspended"), "{status}");
    let acequia_ipc::LoginState::LoggedIn(back) = beta.status().await.login else {
        panic!("beta is not registered any more")
    };
    assert_eq!(*back, me_beta, "same name, id and addresses");
    let deadline = Instant::now() + PATIENCE;
    while !alpha.ping(me_beta.ipv6.into()).await {
        assert!(Instant::now() < deadline, "{}", beta.logs());
    }
    alpha.kill();
    beta.kill();
    control.stop().await;
}
