//! The zudp data plane over loopback: sessions only between allowed keys,
//! packets attributed to the authenticated peer, replies on the session the
//! peer opened, and revocation ending the session on both sides.
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use acequia_core::control::PeerEndpoints;
use acequia_core::{DeviceId, LocalId, OrgId, StaticKeypair};
use acequia_session::SocketHook;
use acequia_tunnel::dataplane::{Attach, DataPlane, PacketIo, ZudpDataPlane, ZudpIo, ZudpSettings};
use acequia_tunnel::packet::PeerBatch;

/// Overall deadline of anything that should happen: generous, so a loaded
/// machine slows the tests down instead of failing them.
const PATIENCE: Duration = Duration::from_secs(60);

struct Node {
    id: DeviceId,
    keypair: StaticKeypair,
    io: ZudpIo,
}

fn device(n: u8) -> DeviceId {
    DeviceId::new(OrgId::from([1; 32]), LocalId::from([n; 16]))
}

fn plane() -> ZudpDataPlane {
    ZudpDataPlane::new(ZudpSettings {
        // Long enough for a loaded machine; a dial that cannot succeed
        // still fails well within `PATIENCE`.
        handshake_timeout: Duration::from_secs(5),
        ..ZudpSettings::default()
    })
}

async fn node(plane: &ZudpDataPlane, n: u8) -> Node {
    hooked_node(plane, n, None).await
}

async fn hooked_node(plane: &ZudpDataPlane, n: u8, socket_hook: Option<&SocketHook>) -> Node {
    let keypair = StaticKeypair::generate().unwrap();
    let id = device(n);
    let io = plane
        .attach(Attach {
            node: id,
            keypair: &keypair,
            // Only the route towards it matters: loopback.
            coordinator: "127.0.0.1:9".parse().unwrap(),
            socket_hook,
            endpoints_changed: None,
        })
        .await
        .unwrap();
    Node { id, keypair, io }
}

fn allow(plane: &ZudpDataPlane, at: &Node, peer: &Node) {
    plane.allow_peer(&at.io, peer.id, peer.keypair.device_key());
}

fn endpoints(plane: &ZudpDataPlane, at: &Node, peer: &Node) -> Vec<SocketAddr> {
    let endpoints = plane.local_endpoints(&peer.io);
    plane.peer_endpoints(
        &at.io,
        &PeerEndpoints {
            peer: peer.id,
            endpoints: endpoints.clone(),
        },
    );
    endpoints
}

async fn send(from: &Node, to: DeviceId, payload: &[u8]) {
    let mut batch = PeerBatch::new(64 * 1024, 16);
    batch.push(to, payload).unwrap();
    from.io.send_many(&batch).await.unwrap();
}

/// The next packets `node` receives, within `wait`.
async fn receive(node: &Node, wait: Duration) -> Option<Vec<(DeviceId, Vec<u8>)>> {
    let mut batch = PeerBatch::new(64 * 1024, 16);
    tokio::time::timeout(wait, node.io.recv_many(&mut batch))
        .await
        .ok()?
        .unwrap();
    Some(batch.iter().map(|(peer, p)| (peer, p.to_vec())).collect())
}

/// Waits until `done` holds, checking every few milliseconds.
async fn until(what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(PATIENCE, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("never: {what}"));
}

/// Sends `payload` until it arrives (the first packets wait for the
/// session) and returns what arrived.
async fn deliver(from: &Node, to: &Node, payload: &[u8]) -> Vec<(DeviceId, Vec<u8>)> {
    tokio::time::timeout(PATIENCE, async {
        loop {
            send(from, to.id, payload).await;
            if let Some(got) = receive(to, Duration::from_millis(200)).await {
                return got;
            }
        }
    })
    .await
    .expect("the packet arrived")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn allowed_peers_exchange_attributed_packets_until_revoked() {
    let plane = plane();
    let a = node(&plane, 1).await;
    let b = node(&plane, 2).await;
    allow(&plane, &a, &b);
    allow(&plane, &b, &a);
    let reported = endpoints(&plane, &a, &b);
    // Every usable address of the host, on the data plane's port.
    assert_ne!(reported, [] as [std::net::SocketAddr; 0]);
    assert!(
        reported
            .iter()
            .all(|endpoint| endpoint.port() == b.io.port())
    );

    // The first packet waits for the session and then goes out. A dial
    // that times out on a loaded machine drops what it held: then it is
    // sent again until it arrives.
    let stats = a.io.stats();
    send(&a, b.id, b"held, then sent").await;
    let got = tokio::time::timeout(PATIENCE, async {
        loop {
            if let Some(got) = receive(&b, Duration::from_millis(200)).await {
                return got;
            }
            if stats.failed_dials.load(Ordering::Relaxed) > 0 {
                return deliver(&a, &b, b"held, then sent").await;
            }
        }
    })
    .await
    .expect("a packet");
    assert_eq!(got, vec![(a.id, b"held, then sent".to_vec())]);
    assert_eq!(a.io.relayed(b.id), Some(false));

    // b knows no endpoint of a: the reply takes the session a opened.
    let got = deliver(&b, &a, b"reply").await;
    assert_eq!(got, vec![(b.id, b"reply".to_vec())]);

    // A batch keeps its order and its peers. Datagrams may be lost under
    // load: a round that does not arrive whole is sent again under a new
    // tag, and what arrives of each round is in order.
    let whole = tokio::time::timeout(PATIENCE, async {
        for round in 0..=u8::MAX {
            let mut batch = PeerBatch::new(64 * 1024, 16);
            for n in 0..10u8 {
                let mut packet = vec![n; 1200];
                packet[1] = round;
                batch.push(b.id, &packet).unwrap();
            }
            a.io.send_many(&batch).await.unwrap();
            let mut seen = Vec::new();
            while let Some(got) = receive(&b, Duration::from_millis(500)).await {
                for (peer, packet) in got {
                    assert_eq!(peer, a.id);
                    if packet[1] == round {
                        seen.push(packet[0]);
                    }
                }
                assert!(seen.is_sorted(), "out of order: {seen:?}");
                if seen.len() == 10 {
                    return seen;
                }
            }
        }
        panic!("no round arrived whole");
    })
    .await
    .expect("the batch");
    assert_eq!(whole, (0..10).collect::<Vec<u8>>());

    // Revoking a at b ends the session at once on both ends: nothing of a
    // arrives any more, and a cannot open a new one.
    plane.revoke_peer(&b.io, a.id);
    until("a saw the session end", || a.io.relayed(b.id).is_none()).await;
    let failed = stats.failed_dials.load(Ordering::Relaxed);
    tokio::time::timeout(PATIENCE, async {
        while stats.failed_dials.load(Ordering::Relaxed) == failed {
            send(&a, b.id, b"after revocation").await;
            assert_eq!(receive(&b, Duration::from_millis(200)).await, None);
        }
    })
    .await
    .expect("a's dial failed");
    assert_eq!(receive(&b, Duration::from_millis(500)).await, None);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_host_hook_runs_on_the_data_socket_and_again_on_request() {
    let plane = plane();
    let runs = Arc::new(AtomicUsize::new(0));
    let counted = Arc::clone(&runs);
    let hook = SocketHook::new(move |_socket| {
        counted.fetch_add(1, Ordering::Relaxed);
        Ok(())
    });
    let a = hooked_node(&plane, 1, Some(&hook)).await;
    let b = node(&plane, 2).await;
    assert_eq!(runs.load(Ordering::Relaxed), 1, "once when bound");

    // The receive pump holds the socket: it runs the hook while waiting.
    let pump = async {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        while runs.load(Ordering::Relaxed) < 2 && tokio::time::Instant::now() < deadline {
            assert_eq!(receive(&a, Duration::from_millis(200)).await, None);
        }
    };
    tokio::join!(plane.reapply_socket_hook(&a.io), pump);
    assert_eq!(runs.load(Ordering::Relaxed), 2, "again on request");

    // The pump goes on receiving afterwards.
    allow(&plane, &a, &b);
    allow(&plane, &b, &a);
    endpoints(&plane, &b, &a);
    let got = deliver(&b, &a, b"after the hook").await;
    assert_eq!(got, vec![(b.id, b"after the hook".to_vec())]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_belongs_to_one_device() {
    let plane = plane();
    let a = node(&plane, 1).await;
    let b = node(&plane, 2).await;
    allow(&plane, &a, &b);
    allow(&plane, &b, &a);
    endpoints(&plane, &b, &a);
    assert_eq!(
        deliver(&b, &a, b"from b").await,
        vec![(b.id, b"from b".to_vec())]
    );

    // Another device claiming b's key is refused: b's packets stay b's, and
    // revoking that device leaves b's session alone.
    let impostor = device(9);
    plane.allow_peer(&a.io, impostor, b.keypair.device_key());
    assert_eq!(
        deliver(&b, &a, b"still b").await,
        vec![(b.id, b"still b".to_vec())]
    );
    plane.revoke_peer(&a.io, impostor);
    send(&b, a.id, b"after the impostor left").await;
    assert_eq!(
        receive(&a, PATIENCE).await,
        Some(vec![(b.id, b"after the impostor left".to_vec())])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_peer_reachable_at_many_addresses_gets_one_session() {
    // Every 127/8 address reaches a socket bound to 0.0.0.0: eight
    // endpoints of one peer, all answering, each reply from 127.0.0.1
    // whatever address was dialed. Dials of all of them at once never
    // complete when the peer answers a dial of another address first (the
    // reply is matched to the dial of 127.0.0.1); before zudp kept one
    // session per key, they also left the two ends with different
    // sessions. Either way the held packet, or later ones, went missing.
    let plane = plane();
    for round in 0..10u8 {
        let a = node(&plane, 1).await;
        let b = node(&plane, 2).await;
        allow(&plane, &a, &b);
        allow(&plane, &b, &a);
        let port = b.io.port();
        let many: Vec<SocketAddr> = (1..=8u8)
            .map(|host| SocketAddr::from(([127, 0, 0, host], port)))
            .collect();
        plane.peer_endpoints(
            &a.io,
            &PeerEndpoints {
                peer: b.id,
                endpoints: many,
            },
        );
        send(&a, b.id, &[round; 64]).await;
        assert_eq!(
            receive(&b, PATIENCE).await,
            Some(vec![(a.id, vec![round; 64])]),
            "round {round}: the held packet"
        );
        for n in 0..20u8 {
            send(&a, b.id, &[n; 32]).await;
            assert_eq!(
                receive(&b, PATIENCE).await,
                Some(vec![(a.id, vec![n; 32])]),
                "round {round}: packet {n}"
            );
        }
        plane.revoke_peer(&b.io, a.id);
        until("a saw the session end", || a.io.relayed(b.id).is_none()).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn keys_never_allowed_get_no_session() {
    let plane = plane();
    let a = node(&plane, 1).await;
    let b = node(&plane, 2).await;
    // a allows b, b does not allow a: a's handshakes go unanswered.
    allow(&plane, &a, &b);
    endpoints(&plane, &a, &b);
    for _ in 0..5 {
        send(&a, b.id, b"unwanted").await;
    }
    assert_eq!(receive(&b, Duration::from_secs(2)).await, None);
    assert_eq!(a.io.relayed(b.id), None);
    // Packets to a peer the view does not hold are dropped at once.
    send(&b, a.id, b"not a peer").await;
    assert_eq!(
        b.io.stats()
            .dropped_not_allowed
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

/// One netmap delta can hand a key from one device to another (the first
/// moving to a new key). Whatever order the delta lists them in, the device
/// taking the key ends up allowed once the other released it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_moving_between_devices_in_one_delta_is_allowed() {
    use acequia_core::{DeviceName, DeviceRecord, Netmap, OrgSigningKey, Peer, PeerChanges};
    use acequia_dns::{Resolver, ResolverConfig, Upstreams};
    use acequia_tunnel::mesh::Mesh;

    let org = OrgSigningKey::from_secret(&[7; 32]);
    let id = |n: u8| DeviceId::new(org.public_key().org_id(), LocalId::from([n; 16]));
    let attach = async |plane: &ZudpDataPlane, n: u8| {
        let keypair = StaticKeypair::generate().unwrap();
        let io = plane
            .attach(Attach {
                node: id(n),
                keypair: &keypair,
                coordinator: "127.0.0.1:9".parse().unwrap(),
                socket_hook: None,
                endpoints_changed: None,
            })
            .await
            .unwrap();
        Node {
            id: id(n),
            keypair,
            io,
        }
    };
    let peer = |n: u8, key: acequia_core::DevicePublicKey| Peer {
        record: DeviceRecord {
            id: id(n),
            name: DeviceName::try_from(format!("dev{n}")).unwrap(),
            public_key: key,
        }
        .sign(&org)
        .unwrap(),
        owner: None,
        groups: std::collections::BTreeSet::new(),
        endpoints: Vec::new(),
    };
    let plane = plane();
    let node = attach(&plane, 9).await;
    // `taker` gets the key `releaser` had; listed first in the delta, it is
    // allowed while `releaser` still holds the key.
    let taker = attach(&plane, 1).await;
    let releaser = id(2);
    let fresh = StaticKeypair::generate().unwrap();
    let unused = StaticKeypair::generate().unwrap();
    let netmap = |taker_key, releaser_key| {
        let mut netmap = Netmap::empty(node.id);
        netmap.peers.insert(taker.id, peer(1, taker_key));
        netmap.peers.insert(releaser, peer(2, releaser_key));
        Arc::new(netmap)
    };

    let mut mesh = Mesh::new(Arc::new(Resolver::new(
        ResolverConfig::default(),
        Upstreams::from(Vec::new()),
    )));
    let changes = mesh.peers_mut().set_netmap(
        netmap(unused.device_key(), taker.keypair.device_key()),
        None,
    );
    mesh.follow_allowed(&plane, &node.io, &changes);
    let changes = mesh.peers_mut().set_netmap(
        netmap(taker.keypair.device_key(), fresh.device_key()),
        Some(&PeerChanges {
            upserted: vec![taker.id, releaser],
            removed: Vec::new(),
        }),
    );
    mesh.follow_allowed(&plane, &node.io, &changes);

    allow(&plane, &taker, &node);
    endpoints(&plane, &taker, &node);
    let got = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            send(&taker, node.id, b"with the moved key").await;
            if let Some(got) = receive(&node, Duration::from_millis(200)).await {
                return got;
            }
        }
    })
    .await
    .expect("the device holding the moved key was never allowed");
    assert_eq!(got, vec![(taker.id, b"with the moved key".to_vec())]);
}

/// Sends numbered packets both ways every few milliseconds while `change`
/// runs, and returns the numbers each end never got.
async fn lost_during(a: &Node, b: &Node, change: impl Future<Output = ()>) -> (Vec<u32>, Vec<u32>) {
    let running = std::sync::atomic::AtomicBool::new(true);
    let sender = async |from: &Node, to: DeviceId| {
        let mut sent = 0u32;
        while running.load(Ordering::Relaxed) {
            send(from, to, &sent.to_be_bytes()).await;
            sent += 1;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        sent
    };
    let receiver = async |at: &Node, from: DeviceId| {
        let mut seen = std::collections::BTreeSet::new();
        loop {
            match receive(at, Duration::from_millis(500)).await {
                Some(got) => {
                    for (peer, packet) in got {
                        assert_eq!(peer, from, "attributed to another device");
                        seen.insert(u32::from_be_bytes(packet.try_into().unwrap()));
                    }
                }
                None if running.load(Ordering::Relaxed) => {}
                None => return seen,
            }
        }
    };
    let changing = async {
        change.await;
        running.store(false, Ordering::Relaxed);
    };
    let (from_a, from_b, at_a, at_b, ()) = tokio::join!(
        sender(a, b.id),
        sender(b, a.id),
        receiver(a, b.id),
        receiver(b, a.id),
        changing,
    );
    let missing = |sent: u32, seen: &std::collections::BTreeSet<u32>| {
        (0..sent).filter(|n| !seen.contains(n)).collect::<Vec<_>>()
    };
    assert!(from_a > 100 && from_b > 100, "traffic flowed throughout");
    (missing(from_a, &at_b), missing(from_b, &at_a))
}

/// A node replacing its key keeps its peers' packets coming: the old
/// socket serves until the peer moved, and is gone after the overlap.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_is_replaced_under_traffic() {
    let plane = plane();
    let a = node(&plane, 1).await;
    let b = node(&plane, 2).await;
    allow(&plane, &a, &b);
    allow(&plane, &b, &a);
    endpoints(&plane, &a, &b);
    endpoints(&plane, &b, &a);
    deliver(&a, &b, &u32::MAX.to_be_bytes()).await;
    deliver(&b, &a, &u32::MAX.to_be_bytes()).await;

    let next = StaticKeypair::generate().unwrap();
    let change = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        plane
            .rotate(&b.io, &next, Duration::from_secs(4))
            .await
            .unwrap();
        assert!(b.io.replacing());
        // The coordinator's news reaches the peer a moment later.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(plane.allow_peer(&a.io, b.id, next.device_key()));
        endpoints(&plane, &a, &b);
        until("the old socket closed", || !b.io.replacing()).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
    };
    let (mut to_b, mut to_a) = Box::pin(lost_during(&a, &b, change)).await;
    // The numbers sent before the measurement are not part of it.
    to_b.retain(|n| *n != u32::MAX);
    to_a.retain(|n| *n != u32::MAX);
    assert_eq!(to_b, [] as [u32; 0], "lost on the way to the node");
    assert_eq!(to_a, [] as [u32; 0], "lost on the way from the node");
    assert_eq!(a.io.relayed(b.id), Some(false));

    // Whoever kept the old key is nobody now.
    let thief = Node {
        id: b.id,
        keypair: b.keypair.clone(),
        io: plane
            .attach(Attach {
                node: b.id,
                keypair: &b.keypair,
                coordinator: "127.0.0.1:9".parse().unwrap(),
                socket_hook: None,
                endpoints_changed: None,
            })
            .await
            .unwrap(),
    };
    allow(&plane, &thief, &a);
    endpoints(&plane, &thief, &a);
    for _ in 0..5 {
        send(&thief, a.id, b"with the old key").await;
    }
    assert_eq!(receive(&a, Duration::from_secs(2)).await, None);
}

/// A node with a configured data-plane port gets it back once the old key's
/// socket is gone, and says its endpoints changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_configured_port_is_kept_across_a_key_change() {
    let port = std::net::UdpSocket::bind("0.0.0.0:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let plane = ZudpDataPlane::new(ZudpSettings {
        port,
        ..ZudpSettings::default()
    });
    let keypair = StaticKeypair::generate().unwrap();
    let changed = Arc::new(tokio::sync::Notify::new());
    let io = plane
        .attach(Attach {
            node: device(1),
            keypair: &keypair,
            coordinator: "127.0.0.1:9".parse().unwrap(),
            socket_hook: None,
            endpoints_changed: Some(&changed),
        })
        .await
        .unwrap();
    assert_eq!(io.port(), port);
    let next = StaticKeypair::generate().unwrap();
    plane
        .rotate(&io, &next, Duration::from_millis(200))
        .await
        .unwrap();
    assert_ne!(io.port(), port, "both sockets are open meanwhile");
    tokio::time::timeout(PATIENCE, changed.notified())
        .await
        .expect("the host is told");
    until("the port is back", || io.port() == port).await;
    until("one socket is left", || !io.replacing()).await;
}

/// A published port is reported first, next to the addresses the host has.
#[tokio::test]
async fn the_public_endpoint_is_reported_first() {
    let public: SocketAddr = "203.0.113.7:7449".parse().unwrap();
    let published = ZudpDataPlane::new(ZudpSettings {
        public_endpoint: Some(public),
        ..ZudpSettings::default()
    });
    let at = node(&published, 1).await;
    let reported = published.local_endpoints(&at.io);
    assert_eq!(reported.first(), Some(&public));
    assert_eq!(reported[1..], plane().local_endpoints(&at.io));
}
