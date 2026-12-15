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
