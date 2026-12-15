//! The zudp data plane over loopback: sessions only between allowed keys,
//! packets attributed to the authenticated peer, replies on the session the
//! peer opened, and revocation ending the session on both sides.
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

use std::net::SocketAddr;
use std::time::Duration;

use acequia_core::control::PeerEndpoints;
use acequia_core::{DeviceId, LocalId, OrgId, StaticKeypair};
use acequia_service::dataplane::{
    Attach, DataPlane, PacketIo, ZudpDataPlane, ZudpIo, ZudpSettings,
};
use acequia_service::packet::PeerBatch;

const PATIENCE: Duration = Duration::from_secs(10);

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
        handshake_timeout: Duration::from_millis(500),
        ..ZudpSettings::default()
    })
}

async fn node(plane: &ZudpDataPlane, n: u8) -> Node {
    let keypair = StaticKeypair::generate().unwrap();
    let id = device(n);
    let io = plane
        .attach(Attach {
            node: id,
            keypair: &keypair,
            // Only the route towards it matters: loopback.
            coordinator: "127.0.0.1:9".parse().unwrap(),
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

    // The first packet waits for the session and then goes out.
    send(&a, b.id, b"held, then sent").await;
    let got = receive(&b, PATIENCE).await.expect("a packet");
    assert_eq!(got, vec![(a.id, b"held, then sent".to_vec())]);
    assert_eq!(a.io.relayed(b.id), Some(false));

    // b knows no endpoint of a: the reply takes the session a opened.
    let got = deliver(&b, &a, b"reply").await;
    assert_eq!(got, vec![(b.id, b"reply".to_vec())]);

    // A batch keeps its order and its peers.
    let mut batch = PeerBatch::new(64 * 1024, 16);
    for n in 0..10u8 {
        batch.push(b.id, &[n; 1200]).unwrap();
    }
    a.io.send_many(&batch).await.unwrap();
    let mut seen = Vec::new();
    while seen.len() < 10 {
        let got = receive(&b, PATIENCE).await.expect("the batch");
        seen.extend(got.into_iter().map(|(peer, packet)| {
            assert_eq!(peer, a.id);
            packet[0]
        }));
    }
    assert_eq!(seen, (0..10).collect::<Vec<u8>>());

    // Revoking a at b ends the session at once on both ends: nothing of a
    // arrives any more, and a cannot open a new one.
    plane.revoke_peer(&b.io, a.id);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(a.io.relayed(b.id), None, "a saw the session end");
    for _ in 0..5 {
        send(&a, b.id, b"after revocation").await;
    }
    assert_eq!(receive(&b, Duration::from_secs(2)).await, None);
    assert!(
        a.io.stats()
            .failed_dials
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0
    );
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
