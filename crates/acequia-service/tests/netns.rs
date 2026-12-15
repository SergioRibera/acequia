//! End-to-end tests against a real TUN device and netlink. They need
//! `CAP_NET_ADMIN`, so they are ignored by default; `just test-netns` runs
//! them in an unprivileged user and network namespace (`unshare -rn`).
//!
//! A "mirror" peer on the loopback data plane sends every packet back with
//! source and destination (addresses and ports) swapped, so a socket on the
//! node talks to itself through the whole path: kernel → TUN (offloads) →
//! engine → data plane → engine (translation, filter) → TUN → kernel.
#![cfg(target_os = "linux")]
#![expect(clippy::unwrap_used, reason = "setup failures should fail the test")]

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, Instant};

use acequia_core::{
    AliasTable, DeviceId, DeviceName, DevicePublicKey, DeviceRecord, LocalId, Netmap, OrgPrefix,
    OrgSigningKey, Peer,
};
use acequia_service::dataplane::{LoopbackHub, LoopbackIo, PacketIo};
use acequia_service::engine::Engine;
use acequia_service::filter::ConntrackConfig;
use acequia_service::netconf::{DEFAULT_MTU, LinkConfig, NodeLink as _};
use acequia_service::packet::PeerBatch;
use acequia_service::packet::ip::IpHeader;
use istmo_vpn::desktop::{Journal, LinkSetup, TokioTunQueue, Tun, TunConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, UdpSocket};

/// Bytes the bulk test sends.
const TOTAL: usize = 32 << 20;

const DNS: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);

struct World {
    node: DeviceId,
    peer: DeviceId,
    netmap: Netmap,
    aliases: AliasTable,
}

fn world() -> World {
    let key = OrgSigningKey::from_secret(&[3; 32]);
    let org = key.public_key().org_id();
    let node = DeviceId::new(org, LocalId::from([1; 16]));
    let peer = DeviceId::new(org, LocalId::from([2; 16]));
    let record = DeviceRecord {
        id: peer,
        name: DeviceName::try_from("mirror").unwrap(),
        public_key: DevicePublicKey::from([2; 32]),
    };
    let mut netmap = Netmap::empty(node);
    netmap.peers.insert(
        peer,
        Peer {
            record: record.sign(&key).unwrap(),
            owner: None,
            groups: BTreeSet::new(),
            endpoints: Vec::new(),
        },
    );
    let mut aliases = AliasTable::default();
    aliases.reserve(DNS).unwrap();
    aliases.sync_netmap(&netmap, Instant::now());
    World {
        node,
        peer,
        netmap,
        aliases,
    }
}

/// Swaps source/destination addresses and the first two transport ports
/// (TCP/UDP); every checksum stays valid because the sums commute.
fn mirror(packet: &mut [u8]) {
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

async fn run_mirror(io: LoopbackIo) {
    let mut batch = PeerBatch::default();
    loop {
        batch.clear();
        if io.recv_many(&mut batch).await.is_err() {
            return;
        }
        batch.retain_mut(|_, packet, _| {
            mirror(packet);
            true
        });
        if io.send_many(&batch).await.is_err() {
            return;
        }
    }
}

struct Running {
    tun_name: String,
    setup: LinkSetup,
    _journal: tempfile::TempDir,
    engine: Arc<Engine>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

async fn start(w: &World, queues: usize) -> Running {
    let tun = Tun::create(
        &TunConfig::default()
            .name("aqtest%d")
            .mtu(DEFAULT_MTU)
            .queues(NonZeroUsize::new(queues).unwrap())
            .offload(true),
    )
    .expect("TUN device (run inside `unshare -rn`)");
    let tun_name = tun.interface().name().to_owned();
    eprintln!(
        "{tun_name}: offloads {:?}, noqueue {}",
        tun.offloads(),
        tun.qdisc_replaced()
    );
    assert!(tun.qdisc_replaced(), "noqueue is the default root qdisc");
    let config = LinkConfig::for_node(&w.netmap, &w.aliases, Some(IpAddr::V4(DNS)), false);
    let journal = tempfile::tempdir().unwrap();
    let setup = LinkSetup::apply(
        tun.interface(),
        &config,
        Journal::at(journal.path().join("link.journal")),
    )
    .await
    .expect("netlink setup");

    let engine = Arc::new(Engine::new(
        &w.netmap,
        &w.aliases,
        tun.frame_format().into(),
        ConntrackConfig::default(),
    ));
    let hub = LoopbackHub::default();
    let io = Arc::new(hub.attach(w.node));
    let mut tasks = vec![tokio::spawn(run_mirror(hub.attach(w.peer)))];
    let (_, queues) = tun.into_parts();
    for queue in queues {
        let (mut reader, writer) = TokioTunQueue::new(queue).unwrap().split();
        let (e, i) = (Arc::clone(&engine), Arc::clone(&io));
        tasks.push(tokio::spawn(async move {
            e.run_outbound(&mut reader, &*i)
                .await
                .expect("outbound pump");
        }));
        let (e, i) = (Arc::clone(&engine), Arc::clone(&io));
        tasks.push(tokio::spawn(async move {
            e.run_inbound(&writer, &*i).await.expect("inbound pump");
        }));
    }
    Running {
        tun_name,
        setup,
        _journal: journal,
        engine,
        tasks,
    }
}

impl Running {
    async fn stop(self) {
        for task in &self.tasks {
            task.abort();
        }
        self.setup
            .cleanup()
            .await
            .expect("routes and addresses removed");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn udp_over_ipv4_aliases_and_ipv6() {
    let w = world();
    let running = start(&w, 1).await;

    for (own, peer) in [
        (
            IpAddr::V4(w.aliases.get(w.node).unwrap()),
            IpAddr::V4(w.aliases.get(w.peer).unwrap()),
        ),
        (
            IpAddr::V6(OrgPrefix::device_address(w.node)),
            IpAddr::V6(OrgPrefix::device_address(w.peer)),
        ),
    ] {
        let socket = UdpSocket::bind(SocketAddr::new(own, 5000)).await.unwrap();
        socket.connect(SocketAddr::new(peer, 9999)).await.unwrap();
        socket.send(b"hello through the mesh").await.unwrap();
        let mut buf = [0u8; 64];
        let (len, from) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buf))
            .await
            .expect("mirrored datagram")
            .unwrap();
        assert_eq!(&buf[..len], b"hello through the mesh");
        assert_eq!(
            from,
            SocketAddr::new(peer, 9999),
            "reply from the peer's address"
        );
    }
    let stats = running.engine.stats();
    eprintln!("{}: {stats:?}", running.tun_name);
    assert_eq!(stats.filtered, 0);
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn bulk_tcp_through_tso_and_coalescing() {
    let w = world();
    let running = start(&w, 2).await;
    let own = SocketAddr::new(IpAddr::V6(OrgPrefix::device_address(w.node)), 40001);
    let peer = SocketAddr::new(IpAddr::V6(OrgPrefix::device_address(w.peer)), 40002);

    // The mirror makes this a simultaneous open of the socket with itself.
    let socket = TcpSocket::new_v6().unwrap();
    socket.bind(own).unwrap();
    let stream = tokio::time::timeout(Duration::from_secs(5), socket.connect(peer))
        .await
        .expect("connected through the mirror")
        .unwrap();
    let (mut rx, mut tx) = stream.into_split();

    let data: Vec<u8> = (0..TOTAL).map(|i| u8::try_from(i % 251).unwrap()).collect();
    let expected = data.clone();
    let started = Instant::now();
    let writer = tokio::spawn(async move {
        tx.write_all(&data).await.unwrap();
        tx
    });
    let mut received = vec![0u8; TOTAL];
    tokio::time::timeout(Duration::from_secs(60), rx.read_exact(&mut received))
        .await
        .expect("all data mirrored back")
        .unwrap();
    let elapsed = started.elapsed();
    let _tx = writer.await.unwrap();
    assert!(received == expected, "data intact");

    let stats = running.engine.stats();
    eprintln!(
        "{}: {} MiB each way in {elapsed:?} ({:.2} Gb/s), {stats:?}",
        running.tun_name,
        TOTAL >> 20,
        f64::from(u32::try_from(TOTAL).unwrap()) * 8.0 / elapsed.as_secs_f64() / 1e9
    );
    assert_eq!(stats.filtered, 0);
    assert_eq!(stats.write_errors, 0);
    // Without `noqueue` a GSO-splitting qdisc (`cake`) hands the TUN only
    // MSS-sized packets.
    assert!(stats.segmented > 0, "GSO super-packets reached the TUN");
    running.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "needs CAP_NET_ADMIN: run with `just test-netns`"]
async fn unknown_destinations_are_not_sent() {
    let w = world();
    let running = start(&w, 1).await;
    let own = IpAddr::V6(OrgPrefix::device_address(w.node));
    let stranger = DeviceId::new(w.node.org(), LocalId::from([9; 16]));
    let socket = UdpSocket::bind(SocketAddr::new(own, 0)).await.unwrap();
    socket
        .send_to(
            b"x",
            SocketAddr::new(IpAddr::V6(OrgPrefix::device_address(stranger)), 1),
        )
        .await
        .unwrap();
    for _ in 0..100 {
        if running.engine.stats().unroutable > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(running.engine.stats().unroutable >= 1);
    assert_eq!(running.engine.stats().sent, 0);
    running.stop().await;
}
