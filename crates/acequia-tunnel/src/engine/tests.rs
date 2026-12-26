//! Two engines connected through the loopback data plane, each with an
//! in-memory TUN device.

mod exit;

use std::collections::{BTreeSet, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use acequia_core::{InboundRule, OrgPrefix, PortRange, Protocol, Subject};
use tokio::sync::Notify;

use super::*;
use crate::dataplane::LoopbackHub;
use crate::packet::CoalesceConfig;
use crate::packet::checksum::Checksum;
use crate::packet::gso::{TCP_ACK, TCP_PSH};
use crate::packet::ip::proto;
use crate::testing::NetmapFixture;
use crate::testing::packets::{checksums_valid, ipv4, ipv6, tcp, udp};

#[derive(Debug)]
struct FakeTun {
    format: FrameFormat,
    to_read: Mutex<VecDeque<Vec<u8>>>,
    readable: Notify,
    written: Mutex<Vec<Vec<u8>>>,
    wrote: Notify,
}

impl FakeTun {
    fn new(format: FrameFormat) -> Self {
        Self {
            format,
            to_read: Mutex::default(),
            readable: Notify::new(),
            written: Mutex::default(),
            wrote: Notify::new(),
        }
    }

    fn inject(&self, frame: Vec<u8>) {
        self.to_read.lock().unwrap().push_back(frame);
        self.readable.notify_one();
    }

    async fn wait_written(&self, count: usize) -> Vec<Vec<u8>> {
        loop {
            let notified = self.wrote.notified();
            {
                let written = self.written.lock().unwrap();
                if written.len() >= count {
                    return written.clone();
                }
            }
            tokio::time::timeout(Duration::from_secs(5), notified)
                .await
                .expect("frames written in time");
        }
    }

    fn pop(&self, buf: &mut [u8]) -> Option<usize> {
        let frame = self.to_read.lock().unwrap().pop_front()?;
        buf[..frame.len()].copy_from_slice(&frame);
        Some(frame.len())
    }
}

/// The reading half of a [`FakeTun`].
struct FakeReader(Arc<FakeTun>);

impl QueueReader for FakeReader {
    fn frame_format(&self) -> FrameFormat {
        self.0.format
    }

    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let notified = self.0.readable.notified();
            if let Some(len) = self.0.pop(buf) {
                return Ok(len);
            }
            notified.await;
        }
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        Ok(self.0.pop(buf))
    }
}

impl QueueWriter for FakeTun {
    fn frame_format(&self) -> FrameFormat {
        self.format
    }

    fn coalesce(&self) -> CoalesceConfig {
        CoalesceConfig {
            tcp: true,
            udp: true,
        }
    }

    fn send_vectored(
        &self,
        frame: &[IoSlice<'_>],
    ) -> impl std::future::Future<Output = io::Result<()>> + Send {
        let bytes = frame.iter().flat_map(|s| s.iter().copied()).collect();
        self.written.lock().unwrap().push(bytes);
        self.wrote.notify_one();
        std::future::ready(Ok(()))
    }
}

fn plain(packet: &[u8]) -> Vec<u8> {
    let mut frame = VirtioNetHdr::PLAIN.encode().to_vec();
    frame.extend_from_slice(packet);
    frame
}

struct Node {
    engine: Arc<Engine>,
    tun: Arc<FakeTun>,
    aliases: AliasTable,
}

fn node(netmap: &Netmap) -> Node {
    node_with(netmap, FrameFormat::VirtioNet)
}

fn node_with(netmap: &Netmap, format: FrameFormat) -> Node {
    let mut aliases = AliasTable::default();
    aliases.sync_netmap(netmap, Instant::now());
    Node {
        engine: Arc::new(Engine::new(
            netmap,
            &aliases,
            format,
            ConntrackConfig::default(),
        )),
        tun: Arc::new(FakeTun::new(format)),
        aliases,
    }
}

fn spawn(node: &Node, hub: &LoopbackHub, id: DeviceId) -> Vec<tokio::task::JoinHandle<()>> {
    let io = Arc::new(hub.attach(id));
    let (engine, mut reader, io2) = (
        Arc::clone(&node.engine),
        FakeReader(Arc::clone(&node.tun)),
        Arc::clone(&io),
    );
    let out = tokio::spawn(async move {
        let _ = engine.run_outbound(&mut reader, &*io2).await;
    });
    let (engine, tun) = (Arc::clone(&node.engine), Arc::clone(&node.tun));
    let inb = tokio::spawn(async move {
        let _ = engine.run_inbound(&*tun, &*io).await;
    });
    vec![out, inb]
}

#[tokio::test]
async fn bare_ip_frames_travel_one_packet_per_write() {
    let fx = NetmapFixture::default();
    let (a_id, b_id) = (fx.device(0), fx.device(1));
    let a_map = fx.netmap(a_id, &[1]);
    let mut b_map = fx.netmap(b_id, &[0]);
    b_map.rules.insert(InboundRule {
        from: Subject::Device(a_id),
        protocol: Protocol::Udp,
        ports: PortRange::single(53),
    });
    let a = node_with(&a_map, FrameFormat::Ip);
    let b = node_with(&b_map, FrameFormat::Ip);
    let hub = LoopbackHub::default();
    let mut tasks = spawn(&a, &hub, a_id);
    tasks.extend(spawn(&b, &hub, b_id));

    let (a6, b6) = (
        OrgPrefix::device_address(a_id),
        OrgPrefix::device_address(b_id),
    );
    let first = ipv6(a6, b6, proto::UDP, &udp(5000, 53, b"one"));
    let second = ipv6(a6, b6, proto::UDP, &udp(5000, 53, b"two"));
    a.tun.inject(first.clone());
    a.tun.inject(second.clone());
    let at_b = b.tun.wait_written(2).await;
    assert_eq!(at_b, vec![first, second], "bare packets, unchanged");

    // A frame of the other layout is refused by the pumps.
    let mut reader = FakeReader(Arc::new(FakeTun::new(FrameFormat::VirtioNet)));
    let io = hub.attach(fx.device(9));
    assert!(matches!(
        a.engine.run_outbound(&mut reader, &io).await,
        Err(EngineError::FrameFormat { .. })
    ));
    for task in tasks {
        task.abort();
    }
}

#[tokio::test]
async fn gso_out_coalesced_in_filtered_and_tracked() {
    let fx = NetmapFixture::default();
    let (a_id, b_id) = (fx.device(0), fx.device(1));
    let a_map = fx.netmap(a_id, &[1]);
    let mut b_map = fx.netmap(b_id, &[0]);
    b_map.peers.get_mut(&a_id).unwrap().groups = BTreeSet::new();
    b_map.rules.insert(InboundRule {
        from: Subject::Device(a_id),
        protocol: Protocol::Tcp,
        ports: PortRange::single(22),
    });
    let a = node(&a_map);
    let b = node(&b_map);
    let hub = LoopbackHub::default();
    let mut tasks = spawn(&a, &hub, a_id);
    tasks.extend(spawn(&b, &hub, b_id));

    // A → B: a 3000-byte TCP super-packet over IPv6 to port 22.
    let (a6, b6) = (
        OrgPrefix::device_address(a_id),
        OrgPrefix::device_address(b_id),
    );
    let payload: Vec<u8> = (0..3000u32).map(|i| (i % 253) as u8).collect();
    let mut super_packet = ipv6(
        a6,
        b6,
        proto::TCP,
        &tcp(40000, 22, 100, TCP_ACK | TCP_PSH, &payload),
    );
    let partial = Checksum::default()
        .pseudo_header(IpAddr::V6(a6), IpAddr::V6(b6), proto::TCP, 3020)
        .fold();
    super_packet[56..58].copy_from_slice(&partial.to_be_bytes());
    let hdr = VirtioNetHdr {
        needs_csum: true,
        gso: GsoKind::TcpV6,
        hdr_len: 60,
        gso_size: 1000,
        csum_start: 40,
        csum_offset: 16,
    };
    let mut frame = hdr.encode().to_vec();
    frame.extend_from_slice(&super_packet);
    a.tun.inject(frame);

    // A → B over IPv4 to UDP 9999: no rule at B, filtered there, but A
    // tracks it so B's reply gets in.
    let a4_at_a = a.aliases.get(a_id).unwrap();
    let b4_at_a = a.aliases.get(b_id).unwrap();
    a.tun.inject(plain(&ipv4(
        a4_at_a,
        b4_at_a,
        proto::UDP,
        &udp(5000, 9999, b"ping"),
    )));

    let at_b = b.tun.wait_written(1).await;
    assert_eq!(at_b.len(), 1);
    let written = VirtioNetHdr::decode(&at_b[0]).unwrap();
    assert_eq!(written.gso, GsoKind::TcpV6, "three segments coalesced back");
    assert_eq!(written.gso_size, 1000);
    assert_eq!(at_b[0].len(), VNET_HDR_LEN + 60 + 3000);
    assert_eq!(&at_b[0][VNET_HDR_LEN + 60..], &payload[..]);
    assert_eq!(a.engine.stats().segmented, 1, "one super-packet split");

    // B → A: the UDP reply, in B's alias space.
    let b4_at_b = b.aliases.get(b_id).unwrap();
    let a4_at_b = b.aliases.get(a_id).unwrap();
    b.tun.inject(plain(&ipv4(
        b4_at_b,
        a4_at_b,
        proto::UDP,
        &udp(9999, 5000, b"pong"),
    )));
    // And an unsolicited one A must drop.
    b.tun.inject(plain(&ipv4(
        b4_at_b,
        a4_at_b,
        proto::UDP,
        &udp(9999, 5001, b"nope"),
    )));

    let at_a = a.tun.wait_written(1).await;
    let reply = &at_a[0][VNET_HDR_LEN..];
    assert!(checksums_valid(reply));
    let header = IpHeader::parse(reply).unwrap();
    assert_eq!(header.src, IpAddr::V4(b4_at_a), "source in A's alias space");
    assert_eq!(header.dst, IpAddr::V4(a4_at_a));
    assert!(reply.ends_with(b"pong"));

    // Let the unsolicited packet arrive and be dropped.
    for _ in 0..100 {
        if a.engine.stats().filtered == 1 && b.engine.stats().filtered == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(a.engine.stats().filtered, 1);
    assert_eq!(b.engine.stats().filtered, 1);
    assert_eq!(a.tun.written.lock().unwrap().len(), 1);
    assert_eq!(a.engine.stats().sent, 4);
    for task in tasks {
        task.abort();
    }
}

#[tokio::test]
async fn unroutable_frames_are_counted_not_sent() {
    let fx = NetmapFixture::default();
    let a_id = fx.device(0);
    let a = node(&fx.netmap(a_id, &[1]));
    let hub = LoopbackHub::default();
    let tasks = spawn(&a, &hub, a_id);
    let own = OrgPrefix::device_address(a_id);
    let stranger = OrgPrefix::device_address(fx.device(7));
    a.tun
        .inject(plain(&ipv6(own, stranger, proto::UDP, &udp(1, 2, b"x"))));
    a.tun.inject(vec![1, 2, 3]);
    for _ in 0..100 {
        if a.engine.stats().unroutable == 1 && a.engine.stats().malformed == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(a.engine.stats().unroutable, 1);
    assert_eq!(a.engine.stats().malformed, 1);
    assert_eq!(a.engine.stats().sent, 0);
    for task in tasks {
        task.abort();
    }
}

#[tokio::test]
async fn the_gate_holds_packets_until_the_pair_is_connected_or_found() {
    let fx = NetmapFixture::default();
    let (a_id, b_id, c_id) = (fx.device(0), fx.device(1), fx.device(2));
    let mut a_map = fx.netmap(a_id, &[1]);
    a_map.outbound = acequia_core::OutboundMode::Lazy;
    let mut aliases = AliasTable::default();
    aliases.sync_netmap(&a_map, Instant::now());
    let (requests, mut asked) = mpsc::channel(8);
    let engine = Engine::new(
        &a_map,
        &aliases,
        FrameFormat::VirtioNet,
        ConntrackConfig::default(),
    )
    .with_gate(GateConfig::default(), requests);
    let hub = LoopbackHub::default();
    let io = hub.attach(a_id);
    let at_b = hub.attach(b_id);
    let at_c = hub.attach(c_id);
    let (a6, b6, c6) = (
        OrgPrefix::device_address(a_id),
        OrgPrefix::device_address(b_id),
        OrgPrefix::device_address(c_id),
    );
    let now = Instant::now();

    // The first packet to a held peer waits for the connect.
    let mut frame = plain(&ipv6(a6, b6, proto::UDP, &udp(1, 2, b"to b")));
    assert_eq!(engine.route_frame(&mut frame, now), Route::Held);
    assert_eq!(asked.try_recv(), Ok(PeerRequest::Connect(b_id)));
    engine.connected(&io, b_id, true).await.unwrap();
    let mut got = PeerBatch::default();
    at_b.recv_many(&mut got).await.unwrap();
    assert_eq!(got.len(), 1);

    // A lazy node holds packets to an unknown address of its organization
    // while it looks it up, then connects.
    let mut frame = plain(&ipv6(a6, c6, proto::UDP, &udp(1, 2, b"to c")));
    assert_eq!(engine.route_frame(&mut frame, now), Route::Held);
    assert_eq!(asked.try_recv(), Ok(PeerRequest::Lookup(c6)));
    let mut found = a_map.clone();
    found.peers.insert(c_id, fx.peer(2, None, BTreeSet::new()));
    aliases.sync_netmap(&found, Instant::now());
    engine.update(&found, &aliases);
    engine.looked_up(&io, c6, true).await.unwrap();
    assert_eq!(asked.try_recv(), Ok(PeerRequest::Connect(c_id)));
    engine.connected(&io, c_id, false).await.unwrap();
    let mut got = PeerBatch::default();
    at_c.recv_many(&mut got).await.unwrap();
    assert_eq!(got.len(), 1);

    // Outside the organization nothing is looked up.
    let elsewhere = "fd00::1".parse().unwrap();
    let mut frame = plain(&ipv6(a6, elsewhere, proto::UDP, &udp(1, 2, b"x")));
    assert_eq!(engine.route_frame(&mut frame, now), Route::Dropped);
    assert_eq!(engine.stats().unroutable, 1);
    let touched = engine.take_touched();
    assert!(touched.contains(&b_id) && touched.contains(&c_id));
}

#[tokio::test]
async fn a_packet_ahead_of_its_rule_gets_in_when_the_rule_comes() {
    let fx = NetmapFixture::default();
    let (a_id, b_id) = (fx.device(0), fx.device(1));
    let closed = fx.netmap(a_id, &[1]);
    let mut aliases = AliasTable::default();
    aliases.sync_netmap(&closed, Instant::now());
    let (requests, _asked) = mpsc::channel(8);
    let engine = Engine::new(
        &closed,
        &aliases,
        FrameFormat::Ip,
        ConntrackConfig::default(),
    )
    .with_gate(GateConfig::default(), requests);
    let a = Node {
        engine: Arc::new(engine),
        tun: Arc::new(FakeTun::new(FrameFormat::Ip)),
        aliases,
    };
    let hub = LoopbackHub::default();
    let tasks = spawn(&a, &hub, a_id);
    let from_b = hub.attach(b_id);
    let (a6, b6) = (
        OrgPrefix::device_address(a_id),
        OrgPrefix::device_address(b_id),
    );
    // One batch: once one waits, so does the other.
    let mut batch = PeerBatch::default();
    for (port, payload) in [(53, b"early"), (54, b"never")] {
        let packet = ipv6(b6, a6, proto::UDP, &udp(9, port, payload));
        batch.push(a_id, &packet).unwrap();
    }
    from_b.send_many(&batch).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while a.engine.early().is_empty() {
        assert!(Instant::now() < deadline, "nothing waits");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(a.tun.written.lock().unwrap().is_empty());

    let mut open = closed.clone();
    open.rules.insert(InboundRule {
        from: Subject::Device(b_id),
        protocol: Protocol::Udp,
        ports: PortRange::single(53),
    });
    a.engine.update(&open, &a.aliases);
    let written = a.tun.wait_written(1).await;
    assert!(written[0].ends_with(b"early"));
    assert_eq!(a.engine.stats().received, 1);

    // What no rule admits counts as refused once its time is over.
    assert_eq!(a.engine.stats().filtered, 0);
    tokio::time::sleep(Duration::from_millis(1_050)).await;
    a.engine.sweep(&from_b).await.unwrap();
    assert_eq!(a.engine.stats().filtered, 1);
    assert!(a.engine.early().is_empty());
    assert_eq!(a.tun.written.lock().unwrap().len(), 1);
    for task in tasks {
        task.abort();
    }
}
