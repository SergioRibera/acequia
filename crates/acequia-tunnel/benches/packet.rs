//! Per-packet costs of the client service hot path: checksums, GSO
//! splitting, GRO planning, IPv4 alias translation, the inbound filter and
//! connection tracking. `cargo bench -p acequia-service --bench packet`.
#![expect(clippy::unwrap_used, reason = "benchmark setup panics on bad fixtures")]

use std::collections::BTreeSet;
use std::hint::black_box;
use std::io::IoSlice;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use acequia_core::{
    AliasTable, DeviceId, DeviceName, DevicePublicKey, DeviceRecord, GroupId, InboundRule, LocalId,
    Netmap, OrgPrefix, OrgSigningKey, Peer, PortRange, Protocol, Subject, Transport, UserId,
};
use acequia_tunnel::filter::{Conntrack, FlowScope, InboundFilter};
use acequia_tunnel::packet::checksum::Checksum;
use acequia_tunnel::packet::gro::MAX_IOV;
use acequia_tunnel::packet::gso::{GsoKind, segment};
use acequia_tunnel::packet::{CoalesceConfig, Coalescer, IpHeader, PeerBatch, VirtioNetHdr};
use acequia_tunnel::translate::Addressing;

fn main() {
    divan::main();
}

const MSS: usize = 1220;

fn ipv6_tcp(src: Ipv6Addr, dst: Ipv6Addr, seq: u32, payload: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 60];
    p[0] = 0x60;
    p[4..6].copy_from_slice(&u16::try_from(20 + payload.len()).unwrap().to_be_bytes());
    p[6] = 6;
    p[7] = 64;
    p[8..24].copy_from_slice(&src.octets());
    p[24..40].copy_from_slice(&dst.octets());
    p[40..42].copy_from_slice(&40000u16.to_be_bytes());
    p[42..44].copy_from_slice(&22u16.to_be_bytes());
    p[44..48].copy_from_slice(&seq.to_be_bytes());
    p[52] = 5 << 4;
    p[53] = 0x10;
    p[54..56].copy_from_slice(&512u16.to_be_bytes());
    p.extend_from_slice(payload);
    let csum = Checksum::default()
        .pseudo_header(
            IpAddr::V6(src),
            IpAddr::V6(dst),
            6,
            u32::try_from(20 + payload.len()).unwrap(),
        )
        .add_bytes(&p[40..])
        .finish();
    p[56..58].copy_from_slice(&csum.to_be_bytes());
    p
}

fn ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
    let total = 28 + payload.len();
    let mut p = vec![0u8; 28];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&u16::try_from(total).unwrap().to_be_bytes());
    p[6] = 0x40;
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src.octets());
    p[16..20].copy_from_slice(&dst.octets());
    let csum = Checksum::default().add_bytes(&p[..20]).finish();
    p[10..12].copy_from_slice(&csum.to_be_bytes());
    p[20..22].copy_from_slice(&5000u16.to_be_bytes());
    p[22..24].copy_from_slice(&53u16.to_be_bytes());
    p[24..26].copy_from_slice(&u16::try_from(8 + payload.len()).unwrap().to_be_bytes());
    p.extend_from_slice(payload);
    let csum = Checksum::default()
        .pseudo_header(
            IpAddr::V4(src),
            IpAddr::V4(dst),
            17,
            u32::try_from(8 + payload.len()).unwrap(),
        )
        .add_bytes(&p[20..])
        .finish();
    p[26..28].copy_from_slice(&csum.to_be_bytes());
    p
}

#[divan::bench(args = [64, 1280, 65_535])]
fn checksum(bencher: divan::Bencher<'_, '_>, len: usize) {
    let bytes = vec![0xa5u8; len];
    bencher
        .counter(divan::counter::BytesCount::new(len))
        .bench(|| Checksum::default().add_bytes(black_box(&bytes)).finish());
}

/// Splitting a 64 KiB TCP/IPv6 super-packet into 1 280-byte packets
/// (53 segments): the outbound per-frame cost of TSO.
#[divan::bench]
fn gso_split_64k(bencher: divan::Bencher<'_, '_>) {
    let src: Ipv6Addr = "fd00::1".parse().unwrap();
    let dst: Ipv6Addr = "fd00::2".parse().unwrap();
    let payload = vec![7u8; 53 * MSS];
    let packet = ipv6_tcp(src, dst, 1, &payload);
    let hdr = VirtioNetHdr {
        needs_csum: true,
        gso: GsoKind::TcpV6,
        hdr_len: 60,
        gso_size: u16::try_from(MSS).unwrap(),
        csum_start: 40,
        csum_offset: 16,
    };
    let mut out = vec![0u8; 1 << 20];
    bencher
        .counter(divan::counter::ItemsCount::new(53usize))
        .bench_local(|| {
            segment(&hdr, black_box(&packet), &mut out, 0, |_| true)
                .unwrap()
                .used
        });
}

/// Planning and gathering the frames of 64 contiguous segments of one
/// flow: the inbound per-batch cost of GRO.
#[divan::bench]
fn gro_plan_64(bencher: divan::Bencher<'_, '_>) {
    let src: Ipv6Addr = "fd00::2".parse().unwrap();
    let dst: Ipv6Addr = "fd00::1".parse().unwrap();
    let peer = DeviceId::new(acequia_core::OrgId::from([1; 32]), LocalId::from([1; 16]));
    let mut batch = PeerBatch::default();
    for i in 0..64u32 {
        let seq = 1 + i * u32::try_from(MSS).unwrap();
        batch
            .push(peer, &ipv6_tcp(src, dst, seq, &[1; MSS]))
            .unwrap();
    }
    let mut coalescer = Coalescer::new(CoalesceConfig {
        tcp: true,
        udp: true,
    });
    bencher
        .counter(divan::counter::ItemsCount::new(64usize))
        .bench_local(|| {
            coalescer.plan(black_box(&batch));
            let mut used = 0;
            for frame in 0..coalescer.frames() {
                let mut slices = [IoSlice::new(&[]); MAX_IOV];
                used += coalescer.io_slices(&batch, frame, &mut slices);
            }
            used
        });
}

struct Shape {
    netmap: Netmap,
    aliases: AliasTable,
    peers: Vec<DeviceId>,
}

/// A node with `peers` peers in 64 groups (5 each) owned by 1 user per 4
/// devices, and the rule mix of the per-peer cost measurements: 1 org,
/// 16 group, 4 user and one device rule per 100 peers (1 021 rules at 100k
/// peers would be 1 + 16 + 4 + 1 000).
fn shape(peers: usize, device_rules: usize) -> Shape {
    let key = OrgSigningKey::from_secret(&[5; 32]);
    let org = key.public_key().org_id();
    let id = |n: usize, tag: u8| {
        let mut local = [tag; 16];
        local[..8].copy_from_slice(&(n as u64).to_le_bytes());
        LocalId::from(local)
    };
    let node = DeviceId::new(org, id(usize::MAX, 0));
    let mut netmap = Netmap::empty(node);
    let mut ids = Vec::with_capacity(peers);
    for n in 0..peers {
        let device = DeviceId::new(org, id(n, 1));
        let record = DeviceRecord {
            id: device,
            name: DeviceName::try_from(format!("dev{n}")).unwrap(),
            public_key: DevicePublicKey::from([1; 32]),
        };
        let groups: BTreeSet<GroupId> = (0..5)
            .map(|g| GroupId::new(org, id((n * 7 + g * 13) % 64, 2)))
            .collect();
        netmap.peers.insert(
            device,
            Peer {
                record: record.sign(&key).unwrap(),
                owner: Some(UserId::new(org, id(n / 4, 3))),
                groups,
                endpoints: Vec::new(),
            },
        );
        ids.push(device);
    }
    let rule = |from, protocol, first: u16, last: u16| InboundRule {
        from,
        protocol,
        ports: PortRange::try_from((first, last)).unwrap(),
    };
    netmap
        .rules
        .insert(rule(Subject::Org(org), Protocol::Icmp, 0, u16::MAX));
    for g in 0..16u16 {
        let group = GroupId::new(org, id(usize::from(g) * 3, 2));
        netmap.rules.insert(rule(
            Subject::Group(group),
            Protocol::Tcp,
            8000 + g * 10,
            8005 + g * 10,
        ));
    }
    for u in 0..4 {
        netmap.rules.insert(rule(
            Subject::User(UserId::new(org, id(u, 3))),
            Protocol::Any,
            0,
            u16::MAX,
        ));
    }
    for d in 0..device_rules {
        netmap.rules.insert(rule(
            Subject::Device(ids[(d * 37) % ids.len()]),
            Protocol::Udp,
            u16::try_from(10_000 + d % 50_000).unwrap(),
            u16::try_from(10_000 + d % 50_000).unwrap(),
        ));
    }
    let mut aliases = AliasTable::default();
    aliases.sync_netmap(&netmap, Instant::now());
    Shape {
        netmap,
        aliases,
        peers: ids,
    }
}

/// `Netmap::admits` (linear scan) against `InboundFilter::admits` with
/// 1 021 rules over 1 000 peers, probing 256 (peer, port) pairs.
mod filter_1021_rules {
    use super::{DeviceId, InboundFilter, Shape, Transport, shape};

    fn probes(shape: &Shape) -> Vec<(DeviceId, Transport)> {
        (0..256)
            .map(|i| {
                (
                    shape.peers[(i * 31) % shape.peers.len()],
                    Transport::Tcp(u16::try_from(8000 + i % 200).unwrap()),
                )
            })
            .collect()
    }

    #[divan::bench]
    fn netmap_linear(bencher: divan::Bencher<'_, '_>) {
        let shape = shape(1_000, 1_000);
        assert_eq!(shape.netmap.rules.len(), 1_021);
        let probes = probes(&shape);
        bencher
            .counter(divan::counter::ItemsCount::new(probes.len()))
            .bench_local(|| {
                probes
                    .iter()
                    .filter(|(p, t)| shape.netmap.admits(*p, *t))
                    .count()
            });
    }

    #[divan::bench]
    fn indexed(bencher: divan::Bencher<'_, '_>) {
        let shape = shape(1_000, 1_000);
        let filter = InboundFilter::new(&shape.netmap);
        let probes = probes(&shape);
        bencher
            .counter(divan::counter::ItemsCount::new(probes.len()))
            .bench_local(|| probes.iter().filter(|(p, t)| filter.admits(*p, *t)).count());
    }
}

/// Building the indexed filter for a netmap of `peers` peers (once per
/// netmap change).
#[divan::bench(args = [1_000, 10_000])]
fn filter_build(bencher: divan::Bencher<'_, '_>, peers: usize) {
    let shape = shape(peers, peers / 100);
    bencher.bench_local(|| InboundFilter::new(black_box(&shape.netmap)));
}

/// Inbound IPv4 translation of a 1 280-byte UDP packet (address rewrite
/// and two incremental checksum updates).
#[divan::bench]
fn translate_inbound_v4(bencher: divan::Bencher<'_, '_>) {
    let shape = shape(100, 1);
    let addressing = Addressing::new(&shape.netmap, &shape.aliases);
    let peer = shape.peers[3];
    let packet = ipv4_udp(
        Ipv4Addr::new(100, 90, 0, 1),
        Ipv4Addr::new(100, 80, 0, 1),
        &[0; 1252],
    );
    let mut work = packet.clone();
    bencher.bench_local(|| {
        work.copy_from_slice(&packet);
        addressing
            .inbound(peer, black_box(&mut work))
            .unwrap()
            .total_len
    });
}

/// Inbound IPv6 classification of a 1 280-byte TCP packet from a peer of
/// a 10 000-peer netmap (source identity check, no rewrite).
#[divan::bench]
fn translate_inbound_v6(bencher: divan::Bencher<'_, '_>) {
    let shape = shape(10_000, 100);
    let addressing = Addressing::new(&shape.netmap, &shape.aliases);
    let peer = shape.peers[3];
    let packet = ipv6_tcp(
        OrgPrefix::device_address(peer),
        OrgPrefix::device_address(shape.netmap.node),
        1,
        &[0; 1220],
    );
    let mut work = packet.clone();
    bencher.bench_local(|| {
        addressing
            .inbound(peer, black_box(&mut work))
            .unwrap()
            .total_len
    });
}

/// Connection tracking of an inbound reply with 10 000 tracked flows.
#[divan::bench]
fn conntrack_reply_10k_flows(bencher: divan::Bencher<'_, '_>) {
    let peer = DeviceId::new(acequia_core::OrgId::from([1; 32]), LocalId::from([1; 16]));
    let (us, them) = (Ipv4Addr::new(100, 64, 0, 1), Ipv4Addr::new(100, 64, 0, 2));
    let mut conntrack = Conntrack::default();
    let now = Instant::now();
    for port in 0..10_000u16 {
        let mut p = ipv4_udp(us, them, b"q");
        p[20..22].copy_from_slice(&(20_000 + port).to_be_bytes());
        conntrack.outbound(
            peer,
            FlowScope::Mesh,
            &IpHeader::parse(&p).unwrap(),
            &p,
            now,
        );
    }
    let mut reply = ipv4_udp(them, us, b"a");
    reply[20..22].copy_from_slice(&53u16.to_be_bytes());
    reply[22..24].copy_from_slice(&25_000u16.to_be_bytes());
    let header = IpHeader::parse(&reply).unwrap();
    bencher
        .bench_local(|| conntrack.inbound(peer, FlowScope::Mesh, black_box(&header), &reply, now));
}
