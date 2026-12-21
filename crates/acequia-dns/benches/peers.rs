//! What each peer of a netmap costs: on the wire, in node memory, in node
//! CPU, and on the coordinator per session sync. The numbers size the
//! per-node budget of outbound peers sent ahead of time.
//!
//! Peer shape (deterministic, seeded): one organization, names of 10–20
//! characters, two devices per owner, 0–10 groups per device (uniform,
//! mean 5) out of 64. Rules: one organization rule, 16 group rules, 4 user
//! rules and one device rule per 100 peers. One pinned blocklist.
//!
//! `cargo bench -p acequia-dns --bench peers` measures 100, 1k, 10k and 100k
//! peers and prints the wire sizes first; `cargo test` runs every benchmark
//! once with 200 peers. Heap figures come from the allocation profiler:
//! retained bytes are `alloc + grow - dealloc - shrink` of the `heap`
//! benchmarks, which return what they build.

#![expect(
    clippy::unwrap_used,
    reason = "benchmark setup: a panic is the right failure"
)]

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Instant;

use acequia_core::control::{Envelope, ProtocolVersion, ServerMessage};
use acequia_core::{
    AliasTable, BlocklistFormat, BlocklistRef, DeviceId, DeviceName, DevicePublicKey, DeviceRecord,
    GroupId, InboundRule, LocalId, Netmap, NetmapDelta, NetmapVersion, NodeDns, OrgDomain, OrgId,
    OrgSigningKey, OutboundMode, Peer, PortRange, Protocol, Subject, Transport, TrustedOrgs,
    UserId,
};
use acequia_dns::{MeshDomains, MeshZones};
use divan::{AllocProfiler, Bencher};

#[global_allocator]
static ALLOC: AllocProfiler = AllocProfiler::system();

/// Groups of the organization.
const GROUPS: u8 = 64;
/// Most groups a device belongs to.
const MAX_GROUPS_PER_DEVICE: u64 = 10;
/// One device rule per this many peers.
const PEERS_PER_DEVICE_RULE: u32 = 100;
/// Largest control frame the coordinator sends (`acequia_coordinator::MAX_FRAME`).
const MAX_FRAME: usize = 1_000_000;
/// zudp 0.4.2 reassembles at most 1 024 fragments (`frag::MAX_FRAG_RECV`)
/// of one MTU of payload each: 1 400 bytes by default, at most 1 472 after
/// path MTU discovery (`mtu::DEFAULT_MTU_CEILING`).
const ZUDP_REASSEMBLY: [usize; 2] = [1_024 * 1_400, 1_024 * 1_472];

/// `SplitMix64`: deterministic, dependency-free.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform in `0..=max`.
    fn upto(&mut self, max: u64) -> u64 {
        self.next() % (max + 1)
    }

    fn bytes<const N: usize>(&mut self) -> [u8; N] {
        let mut out = [0; N];
        for chunk in out.chunks_mut(8) {
            let word = self.next().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
        out
    }
}

/// One organization and the generator of its devices.
struct Org {
    key: OrgSigningKey,
    groups: Vec<GroupId>,
}

impl Org {
    fn new() -> Self {
        let key = OrgSigningKey::from_secret(&[7; 32]);
        let org = key.public_key().org_id();
        let groups = (0..GROUPS)
            .map(|serial| GroupId::new(org, LocalId::from([serial; 16])))
            .collect();
        Self { key, groups }
    }

    fn device(&self, serial: u32) -> DeviceId {
        let mut local = [0; 16];
        local[0] = 3;
        local[1..5].copy_from_slice(&serial.to_be_bytes());
        DeviceId::new(self.key.public_key().org_id(), LocalId::from(local))
    }

    fn user(&self, serial: u32) -> UserId {
        let mut local = [0; 16];
        local[0] = 2;
        local[1..5].copy_from_slice(&serial.to_be_bytes());
        UserId::new(self.key.public_key().org_id(), LocalId::from(local))
    }

    /// Device `serial`, its shape drawn from a generator seeded by it.
    fn peer(&self, serial: u32) -> Peer {
        let mut rng = Rng(u64::from(serial).wrapping_mul(0x2545_F491_4F6C_DD1D));
        let record = DeviceRecord {
            id: self.device(serial),
            name: name(serial, &mut rng),
            public_key: DevicePublicKey::from(rng.bytes::<32>()),
        };
        let mut groups = BTreeSet::new();
        let count = rng.upto(MAX_GROUPS_PER_DEVICE);
        while (groups.len() as u64) < count {
            let index = usize::try_from(rng.next() % u64::from(GROUPS)).unwrap();
            groups.insert(self.groups[index]);
        }
        Peer {
            record: record.sign(&self.key).unwrap(),
            owner: Some(self.user(serial / 2)),
            groups,
            endpoints: Vec::new(),
        }
    }

    fn rules(&self, peers: u32) -> BTreeSet<InboundRule> {
        let tcp = |port| (Protocol::Tcp, PortRange::single(port));
        let mut rules = BTreeSet::from([InboundRule {
            from: Subject::Org(self.key.public_key().org_id()),
            protocol: Protocol::Icmp,
            ports: PortRange::ALL,
        }]);
        for (serial, &group) in (0u16..16).zip(&self.groups) {
            let (protocol, ports) = tcp(8000 + serial);
            rules.insert(InboundRule {
                from: Subject::Group(group),
                protocol,
                ports,
            });
        }
        for serial in 0..4 {
            rules.insert(InboundRule {
                from: Subject::User(self.user(serial)),
                protocol: Protocol::Any,
                ports: PortRange::ALL,
            });
        }
        for serial in (0..peers).step_by(usize::try_from(PEERS_PER_DEVICE_RULE).unwrap()) {
            let (protocol, ports) = tcp(22);
            rules.insert(InboundRule {
                from: Subject::Device(self.device(serial)),
                protocol,
                ports,
            });
        }
        rules
    }
}

/// `<kind>-<serial base 36>-<random>`, 10 to 20 characters, unique.
fn name(serial: u32, rng: &mut Rng) -> DeviceName {
    const KINDS: [&str; 6] = ["lap", "pc", "srv", "ph", "tab", "ci"];
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789";
    let kind = KINDS[usize::try_from(rng.next() % 6).unwrap()];
    let mut text = format!("{kind}-{}-", base36(serial));
    let length = 10 + usize::try_from(rng.upto(10)).unwrap();
    let fill = length.saturating_sub(text.len()).max(1);
    for _ in 0..fill {
        let index = usize::try_from(rng.next() % 36).unwrap();
        text.push(char::from(ALPHABET[index]));
    }
    DeviceName::try_from(text).unwrap()
}

fn base36(mut value: u32) -> String {
    let mut digits = Vec::new();
    loop {
        digits.push(char::from_digit(value % 36, 36).unwrap());
        value /= 36;
        if value == 0 {
            break;
        }
    }
    digits.iter().rev().collect()
}

/// A node's netmap with `peers` peers, the deltas it typically receives
/// and its encodings.
struct Fixture {
    org: Org,
    trusted: TrustedOrgs,
    netmap: Netmap,
    /// The netmap after one more device became reachable.
    added: Netmap,
    /// The netmap after one peer joined another group.
    regrouped: Netmap,
    /// The netmap after one group rule was added.
    rules_changed: Netmap,
    /// `Snapshot` control frame.
    snapshot: Vec<u8>,
    /// What the coordinator stores per sent or acknowledged netmap.
    stored: Vec<u8>,
}

impl Fixture {
    fn new(peers: u32) -> Self {
        let org = Org::new();
        let trusted = [org.key.public_key()].into_iter().collect();
        // The node is device 0; its peers are 1..=peers.
        let node = org.device(0);
        let netmap = Netmap {
            node,
            version: NetmapVersion(1),
            peers: (1..=peers)
                .map(|serial| (org.device(serial), org.peer(serial)))
                .collect(),
            rules: org.rules(peers),
            dns: NodeDns {
                blocklists: BTreeSet::from([BlocklistRef {
                    url: "https://lists.example.com/ads-and-tracking.txt".to_owned(),
                    blake3: [9; 32],
                    format: BlocklistFormat::Domains,
                }]),
                upstream: Vec::new(),
                allowed: std::collections::BTreeSet::new(),
            },
            outbound: OutboundMode::Ahead,
            access: acequia_core::NodeAccess::default(),
            names: acequia_core::DirectoryNames::default(),
        };

        let next = |change: &dyn Fn(&mut Netmap)| {
            let mut next = netmap.clone();
            next.version = NetmapVersion(2);
            change(&mut next);
            next
        };
        let added = next(&|next| {
            next.peers
                .insert(org.device(peers + 1), org.peer(peers + 1));
        });
        let regrouped = next(&|next| {
            if let Some(peer) = next.peers.values_mut().next() {
                let group = *org
                    .groups
                    .iter()
                    .find(|g| !peer.groups.contains(g))
                    .unwrap();
                peer.groups.insert(group);
            }
        });
        let rules_changed = next(&|next| {
            next.rules.insert(InboundRule {
                from: Subject::Group(org.groups[40]),
                protocol: Protocol::Udp,
                ports: PortRange::try_from((60_000, 61_000)).unwrap(),
            });
        });

        let home = org.key.public_key().org_id();
        let snapshot = frame(ServerMessage::Snapshot(Box::new(netmap.clone())), home);
        let stored = netmap.encode(Some(home)).unwrap();
        Self {
            org,
            trusted,
            netmap,
            added,
            regrouped,
            rules_changed,
            snapshot,
            stored,
        }
    }

    fn delta(&self, next: &Netmap) -> NetmapDelta {
        self.netmap.diff(next)
    }

    fn home(&self) -> OrgId {
        self.org.key.public_key().org_id()
    }

    fn domains(&self) -> MeshDomains {
        MeshDomains::new(
            self.org.key.public_key().org_id(),
            OrgDomain::try_from("corp.example.com").unwrap(),
        )
    }

    fn own_name() -> DeviceName {
        DeviceName::try_from("lap-0-node").unwrap()
    }

    fn aliases(&self) -> AliasTable {
        let mut aliases = AliasTable::default();
        aliases.reserve(Ipv4Addr::new(100, 100, 100, 100)).unwrap();
        aliases.sync_netmap(&self.netmap, Instant::now());
        aliases
    }
}

/// A control frame as the coordinator sends it: ids of the node's own
/// organization relative to it.
fn frame(message: ServerMessage, home: OrgId) -> Vec<u8> {
    Envelope::new(ProtocolVersion::V1, message)
        .encode(Some(home))
        .unwrap()
}

/// Fixtures sign every record; build each size once.
fn fixture(peers: u32) -> Arc<Fixture> {
    static CACHE: LazyLock<Mutex<BTreeMap<u32, Arc<Fixture>>>> = LazyLock::new(Mutex::default);
    let mut cache = CACHE.lock().unwrap();
    Arc::clone(
        cache
            .entry(peers)
            .or_insert_with(|| Arc::new(Fixture::new(peers))),
    )
}

fn benchmarking() -> bool {
    std::env::args().any(|arg| arg == "--bench")
}

/// Benchmark sizes; one small size when run as a test.
fn sizes() -> &'static [u32] {
    if benchmarking() {
        &[100, 1_000, 10_000, 100_000]
    } else {
        &[200]
    }
}

/// Wire sizes per peer count, and where a snapshot stops fitting in one
/// control frame.
#[expect(
    clippy::cast_precision_loss,
    reason = "byte and peer counts stay far below 2^52"
)]
fn print_wire_sizes() {
    let empty = Fixture::new(0);
    let fixed = empty.snapshot.len();
    println!("netmap wire sizes (postcard, control envelope)");
    println!(
        "{:>8} {:>12} {:>9} {:>12} {:>10} {:>10} {:>10}",
        "peers", "snapshot", "B/peer", "stored", "+1 peer", "regroup", "+1 rule"
    );
    let mut slope = 0.0;
    for &peers in sizes() {
        let fixture = fixture(peers);
        let delta = |next: &Netmap| {
            frame(
                ServerMessage::Delta(Box::new(fixture.delta(next))),
                fixture.home(),
            )
            .len()
        };
        let snapshot = fixture.snapshot.len();
        slope = (snapshot - fixed) as f64 / f64::from(peers);
        println!(
            "{peers:>8} {snapshot:>12} {slope:>9.1} {:>12} {:>10} {:>10} {:>10}",
            fixture.stored.len(),
            delta(&fixture.added),
            delta(&fixture.regrouped),
            delta(&fixture.rules_changed),
        );
    }
    let largest = fixture(*sizes().last().unwrap());
    let peers = &largest.netmap.peers;
    let mean = |size: &dyn Fn(&Peer) -> usize| {
        peers.values().map(size).sum::<usize>() as f64 / peers.len() as f64
    };
    let home = largest.home();
    let size = |value: &dyn erased::Encode| value.size(home);
    println!(
        "mean peer entry (ids relative to the node's organization; the list \
         carries no map key): record {:.1} + owner {:.1} + groups {:.1} ({:.2} groups) + endpoints {:.1} B",
        mean(&|peer| size(&peer.record)),
        mean(&|peer| size(&peer.owner)),
        mean(&|peer| size(&peer.groups)),
        mean(&|peer| peer.groups.len()),
        mean(&|peer| size(&peer.endpoints)),
    );
    println!(
        "rules: {} ({} B), DNS settings {} B",
        largest.netmap.rules.len(),
        size(&largest.netmap.rules),
        size(&largest.netmap.dns),
    );
    for (label, cap) in [
        ("coordinator MAX_FRAME", MAX_FRAME),
        ("zudp 1024 x 1400", ZUDP_REASSEMBLY[0]),
        ("zudp 1024 x 1472", ZUDP_REASSEMBLY[1]),
    ] {
        println!(
            "{label}: {cap} B, about {:.0} peers",
            (cap - fixed) as f64 / slope
        );
    }
}

/// Object-safe encoded size, for the per-field breakdown.
mod erased {
    use acequia_core::OrgId;
    use acequia_core::control::encode_value;

    pub(super) trait Encode {
        fn size(&self, home: OrgId) -> usize;
    }

    impl<T: serde::Serialize> Encode for T {
        fn size(&self, home: OrgId) -> usize {
            encode_value(self, Some(home)).unwrap().len()
        }
    }
}

fn main() {
    print_wire_sizes();
    divan::main();
}

/// Node side: what receiving and holding a netmap costs.
mod node {
    use super::{
        AliasTable, Bencher, Envelope, Fixture, MeshZones, ServerMessage, Transport, fixture, sizes,
    };
    use std::time::Instant;

    /// Decoding a snapshot frame.
    #[divan::bench(args = sizes(), sample_count = 10)]
    fn decode_snapshot(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let home = Some(fixture.home());
        bencher.bench(|| Envelope::<ServerMessage>::decode(&fixture.snapshot, home).unwrap());
    }

    /// Verifying a decoded snapshot: one Ed25519 signature per peer,
    /// checked in a batch.
    #[divan::bench(args = sizes(), sample_count = 5)]
    fn verify_snapshot(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        bencher.bench(|| fixture.netmap.verify(&fixture.trusted).unwrap());
    }

    /// Verifying every record one by one, as before batching.
    #[divan::bench(args = sizes(), sample_count = 5)]
    fn verify_snapshot_one_by_one(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        bencher.bench(|| {
            for peer in fixture.netmap.peers.values() {
                peer.record.verify(&fixture.trusted).unwrap();
            }
        });
    }

    /// Verifying a resync snapshot against the netmap held, one peer added:
    /// only the new record is checked.
    #[divan::bench(args = sizes(), sample_count = 10)]
    fn verify_resync(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        bencher.bench(|| {
            fixture
                .added
                .verify_reusing(&fixture.trusted, Some(&fixture.netmap))
                .unwrap();
        });
    }

    /// Applying the delta of one new peer.
    #[divan::bench(args = sizes(), sample_count = 20)]
    fn apply_added(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let delta = fixture.delta(&fixture.added);
        bencher
            .with_inputs(|| (fixture.netmap.clone(), delta.clone()))
            .bench_local_values(|(mut netmap, delta)| {
                netmap.apply(delta, &fixture.trusted).unwrap();
                netmap
            });
    }

    /// Applying the delta of one peer that joined a group.
    #[divan::bench(args = sizes(), sample_count = 20)]
    fn apply_regrouped(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let delta = fixture.delta(&fixture.regrouped);
        bencher
            .with_inputs(|| (fixture.netmap.clone(), delta.clone()))
            .bench_local_values(|(mut netmap, delta)| {
                netmap.apply(delta, &fixture.trusted).unwrap();
                netmap
            });
    }

    /// Applying a new rule set.
    #[divan::bench(args = sizes(), sample_count = 20)]
    fn apply_rules(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let delta = fixture.delta(&fixture.rules_changed);
        bencher
            .with_inputs(|| (fixture.netmap.clone(), delta.clone()))
            .bench_local_values(|(mut netmap, delta)| {
                netmap.apply(delta, &fixture.trusted).unwrap();
                netmap
            });
    }

    /// Assigning aliases to every peer of a fresh netmap.
    #[divan::bench(args = sizes(), sample_count = 10)]
    fn aliases_full(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        bencher.bench(|| fixture.aliases());
    }

    /// Moving aliases by the delta of one peer coming or going
    /// (alternating): O(change).
    #[divan::bench(args = sizes(), sample_count = 20)]
    fn aliases_one_change(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let mut aliases: AliasTable = fixture.aliases();
        let changes = fixture.delta(&fixture.added).peer_changes();
        let mut flip = false;
        bencher.bench_local(|| {
            flip = !flip;
            if flip {
                aliases.apply_changes(&changes, Instant::now())
            } else {
                aliases.update([], changes.upserted.iter().copied(), Instant::now())
            }
        });
    }

    /// Re-syncing aliases with the whole netmap after one peer came or
    /// went (alternating), as before incremental updates: O(peers).
    #[divan::bench(args = sizes(), sample_count = 20)]
    fn aliases_one_change_sync(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let mut aliases: AliasTable = fixture.aliases();
        let mut flip = false;
        bencher.bench_local(|| {
            flip = !flip;
            let netmap = if flip {
                &fixture.added
            } else {
                &fixture.netmap
            };
            aliases.sync_netmap(netmap, Instant::now())
        });
    }

    /// Rebuilding the DNS stub's mesh records.
    #[divan::bench(args = sizes(), sample_count = 10)]
    fn zone_build(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let aliases = fixture.aliases();
        let domains = fixture.domains();
        let own = Fixture::own_name();
        bencher.bench(|| MeshZones::build(&fixture.netmap, Some(&own), &domains, &aliases));
    }

    /// Moving the DNS records by the delta of one peer coming or going
    /// (alternating): O(change).
    #[divan::bench(args = sizes(), sample_count = 20)]
    fn zone_one_change(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let mut aliases = fixture.aliases();
        let domains = fixture.domains();
        let own = Fixture::own_name();
        let mut zones = MeshZones::build(&fixture.netmap, Some(&own), &domains, &aliases);
        let added = fixture.delta(&fixture.added).peer_changes();
        let removed = fixture.added.diff(&fixture.netmap).peer_changes();
        let mut flip = false;
        bencher.bench_local(|| {
            flip = !flip;
            let (netmap, changes) = if flip {
                (&fixture.added, &added)
            } else {
                (&fixture.netmap, &removed)
            };
            let alias_changes = aliases.apply_changes(changes, Instant::now());
            zones.apply(netmap, changes, &aliases, &alias_changes);
        });
    }

    /// Filtering one inbound packet no rule admits: every rule is checked.
    #[divan::bench(args = sizes())]
    fn admits_rejected(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let from = fixture.org.device(peers / 2 + 1);
        bencher.bench(|| {
            fixture
                .netmap
                .admits(divan::black_box(from), Transport::Udp(5353))
        });
    }
}

/// Coordinator side: building and sending one node's update.
mod coordinator {
    use super::{Bencher, Envelope, ProtocolVersion, ServerMessage, fixture, sizes};
    use acequia_core::Netmap;

    /// Encoding a snapshot frame from a built netmap.
    #[divan::bench(args = sizes(), sample_count = 10)]
    fn encode_snapshot(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        bencher
            .with_inputs(|| {
                Envelope::new(
                    ProtocolVersion::V1,
                    ServerMessage::Snapshot(Box::new(fixture.netmap.clone())),
                )
            })
            .bench_local_refs(|envelope| envelope.encode(Some(fixture.home())).unwrap());
    }

    /// One delta sync as `Coordinator::sync` ran it before content digests,
    /// without the database round trips and without building the netmap
    /// from the cached view: decode the stored acknowledged and sent
    /// netmaps, diff against the current one, encode the delta frame and
    /// both stored netmaps.
    #[divan::bench(args = sizes(), sample_count = 10)]
    fn sync_delta_decoding_both(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let home = Some(fixture.home());
        bencher.bench(|| {
            let acked = Netmap::decode(&fixture.stored, home).unwrap();
            let sent = Netmap::decode(&fixture.stored, home).unwrap();
            let current = &fixture.added;
            let delta = sent.diff(current);
            let frame = Envelope::new(ProtocolVersion::V1, ServerMessage::Delta(Box::new(delta)))
                .encode(home)
                .unwrap();
            let stored = [acked.encode(home).unwrap(), current.encode(home).unwrap()];
            (frame, stored)
        });
    }

    /// One delta sync as `Coordinator::sync` runs it now: the current
    /// netmap's content digest differs from the stored one, so only the
    /// base the node holds is decoded; the acknowledged copy moves in SQL
    /// without being decoded or encoded again.
    #[divan::bench(args = sizes(), sample_count = 10)]
    fn sync_delta(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let home = Some(fixture.home());
        let stored_digest = fixture.netmap.content_digest();
        bencher.bench(|| {
            let current = &fixture.added;
            assert_ne!(current.content_digest(), stored_digest);
            let sent = Netmap::decode(&fixture.stored, home).unwrap();
            let delta = sent.diff(current);
            let frame = Envelope::new(ProtocolVersion::V1, ServerMessage::Delta(Box::new(delta)))
                .encode(home)
                .unwrap();
            (frame, current.encode(home).unwrap())
        });
    }

    /// A sync whose netmap did not change: the content digest matches the
    /// stored one and nothing is decoded.
    #[divan::bench(args = sizes(), sample_count = 10)]
    fn sync_current(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let stored_digest = fixture.netmap.content_digest();
        bencher.bench(|| fixture.netmap.content_digest() == stored_digest);
    }
}

/// Retained heap: each benchmark returns what it builds, so
/// `alloc + grow - dealloc - shrink` is what the structure keeps.
mod heap {
    use super::{
        BTreeSet, Bencher, DeviceId, Envelope, Fixture, HashSet, InboundRule, MeshZones,
        ServerMessage, fixture, sizes,
    };

    /// The decoded netmap (peers, rules, DNS settings).
    #[divan::bench(args = sizes(), sample_count = 3, sample_size = 1)]
    fn netmap(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let home = Some(fixture.home());
        bencher.bench(|| Envelope::<ServerMessage>::decode(&fixture.snapshot, home).unwrap());
    }

    /// The rule set alone, which the inbound filter scans.
    #[divan::bench(args = sizes(), sample_count = 3, sample_size = 1)]
    fn rules(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let encoded = postcard::to_stdvec(&fixture.netmap.rules).unwrap();
        bencher.bench(|| postcard::from_bytes::<BTreeSet<InboundRule>>(&encoded).unwrap());
    }

    /// The alias table holding the node and every peer.
    #[divan::bench(args = sizes(), sample_count = 3, sample_size = 1)]
    fn aliases(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        bencher.bench(|| fixture.aliases());
    }

    /// The DNS stub's mesh records.
    #[divan::bench(args = sizes(), sample_count = 3, sample_size = 1)]
    fn zone(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        let aliases = fixture.aliases();
        let domains = fixture.domains();
        let own = Fixture::own_name();
        bencher.bench(|| MeshZones::build(&fixture.netmap, Some(&own), &domains, &aliases));
    }

    /// A `BTreeSet<DeviceId>` of the peers: the coordinator's cached view
    /// (`NodeView::peers`), the session's `Streaming::peers` and the
    /// router's `Attached::peers` each hold one per attached node.
    #[divan::bench(args = sizes(), sample_count = 3, sample_size = 1)]
    fn peer_set(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        bencher.bench(|| {
            fixture
                .netmap
                .peers
                .keys()
                .copied()
                .collect::<BTreeSet<DeviceId>>()
        });
    }

    /// A `HashSet<DeviceId>` of the peers: the router's watcher sets hold
    /// one entry per (peer, attached node) pair.
    #[divan::bench(args = sizes(), sample_count = 3, sample_size = 1)]
    fn watcher_set(bencher: Bencher<'_, '_>, peers: u32) {
        let fixture = fixture(peers);
        bencher.bench(|| {
            fixture
                .netmap
                .peers
                .keys()
                .copied()
                .collect::<HashSet<DeviceId>>()
        });
    }
}
