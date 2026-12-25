//! End-to-end tests: the stub server on loopback in front of fake upstream
//! resolvers.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside #[test] functions panic on setup failures"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU8;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use acequia_core::{
    AliasTable, BlocklistFormat, BlocklistRef, DeviceId, DeviceName, DevicePublicKey, DeviceRecord,
    LocalId, Netmap, NetmapVersion, NodeDns, OrgDomain, OrgId, OrgPrefix, OrgSigningKey, Peer,
};
use acequia_dns::{
    BlockHistory, BlockResponse, BlockSink, BlockSource, Blocklist, CacheConfig, FIREFOX_CANARY,
    Filter, ForwardConfig, MeshDomains, MeshLookup, MeshZones, RateLimit, Resolver, ResolverConfig,
    Server, ServerConfig, Transport, Upstreams,
};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::{EdnsCode, EdnsOption};
use hickory_proto::rr::rdata::{A, AAAA, SOA};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const ANSWER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);
const SPOOFED: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 66);

/// How a fake upstream answers.
#[derive(Clone, Copy, Debug)]
enum Behavior {
    /// One A record with TTL 300.
    Answer,
    /// NXDOMAIN with an SOA (minimum 120).
    NxDomain,
    /// SERVFAIL.
    ServFail,
    /// Never answers.
    Silent,
    /// UDP answers are truncated; TCP gets the full answer.
    TruncateUdp,
    /// `n` A records (too large for a plain 512-byte UDP response).
    Many(u8),
    /// `n` A records over UDP and TCP alike, ignoring the advertised
    /// payload size.
    Large(u16),
    /// Before the real answer: one packet with a wrong id, one with a wrong
    /// question, and a perfect copy with a bogus address from another port.
    Spoof,
}

struct FakeUpstream {
    addr: SocketAddr,
    udp_queries: Arc<AtomicUsize>,
    tcp_queries: Arc<AtomicUsize>,
    last_query: Arc<Mutex<Option<Message>>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for FakeUpstream {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn answer(query: &Message, behavior: Behavior, over_tcp: bool) -> Message {
    let mut response = Message::response(query.metadata.id, OpCode::Query);
    response.metadata.recursion_available = true;
    response.queries.clone_from(&query.queries);
    let name = query.queries[0].name().clone();
    match behavior {
        Behavior::Answer | Behavior::Spoof => {
            response.add_answer(Record::from_rdata(name, 300, RData::A(A(ANSWER))));
        }
        Behavior::NxDomain => {
            let apex = Name::from_ascii("example.").unwrap();
            response.metadata.response_code = ResponseCode::NXDomain;
            response.add_authority(Record::from_rdata(
                apex.clone(),
                900,
                RData::SOA(SOA::new(apex.clone(), apex, 1, 1, 1, 1, 120)),
            ));
        }
        Behavior::ServFail => response.metadata.response_code = ResponseCode::ServFail,
        Behavior::Silent => {}
        Behavior::TruncateUdp => {
            if over_tcp {
                response.add_answer(Record::from_rdata(name, 300, RData::A(A(ANSWER))));
            } else {
                response.metadata.truncation = true;
            }
        }
        Behavior::Many(n) => {
            for i in 0..n {
                response.add_answer(Record::from_rdata(
                    name.clone(),
                    300,
                    RData::A(A(Ipv4Addr::new(192, 0, 2, i))),
                ));
            }
        }
        Behavior::Large(n) => {
            for i in 0..u32::from(n) {
                response.add_answer(Record::from_rdata(
                    name.clone(),
                    300,
                    RData::A(A(Ipv4Addr::from(0x0a00_0000 + i))),
                ));
            }
        }
    }
    if query.edns.is_some() {
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        response.set_edns(edns);
    }
    response
}

impl FakeUpstream {
    async fn start(behavior: Behavior) -> Self {
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(addr).await.unwrap();
        let udp_queries = Arc::new(AtomicUsize::new(0));
        let tcp_queries = Arc::new(AtomicUsize::new(0));
        let last_query = Arc::new(Mutex::new(None));

        let udp_task = {
            let (udp_queries, last_query) = (Arc::clone(&udp_queries), Arc::clone(&last_query));
            tokio::spawn(async move {
                let spoofer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
                let mut buffer = vec![0u8; 65_535];
                loop {
                    let (len, peer) = udp.recv_from(&mut buffer).await.unwrap();
                    let query = Message::from_vec(&buffer[..len]).unwrap();
                    udp_queries.fetch_add(1, Ordering::SeqCst);
                    *last_query.lock().unwrap() = Some(query.clone());
                    if matches!(behavior, Behavior::Silent) {
                        continue;
                    }
                    if matches!(behavior, Behavior::Spoof) {
                        let mut wrong_id = answer(&query, Behavior::Answer, false);
                        wrong_id.metadata.id = query.metadata.id.wrapping_add(1);
                        wrong_id.answers[0].data = RData::A(A(SPOOFED));
                        udp.send_to(&wrong_id.to_vec().unwrap(), peer)
                            .await
                            .unwrap();

                        let mut wrong_question = answer(&query, Behavior::Answer, false);
                        wrong_question.queries[0]
                            .set_name(Name::from_ascii("evil.example.").unwrap());
                        udp.send_to(&wrong_question.to_vec().unwrap(), peer)
                            .await
                            .unwrap();

                        let mut other_port = answer(&query, Behavior::Answer, false);
                        other_port.answers[0].data = RData::A(A(SPOOFED));
                        spoofer
                            .send_to(&other_port.to_vec().unwrap(), peer)
                            .await
                            .unwrap();

                        udp.send_to(b"garbage", peer).await.unwrap();
                    }
                    let mut response = answer(&query, behavior, false);
                    let sent = udp.send_to(&response.to_vec().unwrap(), peer).await;
                    if sent.is_err() {
                        // macOS sends datagrams of 9216 bytes at most: do as
                        // a server whose answer does not fit.
                        response.answers.clear();
                        response.metadata.truncation = true;
                        udp.send_to(&response.to_vec().unwrap(), peer)
                            .await
                            .unwrap();
                    }
                }
            })
        };
        let tcp_task = {
            let tcp_queries = Arc::clone(&tcp_queries);
            tokio::spawn(async move {
                loop {
                    let (mut stream, _) = tcp.accept().await.unwrap();
                    let tcp_queries = Arc::clone(&tcp_queries);
                    tokio::spawn(async move {
                        let len = stream.read_u16().await.unwrap();
                        let mut request = vec![0u8; usize::from(len)];
                        stream.read_exact(&mut request).await.unwrap();
                        tcp_queries.fetch_add(1, Ordering::SeqCst);
                        let query = Message::from_vec(&request).unwrap();
                        let response = answer(&query, behavior, true).to_vec().unwrap();
                        let len = u16::try_from(response.len()).unwrap();
                        stream.write_all(&len.to_be_bytes()).await.unwrap();
                        stream.write_all(&response).await.unwrap();
                    });
                }
            })
        };
        Self {
            addr,
            udp_queries,
            tcp_queries,
            last_query,
            tasks: vec![udp_task, tcp_task],
        }
    }
}

fn config() -> ResolverConfig {
    ResolverConfig {
        forward: ForwardConfig {
            timeout: Duration::from_millis(300),
            attempts: NonZeroU8::MIN,
            udp_payload: 1232,
            ..ForwardConfig::default()
        },
        ..ResolverConfig::default()
    }
}

async fn stub(upstreams: &[&FakeUpstream], server: ServerConfig) -> (Arc<Resolver>, Server) {
    let upstreams: Upstreams = upstreams.iter().map(|u| u.addr).collect();
    let resolver = Arc::new(Resolver::new(config(), upstreams));
    let server = Server::bind(
        "127.0.0.1:0".parse().unwrap(),
        Arc::clone(&resolver),
        server,
    )
    .await
    .unwrap();
    (resolver, server)
}

fn query(name: &str, qtype: RecordType, edns: bool) -> Message {
    let mut message = Message::new(0x4242, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), qtype));
    if edns {
        let mut edns = Edns::new();
        edns.set_max_payload(1232);
        message.set_edns(edns);
    }
    message
}

async fn ask_udp(server: SocketAddr, request: &Message) -> Option<Message> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&request.to_vec().unwrap(), server)
        .await
        .unwrap();
    let mut buffer = vec![0u8; 65_535];
    let (len, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
        .await
        .ok()?
        .unwrap();
    Some(Message::from_vec(&buffer[..len]).unwrap())
}

async fn ask_tcp(server: SocketAddr, request: &Message) -> Message {
    let mut stream = TcpStream::connect(server).await.unwrap();
    let bytes = request.to_vec().unwrap();
    stream
        .write_all(&u16::try_from(bytes.len()).unwrap().to_be_bytes())
        .await
        .unwrap();
    stream.write_all(&bytes).await.unwrap();
    let len = stream.read_u16().await.unwrap();
    let mut response = vec![0u8; usize::from(len)];
    stream.read_exact(&mut response).await.unwrap();
    Message::from_vec(&response).unwrap()
}

fn first_a(message: &Message) -> Option<Ipv4Addr> {
    message.answers.iter().find_map(|record| match record.data {
        RData::A(A(addr)) => Some(addr),
        _ => None,
    })
}

#[tokio::test]
async fn forwards_and_caches() {
    let upstream = FakeUpstream::start(Behavior::Answer).await;
    let (resolver, server) = stub(&[&upstream], ServerConfig::default()).await;

    let request = query("www.example.com.", RecordType::A, true);
    let response = ask_udp(server.local_addr(), &request).await.unwrap();
    assert_eq!(response.metadata.id, 0x4242);
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.metadata.recursion_available);
    assert!(!response.metadata.authoritative);
    assert_eq!(first_a(&response), Some(ANSWER));
    assert!(response.edns.is_some());

    let cached = ask_udp(server.local_addr(), &request).await.unwrap();
    assert_eq!(first_a(&cached), Some(ANSWER));
    // Clients ask again soon, and the cache answers them.
    for answered in [&response, &cached] {
        assert_eq!(answered.answers[0].ttl, acequia_dns::PASSED_TTL);
    }
    assert_eq!(upstream.udp_queries.load(Ordering::SeqCst), 1);
    let stats = resolver.stats();
    assert_eq!(stats.forwarded, 1);
    assert_eq!(stats.cache_hits, 1);

    // The question case the client used is echoed back.
    let mixed = ask_udp(
        server.local_addr(),
        &query("WWW.Example.COM.", RecordType::A, true),
    )
    .await
    .unwrap();
    assert_eq!(mixed.queries[0].name().to_ascii(), "WWW.Example.COM.");
    assert_eq!(upstream.udp_queries.load(Ordering::SeqCst), 1);

    server.shutdown().await;
}

#[tokio::test]
async fn negative_answers_are_cached() {
    let upstream = FakeUpstream::start(Behavior::NxDomain).await;
    let (_resolver, server) = stub(&[&upstream], ServerConfig::default()).await;
    let request = query("missing.example.", RecordType::A, false);
    for _ in 0..2 {
        let response = ask_udp(server.local_addr(), &request).await.unwrap();
        assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
        assert!(response.authorities[0].ttl <= 120);
    }
    assert_eq!(upstream.udp_queries.load(Ordering::SeqCst), 1);
    server.shutdown().await;
}

#[tokio::test]
async fn spoofed_responses_are_rejected() {
    let upstream = FakeUpstream::start(Behavior::Spoof).await;
    let (resolver, server) = stub(&[&upstream], ServerConfig::default()).await;
    let response = ask_udp(
        server.local_addr(),
        &query("bank.example.", RecordType::A, false),
    )
    .await
    .unwrap();
    assert_eq!(first_a(&response), Some(ANSWER));
    assert!(resolver.stats().rejected_responses >= 4);
    server.shutdown().await;
}

#[tokio::test]
async fn truncated_upstream_answers_retry_over_tcp() {
    let upstream = FakeUpstream::start(Behavior::TruncateUdp).await;
    let (resolver, server) = stub(&[&upstream], ServerConfig::default()).await;
    let response = ask_udp(
        server.local_addr(),
        &query("big.example.", RecordType::A, true),
    )
    .await
    .unwrap();
    assert!(!response.metadata.truncation);
    assert_eq!(first_a(&response), Some(ANSWER));
    assert_eq!(upstream.tcp_queries.load(Ordering::SeqCst), 1);
    assert_eq!(resolver.stats().tcp_fallbacks, 1);
    server.shutdown().await;
}

#[tokio::test]
async fn fails_over_to_the_next_upstream() {
    let silent = FakeUpstream::start(Behavior::Silent).await;
    let failing = FakeUpstream::start(Behavior::ServFail).await;
    let working = FakeUpstream::start(Behavior::Answer).await;
    let (resolver, server) = stub(&[&silent, &failing, &working], ServerConfig::default()).await;

    let response = ask_udp(
        server.local_addr(),
        &query("a.example.", RecordType::A, false),
    )
    .await
    .unwrap();
    assert_eq!(first_a(&response), Some(ANSWER));
    assert_eq!(silent.udp_queries.load(Ordering::SeqCst), 1);
    assert_eq!(failing.udp_queries.load(Ordering::SeqCst), 1);

    // The upstream that answered is preferred afterwards.
    ask_udp(
        server.local_addr(),
        &query("b.example.", RecordType::A, false),
    )
    .await
    .unwrap();
    assert_eq!(silent.udp_queries.load(Ordering::SeqCst), 1);
    assert_eq!(working.udp_queries.load(Ordering::SeqCst), 2);
    assert_eq!(resolver.stats().upstream_failures, 0);
    server.shutdown().await;
}

#[tokio::test]
async fn all_upstreams_down_is_servfail() {
    let silent = FakeUpstream::start(Behavior::Silent).await;
    let (resolver, server) = stub(&[&silent], ServerConfig::default()).await;
    let response = ask_udp(
        server.local_addr(),
        &query("a.example.", RecordType::A, false),
    )
    .await
    .unwrap();
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(resolver.stats().upstream_failures, 1);
    server.shutdown().await;
}

#[tokio::test]
async fn edns_is_relayed_without_hop_by_hop_options() {
    let upstream = FakeUpstream::start(Behavior::Answer).await;
    let (_resolver, server) = stub(&[&upstream], ServerConfig::default()).await;
    let mut request = query("signed.example.", RecordType::A, true);
    let edns = request.edns.as_mut().unwrap();
    edns.set_dnssec_ok(true);
    edns.options_mut()
        .insert(EdnsOption::Unknown(u16::from(EdnsCode::Cookie), vec![1; 8]));
    edns.options_mut()
        .insert(EdnsOption::Unknown(65_001, vec![9]));
    request.metadata.checking_disabled = true;

    let response = ask_udp(server.local_addr(), &request).await.unwrap();
    assert!(response.edns.as_ref().unwrap().flags().dnssec_ok);
    assert!(response.metadata.checking_disabled);

    let seen = upstream.last_query.lock().unwrap().clone().unwrap();
    assert_ne!(seen.metadata.id, 0x4242);
    assert!(seen.metadata.checking_disabled);
    let seen_edns = seen.edns.unwrap();
    assert!(seen_edns.flags().dnssec_ok);
    assert!(seen_edns.option(EdnsCode::Cookie).is_none());
    assert!(seen_edns.option(EdnsCode::Unknown(65_001)).is_some());
    server.shutdown().await;
}

#[tokio::test]
async fn large_answers_are_truncated_for_udp_clients() {
    let upstream = FakeUpstream::start(Behavior::Many(60)).await;
    let (_resolver, server) = stub(&[&upstream], ServerConfig::default()).await;
    let request = query("many.example.", RecordType::A, false);

    let udp = ask_udp(server.local_addr(), &request).await.unwrap();
    assert!(udp.metadata.truncation);
    assert_eq!(udp.answers, Vec::<Record>::new());
    assert_eq!(udp.queries.len(), 1);

    let tcp = ask_tcp(server.local_addr(), &request).await;
    assert!(!tcp.metadata.truncation);
    assert_eq!(tcp.answers.len(), 60);
    server.shutdown().await;
}

#[tokio::test]
async fn oversized_udp_answers_retry_over_tcp_and_are_not_cached() {
    let upstream = FakeUpstream::start(Behavior::Large(100)).await;
    let (resolver, server) = stub(&[&upstream], ServerConfig::default()).await;
    let request = query("wide.example.", RecordType::A, false);
    for round in 1..=2 {
        let tcp = ask_tcp(server.local_addr(), &request).await;
        assert_eq!(tcp.answers.len(), 100);
        assert_eq!(upstream.tcp_queries.load(Ordering::SeqCst), round);
    }
    assert_eq!(resolver.stats().cache_hits, 0);
    server.shutdown().await;
}

#[tokio::test]
async fn answers_beyond_the_limits_fail() {
    let upstream = FakeUpstream::start(Behavior::Large(2_000)).await;
    let (resolver, server) = stub(&[&upstream], ServerConfig::default()).await;
    let response = ask_tcp(
        server.local_addr(),
        &query("huge.example.", RecordType::A, false),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    assert_eq!(response.answers, Vec::<Record>::new());
    assert_eq!(
        upstream.tcp_queries.load(Ordering::SeqCst),
        1,
        "not retried"
    );
    assert_eq!(resolver.stats().upstream_failures, 1);

    // Within the TCP size cap but with more records than allowed.
    let upstream = FakeUpstream::start(Behavior::Large(300)).await;
    let (_resolver, server2) = stub(&[&upstream], ServerConfig::default()).await;
    let response = ask_tcp(
        server2.local_addr(),
        &query("many.example.", RecordType::A, false),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
    server.shutdown().await;
    server2.shutdown().await;
}

struct Mesh {
    key: OrgSigningKey,
    netmap: Netmap,
    domains: MeshDomains,
    aliases: AliasTable,
}

fn peer(key: &OrgSigningKey, n: u8, name: &str) -> Peer {
    let record = DeviceRecord {
        id: DeviceId::new(key.public_key().org_id(), LocalId::from([n; 16])),
        name: DeviceName::try_from(name).unwrap(),
        public_key: DevicePublicKey::from([n; 32]),
    };
    Peer {
        record: record.sign(key).unwrap(),
        owner: None,
        groups: BTreeSet::new(),
        endpoints: Vec::new(),
    }
}

impl Mesh {
    fn new() -> Self {
        let key = OrgSigningKey::from_secret(&[4; 32]);
        let org = key.public_key().org_id();
        let peers = [peer(&key, 2, "laptop"), peer(&key, 3, "nas")];
        let netmap = Netmap {
            node: DeviceId::new(org, LocalId::from([1; 16])),
            version: NetmapVersion(1),
            peers: peers
                .into_iter()
                .map(|p| (p.record.id(), p))
                .collect::<BTreeMap<_, _>>(),
            rules: BTreeSet::new(),
            dns: NodeDns::default(),
            outbound: acequia_core::OutboundMode::Ahead,
            access: acequia_core::NodeAccess::default(),
            names: acequia_core::DirectoryNames::default(),
        };
        let mut mesh = Self {
            domains: MeshDomains::new(org, OrgDomain::try_from("corp.example").unwrap()),
            key,
            netmap,
            aliases: AliasTable::default(),
        };
        mesh.aliases.sync_netmap(&mesh.netmap, Instant::now());
        mesh
    }

    fn zones(&self) -> MeshZones {
        MeshZones::build(&self.netmap, None, &self.domains, &self.aliases)
    }

    fn id(&self, n: u8) -> DeviceId {
        DeviceId::new(self.key.public_key().org_id(), LocalId::from([n; 16]))
    }
}

#[tokio::test]
async fn mesh_names_resolve_and_follow_netmap_updates() {
    let upstream = FakeUpstream::start(Behavior::Answer).await;
    let (resolver, server) = stub(&[&upstream], ServerConfig::default()).await;
    let mut mesh = Mesh::new();
    resolver.set_zones(mesh.zones());

    let aaaa = ask_udp(
        server.local_addr(),
        &query("nas.corp.example.", RecordType::AAAA, true),
    )
    .await
    .unwrap();
    assert!(aaaa.metadata.authoritative);
    assert_eq!(
        aaaa.answers[0].data,
        RData::AAAA(AAAA(OrgPrefix::device_address(mesh.id(3))))
    );
    let a = ask_udp(
        server.local_addr(),
        &query("nas.corp.example.", RecordType::A, true),
    )
    .await
    .unwrap();
    assert_eq!(first_a(&a), mesh.aliases.get(mesh.id(3)));
    assert_eq!(a.answers[0].ttl, 60);

    let nodata = ask_udp(
        server.local_addr(),
        &query("nas.corp.example.", RecordType::TXT, true),
    )
    .await
    .unwrap();
    assert_eq!(nodata.metadata.response_code, ResponseCode::NoError);
    assert_eq!(nodata.answers, Vec::<Record>::new());
    assert!(matches!(nodata.authorities[0].data, RData::SOA(_)));

    // A device outside the netmap does not resolve, and is never forwarded.
    let unknown = ask_udp(
        server.local_addr(),
        &query("printer.corp.example.", RecordType::A, true),
    )
    .await
    .unwrap();
    assert_eq!(unknown.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(upstream.udp_queries.load(Ordering::SeqCst), 0);

    // The peer leaves the netmap; the swapped records drop its name.
    let nas = mesh.id(3);
    mesh.netmap.peers.remove(&nas);
    mesh.netmap.version = NetmapVersion(2);
    mesh.aliases.sync_netmap(&mesh.netmap, Instant::now());
    resolver.set_zones(mesh.zones());
    let gone = ask_udp(
        server.local_addr(),
        &query("nas.corp.example.", RecordType::AAAA, true),
    )
    .await
    .unwrap();
    assert_eq!(gone.metadata.response_code, ResponseCode::NXDomain);

    // A new peer appears.
    let printer = peer(&mesh.key, 5, "printer");
    mesh.netmap.peers.insert(printer.record.id(), printer);
    mesh.aliases.sync_netmap(&mesh.netmap, Instant::now());
    resolver.set_zones(mesh.zones());
    let added = ask_udp(
        server.local_addr(),
        &query("printer.corp.example.", RecordType::A, true),
    )
    .await
    .unwrap();
    assert_eq!(first_a(&added), mesh.aliases.get(mesh.id(5)));

    // PTR over the alias.
    let alias = mesh.aliases.get(mesh.id(2)).unwrap().octets();
    let ptr_name = format!(
        "{}.{}.{}.{}.in-addr.arpa.",
        alias[3], alias[2], alias[1], alias[0]
    );
    let ptr = ask_udp(
        server.local_addr(),
        &query(&ptr_name, RecordType::PTR, true),
    )
    .await
    .unwrap();
    assert_eq!(
        ptr.answers[0].data,
        RData::PTR(hickory_proto::rr::rdata::PTR(
            Name::from_ascii("laptop.corp.example.").unwrap()
        ))
    );
    assert_eq!(upstream.udp_queries.load(Ordering::SeqCst), 0);
    server.shutdown().await;
}

#[tokio::test]
async fn blocked_names_and_canary() {
    let upstream = FakeUpstream::start(Behavior::Answer).await;
    let (resolver, server) = stub(&[&upstream], ServerConfig::default()).await;
    let list = Blocklist::parse(BlocklistFormat::Domains, b"ads.example.com\n");
    resolver.set_filter(
        Filter::builder()
            .blocklist(list.clone())
            .block_doh_endpoints(true)
            .build(),
    );

    let a = ask_udp(
        server.local_addr(),
        &query("x.ads.example.com.", RecordType::A, true),
    )
    .await
    .unwrap();
    assert_eq!(first_a(&a), Some(Ipv4Addr::UNSPECIFIED));
    let aaaa = ask_udp(
        server.local_addr(),
        &query("ads.example.com.", RecordType::AAAA, true),
    )
    .await
    .unwrap();
    assert_eq!(
        aaaa.answers[0].data,
        RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED))
    );
    let doh = ask_udp(
        server.local_addr(),
        &query("dns.google.", RecordType::A, true),
    )
    .await
    .unwrap();
    assert_eq!(first_a(&doh), Some(Ipv4Addr::UNSPECIFIED));
    let canary = ask_udp(
        server.local_addr(),
        &query(&format!("{FIREFOX_CANARY}."), RecordType::A, true),
    )
    .await
    .unwrap();
    assert_eq!(canary.metadata.response_code, ResponseCode::NXDomain);

    resolver.set_filter(
        Filter::builder()
            .blocklist(list)
            .response(BlockResponse::NxDomain)
            .build(),
    );
    let nx = ask_udp(
        server.local_addr(),
        &query("ads.example.com.", RecordType::A, true),
    )
    .await
    .unwrap();
    assert_eq!(nx.metadata.response_code, ResponseCode::NXDomain);

    assert_eq!(upstream.udp_queries.load(Ordering::SeqCst), 0);
    let stats = resolver.stats();
    assert_eq!(stats.blocked, 4);
    assert_eq!(stats.canary, 1);
    server.shutdown().await;
}

#[tokio::test]
async fn blocked_lookups_reach_the_history_with_their_list() {
    let upstream = FakeUpstream::start(Behavior::Answer).await;
    let (resolver, server) = stub(&[&upstream], ServerConfig::default()).await;
    let history = Arc::new(BlockHistory::default());
    resolver.set_block_sink(Some(Arc::clone(&history) as Arc<dyn BlockSink>));
    resolver.set_filter(
        Filter::builder()
            .blocklist(
                Blocklist::parse(BlocklistFormat::Domains, b"ads.example.com\n")
                    .with_origin("https://lists.example"),
            )
            .block_doh_endpoints(true)
            .build(),
    );
    for name in [
        "X.Ads.Example.com.",
        "x.ads.example.com.",
        "dns.google.",
        "ok.example.",
    ] {
        ask_udp(server.local_addr(), &query(name, RecordType::A, true))
            .await
            .unwrap();
    }
    let names = history.names(std::time::SystemTime::now());
    let seen: Vec<(&str, u64, &BlockSource)> = names
        .iter()
        .map(|name| (name.name.as_str(), name.count, &name.source))
        .collect();
    let list = BlockSource::List("https://lists.example".into());
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(seen.contains(&("x.ads.example.com", 2, &list)), "{seen:?}");
    assert!(
        seen.contains(&("dns.google", 1, &BlockSource::Local)),
        "{seen:?}"
    );
    server.shutdown().await;
}

#[tokio::test]
async fn rate_limit_drops_excess_udp() {
    let upstream = FakeUpstream::start(Behavior::Answer).await;
    let limits = ServerConfig {
        rate_limit: Some(RateLimit {
            per_second: 1,
            burst: 2,
            max_clients: 16,
        }),
        ..ServerConfig::default()
    };
    let (resolver, server) = stub(&[&upstream], limits).await;
    let request = query("a.example.", RecordType::A, false);
    assert!(ask_udp(server.local_addr(), &request).await.is_some());
    assert!(ask_udp(server.local_addr(), &request).await.is_some());
    assert!(ask_udp(server.local_addr(), &request).await.is_none());
    assert_eq!(resolver.stats().rate_limited, 1);
    server.shutdown().await;
}

#[tokio::test]
async fn oversized_and_malformed_requests() {
    let upstream = FakeUpstream::start(Behavior::Answer).await;
    let limits = ServerConfig {
        max_udp_request: 64,
        ..ServerConfig::default()
    };
    let (resolver, server) = stub(&[&upstream], limits).await;

    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&[0u8; 200], server.local_addr())
        .await
        .unwrap();

    // Twelve header bytes with a bad question: FORMERR with the same id.
    let mut broken = vec![0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
    broken.extend_from_slice(&[0xff, 0xff]);
    socket.send_to(&broken, server.local_addr()).await.unwrap();
    let mut buffer = vec![0u8; 512];
    let (len, _) = timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    let response = Message::from_vec(&buffer[..len]).unwrap();
    assert_eq!(response.metadata.id, 0x1234);
    assert_eq!(response.metadata.response_code, ResponseCode::FormErr);
    assert_eq!(resolver.stats().dropped, 2);
    server.shutdown().await;
}

#[tokio::test]
async fn unsupported_requests() {
    let resolver = Resolver::new(config(), Upstreams::default());

    let mut notify = query("a.example.", RecordType::SOA, false);
    notify.metadata.op_code = OpCode::Notify;
    let response = handle(&resolver, &notify).await;
    assert_eq!(response.metadata.response_code, ResponseCode::NotImp);

    let mut two = query("a.example.", RecordType::A, false);
    two.add_query(Query::query(
        Name::from_ascii("b.example.").unwrap(),
        RecordType::A,
    ));
    let response = handle(&resolver, &two).await;
    assert_eq!(response.metadata.response_code, ResponseCode::FormErr);

    let mut future = query("a.example.", RecordType::A, true);
    future.edns.as_mut().unwrap().set_version(1);
    let response = handle(&resolver, &future).await;
    // BADVERS and BADSIG share code 16; the decoder names it BADSIG.
    assert_eq!(
        u16::from(response.metadata.response_code),
        u16::from(ResponseCode::BADVERS)
    );

    // Responses are never answered.
    let reply = query("a.example.", RecordType::A, false).into_response();
    assert!(
        resolver
            .handle(&reply.to_vec().unwrap(), Transport::Udp)
            .await
            .is_none()
    );

    // No upstream: SERVFAIL.
    let response = handle(&resolver, &query("a.example.", RecordType::A, false)).await;
    assert_eq!(response.metadata.response_code, ResponseCode::ServFail);
}

async fn handle(resolver: &Resolver, request: &Message) -> Message {
    let bytes = resolver
        .handle(&request.to_vec().unwrap(), Transport::Udp)
        .await
        .unwrap();
    Message::from_vec(&bytes).unwrap()
}

#[tokio::test]
async fn upstream_change_clears_the_cache() {
    let first = FakeUpstream::start(Behavior::Answer).await;
    let second = FakeUpstream::start(Behavior::Answer).await;
    let (resolver, server) = stub(&[&first], ServerConfig::default()).await;
    let request = query("a.example.", RecordType::A, false);
    ask_udp(server.local_addr(), &request).await.unwrap();
    resolver.set_upstreams(Upstreams::from(vec![second.addr]));
    ask_udp(server.local_addr(), &request).await.unwrap();
    assert_eq!(first.udp_queries.load(Ordering::SeqCst), 1);
    assert_eq!(second.udp_queries.load(Ordering::SeqCst), 1);
    server.shutdown().await;
}

#[tokio::test]
async fn shutdown_releases_the_port() {
    let upstream = FakeUpstream::start(Behavior::Answer).await;
    let (resolver, server) = stub(&[&upstream], ServerConfig::default()).await;
    let addr = server.local_addr();
    assert!(
        ask_udp(addr, &query("a.example.", RecordType::A, false))
            .await
            .is_some()
    );
    server.shutdown().await;

    let again = Server::bind(addr, resolver, ServerConfig::default())
        .await
        .unwrap();
    assert_eq!(again.local_addr(), addr);
    again.shutdown().await;
}

#[tokio::test]
async fn cache_can_be_disabled() {
    let upstream = FakeUpstream::start(Behavior::Answer).await;
    let resolver = Arc::new(Resolver::new(
        ResolverConfig {
            cache: CacheConfig {
                max_bytes: 0,
                ..CacheConfig::default()
            },
            ..config()
        },
        Upstreams::from(vec![upstream.addr]),
    ));
    let request = query("a.example.", RecordType::A, false);
    handle(&resolver, &request).await;
    handle(&resolver, &request).await;
    assert_eq!(upstream.udp_queries.load(Ordering::SeqCst), 2);
}

/// Content and pinned reference of a fixture list.
fn fixture(name: &str, format: BlocklistFormat) -> (Vec<u8>, BlocklistRef) {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let content = std::fs::read(path).unwrap();
    let reference = BlocklistRef {
        url: format!("https://lists.example/{name}"),
        blake3: *blake3::hash(&content).as_bytes(),
        format,
    };
    (content, reference)
}

#[tokio::test]
async fn fixture_lists_block_through_the_resolver() {
    let (hosts, hosts_ref) = fixture("hosts.txt", BlocklistFormat::Hosts);
    let (domains, domains_ref) = fixture("domains.txt", BlocklistFormat::Domains);
    let (adblock, adblock_ref) = fixture("adblock.txt", BlocklistFormat::Adblock);

    let hosts = Blocklist::load(&hosts_ref, &hosts).unwrap();
    assert_eq!((hosts.block_rules(), hosts.skipped_lines()), (4, 4));
    let domains = Blocklist::load(&domains_ref, &domains).unwrap();
    assert_eq!((domains.block_rules(), domains.skipped_lines()), (4, 2));
    let adblock = Blocklist::load(&adblock_ref, &adblock).unwrap();
    assert_eq!(
        (
            adblock.block_rules(),
            adblock.allow_rules(),
            adblock.skipped_lines()
        ),
        (2, 1, 5)
    );

    let resolver = Resolver::new(config(), Upstreams::default());
    resolver.set_filter(
        Filter::builder()
            .blocklist(hosts)
            .blocklist(domains)
            .blocklist(adblock)
            .allow("ok.telemetry.example.net")
            .unwrap()
            .response(BlockResponse::NxDomain)
            .build(),
    );
    let blocked = [
        "ads.example.com.",
        "sub.ads.example.com.",
        "tracker.example.net.",
        "tabbed.example.org.",
        "deep.wildcard.example.",
        "leading-dot.example.",
        "telemetry.example.net.",
        "popups.example.org.",
    ];
    for name in blocked {
        let response = handle(&resolver, &query(name, RecordType::A, false)).await;
        assert_eq!(
            response.metadata.response_code,
            ResponseCode::NXDomain,
            "{name}"
        );
    }
    // Not blocked: no upstream, so SERVFAIL.
    let passed = [
        "safe.ads.example.com.",
        "ok.telemetry.example.net.",
        "sub.tracker.example.net.",
        "scripts.example.com.",
        "example.org.",
        "localhost.",
    ];
    for name in passed {
        let response = handle(&resolver, &query(name, RecordType::A, false)).await;
        assert_eq!(
            response.metadata.response_code,
            ResponseCode::ServFail,
            "{name}"
        );
    }
}

/// Looks names up from a fixed directory and adds what it finds to the
/// resolver's records, like a lazy node's daemon does.
#[derive(Debug)]
struct Directory {
    resolver: std::sync::Weak<Resolver>,
    known: Vec<Peer>,
    aliases: Mutex<AliasTable>,
    asked: Mutex<Vec<(OrgId, DeviceName)>>,
}

impl MeshLookup for Directory {
    fn lookup(
        &self,
        org: OrgId,
        name: DeviceName,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + '_>> {
        Box::pin(async move {
            self.asked.lock().unwrap().push((org, name.clone()));
            let Some(peer) = self
                .known
                .iter()
                .find(|peer| peer.record.unverified().name == name)
            else {
                return false;
            };
            let Some(resolver) = self.resolver.upgrade() else {
                return false;
            };
            let id = peer.record.id();
            let alias = {
                let mut aliases = self.aliases.lock().unwrap();
                aliases.update([id], [], Instant::now());
                aliases.get(id)
            };
            resolver.update_zones(|zones| zones.upsert(id, &name, alias));
            true
        })
    }
}

#[tokio::test]
async fn unknown_mesh_names_go_to_the_mesh_lookup_first() {
    let mesh = Mesh::new();
    let resolver = Arc::new(Resolver::new(config(), Upstreams::default()));
    resolver.set_zones(mesh.zones());

    // Without a lookup, an unknown name is NXDOMAIN at once.
    let response = handle(
        &resolver,
        &query("db.corp.example.", RecordType::AAAA, false),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);

    let lookup = Arc::new(Directory {
        resolver: Arc::downgrade(&resolver),
        known: vec![peer(&mesh.key, 9, "db")],
        aliases: Mutex::new({
            let mut aliases = AliasTable::default();
            aliases.sync_netmap(&mesh.netmap, Instant::now());
            aliases
        }),
        asked: Mutex::new(Vec::new()),
    });
    resolver.set_mesh_lookup(Some(Arc::clone(&lookup) as Arc<dyn MeshLookup>));

    // A name the directory knows is added and answered.
    let response = handle(
        &resolver,
        &query("db.corp.example.", RecordType::AAAA, false),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NoError);
    assert!(response.metadata.authoritative);
    assert_eq!(
        response.answers[0].data,
        RData::AAAA(AAAA(OrgPrefix::device_address(mesh.id(9))))
    );
    // Held now: answered without asking again.
    let response = handle(&resolver, &query("db.corp.example.", RecordType::A, false)).await;
    assert_eq!(response.answers.len(), 1, "{response:?}");

    // The apex, names two labels deep, held names and names outside the
    // mesh are not asked for; an unknown name is asked for and still gets
    // NXDOMAIN.
    for name in [
        "corp.example.",
        "a.b.corp.example.",
        "nas.corp.example.",
        "elsewhere.example.",
    ] {
        handle(&resolver, &query(name, RecordType::A, false)).await;
    }
    let response = handle(
        &resolver,
        &query("ghost.corp.example.", RecordType::A, false),
    )
    .await;
    assert_eq!(response.metadata.response_code, ResponseCode::NXDomain);
    let org = mesh.key.public_key().org_id();
    let asked: Vec<String> = lookup
        .asked
        .lock()
        .unwrap()
        .iter()
        .map(|(asked_org, name)| {
            assert_eq!(*asked_org, org);
            name.to_string()
        })
        .collect();
    assert_eq!(asked, ["db", "ghost"]);
}
