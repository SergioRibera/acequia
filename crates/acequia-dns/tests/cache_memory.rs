//! What the stub retains on the heap after answering names whose upstream
//! answers carry huge record sets, and after filling its cache.
//!
//! `cargo test -p acequia-dns --release --test cache_memory -- --nocapture`
//! prints the numbers. Allocation counters are process-wide, so this file
//! holds one test.

#![expect(
    clippy::unwrap_used,
    reason = "test helpers outside #[test] functions panic on setup failures"
)]

use std::alloc::System;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use acequia_dns::{CacheConfig, Resolver, ResolverConfig, Transport, Upstreams};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::rdata::A;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

fn retained(region: &Region<'_, System>) -> usize {
    let change = region.change();
    change
        .bytes_allocated
        .saturating_sub(change.bytes_deallocated)
}

/// The number of A records to answer with is the first label of the name
/// (`n2000-7.example.`). UDP answers are truncated, TCP ones complete.
async fn upstream() -> SocketAddr {
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).await.unwrap();
    tokio::spawn(async move {
        let mut buffer = vec![0u8; 4096];
        loop {
            let (len, peer) = udp.recv_from(&mut buffer).await.unwrap();
            let query = Message::from_vec(&buffer[..len]).unwrap();
            let mut response = Message::response(query.metadata.id, OpCode::Query);
            response.queries.clone_from(&query.queries);
            response.metadata.truncation = true;
            udp.send_to(&response.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    });
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = tcp.accept().await.unwrap();
            tokio::spawn(async move {
                let len = stream.read_u16().await.unwrap();
                let mut request = vec![0u8; usize::from(len)];
                stream.read_exact(&mut request).await.unwrap();
                let query = Message::from_vec(&request).unwrap();
                let name = query.queries[0].name().clone();
                let label = String::from_utf8_lossy(name.iter().next().unwrap()).into_owned();
                let count: u32 = label
                    .trim_start_matches('n')
                    .split('-')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap();
                let mut response = Message::response(query.metadata.id, OpCode::Query);
                response.queries.clone_from(&query.queries);
                for i in 0..count {
                    response.add_answer(Record::from_rdata(
                        name.clone(),
                        3_600,
                        RData::A(A(Ipv4Addr::from(0x0a00_0000 + i))),
                    ));
                }
                let bytes = response.to_vec().unwrap();
                let len = u16::try_from(bytes.len()).unwrap();
                stream.write_all(&len.to_be_bytes()).await.unwrap();
                stream.write_all(&bytes).await.unwrap();
            });
        }
    });
    addr
}

async fn ask(resolver: &Resolver, name: &str) {
    let mut message = Message::new(7, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(Name::from_ascii(name).unwrap(), RecordType::A));
    let answer = resolver
        .handle(&message.to_vec().unwrap(), Transport::Tcp)
        .await;
    assert!(answer.is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn huge_answers_and_a_full_cache_stay_within_budget() {
    let upstream = upstream().await;

    // 200 names with 2 000 A records each.
    let resolver = Resolver::new(ResolverConfig::default(), Upstreams::from(vec![upstream]));
    let region = Region::new(GLOBAL);
    for i in 0..200 {
        ask(&resolver, &format!("n2000-{i}.example.")).await;
    }
    let huge = retained(&region);
    println!("200 names x 2000 A records: {huge} B retained");
    assert!(huge < 1 << 20, "{huge} B retained");
    drop(resolver);

    // Enough cacheable answers to fill a compact cache many times over.
    let config = ResolverConfig {
        cache: CacheConfig::compact(),
        ..ResolverConfig::default()
    };
    let resolver = Arc::new(Resolver::new(config, Upstreams::from(vec![upstream])));
    let region = Region::new(GLOBAL);
    for i in 0..4_000 {
        ask(&resolver, &format!("n64-{i}.example.")).await;
    }
    let full = retained(&region);
    println!(
        "4000 names x 64 A records, {} B cache budget: {full} B retained",
        config.cache.max_bytes
    );
    assert!(
        full <= config.cache.max_bytes + (config.cache.max_bytes / 4),
        "{full} B retained"
    );
}
