//! The DNS stub: queries any process on the device (or, inside the mobile
//! tunnel, any packet to the stub's address) can send, over UDP and TCP,
//! and the tunnel's extraction of queries from IP packets.

#![no_main]

use std::sync::OnceLock;

use acequia_dns::{Resolver, Transport};
use acequia_tunnel::dns::{LocalQuery, answer_packet};
use acequia_tunnel::packet::IpHeader;
use libfuzzer_sys::fuzz_target;

fn resolver() -> &'static Resolver {
    static RESOLVER: OnceLock<Resolver> = OnceLock::new();
    RESOLVER.get_or_init(acequia_fuzz::resolver)
}

fuzz_target!(|data: &[u8]| {
    let parts = acequia_fuzz::Parts::new(data);
    let (selector, bytes) = (parts.selector, parts.bytes(0));
    match selector % 3 {
        0 => {
            let answer = acequia_fuzz::block_on(resolver().handle(bytes, Transport::Udp));
            if let Some(answer) = answer {
                assert!(answer.len() <= 65_535);
            }
        }
        1 => {
            let _ = acequia_fuzz::block_on(resolver().handle(bytes, Transport::Tcp));
        }
        _ => {
            let Ok(header) = IpHeader::parse(bytes) else {
                return;
            };
            let Some(query) = LocalQuery::from_packet(&header, bytes) else {
                return;
            };
            let answer = acequia_fuzz::block_on(resolver().handle(&query.message, Transport::Udp));
            if let Some(answer) = answer
                && let Some(packet) = answer_packet(query.client, &answer)
            {
                let reply = IpHeader::parse(&packet).expect("the stub's answer is an IP packet");
                assert_eq!(reply.dst, query.client.ip());
            }
        }
    }
});
