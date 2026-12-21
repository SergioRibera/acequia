//! Blocklists as nodes download them (hosts, domains and adblock
//! formats), the filter built from them with a local allow rule, and a
//! query through that filter. Part 0 is the list, part 1 a name.

#![no_main]

use std::sync::OnceLock;

use acequia_core::BlocklistFormat;
use acequia_dns::{Blocklist, Filter, Resolver, Transport};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};
use libfuzzer_sys::fuzz_target;

/// One resolver for every input: each sets its own filter.
fn resolver() -> &'static Resolver {
    static RESOLVER: OnceLock<Resolver> = OnceLock::new();
    RESOLVER.get_or_init(acequia_fuzz::resolver)
}

fuzz_target!(|data: &[u8]| {
    let parts = acequia_fuzz::Parts::new(data);
    let format = match parts.selector % 3 {
        0 => BlocklistFormat::Hosts,
        1 => BlocklistFormat::Domains,
        _ => BlocklistFormat::Adblock,
    };
    let name = parts.text(1).unwrap_or_default();
    let mut builder = Filter::builder();
    if parts.selector & 0x80 != 0 {
        builder = builder.allow(name).unwrap_or_else(|_| Filter::builder());
    }
    let filter = builder
        .blocklist(Blocklist::parse(format, parts.bytes(0)))
        .build();
    let resolver = resolver();
    resolver.set_filter(filter);

    let Ok(name) = Name::from_utf8(name) else {
        return;
    };
    let mut query = Message::new(7, MessageType::Query, OpCode::Query);
    query.add_query(Query::query(name, RecordType::A));
    let Ok(bytes) = query.to_vec() else {
        return;
    };
    let answer = acequia_fuzz::block_on(resolver.handle(&bytes, Transport::Udp));
    assert!(answer.is_some(), "a well-formed query is answered");
});
