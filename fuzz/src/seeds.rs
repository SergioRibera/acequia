//! Writes the seed corpora of every fuzz target into `seeds/<target>/`
//! from the real encoders, so the fuzzer starts from inputs each parser
//! accepts. Run from `fuzz/` (`just fuzz-seeds`).

use std::collections::BTreeSet;
use std::fs;
use std::net::SocketAddr;
use std::path::Path;

use acequia_core::control::{
    ClientMessage, Envelope, Keepalive, Message as ControlMessage, NetmapPayload, PeerEndpoints,
    ProtocolVersion, ReplicaMessage, ServerMessage, TransferId, encode_value, split,
};
use acequia_core::{
    ApiToken, CoordinatorEndpoint, CoordinatorKey, InboundRule, InviteCode, InviteLink, LocalId,
    OpenLink, OrgDomain, OrgName, PortRange, PostureReport, PostureValue, Protocol, StaticKeypair,
    Subject,
};
use acequia_fuzz::{DOMAIN, NODE, PEERS, device, fixture, frame, netmap, org, org_key};
use acequia_ipc::Request;
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RecordType};

fn write(target: &str, name: &str, bytes: &[u8]) {
    let dir = Path::new("seeds").join(target);
    fs::create_dir_all(&dir).expect("the corpus directory can be created");
    fs::write(dir.join(name), bytes).expect("a seed can be written");
}

fn envelope<M: ControlMessage>(message: M) -> Vec<u8> {
    Envelope {
        version: ProtocolVersion::V1,
        message,
    }
    .encode(Some(org()))
    .expect("a seed frame encodes")
}

fn rules() -> BTreeSet<InboundRule> {
    let fx = fixture();
    BTreeSet::from([
        InboundRule {
            from: Subject::Group(fx.group(8)),
            protocol: Protocol::Tcp,
            ports: PortRange::single(22),
        },
        InboundRule {
            from: Subject::User(fx.user(9)),
            protocol: Protocol::Udp,
            ports: PortRange::try_from((5000, 6000)).expect("a valid range"),
        },
        InboundRule {
            from: Subject::Device(device(5)),
            protocol: Protocol::Icmp,
            ports: PortRange::ALL,
        },
    ])
}

fn dns_query(name: &str, kind: RecordType) -> Vec<u8> {
    let mut message = Message::new(0x4242, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = true;
    message.add_query(Query::query(
        Name::from_ascii(name).expect("a valid name"),
        kind,
    ));
    message.to_vec().expect("a query encodes")
}

/// An IPv4/UDP packet from `src` to `dst`, with a valid header checksum.
fn udp_v4(src: [u8; 4], dst: [u8; 4], dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let total = u16::try_from(20 + 8 + payload.len()).expect("a small packet");
    let mut packet = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, 17, 0, 0];
    packet[2..4].copy_from_slice(&total.to_be_bytes());
    packet.extend_from_slice(&src);
    packet.extend_from_slice(&dst);
    let sum: u32 = packet
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum();
    let folded = (sum & 0xffff) + (sum >> 16);
    let checksum = !u16::try_from((folded & 0xffff) + (folded >> 16)).expect("folded");
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet.extend_from_slice(&4321_u16.to_be_bytes());
    packet.extend_from_slice(&dst_port.to_be_bytes());
    packet.extend_from_slice(&(8 + u16::try_from(payload.len()).expect("small")).to_be_bytes());
    packet.extend_from_slice(&[0, 0]);
    packet.extend_from_slice(payload);
    packet
}

/// An IPv6/TCP SYN from `src` to `dst` port `port`.
fn tcp_v6(src: std::net::Ipv6Addr, dst: std::net::Ipv6Addr, port: u16) -> Vec<u8> {
    let mut packet = vec![0x60, 0, 0, 0, 0, 20, 6, 64];
    packet.extend_from_slice(&src.octets());
    packet.extend_from_slice(&dst.octets());
    packet.extend_from_slice(&40000_u16.to_be_bytes());
    packet.extend_from_slice(&port.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
    packet
}

fn main() {
    let held = netmap(rules());
    let mut next = held.clone();
    next.peers.remove(&device(5));
    next.rules.clear();
    let delta = held.diff(&next);
    let endpoints = PeerEndpoints {
        peer: device(2),
        endpoints: vec![SocketAddr::from(([192, 0, 2, 7], 7447))],
    };

    // Control frames, one per direction.
    let snapshot = envelope(ServerMessage::Snapshot(Box::new(held.clone())));
    let delta_frame = envelope(ServerMessage::Delta(Box::new(delta.clone())));
    let peer_endpoints = envelope(ServerMessage::PeerEndpoints(endpoints.clone()));
    let keepalive = envelope(ServerMessage::Keepalive(Keepalive { seq: 7 }));
    let report = PostureReport {
        values: vec![
            PostureValue::DiskEncrypted(true),
            PostureValue::Firewall(false),
        ],
        collected_at: 1_800_000_000,
    };
    write(
        "control_envelope",
        "snapshot",
        &frame(1 | 1 << 1, &[&snapshot]),
    );
    write(
        "control_envelope",
        "delta",
        &frame(1 | 1 << 1, &[&delta_frame]),
    );
    write(
        "control_envelope",
        "posture",
        &frame(1, &[&envelope(ClientMessage::Posture(report.clone()))]),
    );
    write(
        "control_envelope",
        "watch",
        &frame(
            1 | 2 << 1,
            &[&envelope(ReplicaMessage::Watch {
                devices: PEERS.iter().map(|&n| device(n)).collect(),
            })],
        ),
    );

    // A session: a snapshot, a delta, endpoints, a chunked snapshot.
    let payload = NetmapPayload::Snapshot(held.clone())
        .encode(Some(org()))
        .expect("a payload encodes");
    let chunks: Vec<Vec<u8>> = split(TransferId(1), &payload, 256)
        .into_iter()
        .map(|chunk| envelope(ServerMessage::Chunk(chunk)))
        .collect();
    write(
        "session_messages",
        "snapshot-delta",
        &frame(0, &[&snapshot, &delta_frame, &peer_endpoints, &keepalive]),
    );
    let chunk_refs: Vec<&[u8]> = chunks.iter().map(Vec::as_slice).collect();
    write("session_messages", "chunked", &frame(0, &chunk_refs));
    write(
        "session_messages",
        "resume-delta",
        &frame(1, &[&delta_frame]),
    );

    // Netmaps and payloads.
    write(
        "netmap",
        "netmap",
        &frame(1, &[&held.encode(Some(org())).expect("a netmap encodes")]),
    );
    write(
        "netmap",
        "delta",
        &frame(
            1,
            &[&NetmapPayload::Delta(delta)
                .encode(Some(org()))
                .expect("a payload encodes")],
        ),
    );

    // IPC.
    for (name, request) in [
        ("status", Request::Status),
        (
            "peers",
            Request::Peers {
                offset: 0,
                limit: 50,
            },
        ),
        ("dns", Request::Dns),
    ] {
        let bytes = acequia_ipc::codec::encode(&request).expect("a request encodes");
        write("ipc", name, &frame(0, &[&bytes]));
    }

    // Links, codes and tokens.
    let code = InviteCode::generate(LocalId::from([5; 16])).expect("randomness");
    let coordinators: Vec<CoordinatorEndpoint> = ["coord.acme.example", "[2001:db8::7]:7000"]
        .iter()
        .map(|text| text.parse().expect("a valid endpoint"))
        .collect();
    let coordinator_key: CoordinatorKey = StaticKeypair::from_secret(&[3; 32]).coordinator_key();
    let domain = OrgDomain::try_from(DOMAIN).expect("a valid domain");
    let name = OrgName::try_from("Acme Coop").ok();
    let link = InviteLink::new(
        code.clone(),
        name.clone(),
        domain.clone(),
        org_key(),
        coordinators.clone(),
        coordinator_key,
    )
    .expect("a valid link");
    let open = OpenLink::new(name, domain, org_key(), coordinators, coordinator_key)
        .expect("a valid link");
    write("links", "invite", link.to_string().as_bytes());
    write("links", "open", open.to_string().as_bytes());
    write("links", "code", code.to_string().as_bytes());
    write("links", "endpoint", b"[2001:db8::7]:7000");
    let token = ApiToken::generate(LocalId::from([6; 16])).expect("randomness");
    write(
        "api_token",
        "token",
        &frame(0, &[token.to_string().as_bytes()]),
    );
    write(
        "api_token",
        "network",
        &frame(0, &[b"10.0.0.0/8", &[10, 1, 2, 3]]),
    );
    write(
        "api_token",
        "network6",
        &frame(0, &[b"2001:db8::/32", &[0x20, 1, 0xd, 0xb8]]),
    );

    // DNS: mesh names, reverse names, outside names, a query in a packet.
    write(
        "dns_stub",
        "mesh-a",
        &frame(0, &[&dns_query("dev2.acme.example.", RecordType::A)]),
    );
    write(
        "dns_stub",
        "mesh-aaaa",
        &frame(1, &[&dns_query("dev3.acme.example.", RecordType::AAAA)]),
    );
    write(
        "dns_stub",
        "outside",
        &frame(0, &[&dns_query("example.org.", RecordType::A)]),
    );
    write(
        "dns_stub",
        "packet",
        &frame(
            2,
            &[&udp_v4(
                [100, 64, 0, 9],
                [100, 100, 100, 100],
                53,
                &dns_query("dev4.acme.example.", RecordType::A),
            )],
        ),
    );

    // Blocklists.
    for (selector, name, list) in [
        (0_u8, "hosts", &b"0.0.0.0 ads.example.com\n127.0.0.1 tracker.example.net # x\n"[..]),
        (1, "domains", b"ads.example.com\n*.wildcard.example\n.leading.example\n"),
        (
            2 | 0x80,
            "adblock",
            b"||ads.example.com^\n@@||ok.ads.example.com^\n! comment\n||popups.example.org^$popup\n",
        ),
    ] {
        write("blocklist", name, &frame(selector, &[list, b"sub.ads.example.com"]));
    }

    // Posture.
    write(
        "posture",
        "report",
        &frame(
            0,
            &[
                &encode_value(&report, Some(org())).expect("a report encodes"),
                b"client-version(1.4.0)",
            ],
        ),
    );

    // Webhook URLs.
    for (name, url) in [
        ("https", "https://hooks.example.com/acequia?x=1"),
        ("mesh", "http://alerts.acme.example:8080/hook"),
        ("mapped", "https://[::ffff:127.0.0.1]/x"),
        ("ipv4", "https://1.1.1.1/x"),
    ] {
        write("webhook_url", name, url.as_bytes());
    }

    // OIDC: a key set, a token shape and claims.
    let jwks = br#"{"keys":[{"kty":"EC","crv":"P-256","kid":"k1","alg":"ES256","use":"sig","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}"#;
    let token =
        "eyJhbGciOiJFUzI1NiIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlIn0.c2ln";
    let claims = br#"{"iss":"https://issuer.example","aud":["acequia"],"azp":"acequia","exp":1800000600,"iat":1800000000,"nonce":"n-0S6_WzA2Mj","sub":"248289761001"}"#;
    write(
        "oidc_jwt",
        "token",
        &frame(0, &[jwks, token.as_bytes(), claims]),
    );

    // HTTP API.
    write(
        "api_http",
        "invite",
        &frame(
            1,
            &[
                b"POST",
                b"/api/v1/invites",
                &[10, 0, 0, 1],
                br#"{"target":{"placeholder":{"name":"ana","contact_email":"ana@acme.example"}},"groups":["devs"],"uses":1,"expires_in_days":7}"#,
                b"x-forwarded-for",
                b"203.0.113.9, 10.0.0.2",
                b"forwarded",
                b"for=\"[2001:db8::1]:443\";proto=https, for=10.0.0.3",
            ],
        ),
    );
    write(
        "api_http",
        "members",
        &frame(
            2,
            &[
                b"PUT",
                b"/api/v1/groups/0123456789abcdef0123456789abcdef/members",
                &[192, 0, 2, 1],
                br#"{"members":["ana","bea"]}"#,
            ],
        ),
    );

    // Packets from peers: IPv6 TCP to the node, IPv4 UDP to its alias.
    let rules_bytes = encode_value(&rules(), Some(org())).expect("rules encode");
    let fx = fixture();
    let node_v6 = acequia_core::OrgPrefix::device_address(fx.device(NODE));
    let peer_v6 = acequia_core::OrgPrefix::device_address(device(3));
    write(
        "packet_inbound",
        "tcp6",
        &frame(1, &[&tcp_v6(peer_v6, node_v6, 22), &rules_bytes]),
    );
    let aliases = acequia_fuzz::aliases(&held);
    let node_v4 = aliases.get(fx.device(NODE)).expect("the node has an alias");
    write(
        "packet_inbound",
        "udp4",
        &frame(
            0,
            &[
                &udp_v4([100, 64, 1, 1], node_v4.octets(), 5353, b"hi"),
                &rules_bytes,
            ],
        ),
    );
    write(
        "packet_inbound",
        "exit-forward",
        &frame(
            16,
            &[
                &udp_v4([100, 64, 1, 1], [8, 8, 8, 8], 53, b"q"),
                &rules_bytes,
            ],
        ),
    );
}
