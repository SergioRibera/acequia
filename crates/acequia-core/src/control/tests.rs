use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::*;
use crate::{
    BlocklistFormat, BlocklistRef, DeviceRecord, GroupId, InboundRule, LocalId, NodeDns,
    OrgSigningKey, Peer, PortRange, Protocol, Subject,
};

struct Fixture {
    key: OrgSigningKey,
}

impl Fixture {
    fn new() -> Self {
        Self {
            key: OrgSigningKey::from_secret(&[9; 32]),
        }
    }

    fn device(&self, n: u8) -> DeviceId {
        DeviceId::new(self.key.public_key().org_id(), LocalId::from([n; 16]))
    }

    fn user(&self) -> UserId {
        UserId::new(self.key.public_key().org_id(), LocalId::from([200; 16]))
    }

    fn record(&self, n: u8) -> SignedDeviceRecord {
        DeviceRecord {
            id: self.device(n),
            name: DeviceName::try_from(format!("dev{n}")).unwrap(),
            public_key: DevicePublicKey::from([n; 32]),
        }
        .sign(&self.key)
        .unwrap()
    }

    fn netmap(&self) -> Netmap {
        let group = GroupId::new(self.key.public_key().org_id(), LocalId::from([50; 16]));
        let peer = Peer {
            record: self.record(2),
            owner: Some(self.user()),
            groups: BTreeSet::from([group]),
            endpoints: vec![SocketAddr::new(
                IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
                41641,
            )],
        };
        Netmap {
            node: self.device(1),
            version: NetmapVersion(7),
            peers: BTreeMap::from([(self.device(2), peer)]),
            rules: BTreeSet::from([InboundRule {
                from: Subject::Group(group),
                protocol: Protocol::Tcp,
                ports: PortRange::single(22),
            }]),
            dns: NodeDns {
                blocklists: BTreeSet::from([BlocklistRef {
                    url: "https://lists.example/ads.txt".to_owned(),
                    blake3: [4; 32],
                    format: BlocklistFormat::Domains,
                }]),
                upstream: vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
            },
        }
    }

    fn client_messages(&self) -> Vec<ClientMessage> {
        vec![
            ClientMessage::Hello(ClientHello {
                versions: ProtocolVersion::SUPPORTED,
            }),
            ClientMessage::Redeem(RedeemInvite {
                code: InviteCode::generate(LocalId::from([3; 16])).unwrap(),
                name: DeviceName::try_from("laptop").unwrap(),
                public_key: DevicePublicKey::from([1; 32]),
            }),
            ClientMessage::Authenticate(Authenticate {
                device: self.device(1),
                netmap: Some(NetmapVersion(6)),
            }),
            ClientMessage::Authenticate(Authenticate {
                device: self.device(1),
                netmap: None,
            }),
            ClientMessage::Ack(NetmapAck {
                version: NetmapVersion(7),
            }),
            ClientMessage::Resync(ResyncRequest {
                have: Some(NetmapVersion(3)),
                reason: ResyncReason::ApplyFailed,
            }),
            ClientMessage::Endpoints(EndpointReport {
                endpoints: vec!["[2001:db8::1]:41641".parse().unwrap()],
            }),
            ClientMessage::Keepalive(Keepalive { seq: u64::MAX }),
            ClientMessage::ChunkAck(ChunkAck {
                transfer: TransferId(3),
                index: 2,
            }),
        ]
    }

    fn server_messages(&self) -> Vec<ServerMessage> {
        let netmap = self.netmap();
        let mut next = netmap.clone();
        next.version = NetmapVersion(8);
        next.peers.clear();
        vec![
            ServerMessage::Hello(Box::new(ServerHello {
                version: ProtocolVersion::V1,
                org_key: self.key.public_key(),
                domain: OrgDomain::try_from("acme.example").unwrap(),
            })),
            ServerMessage::Error(ControlError::UnsupportedVersion {
                supported: ProtocolVersion::SUPPORTED,
            }),
            ServerMessage::Error(ControlError::InviteRejected(InviteRejection::Expired)),
            ServerMessage::Error(ControlError::DeviceNameTaken {
                name: DeviceName::try_from("laptop").unwrap(),
            }),
            ServerMessage::Error(ControlError::DeviceKeyTaken),
            ServerMessage::Error(ControlError::NotAuthenticated),
            ServerMessage::Error(ControlError::AlreadyAuthenticated),
            ServerMessage::Error(ControlError::UnexpectedMessage),
            ServerMessage::Error(ControlError::Internal),
            ServerMessage::Error(ControlError::KeyMismatch),
            ServerMessage::Registered(Box::new(Registration {
                record: self.record(1),
                owner: self.user(),
                org_key: self.key.public_key(),
                domain: OrgDomain::try_from("acme.example").unwrap(),
            })),
            ServerMessage::Auth(AuthResult::Accepted {
                record: Box::new(self.record(1)),
                owner: self.user(),
            }),
            ServerMessage::Auth(AuthResult::Rejected(AuthRejection::KeyMismatch)),
            ServerMessage::Delta(Box::new(netmap.diff(&next))),
            ServerMessage::Snapshot(Box::new(netmap)),
            ServerMessage::PeerEndpoints(PeerEndpoints {
                peer: self.device(2),
                endpoints: Vec::new(),
            }),
            ServerMessage::Keepalive(Keepalive { seq: 0 }),
            ServerMessage::Chunk(NetmapChunk {
                transfer: TransferId(1),
                index: 0,
                count: 2,
                size: 5,
                data: vec![1, 2, 3],
            }),
        ]
    }
}

fn round_trip<M: Message + PartialEq + std::fmt::Debug + Clone>(message: M) {
    let frame = Envelope::new(ProtocolVersion::V1, message);
    let bytes = frame.encode().unwrap();
    assert_eq!(Envelope::<M>::decode(&bytes).unwrap(), frame);
}

#[test]
fn every_client_message_round_trips() {
    Fixture::new()
        .client_messages()
        .into_iter()
        .for_each(round_trip);
}

#[test]
fn every_server_message_round_trips() {
    Fixture::new()
        .server_messages()
        .into_iter()
        .for_each(round_trip);
}

#[test]
fn hello_layout_is_frozen() {
    let hello = Envelope::new(
        ProtocolVersion::HELLO,
        ClientMessage::Hello(ClientHello {
            versions: VersionRange {
                min: ProtocolVersion(1),
                max: ProtocolVersion(1),
            },
        }),
    );
    // version, variant tag, min, max.
    assert_eq!(hello.encode().unwrap(), [1, 0, 1, 1]);

    let refusal = Envelope::new(
        ProtocolVersion::HELLO,
        ServerMessage::Error(ControlError::UnsupportedVersion {
            supported: ProtocolVersion::SUPPORTED,
        }),
    );
    // version, `Error` tag, `UnsupportedVersion` tag, min, max.
    assert_eq!(refusal.encode().unwrap(), [1, 1, 0, 1, 1]);
}

#[test]
fn unknown_versions_are_rejected_before_the_body() {
    for version in [0u8, 2, 0x7f] {
        // A body that would not parse at all: the version check must win.
        let frame = [version, 0xff, 0xff, 0xff];
        let err = Envelope::<ClientMessage>::decode(&frame).unwrap_err();
        assert!(
            matches!(err, DecodeError::UnsupportedVersion { found, .. } if found == ProtocolVersion(u16::from(version))),
            "{err}"
        );
    }
    // Multi-byte varint version.
    let err = Envelope::<ServerMessage>::decode(&[0x80, 0x02, 0]).unwrap_err();
    assert!(matches!(
        err,
        DecodeError::UnsupportedVersion {
            found: ProtocolVersion(256),
            ..
        }
    ));
}

#[test]
fn encoding_an_unsupported_version_fails() {
    let frame = Envelope::new(
        ProtocolVersion(2),
        ClientMessage::Keepalive(Keepalive { seq: 1 }),
    );
    assert!(matches!(
        frame.encode(),
        Err(EncodeError::UnsupportedVersion { .. })
    ));
}

#[test]
fn malformed_frames_are_rejected() {
    assert!(matches!(
        Envelope::<ClientMessage>::decode(&[]),
        Err(DecodeError::Header(_))
    ));
    // Unknown variant tag.
    assert!(matches!(
        Envelope::<ClientMessage>::decode(&[1, 100]),
        Err(DecodeError::Body { .. })
    ));
    // Truncated snapshot.
    let fx = Fixture::new();
    let bytes = Envelope::new(
        ProtocolVersion::V1,
        ServerMessage::Snapshot(Box::new(fx.netmap())),
    )
    .encode()
    .unwrap();
    assert!(matches!(
        Envelope::<ServerMessage>::decode(&bytes[..bytes.len() - 1]),
        Err(DecodeError::Body { .. })
    ));
    // Trailing garbage.
    let mut bytes = Envelope::new(
        ProtocolVersion::V1,
        ClientMessage::Keepalive(Keepalive { seq: 5 }),
    )
    .encode()
    .unwrap();
    bytes.push(0);
    assert!(matches!(
        Envelope::<ClientMessage>::decode(&bytes),
        Err(DecodeError::TrailingBytes { count: 1 })
    ));
}

#[test]
fn invalid_field_values_are_rejected() {
    // A device name that is not a DNS label must not decode.
    let message = ClientMessage::Redeem(RedeemInvite {
        code: InviteCode::generate(LocalId::from([3; 16])).unwrap(),
        name: DeviceName::try_from("laptop").unwrap(),
        public_key: DevicePublicKey::from([1; 32]),
    });
    let mut bytes = Envelope::new(ProtocolVersion::V1, message)
        .encode()
        .unwrap();
    let name = bytes.windows(6).position(|w| w == b"laptop").unwrap();
    bytes[name] = b'_';
    assert!(matches!(
        Envelope::<ClientMessage>::decode(&bytes),
        Err(DecodeError::Body { .. })
    ));
}

#[test]
fn version_negotiation_picks_newest_common() {
    let range = |min, max| VersionRange {
        min: ProtocolVersion(min),
        max: ProtocolVersion(max),
    };
    assert_eq!(
        range(1, 3).negotiate(&range(2, 5)),
        Some(ProtocolVersion(3))
    );
    assert_eq!(range(1, 1).negotiate(&range(2, 2)), None);
    assert_eq!(
        ProtocolVersion::SUPPORTED.negotiate(&ProtocolVersion::SUPPORTED),
        Some(ProtocolVersion::V1)
    );
}

#[test]
fn endpoint_debug_hides_addresses() {
    let report = EndpointReport {
        endpoints: vec!["198.51.100.7:4000".parse().unwrap()],
    };
    assert!(!format!("{report:?}").contains("198.51.100.7"));
}

#[test]
fn payloads_split_and_reassemble() {
    let fixture = Fixture::new();
    for payload in [
        NetmapPayload::Snapshot(fixture.netmap()),
        NetmapPayload::Delta(fixture.netmap().diff(&Netmap {
            version: NetmapVersion(9),
            ..fixture.netmap()
        })),
    ] {
        let bytes = payload.encode().unwrap();
        let chunks = split(TransferId(4), &bytes, 7);
        assert_eq!(chunks.len(), bytes.len().div_ceil(7));
        assert!(chunks.iter().all(|chunk| chunk.data.len() <= 7));
        assert!(
            chunks
                .iter()
                .zip(0..)
                .all(|(chunk, index)| chunk.index == index
                    && usize::try_from(chunk.count).unwrap() == chunks.len()
                    && chunk.size == u64::try_from(bytes.len()).unwrap()
                    && chunk.transfer == TransferId(4))
        );
        let joined: Vec<u8> = chunks.into_iter().flat_map(|chunk| chunk.data).collect();
        assert_eq!(NetmapPayload::decode(&joined).unwrap(), payload);
    }
}

#[test]
fn an_empty_payload_is_one_chunk() {
    let chunks = split(TransferId(0), &[], CHUNK_SIZE);
    assert_eq!(chunks.len(), 1);
    assert_eq!((chunks[0].count, chunks[0].size), (1, 0));
}

#[test]
fn payloads_with_trailing_bytes_are_rejected() {
    let mut bytes = NetmapPayload::Snapshot(Fixture::new().netmap())
        .encode()
        .unwrap();
    bytes.push(0);
    assert!(matches!(
        NetmapPayload::decode(&bytes),
        Err(PayloadError::TrailingBytes { count: 1 })
    ));
    assert!(matches!(
        NetmapPayload::decode(&bytes[..bytes.len() / 2]),
        Err(PayloadError::Malformed(_))
    ));
}

#[test]
fn chunk_debug_hides_the_data() {
    let chunk = NetmapChunk {
        transfer: TransferId(1),
        index: 0,
        count: 1,
        size: 3,
        data: vec![0xab; 3],
    };
    assert!(!format!("{chunk:?}").contains("171"));
}

#[test]
fn replica_messages_round_trip() {
    let fixture = Fixture::new();
    let messages = [
        ReplicaMessage::Hello {
            replica: ReplicaId([1; 16]),
            sessions: vec![fixture.device(1), fixture.device(2)],
        },
        ReplicaMessage::Sessions {
            attached: vec![fixture.device(3)],
            detached: vec![fixture.device(1)],
        },
        ReplicaMessage::Endpoints(PeerEndpoints {
            peer: fixture.device(2),
            endpoints: vec!["192.0.2.1:41641".parse().unwrap()],
        }),
        ReplicaMessage::Deliver {
            device: fixture.device(2),
            message: Box::new(ServerMessage::Keepalive(Keepalive { seq: 3 })),
        },
    ];
    for message in messages {
        round_trip(message);
    }
}

#[test]
fn replica_debug_hides_endpoints() {
    let message = ReplicaMessage::Endpoints(PeerEndpoints {
        peer: Fixture::new().device(2),
        endpoints: vec!["192.0.2.1:41641".parse().unwrap()],
    });
    assert!(!format!("{message:?}").contains("192.0.2.1"));
    assert_eq!(ReplicaId([0xab; 16]).to_string(), "ab".repeat(16));
}
