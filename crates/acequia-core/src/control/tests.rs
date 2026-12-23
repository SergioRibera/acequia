use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use super::*;
use crate::{
    BlocklistFormat, BlocklistRef, DeviceRecord, GroupId, InboundRule, LocalId, NodeDns, OrgId,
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
                allowed: std::collections::BTreeSet::new(),
            },
            outbound: crate::OutboundMode::Ahead,
            access: crate::NodeAccess::default(),
            names: crate::DirectoryNames::default(),
        }
    }

    fn home(&self) -> OrgId {
        self.key.public_key().org_id()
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
                outbound_budget: 1_900,
            }),
            ClientMessage::Authenticate(Authenticate {
                device: self.device(1),
                netmap: Some(NetmapVersion(6)),
                outbound_budget: 20_000,
                on_demand: vec![HeldPair {
                    peer: self.device(3),
                    outbound: true,
                    inbound: false,
                }],
            }),
            ClientMessage::Authenticate(Authenticate {
                device: self.device(1),
                netmap: None,
                outbound_budget: 0,
                on_demand: Vec::new(),
            }),
            ClientMessage::Connect(Connect {
                id: RequestId(1),
                peer: self.device(2),
                endpoints: vec!["192.0.2.1:41641".parse().unwrap()],
            }),
            ClientMessage::Lookup(Lookup {
                id: RequestId(2),
                by: LookupKey::Name(DeviceName::try_from("git").unwrap()),
            }),
            ClientMessage::Lookup(Lookup {
                id: RequestId(3),
                by: LookupKey::Address("fd00::1".parse().unwrap()),
            }),
            ClientMessage::Lookup(Lookup {
                id: RequestId(4),
                by: LookupKey::Device(self.device(9)),
            }),
            ClientMessage::Forget(Forget {
                peers: vec![self.device(2), self.device(3)],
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
            ServerMessage::Incoming(Box::new(Incoming {
                peer: netmap.peers[&self.device(2)].clone(),
                rules: netmap.rules.clone(),
            })),
            ServerMessage::OnDemand(OnDemand {
                upserts: vec![OnDemandPeer {
                    peer: netmap.peers[&self.device(2)].clone(),
                    outbound: true,
                    inbound: Some(netmap.rules.clone()),
                }],
                removed: vec![self.device(4)],
            }),
            ServerMessage::LookupResult(LookupResult {
                id: RequestId(2),
                answer: LookupAnswer::Found(Box::new(netmap.peers[&self.device(2)].clone())),
            }),
            ServerMessage::LookupResult(LookupResult {
                id: RequestId(3),
                answer: LookupAnswer::NotFound,
            }),
            ServerMessage::ConnectResult(ConnectResult {
                id: RequestId(1),
                outcome: ConnectOutcome::Delivered,
                endpoints: vec!["[2001:db8::2]:41641".parse().unwrap()],
            }),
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
    let home = Fixture::new().home();
    let frame = Envelope::new(ProtocolVersion::V1, message);
    let bytes = frame.encode(None).unwrap();
    assert_eq!(Envelope::<M>::decode(&bytes, None).unwrap(), frame);
    let relative = frame.encode(Some(home)).unwrap();
    assert!(relative.len() <= bytes.len());
    assert_eq!(Envelope::<M>::decode(&relative, Some(home)).unwrap(), frame);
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
    assert_eq!(hello.encode(None).unwrap(), [1, 0, 1, 1]);

    let refusal = Envelope::new(
        ProtocolVersion::HELLO,
        ServerMessage::Error(ControlError::UnsupportedVersion {
            supported: ProtocolVersion::SUPPORTED,
        }),
    );
    // version, `Error` tag, `UnsupportedVersion` tag, min, max.
    assert_eq!(refusal.encode(None).unwrap(), [1, 1, 0, 1, 1]);
}

#[test]
fn unknown_versions_are_rejected_before_the_body() {
    for version in [0u8, 2, 0x7f] {
        // A body that would not parse at all: the version check must win.
        let frame = [version, 0xff, 0xff, 0xff];
        let err = Envelope::<ClientMessage>::decode(&frame, None).unwrap_err();
        assert!(
            matches!(err, DecodeError::UnsupportedVersion { found, .. } if found == ProtocolVersion(u16::from(version))),
            "{err}"
        );
    }
    // Multi-byte varint version.
    let err = Envelope::<ServerMessage>::decode(&[0x80, 0x02, 0], None).unwrap_err();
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
        frame.encode(None),
        Err(EncodeError::UnsupportedVersion { .. })
    ));
}

#[test]
fn malformed_frames_are_rejected() {
    assert!(matches!(
        Envelope::<ClientMessage>::decode(&[], None),
        Err(DecodeError::Header(_))
    ));
    // Unknown variant tag: a newer peer's message, not garbage.
    assert!(matches!(
        Envelope::<ClientMessage>::decode(&[1, 100], None),
        Err(DecodeError::Unsupported { index: 100, .. })
    ));
    // Truncated snapshot.
    let fx = Fixture::new();
    let bytes = Envelope::new(
        ProtocolVersion::V1,
        ServerMessage::Snapshot(Box::new(fx.netmap())),
    )
    .encode(None)
    .unwrap();
    assert!(matches!(
        Envelope::<ServerMessage>::decode(&bytes[..bytes.len() - 1], None),
        Err(DecodeError::Body { .. })
    ));
    // Trailing garbage.
    let mut bytes = Envelope::new(
        ProtocolVersion::V1,
        ClientMessage::Keepalive(Keepalive { seq: 5 }),
    )
    .encode(None)
    .unwrap();
    bytes.push(0);
    assert!(matches!(
        Envelope::<ClientMessage>::decode(&bytes, None),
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
        outbound_budget: 0,
    });
    let mut bytes = Envelope::new(ProtocolVersion::V1, message)
        .encode(None)
        .unwrap();
    let name = bytes.windows(6).position(|w| w == b"laptop").unwrap();
    bytes[name] = b'_';
    assert!(matches!(
        Envelope::<ClientMessage>::decode(&bytes, None),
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
        let bytes = payload.encode(None).unwrap();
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
        assert_eq!(NetmapPayload::decode(&joined, None).unwrap(), payload);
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
        .encode(None)
        .unwrap();
    bytes.push(0);
    assert!(matches!(
        NetmapPayload::decode(&bytes, None),
        Err(PayloadError::TrailingBytes { count: 1 })
    ));
    assert!(matches!(
        NetmapPayload::decode(&bytes[..bytes.len() / 2], None),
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

fn relayed_frame() -> RelayedFrame {
    RelayedFrame {
        from: DevicePublicKey::from_bytes([1; 32]),
        to: DevicePublicKey::from_bytes([2; 32]),
        watched: true,
        inner: vec![0xab; 1_310],
    }
}

fn relay_introduction() -> RelayIntroduction {
    RelayIntroduction {
        from: DevicePublicKey::from_bytes([1; 32]),
        to: DevicePublicKey::from_bytes([2; 32]),
        watched: false,
        observed: "192.0.2.1:41641".parse().unwrap(),
    }
}

/// What relaying a frame between replicas adds to it: a full-size packet of
/// the default tunnel MTU stays in one unfragmented datagram of the link.
#[test]
fn a_relayed_frame_costs_71_bytes_between_replicas() {
    let frame = relayed_frame();
    let inner = frame.inner.len();
    let encoded = Envelope::new(ProtocolVersion::V1, ReplicaMessage::Relayed(frame))
        .encode(None)
        .unwrap();
    assert_eq!(encoded.len() - inner, 71);
}

#[test]
fn replica_messages_round_trip() {
    let fixture = Fixture::new();
    let messages = [
        ReplicaMessage::Hello {
            replica: ReplicaId([1; 16]),
            sessions: vec![
                SessionClaim {
                    device: fixture.device(1),
                    since: 1,
                },
                SessionClaim {
                    device: fixture.device(2),
                    since: 2,
                },
            ],
        },
        ReplicaMessage::Sessions {
            attached: vec![SessionClaim {
                device: fixture.device(3),
                since: 3,
            }],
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
        ReplicaMessage::RelayClients {
            attached: vec![RelayClient {
                device: fixture.device(1),
                key: DevicePublicKey::from_bytes([1; 32]),
            }],
            detached: vec![DevicePublicKey::from_bytes([2; 32])],
        },
        ReplicaMessage::Relayed(relayed_frame()),
        ReplicaMessage::RelayIntroduce(relay_introduction()),
        ReplicaMessage::RelayUnreachable {
            from: DevicePublicKey::from_bytes([1; 32]),
            to: DevicePublicKey::from_bytes([2; 32]),
        },
        ReplicaMessage::Spent(vec![Spending {
            limit: SpendingLimit::Logins.code(),
            caller: [3; 32],
            count: 2,
        }]),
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
    let introduction = ReplicaMessage::RelayIntroduce(relay_introduction());
    assert!(!format!("{introduction:?}").contains("192.0.2.1"));
    let frame = ReplicaMessage::Relayed(relayed_frame());
    assert!(!format!("{frame:?}").contains("171"));
    assert_eq!(ReplicaId([0xab; 16]).to_string(), "ab".repeat(16));
}

/// A message a newer peer appended to version 1 is recognised as such,
/// whichever direction it travels.
#[test]
fn appended_variants_decode_as_unsupported() {
    fn newer<M: Message>() -> Vec<u8> {
        let known = crate::shape::enum_variants::<M>().unwrap().len();
        vec![1, u8::try_from(known).unwrap(), 0, 0]
    }
    fn index<M: Message>() -> u32 {
        match Envelope::<M>::decode(&newer::<M>(), None) {
            Err(DecodeError::Unsupported {
                version: ProtocolVersion::V1,
                index,
            }) => index,
            other => panic!("{:?}", other.map(|_| ())),
        }
    }
    assert_eq!(
        index::<ClientMessage>(),
        u32::from(newer::<ClientMessage>()[1])
    );
    assert_eq!(
        index::<ServerMessage>(),
        u32::from(newer::<ServerMessage>()[1])
    );
    assert_eq!(
        index::<ReplicaMessage>(),
        u32::from(newer::<ReplicaMessage>()[1])
    );
    // A known variant with a broken body stays malformed.
    assert!(matches!(
        Envelope::<ServerMessage>::decode(&[1, 1, 0xff], None),
        Err(DecodeError::Body { .. })
    ));
}

/// An admin call a newer node appended is recognised with its request id,
/// so the coordinator can refuse that call alone.
#[test]
fn newer_admin_calls_are_recognised() {
    let fx = Fixture::new();
    let admin = |call: admin::AdminCall| {
        Envelope::new(
            ProtocolVersion::V1,
            ClientMessage::Admin(Box::new(admin::AdminRequest {
                id: RequestId(300),
                call,
            })),
        )
        .encode(Some(fx.home()))
        .unwrap()
    };
    let known = admin(admin::AdminCall::WhoAmI);
    assert_eq!(Envelope::<ClientMessage>::newer_admin_call(&known), None);
    // The same frame with the call's tag replaced by one past the last.
    let calls = crate::shape::enum_variants::<admin::AdminCall>()
        .unwrap()
        .len();
    let mut newer = known[..known.len() - 1].to_vec();
    newer.push(u8::try_from(calls).unwrap());
    assert!(matches!(
        Envelope::<ClientMessage>::decode(&newer, Some(fx.home())),
        Err(DecodeError::Body { .. })
    ));
    assert_eq!(
        Envelope::<ClientMessage>::newer_admin_call(&newer),
        Some(RequestId(300))
    );
    let keepalive = Envelope::new(
        ProtocolVersion::V1,
        ClientMessage::Keepalive(Keepalive { seq: 1 }),
    )
    .encode(None)
    .unwrap();
    assert_eq!(
        Envelope::<ClientMessage>::newer_admin_call(&keepalive),
        None
    );
}
