//! The session against a scripted coordinator over loopback zudp: the test
//! plays the coordinator message by message, so it can lose answers and
//! drop connections where it wants.

#![expect(
    clippy::unwrap_used,
    reason = "test bodies and helpers outside #[test] functions panic on failures"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use acequia_core::control::{
    AuthResult, ClientMessage, ControlError, Envelope, NetmapAck, ProtocolVersion, Registration,
    ServerHello, ServerMessage,
};
use acequia_core::{
    DeviceId, DeviceName, DeviceRecord, InviteCode, LocalId, Netmap, NetmapVersion, NodeDns,
    OrgDomain, OrgSigningKey, StaticKeypair, UserId,
};
use acequia_session::{Credentials, Event, Session, SessionConfig};
use bytes::Bytes;
use tokio::sync::mpsc;
use zudp::{Keypair, PeerAddr, RawBytes, Zudp, ZudpSocket};

const PATIENCE: Duration = Duration::from_secs(20);

/// The test's side of the protocol.
struct Coordinator {
    socket: ZudpSocket<RawBytes>,
    org: OrgSigningKey,
    /// The connection the script talks to; frames of others are ignored.
    current: Option<PeerAddr>,
}

impl Coordinator {
    async fn bind(key: &StaticKeypair) -> Self {
        let socket = Zudp::default()
            .bind_ip("127.0.0.1".parse().unwrap())
            .port(0)
            .security(Keypair {
                public: *key.public(),
                private: *key.secret(),
            })
            .listen::<RawBytes>()
            .await
            .unwrap();
        Self {
            socket,
            org: OrgSigningKey::from_secret(&[7; 32]),
            current: None,
        }
    }

    /// The next message other than a keepalive, from the current
    /// connection or, when there is none, from whoever sends first.
    async fn receive(&mut self) -> ClientMessage {
        tokio::time::timeout(PATIENCE, async {
            loop {
                let packet = self.socket.recv().await.unwrap();
                if self.current.is_some_and(|current| current != packet.from) {
                    continue;
                }
                let home = Some(self.org.public_key().org_id());
                let message = Envelope::<ClientMessage>::decode(&packet.msg.0, home)
                    .unwrap()
                    .message;
                if matches!(message, ClientMessage::Keepalive(_)) {
                    continue;
                }
                self.current = Some(packet.from);
                return message;
            }
        })
        .await
        .expect("the node sent nothing")
    }

    async fn send(&self, message: ServerMessage) {
        let frame = Envelope::new(ProtocolVersion::V1, message)
            .encode(Some(self.org.public_key().org_id()))
            .unwrap();
        self.socket
            .sender()
            .send_stream(
                RawBytes(Bytes::from(frame)),
                self.current.unwrap(),
                zudp::DEFAULT_STREAM,
            )
            .await
            .unwrap();
    }

    /// Ends the connection as a coordinator failure would: a retryable
    /// refusal the node acts on at once, then the script stops listening to
    /// that connection (the node opens a new one from a new port). Waiting
    /// for the node's timeout instead made the script depend on timing:
    /// under load a short timeout also fired in the middle of later steps.
    async fn drop_connection(&mut self) {
        self.send(ServerMessage::Error(ControlError::Internal))
            .await;
        self.current = None;
    }

    async fn hello(&mut self) {
        assert!(matches!(self.receive().await, ClientMessage::Hello(_)));
        self.send(ServerMessage::Hello(Box::new(ServerHello {
            version: ProtocolVersion::V1,
            org_key: self.org.public_key(),
            domain: OrgDomain::try_from("acme.example").unwrap(),
        })))
        .await;
    }

    fn device(&self) -> DeviceId {
        DeviceId::new(self.org.public_key().org_id(), LocalId::from([1; 16]))
    }

    fn registration(&self, node: &StaticKeypair) -> Registration {
        Registration {
            record: DeviceRecord {
                id: self.device(),
                name: DeviceName::try_from("laptop").unwrap(),
                public_key: node.device_key(),
            }
            .sign(&self.org)
            .unwrap(),
            owner: UserId::new(self.org.public_key().org_id(), LocalId::from([9; 16])),
            org_key: self.org.public_key(),
            domain: OrgDomain::try_from("acme.example").unwrap(),
        }
    }

    fn netmap(&self, version: u64) -> Netmap {
        Netmap {
            node: self.device(),
            version: NetmapVersion(version),
            peers: BTreeMap::new(),
            rules: BTreeSet::new(),
            dns: NodeDns {
                blocklists: BTreeSet::new(),
                upstream: Vec::new(),
                allowed: std::collections::BTreeSet::new(),
            },
            outbound: acequia_core::OutboundMode::Ahead,
            access: acequia_core::NodeAccess::default(),
            names: acequia_core::DirectoryNames::default(),
        }
    }
}

async fn next_event(events: &mut mpsc::Receiver<Event>) -> Event {
    tokio::time::timeout(PATIENCE, events.recv())
        .await
        .expect("no session event")
        .expect("the session ended")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_registration_is_redeemed_again_then_the_device_authenticates() {
    let coordinator_key = StaticKeypair::from_secret(&[3; 32]);
    let node_key = StaticKeypair::from_secret(&[4; 32]);
    let mut coordinator = Coordinator::bind(&coordinator_key).await;
    let config = SessionConfig {
        // Long enough never to fire under load: connections end only when
        // the script ends them.
        keepalive: Duration::from_secs(5),
        timeout: Duration::from_secs(30),
        handshake_timeout: Duration::from_secs(2),
        backoff_initial: Duration::from_millis(20),
        backoff_max: Duration::from_millis(100),
        ..SessionConfig::new(
            coordinator.socket.local_addr().unwrap(),
            coordinator_key.coordinator_key(),
            node_key.clone(),
        )
    };
    let code = InviteCode::generate(LocalId::from([5; 16])).unwrap();
    let credentials = Credentials::Invite {
        code,
        name: DeviceName::try_from("laptop").unwrap(),
        org_key: None,
    };
    let (session, mut events) = Session::start(config, credentials, None);

    // First connection: the redemption's answer is lost with the link.
    coordinator.hello().await;
    let ClientMessage::Redeem(first) = coordinator.receive().await else {
        panic!("expected a redemption");
    };
    assert_eq!(first.public_key, node_key.device_key());
    coordinator.drop_connection().await;
    assert!(matches!(
        next_event(&mut events).await,
        Event::Disconnected(_)
    ));

    // The node reconnects with the same code, name and key; this time the
    // answer arrives (the coordinator recognizes the key and name).
    coordinator.hello().await;
    let ClientMessage::Redeem(again) = coordinator.receive().await else {
        panic!("expected the redemption again");
    };
    assert_eq!(again, first);
    let registration = coordinator.registration(&node_key);
    coordinator
        .send(ServerMessage::Registered(Box::new(registration.clone())))
        .await;
    let Event::Registered(registered) = next_event(&mut events).await else {
        panic!("expected the registration");
    };
    assert_eq!(*registered, registration);
    assert!(matches!(
        next_event(&mut events).await,
        Event::Connected { .. }
    ));
    coordinator
        .send(ServerMessage::Snapshot(Box::new(coordinator.netmap(3))))
        .await;
    assert_eq!(
        coordinator.receive().await,
        ClientMessage::Ack(NetmapAck {
            version: NetmapVersion(3)
        })
    );
    assert!(matches!(
        next_event(&mut events).await,
        Event::Netmap { .. }
    ));

    // From now on the session is the device's: it authenticates, resuming
    // from the netmap it holds.
    coordinator.drop_connection().await;
    assert!(matches!(
        next_event(&mut events).await,
        Event::Disconnected(_)
    ));
    coordinator.hello().await;
    let ClientMessage::Authenticate(auth) = coordinator.receive().await else {
        panic!("expected an authentication");
    };
    assert_eq!(auth.device, coordinator.device());
    assert_eq!(auth.netmap, Some(NetmapVersion(3)));
    // Answered, so the node streams (and handles the shutdown) at once.
    coordinator
        .send(ServerMessage::Auth(AuthResult::Accepted {
            record: Box::new(registration.record.clone()),
            owner: registration.owner,
        }))
        .await;
    assert!(matches!(
        next_event(&mut events).await,
        Event::Connected { .. }
    ));
    session.shutdown().await;
}
