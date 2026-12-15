//! What the session knows and how it answers each coordinator message,
//! without any I/O: the driver sends the messages and emits the events this
//! module asks for.

use std::sync::Arc;

use acequia_core::control::{
    AuthResult, Authenticate, ChunkAck, ClientMessage, ControlError, NetmapAck, NetmapChunk,
    NetmapPayload, ProtocolVersion, RedeemInvite, Registration, ResyncReason, ResyncRequest,
    ServerHello, ServerMessage,
};
use acequia_core::{DevicePublicKey, Netmap, NetmapDelta, OrgPublicKey, TrustedOrgs};

use crate::reassembly::{ChunkError, Reassembly, Step};
use crate::{Credentials, Disconnect, Event, Stop};

/// How one connection ended.
#[derive(Debug)]
pub(crate) enum End {
    /// Reconnect after a backoff.
    Retry(Disconnect),
    /// Stop the session.
    Stop(Stop),
}

impl From<Disconnect> for End {
    fn from(reason: Disconnect) -> Self {
        Self::Retry(reason)
    }
}

impl From<Stop> for End {
    fn from(reason: Stop) -> Self {
        Self::Stop(reason)
    }
}

/// What the driver does for the state.
#[derive(Debug)]
pub(crate) enum Action {
    /// Send this to the coordinator.
    Send(ClientMessage),
    /// Report this to the consumer.
    Emit(Event),
}

/// Credentials, the netmap held and the transfer in progress.
#[derive(Debug)]
pub(crate) struct State {
    credentials: Credentials,
    netmap: Option<Arc<Netmap>>,
    device_key: DevicePublicKey,
    reassembly: Reassembly,
}

impl State {
    /// The state of a device holding `device_key`, with the `netmap` it
    /// held when it last stopped, accepting transfers up to `max_transfer`
    /// bytes.
    pub(crate) fn new(
        credentials: Credentials,
        netmap: Option<Netmap>,
        device_key: DevicePublicKey,
        max_transfer: usize,
    ) -> Self {
        // A netmap of another device is no base for deltas.
        let netmap = netmap
            .filter(|netmap| {
                matches!(&credentials, Credentials::Device { device, .. } if *device == netmap.node)
            })
            .map(Arc::new);
        Self {
            credentials,
            netmap,
            device_key,
            reassembly: Reassembly::new(max_transfer),
        }
    }

    #[cfg(test)]
    pub(crate) const fn credentials(&self) -> &Credentials {
        &self.credentials
    }

    #[cfg(test)]
    pub(crate) fn netmap(&self) -> Option<&Arc<Netmap>> {
        self.netmap.as_ref()
    }

    /// Forgets the netmap held, so the next connection starts from a
    /// snapshot.
    pub(crate) fn forget_netmap(&mut self) {
        self.netmap = None;
    }

    /// A connection ended: a transfer in progress cannot complete.
    pub(crate) fn connection_lost(&mut self) {
        self.reassembly.discard();
    }

    /// Answers the coordinator's hello: the version to speak and the
    /// request that identifies the device.
    pub(crate) fn hello(
        &self,
        message: ServerMessage,
    ) -> Result<(ProtocolVersion, ClientMessage), End> {
        let hello: Box<ServerHello> = match message {
            ServerMessage::Hello(hello) => hello,
            ServerMessage::Error(error) => return Err(refusal(error)),
            _ => return Err(Disconnect::Protocol("expected the hello").into()),
        };
        if !ProtocolVersion::SUPPORTED.contains(hello.version) {
            return Err(Disconnect::Protocol("the coordinator chose an unknown version").into());
        }
        let request = match &self.credentials {
            Credentials::Device { device, org_key } => {
                if hello.org_key != *org_key {
                    return Err(Stop::OrgKeyMismatch.into());
                }
                ClientMessage::Authenticate(Authenticate {
                    device: *device,
                    netmap: self.netmap.as_ref().map(|netmap| netmap.version),
                })
            }
            Credentials::Invite { code, name } => ClientMessage::Redeem(RedeemInvite {
                code: code.clone(),
                name: name.clone(),
                public_key: self.device_key,
            }),
        };
        Ok((hello.version, request))
    }

    /// Takes the answer to the identifying request. A registration switches
    /// the credentials to the new device.
    pub(crate) fn identified(&mut self, message: ServerMessage) -> Result<Vec<Event>, End> {
        match (&self.credentials, message) {
            (
                Credentials::Device { .. },
                ServerMessage::Auth(AuthResult::Accepted { record, owner }),
            ) => Ok(vec![Event::Connected { record, owner }]),
            (Credentials::Invite { .. }, ServerMessage::Registered(registration)) => {
                self.registered(&registration)?;
                let connected = Event::Connected {
                    record: Box::new(registration.record.clone()),
                    owner: registration.owner,
                };
                Ok(vec![Event::Registered(registration), connected])
            }
            (_, ServerMessage::Auth(AuthResult::Rejected(reason))) => {
                Err(Stop::Rejected(reason).into())
            }
            (_, ServerMessage::Error(error)) => Err(refusal(error)),
            (Credentials::Device { .. }, _) => {
                Err(Disconnect::Protocol("expected the authentication result").into())
            }
            (Credentials::Invite { .. }, _) => {
                Err(Disconnect::Protocol("expected the registration").into())
            }
        }
    }

    fn registered(&mut self, registration: &Registration) -> Result<(), End> {
        let ours = registration
            .record
            .verify(&trust(registration.org_key))
            .is_ok_and(|record| record.public_key == self.device_key);
        if !ours {
            return Err(Disconnect::Protocol("invalid registration").into());
        }
        self.credentials = Credentials::Device {
            device: registration.record.id(),
            org_key: registration.org_key,
        };
        self.netmap = None;
        Ok(())
    }

    /// Answers one message of an identified session.
    pub(crate) fn handle(&mut self, message: ServerMessage) -> Result<Vec<Action>, End> {
        match message {
            ServerMessage::Snapshot(netmap) => {
                // The coordinator moved on from any transfer in progress.
                self.reassembly.discard();
                self.snapshot(*netmap)
            }
            ServerMessage::Delta(delta) => {
                self.reassembly.discard();
                self.delta(*delta)
            }
            ServerMessage::Chunk(chunk) => self.chunk(&chunk),
            ServerMessage::PeerEndpoints(endpoints) => {
                let known = self
                    .netmap
                    .as_ref()
                    .is_some_and(|netmap| netmap.peers.contains_key(&endpoints.peer));
                Ok(if known {
                    vec![Action::Emit(Event::PeerEndpoints(endpoints))]
                } else {
                    Vec::new()
                })
            }
            // Echo of a probe; hearing it is all that matters.
            ServerMessage::Keepalive(_) => Ok(Vec::new()),
            ServerMessage::Auth(AuthResult::Rejected(reason)) => Err(Stop::Rejected(reason).into()),
            ServerMessage::Error(error) => Err(refusal(error)),
            ServerMessage::Hello(_) | ServerMessage::Registered(_) | ServerMessage::Auth(_) => {
                Err(Disconnect::Protocol("unexpected message while streaming").into())
            }
        }
    }

    /// Asks for a snapshot, giving up any transfer in progress.
    pub(crate) fn resync(&mut self, reason: ResyncReason) -> ClientMessage {
        self.reassembly.discard();
        ClientMessage::Resync(ResyncRequest {
            have: self.netmap.as_ref().map(|netmap| netmap.version),
            reason,
        })
    }

    fn chunk(&mut self, chunk: &NetmapChunk) -> Result<Vec<Action>, End> {
        let ack = ChunkAck {
            transfer: chunk.transfer,
            index: chunk.index,
        };
        match self.reassembly.push(chunk) {
            Ok(Step::Pending) => Ok(vec![Action::Send(ClientMessage::ChunkAck(ack))]),
            Ok(Step::Ignored) => Ok(Vec::new()),
            Ok(Step::Complete(payload)) => {
                let mut actions = vec![Action::Send(ClientMessage::ChunkAck(ack))];
                actions.extend(match *payload {
                    NetmapPayload::Snapshot(netmap) => self.snapshot(netmap)?,
                    NetmapPayload::Delta(delta) => self.delta(delta)?,
                });
                Ok(actions)
            }
            Err(ChunkError::TooLarge { size, limit }) => {
                // A snapshot would be refused the same way: no point asking.
                Err(Disconnect::NetmapTooLarge { size, limit }.into())
            }
            Err(error) => {
                tracing::warn!(%error, "netmap transfer failed; asking for a snapshot");
                Ok(vec![Action::Send(self.resync(ResyncReason::ApplyFailed))])
            }
        }
    }

    fn snapshot(&mut self, netmap: Netmap) -> Result<Vec<Action>, End> {
        let Credentials::Device { device, org_key } = &self.credentials else {
            return Err(Disconnect::Protocol("netmap before identification").into());
        };
        if netmap.node != *device {
            return Err(Disconnect::Protocol("netmap of another device").into());
        }
        netmap
            .verify(&trust(*org_key))
            .map_err(Disconnect::InvalidNetmap)?;
        let version = netmap.version;
        let netmap = Arc::new(netmap);
        self.netmap = Some(Arc::clone(&netmap));
        Ok(vec![
            Action::Send(ClientMessage::Ack(NetmapAck { version })),
            Action::Emit(Event::Netmap(netmap)),
        ])
    }

    fn delta(&mut self, delta: NetmapDelta) -> Result<Vec<Action>, End> {
        let Credentials::Device { org_key, .. } = &self.credentials else {
            return Err(Disconnect::Protocol("delta before identification").into());
        };
        let trusted = trust(*org_key);
        let Some(netmap) = self.netmap.as_mut() else {
            return Ok(vec![Action::Send(self.resync(ResyncReason::StateLost))]);
        };
        // Clones only while the consumer still holds the previous version.
        if let Err(error) = Arc::make_mut(netmap).apply(delta, &trusted) {
            tracing::warn!(%error, "netmap delta does not apply; asking for a snapshot");
            return Ok(vec![Action::Send(self.resync(ResyncReason::ApplyFailed))]);
        }
        let netmap = Arc::clone(netmap);
        Ok(vec![
            Action::Send(ClientMessage::Ack(NetmapAck {
                version: netmap.version,
            })),
            Action::Emit(Event::Netmap(netmap)),
        ])
    }
}

/// Organizations whose records this node accepts.
fn trust(org_key: OrgPublicKey) -> TrustedOrgs {
    [org_key].into_iter().collect()
}

/// How the session reacts to a coordinator error: refusals about this
/// device or protocol are final, the rest is retried.
pub(crate) fn refusal(error: ControlError) -> End {
    match error {
        ControlError::UnsupportedVersion { .. }
        | ControlError::InviteRejected(_)
        | ControlError::DeviceNameTaken { .. }
        | ControlError::DeviceKeyTaken
        | ControlError::KeyMismatch => End::Stop(Stop::Refused(error)),
        ControlError::NotAuthenticated
        | ControlError::AlreadyAuthenticated
        | ControlError::UnexpectedMessage
        | ControlError::Internal => End::Retry(Disconnect::Refused(error)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use acequia_core::control::{
        AuthRejection, CHUNK_SIZE, InviteRejection, PeerEndpoints, TransferId, VersionRange, split,
    };
    use acequia_core::{
        DeviceId, DeviceName, DeviceRecord, InviteCode, LocalId, NetmapVersion, NodeDns, OrgDomain,
        OrgSigningKey, Peer, SignedDeviceRecord, UserId,
    };

    use super::*;

    const ME: u8 = 1;

    /// An organization, this device and its peers.
    struct World {
        org: OrgSigningKey,
    }

    impl World {
        fn new() -> Self {
            Self {
                org: OrgSigningKey::from_secret(&[7; 32]),
            }
        }

        fn device(&self, n: u8) -> DeviceId {
            DeviceId::new(self.org.public_key().org_id(), LocalId::from([n; 16]))
        }

        fn key(n: u8) -> DevicePublicKey {
            DevicePublicKey::from([n; 32])
        }

        fn record(&self, n: u8) -> SignedDeviceRecord {
            DeviceRecord {
                id: self.device(n),
                name: DeviceName::try_from(format!("dev{n}")).unwrap(),
                public_key: Self::key(n),
            }
            .sign(&self.org)
            .unwrap()
        }

        fn owner(&self) -> UserId {
            UserId::new(self.org.public_key().org_id(), LocalId::from([99; 16]))
        }

        fn registered(&self) -> Credentials {
            Credentials::Device {
                device: self.device(ME),
                org_key: self.org.public_key(),
            }
        }

        fn invite() -> Credentials {
            Credentials::Invite {
                code: InviteCode::generate(LocalId::from([5; 16])).unwrap(),
                name: DeviceName::try_from("dev1").unwrap(),
            }
        }

        fn state(credentials: Credentials, netmap: Option<Netmap>) -> State {
            State::new(credentials, netmap, Self::key(ME), 1 << 20)
        }

        fn netmap(&self, version: u64, peers: &[u8]) -> Netmap {
            Netmap {
                node: self.device(ME),
                version: NetmapVersion(version),
                peers: peers
                    .iter()
                    .map(|&n| {
                        let peer = Peer {
                            record: self.record(n),
                            owner: Some(self.owner()),
                            groups: BTreeSet::new(),
                            endpoints: Vec::new(),
                        };
                        (self.device(n), peer)
                    })
                    .collect::<BTreeMap<_, _>>(),
                rules: BTreeSet::new(),
                dns: NodeDns {
                    blocklists: BTreeSet::new(),
                    upstream: Vec::new(),
                },
            }
        }

        fn hello(&self) -> ServerMessage {
            ServerMessage::Hello(Box::new(ServerHello {
                version: ProtocolVersion::V1,
                org_key: self.org.public_key(),
                domain: OrgDomain::try_from("acme.example").unwrap(),
            }))
        }

        fn registration(&self, key: u8) -> Box<Registration> {
            let record = DeviceRecord {
                id: self.device(ME),
                name: DeviceName::try_from("dev1").unwrap(),
                public_key: Self::key(key),
            }
            .sign(&self.org)
            .unwrap();
            Box::new(Registration {
                record,
                owner: self.owner(),
                org_key: self.org.public_key(),
                domain: OrgDomain::try_from("acme.example").unwrap(),
            })
        }
    }

    fn sent(actions: &[Action]) -> Vec<&ClientMessage> {
        actions
            .iter()
            .filter_map(|action| match action {
                Action::Send(message) => Some(message),
                Action::Emit(_) => None,
            })
            .collect()
    }

    fn emitted_netmap(actions: &[Action]) -> Option<&Arc<Netmap>> {
        actions.iter().find_map(|action| match action {
            Action::Emit(Event::Netmap(netmap)) => Some(netmap),
            Action::Emit(_) | Action::Send(_) => None,
        })
    }

    #[test]
    fn refusals_about_the_device_stop_and_the_rest_retry() {
        let stops = [
            ControlError::UnsupportedVersion {
                supported: VersionRange {
                    min: ProtocolVersion(2),
                    max: ProtocolVersion(2),
                },
            },
            ControlError::InviteRejected(InviteRejection::Expired),
            ControlError::DeviceNameTaken {
                name: DeviceName::try_from("dev1").unwrap(),
            },
            ControlError::DeviceKeyTaken,
            ControlError::KeyMismatch,
        ];
        for error in stops {
            assert!(
                matches!(refusal(error.clone()), End::Stop(Stop::Refused(ref e)) if *e == error),
                "{error:?} should stop"
            );
        }
        let retries = [
            ControlError::NotAuthenticated,
            ControlError::AlreadyAuthenticated,
            ControlError::UnexpectedMessage,
            ControlError::Internal,
        ];
        for error in retries {
            assert!(
                matches!(refusal(error.clone()), End::Retry(Disconnect::Refused(ref e)) if *e == error),
                "{error:?} should retry"
            );
        }
    }

    #[test]
    fn rejections_while_streaming_stop_for_good() {
        let world = World::new();
        let mut state = World::state(world.registered(), None);
        for reason in [
            AuthRejection::Revoked,
            AuthRejection::UnknownDevice,
            AuthRejection::KeyMismatch,
        ] {
            let rejected = ServerMessage::Auth(AuthResult::Rejected(reason));
            assert!(matches!(
                state.handle(rejected),
                Err(End::Stop(Stop::Rejected(r))) if r == reason
            ));
        }
        assert!(matches!(
            state.handle(ServerMessage::Error(ControlError::Internal)),
            Err(End::Retry(Disconnect::Refused(ControlError::Internal)))
        ));
    }

    #[test]
    fn the_hello_picks_the_request_and_checks_the_organization() {
        let world = World::new();
        let held = world.netmap(4, &[2]);
        let state = World::state(world.registered(), Some(held));
        let (version, request) = state.hello(world.hello()).unwrap();
        assert_eq!(version, ProtocolVersion::V1);
        assert_eq!(
            request,
            ClientMessage::Authenticate(Authenticate {
                device: world.device(ME),
                netmap: Some(NetmapVersion(4)),
            })
        );

        let other = OrgSigningKey::from_secret(&[8; 32]);
        let foreign = World::state(
            Credentials::Device {
                device: world.device(ME),
                org_key: other.public_key(),
            },
            None,
        );
        assert!(matches!(
            foreign.hello(world.hello()),
            Err(End::Stop(Stop::OrgKeyMismatch))
        ));

        let invited = World::state(World::invite(), None);
        let (_, request) = invited.hello(world.hello()).unwrap();
        assert!(
            matches!(request, ClientMessage::Redeem(ref redeem) if redeem.public_key == World::key(ME))
        );

        let refused = ServerMessage::Error(ControlError::UnsupportedVersion {
            supported: ProtocolVersion::SUPPORTED,
        });
        assert!(matches!(
            invited.hello(refused),
            Err(End::Stop(Stop::Refused(_)))
        ));
    }

    #[test]
    fn a_netmap_of_another_device_is_not_a_base() {
        let world = World::new();
        let mut held = world.netmap(4, &[2]);
        held.node = world.device(3);
        let state = World::state(world.registered(), Some(held));
        assert!(state.netmap().is_none());
    }

    #[test]
    fn registering_switches_the_credentials_to_the_device() {
        let world = World::new();
        let mut state = World::state(World::invite(), None);
        let events = state
            .identified(ServerMessage::Registered(world.registration(ME)))
            .unwrap();
        assert!(matches!(
            events.as_slice(),
            [Event::Registered(_), Event::Connected { .. }]
        ));
        assert_eq!(*state.credentials(), world.registered());
        // The next connection authenticates as the device.
        let (_, request) = state.hello(world.hello()).unwrap();
        assert!(matches!(request, ClientMessage::Authenticate(_)));
        // And netmaps for it are now accepted.
        let actions = state
            .handle(ServerMessage::Snapshot(Box::new(world.netmap(1, &[2]))))
            .unwrap();
        assert_eq!(
            sent(&actions),
            [&ClientMessage::Ack(NetmapAck {
                version: NetmapVersion(1)
            })]
        );
    }

    #[test]
    fn a_registration_for_another_key_is_refused() {
        let world = World::new();
        let mut state = World::state(World::invite(), None);
        assert!(matches!(
            state.identified(ServerMessage::Registered(world.registration(9))),
            Err(End::Retry(Disconnect::Protocol(_)))
        ));
        assert!(matches!(state.credentials(), Credentials::Invite { .. }));
        // A netmap before identification is a protocol violation.
        assert!(matches!(
            state.handle(ServerMessage::Snapshot(Box::new(world.netmap(1, &[])))),
            Err(End::Retry(Disconnect::Protocol(_)))
        ));
    }

    #[test]
    fn a_delta_that_does_not_apply_asks_for_a_snapshot() {
        let world = World::new();
        let mut state = World::state(world.registered(), Some(world.netmap(4, &[2])));
        // Based on a version the node does not hold.
        let unrelated = world.netmap(2, &[2]).diff(&world.netmap(5, &[2, 3]));
        let actions = state
            .handle(ServerMessage::Delta(Box::new(unrelated)))
            .unwrap();
        assert_eq!(
            sent(&actions),
            [&ClientMessage::Resync(ResyncRequest {
                have: Some(NetmapVersion(4)),
                reason: ResyncReason::ApplyFailed,
            })]
        );
        assert!(emitted_netmap(&actions).is_none());
        assert_eq!(state.netmap().unwrap().version, NetmapVersion(4));

        // One that follows applies, is acknowledged and reported.
        let next = world.netmap(4, &[2]).diff(&world.netmap(5, &[2, 3]));
        let actions = state.handle(ServerMessage::Delta(Box::new(next))).unwrap();
        assert_eq!(
            sent(&actions),
            [&ClientMessage::Ack(NetmapAck {
                version: NetmapVersion(5)
            })]
        );
        assert_eq!(
            **emitted_netmap(&actions).unwrap(),
            world.netmap(5, &[2, 3])
        );

        // Without any netmap, a delta asks for a snapshot as lost state.
        let mut empty = World::state(world.registered(), None);
        let delta = world.netmap(5, &[2]).diff(&world.netmap(6, &[]));
        let actions = empty.handle(ServerMessage::Delta(Box::new(delta))).unwrap();
        assert!(matches!(
            sent(&actions).as_slice(),
            [ClientMessage::Resync(ResyncRequest {
                have: None,
                reason: ResyncReason::StateLost
            })]
        ));
    }

    #[test]
    fn an_unverifiable_snapshot_disconnects() {
        let world = World::new();
        let mut state = World::state(world.registered(), None);
        let mut netmap = world.netmap(1, &[2]);
        let stray = netmap.peers.remove(&world.device(2)).unwrap();
        netmap.peers.insert(world.device(3), stray);
        assert!(matches!(
            state.handle(ServerMessage::Snapshot(Box::new(netmap))),
            Err(End::Retry(Disconnect::InvalidNetmap(_)))
        ));
        assert!(state.netmap().is_none());
    }

    #[test]
    fn endpoints_of_unknown_peers_are_dropped() {
        let world = World::new();
        let mut state = World::state(world.registered(), Some(world.netmap(1, &[2])));
        let push = |n| {
            ServerMessage::PeerEndpoints(PeerEndpoints {
                peer: world.device(n),
                endpoints: Vec::new(),
            })
        };
        assert_eq!(state.handle(push(2)).unwrap().len(), 1);
        assert!(state.handle(push(3)).unwrap().is_empty());
    }

    /// A snapshot as the coordinator would chunk it.
    fn chunked(netmap: Netmap, transfer: u64, size: usize) -> Vec<NetmapChunk> {
        let bytes = NetmapPayload::Snapshot(netmap).encode().unwrap();
        split(TransferId(transfer), &bytes, size)
    }

    #[test]
    fn chunked_snapshots_apply_only_once_complete() {
        let world = World::new();
        let mut state = World::state(world.registered(), None);
        let netmap = world.netmap(3, &[2, 3, 4, 5]);
        let chunks = chunked(netmap.clone(), 1, 100);
        assert!(chunks.len() > 3);
        let last = chunks.len() - 1;
        for (at, chunk) in chunks.into_iter().enumerate() {
            let index = chunk.index;
            let actions = state.handle(ServerMessage::Chunk(chunk)).unwrap();
            let ack = ClientMessage::ChunkAck(ChunkAck {
                transfer: TransferId(1),
                index,
            });
            if at < last {
                assert_eq!(sent(&actions), [&ack]);
                assert!(state.netmap().is_none(), "applied before the last chunk");
            } else {
                let version = NetmapVersion(3);
                assert_eq!(
                    sent(&actions),
                    [&ack, &ClientMessage::Ack(NetmapAck { version })]
                );
                assert_eq!(**emitted_netmap(&actions).unwrap(), netmap);
            }
        }
        assert_eq!(**state.netmap().unwrap(), netmap);
    }

    #[test]
    fn a_broken_transfer_keeps_the_old_netmap_and_resyncs() {
        let world = World::new();
        let held = world.netmap(2, &[2]);
        let mut state = World::state(world.registered(), Some(held.clone()));
        let mut chunks = chunked(world.netmap(3, &[2, 3, 4]), 1, 100).into_iter();
        state
            .handle(ServerMessage::Chunk(chunks.next().unwrap()))
            .unwrap();
        let _lost = chunks.next();
        let actions = state
            .handle(ServerMessage::Chunk(chunks.next().unwrap()))
            .unwrap();
        assert_eq!(
            sent(&actions),
            [&ClientMessage::Resync(ResyncRequest {
                have: Some(NetmapVersion(2)),
                reason: ResyncReason::ApplyFailed,
            })]
        );
        assert_eq!(**state.netmap().unwrap(), held);
        // The rest of the abandoned transfer is ignored.
        for chunk in chunks {
            assert!(
                state
                    .handle(ServerMessage::Chunk(chunk))
                    .unwrap()
                    .is_empty()
            );
        }

        // A single-frame snapshot in the middle of a transfer replaces it.
        let mut chunks = chunked(world.netmap(4, &[2, 3]), 2, 100).into_iter();
        state
            .handle(ServerMessage::Chunk(chunks.next().unwrap()))
            .unwrap();
        let fresh = world.netmap(5, &[3]);
        state
            .handle(ServerMessage::Snapshot(Box::new(fresh.clone())))
            .unwrap();
        assert!(
            state
                .handle(ServerMessage::Chunk(chunks.next().unwrap()))
                .unwrap()
                .is_empty()
        );
        assert_eq!(**state.netmap().unwrap(), fresh);

        // A lost connection drops a transfer in progress too.
        let mut chunks = chunked(world.netmap(6, &[2]), 3, 100).into_iter();
        state
            .handle(ServerMessage::Chunk(chunks.next().unwrap()))
            .unwrap();
        state.connection_lost();
        assert!(
            state
                .handle(ServerMessage::Chunk(chunks.next().unwrap()))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn transfers_over_the_limit_disconnect_before_buffering() {
        let world = World::new();
        let mut state = State::new(world.registered(), None, World::key(ME), 1_000);
        let chunk = NetmapChunk {
            transfer: TransferId(1),
            index: 0,
            count: 64,
            size: 64 * u64::try_from(CHUNK_SIZE).unwrap(),
            data: vec![0; 16],
        };
        assert!(matches!(
            state.handle(ServerMessage::Chunk(chunk)),
            Err(End::Retry(Disconnect::NetmapTooLarge { limit: 1_000, .. }))
        ));
    }
}
