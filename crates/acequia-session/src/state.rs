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
