//! One node's control session: hello, then registration or
//! authentication, then streaming netmap updates until the session ends.
//!
//! The session task is the only writer of its node's stream, so everything
//! it sends (netmaps, endpoint pushes, answers, delivered messages) reaches
//! the node in the order the task produced it.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use acequia_core::control::{
    AuthRejection, AuthResult, Authenticate, CHUNK_SIZE, ChunkAck, ClientMessage, ControlError,
    DecodeError, EndpointReport, NetmapAck, NetmapChunk, NetmapPayload, PeerEndpoints,
    ProtocolVersion, RedeemInvite, ServerHello, ServerMessage, TransferId, split,
};
use acequia_core::{DeviceId, DevicePublicKey, NetmapVersion};
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;
use zudp::{PeerAddr, RawBytes};

use super::router::Mailbox;
use super::{Shared, decode, encode};
use crate::error::Error;
use crate::model::Clock;
use crate::service::NetmapUpdate;

/// Underlay endpoints a node may report at once.
const MAX_ENDPOINTS: usize = 16;

/// Chunks of a transfer sent and not yet acknowledged. About 400 fragments
/// in flight: far below zudp's per-stream buffer of 1 024 sent frames, so
/// every lost fragment can still be retransmitted.
const CHUNK_WINDOW: usize = 4;

/// Identifies a session in logs (never the node's address).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(super) struct SessionId(pub(super) u64);

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "s{}", self.0)
    }
}

/// What reaches a session task.
#[derive(Debug)]
pub(super) enum Input {
    /// A control frame from the node.
    Frame(Bytes),
    /// The node's transport moved to another address.
    Migrated(PeerAddr),
    /// A message for the node from elsewhere in the coordinator.
    Push(Box<ServerMessage>),
}

/// Whether the session goes on after a step.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[must_use]
enum Flow {
    Continue,
    /// End after letting the last message reach the node.
    Linger,
    /// End now.
    Close,
}

/// Where the session is in the protocol.
#[derive(Debug)]
enum Phase {
    /// Waiting for the hello.
    Hello,
    /// Waiting for a registration or authentication.
    Identify,
    /// A device is registered or authenticated.
    Streaming(Streaming),
}

/// State of an authenticated session. Memory only.
#[derive(Debug)]
struct Streaming {
    device: DeviceId,
    /// Version of the last netmap or delta sent; the node holds it once
    /// that message arrives (the stream is reliable and ordered).
    sent: Option<NetmapVersion>,
    /// Peers of the netmap last sent.
    peers: BTreeSet<DeviceId>,
    mailbox: Arc<Mailbox>,
    /// The chunked update being sent, if any.
    outgoing: Option<Outgoing>,
    /// The netmap may have changed while a transfer was in flight; sync
    /// once it completes.
    behind: bool,
}

/// A netmap update on its way in chunks, at most [`CHUNK_WINDOW`] of them
/// unacknowledged.
#[derive(Debug)]
struct Outgoing {
    transfer: TransferId,
    queued: VecDeque<NetmapChunk>,
    in_flight: usize,
    /// Peers of the netmap being sent, handed to the router once it arrived.
    peers: BTreeSet<DeviceId>,
}

pub(super) struct Session<C> {
    id: SessionId,
    peer: PeerAddr,
    /// The static key the transport handshake proved.
    key: DevicePublicKey,
    shared: Arc<Shared<C>>,
    input: mpsc::Receiver<Input>,
    /// This session's own queue, for its mailbox; weak, so the queue
    /// closes when the dispatcher drops the session.
    inbox: mpsc::WeakSender<Input>,
    version: ProtocolVersion,
    phase: Phase,
    /// The last transfer id used.
    transfers: u64,
}

impl<C: Clock + 'static> Session<C> {
    pub(super) fn new(
        id: SessionId,
        peer: PeerAddr,
        key: DevicePublicKey,
        shared: Arc<Shared<C>>,
        inbox: mpsc::WeakSender<Input>,
        input: mpsc::Receiver<Input>,
    ) -> Self {
        Self {
            id,
            peer,
            key,
            shared,
            input,
            inbox,
            version: ProtocolVersion::HELLO,
            phase: Phase::Hello,
            transfers: 0,
        }
    }

    /// Runs the session to its end; returns the node's address then.
    pub(super) async fn run(mut self) -> PeerAddr {
        let config = &self.shared.config;
        let auth_deadline = Instant::now() + config.auth_timeout;
        let mut last_heard = Instant::now();
        let mut idle = tokio::time::interval(config.session_timeout / 4);
        let session_timeout = config.session_timeout;
        let flow = loop {
            let streaming = matches!(self.phase, Phase::Streaming(_));
            let mailbox = match &self.phase {
                Phase::Streaming(streaming) => Some(Arc::clone(&streaming.mailbox)),
                Phase::Hello | Phase::Identify => None,
            };
            let flow = tokio::select! {
                input = self.input.recv() => match input {
                    None => Flow::Close,
                    Some(Input::Frame(frame)) => {
                        last_heard = Instant::now();
                        self.frame(&frame).await
                    }
                    Some(Input::Migrated(peer)) => {
                        self.peer = peer;
                        Flow::Continue
                    }
                    Some(Input::Push(message)) => self.send(*message).await,
                },
                () = tokio::time::sleep_until(auth_deadline), if !streaming => {
                    tracing::debug!(session = %self.id, "no device identified in time");
                    self.refuse(ControlError::NotAuthenticated).await
                }
                () = wait_mailbox(mailbox.as_deref()), if streaming => self.drain_mailbox().await,
                _ = idle.tick() => {
                    // Frames still queued were heard, however long this
                    // task spent on a request.
                    if !self.input.is_empty() {
                        last_heard = Instant::now();
                    }
                    if last_heard.elapsed() > session_timeout {
                        tracing::debug!(session = %self.id, "session silent; closing");
                        Flow::Close
                    } else {
                        Flow::Continue
                    }
                }
            };
            if flow != Flow::Continue {
                break flow;
            }
        };
        if flow == Flow::Linger {
            self.linger().await;
        }
        if let Phase::Streaming(streaming) = &self.phase {
            self.shared.router.detach(streaming.device, self.id);
        }
        self.peer
    }

    async fn frame(&mut self, frame: &[u8]) -> Flow {
        let envelope = match decode(frame) {
            Ok(envelope) => envelope,
            Err(DecodeError::UnsupportedVersion { .. }) => {
                return self.unsupported_version().await;
            }
            Err(error) => {
                tracing::debug!(session = %self.id, %error, "malformed control frame");
                return Flow::Close;
            }
        };
        if !matches!(self.phase, Phase::Hello) && envelope.version != self.version {
            return self.refuse(ControlError::UnexpectedMessage).await;
        }
        match (&self.phase, envelope.message) {
            (Phase::Hello, ClientMessage::Hello(hello)) => {
                match ProtocolVersion::SUPPORTED.negotiate(&hello.versions) {
                    Some(version) => {
                        self.version = version;
                        self.phase = Phase::Identify;
                        let coordinator = &self.shared.coordinator;
                        let hello = ServerHello {
                            version,
                            org_key: coordinator.org_key(),
                            domain: coordinator.domain().clone(),
                        };
                        self.send(ServerMessage::Hello(Box::new(hello))).await
                    }
                    None => self.unsupported_version().await,
                }
            }
            (Phase::Hello, _) => self.refuse(ControlError::UnexpectedMessage).await,
            (_, ClientMessage::Keepalive(probe)) => {
                self.send(ServerMessage::Keepalive(probe)).await
            }
            (Phase::Identify, ClientMessage::Redeem(request)) => self.redeem(request).await,
            (Phase::Identify, ClientMessage::Authenticate(request)) => {
                self.authenticate(request).await
            }
            (
                Phase::Identify,
                ClientMessage::Ack(_)
                | ClientMessage::Resync(_)
                | ClientMessage::Endpoints(_)
                | ClientMessage::ChunkAck(_),
            ) => self.error(ControlError::NotAuthenticated).await,
            (Phase::Streaming(_), ClientMessage::Redeem(_) | ClientMessage::Authenticate(_)) => {
                self.error(ControlError::AlreadyAuthenticated).await
            }
            (_, ClientMessage::Hello(_)) => self.error(ControlError::UnexpectedMessage).await,
            (Phase::Streaming(_), ClientMessage::Ack(ack)) => self.ack(ack).await,
            (Phase::Streaming(_), ClientMessage::Resync(_)) => self.sync_from(None).await,
            (Phase::Streaming(_), ClientMessage::Endpoints(report)) => self.endpoints(report).await,
            (Phase::Streaming(_), ClientMessage::ChunkAck(ack)) => self.chunk_ack(ack).await,
        }
    }

    async fn redeem(&mut self, request: RedeemInvite) -> Flow {
        if request.public_key != self.key {
            tracing::info!(session = %self.id, "registration with a key other than the session's");
            return self.refuse(ControlError::KeyMismatch).await;
        }
        match self.shared.coordinator.redeem(&request).await {
            Ok(registration) => {
                let device = registration.record.id();
                if self
                    .send(ServerMessage::Registered(Box::new(registration)))
                    .await
                    != Flow::Continue
                {
                    return Flow::Close;
                }
                self.stream(device, None).await
            }
            Err(error) => self.failed(&error).await,
        }
    }

    async fn authenticate(&mut self, request: Authenticate) -> Flow {
        match self
            .shared
            .coordinator
            .authenticate(request.device, &self.key)
            .await
        {
            Ok(result) => {
                let accepted = matches!(result, AuthResult::Accepted { .. });
                if self.send(ServerMessage::Auth(result)).await != Flow::Continue {
                    return Flow::Close;
                }
                if accepted {
                    self.stream(request.device, request.netmap).await
                } else {
                    Flow::Linger
                }
            }
            Err(error) => self.failed(&error).await,
        }
    }

    /// Enters streaming as `device` and sends its first netmap.
    async fn stream(&mut self, device: DeviceId, have: Option<NetmapVersion>) -> Flow {
        let mailbox = Arc::new(Mailbox::new(self.inbox.clone()));
        self.shared
            .router
            .attach(device, self.id, Arc::clone(&mailbox));
        self.phase = Phase::Streaming(Streaming {
            device,
            sent: None,
            peers: BTreeSet::new(),
            mailbox,
            outgoing: None,
            behind: false,
        });
        tracing::info!(session = %self.id, %device, "device online");
        self.sync_from(have).await
    }

    /// Sends what the node needs after a revision change, or once the
    /// transfer in flight completed.
    async fn follow_revision(&mut self) -> Flow {
        let have = match &mut self.phase {
            Phase::Streaming(streaming) if streaming.outgoing.is_some() => {
                streaming.behind = true;
                return Flow::Continue;
            }
            Phase::Streaming(streaming) => streaming.sent,
            Phase::Hello | Phase::Identify => return Flow::Continue,
        };
        self.shared
            .stats
            .revision_syncs
            .fetch_add(1, Ordering::Relaxed);
        self.sync_from(have).await
    }

    /// Sends what takes the node from `have` (a snapshot when `None`) to
    /// its current netmap, giving up any transfer in flight.
    async fn sync_from(&mut self, have: Option<NetmapVersion>) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        let device = streaming.device;
        let update = match self.shared.coordinator.sync(device, have).await {
            Ok(update) => update,
            Err(error) => return self.failed(&error).await,
        };
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        streaming.outgoing = None;
        streaming.behind = false;
        match &update {
            NetmapUpdate::Snapshot(netmap) => {
                streaming.peers = netmap.peers.keys().copied().collect();
                streaming.sent = Some(netmap.version);
            }
            NetmapUpdate::Delta(delta) => {
                for removed in &delta.removed {
                    streaming.peers.remove(removed);
                }
                streaming
                    .peers
                    .extend(delta.upserts.iter().map(|peer| peer.record.id()));
                streaming.sent = Some(delta.version);
            }
            NetmapUpdate::Current(version) => {
                streaming.sent = Some(*version);
            }
        }
        let peers = streaming.peers.clone();
        if let Some(payload) = update.into_payload() {
            return self.send_update(device, payload, peers).await;
        }
        self.shared.router.set_peers(device, self.id, &peers);
        Flow::Continue
    }

    /// Sends `payload` in one frame when it fits one chunk, as a transfer
    /// of chunks otherwise. The router learns `peers` once the node holds
    /// the netmap, so the endpoints it pushes follow the netmap adding
    /// their peer.
    async fn send_update(
        &mut self,
        device: DeviceId,
        payload: NetmapPayload,
        peers: BTreeSet<DeviceId>,
    ) -> Flow {
        let bytes = match payload.encode() {
            Ok(bytes) => bytes,
            Err(error) => {
                tracing::error!(session = %self.id, %error, "cannot encode a netmap");
                return Flow::Close;
            }
        };
        if bytes.len() <= CHUNK_SIZE {
            if self.send(payload.into_message()).await != Flow::Continue {
                return Flow::Close;
            }
            self.shared.router.set_peers(device, self.id, &peers);
            return Flow::Continue;
        }
        self.transfers += 1;
        let transfer = TransferId(self.transfers);
        let chunks = split(transfer, &bytes, CHUNK_SIZE);
        tracing::debug!(
            session = %self.id,
            %transfer,
            bytes = bytes.len(),
            chunks = chunks.len(),
            "netmap sent in chunks"
        );
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        streaming.outgoing = Some(Outgoing {
            transfer,
            queued: chunks.into(),
            in_flight: 0,
            peers,
        });
        self.pump().await
    }

    /// Sends queued chunks while the window has room.
    async fn pump(&mut self) -> Flow {
        loop {
            let Phase::Streaming(Streaming {
                outgoing: Some(outgoing),
                ..
            }) = &mut self.phase
            else {
                return Flow::Continue;
            };
            if outgoing.in_flight >= CHUNK_WINDOW {
                return Flow::Continue;
            }
            let Some(chunk) = outgoing.queued.pop_front() else {
                return Flow::Continue;
            };
            outgoing.in_flight += 1;
            if self.send(ServerMessage::Chunk(chunk)).await != Flow::Continue {
                return Flow::Close;
            }
        }
    }

    /// One chunk arrived: send more, or finish the transfer.
    async fn chunk_ack(&mut self, ack: ChunkAck) -> Flow {
        let Phase::Streaming(streaming) = &mut self.phase else {
            return Flow::Continue;
        };
        let device = streaming.device;
        // Acks of a transfer given up (resync, newer update) are stale.
        let Some(outgoing) = streaming
            .outgoing
            .as_mut()
            .filter(|outgoing| outgoing.transfer == ack.transfer && outgoing.in_flight > 0)
        else {
            return Flow::Continue;
        };
        outgoing.in_flight -= 1;
        if !outgoing.queued.is_empty() {
            return self.pump().await;
        }
        if outgoing.in_flight > 0 {
            return Flow::Continue;
        }
        let Some(done) = streaming.outgoing.take() else {
            return Flow::Continue;
        };
        self.shared.router.set_peers(device, self.id, &done.peers);
        if std::mem::take(&mut streaming.behind) {
            return self.follow_revision().await;
        }
        Flow::Continue
    }

    async fn ack(&mut self, ack: NetmapAck) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        match self
            .shared
            .coordinator
            .ack(streaming.device, ack.version)
            .await
        {
            Ok(()) => Flow::Continue,
            Err(Error::UnknownNetmapVersion { .. }) => {
                self.error(ControlError::UnexpectedMessage).await
            }
            Err(error) => self.failed(&error).await,
        }
    }

    async fn endpoints(&mut self, report: EndpointReport) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        if report.endpoints.len() > MAX_ENDPOINTS {
            return self.error(ControlError::UnexpectedMessage).await;
        }
        self.shared
            .router
            .report(streaming.device, self.id, &report.endpoints);

        Flow::Continue
    }

    async fn drain_mailbox(&mut self) -> Flow {
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        if streaming.mailbox.replaced() {
            tracing::debug!(session = %self.id, "a newer session of the device took over");
            return Flow::Close;
        }
        if streaming.mailbox.take_stale() {
            let flow = self.follow_revision().await;
            if flow != Flow::Continue {
                return flow;
            }
        }
        let Phase::Streaming(streaming) = &self.phase else {
            return Flow::Continue;
        };
        for (peer, endpoints) in streaming.mailbox.take_endpoints() {
            let message = ServerMessage::PeerEndpoints(PeerEndpoints { peer, endpoints });
            if self.send(message).await != Flow::Continue {
                return Flow::Close;
            }
        }
        Flow::Continue
    }

    /// Answers a failed coordinator operation. Revoked and unknown devices
    /// are told so and leave; internal failures end the session so the node
    /// reconnects (maybe to another replica).
    async fn failed(&mut self, error: &Error) -> Flow {
        let rejection = match error {
            Error::DeviceRevoked(_) => Some(AuthRejection::Revoked),
            Error::UnknownDevice(_) => Some(AuthRejection::UnknownDevice),
            _ => None,
        };
        if let Some(reason) = rejection {
            tracing::info!(session = %self.id, ?reason, "device no longer admitted");
            let rejected = ServerMessage::Auth(AuthResult::Rejected(reason));
            return match self.send(rejected).await {
                Flow::Continue => Flow::Linger,
                flow => flow,
            };
        }
        let answer = error.control_error();
        if answer == ControlError::Internal {
            tracing::error!(session = %self.id, %error, "control request failed");
        } else {
            tracing::info!(session = %self.id, %error, "control request refused");
        }
        self.refuse(answer).await
    }

    async fn unsupported_version(&mut self) -> Flow {
        // Peers of any version read the hello encoding.
        self.version = ProtocolVersion::HELLO;
        self.refuse(ControlError::UnsupportedVersion {
            supported: ProtocolVersion::SUPPORTED,
        })
        .await
    }

    /// Answers with `error`; the session goes on.
    async fn error(&mut self, error: ControlError) -> Flow {
        self.send(ServerMessage::Error(error)).await
    }

    /// Answers with `error` and ends the session once it had time to
    /// arrive.
    async fn refuse(&mut self, error: ControlError) -> Flow {
        match self.error(error).await {
            Flow::Continue => Flow::Linger,
            flow => flow,
        }
    }

    async fn send(&mut self, message: ServerMessage) -> Flow {
        let Some(frame) = encode(self.version, message) else {
            return Flow::Close;
        };
        let sent = self
            .shared
            .sender
            .send_stream(RawBytes(frame), self.peer, zudp::DEFAULT_STREAM)
            .await;
        if sent.is_ok() {
            Flow::Continue
        } else {
            // zudp errors may name the node's address: not logged.
            tracing::debug!(session = %self.id, "cannot send to the node");
            Flow::Close
        }
    }

    /// Keeps the transport up for a while so the last message arrives,
    /// unless the node leaves first.
    async fn linger(&mut self) {
        let deadline = tokio::time::sleep(self.shared.config.linger);
        tokio::pin!(deadline);
        loop {
            tokio::select! {
                () = &mut deadline => return,
                input = self.input.recv() => match input {
                    None => return,
                    Some(Input::Migrated(peer)) => self.peer = peer,
                    Some(Input::Frame(_) | Input::Push(_)) => {}
                },
            }
        }
    }
}

async fn wait_mailbox(mailbox: Option<&Mailbox>) {
    match mailbox {
        Some(mailbox) => mailbox.ready().await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_ids_never_show_addresses() {
        assert_eq!(SessionId(7).to_string(), "s7");
    }
}
