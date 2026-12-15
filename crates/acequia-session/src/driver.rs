//! The session task: connect, identify, stream, reconnect.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use acequia_core::control::{
    AuthResult, Authenticate, ClientHello, ClientMessage, ControlError, EndpointReport, Envelope,
    Keepalive, NetmapAck, ProtocolVersion, RedeemInvite, ResyncReason, ResyncRequest,
    ServerMessage,
};
use acequia_core::{Netmap, NetmapDelta, OrgPublicKey, TrustedOrgs};
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;
use zudp::{Keypair, RawBytes, Zudp, ZudpConn};

use crate::{Command, Credentials, Disconnect, Event, SessionConfig, Stop};

/// How one connection ended.
enum End {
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

pub(crate) struct Driver {
    config: SessionConfig,
    credentials: Credentials,
    netmap: Option<Arc<Netmap>>,
    endpoints: Option<Vec<SocketAddr>>,
    events: mpsc::Sender<Event>,
    commands: mpsc::Receiver<Command>,
}

/// One connection to the coordinator.
struct Connection {
    conn: ZudpConn<RawBytes>,
    version: ProtocolVersion,
    last_heard: Instant,
    keepalive_seq: u64,
}

impl Driver {
    pub(crate) fn new(
        config: SessionConfig,
        credentials: Credentials,
        netmap: Option<Netmap>,
        events: mpsc::Sender<Event>,
        commands: mpsc::Receiver<Command>,
    ) -> Self {
        // A netmap of another device is no base for deltas.
        let netmap = netmap
            .filter(|netmap| {
                matches!(&credentials, Credentials::Device { device, .. } if *device == netmap.node)
            })
            .map(Arc::new);
        Self {
            config,
            credentials,
            netmap,
            endpoints: None,
            events,
            commands,
        }
    }

    pub(crate) async fn run(mut self) {
        let mut backoff = self.config.backoff_initial;
        loop {
            let (end, identified) = self.connect().await;
            let reason = match end {
                End::Stop(reason) => {
                    let _gone = self.events.send(Event::Stopped(reason)).await;
                    return;
                }
                End::Retry(reason) => reason,
            };
            tracing::debug!(%reason, "control connection ended");
            if self.events.send(Event::Disconnected(reason)).await.is_err() {
                return;
            }
            if identified {
                backoff = self.config.backoff_initial;
            }
            let wait = tokio::time::sleep(backoff);
            tokio::pin!(wait);
            loop {
                tokio::select! {
                    () = &mut wait => break,
                    command = self.commands.recv() => match command {
                        None | Some(Command::Shutdown) => {
                            let _gone = self.events.send(Event::Stopped(Stop::Shutdown)).await;
                            return;
                        }
                        Some(Command::Endpoints(endpoints)) => self.endpoints = Some(endpoints),
                        Some(Command::Resync) => self.netmap = None,
                    },
                }
            }
            backoff = backoff.saturating_mul(2).min(self.config.backoff_max);
        }
    }

    /// Runs one connection; also says whether the device got identified, so
    /// the backoff restarts.
    async fn connect(&mut self) -> (End, bool) {
        let mut connection = match self.open().await {
            Ok(connection) => connection,
            Err(end) => return (end, false),
        };
        if let Err(end) = self.identify(&mut connection).await {
            return (end, false);
        }
        (self.stream(&mut connection).await, true)
    }

    async fn open(&self) -> Result<Connection, End> {
        let keypair = Keypair {
            public: *self.config.keypair.public(),
            private: *self.config.keypair.secret(),
        };
        let bind = match self.config.coordinator {
            SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
            SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let conn = Zudp::default()
            .bind_ip(bind)
            .port(0)
            .security(keypair)
            .pin_remote_key(*self.config.coordinator_key.as_bytes())
            .handshake_timeout(self.config.handshake_timeout)
            .peer_timeout(self.config.timeout)
            .connect::<RawBytes>(self.config.coordinator)
            .await
            .map_err(|error| match error {
                zudp::Error::KeyMismatch => End::Stop(Stop::CoordinatorKeyMismatch),
                error => End::Retry(Disconnect::Transport(Arc::new(error))),
            })?;
        Ok(Connection {
            conn,
            version: ProtocolVersion::HELLO,
            last_heard: Instant::now(),
            keepalive_seq: 0,
        })
    }

    /// Hello, then registration or authentication.
    async fn identify(&mut self, connection: &mut Connection) -> Result<(), End> {
        let hello = ClientHello {
            versions: ProtocolVersion::SUPPORTED,
        };
        connection.send(ClientMessage::Hello(hello)).await?;
        let hello = match self.receive(connection).await? {
            ServerMessage::Hello(hello) => hello,
            ServerMessage::Error(error) => return Err(refusal(error)),
            _ => return Err(Disconnect::Protocol("expected the hello").into()),
        };
        if !ProtocolVersion::SUPPORTED.contains(hello.version) {
            return Err(Disconnect::Protocol("the coordinator chose an unknown version").into());
        }
        connection.version = hello.version;
        match &self.credentials {
            Credentials::Device { device, org_key } => {
                if hello.org_key != *org_key {
                    return Err(Stop::OrgKeyMismatch.into());
                }
                let have = self.netmap.as_ref().map(|netmap| netmap.version);
                let request = Authenticate {
                    device: *device,
                    netmap: have,
                };
                connection
                    .send(ClientMessage::Authenticate(request))
                    .await?;
                match self.receive(connection).await? {
                    ServerMessage::Auth(AuthResult::Accepted { record, owner }) => {
                        self.emit(Event::Connected { record, owner }).await
                    }
                    ServerMessage::Auth(AuthResult::Rejected(reason)) => {
                        Err(Stop::Rejected(reason).into())
                    }
                    ServerMessage::Error(error) => Err(refusal(error)),
                    _ => Err(Disconnect::Protocol("expected the authentication result").into()),
                }
            }
            Credentials::Invite { code, name } => {
                let request = RedeemInvite {
                    code: code.clone(),
                    name: name.clone(),
                    public_key: self.config.keypair.device_key(),
                };
                connection.send(ClientMessage::Redeem(request)).await?;
                match self.receive(connection).await? {
                    ServerMessage::Registered(registration) => {
                        let trusted = trust(registration.org_key);
                        let ours = registration.record.verify(&trusted).is_ok_and(|record| {
                            record.public_key == self.config.keypair.device_key()
                        });
                        if !ours {
                            return Err(Disconnect::Protocol("invalid registration").into());
                        }
                        let device = registration.record.id();
                        self.credentials = Credentials::Device {
                            device,
                            org_key: registration.org_key,
                        };
                        self.netmap = None;
                        let connected = Event::Connected {
                            record: Box::new(registration.record.clone()),
                            owner: registration.owner,
                        };
                        self.emit(Event::Registered(registration)).await?;
                        self.emit(connected).await
                    }
                    ServerMessage::Error(error) => Err(refusal(error)),
                    _ => Err(Disconnect::Protocol("expected the registration").into()),
                }
            }
        }
    }

    /// Netmap updates, endpoint pushes, commands and keepalives until the
    /// connection ends.
    async fn stream(&mut self, connection: &mut Connection) -> End {
        if let Some(endpoints) = self.endpoints.clone()
            && let Err(end) = connection
                .send(ClientMessage::Endpoints(EndpointReport { endpoints }))
                .await
        {
            return end;
        }
        let mut keepalive = tokio::time::interval(self.config.keepalive);
        keepalive.reset();
        loop {
            let step = tokio::select! {
                frame = connection.conn.recv() => match frame {
                    Ok(packet) => {
                        connection.last_heard = Instant::now();
                        match connection.decode(&packet.msg.0) {
                            Ok(message) => self.handle(connection, message).await,
                            Err(end) => Err(end),
                        }
                    }
                    Err(error) => Err(Disconnect::Transport(Arc::new(error)).into()),
                },
                command = self.commands.recv() => match command {
                    None | Some(Command::Shutdown) => Err(Stop::Shutdown.into()),
                    Some(Command::Endpoints(endpoints)) => {
                        self.endpoints = Some(endpoints.clone());
                        connection
                            .send(ClientMessage::Endpoints(EndpointReport { endpoints }))
                            .await
                    }
                    Some(Command::Resync) => {
                        self.resync(connection, ResyncReason::Requested).await
                    }
                },
                _ = keepalive.tick() => {
                    if connection.last_heard.elapsed() > self.config.timeout {
                        Err(Disconnect::Timeout.into())
                    } else {
                        connection.keepalive_seq += 1;
                        let probe = Keepalive { seq: connection.keepalive_seq };
                        connection.send(ClientMessage::Keepalive(probe)).await
                    }
                }
            };
            if let Err(end) = step {
                return end;
            }
        }
    }

    async fn handle(
        &mut self,
        connection: &mut Connection,
        message: ServerMessage,
    ) -> Result<(), End> {
        match message {
            ServerMessage::Snapshot(netmap) => self.snapshot(connection, *netmap).await,
            ServerMessage::Delta(delta) => self.delta(connection, *delta).await,
            ServerMessage::PeerEndpoints(endpoints) => {
                let known = self
                    .netmap
                    .as_ref()
                    .is_some_and(|netmap| netmap.peers.contains_key(&endpoints.peer));
                if known {
                    self.emit(Event::PeerEndpoints(endpoints)).await?;
                }
                Ok(())
            }
            // Echo of a probe; hearing it is all that matters.
            ServerMessage::Keepalive(_) => Ok(()),
            ServerMessage::Auth(AuthResult::Rejected(reason)) => Err(Stop::Rejected(reason).into()),
            ServerMessage::Error(error) => Err(refusal(error)),
            ServerMessage::Hello(_) | ServerMessage::Registered(_) | ServerMessage::Auth(_) => {
                Err(Disconnect::Protocol("unexpected message while streaming").into())
            }
        }
    }

    async fn snapshot(&mut self, connection: &mut Connection, netmap: Netmap) -> Result<(), End> {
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
        connection
            .send(ClientMessage::Ack(NetmapAck { version }))
            .await?;
        self.emit(Event::Netmap(netmap)).await
    }

    async fn delta(&mut self, connection: &mut Connection, delta: NetmapDelta) -> Result<(), End> {
        let Credentials::Device { org_key, .. } = &self.credentials else {
            return Err(Disconnect::Protocol("delta before identification").into());
        };
        let trusted = trust(*org_key);
        let Some(netmap) = self.netmap.as_mut() else {
            return self.resync(connection, ResyncReason::StateLost).await;
        };
        // Clones only while the consumer still holds the previous version.
        let applied = Arc::make_mut(netmap).apply(delta, &trusted);
        if let Err(error) = applied {
            tracing::warn!(%error, "netmap delta does not apply; asking for a snapshot");
            return self.resync(connection, ResyncReason::ApplyFailed).await;
        }
        let netmap = Arc::clone(netmap);
        connection
            .send(ClientMessage::Ack(NetmapAck {
                version: netmap.version,
            }))
            .await?;
        self.emit(Event::Netmap(netmap)).await
    }

    async fn resync(&self, connection: &mut Connection, reason: ResyncReason) -> Result<(), End> {
        let have = self.netmap.as_ref().map(|netmap| netmap.version);
        connection
            .send(ClientMessage::Resync(ResyncRequest { have, reason }))
            .await
    }

    /// The next message, within the timeout.
    async fn receive(&self, connection: &mut Connection) -> Result<ServerMessage, End> {
        let packet = tokio::time::timeout(self.config.timeout, connection.conn.recv())
            .await
            .map_err(|_| Disconnect::Timeout)?
            .map_err(|error| Disconnect::Transport(Arc::new(error)))?;
        connection.last_heard = Instant::now();
        connection.decode(&packet.msg.0)
    }

    async fn emit(&self, event: Event) -> Result<(), End> {
        // Nobody listens any more: nothing left to do.
        self.events
            .send(event)
            .await
            .map_err(|_| End::Stop(Stop::Shutdown))
    }
}

impl Connection {
    async fn send(&self, message: ClientMessage) -> Result<(), End> {
        let frame = Envelope::new(self.version, message)
            .encode()
            .map_err(Stop::Encode)?;
        self.conn
            .send(RawBytes(Bytes::from(frame)))
            .await
            .map_err(|error| Disconnect::Transport(Arc::new(error)).into())
    }

    fn decode(&self, frame: &[u8]) -> Result<ServerMessage, End> {
        let envelope = Envelope::<ServerMessage>::decode(frame)
            .map_err(|error| Disconnect::Decode(Arc::new(error)))?;
        // Refusals of the hello come at the hello version.
        if envelope.version != self.version && !matches!(envelope.message, ServerMessage::Error(_))
        {
            return Err(Disconnect::Protocol("frame at another protocol version").into());
        }
        Ok(envelope.message)
    }
}

/// Organizations whose records this node accepts.
fn trust(org_key: OrgPublicKey) -> TrustedOrgs {
    [org_key].into_iter().collect()
}

/// How the session reacts to a coordinator error: refusals about this
/// device or protocol are final, the rest is retried.
fn refusal(error: ControlError) -> End {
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
