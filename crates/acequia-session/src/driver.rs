//! The session task: connect, identify, stream, reconnect.

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use acequia_core::Netmap;
use acequia_core::control::{
    ClientHello, ClientMessage, EndpointReport, Envelope, Keepalive, ProtocolVersion, ResyncReason,
    ServerMessage,
};
use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;
use zudp::{Keypair, RawBytes, Zudp, ZudpConn};

use crate::backoff::Backoff;
use crate::state::{Action, End, State};
use crate::{Command, Credentials, Disconnect, Event, SessionConfig, Stop};

pub(crate) struct Driver {
    config: SessionConfig,
    state: State,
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
        let state = State::new(
            credentials,
            netmap,
            config.keypair.device_key(),
            config.max_netmap_bytes,
        );
        Self {
            config,
            state,
            endpoints: None,
            events,
            commands,
        }
    }

    pub(crate) async fn run(mut self) {
        let mut backoff = Backoff::new(self.config.backoff_initial, self.config.backoff_max);
        loop {
            let (end, identified) = self.connect().await;
            self.state.connection_lost();
            let reason = match end {
                End::Stop(reason) => {
                    let _gone = self.events.send(Event::Stopped(reason)).await;
                    return;
                }
                End::Retry(reason) => reason,
            };
            tracing::debug!(%reason, "control connection ended");
            // A netmap this node cannot hold will not shrink by reconnecting
            // at once.
            if identified && !matches!(reason, Disconnect::NetmapTooLarge { .. }) {
                backoff.reset();
            }
            if self.events.send(Event::Disconnected(reason)).await.is_err() {
                return;
            }
            let wait = tokio::time::sleep(backoff.next_delay());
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
                        Some(Command::Resync) => self.state.forget_netmap(),
                    },
                }
            }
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
        let answer = self.receive(connection).await?;
        let (version, request) = self.state.hello(answer)?;
        connection.version = version;
        connection.send(request).await?;
        let answer = self.receive(connection).await?;
        for event in self.state.identified(answer)? {
            self.emit(event).await?;
        }
        Ok(())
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
                        connection.send(self.state.resync(ResyncReason::Requested)).await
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
        for action in self.state.handle(message)? {
            match action {
                Action::Send(message) => connection.send(message).await?,
                Action::Emit(event) => self.emit(event).await?,
            }
        }
        Ok(())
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
