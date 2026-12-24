//! The session task: connect, identify, stream, reconnect.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use acequia_core::control::admin::Notice;
use acequia_core::control::analytics::{AnalyticsPolicy, HourStamp, RuleTags};
use acequia_core::control::{
    AuthRejection, ClientHello, ClientMessage, DecodeError, EndpointReport, Envelope, Keepalive,
    NextDeviceKey, ProtocolVersion, RequestId, ResyncReason, ServerMessage,
};
use acequia_core::{
    CoordinatorEndpoint, CoordinatorKey, DevicePublicKey, OrgId, PostureReport, PostureRequired,
    StaticKeypair,
};
use bytes::Bytes;
use tokio::sync::{broadcast, mpsc, watch};
use tokio::time::Instant;
use zudp::{Keypair, Packet, PeerAddr, PeerEvent, PeerEvents, RawBytes, Zudp, ZudpSocket};

use crate::backoff::Backoff;
use crate::keys::Keyring;
use crate::state::{Action, End, LookupStart, Reply, State};
use crate::targets::Targets;
use crate::{
    AdminWaiter, Command, ConnectWaiter, Credentials, Disconnect, Event, Held, LoginWaiter,
    LookupWaiter, RequestError, SessionConfig, Stop,
};

/// Longest interval between sweeps of idle on-demand pairs.
const MAX_SWEEP: Duration = Duration::from_secs(60);

/// Longest wait for a quiet moment (no request unanswered, no update half
/// received) before the connection moves to the device's new key anyway.
const MOVE_PATIENCE: Duration = Duration::from_secs(10);
/// How often a due move looks for that moment.
const MOVE_POLL: Duration = Duration::from_millis(50);

pub(crate) struct Driver {
    config: SessionConfig,
    /// The device's keys and which one to authenticate with.
    keys: Keyring,
    /// The key announced and not answered yet.
    announced: Option<StaticKeypair>,
    /// Since when the connection is due to move to the next key.
    moving: Option<Instant>,
    state: State,
    endpoints: Option<Vec<SocketAddr>>,
    events: mpsc::Sender<Event>,
    commands: mpsc::Receiver<Command>,
    /// Callers waiting for answers of the current connection.
    waiting: HashMap<RequestId, Waiter>,
    /// The last posture report, sent again after every reconnection.
    posture: Option<PostureReport>,
    notices: broadcast::Sender<Notice>,
    required: watch::Sender<PostureRequired>,
    /// The coordinators to try, and which one is next.
    targets: Targets,
    /// The coordinator of the current connection.
    connected: Option<SocketAddr>,
    coordinators: watch::Sender<Vec<CoordinatorEndpoint>>,
    connected_out: watch::Sender<Option<SocketAddr>>,
    analytics: watch::Sender<Option<AnalyticsPolicy>>,
    rule_tags: watch::Sender<Option<std::sync::Arc<RuleTags>>>,
    dns_lists: watch::Sender<Option<std::sync::Arc<acequia_core::control::DnsLists>>>,
    dns_rules: watch::Sender<Option<std::sync::Arc<acequia_core::control::DnsRules>>>,
    /// The analytics report waiting for its acknowledgement: its last
    /// hour and who waits.
    analytics_waiting: Option<(HourStamp, crate::AnalyticsWaiter)>,
}

/// Where the driver hands what is not an [`Event`].
pub(crate) struct Outlets {
    pub(crate) notices: broadcast::Sender<Notice>,
    pub(crate) required: watch::Sender<PostureRequired>,
    pub(crate) coordinators: watch::Sender<Vec<CoordinatorEndpoint>>,
    pub(crate) connected: watch::Sender<Option<SocketAddr>>,
    pub(crate) analytics: watch::Sender<Option<AnalyticsPolicy>>,
    pub(crate) rule_tags: watch::Sender<Option<std::sync::Arc<RuleTags>>>,
    pub(crate) dns_lists: watch::Sender<Option<std::sync::Arc<acequia_core::control::DnsLists>>>,
    pub(crate) dns_rules: watch::Sender<Option<std::sync::Arc<acequia_core::control::DnsRules>>>,
}

/// A caller waiting for an answer.
enum Waiter {
    Connect(ConnectWaiter),
    Lookup(LookupWaiter),
    Admin(AdminWaiter),
    Login(LoginWaiter),
}

/// Longest wait for the coordinator to take the `Close` notices when a
/// connection ends.
const CLOSE_WAIT: Duration = Duration::from_secs(1);

/// One connection to the coordinator: a socket of its own holding exactly
/// one session, with the coordinator.
pub(crate) struct Connection {
    socket: ZudpSocket<RawBytes>,
    /// The coordinator's handle; follows it when it migrates.
    peer: PeerAddr,
    events: PeerEvents,
    /// Longest wait for room in the reliable stream before the coordinator
    /// counts as stalled.
    send_timeout: Duration,
    version: ProtocolVersion,
    /// The organization ids travel relative to; set once known.
    home: Option<OrgId>,
    last_heard: Instant,
    keepalive_seq: u64,
    /// The device key it was opened with.
    pub(crate) key: DevicePublicKey,
    /// The key the coordinator authenticated with.
    presented: Option<CoordinatorKey>,
}

impl Driver {
    pub(crate) fn new(
        config: SessionConfig,
        credentials: Credentials,
        held: Held,
        events: mpsc::Sender<Event>,
        commands: mpsc::Receiver<Command>,
        outlets: Outlets,
    ) -> Self {
        let state = State::new(credentials, held, config.keypair.device_key(), &config);
        let targets = Targets::new(config.coordinator, &config.coordinators);
        let keys = Keyring::new(
            config.keypair.clone(),
            config.next_keypair.clone(),
            config.previous_keypair.clone(),
        );
        Self {
            keys,
            announced: None,
            moving: None,
            targets,
            connected: None,
            coordinators: outlets.coordinators,
            connected_out: outlets.connected,
            analytics: outlets.analytics,
            rule_tags: outlets.rule_tags,
            dns_lists: outlets.dns_lists,
            dns_rules: outlets.dns_rules,
            analytics_waiting: None,
            config,
            state,
            endpoints: None,
            events,
            commands,
            waiting: HashMap::new(),
            posture: None,
            notices: outlets.notices,
            required: outlets.required,
        }
    }

    pub(crate) async fn run(mut self) {
        let mut backoff = Backoff::new(self.config.backoff_initial, self.config.backoff_max);
        loop {
            let (end, identified) = self.connect().await;
            if self.connected.take().is_some() {
                self.connected_out.send_replace(None);
            }
            self.state.connection_lost();
            self.announced = None;
            self.moving = None;
            self.fail_waiting(RequestError::Disconnected);
            let reason = match end {
                End::Stop(reason) => {
                    let _gone = self.events.send(Event::Stopped(reason)).await;
                    return;
                }
                End::Retry(reason) => reason,
            };
            // The next attempt goes to the next coordinator; the one that
            // answers is kept for as long as it keeps answering.
            self.targets.advance();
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
                    command = self.commands.recv() => {
                        if !self.offline_command(command).await {
                            return;
                        }
                    }
                }
            }
        }
    }

    /// Handles a command while not connected; false when the session ends.
    async fn offline_command(&mut self, command: Option<Command>) -> bool {
        match command {
            None | Some(Command::Shutdown) => {
                let _gone = self.events.send(Event::Stopped(Stop::Shutdown)).await;
                false
            }
            Some(Command::Endpoints(endpoints)) => {
                self.endpoints = Some(endpoints);
                true
            }
            Some(Command::Resync) => {
                self.state.forget_netmap();
                true
            }
            Some(Command::Connect(_, reply)) => {
                let _gone = reply.send(Err(RequestError::Disconnected));
                true
            }
            Some(Command::Admin(_, reply)) => {
                let _gone = reply.send(Err(RequestError::Disconnected));
                true
            }
            Some(Command::Login(_, reply)) => {
                let _gone = reply.send(Err(RequestError::Disconnected));
                true
            }
            // The coordinator asks again once connected.
            Some(Command::RotateKey(_)) => true,
            Some(Command::Posture(report)) => {
                // Sent once connected.
                self.posture = Some(report);
                true
            }
            Some(Command::Analytics(_, reply)) => {
                let _gone = reply.send(Err(RequestError::Disconnected));
                true
            }
            Some(Command::Lookup(key, reply)) => {
                // Held peers and negative answers need no coordinator.
                let answer = match self.state.lookup(key, std::time::Instant::now()) {
                    Ok(LookupStart::Answered(found)) => Ok(found),
                    Ok(LookupStart::Ask(id, _)) => {
                        self.state.cancel(id);
                        Err(RequestError::Disconnected)
                    }
                    Err(error) => Err(error),
                };
                let _gone = reply.send(answer);
                true
            }
            Some(Command::Forget(peers)) => {
                // The coordinator learns it when the pairs are not
                // re-declared.
                let _unsent = self.state.forget(&peers);
                true
            }
            Some(Command::Touch(peers)) => {
                self.state.touch(&peers, std::time::Instant::now());
                true
            }
            Some(Command::ReapplySocketHook(done)) => {
                // The next socket gets the hook when it is bound.
                let _gone = done.send(());
                true
            }
        }
    }

    fn fail_waiting(&mut self, error: RequestError) {
        if let Some((_, reply)) = self.analytics_waiting.take() {
            let _gone = reply.send(Err(error));
        }
        for (_, waiter) in self.waiting.drain() {
            match waiter {
                Waiter::Connect(reply) => {
                    let _gone = reply.send(Err(error));
                }
                Waiter::Lookup(reply) => {
                    let _gone = reply.send(Err(error));
                }
                Waiter::Admin(reply) => {
                    let _gone = reply.send(Err(error));
                }
                Waiter::Login(reply) => {
                    let _gone = reply.send(Err(error));
                }
            }
        }
    }

    /// Runs one connection; also says whether the device got identified, so
    /// the backoff restarts.
    async fn connect(&mut self) -> (End, bool) {
        let mut connection = loop {
            let mut connection = match self.open().await {
                Ok(connection) => connection,
                Err(end) => return (end, false),
            };
            match self.identify(&mut connection).await {
                Ok(()) => break connection,
                Err(End::Stop(Stop::Rejected(AuthRejection::KeyMismatch)))
                    if self.keys.refuse(connection.key) =>
                {
                    tracing::debug!("the coordinator has another key of this device; trying it");
                    connection.close().await;
                }
                Err(end) => {
                    connection.close().await;
                    return (end, false);
                }
            }
        };
        let end = self.stream(&mut connection).await;
        connection.close().await;
        (end, true)
    }

    /// Opens a connection to the current target, moving past targets whose
    /// names do not resolve. With other coordinators to try, one presenting
    /// another key is only a failed attempt: the pinned key is what every
    /// replica of the organization holds.
    async fn open(&mut self) -> Result<Connection, End> {
        let mut address = None;
        for _ in 0..self.targets.len() {
            address = self
                .targets
                .current()
                .resolve(self.config.handshake_timeout)
                .await;
            if address.is_some() {
                break;
            }
            self.targets.advance();
        }
        let Some(address) = address else {
            let error = std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "no coordinator endpoint resolved",
            );
            return Err(Disconnect::Transport(Arc::new(zudp::Error::Io(error))).into());
        };
        let connection = match Connection::open_at(
            &self.config,
            self.keys.candidate(),
            address,
            self.state.home(),
        )
        .await
        {
            Err(End::Stop(Stop::CoordinatorKeyMismatch)) if self.targets.len() > 1 => {
                tracing::warn!("a coordinator presented another key; trying the next one");
                return Err(Disconnect::Transport(Arc::new(zudp::Error::KeyMismatch)).into());
            }
            other => other?,
        };
        self.connected = Some(address);
        self.connected_out.send_replace(Some(address));
        if let Some(next) = self.config.next_coordinator_key
            && connection.presented == Some(next)
        {
            // The coordinators finished rotating: the new key is the pinned
            // one, the old one is no longer accepted.
            tracing::info!(
                "the coordinator authenticated with the announced next key; it replaces the pinned one"
            );
            self.config.coordinator_key = next;
            self.config.next_coordinator_key = None;
            self.emit(Event::CoordinatorKeyChanged(next)).await?;
        }
        Ok(connection)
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
        connection.home = self.state.home();
        connection.send(request).await?;
        let answer = self.receive(connection).await?;
        let events = self.state.identified(answer)?;
        if self.keys.accept(connection.key) {
            tracing::info!("the coordinator knows this device by another of its keys now");
            self.emit(Event::DeviceKeyChanged(connection.key)).await?;
        }
        for event in events {
            self.emit(event).await?;
        }
        Ok(())
    }

    /// Netmap updates, endpoint pushes, commands and keepalives until the
    /// connection ends.
    async fn stream(&mut self, connection: &mut Connection) -> End {
        if let Err(end) = self.report(connection).await {
            return end;
        }
        let mut keepalive = tokio::time::interval(self.config.keepalive);
        keepalive.reset();
        let mut sweep = tokio::time::interval(
            (self.config.on_demand_idle / 4).clamp(Duration::from_millis(10), MAX_SWEEP),
        );
        sweep.reset();
        loop {
            let step = tokio::select! {
                frame = connection.recv() => match frame {
                    Ok(packet) => {
                        connection.last_heard = Instant::now();
                        match connection.decode(&packet.msg.0) {
                            Ok(Some(message)) => self.handle(connection, message).await,
                            Ok(None) => Ok(()),
                            Err(end) => Err(end),
                        }
                    }
                    Err(error) => Err(Disconnect::Transport(Arc::new(error)).into()),
                },
                command = self.commands.recv() => self.command(connection, command).await,
                _ = keepalive.tick() => {
                    if connection.last_heard.elapsed() > self.config.timeout {
                        Err(Disconnect::Timeout.into())
                    } else {
                        connection.keepalive_seq += 1;
                        let probe = Keepalive { seq: connection.keepalive_seq };
                        connection.send(ClientMessage::Keepalive(probe)).await
                    }
                }
                _ = sweep.tick() => {
                    let actions = self.state.sweep(std::time::Instant::now());
                    self.perform(connection, actions).await
                }
                () = tokio::time::sleep(MOVE_POLL), if self.moving.is_some() => {
                    self.move_when_quiet(connection).await
                }
            };
            if let Err(end) = step {
                return end;
            }
        }
    }

    /// What a new connection is told about the device first.
    async fn report(&self, connection: &Connection) -> Result<(), End> {
        if let Some(endpoints) = self.endpoints.clone() {
            connection
                .send(ClientMessage::Endpoints(EndpointReport { endpoints }))
                .await?;
        }
        // A device re-reports its posture before anything else, so rules
        // requiring it apply as soon as possible after waking up.
        if let Some(report) = self.posture.clone() {
            connection.send(ClientMessage::Posture(report)).await?;
        }
        Ok(())
    }

    /// Moves to the device's next key once nothing is in flight (or the
    /// wait for that got long): the connection with the new key is opened
    /// and authenticated before the one with the old key ends, so there is
    /// no moment without one. If it cannot be, the old one goes on; if the
    /// coordinator took the new key and the answer was lost, the old one
    /// ends by itself and the next connection finds out.
    async fn move_when_quiet(&mut self, connection: &mut Connection) -> Result<(), End> {
        let quiet =
            self.waiting.is_empty() && self.analytics_waiting.is_none() && !self.state.receiving();
        let Some(since) = self.moving else {
            return Ok(());
        };
        if !quiet && since.elapsed() < MOVE_PATIENCE {
            return Ok(());
        }
        self.moving = None;
        let Some(next) = self.keys.next().cloned() else {
            return Ok(());
        };
        let address = self.connected.unwrap_or(self.config.coordinator);
        let Ok(mut moved) =
            Connection::open_at(&self.config, &next, address, self.state.home()).await
        else {
            tracing::debug!("cannot open a connection with the new key; keeping this one");
            return Ok(());
        };
        // The answers of the old connection will not come any more.
        self.state.connection_lost();
        self.fail_waiting(RequestError::Disconnected);
        match self.identify(&mut moved).await {
            Ok(()) => {}
            Err(End::Stop(Stop::Rejected(AuthRejection::KeyMismatch))) => {
                tracing::debug!("the new key is not known to this coordinator");
                self.keys.forget_next();
                moved.close().await;
                return Ok(());
            }
            Err(end) => {
                moved.close().await;
                return Err(end);
            }
        }
        std::mem::replace(connection, moved).close().await;
        self.report(connection).await
    }

    #[expect(clippy::too_many_lines, reason = "one arm per command")]
    async fn command(
        &mut self,
        connection: &mut Connection,
        command: Option<Command>,
    ) -> Result<(), End> {
        let now = std::time::Instant::now();
        match command {
            None | Some(Command::Shutdown) => Err(Stop::Shutdown.into()),
            Some(Command::Endpoints(endpoints)) => {
                self.endpoints = Some(endpoints.clone());
                connection
                    .send(ClientMessage::Endpoints(EndpointReport { endpoints }))
                    .await
            }
            Some(Command::Resync) => {
                connection
                    .send(self.state.resync(ResyncReason::Requested))
                    .await
            }
            Some(Command::Connect(peer, reply)) => {
                let endpoints = self.endpoints.clone().unwrap_or_default();
                match self.state.connect(peer, endpoints, now) {
                    Ok((id, message)) => {
                        self.waiting.insert(id, Waiter::Connect(reply));
                        connection.send(message).await
                    }
                    Err(error) => {
                        let _gone = reply.send(Err(error));
                        Ok(())
                    }
                }
            }
            Some(Command::Lookup(key, reply)) => match self.state.lookup(key, now) {
                Ok(LookupStart::Answered(found)) => {
                    let _gone = reply.send(Ok(found));
                    Ok(())
                }
                Ok(LookupStart::Ask(id, message)) => {
                    self.waiting.insert(id, Waiter::Lookup(reply));
                    connection.send(message).await
                }
                Err(error) => {
                    let _gone = reply.send(Err(error));
                    Ok(())
                }
            },
            Some(Command::Forget(peers)) => match self.state.forget(&peers) {
                Some(message) => connection.send(message).await,
                None => Ok(()),
            },
            Some(Command::Touch(peers)) => {
                self.state.touch(&peers, now);
                Ok(())
            }
            Some(Command::Admin(call, reply)) => match self.state.admin(*call) {
                Ok((id, message)) => {
                    self.waiting.insert(id, Waiter::Admin(reply));
                    connection.send(message).await
                }
                Err(error) => {
                    let _gone = reply.send(Err(error));
                    Ok(())
                }
            },
            Some(Command::Login(call, reply)) => match self.state.login(*call) {
                Ok((id, message)) => {
                    self.waiting.insert(id, Waiter::Login(reply));
                    connection.send(message).await
                }
                Err(error) => {
                    let _gone = reply.send(Err(error));
                    Ok(())
                }
            },
            Some(Command::Posture(report)) => {
                self.posture = Some(report.clone());
                connection.send(ClientMessage::Posture(report)).await
            }
            Some(Command::Analytics(report, reply)) => {
                let Some(through) = report.through() else {
                    let _gone = reply.send(Err(RequestError::Disconnected));
                    return Ok(());
                };
                if let Some((_, previous)) = self.analytics_waiting.replace((through, reply)) {
                    let _gone = previous.send(Err(RequestError::Disconnected));
                }
                connection
                    .send(ClientMessage::AnalyticsReport(report))
                    .await
            }
            Some(Command::RotateKey(next)) => {
                let key = next.device_key();
                self.announced = Some(next);
                connection
                    .send(ClientMessage::NextDeviceKey(NextDeviceKey { key }))
                    .await
            }
            Some(Command::ReapplySocketHook(done)) => {
                if let Some(hook) = &self.config.socket_hook
                    && let Err(error) = connection
                        .socket
                        .configure_socket(|socket| hook.apply_zudp(socket))
                {
                    tracing::warn!(%error, "cannot set the host's options on the control socket");
                }
                let _gone = done.send(());
                Ok(())
            }
        }
    }

    async fn handle(
        &mut self,
        connection: &mut Connection,
        message: ServerMessage,
    ) -> Result<(), End> {
        let actions = self.state.handle(message)?;
        self.perform(connection, actions).await
    }

    async fn perform(
        &mut self,
        connection: &mut Connection,
        actions: Vec<Action>,
    ) -> Result<(), End> {
        for action in actions {
            match action {
                Action::Send(message) => connection.send(message).await?,
                Action::Emit(event) => self.emit(event).await?,
                Action::Reply(id, reply) => self.reply(id, reply),
                Action::Notice(notice) => {
                    // Nobody subscribed: nothing to tell.
                    let _unheard = self.notices.send(notice);
                }
                Action::PostureRequired(required) => {
                    self.required.send_replace(required);
                }
                Action::AnalyticsPolicy(policy) => {
                    self.analytics.send_if_modified(|held| {
                        let changed = held.as_ref() != Some(&policy);
                        *held = Some(policy);
                        changed
                    });
                }
                // Sent again only when something changed: its time is news.
                Action::DnsRules(rules) => {
                    self.dns_rules
                        .send_replace(Some(std::sync::Arc::new(rules)));
                }
                Action::DnsLists(lists) => {
                    self.dns_lists.send_if_modified(|held| {
                        let changed = held.as_deref() != Some(&lists);
                        if changed {
                            *held = Some(std::sync::Arc::new(lists));
                        }
                        changed
                    });
                }
                Action::RuleTags(tags) => {
                    self.rule_tags.send_if_modified(|held| {
                        let changed = held.as_deref() != Some(&tags);
                        if changed {
                            *held = Some(std::sync::Arc::new(tags));
                        }
                        changed
                    });
                }
                Action::AnalyticsAck(through) => {
                    if let Some((hour, _)) = &self.analytics_waiting
                        && *hour <= through
                        && let Some((_, reply)) = self.analytics_waiting.take()
                    {
                        let _gone = reply.send(Ok(through));
                    }
                }
                Action::Relay(port) => {
                    // The relay runs on the replica this connection reached.
                    let host = self.connected.unwrap_or(self.config.coordinator).ip();
                    self.emit(Event::Relay(SocketAddr::new(host, port))).await?;
                }
                Action::NextCoordinatorKey(key) => {
                    if key != self.config.coordinator_key
                        && self.config.next_coordinator_key != Some(key)
                    {
                        self.config.next_coordinator_key = Some(key);
                        self.emit(Event::NextCoordinatorKey(key)).await?;
                    }
                }
                Action::NextDeviceKey(key, accepted) => {
                    self.next_key_answered(key, accepted).await?;
                }
                Action::Coordinators(list) => {
                    if let Some(connected) = self.connected {
                        self.targets.learn(connected, &list);
                        self.coordinators.send_replace(self.targets.endpoints());
                    }
                }
            }
        }
        Ok(())
    }

    async fn next_key_answered(&mut self, key: DevicePublicKey, accepted: bool) -> Result<(), End> {
        let Some(next) = self.announced.take_if(|next| next.device_key() == key) else {
            return Ok(());
        };
        if accepted {
            self.keys.announce(next);
            self.moving = Some(Instant::now());
            return Ok(());
        }
        self.emit(Event::NextKeyRefused(key)).await
    }

    fn reply(&mut self, id: RequestId, reply: Reply) {
        match (self.waiting.remove(&id), reply) {
            (Some(Waiter::Connect(waiter)), Reply::Connect(answer)) => {
                let _gone = waiter.send(Ok(answer));
            }
            (Some(Waiter::Lookup(waiter)), Reply::Lookup(answer)) => {
                let _gone = waiter.send(answer);
            }
            (Some(Waiter::Admin(waiter)), Reply::Admin(answer)) => {
                let _gone = waiter.send(Ok(answer));
            }
            (Some(Waiter::Login(waiter)), Reply::Login(answer)) => {
                let _gone = waiter.send(Ok(answer));
            }
            (Some(waiter), _) => {
                // The state matches kinds; keep the caller waiting.
                self.waiting.insert(id, waiter);
            }
            (None, _) => {}
        }
    }

    /// The next message, within the timeout.
    async fn receive(&self, connection: &mut Connection) -> Result<ServerMessage, End> {
        connection.receive_within(self.config.timeout).await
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
    /// Connects to the coordinator `config` names, pinning its key.
    pub(crate) async fn open(config: &SessionConfig, home: Option<OrgId>) -> Result<Self, End> {
        Self::open_at(config, &config.keypair, config.coordinator, home).await
    }

    /// Connects to the coordinator at `coordinator` as the holder of
    /// `device`, pinning the key `config` names.
    pub(crate) async fn open_at(
        config: &SessionConfig,
        device: &StaticKeypair,
        coordinator: SocketAddr,
        home: Option<OrgId>,
    ) -> Result<Self, End> {
        let keypair = Keypair {
            public: *device.public(),
            private: *device.secret(),
        };
        let bind = match (coordinator, config.local_address) {
            (SocketAddr::V4(_), Some(local @ IpAddr::V4(_)))
            | (SocketAddr::V6(_), Some(local @ IpAddr::V6(_))) => local,
            (SocketAddr::V4(_), _) => Ipv4Addr::UNSPECIFIED.into(),
            (SocketAddr::V6(_), _) => Ipv6Addr::UNSPECIFIED.into(),
        };
        let coordinator_key = *config.coordinator_key.as_bytes();
        // Noise XX with the coordinator's key pinned: a coordinator that
        // answers with another key is told apart from one that does not
        // answer (IK would only time out). During a rotation the next key
        // is pinned too.
        let mut builder = Zudp::default()
            .bind_ip(bind)
            .port(0)
            .security(keypair)
            .pin_remote_key(coordinator_key);
        if let Some(next) = config.next_coordinator_key {
            builder = builder.pin_remote_key(*next.as_bytes());
        }
        let mut builder = builder
            .handshake_timeout(config.handshake_timeout)
            .peer_timeout(config.timeout);
        if let Some(hook) = &config.socket_hook {
            builder = hook.install(builder);
        }
        if config.compact {
            builder = builder
                .recv_buffers(zudp::RecvBufferSizes::compact())
                .decrypt_threads(std::num::NonZeroUsize::MIN);
        }
        let socket = builder
            .listen::<RawBytes>()
            .await
            .map_err(|error| End::Retry(Disconnect::Transport(Arc::new(error))))?;
        let events = socket.events();
        let peer = socket
            .connect(coordinator)
            .await
            .map_err(|error| match error {
                zudp::Error::KeyMismatch => End::Stop(Stop::CoordinatorKeyMismatch),
                error => End::Retry(Disconnect::Transport(Arc::new(error))),
            })?;
        let presented = socket
            .peer_remote_static_key(peer)
            .map(CoordinatorKey::from);
        Ok(Self {
            key: device.device_key(),
            presented,
            socket,
            peer,
            events,
            send_timeout: config.timeout,
            version: ProtocolVersion::HELLO,
            home,
            last_heard: Instant::now(),
            keepalive_seq: 0,
        })
    }

    /// The protocol version and organization ids travel relative to, from
    /// the coordinator's hello.
    pub(crate) fn speak(&mut self, version: ProtocolVersion, home: OrgId) {
        self.version = version;
        self.home = Some(home);
    }

    /// The next message, within `timeout`.
    /// Messages a newer coordinator appended to the protocol are skipped.
    pub(crate) async fn receive_within(&mut self, timeout: Duration) -> Result<ServerMessage, End> {
        let deadline = Instant::now().checked_add(timeout);
        loop {
            let packet = match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, self.recv()).await,
                None => Ok(self.recv().await),
            }
            .map_err(|_| Disconnect::Timeout)?
            .map_err(|error| Disconnect::Transport(Arc::new(error)))?;
            self.last_heard = Instant::now();
            if let Some(message) = self.decode(&packet.msg.0)? {
                return Ok(message);
            }
        }
    }

    pub(crate) async fn send(&self, message: ClientMessage) -> Result<(), End> {
        let frame = Envelope::new(self.version, message)
            .encode(self.home)
            .map_err(Stop::Encode)?;
        // Reliable sends wait for room in the coordinator's window; one
        // that never makes room ends the connection.
        match tokio::time::timeout(
            self.send_timeout,
            self.socket.send(RawBytes(Bytes::from(frame)), self.peer),
        )
        .await
        {
            Ok(Ok(())) => Ok(()),
            Ok(Err(error)) => Err(Disconnect::Transport(Arc::new(error)).into()),
            Err(_) => Err(Disconnect::Timeout.into()),
        }
    }

    /// The next message from the coordinator; fails once its session ended
    /// (closed, timed out, removed). Cancel safe.
    async fn recv(&mut self) -> Result<Packet<RawBytes>, zudp::Error> {
        loop {
            tokio::select! {
                biased;
                packet = self.socket.recv() => {
                    let packet = packet?;
                    // Only the coordinator holds a session with this socket.
                    if packet.from == self.peer {
                        return Ok(packet);
                    }
                }
                event = self.events.recv() => match event? {
                    PeerEvent::Migrated { from, to } if from == self.peer => self.peer = to,
                    PeerEvent::Disconnected { addr, reason } if addr == self.peer => {
                        return Err(match reason {
                            zudp::DisconnectReason::TimedOut => zudp::Error::PeerTimeout { peer: addr },
                            zudp::DisconnectReason::Closed(reason) => {
                                zudp::Error::PeerClosed { peer: addr, reason }
                            }
                            _ => zudp::Error::PeerRemoved { peer: addr },
                        });
                    }
                    _ => {}
                },
            }
        }
    }

    /// Tells the coordinator the session ended (authenticated `Close`), so
    /// it does not wait for its timeout.
    pub(crate) async fn close(&self) {
        let _late = tokio::time::timeout(CLOSE_WAIT, self.socket.close()).await;
    }

    /// `None` for a message a newer coordinator appended to the protocol:
    /// every such message is a notice or an answer this build never asked
    /// for, so skipping it loses nothing this build understands.
    fn decode(&self, frame: &[u8]) -> Result<Option<ServerMessage>, End> {
        let envelope = match Envelope::<ServerMessage>::decode(frame, self.home) {
            Ok(envelope) => envelope,
            Err(DecodeError::Unsupported { index, .. }) => {
                tracing::debug!(index, "skipping a control message newer than this build");
                return Ok(None);
            }
            Err(error) => return Err(Disconnect::Decode(Arc::new(error)).into()),
        };
        // Refusals of the hello come at the hello version.
        if envelope.version != self.version && !matches!(envelope.message, ServerMessage::Error(_))
        {
            return Err(Disconnect::Protocol("frame at another protocol version").into());
        }
        Ok(Some(envelope.message))
    }
}
