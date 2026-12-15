//! The node side of the acequia control protocol.
//!
//! A [`Session`] keeps one device connected to its organization's
//! coordinator over zudp: it pins the coordinator's key, runs the hello
//! exchange, registers with an invite code or authenticates as a known
//! device, holds the device's [`Netmap`] (applying snapshots and deltas,
//! acknowledging each version, asking for a snapshot when a delta does not
//! apply, reassembling updates that arrive in chunks), reports the device's underlay endpoints and surfaces everything
//! as [`Event`]s. It reconnects with exponential backoff until it is
//! stopped or the coordinator refuses the device.
//!
//! The device's X25519 static key is its identity: the transport proves it
//! to the coordinator, which checks it is the key the device registered.
//!
//! Callers persist what they need across restarts: the
//! [`Credentials::Device`] built from [`Event::Registered`] and, optionally,
//! the last [`Event::Netmap`] so the next start resumes with a delta.

mod backoff;
mod driver;
mod reassembly;
mod state;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use acequia_core::control::{
    AuthRejection, ControlError, DecodeError, EncodeError, PeerEndpoints, Registration,
};
use acequia_core::{
    ApplyError, CoordinatorKey, DeviceId, DeviceName, InviteCode, Netmap, OrgPublicKey,
    SignedDeviceRecord, StaticKeypair, UserId,
};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

/// Where and how to reach the coordinator.
#[derive(Clone, Debug)]
pub struct SessionConfig {
    /// The coordinator's UDP address.
    pub coordinator: SocketAddr,
    /// The coordinator's transport key; handshakes with any other key fail.
    pub coordinator_key: CoordinatorKey,
    /// This device's static key pair.
    pub keypair: StaticKeypair,
    /// Interval between keepalive probes.
    pub keepalive: Duration,
    /// Silence from the coordinator after which the session reconnects.
    pub timeout: Duration,
    /// How long the transport handshake may take.
    pub handshake_timeout: Duration,
    /// First delay before reconnecting; doubled after each failed attempt.
    pub backoff_initial: Duration,
    /// Longest delay between reconnection attempts.
    pub backoff_max: Duration,
    /// Events buffered before the session waits for the consumer.
    pub events: usize,
    /// Largest netmap update, in encoded bytes, the session reassembles
    /// from chunks; a larger transfer is refused before any of it is
    /// buffered, so a coordinator cannot make the node allocate without
    /// limit.
    pub max_netmap_bytes: usize,
}

/// Default for [`SessionConfig::max_netmap_bytes`]: room for a netmap of
/// a few hundred thousand peers.
pub const DEFAULT_MAX_NETMAP_BYTES: usize = 64 * 1024 * 1024;

impl SessionConfig {
    /// Defaults for reaching the coordinator at `coordinator` with key
    /// `coordinator_key` as the device holding `keypair`.
    #[must_use]
    pub fn new(
        coordinator: SocketAddr,
        coordinator_key: CoordinatorKey,
        keypair: StaticKeypair,
    ) -> Self {
        Self {
            coordinator,
            coordinator_key,
            keypair,
            keepalive: Duration::from_secs(15),
            timeout: Duration::from_secs(45),
            handshake_timeout: Duration::from_secs(5),
            backoff_initial: Duration::from_secs(1),
            backoff_max: Duration::from_secs(60),
            events: 64,
            max_netmap_bytes: DEFAULT_MAX_NETMAP_BYTES,
        }
    }
}

/// Who the device is to the coordinator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credentials {
    /// Register with an invite code (first start).
    Invite {
        /// The code an admin issued.
        code: InviteCode,
        /// The host name the device asks for.
        name: DeviceName,
    },
    /// A registered device.
    Device {
        /// Its id.
        device: DeviceId,
        /// The organization key pinned at registration; a coordinator
        /// presenting another one is refused.
        org_key: OrgPublicKey,
    },
}

/// What the session reports.
#[derive(Debug)]
pub enum Event {
    /// The invite was redeemed. Persist the device id and organization key
    /// (as [`Credentials::Device`]): later sessions authenticate with them.
    Registered(Box<Registration>),
    /// The device is authenticated; netmap updates follow.
    Connected {
        /// Its current signed record.
        record: Box<SignedDeviceRecord>,
        /// Its current owner.
        owner: UserId,
    },
    /// The netmap changed (snapshot or delta applied).
    Netmap(Arc<Netmap>),
    /// A peer's current underlay endpoints; empty when it went offline.
    PeerEndpoints(PeerEndpoints),
    /// The connection ended; the session reconnects after a backoff.
    Disconnected(Disconnect),
    /// The session ended for good; no more events follow.
    Stopped(Stop),
}

/// Why a connection ended (the session reconnects).
#[derive(Debug, thiserror::Error)]
pub enum Disconnect {
    /// The transport failed or could not connect.
    #[error("transport failed")]
    Transport(#[source] Arc<zudp::Error>),
    /// The coordinator stayed silent past the timeout.
    #[error("the coordinator stopped answering")]
    Timeout,
    /// The coordinator closed the session or answered with an error worth
    /// retrying ([`ControlError::Internal`] and the like).
    #[error("the coordinator ended the session: {0}")]
    Refused(ControlError),
    /// The coordinator sent something this node cannot accept.
    #[error("protocol violation: {0}")]
    Protocol(&'static str),
    /// A frame could not be decoded.
    #[error("malformed control frame")]
    Decode(#[source] Arc<DecodeError>),
    /// A snapshot failed verification.
    #[error("the coordinator sent an invalid netmap")]
    InvalidNetmap(#[source] ApplyError),
    /// The coordinator started a netmap transfer larger than
    /// [`SessionConfig::max_netmap_bytes`].
    #[error("netmap of {size} bytes exceeds the limit of {limit}")]
    NetmapTooLarge {
        /// Announced size.
        size: u64,
        /// The configured limit.
        limit: usize,
    },
}

/// Why a session ended for good.
#[derive(Debug, thiserror::Error)]
pub enum Stop {
    /// [`Session::shutdown`] was called or the handle dropped.
    #[error("stopped")]
    Shutdown,
    /// The coordinator presented a transport key other than the pinned one.
    #[error("the coordinator's key does not match the pinned key")]
    CoordinatorKeyMismatch,
    /// The coordinator belongs to another organization.
    #[error("the coordinator's organization key does not match the pinned one")]
    OrgKeyMismatch,
    /// The coordinator refused the device.
    #[error("the coordinator rejected the device: {0:?}")]
    Rejected(AuthRejection),
    /// The coordinator refused the registration or protocol for good.
    #[error("the coordinator refused: {0}")]
    Refused(ControlError),
    /// A control message could not be encoded (a bug).
    #[error("cannot encode a control message")]
    Encode(#[source] EncodeError),
}

/// The session ended; the command was not delivered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("the control session has ended")]
pub struct SessionEnded;

/// What the handle asks of the session task.
#[derive(Debug)]
enum Command {
    Endpoints(Vec<SocketAddr>),
    Resync,
    Shutdown,
}

/// Handle to a running control session.
#[derive(Debug)]
pub struct Session {
    commands: mpsc::Sender<Command>,
    task: JoinHandle<()>,
}

impl Session {
    /// Starts the session on the current tokio runtime. `netmap` is the
    /// netmap the device held when it last stopped, if any: the coordinator
    /// then answers with a delta.
    ///
    /// # Panics
    ///
    /// Outside a tokio runtime.
    #[must_use]
    pub fn start(
        config: SessionConfig,
        credentials: Credentials,
        netmap: Option<Netmap>,
    ) -> (Self, mpsc::Receiver<Event>) {
        let (events, receiver) = mpsc::channel(config.events.max(1));
        let (commands, inbox) = mpsc::channel(16);
        let driver = driver::Driver::new(config, credentials, netmap, events, inbox);
        let task = tokio::spawn(driver.run());
        (Self { commands, task }, receiver)
    }

    /// Reports the device's current underlay endpoints (sent now when
    /// connected, and again after every reconnection).
    ///
    /// # Errors
    ///
    /// [`SessionEnded`] when the session stopped.
    pub async fn report_endpoints(&self, endpoints: Vec<SocketAddr>) -> Result<(), SessionEnded> {
        self.command(Command::Endpoints(endpoints)).await
    }

    /// Asks the coordinator for a full snapshot.
    ///
    /// # Errors
    ///
    /// [`SessionEnded`] when the session stopped.
    pub async fn resync(&self) -> Result<(), SessionEnded> {
        self.command(Command::Resync).await
    }

    /// Stops the session and waits for its task.
    pub async fn shutdown(self) {
        let _ended = self.commands.send(Command::Shutdown).await;
        if let Err(error) = self.task.await {
            tracing::error!(%error, "control session task failed");
        }
    }

    async fn command(&self, command: Command) -> Result<(), SessionEnded> {
        self.commands.send(command).await.map_err(|_| SessionEnded)
    }
}
