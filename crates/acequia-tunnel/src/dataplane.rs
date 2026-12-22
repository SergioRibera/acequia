//! The seam between the packet engine and the encrypted data plane.
//!
//! The engine hands the data plane batches of IP packets addressed by peer
//! [`DeviceId`] and receives batches tagged with the peer whose session
//! delivered them. Everything about sessions, keys, endpoints, hole punching
//! and relays stays behind [`PacketIo`]; the zudp data plane implements it
//! (unreliable encrypted datagrams only, never reliable streams), and
//! [`LoopbackHub`] connects engines in memory for tests.

mod loopback;
mod zudp;

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use acequia_core::control::PeerEndpoints;
use acequia_core::{CoordinatorKey, DeviceId, DevicePublicKey, StaticKeypair};
use acequia_ipc::PeerPath;
use acequia_session::SocketHook;
use tokio::sync::Notify;

use crate::packet::PeerBatch;

pub use self::loopback::{LoopbackHub, LoopbackIo};
pub use self::zudp::{ZudpDataPlane, ZudpIo, ZudpSettings, ZudpStats};

/// How long the sessions of a replaced key go on when the coordinator did
/// not say ([`DataPlane::rotate`]).
pub const KEY_OVERLAP: Duration = Duration::from_secs(600);

/// Why the data plane cannot move packets.
#[derive(Debug, thiserror::Error)]
pub enum PacketIoError {
    /// The data plane shut down; the engine stops.
    #[error("data plane closed")]
    Closed,
    /// I/O failure of the underlying transport.
    #[error("data plane I/O failed")]
    Io(#[source] io::Error),
}

/// Encrypted datagram transport between the node and its peers.
///
/// Delivery is best effort, like IP: packets to peers without a session are
/// dropped by the implementation, never queued without bound.
pub trait PacketIo: Send + Sync {
    /// Waits until at least one packet arrived, then appends every packet
    /// ready without waiting, as long as `batch` has room. The peer of each
    /// packet is the authenticated sender.
    ///
    /// # Errors
    ///
    /// [`PacketIoError::Closed`] once the data plane stopped.
    fn recv_many(
        &self,
        batch: &mut PeerBatch,
    ) -> impl Future<Output = Result<(), PacketIoError>> + Send;

    /// Sends every packet of `batch` to its peer.
    ///
    /// # Errors
    ///
    /// [`PacketIoError`] when the transport failed as a whole; per-packet
    /// drops are not errors.
    fn send_many(
        &self,
        batch: &PeerBatch,
    ) -> impl Future<Output = Result<(), PacketIoError>> + Send;
}

/// How packets to one peer travel now, as the data plane knows it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PathInfo {
    /// Direct, through the relay, or no session.
    pub path: PeerPath,
    /// The transport's smoothed round trip, once measured.
    pub rtt: Option<Duration>,
}

/// What the data plane can tell about its sessions, for the status the
/// app shows. Never an address.
pub trait PeerPaths: Send + Sync {
    /// The path to `peer` now.
    fn path(&self, peer: DeviceId) -> PathInfo;

    /// What the transport dropped and dialed so far (nothing for data
    /// planes that keep no such counters).
    fn counters(&self) -> DataPlaneCounters {
        DataPlaneCounters::default()
    }
}

/// Drops and dials of a data plane, as [`PeerPaths::counters`] reads
/// them.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DataPlaneCounters {
    /// Packets from keys the view does not hold.
    pub dropped_unknown: u64,
    /// Packets to peers the view does not hold.
    pub dropped_not_allowed: u64,
    /// Packets dropped while waiting for a session.
    pub dropped_pending: u64,
    /// Packets the transport refused to send.
    pub dropped_send: u64,
    /// Sessions opened directly.
    pub direct_dials: u64,
    /// Sessions opened through the relay.
    pub relayed_dials: u64,
    /// Dials that reached the peer neither way.
    pub failed_dials: u64,
}

/// What a node's data plane starts from.
#[derive(Debug, Clone, Copy)]
pub struct Attach<'a> {
    /// The node.
    pub node: DeviceId,
    /// Its static key: the identity its peers' allowlists hold.
    pub keypair: &'a StaticKeypair,
    /// The coordinator's address, through which the underlay route (and
    /// so the local address peers can reach) is found.
    pub coordinator: SocketAddr,
    /// Runs on every underlay socket the transport opens (rebinds
    /// included): how the host keeps them out of a tunnel that holds the
    /// default route.
    pub socket_hook: Option<&'a SocketHook>,
    /// Notified when [`DataPlane::local_endpoints`] answers something else
    /// by the transport's own doing (a socket closed after
    /// [`DataPlane::rotate`]): time to report them again.
    pub endpoints_changed: Option<&'a Arc<Notify>>,
}

/// The coordinator's data-plane relay, the fallback path to peers that
/// cannot be reached directly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayTarget {
    /// Its UDP address.
    pub address: SocketAddr,
    /// The key it authenticates with: the coordinator key the node pinned.
    pub key: CoordinatorKey,
}

/// Builds the node's [`PacketIo`] when the tunnel comes up: the seam the
/// daemon picks the data plane through. zudp implements it
/// ([`ZudpDataPlane`]); [`LoopbackHub`] connects in-process nodes for
/// tests.
pub trait DataPlane: Send + Sync + 'static {
    /// The per-node transport.
    type Io: PacketIo + PeerPaths + 'static;

    /// Starts the transport of `attach.node`, authenticated with its
    /// static key.
    ///
    /// # Errors
    ///
    /// [`PacketIoError`] when the transport cannot start (socket bind).
    fn attach(
        &self,
        attach: Attach<'_>,
    ) -> impl Future<Output = Result<Self::Io, PacketIoError>> + Send;

    /// The device's key was replaced by `keypair`: new sessions
    /// authenticate with it, and those of the old one go on for up to
    /// `overlap`, so nothing is lost while peers hear of the new key.
    /// Nothing to do for transports without keys.
    ///
    /// # Errors
    ///
    /// [`PacketIoError`] when the transport cannot start with the new key
    /// (socket bind); the old one goes on.
    fn rotate(
        &self,
        _io: &Self::Io,
        _keypair: &StaticKeypair,
        _overlap: Duration,
    ) -> impl Future<Output = Result<(), PacketIoError>> + Send {
        std::future::ready(Ok(()))
    }

    /// Underlay addresses peers may reach `io` at, to report to the
    /// coordinator. Empty for transports without sockets.
    fn local_endpoints(&self, _io: &Self::Io) -> Vec<SocketAddr> {
        Vec::new()
    }

    /// The relay to fall back on (`None`: none offered).
    fn set_relay(&self, _io: &Self::Io, _relay: Option<RelayTarget>) {}

    /// The host's network changed (addresses, routes, interfaces): paths
    /// may have moved.
    fn network_changed(&self, _io: &Self::Io) {}

    /// Runs [`Attach::socket_hook`] again on the live underlay sockets of
    /// `io`, for instance once the host started keeping them out of the
    /// tunnel; returns when it ran.
    fn reapply_socket_hook(&self, _io: &Self::Io) -> impl Future<Output = ()> + Send {
        std::future::ready(())
    }

    /// A peer's underlay endpoints changed (empty: it went offline).
    fn peer_endpoints(&self, _io: &Self::Io, _update: &PeerEndpoints) {}

    /// `peer` may exchange packets with the node, authenticated by `key`:
    /// it entered the node's view (netmap peer, or an on-demand pair such
    /// as a device that connected in). zudp maps it to its runtime key
    /// allowlist; sessions from keys never allowed are refused. False when
    /// it was refused because `key` still authenticates another device
    /// (a key belongs to one device at a time): retried once that device
    /// moved to its new key or left.
    fn allow_peer(&self, io: &Self::Io, peer: DeviceId, key: DevicePublicKey) -> bool;

    /// `peer` left the node's view (removed, revoked, pair ended): its
    /// sessions end and its packets are refused from now on.
    fn revoke_peer(&self, io: &Self::Io, peer: DeviceId);
}

impl DataPlane for LoopbackHub {
    type Io = LoopbackIo;

    /// Attaches the node with an allowlist: only peers allowed through
    /// [`DataPlane::allow_peer`] reach it.
    fn attach(
        &self,
        attach: Attach<'_>,
    ) -> impl Future<Output = Result<LoopbackIo, PacketIoError>> + Send {
        std::future::ready(Ok(self.attach_restricted(attach.node)))
    }

    fn allow_peer(&self, io: &LoopbackIo, peer: DeviceId, _key: DevicePublicKey) -> bool {
        self.set_allowed(io.node(), peer, true);
        true
    }

    fn revoke_peer(&self, io: &LoopbackIo, peer: DeviceId) {
        self.set_allowed(io.node(), peer, false);
    }
}
