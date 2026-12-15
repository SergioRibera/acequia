//! The seam between the packet engine and the encrypted data plane.
//!
//! The engine hands the data plane batches of IP packets addressed by peer
//! [`DeviceId`] and receives batches tagged with the peer whose session
//! delivered them. Everything about sessions, keys, endpoints, hole punching
//! and relays stays behind [`PacketIo`]; the zudp data plane implements it
//! (unreliable encrypted datagrams only, never reliable streams), and
//! [`LoopbackHub`] connects engines in memory for tests.

mod loopback;

use std::future::Future;
use std::io;
use std::net::SocketAddr;

use acequia_core::control::PeerEndpoints;
use acequia_core::{DeviceId, StaticKeypair};

use crate::packet::PeerBatch;

pub use self::loopback::{LoopbackHub, LoopbackIo};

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

/// Builds the node's [`PacketIo`] when the tunnel comes up: the seam the
/// daemon picks the data plane through. zudp implements it once its data
/// plane lands; [`LoopbackHub`] connects in-process nodes meanwhile.
pub trait DataPlane: Send + Sync + 'static {
    /// The per-node transport.
    type Io: PacketIo + 'static;

    /// Starts the transport of `node`, authenticated with its static key.
    ///
    /// # Errors
    ///
    /// [`PacketIoError`] when the transport cannot start (socket bind).
    fn attach(&self, node: DeviceId, keypair: &StaticKeypair) -> Result<Self::Io, PacketIoError>;

    /// Underlay addresses peers may reach `io` at, to report to the
    /// coordinator. Empty for transports without sockets.
    fn local_endpoints(&self, _io: &Self::Io) -> Vec<SocketAddr> {
        Vec::new()
    }

    /// A peer's underlay endpoints changed (empty: it went offline).
    fn peer_endpoints(&self, _io: &Self::Io, _update: &PeerEndpoints) {}
}

impl DataPlane for LoopbackHub {
    type Io = LoopbackIo;

    fn attach(
        &self,
        node: DeviceId,
        _keypair: &StaticKeypair,
    ) -> Result<LoopbackIo, PacketIoError> {
        Ok(Self::attach(self, node))
    }
}
