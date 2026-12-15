//! Messages between the replicas of one organization's coordinator, over
//! the zudp link they hold with each other (authenticated by the shared
//! coordinator key). Nodes never see them.
//!
//! Each side opens a link with [`ReplicaMessage::Hello`] listing the
//! devices whose sessions it holds, then keeps the other informed of
//! sessions attached and detached, says which of the other's devices its
//! sessions watch ([`ReplicaMessage::Watch`]: peers of their netmaps and
//! on-demand pairs), forwards the endpoints of its devices to the replicas
//! watching them, and hands over messages for devices whose session the
//! other holds.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::{PeerEndpoints, ServerMessage};
use crate::DeviceId;

/// Identifies one running replica; drawn at random when it starts.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ReplicaId(pub [u8; 16]);

impl ReplicaId {
    /// A fresh id.
    ///
    /// # Errors
    ///
    /// Fails when the operating system cannot provide randomness.
    pub fn random() -> Result<Self, getrandom::Error> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes)?;
        Ok(Self(bytes))
    }
}

impl fmt::Display for ReplicaId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl fmt::Debug for ReplicaId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReplicaId({self})")
    }
}

/// A session a replica holds, and when it attached there.
///
/// When two replicas both claim a device (a node moved while the links
/// were catching up), the later attachment is the live session and the
/// earlier one is stale.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct SessionClaim {
    /// The device.
    pub device: DeviceId,
    /// When its session attached on the sender, in milliseconds since the
    /// Unix epoch of the sender's clock.
    pub since: u64,
}

/// One message on a replica link. `Debug` hides endpoints.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum ReplicaMessage {
    /// Opens the link: the sender and every device whose session it holds.
    Hello {
        /// The sender.
        replica: ReplicaId,
        /// Sessions on the sender.
        sessions: Vec<SessionClaim>,
    },
    /// Sessions the sender gained or lost since its last message.
    Sessions {
        /// Sessions now on the sender.
        attached: Vec<SessionClaim>,
        /// Devices whose session on the sender ended.
        detached: Vec<DeviceId>,
    },
    /// Current endpoints of a device whose session the sender holds, for
    /// the sessions of its peers on the receiver. Memory only.
    Endpoints(PeerEndpoints),
    /// A message for the session of `device`, which the receiver holds.
    Deliver {
        /// The device.
        device: DeviceId,
        /// What its session sends it.
        message: Box<ServerMessage>,
    },
    /// Sessions on the sender now watch these devices, whose sessions the
    /// receiver holds: send their endpoints, now and when they change.
    Watch {
        /// The devices.
        devices: Vec<DeviceId>,
    },
    /// No session on the sender watches these devices any more.
    Unwatch {
        /// The devices.
        devices: Vec<DeviceId>,
    },
}
