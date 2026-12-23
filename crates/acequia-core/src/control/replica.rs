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
//!
//! A replica that runs a relay also says which keys use it
//! ([`ReplicaMessage::RelayClients`]), and hands the other what its relay's
//! clients send to clients of the other's relay. Those frames, introductions
//! and refusals travel as unreliable datagrams on the same link, and only to
//! a replica that announced the key they are for, so one that does not know
//! these messages never gets any.

use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use super::{PeerEndpoints, ServerMessage};
use crate::{DeviceId, DevicePublicKey};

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

/// A key that may use the sender's relay, and whose it is. A device that
/// replaced its key has two for a while.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RelayClient {
    /// The device.
    pub device: DeviceId,
    /// Its data-plane key.
    pub key: DevicePublicKey,
}

/// A frame a client of the sender's relay sent to a client of the
/// receiver's: opaque, end-to-end encrypted. `Debug` hides it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayedFrame {
    /// Key of the client that sent it.
    pub from: DevicePublicKey,
    /// Key of the client it is for.
    pub to: DevicePublicKey,
    /// Whether the sending device's session watches the other (a netmap
    /// peer or an on-demand pair). When it does not, the receiver relays
    /// the frame only if the target's session watches the sending device.
    pub watched: bool,
    /// The frame.
    pub inner: Vec<u8>,
}

impl fmt::Debug for RelayedFrame {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayedFrame")
            .field("from", &self.from)
            .field("to", &self.to)
            .field("watched", &self.watched)
            .field("inner", &self.inner.len())
            .finish()
    }
}

/// A client of the sender's relay asks to be introduced to a client of the
/// receiver's, for hole punching. `Debug` hides the address.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayIntroduction {
    /// Key of the client that asks.
    pub from: DevicePublicKey,
    /// Key of the client it asks for.
    pub to: DevicePublicKey,
    /// As in [`RelayedFrame::watched`].
    pub watched: bool,
    /// Where the sender's relay sees the client that asks.
    pub observed: SocketAddr,
}

impl fmt::Debug for RelayIntroduction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayIntroduction")
            .field("from", &self.from)
            .field("to", &self.to)
            .field("watched", &self.watched)
            .finish_non_exhaustive()
    }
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
    /// Keys that use the sender's relay now, and keys that no longer do.
    RelayClients {
        /// Keys now allowed on the sender's relay.
        attached: Vec<RelayClient>,
        /// Keys the sender's relay stopped serving.
        detached: Vec<DevicePublicKey>,
    },
    /// Sent unreliably: a frame between clients of the two relays.
    Relayed(RelayedFrame),
    /// Sent unreliably: an introduction between clients of the two relays.
    RelayIntroduce(RelayIntroduction),
    /// Sent unreliably: what `from`, a client of the receiver's relay, sent
    /// to `to` was not delivered (not connected, or not related to it).
    RelayUnreachable {
        /// Key of the client that sent it.
        from: DevicePublicKey,
        /// Key of the client it was for.
        to: DevicePublicKey,
    },
    /// What callers spent on the sender of the limits all replicas share,
    /// since its last message.
    Spent(Vec<Spending>),
}

/// What one caller spent of a limit on one replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Spending {
    /// Which limit ([`SpendingLimit::code`]); one the receiver does not
    /// know is ignored.
    pub limit: u8,
    /// A digest of who spent it, the same on every replica.
    pub caller: [u8; 32],
    /// How much.
    pub count: u32,
}

/// A limit the replicas count together.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SpendingLimit {
    /// Requests of an API token.
    ApiToken,
    /// Failed authentications of an API client.
    ApiFailures,
    /// Failed invite redemptions of a source.
    Redemptions,
    /// Registrations of a source without an invite.
    Enrollments,
    /// Provider logins started by a source.
    Logins,
    /// Requests of the organization's directory.
    Directory,
    /// Failed authentications of a directory client.
    DirectoryFailures,
}

impl SpendingLimit {
    /// Every limit.
    pub const ALL: [Self; 7] = [
        Self::ApiToken,
        Self::ApiFailures,
        Self::Redemptions,
        Self::Enrollments,
        Self::Logins,
        Self::Directory,
        Self::DirectoryFailures,
    ];

    /// The limit on the wire.
    #[must_use]
    pub const fn code(self) -> u8 {
        match self {
            Self::ApiToken => 0,
            Self::ApiFailures => 1,
            Self::Redemptions => 2,
            Self::Enrollments => 3,
            Self::Logins => 4,
            Self::Directory => 5,
            Self::DirectoryFailures => 6,
        }
    }

    /// The limit with `code`; `None` when this version does not know it.
    #[must_use]
    pub fn from_code(code: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|limit| limit.code() == code)
    }
}
