//! Peers on demand: pairs the coordinator mediates one at a time instead of
//! sending ahead in the netmap.
//!
//! - A node connects to a peer with [`Connect`]; the coordinator checks the
//!   pair against the policy and hands the target an [`Incoming`] with the
//!   initiator's entry and the rules that admit it, then answers
//!   [`ConnectResult`].
//! - A node whose netmap is lazy ([`crate::OutboundMode::Lazy`]) resolves a
//!   peer it does not hold with [`Lookup`]; only devices the node may
//!   connect to are ever answered.
//! - Pairs made this way are session state on both ends: the coordinator
//!   keeps them in memory only, pushes [`OnDemand`] when a directory change
//!   alters or ends one, and the node drops idle ones with [`Forget`] and
//!   re-declares the rest in [`super::Authenticate`] after reconnecting.
//!
//! `Debug` of every message carrying endpoints shows only their count.

use std::collections::BTreeSet;
use std::fmt;
use std::net::{Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::{DeviceId, DeviceName, InboundRule, Peer};

/// Correlates a request with its answer; chosen by the node, unique among
/// its requests in flight.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct RequestId(pub u32);

/// Asks the coordinator to introduce the node to `peer`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connect {
    /// Correlation id of the answer.
    pub id: RequestId,
    /// The device to connect to.
    pub peer: DeviceId,
    /// The node's underlay endpoints, handed to the peer to punch towards.
    pub endpoints: Vec<SocketAddr>,
}

impl fmt::Debug for Connect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Connect")
            .field("id", &self.id)
            .field("peer", &self.peer)
            .field("endpoints", &self.endpoints.len())
            .finish()
    }
}

/// What became of a [`Connect`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum ConnectOutcome {
    /// The peer's session has the [`Incoming`].
    Delivered,
    /// The node may connect, but the peer has no session.
    Offline,
    /// The policy does not let the node connect to that device, or there
    /// is no such device: the two are never told apart.
    Denied,
    /// Too many requests or on-demand pairs; retry later.
    Limited,
}

/// Answers [`Connect`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectResult {
    /// The request.
    pub id: RequestId,
    /// What happened.
    pub outcome: ConnectOutcome,
    /// The peer's current endpoints when delivered and known; more follow
    /// as [`super::ServerMessage::PeerEndpoints`].
    pub endpoints: Vec<SocketAddr>,
}

impl fmt::Debug for ConnectResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConnectResult")
            .field("id", &self.id)
            .field("outcome", &self.outcome)
            .field("endpoints", &self.endpoints.len())
            .finish()
    }
}

/// How a [`Lookup`] names the device.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub enum LookupKey {
    /// Its host name in the node's organization.
    Name(DeviceName),
    /// Its overlay IPv6 address.
    Address(Ipv6Addr),
    /// Its id.
    Device(DeviceId),
}

/// Resolves a device the node may connect to but does not hold.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Lookup {
    /// Correlation id of the answer.
    pub id: RequestId,
    /// What the node knows of the device.
    pub by: LookupKey,
}

/// What a [`Lookup`] found.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum LookupAnswer {
    /// A device the node may connect to; it is now an on-demand peer of
    /// the node. Its endpoints are empty: they come with [`Connect`].
    Found(Box<Peer>),
    /// No device the node may connect to matches: missing and denied
    /// devices are never told apart.
    NotFound,
    /// Too many requests or on-demand pairs; retry later.
    Limited,
}

/// Answers [`Lookup`].
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct LookupResult {
    /// The request.
    pub id: RequestId,
    /// What was found.
    pub answer: LookupAnswer,
}

/// Ends on-demand pairs the node no longer uses.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Forget {
    /// The peers.
    pub peers: Vec<DeviceId>,
}

/// A device is connecting to the node. The node admits its key with
/// `rules` (plus the netmap's group rules) and punches towards
/// `peer.endpoints`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Incoming {
    /// The connecting device's entry, with its endpoints.
    pub peer: Peer,
    /// The rules on the node that admit it, each naming it.
    pub rules: BTreeSet<InboundRule>,
}

/// An on-demand pair as it stands now.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct OnDemandPeer {
    /// The peer's current entry (no endpoints).
    pub peer: Peer,
    /// The node may connect to the peer (it looked it up or connected).
    pub outbound: bool,
    /// The peer connected to the node: the rules that admit it. `None`
    /// when the pair is outbound only.
    pub inbound: Option<BTreeSet<InboundRule>>,
}

/// Changes to the node's on-demand pairs after a directory change; a
/// removed pair is torn down at once, like a peer a netmap delta removes.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct OnDemand {
    /// Pairs whose entry, direction or rules changed.
    pub upserts: Vec<OnDemandPeer>,
    /// Pairs the policy no longer allows, or whose device is gone.
    pub removed: Vec<DeviceId>,
}

impl OnDemand {
    /// Whether nothing changed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.upserts.is_empty() && self.removed.is_empty()
    }
}

/// An on-demand pair the node holds, re-declared in
/// [`super::Authenticate`] after reconnecting.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct HeldPair {
    /// The peer.
    pub peer: DeviceId,
    /// The node may connect to it.
    pub outbound: bool,
    /// It connected to the node.
    pub inbound: bool,
}
