//! The per-node netmap: the peers a node may reach and the inbound rules it
//! enforces. The coordinator sends a full snapshot on first connect or resync
//! and [`NetmapDelta`]s afterwards; a node never receives peers it cannot reach.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::filter::{Source, Transport};
use crate::{
    DeviceId, GroupId, InboundRule, NodeDns, SignedDeviceRecord, TrustedOrgs, UserId, VerifyError,
};

/// Monotonic netmap version, per node.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default, Serialize, Deserialize,
)]
pub struct NetmapVersion(pub u64);

/// A peer as one node sees it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Peer {
    /// Signed identity of the device.
    pub record: SignedDeviceRecord,
    /// Owning user. `None` for devices of other organizations, whose users
    /// are never disclosed.
    pub owner: Option<UserId>,
    /// Groups the device belongs to, directly or through its owner.
    pub groups: BTreeSet<GroupId>,
    /// Current underlay endpoints for hole punching. Session state: never
    /// persisted or logged.
    pub endpoints: Vec<SocketAddr>,
}

/// One node's view of the network.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Netmap {
    /// The node this netmap is for.
    pub node: DeviceId,
    /// Version, bumped on every change.
    pub version: NetmapVersion,
    /// Reachable peers.
    pub peers: BTreeMap<DeviceId, Peer>,
    /// Inbound rules; whatever no rule admits is dropped.
    pub rules: BTreeSet<InboundRule>,
    /// DNS settings for the node's stub resolver.
    pub dns: NodeDns,
}

/// Changes between two netmap versions of the same node.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NetmapDelta {
    /// Version the delta applies to.
    pub base: NetmapVersion,
    /// Version after applying it.
    pub version: NetmapVersion,
    /// Added or changed peers.
    pub upserts: Vec<Peer>,
    /// Peers no longer reachable.
    pub removed: Vec<DeviceId>,
    /// New rule set, when it changed.
    pub rules: Option<BTreeSet<InboundRule>>,
    /// New DNS settings, when they changed.
    pub dns: Option<NodeDns>,
}

/// Why a netmap or delta was rejected. Any error means the node must ask the
/// coordinator for a fresh snapshot.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ApplyError {
    /// The delta does not start at the node's current version.
    #[error("delta applies to version {base:?}, netmap is at {current:?}")]
    VersionMismatch {
        /// Version the delta expects.
        base: NetmapVersion,
        /// Version the node has.
        current: NetmapVersion,
    },
    /// The delta does not move the version forward.
    #[error("delta version {version:?} does not advance base {base:?}")]
    NotNewer {
        /// Version the delta expects.
        base: NetmapVersion,
        /// Version the delta claims to produce.
        version: NetmapVersion,
    },
    /// A peer entry names the node itself.
    #[error("netmap lists the node {node} as its own peer")]
    SelfPeer {
        /// The node.
        node: DeviceId,
    },
    /// A peer is keyed under a different id than its record.
    #[error("peer keyed as {key} carries the record of {record}")]
    KeyMismatch {
        /// Map key.
        key: DeviceId,
        /// Id in the signed record.
        record: DeviceId,
    },
    /// A peer record failed verification.
    #[error(transparent)]
    Verify(#[from] VerifyError),
}

impl Netmap {
    /// Empty netmap for `node`, before the first snapshot.
    #[must_use]
    pub const fn empty(node: DeviceId) -> Self {
        Self {
            node,
            version: NetmapVersion(0),
            peers: BTreeMap::new(),
            rules: BTreeSet::new(),
            dns: NodeDns {
                blocklists: BTreeSet::new(),
                upstream: Vec::new(),
            },
        }
    }

    /// Checks a snapshot received from the coordinator: every record is
    /// signed by a pinned organization, keyed by its own id, and the node is
    /// not its own peer.
    ///
    /// # Errors
    ///
    /// The first [`ApplyError`] found.
    pub fn verify(&self, trusted: &TrustedOrgs) -> Result<(), ApplyError> {
        self.peers.iter().try_for_each(|(&key, peer)| {
            let record = peer.record.id();
            if key != record {
                return Err(ApplyError::KeyMismatch { key, record });
            }
            self.check_peer(peer, trusted)
        })
    }

    /// Applies `delta`, verifying every upserted record first. On error the
    /// netmap is left unchanged.
    ///
    /// # Errors
    ///
    /// [`ApplyError`] when the delta does not follow the current version or
    /// carries an invalid peer.
    pub fn apply(&mut self, delta: NetmapDelta, trusted: &TrustedOrgs) -> Result<(), ApplyError> {
        if delta.base != self.version {
            return Err(ApplyError::VersionMismatch {
                base: delta.base,
                current: self.version,
            });
        }
        if delta.version <= delta.base {
            return Err(ApplyError::NotNewer {
                base: delta.base,
                version: delta.version,
            });
        }
        delta
            .upserts
            .iter()
            .try_for_each(|peer| self.check_peer(peer, trusted))?;

        for id in &delta.removed {
            self.peers.remove(id);
        }
        self.peers.extend(
            delta
                .upserts
                .into_iter()
                .map(|peer| (peer.record.id(), peer)),
        );
        if let Some(rules) = delta.rules {
            self.rules = rules;
        }
        if let Some(dns) = delta.dns {
            self.dns = dns;
        }
        self.version = delta.version;
        Ok(())
    }

    /// Delta that turns `self` into `next` (coordinator side). `next` must be
    /// for the same node and have a newer version.
    #[must_use]
    pub fn diff(&self, next: &Self) -> NetmapDelta {
        let upserts = next
            .peers
            .iter()
            .filter(|(id, peer)| self.peers.get(id) != Some(peer))
            .map(|(_, peer)| peer.clone())
            .collect();
        let removed = self
            .peers
            .keys()
            .filter(|id| !next.peers.contains_key(id))
            .copied()
            .collect();
        let rules = (self.rules != next.rules).then(|| next.rules.clone());
        let dns = (self.dns != next.dns).then(|| next.dns.clone());
        NetmapDelta {
            base: self.version,
            version: next.version,
            upserts,
            removed,
            rules,
            dns,
        }
    }

    /// Whether an inbound packet from peer `from` may reach this node.
    /// Packets from devices outside the netmap are never admitted.
    #[must_use]
    pub fn admits(&self, from: DeviceId, transport: Transport) -> bool {
        let Some(peer) = self.peers.get(&from) else {
            return false;
        };
        let source = Source {
            device: from,
            owner: peer.owner,
            groups: &peer.groups,
        };
        self.rules.iter().any(|rule| rule.admits(source, transport))
    }

    fn check_peer(&self, peer: &Peer, trusted: &TrustedOrgs) -> Result<(), ApplyError> {
        let record = peer.record.verify(trusted)?;
        if record.id == self.node {
            return Err(ApplyError::SelfPeer { node: self.node });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        DeviceName, DevicePublicKey, DeviceRecord, LocalId, OrgSigningKey, PortRange, Protocol,
        Subject,
    };

    struct Fixture {
        key: OrgSigningKey,
        trusted: TrustedOrgs,
    }

    impl Fixture {
        fn new() -> Self {
            let key = OrgSigningKey::from_secret(&[1; 32]);
            let trusted = [key.public_key()].into_iter().collect();
            Self { key, trusted }
        }

        fn device(&self, n: u8) -> DeviceId {
            DeviceId::new(self.key.public_key().org_id(), LocalId::from([n; 16]))
        }

        fn peer(&self, n: u8) -> Peer {
            let record = DeviceRecord {
                id: self.device(n),
                name: DeviceName::try_from(format!("dev{n}")).unwrap(),
                public_key: DevicePublicKey::from([n; 32]),
            };
            Peer {
                record: record.sign(&self.key).unwrap(),
                owner: None,
                groups: BTreeSet::new(),
                endpoints: Vec::new(),
            }
        }
    }

    #[test]
    fn diff_then_apply_reaches_next() {
        let fx = Fixture::new();
        let node = fx.device(0);
        let mut current = Netmap::empty(node);
        current.peers.insert(fx.device(1), fx.peer(1));
        current.peers.insert(fx.device(2), fx.peer(2));

        let mut next = current.clone();
        next.version = NetmapVersion(1);
        next.peers.remove(&fx.device(1));
        next.peers.insert(fx.device(3), fx.peer(3));
        next.rules.insert(InboundRule {
            from: Subject::Device(fx.device(3)),
            protocol: Protocol::Any,
            ports: PortRange::ALL,
        });

        let delta = current.diff(&next);
        assert_eq!(delta.upserts.len(), 1);
        assert_eq!(delta.removed, vec![fx.device(1)]);
        current.apply(delta, &fx.trusted).unwrap();
        assert_eq!(current, next);
        assert!(current.admits(fx.device(3), Transport::Udp(53)));
        assert!(!current.admits(fx.device(2), Transport::Udp(53)));
    }

    #[test]
    fn stale_delta_is_rejected_without_changes() {
        let fx = Fixture::new();
        let mut netmap = Netmap::empty(fx.device(0));
        let delta = NetmapDelta {
            base: NetmapVersion(5),
            version: NetmapVersion(6),
            upserts: vec![fx.peer(1)],
            removed: Vec::new(),
            rules: None,
            dns: None,
        };
        assert!(matches!(
            netmap.apply(delta, &fx.trusted),
            Err(ApplyError::VersionMismatch { .. })
        ));
        assert!(netmap.peers.is_empty());
    }

    #[test]
    fn self_peer_and_unsigned_peers_are_rejected() {
        let fx = Fixture::new();
        let mut netmap = Netmap::empty(fx.device(0));
        let delta = |peer| NetmapDelta {
            base: NetmapVersion(0),
            version: NetmapVersion(1),
            upserts: vec![peer],
            removed: Vec::new(),
            rules: None,
            dns: None,
        };
        assert!(matches!(
            netmap.apply(delta(fx.peer(0)), &fx.trusted),
            Err(ApplyError::SelfPeer { .. })
        ));
        assert!(matches!(
            netmap.apply(delta(fx.peer(1)), &TrustedOrgs::default()),
            Err(ApplyError::Verify(VerifyError::UnknownOrg { .. }))
        ));
        assert_eq!(netmap.version, NetmapVersion(0));
    }
}
