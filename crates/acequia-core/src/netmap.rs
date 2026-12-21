//! The per-node netmap: the peers a node may reach and the inbound rules it
//! enforces. The coordinator sends a full snapshot on first connect or resync
//! and [`NetmapDelta`]s afterwards; a node never receives peers it cannot reach.
//!
//! A netmap carries ahead of time only the devices the node may connect to
//! (up to the node's budget, see [`OutboundMode`]) and the inbound rules
//! naming whole groups or organizations. Devices that connect to the node
//! arrive with their connection ([`crate::control::Incoming`]), as session
//! state.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::SocketAddr;

use serde::{Deserialize, Serialize};

use crate::filter::{Source, Transport};
use crate::posture::PostureCheck;
use crate::{
    DeviceId, GroupId, InboundRule, NodeDns, OrgId, SignedDeviceRecord, TrustedOrgs, UserId,
    VerifyError, wire,
};

/// Monotonic netmap version, per node.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default, Serialize, Deserialize,
)]
pub struct NetmapVersion(pub u64);

/// A peer as one node sees it. `Debug` hides the endpoints.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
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

impl fmt::Debug for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peer")
            .field("record", &self.record)
            .field("owner", &self.owner)
            .field("groups", &self.groups)
            .field("endpoints", &self.endpoints.len())
            .finish()
    }
}

/// Whether a netmap carries the node's outbound peers.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
pub enum OutboundMode {
    /// Every device the node may connect to is in the netmap.
    #[default]
    Ahead,
    /// The node may connect to more devices than its budget: the netmap
    /// carries none of them and the node looks each one up when it needs
    /// it ([`crate::control::Lookup`]). All or nothing, so what a node
    /// holds never depends on its history.
    Lazy,
}

/// One node's view of the network.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Netmap {
    /// The node this netmap is for.
    pub node: DeviceId,
    /// Version, bumped on every change.
    pub version: NetmapVersion,
    /// Peers the node may connect to. Encoded as a list: each key is its
    /// record's id.
    #[serde(with = "peer_list")]
    pub peers: BTreeMap<DeviceId, Peer>,
    /// Inbound rules naming groups or organizations; whatever no rule (or
    /// rule served with an incoming connection) admits is dropped.
    pub rules: BTreeSet<InboundRule>,
    /// DNS settings for the node's stub resolver.
    pub dns: NodeDns,
    /// Whether `peers` holds every outbound peer or none of them.
    pub outbound: OutboundMode,
    /// Exit nodes, forwarding and posture.
    pub access: NodeAccess,
    /// Names of the owners and groups the peers name.
    pub names: DirectoryNames,
}

/// Display names of the users and groups a netmap's peers name (owners and
/// groups of its peers, and the node's own owner, nothing else), so a node
/// can say whose a peer is without reading the directory. Unsigned, like
/// owners and groups.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct DirectoryNames {
    /// The name of the account the node belongs to.
    pub account: Option<String>,
    /// Owners by id.
    pub users: BTreeMap<UserId, String>,
    /// Groups by id.
    pub groups: BTreeMap<GroupId, String>,
}

impl DirectoryNames {
    /// The name of `user`, when a peer's owner.
    #[must_use]
    pub fn user(&self, user: UserId) -> Option<&str> {
        self.users.get(&user).map(String::as_str)
    }

    /// The name of `group`, when a peer is in it.
    #[must_use]
    pub fn group(&self, group: GroupId) -> Option<&str> {
        self.groups.get(&group).map(String::as_str)
    }
}

/// What a node may do besides connecting to its peers, and how the
/// coordinator sees it.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct NodeAccess {
    /// Approved exit nodes the node may send its internet traffic through.
    /// Each one is also in the netmap's peers.
    pub exits: BTreeSet<DeviceId>,
    /// When the node is an approved exit node: the devices whose internet
    /// traffic it forwards.
    pub exit_users: BTreeSet<DeviceId>,
    /// The posture checks the coordinator holds the node to satisfy now
    /// (empty when its last report is missing or stale), so the app can
    /// explain a block without asking.
    pub own_posture: Vec<PostureCheck>,
    /// The organization keeps this node's connection on
    /// ([`crate::control::admin::ConnectionLock`]): its client refuses to
    /// turn it off to anyone but the machine's administrators.
    pub locked: bool,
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
    /// New outbound mode, when it changed.
    pub outbound: Option<OutboundMode>,
    /// New exit nodes, forwarding and posture, when they changed.
    pub access: Option<NodeAccess>,
    /// New owner and group names, when they changed.
    pub names: Option<DirectoryNames>,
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
                allowed: BTreeSet::new(),
            },
            outbound: OutboundMode::Ahead,
            access: NodeAccess {
                exits: BTreeSet::new(),
                exit_users: BTreeSet::new(),
                own_posture: Vec::new(),
                locked: false,
            },
            names: DirectoryNames {
                account: None,
                users: BTreeMap::new(),
                groups: BTreeMap::new(),
            },
        }
    }

    /// Checks a snapshot received from the coordinator: every record is
    /// signed by a pinned organization, keyed by its own id, and the node is
    /// not its own peer. Signatures are checked in batches.
    ///
    /// # Errors
    ///
    /// The first [`ApplyError`] found.
    pub fn verify(&self, trusted: &TrustedOrgs) -> Result<(), ApplyError> {
        self.verify_reusing(trusted, None)
    }

    /// [`Netmap::verify`], skipping the signature of every record identical
    /// to the one `known` (a netmap verified earlier, e.g. the one a resync
    /// replaces) holds for the same device: equal bytes need no second
    /// check.
    ///
    /// # Errors
    ///
    /// The first [`ApplyError`] found.
    pub fn verify_reusing(
        &self,
        trusted: &TrustedOrgs,
        known: Option<&Self>,
    ) -> Result<(), ApplyError> {
        for (&key, peer) in &self.peers {
            let record = peer.record.id();
            if key != record {
                return Err(ApplyError::KeyMismatch { key, record });
            }
            if record == self.node {
                return Err(ApplyError::SelfPeer { node: self.node });
            }
        }
        let fresh = self.peers.iter().filter(|(id, peer)| {
            known
                .and_then(|known| known.peers.get(id))
                .is_none_or(|old| old.record != peer.record)
        });
        trusted.verify_all(fresh.map(|(_, peer)| &peer.record))?;
        Ok(())
    }

    /// Applies `delta`, verifying every upserted record that differs from
    /// the one held for its device. On error the netmap is left unchanged.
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
        if delta
            .upserts
            .iter()
            .any(|peer| peer.record.id() == self.node)
        {
            return Err(ApplyError::SelfPeer { node: self.node });
        }
        // A regrouped peer keeps its record: only changed records are
        // checked again.
        let changed = delta.upserts.iter().filter(|peer| {
            self.peers
                .get(&peer.record.id())
                .is_none_or(|old| old.record != peer.record)
        });
        trusted.verify_all(changed.map(|peer| &peer.record))?;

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
        if let Some(outbound) = delta.outbound {
            self.outbound = outbound;
        }
        if let Some(access) = delta.access {
            self.access = access;
        }
        if let Some(names) = delta.names {
            self.names = names;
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
        let outbound = (self.outbound != next.outbound).then_some(next.outbound);
        let access = (self.access != next.access).then(|| next.access.clone());
        let names = (self.names != next.names).then(|| next.names.clone());
        NetmapDelta {
            base: self.version,
            version: next.version,
            upserts,
            removed,
            rules,
            dns,
            outbound,
            access,
            names,
        }
    }

    /// The netmap's bytes, with the ids of `home` relative to it (how the
    /// coordinator stores what it sent).
    ///
    /// # Errors
    ///
    /// Fails only if serialization fails.
    pub fn encode(&self, home: Option<OrgId>) -> Result<Vec<u8>, postcard::Error> {
        wire::scoped(home, || postcard::to_stdvec(self))
    }

    /// Reads a netmap [`Netmap::encode`] wrote with the same `home`.
    ///
    /// # Errors
    ///
    /// When the bytes are not exactly one netmap.
    pub fn decode(bytes: &[u8], home: Option<OrgId>) -> Result<Self, postcard::Error> {
        wire::scoped(home, || postcard::from_bytes(bytes))
    }

    /// BLAKE3 of everything but the version, so two netmaps of a node have
    /// the same digest exactly when [`Netmap::same_content`] holds. Hashes
    /// the encoding as it is produced, without buffering it.
    ///
    /// # Panics
    ///
    /// Never: netmap types serialize infallibly into a hasher.
    #[must_use]
    pub fn content_digest(&self) -> [u8; 32] {
        let content = (
            &self.node,
            PeerValues(&self.peers),
            &self.rules,
            &self.dns,
            &self.outbound,
            &self.access,
            &self.names,
        );
        wire::scoped(Some(self.node.org()), || {
            postcard::serialize_with_flavor(&content, Digest(blake3::Hasher::new()))
        })
        .expect("invariant: netmap types serialize infallibly and the hasher never fails")
    }

    /// Whether two netmaps of a node differ in anything but their version.
    #[must_use]
    pub fn same_content(&self, other: &Self) -> bool {
        self.node == other.node
            && self.peers == other.peers
            && self.rules == other.rules
            && self.dns == other.dns
            && self.outbound == other.outbound
            && self.access == other.access
            && self.names == other.names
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
}

/// The peer map as [`Netmap`] encodes it.
struct PeerValues<'a>(&'a BTreeMap<DeviceId, Peer>);

impl Serialize for PeerValues<'_> {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.0.values())
    }
}

/// postcard output feeding a hasher.
struct Digest(blake3::Hasher);

impl postcard::ser_flavors::Flavor for Digest {
    type Output = [u8; 32];

    fn try_push(&mut self, data: u8) -> postcard::Result<()> {
        self.0.update(&[data]);
        Ok(())
    }

    fn try_extend(&mut self, data: &[u8]) -> postcard::Result<()> {
        self.0.update(data);
        Ok(())
    }

    fn finalize(self) -> postcard::Result<Self::Output> {
        Ok(*self.0.finalize().as_bytes())
    }
}

impl NetmapDelta {
    /// Which peers the delta adds, changes or removes: what incremental
    /// consumers (alias table, DNS records) need.
    #[must_use]
    pub fn peer_changes(&self) -> PeerChanges {
        PeerChanges {
            upserted: self.upserts.iter().map(|peer| peer.record.id()).collect(),
            removed: self.removed.clone(),
        }
    }
}

/// The peers one netmap update added or changed and those it removed.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct PeerChanges {
    /// Peers added or whose entry changed.
    pub upserted: Vec<DeviceId>,
    /// Peers removed.
    pub removed: Vec<DeviceId>,
}

impl PeerChanges {
    /// Every device the update touched.
    pub fn touched(&self) -> impl Iterator<Item = DeviceId> + '_ {
        self.upserted.iter().chain(&self.removed).copied()
    }
}

/// Serde for the peer map as a list of peers: the key repeats the record's
/// id, so it is not sent.
mod peer_list {
    use std::collections::BTreeMap;
    use std::fmt;

    use serde::de::{Error, SeqAccess, Visitor};
    use serde::{Deserializer, Serializer};

    use super::Peer;
    use crate::DeviceId;

    pub(super) fn serialize<S: Serializer>(
        peers: &BTreeMap<DeviceId, Peer>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(peers.values())
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<BTreeMap<DeviceId, Peer>, D::Error> {
        deserializer.deserialize_seq(PeersVisitor)
    }

    struct PeersVisitor;

    impl<'de> Visitor<'de> for PeersVisitor {
        type Value = BTreeMap<DeviceId, Peer>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a list of peers")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut peers = BTreeMap::new();
            while let Some(peer) = seq.next_element::<Peer>()? {
                let id = peer.record.id();
                if peers.insert(id, peer).is_some() {
                    return Err(A::Error::custom(format_args!("peer {id} listed twice")));
                }
            }
            Ok(peers)
        }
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
    fn names_travel_in_deltas_and_count_as_content() {
        let fx = Fixture::new();
        let node = fx.device(0);
        let org = fx.key.public_key().org_id();
        let owner = UserId::new(org, LocalId::from([7; 16]));
        let group = GroupId::new(org, LocalId::from([8; 16]));
        let mut current = Netmap::empty(node);
        let mut peer = fx.peer(1);
        peer.owner = Some(owner);
        peer.groups.insert(group);
        current.peers.insert(fx.device(1), peer);

        let mut next = current.clone();
        next.version = NetmapVersion(1);
        next.names.users.insert(owner, "ana".to_owned());
        next.names.groups.insert(group, "devs".to_owned());
        next.names.account = Some("bea".to_owned());
        assert!(!current.same_content(&next));
        assert_ne!(current.content_digest(), next.content_digest());

        let delta = current.diff(&next);
        assert_eq!(delta.upserts.len(), 0);
        assert_eq!(delta.names.as_ref(), Some(&next.names));
        current.apply(delta, &fx.trusted).unwrap();
        assert_eq!(current, next);
        assert_eq!(current.names.user(owner), Some("ana"));
        assert_eq!(current.names.group(group), Some("devs"));
        let bytes = current.encode(Some(org)).unwrap();
        assert_eq!(Netmap::decode(&bytes, Some(org)).unwrap(), current);
    }

    /// A peer of organization `org` (0: the node's, 1: a foreign one).
    fn mixed_peer(keys: &[OrgSigningKey; 2], org: usize, n: u8, groups: &[(usize, u8)]) -> Peer {
        let key = &keys[org];
        let org_id = key.public_key().org_id();
        let record = DeviceRecord {
            id: DeviceId::new(org_id, LocalId::from([n; 16])),
            name: DeviceName::try_from(format!("dev{n}")).unwrap(),
            public_key: DevicePublicKey::from([n; 32]),
        };
        Peer {
            record: record.sign(key).unwrap(),
            owner: (org == 0).then(|| UserId::new(org_id, LocalId::from([n / 3; 16]))),
            groups: groups
                .iter()
                .map(|&(g_org, g)| {
                    GroupId::new(keys[g_org].public_key().org_id(), LocalId::from([g; 16]))
                })
                .collect(),
            endpoints: Vec::new(),
        }
    }

    proptest::proptest! {
        /// Organization-relative encoding round-trips any mix of home and
        /// foreign ids, never grows a netmap, and a home tag never decodes
        /// without the scope.
        #[test]
        fn relative_encoding_round_trips(
            peers in proptest::collection::btree_map(
                1u8..60,
                (0usize..2, proptest::collection::vec((0usize..2, 0u8..20), 0..6)),
                0..20,
            ),
            rule_orgs in proptest::collection::vec((0usize..2, 0u8..20), 0..6),
        ) {
            let keys = [OrgSigningKey::from_secret(&[1; 32]), OrgSigningKey::from_secret(&[2; 32])];
            let home = keys[0].public_key().org_id();
            let mut netmap = Netmap::empty(DeviceId::new(home, LocalId::from([0; 16])));
            for (n, (org, groups)) in &peers {
                let peer = mixed_peer(&keys, *org, *n, groups);
                netmap.peers.insert(peer.record.id(), peer);
            }
            for (org, g) in rule_orgs {
                let org_id = keys[org].public_key().org_id();
                netmap.rules.insert(InboundRule {
                    from: Subject::Group(GroupId::new(org_id, LocalId::from([g; 16]))),
                    protocol: Protocol::Tcp,
                    ports: PortRange::single(22),
                });
                netmap.rules.insert(InboundRule {
                    from: Subject::Org(org_id),
                    protocol: Protocol::Icmp,
                    ports: PortRange::ALL,
                });
            }
            let full = netmap.encode(None).unwrap();
            let relative = netmap.encode(Some(home)).unwrap();
            proptest::prop_assert!(relative.len() <= full.len());
            proptest::prop_assert_eq!(&Netmap::decode(&full, None).unwrap(), &netmap);
            proptest::prop_assert_eq!(&Netmap::decode(&full, Some(home)).unwrap(), &netmap);
            proptest::prop_assert_eq!(&Netmap::decode(&relative, Some(home)).unwrap(), &netmap);
            // The node's own id is always relative: no scope, no decode.
            proptest::prop_assert!(Netmap::decode(&relative, None).is_err());
            let foreign = keys[1].public_key().org_id();
            if let Ok(wrong) = Netmap::decode(&relative, Some(foreign)) {
                proptest::prop_assert_ne!(wrong, netmap.clone());
            }

            // The content digest ignores the version and nothing else.
            let mut later = netmap.clone();
            later.version = NetmapVersion(9);
            proptest::prop_assert_eq!(later.content_digest(), netmap.content_digest());
            later.outbound = OutboundMode::Lazy;
            proptest::prop_assert_ne!(later.content_digest(), netmap.content_digest());
        }
    }

    #[test]
    fn verification_skips_only_identical_records() {
        let fx = Fixture::new();
        let mut held = Netmap::empty(fx.device(0));
        for n in 1..=3 {
            held.peers.insert(fx.device(n), fx.peer(n));
        }
        held.verify(&fx.trusted).unwrap();

        // Same id, tampered name: refused even next to records identical
        // to verified ones.
        let mut tampered = fx.peer(2);
        tampered.record = {
            let mut bytes = postcard::to_stdvec(&fx.peer(2).record).unwrap();
            let at = bytes.windows(4).position(|w| w == b"dev2").unwrap();
            bytes[at] = b'x';
            postcard::from_bytes(&bytes).unwrap()
        };
        let mut next = held.clone();
        next.peers.insert(fx.device(2), tampered.clone());
        assert!(next.verify_reusing(&fx.trusted, Some(&held)).is_err());
        assert!(next.verify(&fx.trusted).is_err());

        let mut delta_target = held.clone();
        let delta = NetmapDelta {
            base: NetmapVersion(0),
            version: NetmapVersion(1),
            upserts: vec![tampered],
            removed: Vec::new(),
            rules: None,
            dns: None,
            outbound: None,
            access: None,
            names: None,
        };
        assert!(delta_target.apply(delta, &fx.trusted).is_err());
        assert_eq!(delta_target, held);

        // Regrouping keeps the record: applies without a new signature.
        let mut regrouped = fx.peer(3);
        regrouped.groups.insert(GroupId::new(
            fx.key.public_key().org_id(),
            LocalId::from([7; 16]),
        ));
        let delta = NetmapDelta {
            base: NetmapVersion(0),
            version: NetmapVersion(1),
            upserts: vec![regrouped.clone()],
            removed: Vec::new(),
            rules: None,
            dns: None,
            outbound: None,
            access: None,
            names: None,
        };
        held.apply(delta, &fx.trusted).unwrap();
        assert_eq!(held.peers[&fx.device(3)], regrouped);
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
            outbound: None,
            access: None,
            names: None,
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
            outbound: None,
            access: None,
            names: None,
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
