//! The netmap engine: directory and policy in, per-node netmaps and deltas
//! out.
//!
//! A netmap's version is the directory revision it was computed at. The
//! revision is bumped inside every transaction that can change a netmap
//! (holding the organization row lock on Postgres), and netmaps are computed
//! in one snapshot transaction that reads the revision and the directory
//! together, so every replica computes the same netmap for the same version.
//! What each device was sent and acknowledged is stored, so any replica can
//! answer with a delta.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, PoisonError};

use acequia_core::control::ServerMessage;
use acequia_core::{
    BlocklistRef, DeviceId, DeviceRecord, GroupId, Netmap, NetmapDelta, NetmapVersion, NodeDns,
    OrgId, Peer, SignedDeviceRecord,
};
use acequia_policy::{Directory, NodeView, Policy};

use super::Coordinator;
use crate::error::Error;
use crate::model::{Clock, Device};
use crate::store::Tx;

/// What a node needs to catch up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NetmapUpdate {
    /// The full netmap: the node's version is unknown or absent.
    Snapshot(Box<Netmap>),
    /// Changes from the node's version.
    Delta(Box<NetmapDelta>),
    /// The node's netmap is current; nothing to send.
    Current(NetmapVersion),
}

impl NetmapUpdate {
    /// The message carrying the update, if there is one to send.
    #[must_use]
    pub fn into_message(self) -> Option<ServerMessage> {
        match self {
            Self::Snapshot(netmap) => Some(ServerMessage::Snapshot(netmap)),
            Self::Delta(delta) => Some(ServerMessage::Delta(delta)),
            Self::Current(_) => None,
        }
    }
}

/// What a policy grants over the current directory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyReport {
    /// Live devices evaluated.
    pub devices: usize,
    /// Devices with at least one peer.
    pub connected: usize,
    /// Peer entries over all netmaps (each link counts on both ends).
    pub peer_entries: usize,
    /// Inbound rules over all netmaps.
    pub rules: usize,
}

/// The directory, policy, signed records and blocklists at one revision.
pub(super) struct Snapshot {
    revision: u64,
    directory: Directory,
    policy: Option<Policy>,
    records: BTreeMap<DeviceId, SignedDeviceRecord>,
    blocklists: BTreeMap<GroupId, BTreeSet<BlocklistRef>>,
}

impl Snapshot {
    /// Reads everything netmaps depend on. Must run in a snapshot
    /// transaction; the revision is read first.
    pub(super) async fn load(
        tx: &mut Tx,
        org: OrgId,
        sign: impl Fn(DeviceRecord) -> SignedDeviceRecord,
    ) -> Result<Self, Error> {
        let revision = tx.revision(org).await?;
        let mut directory = Directory::default();
        for group in tx.groups(org).await? {
            directory.add_group(group.id, group.parents);
        }
        for user in tx.users(org).await? {
            directory.add_user(user.id, user.groups);
        }
        let mut records = BTreeMap::new();
        for device in tx.devices(org).await?.into_iter().filter(Device::is_live) {
            directory.add_device(device.id, Some(device.owner), device.groups.iter().copied());
            records.insert(
                device.id,
                sign(DeviceRecord {
                    id: device.id,
                    name: device.name,
                    public_key: device.public_key,
                }),
            );
        }
        let mut blocklists: BTreeMap<GroupId, BTreeSet<BlocklistRef>> = BTreeMap::new();
        for assignment in tx.group_blocklists(org).await? {
            if let Some(pinned) = assignment.pinned() {
                blocklists
                    .entry(assignment.group)
                    .or_default()
                    .insert(pinned);
            }
        }
        let policy = tx
            .policy(org)
            .await?
            .map(|revision| Policy::parse(&revision.source))
            .transpose()
            .map_err(Error::InvalidPolicy)?;
        Ok(Self {
            revision,
            directory,
            policy,
            records,
            blocklists,
        })
    }

    pub(super) fn with_policy(self, policy: Policy) -> Self {
        Self {
            policy: Some(policy),
            ..self
        }
    }

    fn version(&self) -> NetmapVersion {
        NetmapVersion(self.revision)
    }

    /// `node`'s netmap. Peers carry no endpoints: those are session state.
    fn netmap(&self, node: DeviceId, view: NodeView) -> Netmap {
        let peers = view
            .peers
            .into_iter()
            .filter_map(|peer| {
                let record = self.records.get(&peer)?.clone();
                Some((
                    peer,
                    Peer {
                        record,
                        owner: self.directory.owner(peer),
                        groups: self.directory.groups_of(peer),
                        endpoints: Vec::new(),
                    },
                ))
            })
            .collect();
        let blocklists = self
            .directory
            .groups_of(node)
            .iter()
            .filter_map(|group| self.blocklists.get(group))
            .flatten()
            .cloned()
            .collect();
        Netmap {
            node,
            version: self.version(),
            peers,
            rules: view.rules,
            dns: NodeDns {
                blocklists,
                upstream: Vec::new(),
            },
        }
    }

    fn netmap_of(&self, node: DeviceId) -> Result<Netmap, Error> {
        if !self.records.contains_key(&node) {
            return Err(Error::UnknownDevice(node.to_string()));
        }
        let view = match &self.policy {
            Some(policy) => policy
                .compile(&self.directory, node)
                .map_err(Error::Compile)?,
            None => NodeView::default(),
        };
        Ok(self.netmap(node, view))
    }

    fn netmaps(&self) -> Result<BTreeMap<DeviceId, Netmap>, Error> {
        let views = match &self.policy {
            Some(policy) => policy
                .compile_all(&self.directory)
                .map_err(Error::Compile)?,
            None => self
                .records
                .keys()
                .map(|&device| (device, NodeView::default()))
                .collect(),
        };
        Ok(views
            .into_iter()
            .map(|(node, view)| (node, self.netmap(node, view)))
            .collect())
    }

    pub(super) fn report(&self) -> Result<PolicyReport, Error> {
        let netmaps = self.netmaps()?;
        Ok(PolicyReport {
            devices: netmaps.len(),
            connected: netmaps.values().filter(|n| !n.peers.is_empty()).count(),
            peer_entries: netmaps.values().map(|n| n.peers.len()).sum(),
            rules: netmaps.values().map(|n| n.rules.len()).sum(),
        })
    }
}

/// Whether two netmaps of a node differ in anything but their version.
fn same_content(a: &Netmap, b: &Netmap) -> bool {
    a.node == b.node && a.peers == b.peers && a.rules == b.rules && a.dns == b.dns
}

impl<C: Clock> Coordinator<C> {
    /// `device`'s current netmap, without recording it as sent.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::DeviceRevoked`],
    /// [`Error::Compile`], [`Error::Store`].
    pub async fn netmap(&self, device: DeviceId) -> Result<Netmap, Error> {
        let mut tx = self.store.read().await?;
        self.load_live_device(&mut tx, device).await?;
        let snapshot = self.snapshot(&mut tx).await?;
        tx.commit().await?;
        snapshot.netmap_of(device)
    }

    /// Current netmaps of every live device.
    ///
    /// # Errors
    ///
    /// [`Error::Compile`], [`Error::Store`].
    pub async fn netmaps(&self) -> Result<BTreeMap<DeviceId, Netmap>, Error> {
        let mut tx = self.store.read().await?;
        let snapshot = self.snapshot(&mut tx).await?;
        tx.commit().await?;
        snapshot.netmaps()
    }

    /// What `device`, holding netmap version `have`, needs to be current.
    /// Answers with a delta when `have` is the version it last acknowledged
    /// (or was last sent), a snapshot otherwise, and records what was sent.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::DeviceRevoked`],
    /// [`Error::Compile`], [`Error::Store`].
    pub async fn sync(
        &self,
        device: DeviceId,
        have: Option<NetmapVersion>,
    ) -> Result<NetmapUpdate, Error> {
        let mut tx = self.store.snapshot_write().await?;
        self.load_live_device(&mut tx, device).await?;
        let snapshot = self.snapshot(&mut tx).await?;
        let current = snapshot.netmap_of(device)?;
        let mut state = tx.netmap_state(device).await?;
        let base = have.and_then(|version| {
            [state.acked.as_ref(), state.sent.as_ref()]
                .into_iter()
                .flatten()
                .find(|netmap| netmap.version == version)
                .cloned()
        });
        let update = if let Some(base) = base {
            // Holding the sent version proves it arrived.
            state.acked = Some(base.clone());
            if same_content(&base, &current) {
                NetmapUpdate::Current(base.version)
            } else {
                let delta = base.diff(&current);
                state.sent = Some(current);
                NetmapUpdate::Delta(Box::new(delta))
            }
        } else {
            state.sent = Some(current.clone());
            NetmapUpdate::Snapshot(Box::new(current))
        };
        tx.store_netmap_state(device, &state).await?;
        tx.commit().await?;
        let kind = match &update {
            NetmapUpdate::Snapshot(_) => "snapshot",
            NetmapUpdate::Delta(_) => "delta",
            NetmapUpdate::Current(_) => "current",
        };
        tracing::debug!(%device, ?have, kind, "netmap sync");
        Ok(update)
    }

    /// Records that `device` applied netmap `version`.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownNetmapVersion`] when that version was never sent,
    /// [`Error::UnknownDevice`], [`Error::Store`].
    pub async fn ack(&self, device: DeviceId, version: NetmapVersion) -> Result<(), Error> {
        let mut tx = self.store.snapshot_write().await?;
        self.load_device(&mut tx, device).await?;
        let mut state = tx.netmap_state(device).await?;
        let sent = state.sent.as_ref().filter(|sent| sent.version == version);
        let acked = state
            .acked
            .as_ref()
            .is_some_and(|acked| acked.version == version);
        match (sent, acked) {
            (Some(sent), _) => {
                state.acked = Some(sent.clone());
                tx.store_netmap_state(device, &state).await?;
            }
            (None, true) => {}
            (None, false) => return Err(Error::UnknownNetmapVersion { device, version }),
        }
        tx.commit().await?;
        Ok(())
    }

    /// The snapshot at the transaction's revision, from the cache when it is
    /// current.
    async fn snapshot(&self, tx: &mut Tx) -> Result<Arc<Snapshot>, Error> {
        let revision = tx.revision(self.org).await?;
        let cached = self
            .snapshot
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .filter(|snapshot| snapshot.revision == revision)
            .cloned();
        if let Some(snapshot) = cached {
            return Ok(snapshot);
        }
        let snapshot = Arc::new(Snapshot::load(tx, self.org, |record| self.sign(record)).await?);
        *self.snapshot.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::clone(&snapshot));
        Ok(snapshot)
    }
}
