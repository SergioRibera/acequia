//! The netmap engine: directory and policy in, per-node netmaps and deltas
//! out.
//!
//! A netmap's version is the directory revision it was computed at. The
//! revision is bumped inside every transaction that can change a netmap
//! (holding the organization row lock on Postgres), and that transaction
//! also writes what it changed to the change log. A netmap is a function of
//! the revision alone, so every replica computes the same netmap for the
//! same version. What each device was sent and acknowledged is stored, so
//! any replica can answer with a delta.
//!
//! Each replica keeps one [`Snapshot`] (directory, compiled policy, signed
//! records, pinned blocklists and the views computed so far) and moves it
//! forward by applying the change log since its revision: only changed
//! entities are re-read, the policy compiler is updated in place, and only
//! the views of nodes the changes may affect are dropped (and recomputed
//! when asked for). It reloads everything when the log since its revision
//! was pruned or names more changed entities than its limit
//! ([`DEFAULT_INCREMENTAL_LIMIT`] by default).
//!
//! Versions of unaffected nodes: a node is sent a new version only when its
//! netmap content changed. Syncing compares the current netmap with the one
//! the node holds (stored per device), not with the affected set, so a node
//! no change touched keeps its version and gets [`NetmapUpdate::Current`],
//! on every replica alike, whatever revision each replica's cache reached.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::future::Future;
use std::net::Ipv6Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};

use acequia_core::control::admin::ExitState;
use acequia_core::control::{HeldPair, LookupKey, NetmapPayload, OnDemandPeer};
use acequia_core::{
    BlocklistRef, DeviceId, DeviceName, DeviceRecord, DirectoryNames, GroupId, InboundRule, Netmap,
    NetmapDelta, NetmapVersion, NodeAccess, NodeDns, OrgId, OrgPrefix, OutboundMode, Peer,
    PostureCheck, SignedDeviceRecord, UserId,
};
use acequia_policy::{Change, Compiler, Directory, NodeView, Policy};

use super::Coordinator;
use super::dns_lists::ListWords;
use crate::error::Error;
use crate::model::{Clock, Device, GroupBlocklist, PolicyRevision};
use crate::store::{Changed, LockPolicy, Slot, Span, Tx};
use acequia_core::control::DnsLists;

/// Changed entities above which a replica reloads the whole directory
/// instead of applying the change log: past this, re-reading every row costs
/// about as much as reading the changed ones.
pub const DEFAULT_INCREMENTAL_LIMIT: usize = 10_000;

/// Cache updates remembered for [`Coordinator::affected_since`]; older
/// spans answer [`Affected::All`].
const HISTORY: usize = 1_024;

/// The nodes whose netmap may have changed over a span of revisions.
///
/// Only ever decides whether a node's netmap is worth looking at: what
/// the node is sent is still decided by comparing netmaps. A superset is
/// always correct, so anything uncertain is [`Affected::All`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Affected {
    /// Every node: the span is not fully known (a full reload, a span
    /// older than the remembered history, an error).
    All,
    /// Only these nodes.
    Devices(BTreeSet<DeviceId>),
}

impl Affected {
    /// Whether `device`'s netmap may have changed.
    #[must_use]
    pub fn contains(&self, device: DeviceId) -> bool {
        match self {
            Self::All => true,
            Self::Devices(devices) => devices.contains(&device),
        }
    }

    fn extend(&mut self, other: &Self) {
        match (&mut *self, other) {
            (Self::All, _) => {}
            (Self::Devices(_), Self::All) => *self = Self::All,
            (Self::Devices(devices), Self::Devices(more)) => devices.extend(more),
        }
    }
}

/// One move of the cache: from `after` (`None` for a full load) to
/// `through`, and the nodes it may have affected.
#[derive(Debug)]
struct Step {
    after: Option<u64>,
    through: u64,
    affected: Affected,
}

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
    /// What to send the node, if anything.
    #[must_use]
    pub fn into_payload(self) -> Option<NetmapPayload> {
        match self {
            Self::Snapshot(netmap) => Some(NetmapPayload::Snapshot(*netmap)),
            Self::Delta(delta) => Some(NetmapPayload::Delta(*delta)),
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

impl PolicyReport {
    fn of<'a>(views: impl IntoIterator<Item = &'a NodeView>) -> Self {
        views
            .into_iter()
            .fold(Self::default(), |report, view| Self {
                devices: report.devices + 1,
                connected: report.connected + usize::from(!view.peers.is_empty()),
                peer_entries: report.peer_entries + view.peers.len(),
                rules: report.rules + view.rules.len(),
            })
    }
}

/// How a replica's netmap cache has been kept current.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetmapCacheStats {
    /// Revision the cache holds; `None` before the first netmap.
    pub revision: Option<u64>,
    /// Times the whole directory was loaded.
    pub full_loads: u64,
    /// Times the change log was applied in place.
    pub incremental_updates: u64,
}

/// A replica's netmap cache: one snapshot, moved forward in place.
pub(super) struct Cache {
    snapshot: RwLock<Option<Snapshot>>,
    /// Serializes catching up, so concurrent requests wait for one load
    /// instead of each loading the directory.
    catching_up: tokio::sync::Mutex<()>,
    limit: usize,
    full_loads: AtomicU64,
    incremental_updates: AtomicU64,
    /// The latest moves of the snapshot, oldest first, contiguous.
    history: Mutex<VecDeque<Step>>,
}

impl Default for Cache {
    fn default() -> Self {
        Self::with_limit(DEFAULT_INCREMENTAL_LIMIT)
    }
}

impl Cache {
    pub(super) fn with_limit(limit: usize) -> Self {
        Self {
            snapshot: RwLock::new(None),
            catching_up: tokio::sync::Mutex::new(()),
            limit,
            full_loads: AtomicU64::new(0),
            incremental_updates: AtomicU64::new(0),
            history: Mutex::default(),
        }
    }

    /// The connection lock the cached snapshot applies.
    fn lock(&self) -> Option<LockPolicy> {
        self.snapshot
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|snapshot| snapshot.lock.clone())
    }

    fn revision(&self) -> Option<u64> {
        self.snapshot
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|snapshot| snapshot.revision)
    }

    /// Installs what [`Coordinator::catch_up`] read. Runs under
    /// `catching_up`, so the cache is still where the read started.
    fn install(&self, update: Update) {
        let mut guard = self
            .snapshot
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let step = match update {
            Update::Full(snapshot) => {
                let through = snapshot.revision;
                *guard = Some(*snapshot);
                self.full_loads.fetch_add(1, Ordering::Relaxed);
                Step {
                    after: None,
                    through,
                    affected: Affected::All,
                }
            }
            Update::Delta(delta) => {
                let Some(cached) = guard.as_mut() else {
                    return;
                };
                let after = cached.revision;
                match cached.apply(*delta) {
                    Ok(affected) => {
                        self.incremental_updates.fetch_add(1, Ordering::Relaxed);
                        Step {
                            after: Some(after),
                            through: cached.revision,
                            affected: Affected::Devices(affected),
                        }
                    }
                    Err(error) => {
                        // Half applied: drop it, the next read reloads (and
                        // records a full load, which affects everyone).
                        tracing::warn!(%error, "cannot apply the change log; reloading netmaps");
                        *guard = None;
                        return;
                    }
                }
            }
        };
        let mut history = self.history.lock().unwrap_or_else(PoisonError::into_inner);
        if history.len() == HISTORY {
            history.pop_front();
        }
        history.push_back(step);
    }

    /// The nodes the cache's moves past revision `after` may have affected,
    /// and the revision they reach.
    fn affected_since(&self, after: u64) -> (u64, Affected) {
        let history = self.history.lock().unwrap_or_else(PoisonError::into_inner);
        let mut steps = history.iter().skip_while(|step| step.through <= after);
        let Some(first) = steps.next() else {
            let through = history.back().map_or(after, |step| step.through);
            return (through.max(after), Affected::Devices(BTreeSet::new()));
        };
        // The span must start inside the history: a gap or a full load
        // leaves moves unaccounted for.
        let mut affected = match first.after {
            Some(start) if start <= after => first.affected.clone(),
            Some(_) | None => Affected::All,
        };
        let mut through = first.through;
        for step in steps {
            affected.extend(&step.affected);
            through = step.through;
        }
        (through, affected)
    }

    fn stats(&self) -> NetmapCacheStats {
        NetmapCacheStats {
            revision: self.revision(),
            full_loads: self.full_loads.load(Ordering::Relaxed),
            incremental_updates: self.incremental_updates.load(Ordering::Relaxed),
        }
    }
}

/// How the cache reaches a revision.
enum Update {
    Full(Box<Snapshot>),
    Delta(Box<Delta>),
}

/// The entities changed over a span of revisions, with their current rows.
struct Delta {
    span: Span,
    changes: BTreeSet<Changed>,
    /// Changed devices that still exist, revoked ones included.
    devices: Vec<Device>,
    /// Groups and names of the changed users that still exist.
    users: BTreeMap<UserId, (BTreeSet<GroupId>, String)>,
    /// Parents and names of the changed groups that still exist.
    groups: BTreeMap<GroupId, (BTreeSet<GroupId>, String)>,
    /// Current assignments of the groups whose blocklists changed.
    blocklists: Vec<GroupBlocklist>,
    /// The policy now, when a version was saved in the span.
    policy: Option<Policy>,
    /// Signed records of the changed live devices.
    records: BTreeMap<DeviceId, SignedDeviceRecord>,
    /// Posture class and exit approval of the changed devices.
    attributes: BTreeMap<DeviceId, DeviceAttributes>,
    /// Allowed domains of the groups whose DNS settings changed.
    allowed: BTreeMap<GroupId, BTreeSet<String>>,
    /// The block lists in words, when a group's DNS settings changed.
    list_words: Option<ListsInWords>,
    /// The schedule epoch at the span's end.
    epoch: i64,
}

/// What the block lists tell the people they block, by URL, and the groups
/// that also block public DNS-over-HTTPS.
#[derive(Debug, Default)]
struct ListsInWords {
    lists: BTreeMap<String, ListWords>,
    block_doh: BTreeSet<GroupId>,
}

impl ListsInWords {
    async fn read(tx: &mut Tx, org: OrgId) -> Result<Self, Error> {
        Ok(Self {
            lists: tx
                .dns_lists(org)
                .await?
                .into_iter()
                .map(|list| (list.url.clone(), ListWords::of(&list)))
                .collect(),
            block_doh: tx.doh_blocked(org).await?,
        })
    }
}

/// What a device carries for the compiler besides its memberships.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct DeviceAttributes {
    /// Checks it satisfies, as the stored class says.
    pub(super) posture: Vec<PostureCheck>,
    /// An approved exit node.
    pub(super) exit: bool,
}

impl DeviceAttributes {
    /// Puts the attributes of `device` into `directory`.
    fn install(&self, directory: &mut Directory, device: DeviceId) {
        directory.set_compliance(device, super::convert::compliance(&self.posture));
        directory.set_exit_node(device, self.exit);
    }
}

/// Reads the posture class and exit approval of `devices` (all live
/// devices when `None`).
async fn read_attributes(
    tx: &mut Tx,
    org: OrgId,
    devices: Option<&BTreeSet<DeviceId>>,
) -> Result<BTreeMap<DeviceId, DeviceAttributes>, Error> {
    let mut attributes: BTreeMap<DeviceId, DeviceAttributes> = BTreeMap::new();
    for (device, class) in tx.posture_classes(org).await? {
        if devices.is_none_or(|devices| devices.contains(&device)) {
            attributes.entry(device).or_default().posture = super::convert::parse_class(&class);
        }
    }
    for exit in tx.exit_nodes(org).await? {
        if exit.state == ExitState::Approved
            && devices.is_none_or(|devices| devices.contains(&exit.device))
        {
            attributes.entry(exit.device).or_default().exit = true;
        }
    }
    Ok(attributes)
}

impl Delta {
    async fn read(
        tx: &mut Tx,
        span: Span,
        changes: BTreeSet<Changed>,
        sign: impl Fn(DeviceRecord) -> SignedDeviceRecord,
    ) -> Result<Self, Error> {
        let has = |kind: fn(&Changed) -> bool| changes.iter().any(kind);
        let devices = if has(|change| matches!(change, Changed::Device(_))) {
            tx.changed_devices(span).await?
        } else {
            Vec::new()
        };
        let users = if has(|change| matches!(change, Changed::User(_))) {
            tx.changed_users(span)
                .await?
                .into_iter()
                .map(|user| (user.id, (user.groups, user.name.as_str().to_owned())))
                .collect()
        } else {
            BTreeMap::new()
        };
        let groups = if has(|change| matches!(change, Changed::Group(_))) {
            tx.changed_groups(span)
                .await?
                .into_iter()
                .map(|group| (group.id, (group.parents, group.name.as_str().to_owned())))
                .collect()
        } else {
            BTreeMap::new()
        };
        let blocklists = if has(|change| matches!(change, Changed::Blocklist(_))) {
            tx.changed_blocklists(span).await?
        } else {
            Vec::new()
        };
        let policy = if changes.contains(&Changed::Policy) {
            Some(parse_policy(tx.policy(span.org).await?.as_ref())?)
        } else {
            None
        };
        let records = devices
            .iter()
            .filter(|device| device.is_admitted())
            .map(|device| (device.id, sign(device.record())))
            .collect();
        let changed_devices: BTreeSet<DeviceId> = devices.iter().map(|device| device.id).collect();
        let attributes = if changed_devices.is_empty() {
            BTreeMap::new()
        } else {
            read_attributes(tx, span.org, Some(&changed_devices)).await?
        };
        let mut allowed = BTreeMap::new();
        for change in &changes {
            if let Changed::Blocklist(group) = change {
                let domains = tx.allowed_domains(span.org, Some(*group)).await?;
                allowed.insert(*group, domains.get(group).cloned().unwrap_or_default());
            }
        }
        let list_words = if has(|change| matches!(change, Changed::Blocklist(_))) {
            Some(ListsInWords::read(tx, span.org).await?)
        } else {
            None
        };
        let epoch = tx.schedule_epoch(span.org).await?;
        Ok(Self {
            span,
            changes,
            devices,
            users,
            groups,
            blocklists,
            policy,
            records,
            attributes,
            allowed,
            list_words,
            epoch,
        })
    }
}

/// Netmap parts computed at a snapshot's revision (or an earlier one when
/// every change since provably left them alone).
#[derive(Debug, Default)]
struct ViewCache {
    /// Outbound peers of nodes whose netmap carried them, sorted: shared
    /// with the sessions and the router, never copied per holder.
    outbound: HashMap<DeviceId, Arc<[DeviceId]>>,
    /// Group and organization rules.
    group_rules: HashMap<DeviceId, Arc<BTreeSet<InboundRule>>>,
}

/// The directory, compiled policy, signed records and blocklists at one
/// revision, with the netmap parts computed at it so far.
pub(super) struct Snapshot {
    revision: u64,
    pub(super) directory: Directory,
    pub(super) compiler: Compiler,
    records: BTreeMap<DeviceId, SignedDeviceRecord>,
    /// Live devices by name and by overlay address, for lookups.
    names: HashMap<DeviceName, DeviceId>,
    addresses: HashMap<Ipv6Addr, DeviceId>,
    blocklists: BTreeMap<GroupId, BTreeSet<BlocklistRef>>,
    /// Allowed domains per group.
    allowed: BTreeMap<GroupId, BTreeSet<String>>,
    list_words: ListsInWords,
    /// Posture each device is held to satisfy, for its own netmap.
    posture: HashMap<DeviceId, Vec<PostureCheck>>,
    /// Names of users and groups, for the netmaps naming them.
    user_names: HashMap<UserId, String>,
    group_names: HashMap<GroupId, String>,
    /// The schedule epoch the compiler's instant is at.
    pub(super) epoch: i64,
    /// Whom the connection lock holds. Not in the change log: a replica
    /// that reads another lock loads the whole snapshot again.
    lock: LockPolicy,
    views: Mutex<ViewCache>,
}

/// A node's netmap and the outbound peers it carries.
pub(super) struct Built {
    netmap: Netmap,
    peers: Arc<[DeviceId]>,
}

impl Snapshot {
    /// Names of the organization's groups.
    pub(super) const fn group_names(&self) -> &HashMap<GroupId, String> {
        &self.group_names
    }

    /// The revision the snapshot is at.
    pub(super) const fn revision(&self) -> u64 {
        self.revision
    }

    /// Reads everything netmaps depend on. Must run in a snapshot
    /// transaction; the revision is read first.
    async fn load(
        tx: &mut Tx,
        org: OrgId,
        sign: impl Fn(DeviceRecord) -> SignedDeviceRecord,
    ) -> Result<Self, Error> {
        let revision = tx.revision(org).await?;
        let mut directory = Directory::default();
        let mut group_names = HashMap::new();
        for group in tx.groups(org).await? {
            group_names.insert(group.id, group.name.as_str().to_owned());
            directory.add_group(group.id, group.parents);
        }
        let mut user_names = HashMap::new();
        for user in tx.users(org).await? {
            user_names.insert(user.id, user.name.as_str().to_owned());
            directory.add_user(user.id, user.groups);
        }
        let mut snapshot_records = Records::default();
        for device in tx
            .devices(org)
            .await?
            .into_iter()
            .filter(Device::is_admitted)
        {
            directory.add_device(device.id, Some(device.owner), device.groups.iter().copied());
            snapshot_records.insert(device.id, sign(device.record()));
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
        let mut posture = HashMap::new();
        for (device, attributes) in read_attributes(tx, org, None).await? {
            if directory.contains_device(device) {
                attributes.install(&mut directory, device);
                posture.insert(device, attributes.posture);
            }
        }
        let allowed = tx.allowed_domains(org, None).await?;
        let list_words = ListsInWords::read(tx, org).await?;
        let epoch = tx.schedule_epoch(org).await?;
        let lock = tx.lock_policy(org).await?;
        let policy = parse_policy(tx.policy(org).await?.as_ref())?;
        let compiler = policy
            .compiler_at(&directory, instant(epoch))
            .map_err(Error::Compile)?;
        let Records {
            signed: records,
            names,
            addresses,
        } = snapshot_records;
        Ok(Self {
            revision,
            directory,
            compiler,
            records,
            names,
            addresses,
            blocklists,
            allowed,
            list_words,
            posture,
            user_names,
            group_names,
            epoch,
            lock,
            views: Mutex::default(),
        })
    }

    /// Whether a group of `device` applies the list pinned as `blake3`.
    pub(super) fn applies_list(&self, device: DeviceId, blake3: &[u8; 32]) -> bool {
        self.directory
            .groups_of(device)
            .iter()
            .filter_map(|group| self.blocklists.get(group))
            .flatten()
            .any(|list| list.blake3 == *blake3)
    }

    /// The lists `device` applies, in words.
    pub(super) fn list_notes(&self, device: DeviceId) -> DnsLists {
        let groups = self.directory.groups_of(device);
        let notes: BTreeSet<_> = groups
            .iter()
            .filter_map(|group| self.blocklists.get(group))
            .flatten()
            .filter_map(|list| Some(self.list_words.lists.get(&list.url)?.note(list.blake3)))
            .collect();
        DnsLists {
            lists: notes.into_iter().take(DnsLists::MAX).collect(),
            block_doh: groups
                .iter()
                .any(|group| self.list_words.block_doh.contains(group)),
        }
    }

    /// The groups of `device` whose blocklists it filters DNS with.
    pub(super) fn filtering_groups(&self, device: DeviceId) -> Vec<GroupId> {
        self.directory
            .groups_of(device)
            .into_iter()
            .filter(|group| self.blocklists.contains_key(group))
            .collect()
    }

    /// Moves the snapshot forward by `delta`, keeping the netmap parts of
    /// the nodes the changes cannot affect (only the group rules of nodes
    /// affected on the inbound side alone), and returns the nodes whose
    /// netmap or on-demand pairs may have changed: those the compiler
    /// reports, the changed devices and the members of groups whose
    /// blocklists changed. On error the snapshot is half updated and must
    /// be dropped.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per kind of change, applied in log order"
    )]
    fn apply(&mut self, delta: Delta) -> Result<BTreeSet<DeviceId>, Error> {
        let Delta {
            span,
            changes,
            devices,
            mut users,
            mut groups,
            blocklists,
            policy,
            mut records,
            attributes,
            allowed,
            list_words,
            epoch,
        } = delta;
        if let Some(words) = list_words {
            self.list_words = words;
        }
        let mut devices: HashMap<DeviceId, Device> = devices
            .into_iter()
            .map(|device| (device.id, device))
            .collect();
        let mut compiled = Vec::with_capacity(changes.len());
        let mut dropped = Vec::new();
        let mut regrouped = Vec::new();
        // Devices whose owner or a group of theirs was renamed: whoever
        // holds them gets the new name.
        let mut renamed = Vec::new();
        for &change in &changes {
            match change {
                Changed::Device(id) => {
                    if let Some(device) = devices.remove(&id).filter(Device::is_admitted) {
                        self.directory
                            .add_device(id, Some(device.owner), device.groups);
                        let attributes = attributes.get(&id).cloned().unwrap_or_default();
                        attributes.install(&mut self.directory, id);
                        self.posture.insert(id, attributes.posture);
                    } else {
                        self.directory.remove_device(id);
                        self.posture.remove(&id);
                    }
                    self.forget_record(id);
                    if let Some(record) = records.remove(&id) {
                        self.insert_record(id, record);
                    }
                    dropped.push(id);
                    compiled.push(Change::Device(id));
                }
                Changed::User(id) => {
                    if let Some((groups, name)) = users.remove(&id) {
                        self.directory.add_user(id, groups);
                        if self.user_names.insert(id, name.clone()).as_ref() != Some(&name) {
                            let directory = &self.directory;
                            renamed.extend(
                                directory
                                    .devices()
                                    .filter(|&device| directory.owner(device) == Some(id)),
                            );
                        }
                    } else {
                        self.directory.remove_user(id);
                        self.user_names.remove(&id);
                    }
                    compiled.push(Change::User(id));
                }
                Changed::Group(id) => {
                    if let Some((parents, name)) = groups.remove(&id) {
                        self.directory.add_group(id, parents);
                        if self.group_names.insert(id, name.clone()).as_ref() != Some(&name) {
                            renamed.extend(self.compiler.devices_in(id));
                        }
                    } else {
                        self.directory.remove_group(id);
                        self.group_names.remove(&id);
                    }
                    compiled.push(Change::Group(id));
                }
                Changed::Blocklist(group) => {
                    let pinned: BTreeSet<BlocklistRef> = blocklists
                        .iter()
                        .filter(|assignment| assignment.group == group)
                        .filter_map(GroupBlocklist::pinned)
                        .collect();
                    if pinned.is_empty() {
                        self.blocklists.remove(&group);
                    } else {
                        self.blocklists.insert(group, pinned);
                    }
                    match allowed.get(&group) {
                        Some(domains) if !domains.is_empty() => {
                            self.allowed.insert(group, domains.clone());
                        }
                        Some(_) | None => {
                            self.allowed.remove(&group);
                        }
                    }
                    regrouped.push(group);
                }
                Changed::Policy => compiled.push(Change::Policy),
            }
        }
        // Holders of a device are what a device change reaches.
        renamed.sort_unstable();
        renamed.dedup();
        compiled.extend(renamed.into_iter().map(Change::Device));
        let policy = policy.unwrap_or_else(|| self.compiler.policy().clone());
        let mut by_direction = self
            .compiler
            .update_by_direction(&policy, &self.directory, &compiled)
            .map_err(Error::Compile)?;
        if epoch != self.epoch {
            for (device, side) in self.compiler.set_instant(instant(epoch)) {
                by_direction
                    .entry(device)
                    .and_modify(|known| *known = known.union(side))
                    .or_insert(side);
            }
            self.epoch = epoch;
        }
        let views = self.views.get_mut().unwrap_or_else(PoisonError::into_inner);
        for (device, side) in &by_direction {
            if side.outbound() {
                views.outbound.remove(device);
            }
            views.group_rules.remove(device);
        }
        for device in &dropped {
            views.outbound.remove(device);
            views.group_rules.remove(device);
        }
        let mut affected: BTreeSet<DeviceId> = by_direction.into_keys().collect();
        affected.extend(dropped);
        for group in regrouped {
            affected.extend(self.compiler.devices_in(group));
        }
        self.revision = span.through;
        tracing::debug!(
            after = span.after,
            revision = span.through,
            changes = changes.len(),
            affected = affected.len(),
            "netmap cache updated in place"
        );
        Ok(affected)
    }

    fn insert_record(&mut self, id: DeviceId, record: SignedDeviceRecord) {
        self.names.insert(record.unverified().name.clone(), id);
        self.addresses.insert(OrgPrefix::device_address(id), id);
        self.records.insert(id, record);
    }

    fn forget_record(&mut self, id: DeviceId) {
        if let Some(old) = self.records.remove(&id) {
            let name = &old.unverified().name;
            if self.names.get(name) == Some(&id) {
                self.names.remove(name);
            }
            self.addresses.remove(&OrgPrefix::device_address(id));
        }
    }

    fn version(&self) -> NetmapVersion {
        NetmapVersion(self.revision)
    }

    /// `node`'s outbound peers, from the cache when it holds them.
    fn outbound(&self, node: DeviceId) -> Result<Arc<[DeviceId]>, Error> {
        if let Some(cached) = self.lock_views().outbound.get(&node) {
            return Ok(Arc::clone(cached));
        }
        let view = self.compiler.netmap_view(node).map_err(Error::Compile)?;
        let outbound: Arc<[DeviceId]> = view.outbound.into_iter().collect();
        let mut views = self.lock_views();
        views.outbound.insert(node, Arc::clone(&outbound));
        views
            .group_rules
            .entry(node)
            .or_insert_with(|| Arc::new(view.group_rules));
        Ok(outbound)
    }

    /// `node`'s group and organization rules, from the cache when it holds
    /// them.
    fn group_rules(&self, node: DeviceId) -> Result<Arc<BTreeSet<InboundRule>>, Error> {
        if let Some(cached) = self.lock_views().group_rules.get(&node) {
            return Ok(Arc::clone(cached));
        }
        let rules = Arc::new(self.compiler.group_rules(node).map_err(Error::Compile)?);
        self.lock_views()
            .group_rules
            .insert(node, Arc::clone(&rules));
        Ok(rules)
    }

    fn lock_views(&self) -> std::sync::MutexGuard<'_, ViewCache> {
        self.views.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The entry of `device` as a peer: its signed record, owner and
    /// groups, no endpoints. `None` for devices not live.
    fn entry(&self, device: DeviceId) -> Option<Peer> {
        Some(Peer {
            record: self.records.get(&device)?.clone(),
            owner: self.directory.owner(device),
            groups: self.directory.groups_of(device),
            endpoints: Vec::new(),
        })
    }

    /// Names of the owners and groups `peers` name.
    fn names_for<'a>(&self, peers: impl Iterator<Item = &'a Peer>) -> DirectoryNames {
        let mut names = DirectoryNames::default();
        for peer in peers {
            if let Some(owner) = peer.owner
                && let Some(name) = self.user_names.get(&owner)
            {
                names.users.entry(owner).or_insert_with(|| name.clone());
            }
            for &group in &peer.groups {
                if let Some(name) = self.group_names.get(&group) {
                    names.groups.entry(group).or_insert_with(|| name.clone());
                }
            }
        }
        names
    }

    /// Whether `from` may connect to `to`, with the rules on `to` that
    /// admit it. Unknown or revoked devices are denied like any pair.
    fn allows(&self, from: DeviceId, to: DeviceId) -> Option<BTreeSet<InboundRule>> {
        if !self.records.contains_key(&from) || !self.records.contains_key(&to) {
            return None;
        }
        self.compiler.allows(from, to).ok().flatten()
    }

    /// The live device a lookup names, in this organization.
    fn find(&self, key: &LookupKey) -> Option<DeviceId> {
        match key {
            LookupKey::Device(device) => self.records.contains_key(device).then_some(*device),
            LookupKey::Name(name) => self.names.get(name).copied(),
            LookupKey::Address(addr) => self.addresses.get(addr).copied(),
        }
    }

    /// `node`'s netmap for an outbound `budget`: every outbound peer when
    /// they fit it, none (lazy) otherwise. Peers carry no endpoints: those
    /// are session state.
    fn build(&self, node: DeviceId, budget: u32) -> Result<Built, Error> {
        if !self.records.contains_key(&node) {
            return Err(Error::UnknownDevice(node.to_string()));
        }
        let unlimited = budget == u32::MAX;
        let budget = usize::try_from(budget).unwrap_or(usize::MAX);
        let lazy = !unlimited
            && self
                .lock_views()
                .outbound
                .get(&node)
                .map_or_else(
                    || {
                        self.compiler
                            .outbound_len(node, budget.saturating_add(1))
                            .map(|len| len > budget)
                    },
                    |cached| Ok(cached.len() > budget),
                )
                .map_err(Error::Compile)?;
        let (outbound, peers_out) = if lazy {
            (OutboundMode::Lazy, Arc::from(Vec::new()))
        } else {
            (OutboundMode::Ahead, self.outbound(node)?)
        };
        let peers = peers_out
            .iter()
            .filter_map(|&peer| Some((peer, self.entry(peer)?)))
            .collect();
        let blocklists = self
            .directory
            .groups_of(node)
            .iter()
            .filter_map(|group| self.blocklists.get(group))
            .flatten()
            .cloned()
            .collect();
        let rules = self.group_rules(node)?;
        let exits = self.compiler.exit_nodes(node).map_err(Error::Compile)?;
        let exit_users = if self.directory.is_exit_node(node) {
            self.compiler.exit_users(node).map_err(Error::Compile)?
        } else {
            BTreeSet::new()
        };
        let mut peers: BTreeMap<DeviceId, Peer> = peers;
        // Exit nodes travel as peers whatever the outbound mode (the node
        // tunnels its internet traffic to them), and an exit node holds its
        // users (it admits their sessions and forwards their traffic). Both
        // are watched like outbound peers, so their endpoints reach each
        // other and the relay carries them.
        let mut watched: Vec<DeviceId> = peers_out.to_vec();
        for &device in exits.iter().chain(&exit_users) {
            if device == node {
                continue;
            }
            if !peers.contains_key(&device)
                && let Some(entry) = self.entry(device)
            {
                peers.insert(device, entry);
            }
            if peers.contains_key(&device) {
                watched.push(device);
            }
        }
        watched.sort_unstable();
        watched.dedup();
        let peers_out: Arc<[DeviceId]> = Arc::from(watched);
        let allowed = self
            .directory
            .groups_of(node)
            .iter()
            .filter_map(|group| self.allowed.get(group))
            .flatten()
            .cloned()
            .collect();
        let mut names = self.names_for(peers.values());
        names.account = self
            .directory
            .owner(node)
            .and_then(|owner| self.user_names.get(&owner).cloned());
        Ok(Built {
            netmap: Netmap {
                node,
                version: self.version(),
                peers,
                rules: (*rules).clone(),
                dns: NodeDns {
                    blocklists,
                    upstream: Vec::new(),
                    allowed,
                },
                outbound,
                access: NodeAccess {
                    exits,
                    exit_users,
                    own_posture: self.posture.get(&node).cloned().unwrap_or_default(),
                    locked: self.lock.holds(self.directory.owner(node)),
                },
                names,
            },
            peers: peers_out,
        })
    }

    /// Every live device's netmap with every outbound peer, computing the
    /// missing views in parallel.
    fn netmaps(&self) -> Result<BTreeMap<DeviceId, Netmap>, Error> {
        let missing: Vec<DeviceId> = {
            let views = self.lock_views();
            self.records
                .keys()
                .filter(|device| !views.outbound.contains_key(device))
                .copied()
                .collect()
        };
        let computed = self
            .compiler
            .netmap_views_of(missing)
            .map_err(Error::Compile)?;
        {
            let mut views = self.lock_views();
            for (device, view) in computed {
                views
                    .outbound
                    .insert(device, view.outbound.into_iter().collect());
                views
                    .group_rules
                    .entry(device)
                    .or_insert_with(|| Arc::new(view.group_rules));
            }
        }
        self.records
            .keys()
            .map(|&node| Ok((node, self.build(node, u32::MAX)?.netmap)))
            .collect()
    }
}

/// Signed records of live devices with their lookup indexes, as loaded.
#[derive(Default)]
struct Records {
    signed: BTreeMap<DeviceId, SignedDeviceRecord>,
    names: HashMap<DeviceName, DeviceId>,
    addresses: HashMap<Ipv6Addr, DeviceId>,
}

impl Records {
    fn insert(&mut self, id: DeviceId, record: SignedDeviceRecord) {
        self.names.insert(record.unverified().name.clone(), id);
        self.addresses.insert(OrgPrefix::device_address(id), id);
        self.signed.insert(id, record);
    }
}

/// The compiler instant of a schedule epoch.
pub(super) const fn instant(epoch: i64) -> acequia_policy::Timestamp {
    acequia_policy::Timestamp::from_unix_seconds(epoch)
}

/// The stored policy, or the empty one (no device reaches another).
fn parse_policy(revision: Option<&PolicyRevision>) -> Result<Policy, Error> {
    let source = revision.map_or("", |revision| revision.source.as_str());
    Policy::parse(source).map_err(Error::InvalidPolicy)
}

/// Attempts of a netmap-state transaction that loses a race.
const RACE_ATTEMPTS: usize = 3;

/// Runs `attempt` again when it lost a race with a concurrent transaction
/// on the same device's netmap state (two sessions of one device during a
/// handover, a sync and an ack on different replicas).
async fn retry_races<T, F: Future<Output = Result<T, Error>>>(
    mut attempt: impl FnMut() -> F,
) -> Result<T, Error> {
    let mut left = RACE_ATTEMPTS;
    loop {
        match attempt().await {
            Err(Error::Store(error)) if error.is_retryable() && left > 1 => {
                left -= 1;
                tracing::debug!(%error, "netmap state transaction lost a race; retrying");
            }
            result => return result,
        }
    }
}

impl<C: Clock> Coordinator<C> {
    /// `device`'s current netmap with every outbound peer, without
    /// recording it as sent.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::DeviceRevoked`],
    /// [`Error::AwaitingApproval`], [`Error::ReauthenticationRequired`],
    /// [`Error::UserSuspended`],
    /// [`Error::Compile`], [`Error::Store`].
    pub async fn netmap(&self, device: DeviceId) -> Result<Netmap, Error> {
        let mut tx = self.store.read().await?;
        let found = self.load_live_device(&mut tx, device).await?;
        if found.pending {
            return Err(Error::AwaitingApproval(device));
        }
        if found.expired {
            return Err(Error::ReauthenticationRequired(device));
        }
        if found.suspended {
            return Err(Error::UserSuspended(found.owner));
        }
        let netmap = self
            .with_snapshot(&mut tx, |snapshot| snapshot.build(device, u32::MAX))
            .await?;
        tx.commit().await?;
        Ok(netmap?.netmap)
    }

    /// Current netmaps of every live device, with every outbound peer.
    ///
    /// # Errors
    ///
    /// [`Error::Compile`], [`Error::Store`].
    pub async fn netmaps(&self) -> Result<BTreeMap<DeviceId, Netmap>, Error> {
        let mut tx = self.store.read().await?;
        let netmaps = self.with_snapshot(&mut tx, Snapshot::netmaps).await?;
        tx.commit().await?;
        netmaps
    }

    /// What `policy` would grant over the current directory.
    pub(super) async fn report_for(&self, policy: &Policy) -> Result<PolicyReport, Error> {
        let mut tx = self.store.read().await?;
        let directory = self
            .with_snapshot(&mut tx, |snapshot| snapshot.directory.clone())
            .await?;
        tx.commit().await?;
        let views = policy.compiler(&directory).map_err(Error::Compile)?.views();
        Ok(PolicyReport::of(views.values()))
    }

    /// What `device`, holding netmap version `have`, needs to be current,
    /// with every outbound peer (no budget). See [`Coordinator::sync_peers`].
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
        Ok(self.sync_peers(device, have, u32::MAX).await?.0)
    }

    /// What `device`, holding netmap version `have` and accepting at most
    /// `budget` outbound peers ahead of time, needs to be current: a delta
    /// when `have` is the version it last acknowledged (or was last sent),
    /// a snapshot otherwise; records what was sent. Also returns the
    /// outbound peers of the netmap the node holds once it has the update
    /// (what a session needs to route endpoints, whatever kind of update
    /// it is).
    ///
    /// A netmap whose content digest equals the stored one is answered
    /// [`NetmapUpdate::Current`] without decoding the stored netmap; only
    /// the base of a delta is ever decoded.
    ///
    /// # Errors
    ///
    /// As [`Coordinator::sync`].
    pub async fn sync_peers(
        &self,
        device: DeviceId,
        have: Option<NetmapVersion>,
        budget: u32,
    ) -> Result<(NetmapUpdate, Arc<[DeviceId]>), Error> {
        retry_races(|| self.sync_once(device, have, budget)).await
    }

    async fn sync_once(
        &self,
        device: DeviceId,
        have: Option<NetmapVersion>,
        budget: u32,
    ) -> Result<(NetmapUpdate, Arc<[DeviceId]>), Error> {
        let mut tx = self.store.snapshot_write().await?;
        let found = self.load_live_device(&mut tx, device).await?;
        if found.suspended {
            return Err(Error::UserSuspended(found.owner));
        }
        if found.expired {
            return Err(Error::ReauthenticationRequired(device));
        }
        let Built {
            netmap: current,
            peers,
        } = self
            .with_snapshot(&mut tx, |snapshot| snapshot.build(device, budget))
            .await??;
        let digest = current.content_digest();
        let heads = tx.netmap_heads(device).await?;
        let base = have.and_then(|version| heads.find(version));
        let update = if let Some((slot, head)) = base {
            // Holding the sent version proves it arrived.
            if slot == Slot::Sent {
                tx.ack_sent(device).await?;
            }
            if head.digest == digest {
                NetmapUpdate::Current(head.version)
            } else {
                let stored = tx.netmap_body(device, slot).await?.ok_or_else(|| {
                    Error::Store(crate::store::StoreError::corrupt(
                        "netmap",
                        "a stored head without its body",
                    ))
                })?;
                let delta = stored.diff(&current);
                tx.store_sent(device, &current, digest).await?;
                NetmapUpdate::Delta(Box::new(delta))
            }
        } else {
            tx.store_sent(device, &current, digest).await?;
            NetmapUpdate::Snapshot(Box::new(current))
        };
        tx.commit().await?;
        let kind = match &update {
            NetmapUpdate::Snapshot(_) => "snapshot",
            NetmapUpdate::Delta(_) => "delta",
            NetmapUpdate::Current(_) => "current",
        };
        tracing::debug!(%device, ?have, kind, "netmap sync");
        Ok((update, peers))
    }

    /// Records that `device` applied netmap `version`.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownNetmapVersion`] when that version was never sent,
    /// [`Error::UnknownDevice`], [`Error::Store`].
    pub async fn ack(&self, device: DeviceId, version: NetmapVersion) -> Result<(), Error> {
        retry_races(|| self.ack_once(device, version)).await
    }

    async fn ack_once(&self, device: DeviceId, version: NetmapVersion) -> Result<(), Error> {
        // Most acks repeat or name nothing new: those are answered from a
        // read, without a write transaction.
        let mut tx = self.store.read().await?;
        self.load_device(&mut tx, device).await?;
        let heads = tx.netmap_heads(device).await?;
        tx.commit().await?;
        if heads.acked.is_some_and(|acked| acked.version == version) {
            return Ok(());
        }
        if heads.sent.is_none_or(|sent| sent.version != version) {
            return Err(Error::UnknownNetmapVersion { device, version });
        }
        let mut tx = self.store.snapshot_write().await?;
        self.load_device(&mut tx, device).await?;
        let heads = tx.netmap_heads(device).await?;
        let sent = heads.sent.is_some_and(|sent| sent.version == version);
        let acked = heads.acked.is_some_and(|acked| acked.version == version);
        match (sent, acked) {
            (true, _) => tx.ack_sent(device).await?,
            (false, true) => {}
            (false, false) => return Err(Error::UnknownNetmapVersion { device, version }),
        }
        tx.commit().await?;
        Ok(())
    }

    /// The netmap version `device` last acknowledged, if any.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::Store`].
    pub async fn acked_netmap(&self, device: DeviceId) -> Result<Option<NetmapVersion>, Error> {
        let mut tx = self.store.read().await?;
        self.load_device(&mut tx, device).await?;
        let heads = tx.netmap_heads(device).await?;
        tx.commit().await?;
        Ok(heads.acked.map(|head| head.version))
    }

    /// Decides a [`acequia_core::control::Connect`] from `from` to `to` at
    /// the current revision: `from`'s entry and the rules on `to` that admit
    /// it, or `None` when the policy denies the pair, either device is
    /// unknown or revoked, or the two are the same.
    ///
    /// # Errors
    ///
    /// [`Error::Compile`], [`Error::Store`].
    pub async fn connect(
        &self,
        from: DeviceId,
        to: DeviceId,
    ) -> Result<Option<(Peer, BTreeSet<InboundRule>)>, Error> {
        self.on_snapshot(|snapshot| {
            let rules = snapshot.allows(from, to)?;
            Some((snapshot.entry(from)?, rules))
        })
        .await
    }

    /// Answers a [`acequia_core::control::Lookup`] of `node`: the entry of
    /// the device `key` names, only when `node` may connect to it. Missing
    /// and denied devices both answer `None`.
    ///
    /// # Errors
    ///
    /// [`Error::Compile`], [`Error::Store`].
    pub async fn lookup(&self, node: DeviceId, key: &LookupKey) -> Result<Option<Peer>, Error> {
        self.on_snapshot(|snapshot| {
            let target = snapshot.find(key)?;
            snapshot.allows(node, target)?;
            snapshot.entry(target)
        })
        .await
    }

    /// The current state of `node`'s on-demand pairs: for each pair, its
    /// entry, whether `node` may still connect to the peer (when the pair
    /// is outbound) and the rules that admit the peer (when inbound).
    /// `None` for a pair the policy no longer allows in any direction it
    /// had, or whose device is gone.
    ///
    /// # Errors
    ///
    /// [`Error::Compile`], [`Error::Store`].
    pub async fn on_demand(
        &self,
        node: DeviceId,
        pairs: &[HeldPair],
    ) -> Result<Vec<(DeviceId, Option<OnDemandPeer>)>, Error> {
        self.on_snapshot(|snapshot| {
            pairs
                .iter()
                .map(|pair| {
                    let outbound = pair.outbound && snapshot.allows(node, pair.peer).is_some();
                    let inbound = if pair.inbound {
                        snapshot.allows(pair.peer, node)
                    } else {
                        None
                    };
                    let current = (outbound || inbound.is_some())
                        .then(|| snapshot.entry(pair.peer))
                        .flatten()
                        .map(|peer| OnDemandPeer {
                            peer,
                            outbound,
                            inbound,
                        });
                    (pair.peer, current)
                })
                .collect()
        })
        .await
    }

    /// Runs `read` on a snapshot at the current revision or newer.
    pub(super) async fn on_snapshot<T>(
        &self,
        read: impl FnOnce(&Snapshot) -> T,
    ) -> Result<T, Error> {
        let mut tx = self.store.read().await?;
        let answer = self.with_snapshot(&mut tx, read).await?;
        tx.commit().await?;
        Ok(answer)
    }
    /// The nodes whose netmap may have changed since revision `after`, and
    /// the revision that answer reaches. Brings this replica's cache to the
    /// current revision first.
    ///
    /// Only decides which nodes are worth a [`Coordinator::sync`]; what a
    /// node is sent never depends on it.
    ///
    /// # Errors
    ///
    /// [`Error::Compile`], [`Error::Store`].
    pub async fn affected_since(&self, after: u64) -> Result<(u64, Affected), Error> {
        let mut tx = self.store.read().await?;
        self.with_snapshot(&mut tx, |_| ()).await?;
        tx.commit().await?;
        Ok(self.netmaps.affected_since(after))
    }

    /// How this replica's netmap cache has been kept current.
    #[must_use]
    pub fn netmap_cache_stats(&self) -> NetmapCacheStats {
        self.netmaps.stats()
    }

    /// Runs `read` on a snapshot at the transaction's revision or newer,
    /// bringing the cache there first. A newer snapshot serves as well as
    /// the transaction's own: netmaps are a function of the revision, and
    /// every revision the cache holds was committed.
    async fn with_snapshot<T>(
        &self,
        tx: &mut Tx,
        read: impl FnOnce(&Snapshot) -> T,
    ) -> Result<T, Error> {
        let revision = tx.revision(self.org).await?;
        loop {
            {
                let guard = self
                    .netmaps
                    .snapshot
                    .read()
                    .unwrap_or_else(PoisonError::into_inner);
                if let Some(snapshot) = guard.as_ref()
                    && snapshot.revision >= revision
                {
                    return Ok(read(snapshot));
                }
            }
            let _turn = self.netmaps.catching_up.lock().await;
            let cached = self.netmaps.revision();
            if cached.is_some_and(|cached| cached >= revision) {
                continue;
            }
            let update = self.catch_up(tx, cached, revision).await?;
            self.netmaps.install(update);
        }
    }

    /// Reads what takes the cache from `cached` to `revision`: the change
    /// log since `cached` when it is complete and small enough, the whole
    /// snapshot otherwise.
    async fn catch_up(
        &self,
        tx: &mut Tx,
        cached: Option<u64>,
        revision: u64,
    ) -> Result<Update, Error> {
        let sign = |record| self.sign(record);
        // Lock changes are not in the change log: another lock (switched,
        // or a person gaining or losing an exempt role) reloads everything.
        let same_lock = match self.netmaps.lock() {
            Some(lock) => lock == tx.lock_policy(self.org).await?,
            None => false,
        };
        if let Some(after) = cached
            && same_lock
            && after >= tx.changes_from(self.org).await?
        {
            let span = Span {
                org: self.org,
                after,
                through: revision,
            };
            if let Some(changes) = tx.changes(span, self.netmaps.limit).await? {
                let delta = Delta::read(tx, span, changes, sign).await?;
                return Ok(Update::Delta(Box::new(delta)));
            }
        }
        let snapshot = Snapshot::load(tx, self.org, sign).await?;
        Ok(Update::Full(Box::new(snapshot)))
    }
}
