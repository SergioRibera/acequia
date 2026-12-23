//! Which device's session this replica holds, and the paths messages take
//! to it: [`Router::deliver`] for any message, and the endpoint registry,
//! which pushes a device's underlay endpoints to the sessions watching it.
//!
//! A session watches the peers of its netmap (devices its node may connect
//! to) and its on-demand pairs (devices it connected to or that connected
//! to it). Watching is directional: a node holding `x` is not necessarily
//! held by `x`.
//!
//! Sessions on other replicas are reached over replica links (see
//! [`links`]): every replica tells the others which devices it holds, so
//! `deliver` forwards to the replica holding a device, and asks the
//! replica holding a watched device for its endpoints. Which devices the
//! relays connect, here and across replicas, is decided from the same
//! state (see [`relay`]).
//!
//! Endpoints and on-demand pairs live here and nowhere else: in memory, for
//! as long as the session lasts. They are never written to the database or
//! logged.

mod links;
mod relay;

pub(super) use links::{LINK_QUEUE, LinkEndpoints, LinkQueues};
pub(super) use relay::{HandOver, RELAY_QUEUE, RelayVerdict};

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::mem;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use acequia_core::control::{ReplicaId, ReplicaMessage, ServerMessage, SessionClaim};
use acequia_core::{DeviceId, DevicePublicKey};
use tokio::sync::{Notify, mpsc};
use zudp::PeerAddr;

use super::session::{Input, SessionId};
use crate::Affected;
use crate::limits::SharedLimits;

/// Why [`Router::deliver`] could not hand a message over.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DeliverError {
    /// No session of the device on this replica or a linked one.
    #[error("the device has no session")]
    Offline,
    /// The session's queue, or the link to its replica, is full or closing.
    #[error("the device's session is not accepting messages")]
    Overloaded,
}

/// Routes messages to the device sessions of this replica and, over
/// replica links, of the others.
#[derive(Debug)]
pub struct Router {
    me: ReplicaId,
    state: Mutex<State>,
    /// What the replicas count together.
    limits: SharedLimits,
}

#[derive(Debug, Default)]
struct State {
    sessions: HashMap<DeviceId, Attached>,
    /// Dense slots of the attached devices: watcher sets hold 4-byte slots
    /// instead of 48-byte device ids.
    slots: Vec<Option<DeviceId>>,
    free_slots: Vec<u32>,
    /// For each device, the slots of the attached devices watching it.
    watchers: HashMap<DeviceId, HashSet<u32>>,
    /// For each attached device, the other replicas watching it.
    remote_watchers: HashMap<DeviceId, HashSet<ReplicaId>>,
    /// Links to other replicas, by transport peer.
    links: HashMap<PeerAddr, Link>,
    /// Identified links, by replica.
    replicas: HashMap<ReplicaId, PeerAddr>,
    /// Devices whose session another replica holds.
    directory: HashMap<DeviceId, ReplicaId>,
    /// Endpoints of watched devices whose session another replica holds.
    remote_endpoints: HashMap<DeviceId, Vec<SocketAddr>>,
    /// Keys that may use this replica's relay, and the device each one is.
    relay_keys: HashMap<DevicePublicKey, DeviceId>,
    /// For devices here, the devices on other replicas that watch them
    /// without being watched back and whose relayed frames arrived: whom
    /// they may answer.
    relay_callers: HashMap<DeviceId, BTreeSet<DeviceId>>,
    /// The latest attachment heard of, here or on another replica.
    latest: u64,
}

/// One link to another replica: its outgoing queue, and who it is once its
/// hello arrived.
#[derive(Debug)]
struct Link {
    replica: Option<ReplicaId>,
    out: mpsc::Sender<ReplicaMessage>,
    /// Endpoints due on the link, latest per device.
    endpoints: Arc<LinkEndpoints>,
    /// Frames for clients of the other replica's relay.
    relayed: mpsc::Sender<ReplicaMessage>,
    /// Keys that may use the other replica's relay.
    relay_keys: HashMap<DevicePublicKey, DeviceId>,
}

#[derive(Debug)]
struct Attached {
    session: SessionId,
    /// When it attached here, as announced to the other replicas.
    since: u64,
    slot: u32,
    mailbox: Arc<Mailbox>,
    endpoints: Vec<SocketAddr>,
    /// Peers of the netmap the node holds, shared with the netmap cache.
    netmap_peers: Arc<[DeviceId]>,
    /// The node's on-demand pairs.
    pairs: BTreeSet<DeviceId>,
    /// What the session this one took over from watched, until this one
    /// says: the relay carries the device's frames meanwhile.
    inherited: BTreeSet<DeviceId>,
}

impl Attached {
    /// Every device the session watches.
    fn watched(&self) -> BTreeSet<DeviceId> {
        self.netmap_peers
            .iter()
            .chain(&self.pairs)
            .copied()
            .collect()
    }
}

/// What the router leaves for one session: queued messages, the latest
/// endpoints of its peers (coalesced, so a busy peer never fills the
/// queue), whether its netmap or pairs may have changed and whether a newer
/// session of the device replaced it.
#[derive(Debug)]
pub(super) struct Mailbox {
    inbox: mpsc::WeakSender<Input>,
    endpoints: Mutex<BTreeMap<DeviceId, Vec<SocketAddr>>>,
    stale: AtomicBool,
    replaced: AtomicBool,
    ready: Notify,
}

impl Mailbox {
    pub(super) fn new(inbox: mpsc::WeakSender<Input>) -> Self {
        Self {
            inbox,
            endpoints: Mutex::default(),
            stale: AtomicBool::new(false),
            replaced: AtomicBool::new(false),
            ready: Notify::new(),
        }
    }

    /// Completes when something was left since the last call.
    pub(super) async fn ready(&self) {
        self.ready.notified().await;
    }

    /// Whether a newer session of the same device took over.
    pub(super) fn replaced(&self) -> bool {
        self.replaced.load(Ordering::Acquire)
    }

    /// Whether the netmap or pairs may have changed since the last call.
    pub(super) fn take_stale(&self) -> bool {
        self.stale.swap(false, Ordering::AcqRel)
    }

    /// The peer endpoints left since the last call.
    pub(super) fn take_endpoints(&self) -> BTreeMap<DeviceId, Vec<SocketAddr>> {
        mem::take(
            &mut *self
                .endpoints
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    fn post_endpoints(&self, peer: DeviceId, endpoints: Vec<SocketAddr>) {
        self.endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(peer, endpoints);
        self.ready.notify_one();
    }

    fn forget_endpoints(&self, peers: &BTreeSet<DeviceId>) {
        self.endpoints
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|peer, _| !peers.contains(peer));
    }

    fn mark_stale(&self) {
        self.stale.store(true, Ordering::Release);
        self.ready.notify_one();
    }

    fn replace(&self) {
        self.replaced.store(true, Ordering::Release);
        self.ready.notify_one();
    }
}

impl Router {
    /// The router of replica `me`.
    #[must_use]
    pub fn new(me: ReplicaId) -> Self {
        Self {
            me,
            state: Mutex::default(),
            limits: SharedLimits::default(),
        }
    }

    /// This replica.
    #[must_use]
    pub const fn replica(&self) -> ReplicaId {
        self.me
    }

    /// Hands `message` to the session of `device`, which sends it to the
    /// node in order with everything else it sends. When another replica
    /// holds the session, the message goes over the link to it (and is
    /// dropped there if the session ended meanwhile).
    ///
    /// # Errors
    ///
    /// [`DeliverError::Offline`] when no replica this one knows of holds a
    /// session of the device, [`DeliverError::Overloaded`] when the
    /// session's queue or the link is full.
    pub fn deliver(&self, device: DeviceId, message: ServerMessage) -> Result<(), DeliverError> {
        let mut state = self.lock();
        if state.sessions.contains_key(&device) {
            return state.deliver_local(device, message);
        }
        let replica = *state.directory.get(&device).ok_or(DeliverError::Offline)?;
        let forward = ReplicaMessage::Deliver {
            device,
            message: Box::new(message),
        };
        if state.send(replica, forward) {
            Ok(())
        } else {
            Err(DeliverError::Overloaded)
        }
    }

    /// Whether another replica holds a session of `device`, as far as the
    /// links tell.
    #[must_use]
    pub fn is_online_elsewhere(&self, device: DeviceId) -> bool {
        self.lock().directory.contains_key(&device)
    }

    /// The endpoints known for `device`: reported to this replica, or sent
    /// by the replica holding it because a session here watches it.
    pub(super) fn endpoints_of(&self, device: DeviceId) -> Vec<SocketAddr> {
        self.lock()
            .endpoints_of(device)
            .map(<[SocketAddr]>::to_vec)
            .unwrap_or_default()
    }

    /// Tells the sessions of the `affected` devices that their netmap or
    /// on-demand pairs may have changed; each looks once it gets to it.
    /// Returns how many were told.
    pub(super) fn netmap_changed(&self, affected: &Affected) -> usize {
        let state = self.lock();
        let mut told = 0;
        match affected {
            Affected::All => {
                for attached in state.sessions.values() {
                    attached.mailbox.mark_stale();
                    told += 1;
                }
            }
            Affected::Devices(devices) => {
                // Walk the smaller side: few changes, or few sessions here.
                if devices.len() <= state.sessions.len() {
                    for attached in devices
                        .iter()
                        .filter_map(|device| state.sessions.get(device))
                    {
                        attached.mailbox.mark_stale();
                        told += 1;
                    }
                } else {
                    for (device, attached) in &state.sessions {
                        if devices.contains(device) {
                            attached.mailbox.mark_stale();
                            told += 1;
                        }
                    }
                }
            }
        }
        told
    }

    /// Whether this replica holds a session of `device`.
    #[must_use]
    pub fn is_online(&self, device: DeviceId) -> bool {
        self.lock().sessions.contains_key(&device)
    }

    /// Makes `session` the one session of `device`; an older one is told it
    /// was replaced and ends. The endpoints it reported stay the device's
    /// until the new session reports, so its peers do not see it leave.
    pub(super) fn attach(&self, device: DeviceId, session: SessionId, mailbox: Arc<Mailbox>) {
        let mut state = self.lock();
        // A session here supersedes what another replica said about it.
        state.directory.remove(&device);
        state.remote_endpoints.remove(&device);
        let (endpoints, inherited) = match state.replace_session(device) {
            Some(previous) => {
                previous.mailbox.replace();
                let watched = previous.watched();
                (previous.endpoints, watched)
            }
            None => (Vec::new(), BTreeSet::new()),
        };
        let slot = state.allocate_slot(device);
        // Later than every attachment heard of, whatever this host's clock
        // says: a node that moves here from a replica whose clock is ahead
        // is here.
        let since = now_millis().max(state.latest.saturating_add(1));
        state.latest = since;
        state.sessions.insert(
            device,
            Attached {
                session,
                since,
                slot,
                mailbox,
                endpoints,
                netmap_peers: Arc::from(Vec::new()),
                pairs: BTreeSet::new(),
                inherited,
            },
        );
        state.broadcast(&ReplicaMessage::Sessions {
            attached: vec![SessionClaim { device, since }],
            detached: Vec::new(),
        });
    }

    /// Removes `session` (if it is still the device's) and tells the
    /// sessions watching the device that it has no endpoints any more.
    pub(super) fn detach(&self, device: DeviceId, session: SessionId) {
        let mut state = self.lock();
        if state
            .sessions
            .get(&device)
            .is_none_or(|attached| attached.session != session)
        {
            return;
        }
        state.take_session(device);
        state.broadcast(&ReplicaMessage::Sessions {
            attached: Vec::new(),
            detached: vec![device],
        });
    }

    /// Records the peers of the netmap `session`'s node holds now.
    pub(super) fn set_peers(&self, device: DeviceId, session: SessionId, peers: Arc<[DeviceId]>) {
        self.update_watched(device, session, |attached| attached.netmap_peers = peers);
    }

    /// Records the on-demand pairs of `session`'s node.
    pub(super) fn set_pairs(
        &self,
        device: DeviceId,
        session: SessionId,
        pairs: BTreeSet<DeviceId>,
    ) {
        self.update_watched(device, session, |attached| {
            attached.pairs = pairs;
            attached.inherited.clear();
        });
    }

    /// Changes what a session watches: queues the known endpoints of the
    /// devices it watches now and did not before, and asks the replicas
    /// holding newly watched remote devices for theirs.
    fn update_watched(
        &self,
        device: DeviceId,
        session: SessionId,
        change: impl FnOnce(&mut Attached),
    ) {
        let mut state = self.lock();
        let Some(attached) = state
            .sessions
            .get_mut(&device)
            .filter(|attached| attached.session == session)
        else {
            return;
        };
        let old = attached.watched();
        change(attached);
        let new = attached.watched();
        let slot = attached.slot;
        let mailbox = Arc::clone(&attached.mailbox);
        let gone: BTreeSet<DeviceId> = old.difference(&new).copied().collect();
        mailbox.forget_endpoints(&gone);
        for &peer in &gone {
            state.unwatch(slot, peer);
        }
        for &peer in new.difference(&old) {
            state.watch(slot, peer);
            if let Some(endpoints) = state
                .endpoints_of(peer)
                .filter(|endpoints| !endpoints.is_empty())
            {
                mailbox.post_endpoints(peer, endpoints.to_vec());
            }
        }
    }

    /// Stores what `device` reported and queues it for every session
    /// watching the device, here and on other replicas.
    pub(super) fn report(&self, device: DeviceId, session: SessionId, endpoints: &[SocketAddr]) {
        let mut state = self.lock();
        let Some(attached) = state
            .sessions
            .get_mut(&device)
            .filter(|attached| attached.session == session)
        else {
            return;
        };
        if attached.endpoints == endpoints {
            return;
        }
        attached.endpoints = endpoints.to_vec();
        state.post_to_watchers(device, endpoints);
        let replicas: Vec<ReplicaId> = state
            .remote_watchers
            .get(&device)
            .map(|replicas| replicas.iter().copied().collect())
            .unwrap_or_default();
        for replica in replicas {
            state.send_endpoints(replica, device, endpoints);
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
    fn deliver_local(&self, device: DeviceId, message: ServerMessage) -> Result<(), DeliverError> {
        let attached = self.sessions.get(&device).ok_or(DeliverError::Offline)?;
        let inbox = attached
            .mailbox
            .inbox
            .upgrade()
            .ok_or(DeliverError::Offline)?;
        inbox
            .try_send(Input::Push(Box::new(message)))
            .map_err(|_| DeliverError::Overloaded)
    }

    /// Whether the session of `from` here watches `to`.
    fn watches(&self, from: DeviceId, to: DeviceId) -> bool {
        self.sessions.get(&from).is_some_and(|attached| {
            attached.inherited.contains(&to)
                || self
                    .watchers
                    .get(&to)
                    .is_some_and(|watchers| watchers.contains(&attached.slot))
        })
    }

    /// Whether `a`'s or `b`'s session here watches the other (a netmap
    /// peer or an on-demand pair): what lets the relay carry their frames.
    fn related(&self, a: DeviceId, b: DeviceId) -> bool {
        self.watches(a, b) || self.watches(b, a)
    }

    /// The endpoints known for `device`, wherever its session is.
    fn endpoints_of(&self, device: DeviceId) -> Option<&[SocketAddr]> {
        match self.sessions.get(&device) {
            Some(attached) => Some(&attached.endpoints),
            None => self.remote_endpoints.get(&device).map(Vec::as_slice),
        }
    }

    fn allocate_slot(&mut self, device: DeviceId) -> u32 {
        if let Some(slot) = self.free_slots.pop()
            && let Some(free) = self.slots.get_mut(slot as usize)
        {
            *free = Some(device);
            return slot;
        }
        let slot = u32::try_from(self.slots.len()).expect("invariant: fewer than 2^32 sessions");
        self.slots.push(Some(device));
        slot
    }

    /// Removes the session of `device`: it stops watching anything, other
    /// replicas stop watching it here, and its watchers learn it has no
    /// endpoints.
    fn take_session(&mut self, device: DeviceId) -> Option<Attached> {
        let attached = self.replace_session(device)?;
        self.remote_watchers.remove(&device);
        self.relay_callers.remove(&device);
        self.forget_due_endpoints(device);
        if !attached.endpoints.is_empty() {
            self.post_to_watchers(device, &[]);
        }
        Some(attached)
    }

    /// Removes the session of `device` for a newer one here: it stops
    /// watching anything, who watches the device goes on.
    fn replace_session(&mut self, device: DeviceId) -> Option<Attached> {
        let attached = self.sessions.remove(&device)?;
        for peer in attached.watched() {
            self.unwatch(attached.slot, peer);
        }
        if let Some(free) = self.slots.get_mut(attached.slot as usize) {
            *free = None;
            self.free_slots.push(attached.slot);
        }
        Some(attached)
    }

    /// The session in `slot` watches `peer`; the replica holding a remote
    /// `peer` is asked for its endpoints when it is the first watcher here.
    fn watch(&mut self, slot: u32, peer: DeviceId) {
        let watchers = self.watchers.entry(peer).or_default();
        let first = watchers.is_empty();
        watchers.insert(slot);
        if first && let Some(&replica) = self.directory.get(&peer) {
            self.send(
                replica,
                ReplicaMessage::Watch {
                    devices: vec![peer],
                },
            );
        }
    }

    /// The session in `slot` stops watching `peer`.
    fn unwatch(&mut self, slot: u32, peer: DeviceId) {
        let Some(watchers) = self.watchers.get_mut(&peer) else {
            return;
        };
        watchers.remove(&slot);
        if !watchers.is_empty() {
            return;
        }
        self.watchers.remove(&peer);
        self.remote_endpoints.remove(&peer);
        if let Some(&replica) = self.directory.get(&peer) {
            self.send(
                replica,
                ReplicaMessage::Unwatch {
                    devices: vec![peer],
                },
            );
        }
    }

    fn post_to_watchers(&self, device: DeviceId, endpoints: &[SocketAddr]) {
        let Some(watchers) = self.watchers.get(&device) else {
            return;
        };
        for &slot in watchers {
            if let Some(attached) = self
                .slots
                .get(slot as usize)
                .copied()
                .flatten()
                .and_then(|watcher| self.sessions.get(&watcher))
            {
                attached.mailbox.post_endpoints(device, endpoints.to_vec());
            }
        }
    }
}

/// Builds router state for memory measurements: `sessions` attached
/// sessions, each holding the same `peers` netmap peers.
#[doc(hidden)]
#[must_use]
pub fn measure_router(sessions: &[DeviceId], peers: &Arc<[DeviceId]>) -> Router {
    let router = Router::new(ReplicaId([0; 16]));
    let (inbox, _input) = mpsc::channel(1);
    for (n, &device) in (0u64..).zip(sessions) {
        let mailbox = Arc::new(Mailbox::new(inbox.downgrade()));
        router.attach(device, SessionId(n), mailbox);
        router.set_peers(device, SessionId(n), Arc::clone(peers));
    }
    router
}

/// Milliseconds since the Unix epoch; 0 when the clock reads earlier.
fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
        })
}
