//! Which device's session this replica holds, and the paths messages take
//! to it: [`Router::deliver`] for any message, and the endpoint registry,
//! which pushes a device's underlay endpoints to the sessions whose netmap
//! holds it.
//!
//! Sessions on other replicas are reached over replica links (see
//! [`links`]): every replica tells the others which devices it holds, so
//! `deliver` forwards to the replica holding a device, and a device's
//! endpoints go to the replicas holding its peers.
//!
//! Endpoints live here and nowhere else: in memory, for as long as the
//! reporting session lasts. They are never written to the database or
//! logged.

mod links;

pub(super) use links::LINK_QUEUE;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::mem;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use acequia_core::DeviceId;
use acequia_core::control::{ReplicaId, ReplicaMessage, ServerMessage};
use tokio::sync::{Notify, mpsc};
use zudp::PeerAddr;

use super::session::{Input, SessionId};
use crate::Affected;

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
}

#[derive(Debug, Default)]
struct State {
    sessions: HashMap<DeviceId, Attached>,
    /// For each device, the attached devices whose netmap holds it.
    watchers: HashMap<DeviceId, HashSet<DeviceId>>,
    /// Links to other replicas, by transport peer.
    links: HashMap<PeerAddr, Link>,
    /// Identified links, by replica.
    replicas: HashMap<ReplicaId, PeerAddr>,
    /// Devices whose session another replica holds.
    directory: HashMap<DeviceId, ReplicaId>,
    /// Endpoints of devices whose session another replica holds.
    remote_endpoints: HashMap<DeviceId, Vec<SocketAddr>>,
}

/// One link to another replica: its outgoing queue, and who it is once its
/// hello arrived.
#[derive(Debug)]
struct Link {
    replica: Option<ReplicaId>,
    out: mpsc::Sender<ReplicaMessage>,
}

#[derive(Debug)]
struct Attached {
    session: SessionId,
    mailbox: Arc<Mailbox>,
    endpoints: Vec<SocketAddr>,
    peers: BTreeSet<DeviceId>,
}

/// What the router leaves for one session: queued messages, the latest
/// endpoints of its peers (coalesced, so a busy peer never fills the
/// queue), whether its netmap may have changed and whether a newer session
/// of the device replaced it.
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

    /// Whether the netmap may have changed since the last call.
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

    /// Tells the sessions of the `affected` devices that their netmap may
    /// have changed; each syncs once it gets to it. Returns how many were
    /// told.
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
    /// was replaced and ends.
    pub(super) fn attach(&self, device: DeviceId, session: SessionId, mailbox: Arc<Mailbox>) {
        let mut state = self.lock();
        // A session here supersedes what another replica said about it.
        state.directory.remove(&device);
        state.remote_endpoints.remove(&device);
        let previous = state.sessions.insert(
            device,
            Attached {
                session,
                mailbox,
                endpoints: Vec::new(),
                peers: BTreeSet::new(),
            },
        );
        if let Some(previous) = previous {
            state.unwatch(device, &previous.peers);
            previous.mailbox.replace();
        }
        state.broadcast(&ReplicaMessage::Sessions {
            attached: vec![device],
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
        let Some(attached) = state.sessions.remove(&device) else {
            return;
        };
        state.unwatch(device, &attached.peers);
        if !attached.endpoints.is_empty() {
            state.post_to_watchers(device, &[]);
        }
        state.broadcast(&ReplicaMessage::Sessions {
            attached: Vec::new(),
            detached: vec![device],
        });
    }

    /// Records the peers in the netmap `session` last sent and queues the
    /// known endpoints of the peers it did not have before.
    pub(super) fn set_peers(
        &self,
        device: DeviceId,
        session: SessionId,
        peers: &BTreeSet<DeviceId>,
    ) {
        let mut state = self.lock();
        let Some(attached) = state
            .sessions
            .get_mut(&device)
            .filter(|attached| attached.session == session)
        else {
            return;
        };
        let old = mem::replace(&mut attached.peers, peers.clone());
        let mailbox = Arc::clone(&attached.mailbox);
        let own = attached.endpoints.clone();
        let removed: BTreeSet<DeviceId> = old.difference(peers).copied().collect();
        mailbox.forget_endpoints(&removed);
        state.unwatch(device, &removed);
        let mut remote = BTreeSet::new();
        for &peer in peers.difference(&old) {
            state.watchers.entry(peer).or_default().insert(device);
            if let Some(endpoints) = state
                .endpoints_of(peer)
                .filter(|endpoints| !endpoints.is_empty())
            {
                mailbox.post_endpoints(peer, endpoints.to_vec());
            }
            if let Some(&replica) = state.directory.get(&peer) {
                remote.insert(replica);
            }
        }
        // The replicas of new remote peers learn this device's endpoints.
        if !own.is_empty() {
            for replica in remote {
                state.send_endpoints(replica, device, &own);
            }
        }
    }

    /// Stores what `device` reported and queues it for every session whose
    /// netmap holds the device.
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
        let peers = attached.peers.clone();
        state.post_to_watchers(device, endpoints);
        for replica in state.replicas_holding(&peers) {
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

    /// The endpoints known for `device`, wherever its session is.
    fn endpoints_of(&self, device: DeviceId) -> Option<&[SocketAddr]> {
        match self.sessions.get(&device) {
            Some(attached) => Some(&attached.endpoints),
            None => self.remote_endpoints.get(&device).map(Vec::as_slice),
        }
    }

    /// Stops counting `device` as a watcher of `peers`.
    fn unwatch(&mut self, device: DeviceId, peers: &BTreeSet<DeviceId>) {
        for peer in peers {
            if let Some(watchers) = self.watchers.get_mut(peer) {
                watchers.remove(&device);
                if watchers.is_empty() {
                    self.watchers.remove(peer);
                }
            }
        }
    }

    fn post_to_watchers(&self, device: DeviceId, endpoints: &[SocketAddr]) {
        let Some(watchers) = self.watchers.get(&device) else {
            return;
        };
        for watcher in watchers {
            if let Some(attached) = self.sessions.get(watcher) {
                attached.mailbox.post_endpoints(device, endpoints.to_vec());
            }
        }
    }
}
