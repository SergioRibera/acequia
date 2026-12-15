//! Which device's session this replica holds, and the paths messages take
//! to it: [`Router::deliver`] for any message, and the endpoint registry,
//! which pushes a device's underlay endpoints to the sessions whose netmap
//! holds it.
//!
//! Endpoints live here and nowhere else: in memory, for as long as the
//! reporting session lasts. They are never written to the database or
//! logged.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::mem;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use acequia_core::DeviceId;
use acequia_core::control::ServerMessage;
use tokio::sync::{Notify, mpsc};

use super::session::{Input, SessionId};
use crate::Affected;

/// Why [`Router::deliver`] could not hand a message over.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DeliverError {
    /// No session of the device on this replica.
    #[error("the device has no session here")]
    Offline,
    /// The session's queue is full or it is closing.
    #[error("the device's session is not accepting messages")]
    Overloaded,
}

/// Routes messages to the device sessions of this replica.
#[derive(Debug, Default)]
pub struct Router {
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    sessions: HashMap<DeviceId, Attached>,
    /// For each device, the attached devices whose netmap holds it.
    watchers: HashMap<DeviceId, HashSet<DeviceId>>,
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
    /// Hands `message` to the session of `device`, which sends it to the
    /// node in order with everything else it sends.
    ///
    /// # Errors
    ///
    /// [`DeliverError::Offline`] when this replica holds no session of the
    /// device, [`DeliverError::Overloaded`] when its queue is full.
    pub fn deliver(&self, device: DeviceId, message: ServerMessage) -> Result<(), DeliverError> {
        let state = self.lock();
        let attached = state.sessions.get(&device).ok_or(DeliverError::Offline)?;
        let inbox = attached
            .mailbox
            .inbox
            .upgrade()
            .ok_or(DeliverError::Offline)?;
        inbox
            .try_send(Input::Push(Box::new(message)))
            .map_err(|_| DeliverError::Overloaded)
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
        let removed: BTreeSet<DeviceId> = old.difference(peers).copied().collect();
        mailbox.forget_endpoints(&removed);
        state.unwatch(device, &removed);
        for &peer in peers.difference(&old) {
            state.watchers.entry(peer).or_default().insert(device);
            if let Some(endpoints) = state
                .sessions
                .get(&peer)
                .map(|online| &online.endpoints)
                .filter(|endpoints| !endpoints.is_empty())
            {
                mailbox.post_endpoints(peer, endpoints.clone());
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
        state.post_to_watchers(device, endpoints);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl State {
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
