//! Links to the other replicas of the organization.
//!
//! Each link opens with both sides sending [`ReplicaMessage::Hello`] with
//! the devices whose sessions they hold, then [`ReplicaMessage::Sessions`]
//! as sessions come and go. From that, every replica keeps a directory of
//! the devices held elsewhere: [`Router::deliver`] forwards to them. A
//! replica whose sessions watch a device held elsewhere (a netmap peer or
//! an on-demand pair) sends [`ReplicaMessage::Watch`] to the replica holding
//! it, which then sends that device's endpoints whenever they change, until
//! [`ReplicaMessage::Unwatch`]. Watching is directional, so endpoints flow
//! exactly to the replicas that asked. The receiving replica keeps the
//! latest endpoints of each watched remote device in memory and pushes them
//! to its sessions exactly as for its own devices.
//!
//! A full queue drops the link (it reconnects and starts over with a
//! hello); a link that goes down forgets everything its replica said, and
//! the sessions watching those devices are told they have no endpoints.

use std::net::SocketAddr;

use acequia_core::DeviceId;
use acequia_core::control::{PeerEndpoints, ReplicaId, ReplicaMessage, SessionClaim};
use tokio::sync::mpsc;
use zudp::PeerAddr;

use super::{Link, Router, State};

/// Messages queued per link before it counts as stuck and is dropped.
pub(in crate::server) const LINK_QUEUE: usize = 1_024;

/// Devices per [`ReplicaMessage::Watch`], so one stays far below a frame.
const WATCH_BATCH: usize = 4_096;

impl Router {
    /// A link's transport is up: queue this replica's hello on `out`.
    pub(in crate::server) fn link_up(&self, peer: PeerAddr, out: mpsc::Sender<ReplicaMessage>) {
        let mut state = self.lock();
        let hello = ReplicaMessage::Hello {
            replica: self.me,
            sessions: state
                .sessions
                .iter()
                .map(|(&device, attached)| SessionClaim {
                    device,
                    since: attached.since,
                })
                .collect(),
        };
        if out.try_send(hello).is_ok() {
            state.links.insert(peer, Link { replica: None, out });
        }
    }

    /// A link's transport is gone.
    pub(in crate::server) fn link_down(&self, peer: PeerAddr) {
        self.lock().drop_link(peer);
    }

    /// Whether a link to `replica` is up and identified.
    pub(in crate::server) fn is_linked(&self, replica: ReplicaId) -> bool {
        self.lock().replicas.contains_key(&replica)
    }

    /// Links to other replicas up and identified.
    #[must_use]
    pub fn links(&self) -> usize {
        self.lock().replicas.len()
    }

    /// Takes a message from the link with `peer`.
    pub(in crate::server) fn link_message(&self, peer: PeerAddr, message: ReplicaMessage) {
        let mut state = self.lock();
        let Some(link) = state.links.get_mut(&peer) else {
            return;
        };
        let from = link.replica;
        match (from, message) {
            (None, ReplicaMessage::Hello { replica, sessions }) => {
                if replica == self.me {
                    // Dialed itself through its own registered address.
                    state.drop_link(peer);
                    return;
                }
                link.replica = Some(replica);
                if let Some(old) = state.replicas.insert(replica, peer)
                    && old != peer
                {
                    state.drop_link(old);
                }
                tracing::info!(%replica, sessions = sessions.len(), "replica linked");
                state.remote_attached_all(replica, &sessions);
            }
            (Some(replica), ReplicaMessage::Sessions { attached, detached }) => {
                for &device in &detached {
                    state.remote_detached(replica, device);
                }
                state.remote_attached_all(replica, &attached);
            }
            (Some(replica), ReplicaMessage::Endpoints(PeerEndpoints { peer, endpoints })) => {
                state.remote_endpoints(replica, peer, endpoints);
            }
            (Some(replica), ReplicaMessage::Watch { devices }) => {
                let mut due = Vec::new();
                for device in devices {
                    let Some(attached) = state.sessions.get(&device) else {
                        continue;
                    };
                    if !attached.endpoints.is_empty() {
                        due.push((device, attached.endpoints.clone()));
                    }
                    state
                        .remote_watchers
                        .entry(device)
                        .or_default()
                        .insert(replica);
                }
                for (device, endpoints) in due {
                    state.send_endpoints(replica, device, &endpoints);
                }
            }
            (Some(replica), ReplicaMessage::Unwatch { devices }) => {
                for device in devices {
                    if let Some(watchers) = state.remote_watchers.get_mut(&device) {
                        watchers.remove(&replica);
                        if watchers.is_empty() {
                            state.remote_watchers.remove(&device);
                        }
                    }
                }
            }
            (Some(_), ReplicaMessage::Deliver { device, message }) => {
                if let Err(error) = state.deliver_local(device, *message) {
                    tracing::debug!(%device, %error, "message from another replica not delivered");
                }
            }
            (Some(replica), ReplicaMessage::Hello { .. }) => {
                tracing::warn!(%replica, "second hello on a replica link; dropping it");
                state.drop_link(peer);
            }
            (None, _) => {
                tracing::warn!("replica link spoke before its hello; dropping it");
                state.drop_link(peer);
            }
        }
    }
}

impl State {
    /// Queues `message` on the link to `replica`. A full or closed queue
    /// drops the link; says whether the message was queued.
    pub(super) fn send(&mut self, replica: ReplicaId, message: ReplicaMessage) -> bool {
        let Some(&peer) = self.replicas.get(&replica) else {
            return false;
        };
        let queued = self
            .links
            .get(&peer)
            .is_some_and(|link| link.out.try_send(message).is_ok());
        if !queued {
            tracing::warn!(%replica, "replica link queue full; dropping the link");
            self.drop_link(peer);
        }
        queued
    }

    /// Queues `message` on every identified link.
    pub(super) fn broadcast(&mut self, message: &ReplicaMessage) {
        let replicas: Vec<ReplicaId> = self.replicas.keys().copied().collect();
        for replica in replicas {
            self.send(replica, message.clone());
        }
    }

    pub(super) fn send_endpoints(
        &mut self,
        replica: ReplicaId,
        device: DeviceId,
        endpoints: &[SocketAddr],
    ) {
        let message = ReplicaMessage::Endpoints(PeerEndpoints {
            peer: device,
            endpoints: endpoints.to_vec(),
        });
        self.send(replica, message);
    }

    /// `replica` holds sessions of `devices` now; the ones sessions here
    /// watch are asked for, in batches.
    fn remote_attached_all(&mut self, replica: ReplicaId, claims: &[SessionClaim]) {
        let mut watched = Vec::new();
        for &SessionClaim { device, since } in claims {
            if !self.remote_attached(replica, device, since) {
                continue;
            }
            if self.watchers.contains_key(&device) {
                watched.push(device);
            }
        }
        for batch in watched.chunks(WATCH_BATCH) {
            self.send(
                replica,
                ReplicaMessage::Watch {
                    devices: batch.to_vec(),
                },
            );
        }
    }

    /// `replica` holds a session of `device` that attached at `since`.
    /// Returns whether the claim was taken: a session here that attached
    /// later is the live one, and the claim is a stale session the other
    /// replica has not noticed ended yet (it drops it when this replica's
    /// own claim reaches it).
    fn remote_attached(&mut self, replica: ReplicaId, device: DeviceId, since: u64) -> bool {
        if self
            .sessions
            .get(&device)
            .is_some_and(|local| local.since >= since)
        {
            return false;
        }
        // The node moved: a session of it here is stale.
        if let Some(local) = self.take_session(device) {
            local.mailbox.replace();
        }
        let previous = self.directory.insert(device, replica);
        if previous != Some(replica)
            && self
                .remote_endpoints
                .remove(&device)
                .is_some_and(|endpoints| !endpoints.is_empty())
        {
            self.post_to_watchers(device, &[]);
        }
        true
    }

    /// `replica` no longer holds a session of `device`. Ignored when the
    /// device has since attached elsewhere.
    fn remote_detached(&mut self, replica: ReplicaId, device: DeviceId) {
        if self.directory.get(&device) != Some(&replica) {
            return;
        }
        self.directory.remove(&device);
        if self
            .remote_endpoints
            .remove(&device)
            .is_some_and(|endpoints| !endpoints.is_empty())
        {
            self.post_to_watchers(device, &[]);
        }
    }

    fn remote_endpoints(
        &mut self,
        replica: ReplicaId,
        device: DeviceId,
        endpoints: Vec<SocketAddr>,
    ) {
        if self.directory.get(&device) != Some(&replica)
            || !self.watchers.contains_key(&device)
            || self.remote_endpoints.get(&device) == Some(&endpoints)
        {
            return;
        }
        self.post_to_watchers(device, &endpoints);
        self.remote_endpoints.insert(device, endpoints);
    }

    /// Forgets the link with `peer` and everything its replica said.
    /// Dropping its queue ends its writer, which closes the transport.
    pub(super) fn drop_link(&mut self, peer: PeerAddr) {
        let Some(link) = self.links.remove(&peer) else {
            return;
        };
        let Some(replica) = link.replica else {
            return;
        };
        if self.replicas.get(&replica) != Some(&peer) {
            return;
        }
        self.replicas.remove(&replica);
        tracing::info!(%replica, "replica link down");
        let held: Vec<DeviceId> = self
            .directory
            .iter()
            .filter(|(_, holder)| **holder == replica)
            .map(|(&device, _)| device)
            .collect();
        for device in held {
            self.remote_detached(replica, device);
        }
        self.remote_watchers.retain(|_, watchers| {
            watchers.remove(&replica);
            !watchers.is_empty()
        });
    }
}
