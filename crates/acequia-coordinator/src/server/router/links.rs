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
//! Endpoints never take a place in that queue: they are coalesced per link
//! ([`LinkEndpoints`], the latest per device) and sent after whatever was
//! queued before them, so devices that move often, or a watch naming
//! thousands of devices, cannot fill it.

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};

use acequia_core::DeviceId;
use acequia_core::control::{PeerEndpoints, ReplicaId, ReplicaMessage, SessionClaim};
use tokio::sync::{Notify, mpsc};
use zudp::PeerAddr;

use super::{Link, Router, State};
use crate::limits::SharedLimits;

/// Messages queued per link before it counts as stuck and is dropped. A
/// session that attaches is two: the session, and its key on the relay.
pub(in crate::server) const LINK_QUEUE: usize = 2_048;

/// Devices per [`ReplicaMessage::Watch`], so one stays far below a frame.
const WATCH_BATCH: usize = 4_096;

/// Sessions per message, so one stays far below a frame.
const CLAIMS_BATCH: usize = 4_096;

/// Callers per [`ReplicaMessage::Spent`], so one stays far below a frame.
const SPENT_BATCH: usize = 1_024;

/// Endpoints due on one link, the latest per device, shared between the
/// router and the link's writer.
#[derive(Debug, Default)]
pub(in crate::server) struct LinkEndpoints {
    due: Mutex<BTreeMap<DeviceId, Vec<SocketAddr>>>,
    ready: Notify,
}

impl LinkEndpoints {
    /// Completes when endpoints were left since the last call.
    pub(in crate::server) async fn ready(&self) {
        self.ready.notified().await;
    }

    /// Takes the endpoints due, as messages for the link.
    pub(in crate::server) fn take(&self) -> Vec<ReplicaMessage> {
        std::mem::take(&mut *self.lock())
            .into_iter()
            .map(|(peer, endpoints)| ReplicaMessage::Endpoints(PeerEndpoints { peer, endpoints }))
            .collect()
    }

    /// Devices with endpoints due.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().len()
    }

    fn post(&self, device: DeviceId, endpoints: &[SocketAddr]) {
        self.lock().insert(device, endpoints.to_vec());
        self.ready.notify_one();
    }

    /// Drops what is due for `device`, whose session left: endpoints sent
    /// after the replica heard it left would be ignored anyway, and once it
    /// attaches again its new session reports its own.
    fn forget(&self, device: DeviceId) {
        self.lock().remove(&device);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, BTreeMap<DeviceId, Vec<SocketAddr>>> {
        self.due.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What the router leaves for a link's writers.
#[derive(Debug)]
pub(in crate::server) struct LinkQueues {
    /// Reliable messages, in order.
    pub(in crate::server) out: mpsc::Sender<ReplicaMessage>,
    /// Endpoints due, sent after what `out` holds.
    pub(in crate::server) endpoints: Arc<LinkEndpoints>,
    /// Relayed frames, sent as unreliable datagrams; dropped when full.
    pub(in crate::server) relayed: mpsc::Sender<ReplicaMessage>,
}

impl Router {
    /// A link's transport is up: queues this replica's hello, and who uses
    /// its relay.
    pub(in crate::server) fn link_up(&self, peer: PeerAddr, queues: LinkQueues) {
        let LinkQueues {
            out,
            endpoints,
            relayed,
        } = queues;
        let mut state = self.lock();
        let claims: Vec<SessionClaim> = state
            .sessions
            .iter()
            .map(|(&device, attached)| SessionClaim {
                device,
                since: attached.since,
            })
            .collect();
        let mut batches = claims.chunks(CLAIMS_BATCH).map(<[SessionClaim]>::to_vec);
        let hello = ReplicaMessage::Hello {
            replica: self.me,
            sessions: batches.next().unwrap_or_default(),
        };
        let more = batches.map(|attached| ReplicaMessage::Sessions {
            attached,
            detached: Vec::new(),
        });
        let opened = std::iter::once(hello)
            .chain(more)
            .chain(state.relay_clients())
            .all(|message| out.try_send(message).is_ok());
        if opened {
            state.links.insert(
                peer,
                Link {
                    replica: None,
                    out,
                    endpoints,
                    relayed,
                    relay_keys: HashMap::new(),
                },
            );
        }
    }

    /// What the replicas count together.
    pub(crate) const fn limits(&self) -> &SharedLimits {
        &self.limits
    }

    /// Tells the other replicas what was spent here since the last call.
    pub(in crate::server) fn share_spent(&self) {
        let spent = self.limits.take();
        if spent.is_empty() {
            return;
        }
        let mut state = self.lock();
        for batch in spent.chunks(SPENT_BATCH) {
            state.broadcast(&ReplicaMessage::Spent(batch.to_vec()));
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
            (Some(_), ReplicaMessage::Spent(spent)) => self.limits.spent_elsewhere(&spent),
            (Some(_), ReplicaMessage::RelayClients { attached, detached }) => {
                for key in &detached {
                    link.relay_keys.remove(key);
                }
                link.relay_keys
                    .extend(attached.iter().map(|client| (client.key, client.device)));
            }
            // Relayed traffic is taken by the relay, not here
            // (`Router::relay_verdict`).
            (
                Some(_),
                ReplicaMessage::Relayed(_)
                | ReplicaMessage::RelayIntroduce(_)
                | ReplicaMessage::RelayUnreachable { .. },
            ) => {}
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
        self.replicas
            .get(&replica)
            .copied()
            .is_some_and(|peer| self.send_to(peer, message))
    }

    /// [`State::send`] on the link with `peer`.
    fn send_to(&mut self, peer: PeerAddr, message: ReplicaMessage) -> bool {
        let Some(link) = self.links.get(&peer) else {
            return false;
        };
        if link.out.try_send(message).is_ok() {
            return true;
        }
        tracing::warn!(replica = ?link.replica, "replica link queue full; dropping the link");
        self.drop_link(peer);
        false
    }

    /// Queues `message` on every link, after its hello. A link whose other
    /// side did not say who it is yet gets it too: the hello it was sent
    /// may already miss what `message` says.
    pub(super) fn broadcast(&mut self, message: &ReplicaMessage) {
        let peers: Vec<PeerAddr> = self.links.keys().copied().collect();
        for peer in peers {
            self.send_to(peer, message.clone());
        }
    }

    pub(super) fn send_endpoints(
        &mut self,
        replica: ReplicaId,
        device: DeviceId,
        endpoints: &[SocketAddr],
    ) {
        let link = self
            .replicas
            .get(&replica)
            .and_then(|peer| self.links.get(peer));
        if let Some(link) = link {
            link.endpoints.post(device, endpoints);
        }
    }

    /// Drops the endpoints of `device` still due on any link.
    pub(super) fn forget_due_endpoints(&self, device: DeviceId) {
        for link in self.links.values() {
            link.endpoints.forget(device);
        }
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
        self.latest = self.latest.max(since);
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

#[cfg(test)]
mod tests {
    use acequia_core::OrgId;

    use super::*;
    use crate::server::router::Mailbox;
    use crate::server::session::{Input, SessionId};

    /// A watch naming more devices than the link queue holds, and a device
    /// moving more often than the link drains, keep the link up with one
    /// entry per device.
    #[test]
    fn endpoints_never_fill_a_link_queue() {
        let other = ReplicaId([2; 16]);
        let router = Router::new(ReplicaId([1; 16]));
        let (inbox, _input) = mpsc::channel::<Input>(8);
        let org = OrgId::from([7; 32]);
        let devices: Vec<DeviceId> = (0..LINK_QUEUE * 2)
            .map(|_| DeviceId::random(org).unwrap())
            .collect();
        let at = |port: u16| [SocketAddr::from(([192, 0, 2, 1], port))];
        for (n, &device) in (0u64..).zip(&devices) {
            router.attach(
                device,
                SessionId(n),
                Arc::new(Mailbox::new(inbox.downgrade())),
            );
            router.report(device, SessionId(n), &at(4000));
        }
        // The queue is never drained: the writer is stuck.
        let (out, _queue) = mpsc::channel(LINK_QUEUE);
        let (relayed, _frames) = mpsc::channel(1);
        let due = Arc::new(LinkEndpoints::default());
        let peer = PeerAddr::Direct("192.0.2.9:7447".parse().unwrap());
        router.link_up(
            peer,
            LinkQueues {
                out,
                endpoints: Arc::clone(&due),
                relayed,
            },
        );
        router.link_message(
            peer,
            ReplicaMessage::Hello {
                replica: other,
                sessions: Vec::new(),
            },
        );
        router.link_message(
            peer,
            ReplicaMessage::Watch {
                devices: devices.clone(),
            },
        );
        assert!(router.is_linked(other));
        assert_eq!(due.len(), devices.len());

        for port in 0..u16::try_from(LINK_QUEUE * 2).unwrap() {
            router.report(devices[0], SessionId(0), &at(port));
        }
        assert!(router.is_linked(other));
        let sent = due.take();
        assert_eq!(sent.len(), devices.len());
        let last = at(u16::try_from(LINK_QUEUE * 2 - 1).unwrap()).to_vec();
        assert!(sent.iter().any(|message| matches!(
            message,
            ReplicaMessage::Endpoints(PeerEndpoints { peer, endpoints })
                if *peer == devices[0] && *endpoints == last
        )));
    }

    /// A router linked to another replica that says it holds `device`
    /// since `since`, and what the link sends.
    fn linked(device: DeviceId, since: u64) -> (Router, PeerAddr, mpsc::Receiver<ReplicaMessage>) {
        let router = Router::new(ReplicaId([1; 16]));
        let (out, queue) = mpsc::channel(LINK_QUEUE);
        let peer = PeerAddr::Direct("192.0.2.9:7447".parse().unwrap());
        let (relayed, _frames) = mpsc::channel(1);
        router.link_up(
            peer,
            LinkQueues {
                out,
                endpoints: Arc::new(LinkEndpoints::default()),
                relayed,
            },
        );
        router.link_message(
            peer,
            ReplicaMessage::Hello {
                replica: ReplicaId([2; 16]),
                sessions: vec![SessionClaim { device, since }],
            },
        );
        (router, peer, queue)
    }

    /// The node left a replica whose clock is an hour ahead: its session is
    /// here, and that replica hears so.
    #[test]
    fn a_clock_ahead_does_not_keep_a_device_that_moved() {
        let device = DeviceId::random(OrgId::from([7; 32])).unwrap();
        let ahead = super::super::now_millis() + 3_600_000;
        let (router, peer, mut queue) = linked(device, ahead);
        assert!(router.is_online_elsewhere(device));
        let (inbox, _input) = mpsc::channel::<Input>(8);
        router.attach(
            device,
            SessionId(1),
            Arc::new(Mailbox::new(inbox.downgrade())),
        );
        let mut claimed = None;
        while let Ok(message) = queue.try_recv() {
            if let ReplicaMessage::Sessions { attached, .. } = message {
                claimed = attached.first().map(|claim| claim.since);
            }
        }
        assert!(claimed.unwrap() > ahead);
        // Said again before it hears of the move: stale.
        router.link_message(
            peer,
            ReplicaMessage::Sessions {
                attached: vec![SessionClaim {
                    device,
                    since: ahead,
                }],
                detached: Vec::new(),
            },
        );
        assert!(router.is_online(device));
    }

    #[test]
    fn a_link_opens_with_every_session_in_batches() {
        let router = Router::new(ReplicaId([1; 16]));
        let (inbox, _input) = mpsc::channel::<Input>(8);
        let count = CLAIMS_BATCH * 2 + 1;
        for n in 0..count {
            router.attach(
                DeviceId::random(OrgId::from([7; 32])).unwrap(),
                SessionId(u64::try_from(n).unwrap()),
                Arc::new(Mailbox::new(inbox.downgrade())),
            );
        }
        let (out, mut queue) = mpsc::channel(LINK_QUEUE);
        let (relayed, _frames) = mpsc::channel(1);
        router.link_up(
            PeerAddr::Direct("192.0.2.9:7447".parse().unwrap()),
            LinkQueues {
                out,
                endpoints: Arc::new(LinkEndpoints::default()),
                relayed,
            },
        );
        let mut sizes = Vec::new();
        while let Ok(message) = queue.try_recv() {
            sizes.push(match message {
                ReplicaMessage::Hello { sessions, .. } => sessions.len(),
                ReplicaMessage::Sessions { attached, .. } => attached.len(),
                other => panic!("{other:?}"),
            });
        }
        assert_eq!(sizes, [CLAIMS_BATCH, CLAIMS_BATCH, 1]);
    }

    /// A session that attaches between this replica's hello and the other's
    /// is in neither: it is announced after the hello.
    #[test]
    fn a_link_hears_of_sessions_from_before_the_other_side_said_who_it_is() {
        let router = Router::new(ReplicaId([1; 16]));
        let (inbox, _input) = mpsc::channel::<Input>(8);
        let device = DeviceId::random(OrgId::from([7; 32])).unwrap();
        let (out, mut queue) = mpsc::channel(LINK_QUEUE);
        let peer = PeerAddr::Direct("192.0.2.9:7447".parse().unwrap());
        let (relayed, _frames) = mpsc::channel(1);
        router.link_up(
            peer,
            LinkQueues {
                out,
                endpoints: Arc::new(LinkEndpoints::default()),
                relayed,
            },
        );
        router.attach(
            device,
            SessionId(1),
            Arc::new(Mailbox::new(inbox.downgrade())),
        );
        let ReplicaMessage::Hello { sessions, .. } = queue.try_recv().unwrap() else {
            panic!("the hello goes first");
        };
        assert_eq!(sessions.len(), 0);
        let ReplicaMessage::Sessions { attached, .. } = queue.try_recv().unwrap() else {
            panic!("the session is not announced");
        };
        assert_eq!(attached[0].device, device);
    }
}
