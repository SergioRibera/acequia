//! Who may reach whom through the relays: keys and pairs, on this replica
//! and across replicas.
//!
//! A device uses the relay of the replica holding its session. Every replica
//! tells the others the keys its relay serves
//! ([`ReplicaMessage::RelayClients`]), so a frame for a key of another relay
//! goes over the link to that replica, and only to a replica that announced
//! the key.
//!
//! The pair must be related, as on one replica: one device's session watches
//! the other. Each replica knows only what its own sessions watch, so each
//! answers for its half: the frame says whether the sender's session watches
//! the target ([`RelayedFrame::watched`]), and when it does not, the replica
//! of the target relays it only if the target's session watches the sender.
//! A device nobody on this side vouches for does not get that far: its frame
//! leaves this replica only when the target reached it first
//! (`State::relay_callers`). Otherwise it is refused here, as if the target
//! were offline, so waiting for the other replica's answer tells no device
//! whether one it may not reach is connected.

use std::net::SocketAddr;

use acequia_core::control::{RelayClient, RelayIntroduction, RelayedFrame, ReplicaMessage};
use acequia_core::{DeviceId, DevicePublicKey};
use bytes::Bytes;
use tokio::sync::mpsc::error::TrySendError;
use zudp::PeerAddr;

use super::{Router, State};

/// Relayed frames queued per link. A full queue drops frames, as any
/// datagram may be, and never the link.
pub(in crate::server) const RELAY_QUEUE: usize = 1_024;

/// Keys per [`ReplicaMessage::RelayClients`], so one stays far below a
/// frame.
const CLIENTS_BATCH: usize = 4_096;

/// Devices of other replicas one device may answer without watching them; a
/// further one takes another's place, which comes back with its next frame.
const MAX_CALLERS: usize = 4_096;

/// What to do with relayed traffic from another replica.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::server) enum RelayVerdict {
    /// Related devices, and the target uses this relay.
    Deliver,
    /// The sender is told the target is unreachable.
    Refuse,
    /// Not from an identified replica, or not from a device it holds.
    Ignore,
}

/// Where the relay finds the client with a key.
enum Route {
    /// On this relay.
    Here,
    /// On the relay of the replica linked at `peer`.
    There { peer: PeerAddr, watched: bool },
}

/// What came of handing a frame to another replica's relay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::server) enum HandOver {
    /// Queued on its link.
    Queued,
    /// Dropped: the queue is full.
    Dropped,
    /// No linked relay serves the target.
    Unknown,
}

impl Router {
    /// `key` of `device` may use this replica's relay; the device's other
    /// keys that may, and how many keys may in all.
    pub(in crate::server) fn relay_attach(
        &self,
        device: DeviceId,
        key: DevicePublicKey,
    ) -> (Vec<DevicePublicKey>, usize) {
        let mut state = self.lock();
        if state.relay_keys.insert(key, device) != Some(device) {
            state.broadcast(&ReplicaMessage::RelayClients {
                attached: vec![RelayClient { device, key }],
                detached: Vec::new(),
            });
        }
        let mut older = state.relay_keys_of(device);
        older.retain(|held| *held != key);
        (older, state.relay_keys.len())
    }

    /// `key` stops using the relay; `None` when it is not `device`'s,
    /// otherwise how many keys still may.
    pub(in crate::server) fn relay_detach(
        &self,
        device: DeviceId,
        key: DevicePublicKey,
    ) -> Option<usize> {
        let mut state = self.lock();
        if state.relay_keys.get(&key) != Some(&device) {
            return None;
        }
        state.relay_keys.remove(&key);
        state.broadcast(&ReplicaMessage::RelayClients {
            attached: Vec::new(),
            detached: vec![key],
        });
        Some(state.relay_keys.len())
    }

    /// The keys `device` uses this replica's relay with.
    pub(in crate::server) fn relay_keys_of(&self, device: DeviceId) -> Vec<DevicePublicKey> {
        self.lock().relay_keys_of(device)
    }

    /// The devices of `keys` that use this replica's relay, in order, and
    /// how many keys do in all.
    pub(in crate::server) fn relay_devices(
        &self,
        keys: impl Iterator<Item = DevicePublicKey>,
    ) -> (Vec<Option<DeviceId>>, usize) {
        let state = self.lock();
        let devices = keys.map(|key| state.relay_keys.get(&key).copied());
        (devices.collect(), state.relay_keys.len())
    }

    /// Whether a frame from the client `from` of this relay may go to the
    /// client `to`, of this relay or another replica's.
    pub(in crate::server) fn relay_allows(
        &self,
        from: DevicePublicKey,
        to: DevicePublicKey,
    ) -> bool {
        self.lock().route(from, to).is_some()
    }

    /// Hands a frame of a client here to the relay serving `to`.
    pub(in crate::server) fn relay_forward(
        &self,
        from: DevicePublicKey,
        to: DevicePublicKey,
        inner: &Bytes,
    ) -> HandOver {
        self.lock().hand_over(from, to, |watched| {
            ReplicaMessage::Relayed(RelayedFrame {
                from,
                to,
                watched,
                inner: inner.to_vec(),
            })
        })
    }

    /// Asks the relay serving `to` to introduce `from`, seen at `observed`.
    pub(in crate::server) fn relay_introduce(
        &self,
        from: DevicePublicKey,
        to: DevicePublicKey,
        observed: SocketAddr,
    ) -> HandOver {
        self.lock().hand_over(from, to, |watched| {
            ReplicaMessage::RelayIntroduce(RelayIntroduction {
                from,
                to,
                watched,
                observed,
            })
        })
    }

    /// What to do with what the replica at `peer` handed over from its
    /// client `from` for the client `to` of this relay. Nothing taken here
    /// is ever handed to a third replica.
    pub(in crate::server) fn relay_verdict(
        &self,
        peer: PeerAddr,
        from: DevicePublicKey,
        to: DevicePublicKey,
        watched: bool,
    ) -> RelayVerdict {
        let mut state = self.lock();
        let Some(sender) = state.relay_client_at(peer, from) else {
            return RelayVerdict::Ignore;
        };
        let Some(&target) = state.relay_keys.get(&to) else {
            return RelayVerdict::Refuse;
        };
        let watched_back = state.watches(target, sender);
        if sender == target || !state.sessions.contains_key(&target) || !(watched || watched_back) {
            return RelayVerdict::Refuse;
        }
        if watched && !watched_back {
            let callers = state.relay_callers.entry(target).or_default();
            if callers.len() >= MAX_CALLERS && !callers.contains(&sender) {
                callers.pop_first();
            }
            callers.insert(sender);
        }
        RelayVerdict::Deliver
    }

    /// Tells the replica at `peer` that what its client `from` sent to `to`
    /// was not delivered.
    pub(in crate::server) fn relay_refuse(
        &self,
        peer: PeerAddr,
        from: DevicePublicKey,
        to: DevicePublicKey,
    ) {
        let state = self.lock();
        if let Some(link) = state.links.get(&peer) {
            // As lossy as the frame it answers: the next one asks again.
            let _full = link
                .relayed
                .try_send(ReplicaMessage::RelayUnreachable { from, to });
        }
    }

    /// The replica at `peer` did not deliver what `from`, a client here,
    /// sent to `to`: whether the client should hear, because its frames for
    /// `to` still go there.
    pub(in crate::server) fn relay_refused(
        &self,
        peer: PeerAddr,
        from: DevicePublicKey,
        to: DevicePublicKey,
    ) -> bool {
        let mut state = self.lock();
        let (Some(&sender), None) = (state.relay_keys.get(&from), state.relay_keys.get(&to)) else {
            return false;
        };
        let Some(target) = state.relay_client_at(peer, to) else {
            return false;
        };
        if let Some(callers) = state.relay_callers.get_mut(&sender) {
            callers.remove(&target);
        }
        true
    }
}

impl State {
    /// The clients of this relay, as announced on a new link.
    pub(super) fn relay_clients(&self) -> Vec<ReplicaMessage> {
        let clients: Vec<RelayClient> = self
            .relay_keys
            .iter()
            .map(|(&key, &device)| RelayClient { device, key })
            .collect();
        clients
            .chunks(CLIENTS_BATCH)
            .map(|batch| ReplicaMessage::RelayClients {
                attached: batch.to_vec(),
                detached: Vec::new(),
            })
            .collect()
    }

    fn relay_keys_of(&self, device: DeviceId) -> Vec<DevicePublicKey> {
        self.relay_keys
            .iter()
            .filter(|&(_, &of)| of == device)
            .map(|(&key, _)| key)
            .collect()
    }

    /// The device using the relay of the replica at `peer` with `key`: one
    /// that replica announced and whose session it holds.
    fn relay_client_at(&self, peer: PeerAddr, key: DevicePublicKey) -> Option<DeviceId> {
        let link = self.links.get(&peer)?;
        let replica = link.replica?;
        let device = *link.relay_keys.get(&key)?;
        (self.directory.get(&device) == Some(&replica)).then_some(device)
    }

    /// The way from a client here to the client `to`; `None` when nothing
    /// is known of one of them or they are not related.
    fn route(&self, from: DevicePublicKey, to: DevicePublicKey) -> Option<Route> {
        let sender = *self.relay_keys.get(&from)?;
        if let Some(&target) = self.relay_keys.get(&to) {
            return (sender != target && self.related(sender, target)).then_some(Route::Here);
        }
        let (peer, target) = self
            .replicas
            .values()
            .find_map(|&peer| Some((peer, self.relay_client_at(peer, to)?)))?;
        let watched = self.watches(sender, target);
        let called = || {
            self.relay_callers
                .get(&sender)
                .is_some_and(|callers| callers.contains(&target))
        };
        (sender != target && (watched || called())).then_some(Route::There { peer, watched })
    }

    fn hand_over(
        &self,
        from: DevicePublicKey,
        to: DevicePublicKey,
        message: impl FnOnce(bool) -> ReplicaMessage,
    ) -> HandOver {
        let Some(Route::There { peer, watched }) = self.route(from, to) else {
            return HandOver::Unknown;
        };
        let Some(link) = self.links.get(&peer) else {
            return HandOver::Unknown;
        };
        match link.relayed.try_send(message(watched)) {
            Ok(()) => HandOver::Queued,
            Err(TrySendError::Full(_)) => HandOver::Dropped,
            Err(TrySendError::Closed(_)) => HandOver::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::Arc;

    use acequia_core::OrgId;
    use acequia_core::control::{ReplicaId, SessionClaim};
    use tokio::sync::mpsc;

    use super::super::links::{LINK_QUEUE, LinkEndpoints, LinkQueues};
    use super::super::{Mailbox, SessionId};
    use super::*;
    use crate::server::session::Input;

    const FRAME: Bytes = Bytes::from_static(b"sealed");

    fn key(n: u8) -> DevicePublicKey {
        DevicePublicKey::from_bytes([n; 32])
    }

    fn device() -> DeviceId {
        DeviceId::random(OrgId::from([7; 32])).unwrap()
    }

    /// One replica, with the links the test opens by hand.
    struct Replica {
        router: Router,
        inbox: mpsc::Sender<Input>,
        _input: mpsc::Receiver<Input>,
    }

    /// The far end of a link.
    struct Far {
        peer: PeerAddr,
        out: mpsc::Receiver<ReplicaMessage>,
        relayed: mpsc::Receiver<ReplicaMessage>,
    }

    impl Replica {
        fn new() -> Self {
            let (inbox, input) = mpsc::channel(8);
            Self {
                router: Router::new(ReplicaId([1; 16])),
                inbox,
                _input: input,
            }
        }

        /// A session of `device` watching `pairs`, using the relay with
        /// `key`.
        fn attach(&self, device: DeviceId, key: DevicePublicKey, pairs: &[DeviceId]) {
            let mailbox = Arc::new(Mailbox::new(self.inbox.downgrade()));
            self.router.attach(device, SessionId(1), mailbox);
            self.watch(device, pairs);
            self.router.relay_attach(device, key);
        }

        fn watch(&self, device: DeviceId, pairs: &[DeviceId]) {
            let pairs = pairs.iter().copied().collect::<BTreeSet<_>>();
            self.router.set_pairs(device, SessionId(1), pairs);
        }

        fn link(&self, port: u16) -> Far {
            let peer = PeerAddr::Direct(([192, 0, 2, 9], port).into());
            let (out, out_queue) = mpsc::channel(LINK_QUEUE);
            let (relayed, frames) = mpsc::channel(2);
            self.router.link_up(
                peer,
                LinkQueues {
                    out,
                    endpoints: Arc::new(LinkEndpoints::default()),
                    relayed,
                },
            );
            Far {
                peer,
                out: out_queue,
                relayed: frames,
            }
        }

        /// The replica at `far` says it is `id` and holds `clients`.
        fn hello(&self, far: &Far, id: u8, clients: &[(DeviceId, DevicePublicKey)]) {
            let sessions = clients
                .iter()
                .map(|&(device, _)| SessionClaim {
                    device,
                    since: u64::MAX,
                })
                .collect();
            self.router.link_message(
                far.peer,
                ReplicaMessage::Hello {
                    replica: ReplicaId([id; 16]),
                    sessions,
                },
            );
            self.announce(far, clients);
        }

        fn announce(&self, far: &Far, clients: &[(DeviceId, DevicePublicKey)]) {
            let attached = clients
                .iter()
                .map(|&(device, key)| RelayClient { device, key })
                .collect();
            self.router.link_message(
                far.peer,
                ReplicaMessage::RelayClients {
                    attached,
                    detached: Vec::new(),
                },
            );
        }
    }

    fn watched(far: &mut Far) -> bool {
        match far.relayed.try_recv().unwrap() {
            ReplicaMessage::Relayed(frame) => frame.watched,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_frame_goes_to_the_replica_that_announced_the_key() {
        let here = Replica::new();
        let (a, b) = (device(), device());
        here.attach(a, key(1), &[b]);
        let mut first = here.link(1);
        let mut second = here.link(2);
        here.hello(&first, 2, &[]);
        // Held there, but its relay did not say it serves the key: a
        // replica of a release without this, or one without a relay.
        assert!(!here.router.relay_allows(key(1), key(2)));
        here.hello(&second, 3, &[(b, key(2))]);
        assert!(here.router.relay_allows(key(1), key(2)));
        assert_eq!(
            here.router.relay_forward(key(1), key(2), &FRAME),
            HandOver::Queued
        );
        assert!(watched(&mut second));
        assert!(first.relayed.try_recv().is_err());

        // A full queue loses frames, not the link.
        for _ in 0..2 {
            here.router.relay_forward(key(1), key(2), &FRAME);
        }
        assert_eq!(
            here.router.relay_forward(key(1), key(2), &FRAME),
            HandOver::Dropped
        );
        assert_eq!(here.router.links(), 2);

        // Its session moves: the first replica's word on the key counts
        // once it holds the session, and the other's no longer does.
        here.router.link_message(
            first.peer,
            ReplicaMessage::Sessions {
                attached: vec![SessionClaim {
                    device: b,
                    since: u64::MAX,
                }],
                detached: Vec::new(),
            },
        );
        assert!(!here.router.relay_allows(key(1), key(2)));
        here.announce(&first, &[(b, key(2))]);
        here.router.relay_forward(key(1), key(2), &FRAME);
        assert!(watched(&mut first));

        // The replica goes away, and with it its clients.
        here.router.link_down(first.peer);
        assert!(!here.router.relay_allows(key(1), key(2)));
        assert_eq!(
            here.router.relay_forward(key(1), key(2), &FRAME),
            HandOver::Unknown
        );
    }

    #[test]
    fn unrelated_devices_never_leave_the_replica() {
        let here = Replica::new();
        let (a, b, other) = (device(), device(), device());
        // Another session here watches the target, and the target's replica
        // watches the sender for a session of its own: neither is the pair.
        here.attach(a, key(1), &[]);
        here.attach(other, key(3), &[b]);
        let mut far = here.link(1);
        here.hello(&far, 2, &[(b, key(2))]);
        here.router
            .link_message(far.peer, ReplicaMessage::Watch { devices: vec![a] });
        assert!(!here.router.relay_allows(key(1), key(2)));
        assert_eq!(
            here.router
                .relay_introduce(key(1), key(2), ([192, 0, 2, 1], 1).into()),
            HandOver::Unknown
        );
        assert!(far.relayed.try_recv().is_err());
        // Nor is one taken from the other side.
        assert_eq!(
            here.router.relay_verdict(far.peer, key(2), key(1), false),
            RelayVerdict::Refuse
        );
        assert!(!here.router.relay_allows(key(1), key(2)));
    }

    #[test]
    fn a_watched_device_answers_who_reached_it() {
        let here = Replica::new();
        let (a, b) = (device(), device());
        here.attach(a, key(1), &[]);
        let mut far = here.link(1);
        here.hello(&far, 2, &[(b, key(2))]);
        assert!(!here.router.relay_allows(key(1), key(2)));
        // The other replica's session watches the device here.
        assert_eq!(
            here.router.relay_verdict(far.peer, key(2), key(1), true),
            RelayVerdict::Deliver
        );
        here.router.relay_forward(key(1), key(2), &FRAME);
        assert!(!watched(&mut far), "the other side has to check");
        // It no longer does: one refusal, and frames stop here again.
        assert!(here.router.relay_refused(far.peer, key(1), key(2)));
        assert!(!here.router.relay_allows(key(1), key(2)));
    }

    #[test]
    fn a_target_answers_for_its_half_of_the_pair() {
        let here = Replica::new();
        let (a, b) = (device(), device());
        here.attach(a, key(1), &[b]);
        let far = here.link(1);
        here.hello(&far, 2, &[(b, key(2))]);
        let verdict = |from, to| here.router.relay_verdict(far.peer, from, to, false);
        assert_eq!(verdict(key(2), key(1)), RelayVerdict::Deliver);
        here.watch(a, &[]);
        assert_eq!(verdict(key(2), key(1)), RelayVerdict::Refuse);
        // A key nobody here uses, and a session that is gone.
        assert_eq!(verdict(key(2), key(9)), RelayVerdict::Refuse);
        here.watch(a, &[b]);
        here.router.detach(a, SessionId(1));
        assert_eq!(
            here.router.relay_verdict(far.peer, key(2), key(1), true),
            RelayVerdict::Refuse
        );
    }

    #[test]
    fn only_an_identified_replica_hands_frames_over() {
        let here = Replica::new();
        let (a, b) = (device(), device());
        here.attach(a, key(1), &[b]);
        let far = here.link(1);
        let verdict = |from| here.router.relay_verdict(far.peer, from, key(1), true);
        assert_eq!(verdict(key(2)), RelayVerdict::Ignore, "before its hello");
        here.hello(&far, 2, &[(b, key(2))]);
        assert_eq!(verdict(key(2)), RelayVerdict::Deliver);
        assert_eq!(verdict(key(3)), RelayVerdict::Ignore, "a key it never had");
        // The device came here, then its key stopped being served there.
        here.attach(b, key(2), &[]);
        assert_eq!(verdict(key(2)), RelayVerdict::Ignore);
        let stranger = PeerAddr::Direct(([192, 0, 2, 8], 1).into());
        assert_eq!(
            here.router.relay_verdict(stranger, key(2), key(1), true),
            RelayVerdict::Ignore
        );
    }

    #[test]
    fn a_link_hears_of_clients_from_before_and_after_it_opened() {
        let here = Replica::new();
        let (a, b) = (device(), device());
        here.attach(a, key(1), &[]);
        let mut far = here.link(1);
        // Before the other side said who it is.
        here.attach(b, key(2), &[]);
        // A replaced key overlaps with the new one, then goes.
        let (older, clients) = here.router.relay_attach(a, key(3));
        assert_eq!((older, clients), (vec![key(1)], 3));
        assert_eq!(here.router.relay_detach(a, key(1)), Some(2));
        assert_eq!(here.router.relay_detach(b, key(3)), None);

        assert!(matches!(
            far.out.try_recv().unwrap(),
            ReplicaMessage::Hello { .. }
        ));
        let mut sessions = Vec::new();
        let mut keys = BTreeSet::new();
        while let Ok(message) = far.out.try_recv() {
            match message {
                ReplicaMessage::Sessions { attached, .. } => {
                    sessions.extend(attached.iter().map(|claim| claim.device));
                }
                ReplicaMessage::RelayClients { attached, detached } => {
                    keys.extend(attached.iter().map(|client| *client.key.as_bytes()));
                    for key in detached {
                        assert!(keys.remove(key.as_bytes()));
                    }
                }
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(sessions, [b]);
        assert_eq!(keys, BTreeSet::from([[2; 32], [3; 32]]));
    }
}
