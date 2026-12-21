//! The node's effective view: the held netmap plus its on-demand pairs.
//!
//! The held netmap is what the session applies deltas to and what is
//! persisted; it never contains on-demand peers. Everything that moves
//! packets or answers names (engine, filter, aliases, routes, DNS records,
//! data plane allowlist, peer list) works from the effective view instead:
//! the netmap's peers and rules, plus every on-demand peer the netmap does
//! not hold, plus the per-device inbound rules of the pairs whose peer
//! connected in. Each change reports which peers it touched
//! ([`ViewChanges`]), so consumers move in time proportional to it.
//!
//! Without pairs the view is the held netmap itself (one shared copy);
//! the first pair copies it, and the view is shared again once the last
//! pair ends.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use acequia_core::control::{Incoming, OnDemand, OnDemandPeer};
use acequia_core::{DeviceId, InboundRule, Netmap, OutboundMode, PeerChanges};

/// What one change did to the effective view.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct ViewChanges {
    /// The view was rebuilt from a snapshot: consumers rebuild too and
    /// `peers` is empty.
    pub rebuilt: bool,
    /// Peers added or whose entry changed, and peers removed.
    pub peers: PeerChanges,
    /// The rule set changed.
    pub rules: bool,
    /// The netmap changed (version, DNS settings, outbound mode).
    pub netmap: bool,
}

impl ViewChanges {
    /// Whether nothing changed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.rebuilt
            && !self.rules
            && !self.netmap
            && self.peers.upserted.is_empty()
            && self.peers.removed.is_empty()
    }
}

/// The held netmap, the on-demand pairs and the view merged from them.
#[derive(Debug, Default)]
pub struct EffectiveView {
    held: Option<Arc<Netmap>>,
    pairs: BTreeMap<DeviceId, OnDemandPeer>,
    view: Option<Arc<Netmap>>,
}

impl EffectiveView {
    /// The netmap as the session holds it (the delta base, persisted).
    #[must_use]
    pub fn held(&self) -> Option<&Arc<Netmap>> {
        self.held.as_ref()
    }

    /// The netmap plus the on-demand pairs; `None` before the first
    /// netmap.
    #[must_use]
    pub fn view(&self) -> Option<&Netmap> {
        self.view.as_deref()
    }

    /// The on-demand pairs, by peer.
    pub fn pairs(&self) -> impl ExactSizeIterator<Item = &OnDemandPeer> {
        self.pairs.values()
    }

    /// Whether `peer` is in the view only through an on-demand pair.
    #[must_use]
    pub fn is_on_demand(&self, peer: DeviceId) -> bool {
        self.pairs.contains_key(&peer) && !self.in_netmap(peer)
    }

    /// Whether `peer` connected to the node (an inbound pair).
    #[must_use]
    pub fn connected_in(&self, peer: DeviceId) -> bool {
        self.pairs
            .get(&peer)
            .is_some_and(|pair| pair.inbound.is_some())
    }

    /// Whether the node looks peers up instead of holding them.
    #[must_use]
    pub fn is_lazy(&self) -> bool {
        self.held
            .as_ref()
            .is_some_and(|netmap| netmap.outbound == OutboundMode::Lazy)
    }

    /// Forgets everything (logout).
    pub fn clear(&mut self) {
        *self = Self::default();
    }

    /// Applies a netmap from the session: `changes` are the peers its delta
    /// touched, `None` for a snapshot (the view is rebuilt).
    pub fn set_netmap(
        &mut self,
        netmap: Arc<Netmap>,
        changes: Option<&PeerChanges>,
    ) -> ViewChanges {
        let previous = self.held.replace(netmap);
        let Some(netmap) = self.held.clone() else {
            return ViewChanges::default();
        };
        if self.pairs.is_empty()
            && let (Some(changes), Some(previous), Some(view)) = (changes, &previous, &self.view)
            && view.node == netmap.node
        {
            // The view is the netmap: share it and report the delta.
            let out = ViewChanges {
                netmap: true,
                rules: previous.rules != netmap.rules,
                peers: PeerChanges {
                    upserted: changes
                        .upserted
                        .iter()
                        .copied()
                        .filter(|id| netmap.peers.contains_key(id))
                        .collect(),
                    removed: changes
                        .removed
                        .iter()
                        .copied()
                        .filter(|id| !netmap.peers.contains_key(id) && view.peers.contains_key(id))
                        .collect(),
                },
                ..ViewChanges::default()
            };
            self.view = Some(netmap);
            return out;
        }
        let (Some(changes), Some(previous), Some(view)) = (changes, previous, self.view.as_mut())
        else {
            self.rebuild();
            return ViewChanges {
                rebuilt: true,
                ..ViewChanges::default()
            };
        };
        if view.node != netmap.node {
            self.rebuild();
            return ViewChanges {
                rebuilt: true,
                ..ViewChanges::default()
            };
        }
        let view = Arc::make_mut(view);
        view.version = netmap.version;
        view.dns.clone_from(&netmap.dns);
        view.outbound = netmap.outbound;
        view.access.clone_from(&netmap.access);
        view.names.clone_from(&netmap.names);
        let mut out = ViewChanges {
            netmap: true,
            ..ViewChanges::default()
        };
        for &id in &changes.upserted {
            if let Some(peer) = netmap.peers.get(&id) {
                view.peers.insert(id, peer.clone());
                out.peers.upserted.push(id);
            }
        }
        for &id in &changes.removed {
            if netmap.peers.contains_key(&id) {
                continue;
            }
            match self.pairs.get(&id) {
                // Still reachable through its pair: the entry changes source.
                Some(pair) => {
                    view.peers.insert(id, pair.peer.clone());
                    out.peers.upserted.push(id);
                }
                None => {
                    if view.peers.remove(&id).is_some() {
                        out.peers.removed.push(id);
                    }
                }
            }
        }
        if previous.rules != netmap.rules {
            self.merge_rules();
            out.rules = true;
        }
        out
    }

    /// A device connected to the node: it becomes (or stays) an inbound
    /// pair with the rules that admit it.
    pub fn incoming(&mut self, incoming: &Incoming) -> ViewChanges {
        let id = incoming.peer.record.id();
        let outbound = self.pairs.get(&id).is_some_and(|pair| pair.outbound);
        let mut peer = incoming.peer.clone();
        peer.endpoints.clear();
        self.upsert_pairs([OnDemandPeer {
            peer,
            outbound,
            inbound: Some(incoming.rules.clone()),
        }])
    }

    /// Applies the session's report on the pairs.
    pub fn on_demand(&mut self, changes: OnDemand) -> ViewChanges {
        let mut out = self.remove_pairs(&changes.removed);
        let upserted = self.upsert_pairs(changes.upserts);
        out.peers.upserted = upserted.peers.upserted;
        out.peers
            .removed
            .retain(|id| !out.peers.upserted.contains(id));
        out.rules |= upserted.rules;
        out
    }

    /// Adds or updates pairs.
    pub fn upsert_pairs(&mut self, entries: impl IntoIterator<Item = OnDemandPeer>) -> ViewChanges {
        let mut out = ViewChanges::default();
        for mut entry in entries {
            if !entry.outbound && entry.inbound.is_none() {
                out.rules |= self.drop_pair(entry.peer.record.id(), &mut out.peers);
                continue;
            }
            entry.peer.endpoints.clear();
            let id = entry.peer.record.id();
            let rules_before = self.pairs.get(&id).and_then(|pair| pair.inbound.clone());
            out.rules |= rules_before != entry.inbound;
            if !self.in_netmap(id)
                && let Some(view) = self.view.as_mut()
            {
                let changed = view
                    .peers
                    .get(&id)
                    .is_none_or(|held| !same_entry(held, &entry));
                if changed {
                    Arc::make_mut(view).peers.insert(id, entry.peer.clone());
                    out.peers.upserted.push(id);
                }
            }
            self.pairs.insert(id, entry);
        }
        if out.rules {
            self.merge_rules();
        }
        out
    }

    /// Ends pairs.
    pub fn remove_pairs(&mut self, peers: &[DeviceId]) -> ViewChanges {
        let mut out = ViewChanges::default();
        for &id in peers {
            out.rules |= self.drop_pair(id, &mut out.peers);
        }
        if self.pairs.is_empty() {
            // Without pairs the view equals the netmap: share it again.
            self.view.clone_from(&self.held);
        } else if out.rules {
            self.merge_rules();
        }
        out
    }

    /// Drops one pair; says whether it carried rules.
    fn drop_pair(&mut self, id: DeviceId, changes: &mut PeerChanges) -> bool {
        let Some(pair) = self.pairs.remove(&id) else {
            return false;
        };
        if !self.in_netmap(id)
            && let Some(view) = self.view.as_mut()
            && view.peers.contains_key(&id)
        {
            Arc::make_mut(view).peers.remove(&id);
            changes.removed.push(id);
        }
        pair.inbound.is_some()
    }

    fn in_netmap(&self, peer: DeviceId) -> bool {
        self.held
            .as_ref()
            .is_some_and(|netmap| netmap.peers.contains_key(&peer))
    }

    fn rebuild(&mut self) {
        let Some(held) = &self.held else {
            self.view = None;
            return;
        };
        if self.pairs.is_empty() {
            self.view = Some(Arc::clone(held));
            return;
        }
        let mut view = Netmap::clone(held);
        for (&id, pair) in &self.pairs {
            if id != view.node {
                view.peers.entry(id).or_insert_with(|| pair.peer.clone());
            }
        }
        self.view = Some(Arc::new(view));
        self.merge_rules();
    }

    /// The netmap's rules plus those of every inbound pair.
    fn merge_rules(&mut self) {
        let (Some(held), Some(view)) = (&self.held, self.view.as_mut()) else {
            return;
        };
        let mut rules: BTreeSet<InboundRule> = held.rules.clone();
        for rule in self.pairs.values().filter_map(|pair| pair.inbound.as_ref()) {
            rules.extend(rule.iter().copied());
        }
        if view.rules != rules {
            Arc::make_mut(view).rules = rules;
        }
    }
}

/// Whether two entries of one device differ only in endpoints.
fn same_entry(peer: &acequia_core::Peer, entry: &OnDemandPeer) -> bool {
    peer.record == entry.peer.record
        && peer.owner == entry.peer.owner
        && peer.groups == entry.peer.groups
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use acequia_core::{InboundRule, PortRange, Protocol, Subject};

    use super::*;
    use crate::testing::NetmapFixture;

    fn rule(from: DeviceId, port: u16) -> InboundRule {
        InboundRule {
            from: Subject::Device(from),
            protocol: Protocol::Tcp,
            ports: PortRange::single(port),
        }
    }

    fn pair(fx: &NetmapFixture, n: u8, inbound: Option<u16>) -> OnDemandPeer {
        OnDemandPeer {
            peer: fx.peer(n, None, BTreeSet::new()),
            outbound: inbound.is_none(),
            inbound: inbound.map(|port| BTreeSet::from([rule(fx.device(n), port)])),
        }
    }

    /// The view a fresh rebuild gives, to compare incremental moves with.
    fn rebuilt(view: &EffectiveView) -> Netmap {
        let mut fresh = EffectiveView {
            held: view.held.clone(),
            pairs: view.pairs.clone(),
            view: None,
        };
        fresh.rebuild();
        Netmap::clone(&fresh.view.unwrap())
    }

    #[test]
    fn pairs_merge_into_the_view_and_leave_the_held_netmap_alone() {
        let fx = NetmapFixture::default();
        let node = fx.device(0);
        let mut view = EffectiveView::default();
        // Pairs before the first netmap wait for it.
        let early = view.upsert_pairs([pair(&fx, 5, Some(22))]);
        assert_eq!(early.peers.upserted.len(), 0);
        assert!(view.view().is_none());

        let netmap = Arc::new(fx.netmap(node, &[1, 2]));
        let changes = view.set_netmap(Arc::clone(&netmap), None);
        assert!(changes.rebuilt);
        let merged = view.view().unwrap();
        assert_eq!(merged.peers.len(), 3);
        assert!(merged.rules.contains(&rule(fx.device(5), 22)));
        assert_eq!(view.held().unwrap().peers.len(), 2, "held untouched");
        assert!(view.is_on_demand(fx.device(5)));
        assert!(view.connected_in(fx.device(5)));
        assert!(!view.is_on_demand(fx.device(1)));

        // A lookup adds an outbound pair.
        let changes = view.upsert_pairs([pair(&fx, 6, None)]);
        assert_eq!(changes.peers.upserted, [fx.device(6)]);
        assert!(!changes.rules);
        assert_eq!(view.view().unwrap(), &rebuilt(&view));

        // An inbound pair with a peer the netmap holds adds only rules.
        let changes = view.incoming(&Incoming {
            peer: fx.peer(1, None, BTreeSet::new()),
            rules: BTreeSet::from([rule(fx.device(1), 80)]),
        });
        assert_eq!(changes.peers.upserted.len(), 0);
        assert!(changes.rules);
        assert!(!view.is_on_demand(fx.device(1)));
        assert_eq!(view.view().unwrap(), &rebuilt(&view));

        // Removal tears the pair down: peer and rules.
        let changes = view.on_demand(OnDemand {
            upserts: Vec::new(),
            removed: vec![fx.device(5)],
        });
        assert_eq!(changes.peers.removed, [fx.device(5)]);
        assert!(changes.rules);
        let merged = view.view().unwrap();
        assert!(!merged.peers.contains_key(&fx.device(5)));
        assert!(!merged.rules.contains(&rule(fx.device(5), 22)));
        assert_eq!(merged, &rebuilt(&view));
    }

    #[test]
    fn netmap_deltas_keep_pairs_and_follow_the_netmap() {
        let fx = NetmapFixture::default();
        let node = fx.device(0);
        let mut view = EffectiveView::default();
        view.set_netmap(Arc::new(fx.netmap(node, &[1])), None);
        view.upsert_pairs([pair(&fx, 2, Some(22)), pair(&fx, 3, None)]);

        // The netmap gains peer 2 (also a pair) and peer 4, loses peer 1.
        let mut next = fx.netmap(node, &[2, 4]);
        next.version = acequia_core::NetmapVersion(2);
        next.rules.insert(rule(fx.device(4), 443));
        let delta = PeerChanges {
            upserted: vec![fx.device(2), fx.device(4)],
            removed: vec![fx.device(1)],
        };
        let changes = view.set_netmap(Arc::new(next), Some(&delta));
        assert!(!changes.rebuilt);
        assert!(changes.rules);
        assert_eq!(changes.peers.removed, [fx.device(1)]);
        assert_eq!(view.view().unwrap(), &rebuilt(&view));
        assert!(!view.is_on_demand(fx.device(2)), "held by the netmap now");

        // The netmap drops peer 2 again: it stays through its pair.
        let mut last = fx.netmap(node, &[4]);
        last.version = acequia_core::NetmapVersion(3);
        last.names.account = Some("ana".to_owned());
        let delta = PeerChanges {
            upserted: Vec::new(),
            removed: vec![fx.device(2)],
        };
        let changes = view.set_netmap(Arc::new(last), Some(&delta));
        assert_eq!(changes.peers.upserted, [fx.device(2)]);
        assert_eq!(changes.peers.removed.len(), 0);
        let merged = view.view().unwrap();
        assert!(merged.peers.contains_key(&fx.device(2)));
        assert!(merged.rules.contains(&rule(fx.device(2), 22)));
        assert_eq!(merged.names.account.as_deref(), Some("ana"));
        assert_eq!(merged, &rebuilt(&view));
        assert!(view.is_on_demand(fx.device(2)));

        // A pair with neither direction left ends.
        let changes = view.upsert_pairs([OnDemandPeer {
            outbound: false,
            inbound: None,
            ..pair(&fx, 3, None)
        }]);
        assert_eq!(changes.peers.removed, [fx.device(3)]);
        assert_eq!(view.pairs().count(), 1);
    }
}
