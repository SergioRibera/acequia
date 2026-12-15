//! The node's on-demand pairs and its cache of negative lookups. Memory
//! only: nothing here is persisted or logged.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use acequia_core::control::{HeldPair, LookupKey, OnDemandPeer};
use acequia_core::{DeviceId, OrgId, OrgPrefix, Peer};

/// Entries of the negative lookup cache; the oldest is dropped beyond it.
const NEGATIVE_ENTRIES: usize = 1_024;

/// One on-demand pair and when it was last used.
#[derive(Debug)]
struct Pair {
    entry: OnDemandPeer,
    last_used: Instant,
}

/// The pairs the coordinator made for this node, bounded.
#[derive(Debug)]
pub(crate) struct Pairs {
    pairs: BTreeMap<DeviceId, Pair>,
    limit: usize,
    idle: Duration,
}

impl Pairs {
    /// At most `limit` pairs, each dropped after `idle` without use.
    pub(crate) fn new(limit: usize, idle: Duration) -> Self {
        Self {
            pairs: BTreeMap::new(),
            limit: limit.max(1),
            idle,
        }
    }

    /// The pairs to re-declare when authenticating.
    pub(crate) fn held(&self) -> Vec<HeldPair> {
        self.pairs
            .iter()
            .map(|(&peer, pair)| HeldPair {
                peer,
                outbound: pair.entry.outbound,
                inbound: pair.entry.inbound.is_some(),
            })
            .collect()
    }

    pub(crate) fn get(&self, peer: DeviceId) -> Option<&OnDemandPeer> {
        self.pairs.get(&peer).map(|pair| &pair.entry)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.pairs.len()
    }

    /// Stores `entry` as the pair's current state; returns the least
    /// recently used pair evicted to make room, if any.
    pub(crate) fn upsert(&mut self, entry: OnDemandPeer, now: Instant) -> Option<DeviceId> {
        let peer = entry.peer.record.id();
        let evicted = if self.pairs.contains_key(&peer) || self.pairs.len() < self.limit {
            None
        } else {
            let oldest = self
                .pairs
                .iter()
                .min_by_key(|(_, pair)| pair.last_used)
                .map(|(&id, _)| id);
            oldest.inspect(|id| {
                self.pairs.remove(id);
            })
        };
        self.pairs.insert(
            peer,
            Pair {
                entry,
                last_used: now,
            },
        );
        evicted
    }

    /// Removes a pair; says whether it existed.
    pub(crate) fn remove(&mut self, peer: DeviceId) -> bool {
        self.pairs.remove(&peer).is_some()
    }

    /// Records that `peers` carried traffic at `now`.
    pub(crate) fn touch(&mut self, peers: &[DeviceId], now: Instant) {
        for peer in peers {
            if let Some(pair) = self.pairs.get_mut(peer) {
                pair.last_used = pair.last_used.max(now);
            }
        }
    }

    /// Removes and returns the pairs idle since `now - idle`.
    pub(crate) fn sweep(&mut self, now: Instant) -> Vec<DeviceId> {
        let idle = self.idle;
        let stale: Vec<DeviceId> = self
            .pairs
            .iter()
            .filter(|(_, pair)| now.saturating_duration_since(pair.last_used) >= idle)
            .map(|(&id, _)| id)
            .collect();
        for id in &stale {
            self.pairs.remove(id);
        }
        stale
    }

    /// The peer a lookup names, among the pairs.
    pub(crate) fn find(&self, key: &LookupKey, home: OrgId) -> Option<&Peer> {
        self.pairs
            .values()
            .map(|pair| &pair.entry.peer)
            .find(|peer| matches(peer, key, home))
    }
}

/// Whether `peer` is the device `key` names, in organization `home`.
pub(crate) fn matches(peer: &Peer, key: &LookupKey, home: OrgId) -> bool {
    let id = peer.record.id();
    match key {
        LookupKey::Device(device) => id == *device,
        LookupKey::Address(addr) => OrgPrefix::device_address(id) == *addr,
        LookupKey::Name(name) => id.org() == home && peer.record.unverified().name == *name,
    }
}

/// Lookups that found nothing, remembered for a while so a name the
/// coordinator does not know is not asked again on every query.
#[derive(Debug)]
pub(crate) struct NegativeCache {
    entries: HashMap<LookupKey, Instant>,
    ttl: Duration,
}

impl NegativeCache {
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            entries: HashMap::new(),
            ttl,
        }
    }

    /// Whether `key` found nothing less than the TTL ago.
    pub(crate) fn contains(&mut self, key: &LookupKey, now: Instant) -> bool {
        match self.entries.get(key) {
            Some(&at) if now.saturating_duration_since(at) < self.ttl => true,
            Some(_) => {
                self.entries.remove(key);
                false
            }
            None => false,
        }
    }

    pub(crate) fn insert(&mut self, key: LookupKey, now: Instant) {
        if self.entries.len() >= NEGATIVE_ENTRIES && !self.entries.contains_key(&key) {
            let ttl = self.ttl;
            self.entries
                .retain(|_, at| now.saturating_duration_since(*at) < ttl);
            if self.entries.len() >= NEGATIVE_ENTRIES
                && let Some(oldest) = self
                    .entries
                    .iter()
                    .min_by_key(|(_, at)| **at)
                    .map(|(key, _)| key.clone())
            {
                self.entries.remove(&oldest);
            }
        }
        self.entries.insert(key, now);
    }

    /// Forgets every entry: the directory may have changed.
    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use acequia_core::{DeviceName, DevicePublicKey, DeviceRecord, LocalId, OrgSigningKey};

    use super::*;

    fn entry(n: u8) -> OnDemandPeer {
        let key = OrgSigningKey::from_secret(&[4; 32]);
        let record = DeviceRecord {
            id: DeviceId::new(key.public_key().org_id(), LocalId::from([n; 16])),
            name: DeviceName::try_from(format!("dev{n}")).unwrap(),
            public_key: DevicePublicKey::from([n; 32]),
        }
        .sign(&key)
        .unwrap();
        OnDemandPeer {
            peer: Peer {
                record,
                owner: None,
                groups: BTreeSet::new(),
                endpoints: Vec::new(),
            },
            outbound: true,
            inbound: None,
        }
    }

    #[test]
    fn the_least_recently_used_pair_makes_room() {
        let start = Instant::now();
        let mut pairs = Pairs::new(2, Duration::from_secs(60));
        let id = |n: u8| entry(n).peer.record.id();
        assert_eq!(pairs.upsert(entry(1), start), None);
        assert_eq!(pairs.upsert(entry(2), start + Duration::from_secs(1)), None);
        pairs.touch(&[id(1)], start + Duration::from_secs(2));
        assert_eq!(
            pairs.upsert(entry(3), start + Duration::from_secs(3)),
            Some(id(2))
        );
        assert_eq!(pairs.len(), 2);
        // Idle pairs go.
        assert_eq!(pairs.sweep(start + Duration::from_secs(62)), vec![id(1)]);
        assert_eq!(pairs.held().len(), 1);
    }

    #[test]
    fn negative_answers_expire() {
        let start = Instant::now();
        let mut cache = NegativeCache::new(Duration::from_secs(30));
        let key = LookupKey::Name(DeviceName::try_from("ghost").unwrap());
        cache.insert(key.clone(), start);
        assert!(cache.contains(&key, start + Duration::from_secs(29)));
        assert!(!cache.contains(&key, start + Duration::from_secs(30)));
        for n in 0..2_000u16 {
            cache.insert(
                LookupKey::Name(DeviceName::try_from(format!("n{n}")).unwrap()),
                start,
            );
        }
        assert!(cache.entries.len() <= NEGATIVE_ENTRIES);
    }
}
