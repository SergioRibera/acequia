//! Per-node IPv4 aliases. IPv4 is never part of a device's identity: each
//! node gives the devices of its own netmap a local address from
//! `100.64.0.0/10`, translates 1:1 at the tunnel boundary and answers A
//! records with it. The client service owns one [`AliasTable`]; the DNS stub
//! reads it when it rebuilds its records.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use crate::{DeviceId, Netmap, PeerChanges};

const SLOT_CONTEXT: &str = "acequia 2026-12-14 ipv4 alias slot";

/// First address of the alias range, `100.64.0.0`.
const BASE: u32 = u32::from_be_bytes([100, 64, 0, 0]);
/// Prefix length of the alias range.
const PREFIX_LEN: u32 = 10;
/// Addresses in the range (2^22).
const SIZE: u32 = 1 << (32 - PREFIX_LEN);
/// Usable offsets are `1..SIZE - 1`: the all-zeros and all-ones addresses
/// of the range are never handed out.
const USABLE: u32 = SIZE - 2;

/// How long a released alias stays reserved for its last device by default.
pub const DEFAULT_ALIAS_HOLD: Duration = Duration::from_secs(30 * 60);

/// Assigns stable IPv4 aliases from `100.64.0.0/10` to devices.
///
/// - **Stable**: a device's preferred alias is a hash of its [`DeviceId`], so
///   it usually keeps the same alias across restarts of the service.
/// - **No quick reuse**: when a device leaves, its alias is held for it
///   (`hold`, [`DEFAULT_ALIAS_HOLD`] by default). Connections and DNS answers
///   still pointing at the old alias cannot reach a different device; if the
///   device comes back in time it gets the same alias again. Held aliases are
///   reassigned to other devices only when no free address is left.
/// - The network and broadcast addresses of the range and every address
///   passed to [`AliasTable::reserve`] (e.g. the address the DNS stub listens
///   on) are never assigned.
#[derive(Debug)]
pub struct AliasTable {
    by_device: HashMap<DeviceId, Ipv4Addr>,
    by_alias: HashMap<Ipv4Addr, DeviceId>,
    held: HashMap<Ipv4Addr, Held>,
    held_by_device: HashMap<DeviceId, Ipv4Addr>,
    /// Releases in time order; entries whose hold ended early (device came
    /// back, alias stolen) are skipped when popped.
    releases: VecDeque<(Instant, Ipv4Addr)>,
    reserved: Vec<Ipv4Addr>,
    hold: Duration,
}

#[derive(Clone, Copy, Debug)]
struct Held {
    device: DeviceId,
    until: Instant,
}

/// What a [`AliasTable::sync`] changed, for incremental updates of the
/// translation tables.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct AliasChanges {
    /// Devices that got an alias.
    pub assigned: Vec<(DeviceId, Ipv4Addr)>,
    /// Devices that lost their alias (it is now held for them).
    pub released: Vec<(DeviceId, Ipv4Addr)>,
    /// Devices left without an alias because the range is full. They are
    /// still reachable over IPv6.
    pub exhausted: Vec<DeviceId>,
}

impl AliasChanges {
    /// Whether nothing changed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.assigned.is_empty() && self.released.is_empty() && self.exhausted.is_empty()
    }
}

/// Why an address cannot be reserved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AliasError {
    /// The address is outside `100.64.0.0/10`; there is nothing to reserve.
    #[error("{addr} is outside the alias range 100.64.0.0/10")]
    OutOfRange {
        /// The rejected address.
        addr: Ipv4Addr,
    },
    /// The address is already the alias of a device.
    #[error("{addr} is already the alias of device {device}")]
    InUse {
        /// The rejected address.
        addr: Ipv4Addr,
        /// Device holding it.
        device: DeviceId,
    },
}

impl Default for AliasTable {
    fn default() -> Self {
        Self::new(DEFAULT_ALIAS_HOLD)
    }
}

impl AliasTable {
    /// Empty table whose released aliases stay held for `hold`.
    #[must_use]
    pub fn new(hold: Duration) -> Self {
        Self {
            by_device: HashMap::new(),
            by_alias: HashMap::new(),
            held: HashMap::new(),
            held_by_device: HashMap::new(),
            releases: VecDeque::new(),
            reserved: Vec::new(),
            hold,
        }
    }

    /// Whether `addr` lies in `100.64.0.0/10`.
    #[must_use]
    pub fn in_range(addr: Ipv4Addr) -> bool {
        u32::from(addr) >> (32 - PREFIX_LEN) == BASE >> (32 - PREFIX_LEN)
    }

    /// Keeps `addr` out of the assignable pool. Reserving an address that
    /// is held for a departed device ends that hold.
    ///
    /// # Errors
    ///
    /// [`AliasError::OutOfRange`] for addresses outside the range,
    /// [`AliasError::InUse`] when a device currently has it.
    pub fn reserve(&mut self, addr: Ipv4Addr) -> Result<(), AliasError> {
        if !Self::in_range(addr) {
            return Err(AliasError::OutOfRange { addr });
        }
        if let Some(&device) = self.by_alias.get(&addr) {
            return Err(AliasError::InUse { addr, device });
        }
        if let Some(held) = self.held.remove(&addr) {
            self.held_by_device.remove(&held.device);
        }
        if !self.reserved.contains(&addr) {
            self.reserved.push(addr);
        }
        Ok(())
    }

    /// Makes the table hold exactly the node and the peers of `netmap`.
    pub fn sync_netmap(&mut self, netmap: &Netmap, now: Instant) -> AliasChanges {
        self.sync(
            std::iter::once(netmap.node).chain(netmap.peers.keys().copied()),
            now,
        )
    }

    /// Makes `devices` the set of devices with an alias: devices that are
    /// new get one, devices that are gone release theirs, everyone else
    /// keeps the alias they have.
    pub fn sync(
        &mut self,
        devices: impl IntoIterator<Item = DeviceId>,
        now: Instant,
    ) -> AliasChanges {
        self.expire(now);
        let wanted: HashSet<DeviceId> = devices.into_iter().collect();
        let mut changes = AliasChanges::default();

        let gone: Vec<DeviceId> = self
            .by_device
            .keys()
            .filter(|device| !wanted.contains(device))
            .copied()
            .collect();
        self.release_all(gone, now, &mut changes);
        self.assign_all(wanted, &mut changes);
        changes
    }

    /// Moves the table by a change of its device set: `added` devices get
    /// an alias (those that have one keep it), `removed` ones release
    /// theirs. Costs O(changes), and leaves the table exactly as
    /// [`AliasTable::sync`] with the resulting set would.
    pub fn update(
        &mut self,
        added: impl IntoIterator<Item = DeviceId>,
        removed: impl IntoIterator<Item = DeviceId>,
        now: Instant,
    ) -> AliasChanges {
        self.expire(now);
        let mut changes = AliasChanges::default();
        let gone: Vec<DeviceId> = removed
            .into_iter()
            .filter(|device| self.by_device.contains_key(device))
            .collect();
        self.release_all(gone, now, &mut changes);
        self.assign_all(added, &mut changes);
        changes
    }

    /// [`AliasTable::update`] for a netmap update
    /// ([`crate::NetmapDelta::peer_changes`]): upserted peers are added,
    /// removed peers released.
    pub fn apply_changes(&mut self, changes: &PeerChanges, now: Instant) -> AliasChanges {
        self.update(
            changes.upserted.iter().copied(),
            changes.removed.iter().copied(),
            now,
        )
    }

    /// Releases the aliases of `devices`, all of which have one, in id
    /// order so held aliases are stolen in the same order whatever the
    /// caller's order.
    fn release_all(
        &mut self,
        mut devices: Vec<DeviceId>,
        now: Instant,
        changes: &mut AliasChanges,
    ) {
        devices.sort_unstable();
        devices.dedup();
        for device in devices {
            if let Some(alias) = self.by_device.get(&device).copied() {
                self.release(device, alias, now);
                changes.released.push((device, alias));
            }
        }
    }

    /// Gives every device of `devices` without an alias one.
    fn assign_all(
        &mut self,
        devices: impl IntoIterator<Item = DeviceId>,
        changes: &mut AliasChanges,
    ) {
        let mut new: Vec<DeviceId> = devices
            .into_iter()
            .filter(|device| !self.by_device.contains_key(device))
            .collect();
        // Deterministic assignment order, so the same netmap gives the same
        // aliases whatever order the caller iterates in.
        new.sort_unstable();
        new.dedup();
        for device in new {
            match self.assign(device) {
                Some(alias) => changes.assigned.push((device, alias)),
                None => changes.exhausted.push(device),
            }
        }
    }

    /// Alias of `device`.
    #[must_use]
    pub fn get(&self, device: DeviceId) -> Option<Ipv4Addr> {
        self.by_device.get(&device).copied()
    }

    /// Device whose alias is `addr`.
    #[must_use]
    pub fn device(&self, addr: Ipv4Addr) -> Option<DeviceId> {
        self.by_alias.get(&addr).copied()
    }

    /// Devices with an alias, in no particular order.
    pub fn iter(&self) -> impl Iterator<Item = (DeviceId, Ipv4Addr)> + '_ {
        self.by_device
            .iter()
            .map(|(&device, &alias)| (device, alias))
    }

    /// Number of devices with an alias.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_device.len()
    }

    /// Whether no device has an alias.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_device.is_empty()
    }

    fn release(&mut self, device: DeviceId, alias: Ipv4Addr, now: Instant) {
        self.by_device.remove(&device);
        self.by_alias.remove(&alias);
        // A hold too long to represent lasts until the range is exhausted.
        let until = now
            .checked_add(self.hold)
            .unwrap_or_else(|| far_future(now));
        self.held.insert(alias, Held { device, until });
        self.held_by_device.insert(device, alias);
        self.releases.push_back((until, alias));
    }

    /// Ends the holds that ran out by `now`.
    fn expire(&mut self, now: Instant) {
        while let Some(&(until, alias)) = self.releases.front() {
            if until > now {
                break;
            }
            self.releases.pop_front();
            self.end_hold_if(alias, until);
        }
    }

    /// Removes the hold on `alias` if it is the one released at `until`
    /// (and not a later hold of the same address).
    fn end_hold_if(&mut self, alias: Ipv4Addr, until: Instant) -> bool {
        match self.held.get(&alias) {
            Some(held) if held.until == until => {
                self.held_by_device.remove(&held.device);
                self.held.remove(&alias);
                true
            }
            _ => false,
        }
    }

    fn assign(&mut self, device: DeviceId) -> Option<Ipv4Addr> {
        let alias = self
            .reclaim(device)
            .or_else(|| self.probe(device))
            .or_else(|| self.steal_oldest_hold())?;
        self.by_device.insert(device, alias);
        self.by_alias.insert(alias, device);
        Some(alias)
    }

    /// The alias held for `device` since it left, if any.
    fn reclaim(&mut self, device: DeviceId) -> Option<Ipv4Addr> {
        let alias = self.held_by_device.remove(&device)?;
        self.held.remove(&alias);
        Some(alias)
    }

    /// First free address from the device's preferred slot onwards.
    fn probe(&self, device: DeviceId) -> Option<Ipv4Addr> {
        let start = preferred_offset(device);
        (0..USABLE)
            .map(|step| offset_address((start + step) % USABLE))
            .find(|alias| self.is_free(*alias))
    }

    /// Reuses the alias whose hold would end first. Only reached when every
    /// address of the range is assigned, held or reserved.
    fn steal_oldest_hold(&mut self) -> Option<Ipv4Addr> {
        while let Some((until, alias)) = self.releases.pop_front() {
            if self.end_hold_if(alias, until) {
                return Some(alias);
            }
        }
        None
    }

    fn is_free(&self, alias: Ipv4Addr) -> bool {
        !self.by_alias.contains_key(&alias)
            && !self.held.contains_key(&alias)
            && !self.reserved.contains(&alias)
    }
}

/// Zero-based offset into the usable range for `device`.
fn preferred_offset(device: DeviceId) -> u32 {
    let mut hasher = blake3::Hasher::new_derive_key(SLOT_CONTEXT);
    hasher.update(device.org().as_bytes());
    hasher.update(device.local().as_bytes());
    let hash = hasher.finalize();
    let mut word = [0u8; 4];
    word.copy_from_slice(&hash.as_bytes()[..4]);
    u32::from_le_bytes(word) % USABLE
}

/// Address for a zero-based usable offset (skipping the network address).
fn offset_address(offset: u32) -> Ipv4Addr {
    Ipv4Addr::from(BASE + 1 + offset)
}

/// The latest instant representable after `now`, used for holds that do
/// not fit.
fn far_future(now: Instant) -> Instant {
    // Halve the step until it fits; terminates because a zero step fits.
    let mut step = Duration::from_secs(u64::MAX / 2);
    loop {
        if let Some(later) = now.checked_add(step) {
            return later;
        }
        step /= 2;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{LocalId, OrgId};

    fn device(n: u8) -> DeviceId {
        DeviceId::new(OrgId::from([1; 32]), LocalId::from([n; 16]))
    }

    #[test]
    fn aliases_are_in_range_and_stable() {
        let now = Instant::now();
        let mut table = AliasTable::default();
        let changes = table.sync([device(1), device(2)], now);
        assert_eq!(changes.assigned.len(), 2);
        for (_, alias) in &changes.assigned {
            assert!(AliasTable::in_range(*alias));
            assert_ne!(*alias, Ipv4Addr::new(100, 64, 0, 0));
            assert_ne!(*alias, Ipv4Addr::new(100, 127, 255, 255));
        }

        // A fresh table (service restart) gives the same aliases.
        let mut again = AliasTable::default();
        again.sync([device(2), device(1)], now);
        assert_eq!(table.get(device(1)), again.get(device(1)));
        assert_eq!(table.get(device(2)), again.get(device(2)));

        // Syncing the same set changes nothing.
        assert!(table.sync([device(1), device(2)], now).is_empty());
    }

    #[test]
    fn reverse_lookup_matches_forward() {
        let mut table = AliasTable::default();
        table.sync([device(1), device(2), device(3)], Instant::now());
        for (device, alias) in table.iter() {
            assert_eq!(table.device(alias), Some(device));
        }
        assert_eq!(table.len(), 3);
        assert_eq!(table.device(Ipv4Addr::new(100, 64, 0, 0)), None);
    }

    #[test]
    fn released_alias_is_held_for_its_device() {
        let now = Instant::now();
        let mut table = AliasTable::new(Duration::from_secs(60));
        table.sync([device(1)], now);
        let alias = table.get(device(1)).unwrap();

        let changes = table.sync([], now);
        assert_eq!(changes.released, vec![(device(1), alias)]);
        assert_eq!(table.device(alias), None);
        assert!(!table.is_free(alias));

        // The device comes back while the hold lasts: same alias.
        table.sync([device(1)], now + Duration::from_secs(30));
        assert_eq!(table.get(device(1)), Some(alias));
    }

    #[test]
    fn held_alias_is_not_given_to_another_device() {
        let now = Instant::now();
        let mut table = AliasTable::new(Duration::from_secs(60));
        table.sync([device(1)], now);
        let alias = table.get(device(1)).unwrap();
        table.sync([], now);

        // Probing from the device's own preferred slot skips the held
        // address, so no other device can land on it.
        assert_eq!(preferred_offset(device(1)), u32::from(alias) - BASE - 1);
        assert_ne!(table.probe(device(1)), Some(alias));
        table.sync([device(2)], now);
        assert_ne!(table.get(device(2)), Some(alias));

        // After the hold ends the address is free again.
        table.sync([device(2)], now + Duration::from_secs(61));
        assert!(table.is_free(alias));
    }

    #[test]
    fn reserved_addresses_are_never_assigned() {
        let now = Instant::now();
        let mut probe = AliasTable::default();
        probe.sync([device(7)], now);
        let preferred = probe.get(device(7)).unwrap();

        let mut table = AliasTable::default();
        table.reserve(preferred).unwrap();
        table.sync([device(7)], now);
        let alias = table.get(device(7)).unwrap();
        assert_ne!(alias, preferred);
        assert_eq!(u32::from(alias), u32::from(preferred) + 1);

        assert_eq!(
            table.reserve(alias),
            Err(AliasError::InUse {
                addr: alias,
                device: device(7)
            })
        );
        assert_eq!(
            table.reserve(Ipv4Addr::new(10, 0, 0, 1)),
            Err(AliasError::OutOfRange {
                addr: Ipv4Addr::new(10, 0, 0, 1)
            })
        );
    }

    #[test]
    fn exhausted_range_steals_the_oldest_hold() {
        let now = Instant::now();
        let mut table = AliasTable::new(Duration::from_secs(600));
        table.sync([device(1)], now);
        let first = table.get(device(1)).unwrap();
        table.sync([], now);
        table.sync([device(2)], now + Duration::from_secs(1));
        let second = table.get(device(2)).unwrap();
        table.sync([], now + Duration::from_secs(1));

        // Pretend every address is taken: steal goes to the earliest hold.
        assert_eq!(table.steal_oldest_hold(), Some(first));
        assert_eq!(table.steal_oldest_hold(), Some(second));
        assert_eq!(table.steal_oldest_hold(), None);
    }

    #[test]
    fn sync_netmap_includes_the_node() {
        let netmap = Netmap::empty(device(9));
        let mut table = AliasTable::default();
        table.sync_netmap(&netmap, Instant::now());
        assert!(table.get(device(9)).is_some());
    }

    /// Everything the table holds, in a comparable form.
    fn contents(table: &AliasTable) -> impl PartialEq + std::fmt::Debug {
        let mut assigned: Vec<_> = table.iter().collect();
        assigned.sort_unstable();
        let mut held: Vec<_> = table
            .held
            .iter()
            .map(|(&alias, held)| (alias, held.device, held.until))
            .collect();
        held.sort_unstable();
        let mut releases: Vec<_> = table.releases.iter().copied().collect();
        // Entries of ended holds are skipped when popped: compare live ones.
        releases.retain(|&(until, alias)| {
            table
                .held
                .get(&alias)
                .is_some_and(|held| held.until == until)
        });
        (assigned, held, releases)
    }

    proptest::proptest! {
        /// Moving a table by deltas leaves it exactly where syncing each
        /// resulting set does, holds and their order included.
        #[test]
        fn updates_match_syncs(
            steps in proptest::collection::vec(
                (proptest::collection::btree_set(0u8..24, 0..12), 0u64..120),
                1..12,
            ),
        ) {
            let start = Instant::now();
            let mut synced = AliasTable::new(Duration::from_secs(60));
            let mut updated = AliasTable::new(Duration::from_secs(60));
            let mut current = std::collections::BTreeSet::new();
            let mut elapsed = 0;
            for (set, step) in steps {
                elapsed += step;
                let now = start + Duration::from_secs(elapsed);
                let added: Vec<DeviceId> = set.difference(&current).map(|&n| device(n)).collect();
                let removed: Vec<DeviceId> =
                    current.difference(&set).map(|&n| device(n)).collect();
                let by_sync = synced.sync(set.iter().map(|&n| device(n)), now);
                let by_update = updated.update(added, removed, now);
                proptest::prop_assert_eq!(by_sync, by_update);
                proptest::prop_assert_eq!(contents(&synced), contents(&updated));
                current = set;
            }
        }
    }

    #[test]
    fn huge_hold_does_not_overflow() {
        let now = Instant::now();
        let mut table = AliasTable::new(Duration::MAX);
        table.sync([device(1)], now);
        let alias = table.get(device(1)).unwrap();
        table.sync([], now);
        table.sync([], now + Duration::from_secs(1_000_000));
        assert!(!table.is_free(alias));
    }
}
