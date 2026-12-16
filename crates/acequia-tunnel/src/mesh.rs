//! The node's mesh state outside the packet path: the effective view and
//! what follows it besides the engine. The alias table, the DNS stub's
//! records and the data plane's allowlist move with every change of the
//! view, in time proportional to the change ([`ViewChanges`]).
//!
//! Both drivers keep one: the desktop service's daemon and the mobile
//! tunnel node.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use acequia_core::{AliasTable, DeviceId, DeviceName, DevicePublicKey, PeerChanges};
use acequia_dns::{MeshDomains, MeshZones, Resolver};

use crate::dataplane::DataPlane;
use crate::dns::STUB_ADDR;
use crate::view::{EffectiveView, ViewChanges};

/// The effective view, the alias table synced to it, the DNS stub's
/// records and the peers the data plane allows.
#[derive(Debug)]
pub struct Mesh {
    peers: EffectiveView,
    aliases: AliasTable,
    resolver: Arc<Resolver>,
    /// Peers the current data plane allows.
    allowed: HashSet<DeviceId>,
}

impl Mesh {
    /// An empty mesh whose names `resolver` serves.
    #[must_use]
    pub fn new(resolver: Arc<Resolver>) -> Self {
        Self {
            peers: EffectiveView::default(),
            aliases: fresh_aliases(),
            resolver,
            allowed: HashSet::new(),
        }
    }

    /// The held netmap and the on-demand pairs.
    #[must_use]
    pub const fn peers(&self) -> &EffectiveView {
        &self.peers
    }

    /// The held netmap and the on-demand pairs, to change them; the change
    /// they report goes to [`Mesh::follow`].
    pub const fn peers_mut(&mut self) -> &mut EffectiveView {
        &mut self.peers
    }

    /// The alias table synced to the view.
    #[must_use]
    pub const fn aliases(&self) -> &AliasTable {
        &self.aliases
    }

    /// The resolver serving the view's names.
    #[must_use]
    pub const fn resolver(&self) -> &Arc<Resolver> {
        &self.resolver
    }

    /// Forgets everything (logout): view, aliases, names.
    pub fn clear(&mut self) {
        self.peers.clear();
        self.aliases = fresh_aliases();
        self.resolver.set_zones(MeshZones::default());
        self.allowed.clear();
    }

    /// Moves the aliases and the stub's records by `changes`, the node
    /// being `name` in `domains`. Returns how many names the stub serves,
    /// or `None` without a view.
    pub fn follow(
        &mut self,
        changes: &ViewChanges,
        name: &DeviceName,
        domains: &MeshDomains,
        now: Instant,
    ) -> Option<usize> {
        let view = self.peers.view()?;
        if changes.rebuilt {
            self.aliases.sync_netmap(view, now);
            let zones = MeshZones::build(view, Some(name), domains, &self.aliases);
            let names = zones.len();
            self.resolver.set_zones(zones);
            return Some(names);
        }
        let alias_changes = self.aliases.apply_changes(&changes.peers, now);
        let mut names = 0;
        let aliases = &self.aliases;
        self.resolver.update_zones(|zones| {
            zones.apply(view, &changes.peers, aliases, &alias_changes);
            names = zones.len();
        });
        Some(names)
    }

    /// Rebuilds the stub's records for `domains` without a change of the
    /// view (the domains the node holds back changed). Returns how many
    /// names the stub serves, or `None` without a view.
    pub fn rezone(&mut self, name: &DeviceName, domains: &MeshDomains) -> Option<usize> {
        let view = self.peers.view()?;
        let zones = MeshZones::build(view, Some(name), domains, &self.aliases);
        let names = zones.len();
        self.resolver.set_zones(zones);
        Some(names)
    }

    /// Makes `plane` allow exactly the peers of the view on `io` (a new
    /// data plane, or after a snapshot).
    pub fn sync_allowed<D: DataPlane>(&mut self, plane: &D, io: &D::Io) {
        let Some(view) = self.peers.view() else {
            return;
        };
        let stale: Vec<DeviceId> = self
            .allowed
            .iter()
            .filter(|id| !view.peers.contains_key(id))
            .copied()
            .collect();
        for id in stale {
            plane.revoke_peer(io, id);
            self.allowed.remove(&id);
        }
        let wanted = view
            .peers
            .iter()
            .map(|(&id, peer)| (id, peer.record.unverified().public_key))
            .collect();
        allow_each(&mut self.allowed, plane, io, wanted);
    }

    /// Moves `plane`'s allowlist on `io` by one change of the view.
    pub fn move_allowed<D: DataPlane>(&mut self, plane: &D, io: &D::Io, changes: &PeerChanges) {
        let Some(view) = self.peers.view() else {
            return;
        };
        for &id in &changes.removed {
            if self.allowed.remove(&id) {
                plane.revoke_peer(io, id);
            }
        }
        let wanted = changes
            .upserted
            .iter()
            .filter_map(|&id| Some((id, view.peers.get(&id)?.record.unverified().public_key)))
            .collect();
        allow_each(&mut self.allowed, plane, io, wanted);
    }

    /// Moves the allowlist by `changes`: everything after a rebuild, the
    /// touched peers otherwise.
    pub fn follow_allowed<D: DataPlane>(&mut self, plane: &D, io: &D::Io, changes: &ViewChanges) {
        if changes.rebuilt {
            self.sync_allowed(plane, io);
        } else {
            self.move_allowed(plane, io, &changes.peers);
        }
    }

    /// The data plane went away: nothing is allowed any more.
    pub fn forget_allowed(&mut self) {
        self.allowed.clear();
    }

    /// Devices among those `changes` touched (every pair after a rebuild)
    /// that connected to the node: replies to them need no connect.
    #[must_use]
    pub fn connected_in(&self, changes: &ViewChanges) -> Vec<DeviceId> {
        let touched: Vec<DeviceId> = if changes.rebuilt {
            self.peers
                .pairs()
                .map(|pair| pair.peer.record.id())
                .collect()
        } else {
            changes.peers.upserted.clone()
        };
        touched
            .into_iter()
            .filter(|&peer| self.peers.connected_in(peer))
            .collect()
    }

    /// Every pair whose device connected to the node.
    #[must_use]
    pub fn all_connected_in(&self) -> Vec<DeviceId> {
        self.peers
            .pairs()
            .map(|pair| pair.peer.record.id())
            .filter(|&peer| self.peers.connected_in(peer))
            .collect()
    }
}

/// Allows `wanted` on `plane` and records who is allowed. One change can
/// move a key between devices (rotations, a device re-registered under
/// another id): the device taking a key is refused while the key still
/// authenticates its previous holder, so the refused ones are revoked
/// (releasing their own previous keys, which others may be waiting for) and
/// allowed again once everyone else moved. A key still held after that is
/// claimed by two devices of the view: neither the refused one is allowed.
fn allow_each<D: DataPlane>(
    allowed: &mut HashSet<DeviceId>,
    plane: &D,
    io: &D::Io,
    wanted: Vec<(DeviceId, DevicePublicKey)>,
) {
    let mut pending = wanted;
    for retry in [false, true] {
        let refused: Vec<(DeviceId, DevicePublicKey)> = pending
            .into_iter()
            .filter(|&(id, key)| {
                let accepted = plane.allow_peer(io, id, key);
                if accepted {
                    allowed.insert(id);
                }
                !accepted
            })
            .collect();
        if refused.is_empty() {
            return;
        }
        for &(id, _) in &refused {
            plane.revoke_peer(io, id);
            allowed.remove(&id);
        }
        if retry {
            tracing::warn!(
                peers = refused.len(),
                "peers whose key another device still holds; not allowed"
            );
        }
        pending = refused;
    }
}

/// An alias table that never hands out the stub's address.
#[must_use]
pub fn fresh_aliases() -> AliasTable {
    let mut aliases = AliasTable::default();
    if let Err(error) = aliases.reserve(STUB_ADDR) {
        tracing::error!(%error, "cannot reserve the DNS stub address in the alias table");
    }
    aliases
}
