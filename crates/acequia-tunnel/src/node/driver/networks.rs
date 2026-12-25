//! Saved networks on a phone (design/networks.md): adding one aside,
//! switching, renaming, removing (and leaving) and checking the dormant
//! ones that wait for approval.
//!
//! A switch keeps the OS VPN profile: the node drops its pumps and data
//! plane, loads the target's identity, preferences and held netmap, and
//! hands the OS the target's [`InterfacePlan`](super::InterfacePlan)
//! through the same [`TunnelHost`], which reconfigures the running tunnel
//! (a new `VpnService.Builder` interface on Android,
//! `setTunnelNetworkSettings` on iOS). Phones use no exit node, so the
//! kill switch plays no part in a switch here.

use std::sync::Arc;
use std::time::Duration;

use acequia_core::{CoordinatorEndpoint, Netmap, OrgId, OrgName, OrgPublicKey};
use acequia_ipc::{
    IpcError, JoinError, LoginState, NetworkError, NetworkLabel, SessionState, SwitchProgress,
    SwitchStep, UNREACHABLE_AFTER_SECS,
};
use acequia_session::{Credentials, SessionConfig};

use super::{Driver, NetworkPrefs, failed, known_coordinators, next_coordinator_key};
use crate::account::PendingJoin;
use crate::dataplane::DataPlane;
use crate::node::TunnelHost;
use crate::saved::{self, Aside, AsideError, Probe, Probed};
use crate::state::networks::{SavedNetwork, Standing};
use crate::state::{Identity, StateError};
use crate::status::self_device;

/// How long removing a network waits for its coordinator to confirm.
const LEAVE_WAIT: Duration = Duration::from_secs(10);

/// The longest backoff of the control session, the bound of the next
/// attempt shown while a target is unreachable.
const MAX_BACKOFF_SECS: u32 = 60;

/// A switch under way.
#[derive(Debug, Clone, Copy)]
pub(super) struct SwitchRun {
    from: Option<OrgId>,
    to: OrgId,
    /// When it shows as unreachable unless identified first.
    deadline: tokio::time::Instant,
    /// Unreachable already reported.
    unreachable: bool,
    /// Connections that failed since the switch started.
    failures: u32,
}

impl SwitchRun {
    /// When the switch turns unreachable, while it has not.
    pub(super) fn alarm(&self) -> Option<tokio::time::Instant> {
        (!self.unreachable).then_some(self.deadline)
    }

    /// One more connection to the target failed.
    pub(super) const fn failed_attempt(&mut self) {
        self.failures = self.failures.saturating_add(1);
    }

    /// Seconds until the session tries again, as its backoff doubles from
    /// one second.
    fn next_attempt(&self) -> u32 {
        1_u32
            .checked_shl(self.failures)
            .unwrap_or(MAX_BACKOFF_SECS)
            .min(MAX_BACKOFF_SECS)
    }

    const fn progress(&self, step: SwitchStep) -> SwitchProgress {
        SwitchProgress {
            from: self.from,
            to: self.to,
            step,
        }
    }
}

/// The outcome of a registration aside.
#[derive(Debug)]
pub(super) struct Added {
    pending: PendingJoin,
    org_name: Option<OrgName>,
    activate: bool,
    outcome: Result<Aside, AsideError>,
}

/// The outcome of a check of a dormant network.
#[derive(Debug)]
pub(super) struct Checked {
    org: OrgId,
    outcome: Result<Probed, AsideError>,
}

impl<D: DataPlane, H: TunnelHost> Driver<D, H> {
    /// Tells the read model (and the app) the saved networks, and keeps
    /// the domains of the dormant ones held back from upstream.
    pub(super) fn publish_networks(&mut self) {
        let networks = saved::view(&self.store, &self.saved, self.active);
        self.dormant_domains = networks
            .networks
            .iter()
            .filter(|network| Some(network.id) != self.active)
            .map(|network| (network.id, network.domain.clone()))
            .collect();
        self.shared.set_networks(networks);
    }

    fn save_index(&mut self) -> Result<(), IpcError> {
        self.store
            .save_index(&self.saved)
            .map_err(|error| failed(&error))?;
        self.publish_networks();
        Ok(())
    }

    fn saved_mut(&mut self, org: OrgId) -> Option<&mut SavedNetwork> {
        self.saved.iter_mut().find(|network| network.id == org)
    }

    /// Whether a network of `org_key` (when the request pins one) may be
    /// added: one registration per organization, at most
    /// [`acequia_ipc::MAX_NETWORKS`].
    pub(super) fn admits_network(&self, org_key: Option<OrgPublicKey>) -> Result<(), IpcError> {
        if let Some(org) = org_key.map(|key| key.org_id())
            && self.saved.iter().any(|network| network.id == org)
        {
            let name = self
                .store
                .network(org)
                .identity()
                .ok()
                .flatten()
                .map(|identity| identity.name);
            return Err(match name {
                Some(name) => IpcError::Join(JoinError::AlreadyMember { name }),
                None => IpcError::AlreadyLoggedIn,
            });
        }
        match JoinError::limit(self.saved.len()) {
            Some(error) => Err(IpcError::Join(error)),
            None => Ok(()),
        }
    }

    /// The first network registered on the main session: its key and
    /// files move into its directory, and it becomes the active network.
    pub(super) fn adopt_first(
        &mut self,
        identity: &Identity,
        org_name: Option<OrgName>,
    ) -> Result<(), StateError> {
        let org = identity.device.org();
        let state = self.store.adopt_joining(org)?;
        state.save_identity(identity)?;
        state.save_prefs(&self.net)?;
        self.state = state;
        self.saved.retain(|network| network.id != org);
        let now = saved::now_secs();
        self.saved.push(SavedNetwork {
            id: org,
            label: NetworkLabel::derived(org_name.as_ref(), &identity.domain),
            org_name,
            added_at: now,
            last_active_at: Some(now),
            standing: Standing::Ready,
            checked_at: None,
            account: None,
            revoked_at: None,
        });
        self.store.save_index(&self.saved)?;
        self.store.set_active(Some(org))?;
        let from = self.active.replace(org);
        self.follow_dns_history();
        self.publish_networks();
        self.shared.publish_switched(from, Some(org));
        Ok(())
    }

    /// Records the account the active network's netmap names for the
    /// device, when it changed.
    pub(super) fn set_active_account(&mut self, account: Option<String>) {
        let Some(active) = self.active else {
            return;
        };
        let Some(network) = self.saved_mut(active) else {
            return;
        };
        if account.is_none() || network.account == account {
            return;
        }
        network.account = account;
        if let Err(error) = self.save_index() {
            tracing::warn!(%error, "the network's account is not saved");
        }
    }

    /// Records where the device stands with the active network.
    pub(super) fn active_standing(&self) -> Option<Standing> {
        self.saved
            .iter()
            .find(|network| Some(network.id) == self.active)
            .map(|network| network.standing)
    }

    pub(super) fn set_active_standing(&mut self, standing: Standing) {
        let Some(active) = self.active else {
            return;
        };
        let Some(network) = self.saved_mut(active) else {
            return;
        };
        if network.standing == standing {
            return;
        }
        network.set_standing(standing, saved::now_secs());
        if let Err(error) = self.save_index() {
            tracing::warn!(%error, "the network's standing is not saved");
        }
    }

    /// Registers another network on a session of its own; the active
    /// network keeps running. Replaces a registration aside under way.
    pub(super) fn add_aside(
        &mut self,
        pending: &PendingJoin,
        credentials: Credentials,
        org_name: Option<OrgName>,
        activate: bool,
        coordinators: Vec<CoordinatorEndpoint>,
    ) -> Result<(), IpcError> {
        let keypair = self
            .store
            .joining()
            .device_key()
            .load_or_create()
            .map_err(|error| failed(&error))?;
        self.adding.abort_all();
        let joined = *pending;
        let config = SessionConfig {
            coordinators,
            outbound_budget: self.config.outbound_budget,
            compact: true,
            socket_hook: self.host.socket_hook(),
            ..SessionConfig::new(
                pending.coordinator.address,
                pending.coordinator.key,
                keypair,
            )
        };
        self.shared.update(|core| {
            core.last_error = None;
            core.join_error = None;
            core.enroll_error = None;
        });
        self.adding.spawn(async move {
            let outcome = saved::register_aside(config, credentials).await;
            let pending = joined;
            Added {
                pending,
                org_name,
                activate,
                outcome,
            }
        });
        tracing::info!(
            coordinator = %pending.coordinator.address,
            activate,
            "registering another network aside"
        );
        Ok(())
    }

    /// A registration aside ended.
    pub(super) async fn added(&mut self, added: Added) {
        let Added {
            pending,
            org_name,
            activate,
            outcome,
        } = added;
        let aside = match outcome {
            Ok(aside) => aside,
            Err(error) => {
                let reason = crate::error_chain(&error);
                tracing::warn!(%reason, "adding a network failed");
                if let Err(error) = self.store.discard_joining() {
                    tracing::warn!(%error, "the refused registration's key is not removed");
                }
                let stop = match &error {
                    AsideError::Stopped(stop) => Some(stop),
                    AsideError::TimedOut => None,
                };
                self.shared.update(|core| {
                    core.last_error = Some(format!("adding the network failed: {reason}"));
                    core.join_error = stop.and_then(|stop| pending.failure(stop));
                    core.enroll_error = stop.and_then(PendingJoin::enroll_failure);
                });
                return;
            }
        };
        let registration = aside.registration;
        let org = registration.org_key.org_id();
        if self.saved.iter().any(|network| network.id == org) {
            tracing::warn!("the new network is already saved; its second registration is dropped");
            let _ = self.store.discard_joining();
            let name = registration.record.unverified().name.clone();
            self.shared.update(|core| {
                core.join_error = Some(JoinError::AlreadyMember { name });
            });
            return;
        }
        let identity = Identity {
            coordinator: pending.coordinator.address,
            coordinator_key: pending.coordinator.key,
            device: registration.record.id(),
            org_key: registration.org_key,
            domain: registration.domain.clone(),
            name: registration.record.unverified().name.clone(),
        };
        let stored = self.store.adopt_joining(org).and_then(|state| {
            state.save_identity(&identity)?;
            state.save_prefs(&NetworkPrefs::default())?;
            if let Some(netmap) = &aside.netmap {
                state.save_netmap(netmap)?;
            }
            if !aside.coordinators.is_empty() {
                state.save_coordinators(&aside.coordinators)?;
            }
            Ok(())
        });
        if let Err(error) = stored {
            let reason = crate::error_chain(&error);
            tracing::error!(%reason, "cannot save the new network");
            self.shared
                .update(|core| core.last_error = Some(reason.clone()));
            return;
        }
        self.saved.push(SavedNetwork {
            id: org,
            label: NetworkLabel::derived(org_name.as_ref(), &identity.domain),
            org_name,
            added_at: saved::now_secs(),
            last_active_at: None,
            standing: if aside.pending {
                Standing::Pending
            } else {
                Standing::Ready
            },
            checked_at: None,
            account: None,
            revoked_at: None,
        });
        if let Err(error) = self.save_index() {
            tracing::error!(%error, "cannot save the network index");
            return;
        }
        tracing::info!(device = %identity.device, pending = aside.pending, "network added");
        if activate
            && !aside.pending
            && let Err(error) = self.switch_to(org).await
        {
            tracing::warn!(%error, "cannot switch to the new network");
        }
    }

    /// Makes `to` the active network. Asks nothing first: phones use no
    /// exit node.
    pub(super) async fn switch_to(&mut self, to: OrgId) -> Result<(), IpcError> {
        if self.active == Some(to) {
            return Ok(());
        }
        let network = self
            .saved
            .iter()
            .find(|network| network.id == to)
            .ok_or(IpcError::Network(NetworkError::Unknown))?;
        let refused = match network.standing {
            Standing::Ready | Standing::Approved | Standing::NeedsLogin => None,
            Standing::Pending => Some(NetworkError::Pending),
            Standing::Revoked => Some(NetworkError::Revoked),
        };
        if let Some(refused) = refused {
            return Err(IpcError::Network(refused));
        }
        let target = self.store.network(to);
        let identity = target
            .identity()
            .map_err(|error| failed(&error))?
            .ok_or(IpcError::Network(NetworkError::Unknown))?;
        // The last request wins: a switch replacing one under way keeps
        // the network the first one left.
        let from = match self.switch {
            Some(run) => run.from,
            None => self.active,
        };
        let run = SwitchRun {
            from,
            to,
            deadline: tokio::time::Instant::now() + Duration::from_secs(UNREACHABLE_AFTER_SECS),
            unreachable: false,
            failures: 0,
        };
        tracing::info!(?from, %to, "switching networks");

        // Leaving: the current network's netmap and pairs are saved, its
        // session and data plane stop.
        self.shared
            .set_switch(Some(run.progress(SwitchStep::Leaving)));
        self.save();
        self.stop_session().await;
        self.close_tunnel();
        let now = saved::now_secs();
        if let Some(previous) = self.active
            && let Some(network) = self.saved_mut(previous)
        {
            network.last_active_at = Some(now);
        }

        // Verifying: the target's held netmap must still verify.
        self.shared
            .set_switch(Some(run.progress(SwitchStep::Verifying)));
        let held = verified_netmap(&target, &identity);
        let pairs = target.on_demand(identity.device).unwrap_or_default();
        let net: NetworkPrefs = target.prefs().unwrap_or_default();

        // Applying: the target is the active network from here on.
        self.shared
            .set_switch(Some(run.progress(SwitchStep::Applying)));
        self.leave_network_state();
        if let Some(network) = self.saved_mut(to) {
            network.last_active_at = Some(now);
            if network.standing == Standing::Approved {
                network.set_standing(Standing::Ready, saved::now_secs());
            }
        }
        self.active = Some(to);
        self.follow_dns_history();
        self.state = target;
        self.net = net;
        let device = self_device(&identity);
        let domain = identity.domain.clone();
        let prefs = super::preferences(&self.net);
        self.identity = Some(identity);
        self.shared.update(|core| {
            core.login = LoginState::LoggedIn(Box::new(device));
            core.dns.domain = Some(domain);
            core.preferences = prefs;
            core.session = SessionState::Idle;
        });
        self.resume_dns_filter_lock();
        if let Err(error) = self.save_index() {
            tracing::warn!(%error, "the network index is not saved");
        }
        // Written last: a crash before this leaves the previous network
        // active.
        if let Err(error) = self.store.set_active(Some(to)) {
            tracing::error!(%error, "the active network is not saved");
        }
        if !pairs.is_empty() {
            self.mesh.peers_mut().upsert_pairs(pairs);
        }
        if let Some(netmap) = held {
            let changes = self.mesh.peers_mut().set_netmap(Arc::new(netmap), None);
            self.follow(&changes);
        }
        self.start_target(run).await;
        Ok(())
    }

    /// Brings the target up from what it held, unless the device is down
    /// (then the switch is done: the target is active, nothing connects).
    async fn start_target(&mut self, mut run: SwitchRun) {
        if !self.prefs.want_up {
            self.finish_switch(run);
            return;
        }
        self.connect();
        self.open_tunnel().await;
        if self.tunnel.is_none() {
            // Without a held netmap the device waits for the first one.
            self.set_tunnel(acequia_ipc::TunnelState::Down);
        }
        run.deadline = tokio::time::Instant::now() + Duration::from_secs(UNREACHABLE_AFTER_SECS);
        self.switch = Some(run);
        self.shared.publish_peers();
    }

    fn finish_switch(&mut self, run: SwitchRun) {
        self.switch = None;
        self.shared.set_switch(Some(run.progress(SwitchStep::Up)));
        self.shared.set_switch(None);
        self.shared.publish_switched(run.from, Some(run.to));
        tracing::info!(to = %run.to, "switched networks");
    }

    /// The target's session is identified: the switch is done.
    pub(super) fn switch_up(&mut self) {
        if let Some(run) = self.switch.take() {
            self.finish_switch(run);
        }
    }

    /// The target did not answer in time: the session keeps trying, the
    /// node never switches back by itself.
    pub(super) fn unreachable(&mut self) {
        let Some(run) = &mut self.switch else {
            return;
        };
        run.unreachable = true;
        let next_attempt = run.next_attempt();
        let progress = run.progress(SwitchStep::Unreachable { next_attempt });
        tracing::info!(to = %run.to, "the network switched to does not answer");
        self.shared.set_switch(Some(progress));
        self.shared.publish_state();
    }

    /// Goes back to the network the switch under way left.
    pub(super) async fn cancel_switch(&mut self) -> Result<(), IpcError> {
        let Some(run) = self.switch.take() else {
            return Err(IpcError::Invalid("no switch is under way".to_owned()));
        };
        if let Some(from) = run.from {
            return self.switch_to(from).await;
        }
        // The switch started in no network: back to none.
        self.shared.set_switch(None);
        if let Some(active) = self.active {
            self.remove_active_state(active).await?;
        }
        Ok(())
    }

    pub(super) fn rename_network(
        &mut self,
        id: OrgId,
        label: NetworkLabel,
    ) -> Result<(), IpcError> {
        let network = self
            .saved_mut(id)
            .ok_or(IpcError::Network(NetworkError::Unknown))?;
        network.label = label;
        self.save_index()
    }

    /// The active network stops being active: no network, down.
    async fn remove_active_state(&mut self, active: OrgId) -> Result<(), IpcError> {
        self.disconnect().await;
        self.leave_network_state();
        self.active = None;
        self.follow_dns_history();
        self.store
            .set_active(None)
            .map_err(|error| failed(&error))?;
        self.set_want_up(false)?;
        if self.switch.take().is_some() {
            self.shared.set_switch(None);
        }
        self.shared.publish_switched(Some(active), None);
        Ok(())
    }

    /// Forgets a saved network; with `leave`, its coordinator is asked
    /// first (best effort) to revoke the device.
    pub(super) async fn remove_network(&mut self, id: OrgId, leave: bool) -> Result<(), IpcError> {
        if !self.saved.iter().any(|network| network.id == id) {
            return Err(IpcError::Network(NetworkError::Unknown));
        }
        if self.active == Some(id) {
            // Its session stops before another connection uses its key.
            self.remove_active_state(id).await?;
        }
        if leave {
            self.leave(id);
        }
        self.store.remove(id).map_err(|error| failed(&error))?;
        self.saved.retain(|network| network.id != id);
        self.save_index()?;
        tracing::info!(%id, leave, "network removed");
        Ok(())
    }

    /// Asks the coordinator of `id` to revoke this device, on a short
    /// session with that network's key (read now: its files go next).
    fn leave(&mut self, id: OrgId) {
        let dir = self.store.network(id);
        let (Ok(Some(identity)), Ok(keys)) = (dir.identity(), dir.device_keys()) else {
            tracing::warn!(
                "the removed network's key or identity is unreadable; not asking its coordinator"
            );
            return;
        };
        let config = keys.configure(SessionConfig {
            coordinators: known_coordinators(&dir),
            next_coordinator_key: next_coordinator_key(&dir, identity.coordinator_key),
            compact: true,
            timeout: LEAVE_WAIT,
            socket_hook: self.host.socket_hook(),
            ..SessionConfig::new(
                identity.coordinator,
                identity.coordinator_key,
                keys.current.clone(),
            )
        });
        self.leaving.spawn(async move {
            let left = tokio::time::timeout(
                LEAVE_WAIT,
                acequia_session::dormant::leave(&config, identity.device, identity.org_key),
            )
            .await;
            match left {
                Ok(Ok(())) => tracing::info!("the coordinator revoked this device"),
                Ok(Err(error)) => tracing::warn!(
                    error = %crate::error_chain(&error),
                    "the coordinator did not revoke this device; an admin can"
                ),
                Err(_) => {
                    tracing::warn!(
                        "the coordinator did not answer; an admin can revoke this device"
                    );
                }
            }
        });
    }

    /// Checks now whether a dormant network waiting for approval, or for
    /// its person, takes the device by now (at most once a minute).
    pub(super) fn check_network(&mut self, id: OrgId) -> Result<(), IpcError> {
        let network = self
            .saved
            .iter()
            .find(|network| network.id == id)
            .ok_or(IpcError::Network(NetworkError::Unknown))?;
        if self.active == Some(id) || !saved::waits(network.standing) {
            return Ok(());
        }
        let now = saved::now_secs();
        if network
            .checked_at
            .is_some_and(|at| now.saturating_sub(at) < saved::CHECK_MIN_INTERVAL.as_secs())
        {
            return Err(IpcError::Network(NetworkError::TooSoon));
        }
        self.start_check(id);
        Ok(())
    }

    /// The periodic check of every dormant network waiting for approval.
    pub(super) fn check_pending(&mut self) {
        let now = saved::now_secs();
        let due: Vec<OrgId> = self
            .saved
            .iter()
            .filter(|network| {
                Some(network.id) != self.active
                    && saved::waits(network.standing)
                    && network.checked_at.is_none_or(|at| {
                        now.saturating_sub(at) >= saved::CHECK_MIN_INTERVAL.as_secs()
                    })
            })
            .map(|network| network.id)
            .collect();
        for id in due {
            self.start_check(id);
        }
    }

    fn start_check(&mut self, id: OrgId) {
        let dir = self.store.network(id);
        let (Ok(Some(identity)), Ok(keys)) = (dir.identity(), dir.device_keys()) else {
            tracing::warn!("a pending network's key or identity is unreadable");
            return;
        };
        if let Some(network) = self.saved_mut(id) {
            network.checked_at = Some(saved::now_secs());
        }
        if let Err(error) = self.store.save_index(&self.saved) {
            tracing::warn!(%error, "the check time is not saved");
        }
        let config = keys.configure(SessionConfig {
            coordinators: known_coordinators(&dir),
            next_coordinator_key: next_coordinator_key(&dir, identity.coordinator_key),
            compact: true,
            socket_hook: self.host.socket_hook(),
            ..SessionConfig::new(
                identity.coordinator,
                identity.coordinator_key,
                keys.current.clone(),
            )
        });
        self.checks.spawn(async move {
            let outcome = saved::probe(config, &identity).await;
            Checked { org: id, outcome }
        });
    }

    /// A check of a dormant network ended.
    pub(super) fn checked(&mut self, checked: Checked) {
        let Checked { org, outcome } = checked;
        let probe = match outcome {
            Ok(probed) => {
                if let Some(key) = probed.key {
                    saved::keep_key(&self.store.network(org), key);
                }
                probed.probe
            }
            Err(error) => {
                tracing::debug!(error = %crate::error_chain(&error), "pending network not checked");
                return;
            }
        };
        if self.active == Some(org) {
            return;
        }
        if let Probe::Admitted(Some(netmap)) = &probe {
            self.hold(org, netmap);
        }
        let Some(network) = self.saved_mut(org) else {
            return;
        };
        let standing = saved::standing(&probe, network.standing);
        if standing == network.standing {
            return;
        }
        network.set_standing(standing, saved::now_secs());
        tracing::info!(%org, ?standing, "pending network checked");
        if let Err(error) = self.save_index() {
            tracing::warn!(%error, "the network's standing is not saved");
        }
    }

    /// Saves `netmap` as the held netmap of the dormant network `org`.
    fn hold(&self, org: OrgId, netmap: &Netmap) {
        if let Err(error) = self.store.network(org).save_netmap(netmap) {
            tracing::warn!(%error, "the approved network's netmap is not saved");
        }
    }
}

/// The netmap the network of `identity` held in `dir`, when it still
/// verifies against the organization key pinned at registration.
fn verified_netmap(dir: &crate::state::StateDir, identity: &Identity) -> Option<Netmap> {
    let held = dir.netmap(identity.device).unwrap_or_else(|error| {
        tracing::warn!(%error, "the target's held netmap is ignored");
        None
    })?;
    if saved::verifies(&held, identity.org_key) {
        Some(held)
    } else {
        tracing::warn!("the target's held netmap does not verify; starting without it");
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_next_attempt_follows_the_session_backoff() {
        let mut run = SwitchRun {
            from: None,
            to: OrgId::from([1; 32]),
            deadline: tokio::time::Instant::now(),
            unreachable: false,
            failures: 0,
        };
        assert_eq!(run.next_attempt(), 1);
        run.failed_attempt();
        run.failed_attempt();
        assert_eq!(run.next_attempt(), 4);
        for _ in 0..40 {
            run.failed_attempt();
        }
        assert_eq!(run.next_attempt(), MAX_BACKOFF_SECS);
        assert!(run.alarm().is_some());
        run.unreachable = true;
        assert!(run.alarm().is_none());
    }
}
