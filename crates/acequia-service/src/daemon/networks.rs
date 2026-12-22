//! Saved networks in the daemon task (design/networks.md): registering a
//! network aside while another one stays active, switching the active
//! network, removing, renaming and checking saved ones.
//!
//! A switch is one sequence run inside the daemon task, so a second switch
//! simply starts from wherever the first one left the device (the last
//! request wins):
//!
//! 1. Refuse targets that are not ready; ask for confirmation when an exit
//!    node in use stops or the kill switch would block internet meanwhile.
//! 2. **Leaving**: save the netmap and pairs, stop the session.
//! 3. **Verifying**: the target's held netmap must still verify against
//!    its pinned organization key; otherwise the session fetches one.
//! 4. **Applying**: `networks/active` is written, the target's identity,
//!    preferences, netmap and pairs are loaded and the running tunnel moves
//!    to them in place ([`super::tunnel::Tunnel::retarget`]: the interface
//!    stays, addresses, routes, engine, data plane and DNS change), then
//!    its session starts from the held netmap. With the kill switch on and
//!    an exit node in use, internet stays blocked until the target is up.
//! 5. **Up** once the session is identified; **Unreachable** after
//!    [`UNREACHABLE_AFTER_SECS`] without it, while the session keeps
//!    retrying with its backoff. The daemon never switches back by itself.

use std::sync::Arc;
use std::time::Duration;

use acequia_core::control::{EnrollVia, Registration};
use acequia_core::{CoordinatorEndpoint, DeviceName, OrgId, OrgName, OrgPublicKey};
use acequia_dns::MeshDomains;
use acequia_ipc::{
    CoordinatorTarget, EnrollRequest, ExitUse, IpcError, JoinError, Login, LoginState,
    NetworkError, NetworkLabel, Reply, Response, SessionState, SwitchConfirmation, SwitchProgress,
    SwitchStep, TunnelState, UNREACHABLE_AFTER_SECS,
};
use acequia_session::Credentials;
use acequia_tunnel::account::PendingJoin;
use acequia_tunnel::saved::{self, Aside, AsideError, Probe, Probed};
use tokio::time::Instant;

use super::tunnel::Retarget;
use super::{
    NetworkChange, Node, failed, held_view, known_coordinators, next_coordinator_key, preferences,
    self_device, system_device_name,
};
use crate::dataplane::{Attach, DataPlane};
use crate::state::{Identity, NetworkPrefs, SavedNetwork, Standing};
use acequia_tunnel::error_chain;

/// A network registering aside.
#[derive(Debug, Clone)]
pub(super) struct Adding {
    coordinator: CoordinatorTarget,
    org_key: Option<OrgPublicKey>,
    name: Option<OrgName>,
    activate: bool,
    /// The other coordinators the link named.
    coordinators: Vec<CoordinatorEndpoint>,
}

/// How a registration aside ended.
pub(super) struct AsideDone {
    adding: Adding,
    result: Result<Aside, AsideError>,
}

/// How a check of a dormant network ended.
pub(super) struct CheckDone {
    id: OrgId,
    result: Result<Probed, AsideError>,
}

/// The switch under way.
#[derive(Debug, Clone, Copy)]
pub(super) struct SwitchRun {
    /// The network active before the first switch of a chain.
    from: Option<OrgId>,
    to: OrgId,
    /// Internet stays blocked until the target is up.
    pub(super) hold: bool,
    started: Instant,
    /// Connection attempts that failed since it started.
    retries: u32,
    overdue: bool,
}

impl SwitchRun {
    /// When the switch shows as unreachable, unless it already does.
    pub(super) fn deadline(&self) -> Option<Instant> {
        (!self.overdue).then(|| self.started + Duration::from_secs(UNREACHABLE_AFTER_SECS))
    }

    fn progress(&self, step: SwitchStep) -> SwitchProgress {
        SwitchProgress {
            from: self.from,
            to: self.to,
            step,
        }
    }
}

impl<D: DataPlane> Node<D> {
    /// Answers a saved-network request, then tells subscribers.
    pub(super) async fn network(&mut self, change: NetworkChange) -> Response {
        let response = self.answer_network(change).await;
        self.shared.set_gate(self.gate());
        self.shared.publish_state();
        response
    }

    async fn answer_network(&mut self, change: NetworkChange) -> Response {
        match change {
            NetworkChange::Switch { id, confirmed } => self.switch_network(id, confirmed).await,
            NetworkChange::Cancel => {
                let Some(run) = self.switch else {
                    return Err(IpcError::Invalid("no switch is under way".to_owned()));
                };
                let Some(from) = run.from else {
                    return Err(IpcError::Invalid(
                        "the switch did not leave a network to go back to".to_owned(),
                    ));
                };
                self.run_switch(from).await?;
                Ok(Reply::Switching)
            }
            NetworkChange::Rename { id, label } => {
                let network = self.saved_mut(id)?;
                network.label = label;
                self.save_index()?;
                Ok(Reply::Done)
            }
            NetworkChange::Remove { id, leave } => {
                self.remove_network(id, leave).await?;
                Ok(Reply::Done)
            }
            NetworkChange::Check { id } => {
                self.check(id)?;
                Ok(Reply::Done)
            }
        }
    }

    fn saved_mut(&mut self, id: OrgId) -> Result<&mut SavedNetwork, IpcError> {
        self.saved
            .iter_mut()
            .find(|network| network.id == id)
            .ok_or(IpcError::Network(NetworkError::Unknown))
    }

    /// Writes the index and tells subscribers.
    pub(super) fn save_index(&mut self) -> Result<(), IpcError> {
        let saved = self.store.save_index(&self.saved);
        self.publish_networks();
        saved.map_err(|error| failed(&error))
    }

    pub(super) fn publish_networks(&self) {
        self.shared
            .set_networks(saved::view(&self.store, &self.saved, self.active));
    }

    /// The saved networks changed: the stub holds back the names of every
    /// one and the system resolver sends them to it.
    async fn refresh_domains(&mut self) {
        let (Some(identity), Some(domains)) = (self.identity.clone(), self.domains()) else {
            return;
        };
        if let Some(names) = self.mesh.rezone(&identity.name, &domains) {
            let names = u32::try_from(names).unwrap_or(u32::MAX);
            self.shared.update(|core| core.dns.names = names);
        }
        let wanted = self.system_dns_wanted();
        if let Some(tunnel) = &mut self.tunnel {
            tunnel.route_dns(&domains, wanted).await;
        }
    }

    /// Records the account the active network's netmap names for the
    /// device, when it changed.
    pub(super) fn set_active_account(&mut self, account: Option<String>) {
        let Some(active) = self.active else {
            return;
        };
        if let Ok(network) = self.saved_mut(active)
            && account.is_some()
            && network.account != account
        {
            network.account = account;
            if let Err(error) = self.save_index() {
                tracing::warn!(%error, "the network's account is not saved");
            }
        }
    }

    /// Records where the device stands with `id`.
    pub(super) fn set_standing(&mut self, id: OrgId, standing: Standing) {
        if let Ok(network) = self.saved_mut(id)
            && network.standing != standing
        {
            network.set_standing(standing, saved::now_secs());
            if let Err(error) = self.save_index() {
                tracing::warn!(%error, "the network's state is not saved");
            }
        }
    }

    /// Refuses a new network of `org` (when known) that is already saved,
    /// or any new network at the limit.
    pub(super) fn check_room(&self, org: Option<OrgId>) -> Result<(), IpcError> {
        if let Some(org) = org
            && self.saved.iter().any(|network| network.id == org)
        {
            let name = self
                .store
                .network(org)
                .identity()
                .ok()
                .flatten()
                .map(|identity| identity.name);
            if let Some(name) = name {
                return Err(IpcError::Join(JoinError::AlreadyMember { name }));
            }
        }
        match JoinError::limit(self.saved.len()) {
            Some(error) => Err(IpcError::Join(error)),
            None => Ok(()),
        }
    }

    /// Keeps the first network's registration: its key and files move to
    /// its own directory and it becomes the active network.
    pub(super) fn adopt_first(
        &mut self,
        pending: &PendingJoin,
        registration: &Registration,
    ) -> Result<(), IpcError> {
        let org = registration.org_key.org_id();
        self.check_room(Some(org)).inspect_err(|_| {
            let _ = self.store.discard_joining();
        })?;
        let state = self
            .store
            .adopt_joining(org)
            .map_err(|error| failed(&error))?;
        let identity = identity_of(pending.coordinator, registration);
        let net = NetworkPrefs::default();
        state
            .save_identity(&identity)
            .and_then(|()| state.save_prefs(&net))
            .map_err(|error| failed(&error))?;
        let name = self.joining_name.take();
        let now = saved::now_secs();
        self.saved.push(SavedNetwork {
            id: org,
            label: NetworkLabel::derived(name.as_ref(), &registration.domain),
            org_name: name,
            added_at: now,
            last_active_at: Some(now),
            standing: Standing::Ready,
            checked_at: None,
            account: None,
            revoked_at: None,
        });
        self.active = Some(org);
        self.follow_dns_history();
        self.store
            .set_active(self.active)
            .map_err(|error| failed(&error))?;
        tracing::info!(device = %identity.device, name = %identity.name, domain = %identity.domain, "device registered");
        let device = self_device(&identity);
        let domain = identity.domain.clone();
        let prefs = preferences(&net);
        self.state = state;
        self.net = net;
        self.identity = Some(identity);
        self.shared.update(|core| {
            core.login = LoginState::LoggedIn(Box::new(device));
            core.dns.domain = Some(domain);
            core.preferences = prefs;
        });
        // The registering session already knows the link's coordinators.
        self.saved_coordinators.clear();
        self.save_coordinators();
        self.save_index()
    }

    /// Forgets the active network without asking its coordinator, or
    /// abandons the first network's registration under way.
    pub(super) async fn logout(&mut self) -> Result<(), IpcError> {
        if let Some(active) = self.active {
            return self.remove_network(active, false).await;
        }
        if self.pending.is_none() {
            return Err(IpcError::NotLoggedIn);
        }
        self.cancel_registration().await;
        Ok(())
    }

    /// Abandons the first network's registration under way.
    pub(super) async fn cancel_registration(&mut self) {
        self.stop_session().await;
        self.pending = None;
        if let Err(error) = self.store.discard_joining() {
            tracing::warn!(error = %error_chain(&error), "the registration's key is not removed");
        }
        self.shared.update(|core| {
            core.login = LoginState::LoggedOut;
            core.session = SessionState::Idle;
        });
        self.forget_joined_operator();
    }

    /// Registers the network of an invite while another one stays active.
    pub(super) async fn add_with_invite(
        &mut self,
        login: Login,
        name: Option<OrgName>,
        coordinators: Vec<CoordinatorEndpoint>,
    ) -> Result<(), IpcError> {
        let coordinator = self.coordinator_of(login.coordinator)?;
        let credentials = Credentials::Invite {
            code: login.code,
            name: self.device_name(login.name)?,
            org_key: login.org_key,
        };
        let adding = Adding {
            coordinator,
            org_key: login.org_key,
            name,
            activate: login.activate,
            coordinators,
        };
        self.start_aside(adding, credentials).await
    }

    /// Registers a network without an invite while another one stays
    /// active.
    pub(super) async fn add_enrolled(
        &mut self,
        request: EnrollRequest,
        coordinators: Vec<CoordinatorEndpoint>,
    ) -> Result<(), IpcError> {
        let coordinator = self.coordinator_of(request.target.coordinator)?;
        let credentials = Credentials::Enroll {
            via: request.via,
            name: self.device_name(request.name)?,
            org_key: request.target.org_key,
        };
        let adding = Adding {
            coordinator,
            org_key: request.target.org_key,
            name: None,
            activate: request.activate,
            coordinators,
        };
        self.start_aside(adding, credentials).await
    }

    async fn start_aside(
        &mut self,
        adding: Adding,
        credentials: Credentials,
    ) -> Result<(), IpcError> {
        // A registration already under way is replaced.
        self.asides.abort_all();
        while self.asides.join_next().await.is_some() {}
        if !matches!(
            &credentials,
            Credentials::Enroll {
                via: EnrollVia::Login(_),
                ..
            }
        ) {
            // A sign-in's code is bound to the key that started it.
            self.store
                .discard_joining()
                .map_err(|error| failed(&error))?;
        }
        let keypair = self.registration_keypair()?;
        let config = self.session_config(
            adding.coordinator,
            &keypair.into(),
            adding.coordinators.clone(),
            None,
        );
        self.shared.update(|core| {
            core.last_error = None;
            core.join_error = None;
            core.enroll_error = None;
        });
        tracing::info!(coordinator = %adding.coordinator.address, activate = adding.activate, "registering another network");
        self.adding = Some(adding.clone());
        self.asides.spawn(async move {
            let result = saved::register_aside(config, credentials).await;
            AsideDone { adding, result }
        });
        Ok(())
    }

    fn coordinator_of(
        &self,
        requested: Option<CoordinatorTarget>,
    ) -> Result<CoordinatorTarget, IpcError> {
        requested.or(self.settings.coordinator).ok_or_else(|| {
            IpcError::Invalid(
                "no coordinator: pass its address and key or set [coordinator] in the service configuration"
                    .to_owned(),
            )
        })
    }

    fn device_name(&self, requested: Option<DeviceName>) -> Result<DeviceName, IpcError> {
        requested
            .or_else(|| self.settings.device_name.clone())
            .or_else(system_device_name)
            .ok_or_else(|| {
                IpcError::Invalid(
                    "no device name: pass one or set device_name in the service configuration"
                        .to_owned(),
                )
            })
    }

    /// Keeps a network registered aside, or says why it failed; switches
    /// to it when asked and it does not wait for approval.
    pub(super) async fn aside_done(&mut self, done: AsideDone) {
        self.keep_or_report(done).await;
        self.shared.set_gate(self.gate());
        self.shared.publish_state();
    }

    async fn keep_or_report(&mut self, done: AsideDone) {
        self.adding = None;
        let AsideDone { adding, result } = done;
        let aside = match result {
            Ok(aside) => aside,
            Err(error) => {
                let reason = error_chain(&error);
                tracing::warn!(%reason, "registering another network failed");
                let _ = self.store.discard_joining();
                let pending = PendingJoin {
                    coordinator: adding.coordinator,
                    org_key: adding.org_key,
                };
                self.shared.update(|core| {
                    if let AsideError::Stopped(stop) = &error {
                        core.join_error = pending.failure(stop);
                        core.enroll_error = PendingJoin::enroll_failure(stop);
                    }
                    core.last_error = Some(format!("login failed: {reason}"));
                });
                return;
            }
        };
        let org = aside.registration.org_key.org_id();
        if let Err(error) = self.check_room(Some(org)) {
            tracing::warn!(%error, "the registered network is not kept");
            let _ = self.store.discard_joining();
            self.shared.update(|core| {
                core.last_error = Some(error.to_string());
                if let IpcError::Join(error) = error {
                    core.join_error = Some(error);
                }
            });
            return;
        }
        if let Err(error) = self.keep_aside(org, &adding, &aside) {
            tracing::error!(%error, "the registered network is not kept");
            self.shared
                .update(|core| core.last_error = Some(error.to_string()));
            return;
        }
        tracing::info!(network = %org, pending = aside.pending, "network added");
        self.refresh_domains().await;
        if adding.activate
            && !aside.pending
            && let Err(error) = self.run_switch(org).await
        {
            tracing::warn!(%error, "cannot switch to the added network");
        }
    }

    fn keep_aside(&mut self, org: OrgId, adding: &Adding, aside: &Aside) -> Result<(), IpcError> {
        let state = self
            .store
            .adopt_joining(org)
            .map_err(|error| failed(&error))?;
        let identity = identity_of(adding.coordinator, &aside.registration);
        state
            .save_identity(&identity)
            .and_then(|()| state.save_prefs(&NetworkPrefs::default()))
            .map_err(|error| failed(&error))?;
        if let Some(netmap) = &aside.netmap
            && let Err(error) = state.save_netmap(netmap)
        {
            tracing::warn!(error = %error_chain(&error), "the added network's first netmap is not kept");
        }
        if !aside.coordinators.is_empty()
            && let Err(error) = state.save_coordinators(&aside.coordinators)
        {
            tracing::warn!(error = %error_chain(&error), "the added network's coordinators are not kept");
        }
        self.saved.push(SavedNetwork {
            id: org,
            label: NetworkLabel::derived(adding.name.as_ref(), &aside.registration.domain),
            org_name: adding.name.clone(),
            added_at: saved::now_secs(),
            last_active_at: None,
            standing: if aside.pending {
                Standing::Pending
            } else {
                Standing::Ready
            },
            checked_at: aside.pending.then(saved::now_secs),
            account: None,
            revoked_at: None,
        });
        self.save_index()
    }

    /// What switching to `to` would stop or block, if anything the person
    /// relies on.
    fn confirmation(&self, to: OrgId) -> Option<SwitchConfirmation> {
        self.tunnel.as_ref()?;
        let using = self.shared.status().exit.using;
        let exit = match using {
            ExitUse::Active { exit } | ExitUse::Unavailable { exit, .. } => Some(exit),
            ExitUse::Direct => None,
        };
        let target_exit = self
            .store
            .network(to)
            .prefs::<NetworkPrefs>()
            .ok()
            .and_then(|prefs| prefs.exit_node);
        let kill_switch_blocks =
            self.settings.exit.kill_switch && (exit.is_some() || target_exit.is_some());
        if exit.is_none() && !kill_switch_blocks {
            return None;
        }
        let exit_node = exit.and_then(|exit| {
            self.mesh
                .peers()
                .view()
                .and_then(|view| view.peers.get(&exit))
                .map(|peer| peer.record.unverified().name.clone())
        });
        Some(SwitchConfirmation {
            exit_node,
            kill_switch_blocks,
        })
    }

    async fn switch_network(&mut self, to: OrgId, confirmed: bool) -> Response {
        let network = self
            .saved
            .iter()
            .find(|network| network.id == to)
            .ok_or(IpcError::Network(NetworkError::Unknown))?;
        if self.active == Some(to) {
            // Asked again while its coordinator does not answer: try now
            // instead of waiting for the session's backoff.
            if self.switch.is_some_and(|run| run.to == to) && !self.identified && self.prefs.want_up
            {
                tracing::info!(network = %to, "retrying the network's coordinator now");
                self.stop_session().await;
                self.connect();
            }
            return Ok(Reply::Switching);
        }
        let state = saved::info_state(network.standing);
        if let Some(error) = NetworkError::of_state(state) {
            return Err(IpcError::Network(error));
        }
        if !confirmed && let Some(confirmation) = self.confirmation(to) {
            return Ok(Reply::NeedsConfirmation(Box::new(confirmation)));
        }
        self.run_switch(to).await?;
        Ok(Reply::Switching)
    }

    fn progress(&self, step: SwitchStep) {
        if let Some(run) = &self.switch {
            self.shared.set_switch(Some(run.progress(step)));
        }
    }

    /// Makes `to` the active network.
    pub(super) async fn run_switch(&mut self, to: OrgId) -> Result<(), IpcError> {
        // Everything the target needs is read before the current network
        // is left, so a broken target refuses without leaving.
        let state = self.store.network(to);
        let identity = state
            .identity()
            .map_err(|error| failed(&error))?
            .ok_or(IpcError::Network(NetworkError::Unknown))?;
        let net: NetworkPrefs = state.prefs().map_err(|error| failed(&error))?;
        let exit_in_use = matches!(
            self.shared.status().exit.using,
            ExitUse::Active { .. } | ExitUse::Unavailable { .. }
        );
        let blocks = self.settings.exit.kill_switch
            && self.tunnel.is_some()
            && (exit_in_use || net.exit_node.is_some() || self.switch.is_some_and(|run| run.hold));
        let from = self.switch.map_or(self.active, |run| run.from);
        tracing::info!(network = %to, hold = blocks, "switching network");
        self.switch = Some(SwitchRun {
            from,
            to,
            hold: blocks,
            started: Instant::now(),
            retries: 0,
            overdue: false,
        });
        self.progress(SwitchStep::Leaving);
        self.leave_active().await;

        self.progress(SwitchStep::Verifying);
        let (held, pairs) = held_view(&state, Some(&identity));
        let held = held.filter(|netmap| {
            let verifies = saved::verifies(netmap, identity.org_key);
            if !verifies {
                tracing::warn!(network = %to, "the held netmap does not verify; waiting for a fresh one");
            }
            verifies
        });

        self.progress(SwitchStep::Applying);
        self.active = Some(to);
        self.follow_dns_history();
        let now = saved::now_secs();
        if let Ok(network) = self.saved_mut(to) {
            network.last_active_at = Some(now);
            if network.standing == Standing::Approved {
                network.set_standing(Standing::Ready, saved::now_secs());
            }
        }
        // Written last: a crash before this leaves the previous one active.
        self.store
            .set_active(self.active)
            .map_err(|error| failed(&error))?;
        self.save_index()?;
        let device = self_device(&identity);
        let domain = identity.domain.clone();
        let prefs = preferences(&net);
        self.state = state;
        self.net = net;
        self.identity = Some(identity);
        self.shared.update(|core| {
            core.login = LoginState::LoggedIn(Box::new(device));
            core.dns.domain = Some(domain);
            core.preferences = prefs;
            core.session = SessionState::Idle;
            core.last_error = None;
        });
        if held.is_none() && self.tunnel.is_some() {
            // Nothing to address the interface with yet: it comes back
            // with the first netmap.
            tracing::warn!(
                "no held netmap for the network; the tunnel closes until its first netmap"
            );
            self.close_tunnel().await;
        }
        if !pairs.is_empty() {
            self.mesh.peers_mut().upsert_pairs(pairs);
        }
        if let Some(held) = held {
            self.apply_netmap(Arc::new(held), None).await;
        } else {
            self.apply_exit().await;
        }
        if self.prefs.want_up {
            self.connect();
        } else {
            // Down stays down: the switch is done.
            self.switch_up().await;
        }
        Ok(())
    }

    /// Saves and closes the active network's session and view, keeping the
    /// tunnel.
    async fn leave_active(&mut self) {
        self.save();
        self.stop_session().await;
        self.mesh.clear();
        self.dirty = false;
        self.offline.clear();
        self.shared.clear_netmap();
        self.shared
            .set_reauthentication(acequia_core::control::Reauthentication::default());
        self.shared.update(|core| {
            core.session = SessionState::Idle;
            core.dns.names = 0;
        });
        self.shared.publish_peers();
    }

    /// The switch's session is identified: the target is up.
    pub(super) async fn switch_up(&mut self) {
        let Some(run) = self.switch.take() else {
            return;
        };
        self.shared.set_switch(Some(run.progress(SwitchStep::Up)));
        self.shared.set_switch(None);
        tracing::info!(network = %run.to, elapsed_ms = run.started.elapsed().as_millis(), "switched network");
        self.shared.publish_switched(run.from, Some(run.to));
        if run.hold {
            self.apply_exit().await;
        }
    }

    /// The switch's session failed to connect once more.
    pub(super) fn switch_retrying(&mut self) {
        let Some(run) = &mut self.switch else {
            return;
        };
        run.retries = run.retries.saturating_add(1);
        if run.overdue {
            let next = self.next_attempt();
            self.progress(SwitchStep::Unreachable { next_attempt: next });
        }
    }

    /// The switch's session is not identified in time.
    pub(super) fn switch_overdue(&mut self) {
        let Some(run) = &mut self.switch else {
            return;
        };
        run.overdue = true;
        tracing::info!(network = %run.to, "the network's coordinator does not answer");
        let next = self.next_attempt();
        self.progress(SwitchStep::Unreachable { next_attempt: next });
        self.shared.publish_state();
    }

    /// Seconds until the session's next attempt, from its backoff.
    fn next_attempt(&self) -> u32 {
        let retries = self.switch.map_or(0, |run| run.retries);
        let tuning = self.settings.session;
        let backoff = tuning
            .backoff_initial
            .saturating_mul(1u32.checked_shl(retries.min(16)).unwrap_or(u32::MAX))
            .min(tuning.backoff_max);
        u32::try_from(backoff.as_secs().max(1)).unwrap_or(u32::MAX)
    }

    /// Forgets the switch under way (down, refused).
    pub(super) fn end_switch(&mut self) {
        if self.switch.take().is_some() {
            self.shared.set_switch(None);
        }
    }

    /// Moves the running tunnel to the active network.
    pub(super) async fn retarget_tunnel(&mut self, domains: &MeshDomains) {
        let wanted = self.system_dns_wanted();
        let (Some(identity), Some(view)) = (&self.identity, self.mesh.peers().view()) else {
            return;
        };
        let keypair = match self.keypair() {
            Ok(keypair) => keypair,
            Err(error) => {
                tracing::error!(%error, "cannot load the network's key");
                self.close_tunnel().await;
                return;
            }
        };
        let attached = self
            .data_plane
            .attach(Attach {
                node: identity.device,
                keypair: &keypair,
                coordinator: identity.coordinator,
                socket_hook: Some(&self.underlay.hook()),
                endpoints_changed: Some(&self.endpoints_changed),
            })
            .await;
        let moved = match (attached, &mut self.tunnel) {
            (Ok(io), Some(tunnel)) => tunnel
                .retarget(
                    io,
                    Retarget {
                        netmap: view,
                        aliases: self.mesh.aliases(),
                        domains,
                        resolver: self.mesh.resolver(),
                        system_dns: wanted,
                    },
                )
                .await
                .map_err(|error| error_chain(&error)),
            (Err(error), _) => Err(error_chain(&error)),
            (Ok(_), None) => return,
        };
        if let Err(reason) = moved {
            tracing::error!(%reason, "cannot move the tunnel to the network; taking it down");
            self.close_tunnel().await;
            self.shared.update(|core| {
                core.tunnel = TunnelState::Failed {
                    reason: reason.clone(),
                };
                core.last_error = Some(reason);
            });
            return;
        }
        if let Some(tunnel) = &self.tunnel {
            self.shared.set_engine(Some(Arc::clone(tunnel.engine())));
            self.shared
                .set_probe(Some(acequia_tunnel::status::Running::probe(
                    tunnel.engine(),
                    tunnel.io(),
                )));
            let (system, upstreams) = (tunnel.system_dns(), tunnel.upstreams());
            self.shared.update(|core| {
                core.dns.system = system;
                core.dns.upstreams = upstreams;
            });
        }
        self.mesh.forget_allowed();
        self.sync_allowed();
        self.offer_relay();
        self.admit_connected_in(self.mesh.all_connected_in()).await;
        self.report_endpoints().await;
    }

    /// Forgets a saved network; with `leave`, its coordinator is first
    /// asked to revoke the device (best effort, on a session of its own).
    pub(super) async fn remove_network(&mut self, id: OrgId, leave: bool) -> Result<(), IpcError> {
        let position = self
            .saved
            .iter()
            .position(|network| network.id == id)
            .ok_or(IpcError::Network(NetworkError::Unknown))?;
        if self.active == Some(id) {
            self.leave_network().await?;
        }
        let state = self.store.network(id);
        let identity = state.identity().ok().flatten();
        let keys = state.device_keys().ok();
        self.saved.remove(position);
        self.checked.remove(&id);
        let removed = self.store.remove(id);
        self.save_index()?;
        removed.map_err(|error| failed(&error))?;
        tracing::info!(network = %id, leave, "network removed");
        self.refresh_domains().await;
        if leave && let (Some(identity), Some(keys)) = (identity, keys) {
            let coordinator = CoordinatorTarget {
                address: identity.coordinator,
                key: identity.coordinator_key,
            };
            let next = next_coordinator_key(&state, coordinator.key);
            let config = self.session_config(coordinator, &keys, known_coordinators(&state), next);
            self.leaves.spawn(async move {
                match acequia_session::dormant::leave(&config, identity.device, identity.org_key)
                    .await
                {
                    Ok(()) => tracing::info!(device = %identity.device, "the organization revoked this device"),
                    Err(error) => tracing::warn!(
                        error = %error_chain(&error),
                        "the organization could not be asked to revoke this device; an admin has to"
                    ),
                }
            });
        }
        self.forget_joined_operator();
        Ok(())
    }

    /// Leaves the active network for none: down, no tunnel.
    async fn leave_network(&mut self) -> Result<(), IpcError> {
        let from = self.active;
        self.end_switch();
        self.disconnect().await;
        self.mesh.clear();
        self.dirty = false;
        self.offline.clear();
        self.blocklists.pin(
            &std::collections::BTreeSet::new(),
            &std::collections::BTreeSet::new(),
        );
        self.active = None;
        self.follow_dns_history();
        self.identity = None;
        self.net = NetworkPrefs::default();
        self.state = self.store.joining();
        self.store
            .set_active(None)
            .map_err(|error| failed(&error))?;
        self.set_want_up(false)?;
        self.shared.clear_netmap();
        self.shared
            .set_reauthentication(acequia_core::control::Reauthentication::default());
        self.shared.update(|core| {
            core.login = LoginState::LoggedOut;
            core.last_error = None;
            core.dns.domain = None;
            core.dns.names = 0;
            core.preferences = preferences(&NetworkPrefs::default());
        });
        self.shared.publish_peers();
        self.shared.publish_switched(from, None);
        Ok(())
    }

    /// Checks a dormant network waiting for approval, or for its person,
    /// now.
    fn check(&mut self, id: OrgId) -> Result<(), IpcError> {
        let network = self
            .saved
            .iter()
            .find(|network| network.id == id)
            .ok_or(IpcError::Network(NetworkError::Unknown))?;
        if self.active == Some(id) || !saved::waits(network.standing) {
            return Ok(());
        }
        if self
            .checked
            .get(&id)
            .is_some_and(|at| at.elapsed() < saved::CHECK_MIN_INTERVAL)
        {
            return Err(IpcError::Network(NetworkError::TooSoon));
        }
        self.spawn_check(id);
        Ok(())
    }

    fn spawn_check(&mut self, id: OrgId) {
        let state = self.store.network(id);
        let (Ok(Some(identity)), Ok(keys)) = (state.identity(), state.device_keys()) else {
            tracing::warn!(network = %id, "a saved network cannot be checked: its identity or key is missing");
            return;
        };
        self.checked.insert(id, Instant::now());
        let coordinator = CoordinatorTarget {
            address: identity.coordinator,
            key: identity.coordinator_key,
        };
        let next = next_coordinator_key(&state, coordinator.key);
        let config = self.session_config(coordinator, &keys, known_coordinators(&state), next);
        self.checks.spawn(async move {
            let result = saved::probe(config, &identity).await;
            CheckDone { id, result }
        });
    }

    /// Checks every dormant network waiting for approval, or for its
    /// person.
    pub(super) fn check_pending(&mut self) {
        let due: Vec<OrgId> = self
            .saved
            .iter()
            .filter(|network| {
                saved::waits(network.standing)
                    && Some(network.id) != self.active
                    && self
                        .checked
                        .get(&network.id)
                        .is_none_or(|at| at.elapsed() >= saved::CHECK_MIN_INTERVAL)
            })
            .map(|network| network.id)
            .collect();
        for id in due {
            self.spawn_check(id);
        }
    }

    /// Records what a check found.
    pub(super) fn check_done(&mut self, done: CheckDone) {
        let CheckDone { id, result } = done;
        let probe = match result {
            Ok(probed) => {
                if let Some(key) = probed.key {
                    saved::keep_key(&self.store.network(id), key);
                }
                probed.probe
            }
            Err(error) => {
                tracing::info!(network = %id, error = %error_chain(&error), "a saved network could not be checked");
                return;
            }
        };
        if let Probe::Admitted(Some(netmap)) = &probe
            && let Err(error) = self.store.network(id).save_netmap(netmap)
        {
            tracing::warn!(error = %error_chain(&error), "the approved network's netmap is not kept");
        }
        if let Ok(network) = self.saved_mut(id) {
            network.checked_at = Some(saved::now_secs());
            let standing = saved::standing(&probe, network.standing);
            tracing::info!(network = %id, ?standing, "saved network checked");
            network.set_standing(standing, saved::now_secs());
        }
        if let Err(error) = self.save_index() {
            tracing::warn!(%error, "the network's state is not saved");
        }
    }
}

/// The identity of a device `registration` registered through
/// `coordinator`.
fn identity_of(coordinator: CoordinatorTarget, registration: &Registration) -> Identity {
    Identity {
        coordinator: coordinator.address,
        coordinator_key: coordinator.key,
        device: registration.record.id(),
        org_key: registration.org_key,
        domain: registration.domain.clone(),
        name: registration.record.unverified().name.clone(),
    }
}
