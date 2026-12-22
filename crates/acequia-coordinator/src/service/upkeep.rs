//! What registered devices need over time.
//!
//! **Key rotation.** A device announces the key it moves to over a session
//! its current key authenticated ([`Coordinator::announce_next_key`]), then
//! authenticates with it: that commit replaces the registered key
//! ([`Coordinator::authenticate`]) and the old one stops authenticating at
//! once. Until then the old key stays the registered one, so whatever step
//! is lost, one key the device holds is always the coordinator's.
//!
//! **Re-authentication.** When owners set a period, a device whose person
//! has not proved it is theirs for that long is warned, then marked
//! expired by the sweep: outside every netmap, still registered. A proof
//! (its person signing in again, or an admin's renewal) brings it back as
//! it was. The columns say where each device stands, so sessions and
//! replicas agree; only the sweep moves them.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use acequia_core::control::Reauthentication;
use acequia_core::control::admin::{
    AdminError, Change, REAUTH_DEVICES_MAX, REAUTH_EXEMPT_MAX, REAUTH_PERIOD_DAYS_MAX,
    REAUTH_WARNING_DAYS_MAX, ReauthenticationDevice, ReauthenticationSpec, ReauthenticationView,
    Role, WithoutProvider,
};
use acequia_core::{DeviceId, DevicePublicKey, GroupId, UserId};

use super::admin::{Effect, Prepared};
use super::{Coordinator, Reach};
use crate::error::Error;
use crate::model::{Clock, Device, Timestamp, User, UserKind};
use crate::store::{ProofRow, Tx};

const DAY: i64 = 86_400;

/// When devices replace their keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyRotation {
    /// Age at which a key is replaced; `None`: only when asked with
    /// [`Coordinator::rotate_device_key`].
    pub every: Option<Duration>,
    /// How long a device keeps answering its peers with the old key after
    /// moving, and the relay keeps carrying it.
    pub overlap: Duration,
}

impl Default for KeyRotation {
    fn default() -> Self {
        Self {
            every: Some(Duration::from_hours(30 * 24)),
            overlap: Duration::from_mins(10),
        }
    }
}

/// What a device's session should tell it now.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Upkeep {
    /// Its key is due to be replaced.
    pub rotate: bool,
    /// The operator asked for it: no waiting for a quieter moment.
    pub rotate_now: bool,
    /// Where its person's proof stands.
    pub reauthentication: Reauthentication,
}

/// What decides whether a device can expire.
struct Rules {
    spec: ReauthenticationSpec,
    /// The exempt groups and every group nested in them.
    exempt: BTreeSet<GroupId>,
    users: BTreeMap<UserId, User>,
    owners: BTreeSet<UserId>,
}

impl Rules {
    async fn load<C: Clock>(
        coordinator: &Coordinator<C>,
        tx: &mut Tx,
        spec: ReauthenticationSpec,
    ) -> Result<Self, Error> {
        let org = coordinator.org;
        let nesting = tx.all_group_parents(org).await?;
        let mut exempt: BTreeSet<GroupId> = spec.exempt_groups.iter().copied().collect();
        let mut frontier: Vec<GroupId> = exempt.iter().copied().collect();
        while let Some(at) = frontier.pop() {
            for (&child, parents) in &nesting {
                if parents.contains(&at) && exempt.insert(child) {
                    frontier.push(child);
                }
            }
        }
        let users = tx
            .users(org)
            .await?
            .into_iter()
            .map(|user| (user.id, user))
            .collect();
        let owners = tx
            .role_members(org)
            .await?
            .into_iter()
            .filter(|(role, ..)| *role == Role::Owner)
            .map(|(_, user, _)| user)
            .collect();
        Ok(Self {
            spec,
            exempt,
            users,
            owners,
        })
    }

    /// Whether `device` can expire at all.
    fn applies<C: Clock>(&self, coordinator: &Coordinator<C>, device: &Device) -> bool {
        if !self.spec.enabled() || self.spec.exempt_devices.contains(&device.id) {
            return false;
        }
        let user = self.users.get(&device.owner);
        let exempt = |groups: &BTreeSet<GroupId>| !groups.is_disjoint(&self.exempt);
        if exempt(&device.groups) || user.is_some_and(|user| exempt(&user.groups)) {
            return false;
        }
        self.spec.without_provider == WithoutProvider::AdminRenews
            || user.is_some_and(|user| coordinator.can_sign_in(user))
    }
}

/// When a device expires: a period after its proof, and never before it
/// was warned for the whole warning period.
fn due(spec: &ReauthenticationSpec, proof: &ProofRow) -> Option<i64> {
    let warned = proof.warned_at?;
    let period = i64::from(spec.period_days) * DAY;
    let warning = i64::from(spec.warning_days) * DAY;
    Some(
        proof
            .proven_at
            .0
            .saturating_add(period)
            .max(warned.0.saturating_add(warning)),
    )
}

/// What the sweep does to one device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    Warn,
    Expire,
    /// It no longer has to prove anything soon: forget the warning and let
    /// it back.
    Clear,
    /// It expired and is the last way in for an owner.
    Return,
}

impl<C: Clock> Coordinator<C> {
    /// Sets when devices replace their keys.
    #[must_use]
    pub const fn with_key_rotation(mut self, rotation: KeyRotation) -> Self {
        self.rotation = rotation;
        self
    }

    /// When devices replace their keys.
    #[must_use]
    pub const fn key_rotation(&self) -> KeyRotation {
        self.rotation
    }

    /// Whether `user` can prove a device is theirs by signing in: bound to
    /// an identity of a provider configured now.
    fn can_sign_in(&self, user: &User) -> bool {
        match &user.kind {
            UserKind::Member {
                identity: Some(identity),
            } => self
                .enrollment
                .oidc
                .as_ref()
                .is_some_and(|oidc| oidc.name_of_issuer(&identity.provider).is_some()),
            UserKind::Member { identity: None } | UserKind::Placeholder => false,
        }
    }

    /// What `device`'s session should tell it now.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::Store`].
    pub async fn upkeep(&self, device: DeviceId) -> Result<Upkeep, Error> {
        let mut tx = self.store.read().await?;
        let row = tx
            .upkeep(device)
            .await?
            .ok_or_else(|| Error::UnknownDevice(device.to_string()))?;
        let mut upkeep = Upkeep {
            rotate: row.rotate || self.rotation_due(device, row.key_since),
            rotate_now: row.rotate,
            reauthentication: Reauthentication::default(),
        };
        if let Some(proof) = tx.device_proof(device).await?
            && (proof.device.expired || proof.warned_at.is_some())
        {
            let spec = tx.reauthentication(self.org).await?;
            let owner = self.load_user(&mut tx, proof.device.owner).await?;
            upkeep.reauthentication = Reauthentication {
                due: due(&spec, &proof),
                expired: proof.device.expired,
                sign_in: self.can_sign_in(&owner),
            };
        }
        tx.commit().await?;
        Ok(upkeep)
    }

    /// Whether a key registered at `since` is old enough. Devices are
    /// spread over the last tenth of the period, so an organization that
    /// joined in one afternoon does not rotate in one.
    fn rotation_due(&self, device: DeviceId, since: Timestamp) -> bool {
        let Some(every) = self.rotation.every else {
            return false;
        };
        let every = i64::try_from(every.as_secs()).unwrap_or(i64::MAX);
        let spread = i64::from(blake3::hash(device.to_string().as_bytes()).as_bytes()[0]);
        let age = self.now().0.saturating_sub(since.0);
        age >= every - every / 10 * spread / 255
    }

    /// Records `next` as the key `device` moves to, over a session that
    /// authenticated `current` and proved (the transport did not: the
    /// device does by authenticating with it) nothing about `next` yet.
    /// `false` when `current` is not the registered key or `next` is
    /// another device's.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::DeviceRevoked`], [`Error::Store`].
    pub async fn announce_next_key(
        &self,
        device: DeviceId,
        current: &DevicePublicKey,
        next: &DevicePublicKey,
    ) -> Result<bool, Error> {
        let mut tx = self.store.write().await?;
        let found = self.load_live_device(&mut tx, device).await?;
        if found.public_key != *current || next == current || tx.key_in_use(device, next).await? {
            return Ok(false);
        }
        match tx.set_next_key(device, next).await {
            Ok(()) => {}
            Err(error) if error.is_unique_violation() => return Ok(false),
            Err(error) => return Err(error.into()),
        }
        tx.commit().await?;
        tracing::debug!(%device, "device key announced");
        Ok(true)
    }

    /// Replaces `device`'s registered key by the `key` it announced and now
    /// authenticated with. `false` when it announced no such key.
    pub(super) async fn adopt_next_key(
        &self,
        device: DeviceId,
        key: &DevicePublicKey,
    ) -> Result<bool, Error> {
        let mut tx = self.directory_write().await?;
        let found = self.load_live_device(&mut tx, device).await?;
        // Taken since it was announced (a device registered with it).
        if tx.key_in_use(device, key).await? {
            return Ok(false);
        }
        let now = self.now();
        if !tx
            .promote_next_key(device, &found.public_key, key, now)
            .await?
        {
            // Another session of the device was first.
            return Ok(self.load_live_device(&mut tx, device).await?.public_key == *key);
        }
        tx.audit(found.owner, "device.rotate-key", &device.to_string(), now)
            .await?;
        tx.commit().await?;
        tracing::info!(%device, "device key replaced");
        Ok(true)
    }

    /// Asks `device` to replace its key as soon as it is connected.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::DeviceRevoked`], [`Error::Store`].
    pub async fn rotate_device_key(&self, device: DeviceId) -> Result<(), Error> {
        let mut tx = self.directory_write().await?;
        self.load_live_device(&mut tx, device).await?;
        tx.request_rotation(device).await?;
        tx.commit().await?;
        tracing::info!(%device, "device key rotation asked for");
        Ok(())
    }

    /// Someone vouched for `device`: its re-authentication period starts
    /// again, and it is part of the network again when it had expired.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::DeviceRevoked`],
    /// [`Error::AwaitingApproval`], [`Error::Store`].
    pub async fn renew_device(&self, device: DeviceId) -> Result<Device, Error> {
        self.renew_device_within(device, Reach::Anyone).await
    }

    /// Renews a device whose owner is within `reach`.
    pub(crate) async fn renew_device_within(
        &self,
        device: DeviceId,
        reach: Reach,
    ) -> Result<Device, Error> {
        let mut tx = self.directory_write().await?;
        let mut found = self.load_live_device(&mut tx, device).await?;
        self.check_reach(&mut tx, found.owner, reach).await?;
        if found.pending {
            return Err(Error::AwaitingApproval(device));
        }
        let returned = tx.prove_device(device, self.now()).await?;
        tx.commit().await?;
        found.expired = false;
        tracing::info!(%device, returned, "device renewed");
        Ok(found)
    }

    /// The setting in force and the devices it warns or expired, soonest
    /// first.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn reauthentication(&self) -> Result<ReauthenticationView, Error> {
        let mut tx = self.store.read().await?;
        let spec = tx.reauthentication(self.org).await?;
        let rows = tx.proofs_due(self.org, i64::MIN).await?;
        let mut devices = Vec::with_capacity(rows.len());
        for proof in rows {
            let owner = self.load_user(&mut tx, proof.device.owner).await?;
            devices.push(ReauthenticationDevice {
                device: proof.device.id,
                name: proof.device.name.clone(),
                owner: owner.id,
                owner_name: owner.name.as_str().to_owned(),
                due: due(&spec, &proof).unwrap_or(proof.proven_at.0),
                expired: proof.device.expired,
                sign_in: self.can_sign_in(&owner),
            });
        }
        tx.commit().await?;
        devices.sort_by(|a, b| (!a.expired, a.due, &a.name).cmp(&(!b.expired, b.due, &b.name)));
        let expired = devices.iter().filter(|device| device.expired).count();
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let view = ReauthenticationView {
            spec,
            providers: self
                .enrollment
                .oidc
                .as_ref()
                .map_or(0, |oidc| count(oidc.providers().len())),
            expired: count(expired),
            warned: count(devices.len() - expired),
            devices,
        };
        Ok(ReauthenticationView {
            devices: view.devices.into_iter().take(REAUTH_DEVICES_MAX).collect(),
            ..view
        })
    }

    /// Replaces the setting, as the operator (owners go through
    /// [`acequia_core::control::admin::Change::Reauthentication`]). Nothing
    /// expires before it was warned about.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidReauthentication`], [`Error::UnknownGroup`],
    /// [`Error::UnknownDevice`], [`Error::Store`].
    pub async fn set_reauthentication(&self, spec: &ReauthenticationSpec) -> Result<(), Error> {
        check_spec(spec)?;
        let mut tx = self.store.write().await?;
        self.save_reauthentication(&mut tx, spec).await?;
        tx.commit().await?;
        tracing::info!(
            period_days = spec.period_days,
            warning_days = spec.warning_days,
            "re-authentication setting replaced"
        );
        Ok(())
    }

    /// Checks and stores `spec` inside `tx`.
    pub(super) async fn save_reauthentication(
        &self,
        tx: &mut Tx,
        spec: &ReauthenticationSpec,
    ) -> Result<(), Error> {
        for &group in &spec.exempt_groups {
            self.load_group(tx, group).await?;
        }
        for &device in &spec.exempt_devices {
            self.load_device(tx, device).await?;
        }
        tx.set_reauthentication(self.org, spec).await?;
        Ok(())
    }

    /// Warns devices close to expiring, expires those past it and lets back
    /// those the setting no longer concerns; how many moved. Every replica
    /// calls it; the second one finds nothing to do.
    ///
    /// At least one device of an owner that is part of the network stays
    /// so, whatever the setting: the one proven last does not expire, and
    /// returns if the others went away. An organization can therefore not
    /// lock out all its owners.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn sweep_reauthentication(&self) -> Result<usize, Error> {
        let mut tx = self.store.read().await?;
        let steps = self.reauthentication_steps(&mut tx).await?;
        tx.commit().await?;
        if steps.is_empty() {
            return Ok(0);
        }
        // Decided again under the organization lock.
        let mut tx = self.directory_write().await?;
        let steps = self.reauthentication_steps(&mut tx).await?;
        let now = self.now();
        for &(device, step) in &steps {
            match step {
                Step::Warn => tx.set_warned(device, Some(now)).await?,
                Step::Expire => {
                    tx.set_expired(device, true).await?;
                }
                Step::Return => {
                    tx.set_expired(device, false).await?;
                }
                Step::Clear => {
                    tx.set_expired(device, false).await?;
                    tx.set_warned(device, None).await?;
                }
            }
        }
        if steps.is_empty() {
            return Ok(0);
        }
        tx.commit().await?;
        let count = |wanted: Step| steps.iter().filter(|(_, step)| *step == wanted).count();
        tracing::info!(
            warned = count(Step::Warn),
            expired = count(Step::Expire),
            cleared = count(Step::Clear),
            returned = count(Step::Return),
            "re-authentication swept"
        );
        Ok(steps.len())
    }

    async fn reauthentication_steps(&self, tx: &mut Tx) -> Result<Vec<(DeviceId, Step)>, Error> {
        let now = self.now().0;
        let spec = tx.reauthentication(self.org).await?;
        let lead = i64::from(spec.period_days.saturating_sub(spec.warning_days)) * DAY;
        let before = if spec.enabled() { now - lead } else { i64::MIN };
        let rows = tx.proofs_due(self.org, before).await?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let rules = Rules::load(self, tx, spec).await?;
        let mut steps = Vec::new();
        let mut owned = Vec::new();
        for proof in rows {
            let id = proof.device.id;
            let step = if !rules.applies(self, &proof.device) || proof.proven_at.0 > before {
                (proof.device.expired || proof.warned_at.is_some()).then_some(Step::Clear)
            } else {
                match due(&rules.spec, &proof) {
                    None => Some(Step::Warn),
                    Some(due) if due <= now && !proof.device.expired => Some(Step::Expire),
                    // The period was made longer, or the warning.
                    Some(due) if due > now && proof.device.expired => Some(Step::Return),
                    Some(_) => None,
                }
            };
            if rules.owners.contains(&proof.device.owner) {
                owned.push((proof.proven_at, id, proof.device.expired, step));
            }
            steps.extend(step.map(|step| (id, step)));
        }
        // Owners' devices this sweep does not touch are usable: only when
        // none is does one of these have to be.
        let touched: BTreeSet<DeviceId> = owned.iter().map(|&(_, id, ..)| id).collect();
        let stays = |expired: bool, step: Option<Step>| match step {
            Some(Step::Expire) => false,
            Some(Step::Clear | Step::Return) => true,
            Some(Step::Warn) | None => !expired,
        };
        if owned
            .iter()
            .any(|&(.., expired, step)| stays(expired, step))
        {
            return Ok(steps);
        }
        let usable = tx
            .live_devices_of(self.org, &rules.owners)
            .await?
            .into_iter()
            .any(|device| !touched.contains(&device));
        if usable {
            return Ok(steps);
        }
        if let Some(&(_, keep, expired, _)) =
            owned.iter().max_by_key(|&&(proven, id, ..)| (proven, id))
        {
            steps.retain(|&(id, _)| id != keep);
            if expired {
                steps.push((keep, Step::Return));
            }
        }
        Ok(steps)
    }
}

/// Bounds of a setting; whether what it names exists is checked when it is
/// stored.
///
/// # Errors
///
/// [`Error::InvalidReauthentication`].
pub(super) fn check_spec(spec: &ReauthenticationSpec) -> Result<(), Error> {
    let refuse = |reason: &'static str| Err(Error::InvalidReauthentication(reason));
    if spec.period_days > REAUTH_PERIOD_DAYS_MAX {
        return refuse("the period is at most 730 days");
    }
    if spec.warning_days > REAUTH_WARNING_DAYS_MAX {
        return refuse("the warning is at most 30 days");
    }
    if spec.enabled() && (spec.warning_days == 0 || spec.warning_days >= spec.period_days) {
        return refuse("the warning is at least one day and shorter than the period");
    }
    if spec.exempt_groups.len() > REAUTH_EXEMPT_MAX || spec.exempt_devices.len() > REAUTH_EXEMPT_MAX
    {
        return refuse("at most 256 groups and 256 devices are exempt");
    }
    let distinct = spec.exempt_groups.iter().collect::<BTreeSet<_>>().len()
        == spec.exempt_groups.len()
        && spec.exempt_devices.iter().collect::<BTreeSet<_>>().len() == spec.exempt_devices.len();
    if !distinct {
        return refuse("an exemption is listed twice");
    }
    Ok(())
}

/// How the history names a setting.
fn summary(spec: &ReauthenticationSpec) -> String {
    if !spec.enabled() {
        return "Turned re-authentication off.".to_owned();
    }
    let without = match spec.without_provider {
        WithoutProvider::Exempt => "people without a sign-in provider exempt",
        WithoutProvider::AdminRenews => "an admin renews devices of people without a provider",
    };
    format!(
        "Devices prove their person every {} days, told {} days before; {without}; exempt: {} groups, {} devices.",
        spec.period_days,
        spec.warning_days,
        spec.exempt_groups.len(),
        spec.exempt_devices.len(),
    )
}

/// The subject of changes to the setting.
const SUBJECT: &str = "reauthentication";

impl<C: Clock> Coordinator<C> {
    /// Prepares a change of the setting. Turning it off is a change like
    /// turning it on: both decide who gets in, so neither skips approval.
    pub(super) async fn prepare_reauthentication(
        &self,
        tx: &mut Tx,
        spec: ReauthenticationSpec,
        version: u64,
    ) -> Result<Prepared, AdminError> {
        check_spec(&spec).map_err(super::admin::refused)?;
        let before = tx.reauthentication(self.org).await?;
        if before == spec {
            return Err(AdminError::NoChange);
        }
        for &group in &spec.exempt_groups {
            self.load_group(tx, group).await?;
        }
        for &device in &spec.exempt_devices {
            self.load_live_device(tx, device).await?;
        }
        let mut prepared = Prepared::new(
            Change::Reauthentication(spec.clone()),
            SUBJECT.to_owned(),
            summary(&spec),
            Effect::Reauthentication(Box::new(spec)),
            version,
        );
        prepared.set_inverse(Change::Reauthentication(before));
        Ok(prepared)
    }
}
