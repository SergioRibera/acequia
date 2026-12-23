//! Revoking many devices at once, for incidents: the operator selects,
//! looks at the plan and applies exactly that plan.

use std::collections::{BTreeMap, BTreeSet};

use acequia_core::control::admin::Role;
use acequia_core::{DeviceId, GroupId, InviteId, LocalId, UserId};

use super::Coordinator;
use crate::error::Error;
use crate::model::{Clock, Device, Timestamp, UserKind};
use crate::store::Tx;

/// Which live devices to revoke: those matching every criterion given.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DeviceSelection {
    /// Registered at this instant or later.
    pub since: Option<Timestamp>,
    /// Registered before this instant.
    pub until: Option<Timestamp>,
    /// Registered with this invite.
    pub invite: Option<InviteId>,
    /// Registered without an invite (provider sign-in or open enrollment).
    pub without_invite: bool,
    /// Owned by this user.
    pub owner: Option<UserId>,
    /// In this group: directly, through its owner or through a nested
    /// group.
    pub group: Option<GroupId>,
    /// Still waiting for approval.
    pub pending: bool,
    /// Owned by a placeholder: an account no person signed in to.
    pub placeholders: bool,
}

impl DeviceSelection {
    /// Whether no criterion is given: that would be every device, and
    /// [`Coordinator::plan_revocation`] refuses it.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// A device a plan is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SelectedDevice {
    /// The device.
    pub device: Device,
    /// Its owner's name.
    pub owner_name: String,
}

/// What a bulk revocation would do.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RevocationPlan {
    /// Devices it revokes, oldest first.
    pub revoke: Vec<SelectedDevice>,
    /// Selected devices it leaves alone, because no owner would keep a
    /// device: the only owner's, or every owner's.
    pub held: Vec<SelectedDevice>,
}

impl RevocationPlan {
    /// The ids of the devices it revokes.
    #[must_use]
    pub fn ids(&self) -> BTreeSet<DeviceId> {
        self.revoke.iter().map(|found| found.device.id).collect()
    }
}

/// What a bulk revocation did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Revoked {
    /// Devices revoked.
    pub revoked: Vec<DeviceId>,
    /// Devices left alone since the plan was made: revoked or gone
    /// meanwhile, or now the last ones of the organization's owners.
    pub skipped: Vec<DeviceId>,
}

impl<C: Clock> Coordinator<C> {
    /// The actor of what the server's operator does from the command line,
    /// who is no user of the organization: the all-zero local id.
    #[must_use]
    pub fn operator(&self) -> UserId {
        UserId::new(self.org, LocalId::from([0; 16]))
    }

    /// What revoking the devices `selection` matches would do. Changes
    /// nothing.
    ///
    /// # Errors
    ///
    /// [`Error::EmptySelection`], [`Error::UnknownUser`],
    /// [`Error::UnknownGroup`], [`Error::UnknownInvite`], [`Error::Store`].
    pub async fn plan_revocation(
        &self,
        selection: &DeviceSelection,
    ) -> Result<RevocationPlan, Error> {
        if selection.is_empty() {
            return Err(Error::EmptySelection);
        }
        let mut tx = self.store.read().await?;
        if let Some(owner) = selection.owner {
            self.load_user(&mut tx, owner).await?;
        }
        if let Some(invite) = selection.invite
            && tx.invite(invite).await?.is_none()
        {
            return Err(Error::UnknownInvite(invite));
        }
        let within = match selection.group {
            Some(group) => {
                self.load_group(&mut tx, group).await?;
                Some(self.nested_in(&mut tx, group).await?)
            }
            None => None,
        };
        let users: BTreeMap<UserId, _> = tx
            .users(self.org)
            .await?
            .into_iter()
            .map(|user| (user.id, user))
            .collect();
        let mut devices = tx.devices(self.org).await?;
        devices.sort_by_key(|device| (device.created_at, device.id));
        let found: Vec<SelectedDevice> = devices
            .into_iter()
            .filter(Device::is_live)
            .filter_map(|device| {
                let owner = users.get(&device.owner)?;
                let matches = selection.since.is_none_or(|at| device.created_at >= at)
                    && selection.until.is_none_or(|at| device.created_at < at)
                    && selection
                        .invite
                        .is_none_or(|invite| device.invite == Some(invite))
                    && (!selection.without_invite || device.invite.is_none())
                    && selection.owner.is_none_or(|owner| device.owner == owner)
                    && within.as_ref().is_none_or(|groups| {
                        !groups.is_disjoint(&device.groups) || !groups.is_disjoint(&owner.groups)
                    })
                    && (!selection.pending || device.pending)
                    && (!selection.placeholders || matches!(owner.kind, UserKind::Placeholder));
                matches.then(|| SelectedDevice {
                    owner_name: owner.name.as_str().to_owned(),
                    device,
                })
            })
            .collect();
        let ids = found.iter().map(|found| found.device.id).collect();
        let held = self.last_owner_devices(&mut tx, &ids).await?;
        tx.commit().await?;
        let (held, revoke) = found
            .into_iter()
            .partition(|found| held.contains(&found.device.id));
        Ok(RevocationPlan { revoke, held })
    }

    /// Revokes `devices` in one transaction, as the operator. Each one is
    /// audited like a single revocation, followed by one entry with
    /// `reason` and the count, and live sessions end as soon as their
    /// replica sees the new revision.
    ///
    /// The devices of the last owner are left alone (as
    /// [`RevocationPlan::held`]) unless `include_last_owner`.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn revoke_devices(
        &self,
        devices: &BTreeSet<DeviceId>,
        reason: &str,
        include_last_owner: bool,
    ) -> Result<Revoked, Error> {
        if devices.is_empty() {
            return Ok(Revoked::default());
        }
        let mut done = Revoked::default();
        let mut tx = self.directory_write().await?;
        let held = if include_last_owner {
            BTreeSet::new()
        } else {
            self.last_owner_devices(&mut tx, devices).await?
        };
        let now = self.now();
        for &id in devices {
            let live = match tx.device(id).await? {
                Some(device) if device.is_live() && !held.contains(&id) => device,
                _ => {
                    done.skipped.push(id);
                    continue;
                }
            };
            self.revoke_in(&mut tx, live, "admin", now).await?;
            tx.audit(self.operator(), "device.revoke", &id.to_string(), now)
                .await?;
            done.revoked.push(id);
        }
        if done.revoked.is_empty() {
            // Nothing changed: the revision stays where it was.
            return Ok(done);
        }
        tx.audit(
            self.operator(),
            "device.revoke_bulk",
            &format!("{} {reason}", done.revoked.len()),
            now,
        )
        .await?;
        tx.commit().await?;
        tracing::info!(
            revoked = done.revoked.len(),
            skipped = done.skipped.len(),
            reason,
            "devices revoked"
        );
        Ok(done)
    }

    /// `group` and every group nested in it.
    async fn nested_in(&self, tx: &mut Tx, group: GroupId) -> Result<BTreeSet<GroupId>, Error> {
        let groups = tx.groups(self.org).await?;
        let mut within = BTreeSet::from([group]);
        loop {
            let before = within.len();
            within.extend(
                groups
                    .iter()
                    .filter(|nested| !nested.parents.is_disjoint(&within))
                    .map(|nested| nested.id)
                    .collect::<Vec<_>>(),
            );
            if within.len() == before {
                return Ok(within);
            }
        }
    }

    /// Which of `devices` must stay so that the organization's owners are
    /// not locked out: those of owners, when there is one owner only or
    /// when no owner keeps another device of the network.
    async fn last_owner_devices(
        &self,
        tx: &mut Tx,
        devices: &BTreeSet<DeviceId>,
    ) -> Result<BTreeSet<DeviceId>, Error> {
        let owners: BTreeSet<UserId> = tx
            .role_members(self.org)
            .await?
            .into_iter()
            .filter(|(role, ..)| *role == Role::Owner)
            .map(|(_, user, _)| user)
            .collect();
        let mut theirs = BTreeSet::new();
        let mut keeps = false;
        for &owner in &owners {
            for device in tx.devices_owned_by(owner).await? {
                if devices.contains(&device.id) {
                    theirs.insert(device.id);
                } else {
                    keeps |= device.is_admitted();
                }
            }
        }
        Ok(if owners.len() > 1 && keeps {
            BTreeSet::new()
        } else {
            theirs
        })
    }
}
