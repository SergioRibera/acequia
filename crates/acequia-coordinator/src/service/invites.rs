//! Invite codes and their redemption.

use std::collections::BTreeSet;
use std::time::Duration;

use acequia_core::control::{InviteRejection, RedeemInvite, Registration};
use acequia_core::{DeviceId, InviteCode, InviteId, UserId};

use super::Coordinator;
use crate::error::Error;
use crate::model::{Clock, Device, Invite, InviteStatus, InviteTarget, UserName};

/// Who devices registered with a new invite belong to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NewInviteTarget {
    /// An existing user.
    User(UserId),
    /// A placeholder with this name, created now if it does not exist.
    NamedPlaceholder(UserName),
    /// A new randomly named placeholder for each redemption.
    RandomPlaceholder,
}

/// Parameters of a new invite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewInvite {
    /// Owner of registered devices.
    pub target: NewInviteTarget,
    /// Uses allowed; `None` for unlimited.
    pub max_uses: Option<u32>,
    /// Time until expiry.
    pub ttl: Duration,
}

impl<C: Clock> Coordinator<C> {
    /// Creates an invite. The returned code is the only copy of its secret:
    /// the database keeps a verifier, so a lost code cannot be shown again.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::UserNameTaken`] when a named
    /// placeholder's name belongs to a member, [`Error::Store`].
    pub async fn create_invite(&self, new: NewInvite) -> Result<(Invite, InviteCode), Error> {
        // A named placeholder changes the directory; plain invites do not,
        // but taking the revision lock keeps invite writes ordered too.
        let mut tx = self.directory_write().await?;
        let target = match new.target {
            NewInviteTarget::User(user) => {
                InviteTarget::User(self.load_user(&mut tx, user).await?.id)
            }
            NewInviteTarget::NamedPlaceholder(name) => {
                InviteTarget::User(self.named_placeholder(&mut tx, name).await?.id)
            }
            NewInviteTarget::RandomPlaceholder => InviteTarget::RandomPlaceholder,
        };
        let id = InviteId::random(self.org).map_err(Error::Randomness)?;
        let code = InviteCode::generate(id.local()).map_err(Error::Randomness)?;
        let now = self.now();
        let invite = Invite {
            id,
            target,
            max_uses: new.max_uses,
            uses: 0,
            expires_at: now.saturating_add(new.ttl),
            revoked_at: None,
            created_at: now,
        };
        tx.insert_invite(&invite, &code.secret().verifier()).await?;
        tx.commit().await?;
        tracing::info!(invite = %invite.id, expires_at = %invite.expires_at, "invite created");
        Ok((invite, code))
    }

    /// Every invite, newest first.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn invites(&self) -> Result<Vec<Invite>, Error> {
        let mut tx = self.store.read().await?;
        let invites = tx.invites(self.org).await?;
        tx.commit().await?;
        Ok(invites)
    }

    /// Revokes an invite; devices already registered with it stay.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownInvite`], [`Error::InviteAlreadyRevoked`],
    /// [`Error::Store`].
    pub async fn revoke_invite(&self, invite: InviteId) -> Result<Invite, Error> {
        let mut tx = self.store.write().await?;
        let (mut current, _) = if invite.org() == self.org {
            tx.invite(invite).await?
        } else {
            None
        }
        .ok_or(Error::UnknownInvite(invite))?;
        if current.revoked_at.is_some() {
            return Err(Error::InviteAlreadyRevoked(invite));
        }
        let now = self.now();
        tx.revoke_invite(invite, now).await?;
        current.revoked_at = Some(now);
        tx.commit().await?;
        tracing::info!(%invite, "invite revoked");
        Ok(current)
    }

    /// Registers a device with an invite code and returns its signed record.
    ///
    /// The caller must have checked that the node proved possession of
    /// `request.public_key`. Redeeming a valid code again with the key and name
    /// of a live device returns that device's registration without taking a
    /// use, so a node that lost the answer can
    /// retry.
    ///
    /// # Errors
    ///
    /// [`Error::InviteRejected`] (unknown ids and wrong secrets alike are
    /// [`InviteRejection::Invalid`]), [`Error::DeviceNameTaken`],
    /// [`Error::DeviceKeyTaken`], [`Error::Store`].
    pub async fn redeem(&self, request: &RedeemInvite) -> Result<Registration, Error> {
        let mut tx = self.directory_write().await?;
        let id = InviteId::new(self.org, request.code.id());
        let invalid = Error::InviteRejected(InviteRejection::Invalid);
        let Some((invite, verifier)) = tx.invite(id).await? else {
            tracing::info!(invite = %id, "redemption of an unknown invite");
            return Err(invalid);
        };
        // Constant-time comparison: the selector found the row, only the
        // secret's verifier proves possession of the code.
        if verifier != request.code.secret().verifier() {
            tracing::warn!(invite = %id, "redemption with a wrong invite secret");
            return Err(invalid);
        }
        // A node that lost the answer to its redemption retries with the same
        // code, key and name: hand it the registration it already has instead
        // of taking another use (a single-use invite is exhausted by then).
        // The caller has checked the transport proved possession of the key.
        if let Some(device) = tx.live_device_by_key(self.org, &request.public_key).await? {
            if device.name != request.name {
                return Err(Error::DeviceKeyTaken);
            }
            tx.commit().await?;
            tracing::info!(invite = %id, device = %device.id, "repeated redemption answered with the existing registration");
            return Ok(Registration {
                record: self.sign(device.record()),
                owner: device.owner,
                org_key: self.org_key(),
                domain: self.domain.clone(),
            });
        }
        let now = self.now();
        let rejection = match invite.status(now) {
            InviteStatus::Active => None,
            InviteStatus::Expired => Some(InviteRejection::Expired),
            InviteStatus::Exhausted => Some(InviteRejection::Exhausted),
            InviteStatus::Revoked => Some(InviteRejection::Revoked),
        };
        if let Some(reason) = rejection {
            tracing::info!(invite = %id, ?reason, "invite redemption rejected");
            return Err(Error::InviteRejected(reason));
        }
        if !tx.take_invite_use(id, now).await? {
            return Err(Error::InviteRejected(InviteRejection::Exhausted));
        }
        if tx
            .live_device_by_name(self.org, &request.name)
            .await?
            .is_some()
        {
            return Err(Error::DeviceNameTaken(request.name.clone()));
        }
        let owner = match invite.target {
            InviteTarget::User(user) => user,
            InviteTarget::RandomPlaceholder => self.random_placeholder(&mut tx).await?.id,
        };
        let device = Device {
            id: DeviceId::random(self.org).map_err(Error::Randomness)?,
            name: request.name.clone(),
            public_key: request.public_key,
            owner,
            groups: BTreeSet::new(),
            created_at: now,
            revoked_at: None,
        };
        tx.insert_device(&device).await.map_err(|error| {
            if error.is_unique_violation() {
                Error::DeviceNameTaken(request.name.clone())
            } else {
                error.into()
            }
        })?;
        tx.commit().await?;
        tracing::info!(invite = %id, device = %device.id, %owner, name = %device.name, "device registered");
        Ok(Registration {
            record: self.sign(device.record()),
            owner,
            org_key: self.org_key(),
            domain: self.domain.clone(),
        })
    }
}
