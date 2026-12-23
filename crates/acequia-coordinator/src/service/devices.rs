//! Registered devices.

use acequia_core::control::{AuthRejection, AuthResult};
use acequia_core::{DeviceId, DeviceName, DevicePublicKey, SignedDeviceRecord};

use super::{Coordinator, Reach, is_id};
use crate::error::Error;
use crate::model::{Clock, Device, Timestamp};
use crate::store::Tx;

impl<C: Clock> Coordinator<C> {
    /// Every device, revoked ones included.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn devices(&self) -> Result<Vec<Device>, Error> {
        let mut tx = self.store.read().await?;
        let devices = tx.devices(self.org).await?;
        tx.commit().await?;
        Ok(devices)
    }

    /// The live device named `text`, or the device with id `text`.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::Store`].
    pub async fn device(&self, text: &str) -> Result<Device, Error> {
        let mut tx = self.store.read().await?;
        let device = self.find_device(&mut tx, text).await?;
        tx.commit().await?;
        Ok(device)
    }

    /// The device's current signed record.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::Store`].
    pub async fn device_record(&self, device: DeviceId) -> Result<SignedDeviceRecord, Error> {
        let mut tx = self.store.read().await?;
        let device = self.load_device(&mut tx, device).await?;
        tx.commit().await?;
        Ok(self.sign(device.record()))
    }

    /// Renames a live device; its record is re-signed in the next netmaps.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::DeviceRevoked`],
    /// [`Error::DeviceNameTaken`], [`Error::Store`].
    pub async fn rename_device(&self, device: DeviceId, name: DeviceName) -> Result<Device, Error> {
        self.rename_device_within(device, name, Reach::Anyone).await
    }

    /// Renames a device whose owner is within `reach`.
    pub(crate) async fn rename_device_within(
        &self,
        device: DeviceId,
        name: DeviceName,
        reach: Reach,
    ) -> Result<Device, Error> {
        let mut tx = self.directory_write().await?;
        let mut current = self.load_live_device(&mut tx, device).await?;
        self.check_reach(&mut tx, current.owner, reach).await?;
        if current.name != name {
            if tx.live_device_by_name(self.org, &name).await?.is_some() {
                return Err(Error::DeviceNameTaken(name));
            }
            tx.rename_device(device, &name).await?;
            current.name = name;
        }
        tx.commit().await?;
        tracing::info!(%device, name = %current.name, "device renamed");
        Ok(current)
    }

    /// Revokes a device: it leaves every netmap and can no longer
    /// authenticate. Its name and key become free for new devices.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::DeviceRevoked`] when already
    /// revoked, [`Error::Store`].
    pub async fn revoke_device(&self, device: DeviceId) -> Result<Device, Error> {
        self.revoke_device_within(device, Reach::Anyone).await
    }

    /// Revokes a device whose owner is within `reach`.
    pub(crate) async fn revoke_device_within(
        &self,
        device: DeviceId,
        reach: Reach,
    ) -> Result<Device, Error> {
        let mut tx = self.directory_write().await?;
        let current = self.load_live_device(&mut tx, device).await?;
        self.check_reach(&mut tx, current.owner, reach).await?;
        let reason = match super::webhooks::actor() {
            Some(super::webhooks::Actor::Token(_)) => "token",
            Some(super::webhooks::Actor::Directory) => "scim",
            Some(super::webhooks::Actor::User(_)) | None => "admin",
        };
        let current = self.revoke_in(&mut tx, current, reason, self.now()).await?;
        tx.commit().await?;
        tracing::info!(%device, "device revoked");
        Ok(current)
    }

    /// Revokes the live `device` inside `tx` and emits the event, saying
    /// `reason`.
    pub(super) async fn revoke_in(
        &self,
        tx: &mut Tx,
        mut device: Device,
        reason: &str,
        now: Timestamp,
    ) -> Result<Device, Error> {
        tx.revoke_device(device.id, now).await?;
        device.revoked_at = Some(now);
        let mut data = self.device_event(tx, &device).await?;
        data.reason = Some(reason.to_owned());
        self.emit(
            tx,
            acequia_core::control::admin::EventType::DeviceRevoked,
            data,
        )
        .await?;
        Ok(device)
    }

    /// The device leaves the organization by itself ("Dar de baja este
    /// equipo"): revoked like an admin revocation, audited as
    /// `device.leave` with its owner as the actor.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownDevice`], [`Error::DeviceRevoked`] when already
    /// revoked, [`Error::Store`].
    pub async fn leave(&self, device: DeviceId) -> Result<(), Error> {
        let mut tx = self.directory_write().await?;
        let current = self.load_live_device(&mut tx, device).await?;
        let now = self.now();
        tx.revoke_device(device, now).await?;
        tx.audit(current.owner, "device.leave", &device.to_string(), now)
            .await?;
        let mut data = self.device_event(&mut tx, &current).await?;
        data.reason = Some("left".to_owned());
        data.by = Some(super::webhooks::By {
            kind: "user".to_owned(),
            id: super::webhooks::id(current.owner),
            name: data.user.as_ref().and_then(|user| user.name.clone()),
        });
        self.emit(
            &mut tx,
            acequia_core::control::admin::EventType::DeviceRevoked,
            data,
        )
        .await?;
        tx.commit().await?;
        tracing::info!(%device, "device left");
        Ok(())
    }

    /// Checks that `device` may resume a session whose transport
    /// authenticated `key`: the registered key, or the one it announced
    /// ([`Self::announce_next_key`]), which becomes the registered one.
    ///
    /// # Errors
    ///
    /// [`Error::Store`]; rejections are an [`AuthResult::Rejected`].
    pub async fn authenticate(
        &self,
        device: DeviceId,
        key: &DevicePublicKey,
    ) -> Result<AuthResult, Error> {
        let mut tx = self.store.read().await?;
        let found = if device.org() == self.org {
            tx.device(device).await?
        } else {
            None
        };
        let next = match &found {
            Some(device) if device.is_live() && device.public_key != *key => {
                tx.upkeep(device.id).await?.and_then(|row| row.next_key)
            }
            _ => None,
        };
        tx.commit().await?;
        // The session proved it holds the key the device said it moves to:
        // that key is the device's from here on, the old one is nobody's.
        let found = match found {
            Some(mut device)
                if next == Some(*key) && self.adopt_next_key(device.id, key).await? =>
            {
                device.public_key = *key;
                Some(device)
            }
            found => found,
        };
        let result = match found {
            None => AuthResult::Rejected(AuthRejection::UnknownDevice),
            Some(found) if !found.is_live() && found.pending => {
                AuthResult::Rejected(AuthRejection::NotApproved)
            }
            Some(found) if !found.is_live() => AuthResult::Rejected(AuthRejection::Revoked),
            Some(found) if found.public_key != *key => {
                AuthResult::Rejected(AuthRejection::KeyMismatch)
            }
            Some(found) => AuthResult::Accepted {
                record: Box::new(self.sign(found.record())),
                owner: found.owner,
            },
        };
        if let AuthResult::Rejected(reason) = &result {
            tracing::info!(%device, ?reason, "device authentication rejected");
        }
        Ok(result)
    }

    pub(super) async fn find_device(&self, tx: &mut Tx, text: &str) -> Result<Device, Error> {
        let unknown = || Error::UnknownDevice(text.to_owned());
        let device = if is_id(text) {
            let id: DeviceId = text.parse().map_err(|_| unknown())?;
            if id.org() == self.org {
                tx.device(id).await?
            } else {
                None
            }
        } else {
            let name = DeviceName::try_from(text).map_err(|_| unknown())?;
            tx.live_device_by_name(self.org, &name).await?
        };
        device.ok_or_else(unknown)
    }

    pub(super) async fn load_device(&self, tx: &mut Tx, id: DeviceId) -> Result<Device, Error> {
        if id.org() != self.org {
            return Err(Error::UnknownDevice(id.to_string()));
        }
        tx.device(id)
            .await?
            .ok_or_else(|| Error::UnknownDevice(id.to_string()))
    }

    pub(super) async fn load_live_device(
        &self,
        tx: &mut Tx,
        id: DeviceId,
    ) -> Result<Device, Error> {
        let device = self.load_device(tx, id).await?;
        if !device.is_live() {
            return Err(Error::DeviceRevoked(id));
        }
        Ok(device)
    }
}
