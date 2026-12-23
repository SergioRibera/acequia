//! Devices and their direct group memberships.

use std::collections::{BTreeMap, BTreeSet};

use acequia_core::{DeviceId, DeviceName, DevicePublicKey, GroupId, InviteId, OrgId, UserId};
use sqlx::any::AnyRow;

use super::{Changed, RowExt as _, StoreError, Tx, local_blob, org_blob};
use crate::model::{Device, Timestamp};

/// What [`device_from_row`] reads. Whether the owner is suspended is read
/// from their row every time, so no device can disagree with it.
macro_rules! device_columns {
    () => {
        "id, name, public_key, owner, created_at, revoked_at, pending, invite, expired, \
         (SELECT CAST(CASE WHEN owners.suspended_at IS NULL THEN 0 ELSE 1 END AS BIGINT) \
          FROM users owners WHERE owners.org = devices.org AND owners.id = devices.owner) \
         AS owner_suspended"
    };
}
pub(super) use device_columns;

macro_rules! select_devices {
    ($condition:literal) => {
        concat!("SELECT ", device_columns!(), " FROM devices ", $condition)
    };
}

/// Outcome of [`Tx::insert_new_device`].
#[derive(Debug)]
pub(crate) enum NewDevice {
    /// The device was inserted.
    Inserted,
    /// A live device already uses the key (checked first).
    KeyTaken(Box<Device>),
    /// A live device already has the name.
    NameTaken,
}

impl Tx {
    /// Inserts `device`; when a live device already has its key or name,
    /// says which instead of failing. The insert runs under a savepoint, so
    /// a unique violation leaves the transaction usable (Postgres aborts a
    /// transaction on any error otherwise) and the rows it collided with,
    /// committed by a concurrent transaction, are read back to tell the two
    /// partial indexes apart without parsing driver messages.
    pub(crate) async fn insert_new_device(
        &mut self,
        device: &Device,
    ) -> Result<NewDevice, StoreError> {
        self.execute_raw("SAVEPOINT insert_new_device", "open a savepoint")
            .await?;
        match self.insert_device(device).await {
            Ok(()) => {
                self.execute_raw("RELEASE SAVEPOINT insert_new_device", "release a savepoint")
                    .await?;
                Ok(NewDevice::Inserted)
            }
            Err(error) if error.is_unique_violation() => {
                self.execute_raw(
                    "ROLLBACK TO SAVEPOINT insert_new_device",
                    "roll back to a savepoint",
                )
                .await?;
                let org = device.id.org();
                if let Some(existing) = self.live_device_by_key(org, &device.public_key).await? {
                    return Ok(NewDevice::KeyTaken(Box::new(existing)));
                }
                if self.live_device_by_name(org, &device.name).await?.is_some() {
                    return Ok(NewDevice::NameTaken);
                }
                Err(error)
            }
            Err(error) => Err(error),
        }
    }

    pub(crate) async fn insert_device(&mut self, device: &Device) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO devices \
             (org, id, name, public_key, owner, created_at, revoked_at, pending, invite) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(org_blob(device.id.org()))
        .bind(local_blob(device.id))
        .bind(device.name.as_str())
        .bind(device.public_key.as_bytes().as_slice())
        .bind(local_blob(device.owner))
        .bind(device.created_at.0)
        .bind(device.revoked_at.map(|time| time.0))
        .bind(i64::from(device.pending))
        .bind(device.invite.map(local_blob))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("register a device"))?;
        self.record(Changed::Device(device.id));
        for &group in &device.groups {
            self.add_device_group(device.id, group).await?;
        }
        Ok(())
    }

    pub(crate) async fn device(&mut self, id: DeviceId) -> Result<Option<Device>, StoreError> {
        let row = sqlx::query(select_devices!("WHERE org = $1 AND id = $2"))
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .fetch_optional(&mut *self.inner)
            .await
            .map_err(StoreError::query("read a device"))?;
        self.complete_device(id.org(), row).await
    }

    /// The live device named `name`, if any.
    pub(crate) async fn live_device_by_name(
        &mut self,
        org: OrgId,
        name: &DeviceName,
    ) -> Result<Option<Device>, StoreError> {
        let row = sqlx::query(select_devices!(
            "WHERE org = $1 AND name = $2 AND revoked_at IS NULL"
        ))
        .bind(org_blob(org))
        .bind(name.as_str())
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("find a device by name"))?;
        self.complete_device(org, row).await
    }

    /// The live device using `key`, if any.
    pub(crate) async fn live_device_by_key(
        &mut self,
        org: OrgId,
        key: &DevicePublicKey,
    ) -> Result<Option<Device>, StoreError> {
        let row = sqlx::query(select_devices!(
            "WHERE org = $1 AND public_key = $2 AND revoked_at IS NULL"
        ))
        .bind(org_blob(org))
        .bind(key.as_bytes().as_slice())
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("find a device by key"))?;
        self.complete_device(org, row).await
    }

    /// Every device, revoked ones included, ordered by name.
    pub(crate) async fn devices(&mut self, org: OrgId) -> Result<Vec<Device>, StoreError> {
        let rows = sqlx::query(select_devices!("WHERE org = $1 ORDER BY name, created_at"))
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list devices"))?;
        let mut memberships = self.all_device_groups(org).await?;
        rows.iter()
            .map(|row| {
                let mut device = device_from_row(org, row)?;
                device.groups = memberships.remove(&device.id).unwrap_or_default();
                Ok(device)
            })
            .collect()
    }

    /// The devices that only the suspension of their owner keeps out.
    pub(crate) async fn suspended_devices(
        &mut self,
        org: OrgId,
    ) -> Result<Vec<Device>, StoreError> {
        let rows = sqlx::query(select_devices!(
            "WHERE org = $1 AND revoked_at IS NULL AND pending = 0 AND expired = 0 \
             AND owner IN (SELECT id FROM users WHERE org = $1 AND suspended_at IS NOT NULL)"
        ))
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list devices of suspended people"))?;
        if rows.is_empty() {
            return Ok(Vec::new());
        }
        let mut memberships = self.all_device_groups(org).await?;
        rows.iter()
            .map(|row| {
                let mut device = device_from_row(org, row)?;
                device.groups = memberships.remove(&device.id).unwrap_or_default();
                Ok(device)
            })
            .collect()
    }

    pub(crate) async fn rename_device(
        &mut self,
        id: DeviceId,
        name: &DeviceName,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE devices SET name = $3 WHERE org = $1 AND id = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .bind(name.as_str())
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("rename a device"))?;
        self.record(Changed::Device(id));
        Ok(())
    }

    pub(crate) async fn revoke_device(
        &mut self,
        id: DeviceId,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE devices SET revoked_at = $3 \
             WHERE org = $1 AND id = $2 AND revoked_at IS NULL",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("revoke a device"))?;
        self.record(Changed::Device(id));
        Ok(())
    }

    /// Admits the pending, live `device`; `false` when it was not waiting
    /// (approved, rejected or revoked meanwhile). One conditional
    /// statement, so two admins deciding at once cannot both succeed.
    pub(crate) async fn approve_device(&mut self, id: DeviceId) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE devices SET pending = 0 \
             WHERE org = $1 AND id = $2 AND pending = 1 AND revoked_at IS NULL",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("approve a device"))?;
        let approved = done.rows_affected() == 1;
        if approved {
            self.record(Changed::Device(id));
        }
        Ok(approved)
    }

    /// Turns the pending, live `device` away (revokes it, keeping it
    /// pending); `false` when it was not waiting.
    pub(crate) async fn reject_device(
        &mut self,
        id: DeviceId,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE devices SET revoked_at = $3 \
             WHERE org = $1 AND id = $2 AND pending = 1 AND revoked_at IS NULL",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("reject a device"))?;
        let rejected = done.rows_affected() == 1;
        if rejected {
            self.record(Changed::Device(id));
        }
        Ok(rejected)
    }

    /// The devices `owner` holds (not revoked; waiting for approval
    /// included), by name.
    pub(crate) async fn devices_owned_by(
        &mut self,
        owner: UserId,
    ) -> Result<Vec<Device>, StoreError> {
        let org = owner.org();
        let rows = sqlx::query(select_devices!(
            "WHERE org = $1 AND owner = $2 AND revoked_at IS NULL \
             ORDER BY name, id"
        ))
        .bind(org_blob(org))
        .bind(local_blob(owner))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list a user's devices"))?;
        rows.iter().map(|row| device_from_row(org, row)).collect()
    }

    /// Live devices waiting for approval, oldest first.
    pub(crate) async fn pending_devices(&mut self, org: OrgId) -> Result<Vec<Device>, StoreError> {
        let rows = sqlx::query(select_devices!(
            "WHERE org = $1 AND pending = 1 AND revoked_at IS NULL \
             ORDER BY created_at, id"
        ))
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list pending devices"))?;
        rows.iter().map(|row| device_from_row(org, row)).collect()
    }

    /// Direct group memberships of every device.
    pub(crate) async fn all_device_groups(
        &mut self,
        org: OrgId,
    ) -> Result<BTreeMap<DeviceId, BTreeSet<GroupId>>, StoreError> {
        let rows = sqlx::query("SELECT device_id, group_id FROM device_groups WHERE org = $1")
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list device memberships"))?;
        let mut out: BTreeMap<DeviceId, BTreeSet<GroupId>> = BTreeMap::new();
        for row in &rows {
            out.entry(row.get_id(org, "device_id")?)
                .or_default()
                .insert(row.get_id(org, "group_id")?);
        }
        Ok(out)
    }

    /// Adds `device` to `group`; `false` when it already was a member.
    pub(crate) async fn add_device_group(
        &mut self,
        device: DeviceId,
        group: GroupId,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "INSERT INTO device_groups (org, device_id, group_id) VALUES ($1, $2, $3) \
             ON CONFLICT DO NOTHING",
        )
        .bind(org_blob(device.org()))
        .bind(local_blob(device))
        .bind(local_blob(group))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("add a device to a group"))?;
        let added = done.rows_affected() > 0;
        if added {
            self.record(Changed::Device(device));
        }
        Ok(added)
    }

    /// Removes `device` from `group`; `false` when it was not a member.
    pub(crate) async fn remove_device_group(
        &mut self,
        device: DeviceId,
        group: GroupId,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "DELETE FROM device_groups WHERE org = $1 AND device_id = $2 AND group_id = $3",
        )
        .bind(org_blob(device.org()))
        .bind(local_blob(device))
        .bind(local_blob(group))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("remove a device from a group"))?;
        let removed = done.rows_affected() > 0;
        if removed {
            self.record(Changed::Device(device));
        }
        Ok(removed)
    }

    async fn complete_device(
        &mut self,
        org: OrgId,
        row: Option<AnyRow>,
    ) -> Result<Option<Device>, StoreError> {
        let Some(row) = row else {
            return Ok(None);
        };
        let mut device = device_from_row(org, &row)?;
        device.groups =
            sqlx::query("SELECT group_id FROM device_groups WHERE org = $1 AND device_id = $2")
                .bind(org_blob(org))
                .bind(local_blob(device.id))
                .fetch_all(&mut *self.inner)
                .await
                .map_err(StoreError::query("read a device's groups"))?
                .iter()
                .map(|row| row.get_id(org, "group_id"))
                .collect::<Result<_, _>>()?;
        Ok(Some(device))
    }
}

pub(super) fn device_from_row(org: OrgId, row: &AnyRow) -> Result<Device, StoreError> {
    let name = DeviceName::try_from(row.get_text("name")?)
        .map_err(|error| StoreError::corrupt("device name", error))?;
    Ok(Device {
        id: row.get_id(org, "id")?,
        name,
        public_key: DevicePublicKey::from(row.get_bytes::<32>("public_key")?),
        owner: row.get_id(org, "owner")?,
        groups: BTreeSet::new(),
        created_at: row.get_time("created_at")?,
        revoked_at: row.get_opt_time("revoked_at")?,
        pending: row.get_flag("pending")?,
        expired: row.get_flag("expired")?,
        suspended: row.get_flag("owner_suspended")?,
        invite: row
            .get_opt_blob("invite")?
            .map(|blob| {
                <[u8; 16]>::try_from(blob.as_slice())
                    .map(|local| InviteId::new(org, local.into()))
                    .map_err(|_| StoreError::corrupt("device invite", "not a 16-byte id"))
            })
            .transpose()?,
    })
}
