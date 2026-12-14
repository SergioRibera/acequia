//! Devices and their direct group memberships.

use std::collections::{BTreeMap, BTreeSet};

use acequia_core::{DeviceId, DeviceName, DevicePublicKey, GroupId, OrgId};
use sqlx::any::AnyRow;

use super::{Changed, RowExt as _, StoreError, Tx, local_blob, org_blob};
use crate::model::{Device, Timestamp};

impl Tx {
    pub(crate) async fn insert_device(&mut self, device: &Device) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO devices (org, id, name, public_key, owner, created_at, revoked_at) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(org_blob(device.id.org()))
        .bind(local_blob(device.id))
        .bind(device.name.as_str())
        .bind(device.public_key.as_bytes().as_slice())
        .bind(local_blob(device.owner))
        .bind(device.created_at.0)
        .bind(device.revoked_at.map(|time| time.0))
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
        let row = sqlx::query(
            "SELECT id, name, public_key, owner, created_at, revoked_at \
             FROM devices WHERE org = $1 AND id = $2",
        )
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
        let row = sqlx::query(
            "SELECT id, name, public_key, owner, created_at, revoked_at \
             FROM devices WHERE org = $1 AND name = $2 AND revoked_at IS NULL",
        )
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
        let row = sqlx::query(
            "SELECT id, name, public_key, owner, created_at, revoked_at \
             FROM devices WHERE org = $1 AND public_key = $2 AND revoked_at IS NULL",
        )
        .bind(org_blob(org))
        .bind(key.as_bytes().as_slice())
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("find a device by key"))?;
        self.complete_device(org, row).await
    }

    /// Every device, revoked ones included, ordered by name.
    pub(crate) async fn devices(&mut self, org: OrgId) -> Result<Vec<Device>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, name, public_key, owner, created_at, revoked_at \
             FROM devices WHERE org = $1 ORDER BY name, created_at",
        )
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
    })
}
