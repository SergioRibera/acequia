//! What a registered device needs over time: its key replaced, its person
//! proving it is theirs.

use std::collections::BTreeMap;

use acequia_core::control::admin::{ReauthenticationSpec, WithoutProvider};
use acequia_core::{DeviceId, DevicePublicKey, OrgId};

use super::devices::device_from_row;
use super::{Changed, RowExt as _, StoreError, Tx, flag, local_blob, org_blob};
use crate::model::{Device, Timestamp};

/// The upkeep columns of one device.
#[derive(Clone, Copy, Debug)]
pub(crate) struct UpkeepRow {
    /// When its registered key was registered.
    pub(crate) key_since: Timestamp,
    /// The key it announced it moves to.
    pub(crate) next_key: Option<DevicePublicKey>,
    /// The operator asked for a rotation now.
    pub(crate) rotate: bool,
}

/// A device and where its person's proof stands.
#[derive(Clone, Debug)]
pub(crate) struct ProofRow {
    pub(crate) device: Device,
    /// When its person last proved it is theirs (its registration counts).
    pub(crate) proven_at: Timestamp,
    /// When it was first warned since.
    pub(crate) warned_at: Option<Timestamp>,
}

const DEVICE: &str = "id, name, public_key, owner, created_at, revoked_at, pending, invite, \
                      expired, COALESCE(proven_at, created_at) AS proof, warned_at";

fn proof_from_row(org: OrgId, row: &sqlx::any::AnyRow) -> Result<ProofRow, StoreError> {
    Ok(ProofRow {
        device: device_from_row(org, row)?,
        proven_at: row.get_time("proof")?,
        warned_at: row.get_opt_time("warned_at")?,
    })
}

impl Tx {
    /// The upkeep columns of `id`.
    pub(crate) async fn upkeep(&mut self, id: DeviceId) -> Result<Option<UpkeepRow>, StoreError> {
        sqlx::query(
            "SELECT COALESCE(key_since, created_at) AS since, next_key, rotate_key \
             FROM devices WHERE org = $1 AND id = $2",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read a device's upkeep"))?
        .map(|row| {
            Ok(UpkeepRow {
                key_since: row.get_time("since")?,
                next_key: row
                    .get_opt_blob("next_key")?
                    .map(|blob| {
                        <[u8; 32]>::try_from(blob.as_slice())
                            .map(DevicePublicKey::from)
                            .map_err(|_| StoreError::corrupt("next device key", blob.len()))
                    })
                    .transpose()?,
                rotate: row.get_flag("rotate_key")?,
            })
        })
        .transpose()
    }

    /// Whether a live device other than `id` holds or announced `key`.
    pub(crate) async fn key_in_use(
        &mut self,
        id: DeviceId,
        key: &DevicePublicKey,
    ) -> Result<bool, StoreError> {
        let row = sqlx::query(
            "SELECT id FROM devices WHERE org = $1 AND revoked_at IS NULL AND id <> $2 \
             AND (public_key = $3 OR next_key = $3) LIMIT 1",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(key.as_bytes().as_slice())
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("look for a device key"))?;
        Ok(row.is_some())
    }

    /// Records the key `id` moves to. Not a directory change: nothing
    /// anyone else sees moves until the device authenticates with it.
    pub(crate) async fn set_next_key(
        &mut self,
        id: DeviceId,
        key: &DevicePublicKey,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE devices SET next_key = $3 \
             WHERE org = $1 AND id = $2 AND revoked_at IS NULL",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(key.as_bytes().as_slice())
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("announce a device key"))?;
        Ok(())
    }

    /// Makes the announced `key` the registered one; `false` when it is
    /// not what `id` announced (another replica did it, or it announced
    /// another one since). Logins the old key started follow.
    pub(crate) async fn promote_next_key(
        &mut self,
        id: DeviceId,
        old: &DevicePublicKey,
        key: &DevicePublicKey,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE devices SET public_key = next_key, next_key = NULL, rotate_key = 0, \
             key_since = $5 \
             WHERE org = $1 AND id = $2 AND public_key = $3 AND next_key = $4 \
             AND revoked_at IS NULL",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(old.as_bytes().as_slice())
        .bind(key.as_bytes().as_slice())
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("replace a device key"))?;
        if done.rows_affected() != 1 {
            return Ok(false);
        }
        sqlx::query("UPDATE logins SET device_key = $3 WHERE org = $1 AND device_key = $2")
            .bind(org_blob(id.org()))
            .bind(old.as_bytes().as_slice())
            .bind(key.as_bytes().as_slice())
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("move logins to a new key"))?;
        self.record(Changed::Device(id));
        Ok(true)
    }

    /// Asks `id` to replace its key the next time its session is looked
    /// at; recorded as a change, so that is now.
    pub(crate) async fn request_rotation(&mut self, id: DeviceId) -> Result<(), StoreError> {
        sqlx::query("UPDATE devices SET rotate_key = 1 WHERE org = $1 AND id = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("ask for a key rotation"))?;
        self.record(Changed::Device(id));
        Ok(())
    }

    /// `id`'s person proved it is theirs at `now`; an expired device is
    /// part of the network again. Returns whether it was expired.
    pub(crate) async fn prove_device(
        &mut self,
        id: DeviceId,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let returned = self.set_expired(id, false).await?;
        sqlx::query(
            "UPDATE devices SET proven_at = $3, warned_at = NULL \
             WHERE org = $1 AND id = $2",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("renew a device"))?;
        // Its session drops the warning.
        self.record(Changed::Device(id));
        Ok(returned)
    }

    /// Marks `id` expired or not; `false` when it already was so.
    pub(crate) async fn set_expired(
        &mut self,
        id: DeviceId,
        expired: bool,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE devices SET expired = $3 \
             WHERE org = $1 AND id = $2 AND expired = $4 AND revoked_at IS NULL",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(flag(expired))
        .bind(flag(!expired))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("expire a device"))?;
        let changed = done.rows_affected() == 1;
        if changed {
            self.record(Changed::Device(id));
        }
        Ok(changed)
    }

    /// Records when `id` was first warned (`None` forgets it). The device
    /// counts as changed, so its session hears.
    pub(crate) async fn set_warned(
        &mut self,
        id: DeviceId,
        at: Option<Timestamp>,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE devices SET warned_at = $3 WHERE org = $1 AND id = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .bind(at.map(|at| at.0))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("warn a device"))?;
        self.record(Changed::Device(id));
        Ok(())
    }

    /// Where the proof of the approved, live device `id` stands.
    pub(crate) async fn device_proof(
        &mut self,
        id: DeviceId,
    ) -> Result<Option<ProofRow>, StoreError> {
        let org = id.org();
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {DEVICE} FROM devices \
             WHERE org = $1 AND id = $2 AND revoked_at IS NULL AND pending = 0"
        )))
        .bind(org_blob(org))
        .bind(local_blob(id))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read a device's proof"))?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mut proof = proof_from_row(org, &row)?;
        if let Some(device) = self.device(id).await? {
            proof.device.groups = device.groups;
        }
        Ok(Some(proof))
    }

    /// Approved, live devices last proven at or before `before`, and every
    /// warned or expired one.
    pub(crate) async fn proofs_due(
        &mut self,
        org: OrgId,
        before: i64,
    ) -> Result<Vec<ProofRow>, StoreError> {
        let mut out: BTreeMap<DeviceId, ProofRow> = BTreeMap::new();
        for filter in [
            "expired = 0 AND COALESCE(proven_at, created_at) <= $2",
            "(expired = 1 OR warned_at IS NOT NULL) AND $2 = $2",
        ] {
            let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT {DEVICE} FROM devices \
                 WHERE org = $1 AND revoked_at IS NULL AND pending = 0 AND {filter}"
            )))
            .bind(org_blob(org))
            .bind(before)
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list devices to renew"))?;
            for row in &rows {
                let proof = proof_from_row(org, row)?;
                out.insert(proof.device.id, proof);
            }
        }
        if out.is_empty() {
            return Ok(Vec::new());
        }
        let mut groups = self.all_device_groups(org).await?;
        Ok(out
            .into_values()
            .map(|mut proof| {
                proof.device.groups = groups.remove(&proof.device.id).unwrap_or_default();
                proof
            })
            .collect())
    }

    /// The re-authentication setting; off when never set.
    pub(crate) async fn reauthentication(
        &mut self,
        org: OrgId,
    ) -> Result<ReauthenticationSpec, StoreError> {
        let row = sqlx::query(
            "SELECT period_days, warning_days, without_provider \
             FROM reauthentication WHERE org = $1",
        )
        .bind(org_blob(org))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read the re-authentication setting"))?;
        let Some(row) = row else {
            return Ok(ReauthenticationSpec::default());
        };
        let days = |column: &'static str| -> Result<u16, StoreError> {
            u16::try_from(row.get_int(column)?)
                .map_err(|error| StoreError::corrupt("re-authentication days", error))
        };
        let exempt_groups = sqlx::query(
            "SELECT group_id FROM reauth_exempt_groups WHERE org = $1 ORDER BY group_id",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read exempt groups"))?
        .iter()
        .map(|row| row.get_id(org, "group_id"))
        .collect::<Result<_, _>>()?;
        let exempt_devices = sqlx::query(
            "SELECT device_id FROM reauth_exempt_devices WHERE org = $1 ORDER BY device_id",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read exempt devices"))?
        .iter()
        .map(|row| row.get_id(org, "device_id"))
        .collect::<Result<_, _>>()?;
        Ok(ReauthenticationSpec {
            period_days: days("period_days")?,
            warning_days: days("warning_days")?,
            without_provider: if row.get_flag("without_provider")? {
                WithoutProvider::AdminRenews
            } else {
                WithoutProvider::Exempt
            },
            exempt_groups,
            exempt_devices,
        })
    }

    /// Replaces the re-authentication setting.
    pub(crate) async fn set_reauthentication(
        &mut self,
        org: OrgId,
        spec: &ReauthenticationSpec,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO reauthentication \
             (org, period_days, warning_days, without_provider) \
             VALUES ($1, $2, $3, $4) ON CONFLICT (org) DO UPDATE SET \
             period_days = excluded.period_days, warning_days = excluded.warning_days, \
             without_provider = excluded.without_provider",
        )
        .bind(org_blob(org))
        .bind(i64::from(spec.period_days))
        .bind(i64::from(spec.warning_days))
        .bind(flag(spec.without_provider == WithoutProvider::AdminRenews))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("save the re-authentication setting"))?;
        for table in ["reauth_exempt_groups", "reauth_exempt_devices"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE org = $1"
            )))
            .bind(org_blob(org))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("clear the exemptions"))?;
        }
        for &group in &spec.exempt_groups {
            sqlx::query("INSERT INTO reauth_exempt_groups (org, group_id) VALUES ($1, $2)")
                .bind(org_blob(org))
                .bind(local_blob(group))
                .execute(&mut *self.inner)
                .await
                .map_err(StoreError::query("exempt a group"))?;
        }
        for &device in &spec.exempt_devices {
            sqlx::query("INSERT INTO reauth_exempt_devices (org, device_id) VALUES ($1, $2)")
                .bind(org_blob(org))
                .bind(local_blob(device))
                .execute(&mut *self.inner)
                .await
                .map_err(StoreError::query("exempt a device"))?;
        }
        Ok(())
    }
}
