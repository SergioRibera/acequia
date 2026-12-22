//! The registry of running replicas: id, control address, last heartbeat.

use acequia_core::OrgId;
use acequia_core::control::ReplicaId;

use super::{RowExt as _, StoreError, Tx, org_blob};
use crate::model::Timestamp;

/// A replica as registered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ReplicaRow {
    pub(crate) id: ReplicaId,
    pub(crate) address: String,
    /// Its public control endpoint, when it advertises one.
    pub(crate) public_address: Option<String>,
}

impl Tx {
    /// Registers `id` at `address` (and its public endpoint), or refreshes
    /// its heartbeat.
    pub(crate) async fn heartbeat_replica(
        &mut self,
        org: OrgId,
        id: ReplicaId,
        address: &str,
        public_address: Option<&str>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        // One process holds an address: whoever registered it before is a
        // run of this replica that ended without unregistering. Left to
        // expire, its id would be dialed and answered by this one, against
        // the rule that only the smaller id dials.
        sqlx::query("DELETE FROM replicas WHERE org = $1 AND address = $2 AND id <> $3")
            .bind(org_blob(org))
            .bind(address)
            .bind(id.0.as_slice())
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("supersede a replica"))?;
        sqlx::query(
            "INSERT INTO replicas (org, id, address, heartbeat_at, public_address) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (org, id) DO UPDATE SET address = $3, heartbeat_at = $4, \
             public_address = $5",
        )
        .bind(org_blob(org))
        .bind(id.0.as_slice())
        .bind(address)
        .bind(now.0)
        .bind(public_address)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("register a replica"))?;
        Ok(())
    }

    /// Deletes the replicas whose last heartbeat is older than `before`.
    pub(crate) async fn expire_replicas(
        &mut self,
        org: OrgId,
        before: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM replicas WHERE org = $1 AND heartbeat_at < $2")
            .bind(org_blob(org))
            .bind(before.0)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("expire replicas"))?;
        Ok(())
    }

    /// Deletes `id`'s row (it is shutting down).
    pub(crate) async fn forget_replica(
        &mut self,
        org: OrgId,
        id: ReplicaId,
    ) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM replicas WHERE org = $1 AND id = $2")
            .bind(org_blob(org))
            .bind(id.0.as_slice())
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("unregister a replica"))?;
        Ok(())
    }

    /// Every registered replica.
    pub(crate) async fn replicas(&mut self, org: OrgId) -> Result<Vec<ReplicaRow>, StoreError> {
        let rows = sqlx::query(
            "SELECT id, address, public_address FROM replicas WHERE org = $1 ORDER BY id",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list replicas"))?;
        rows.iter()
            .map(|row| {
                Ok(ReplicaRow {
                    id: ReplicaId(row.get_bytes::<16>("id")?),
                    address: row.get_text("address")?,
                    public_address: row.get_opt_text("public_address")?,
                })
            })
            .collect()
    }
}
