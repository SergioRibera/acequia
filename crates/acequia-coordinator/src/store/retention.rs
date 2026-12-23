//! Deleting audit entries, policy versions and requests past their
//! retention.

use acequia_core::OrgId;

use super::{StoreError, Tx, org_blob};
use crate::model::Timestamp;

impl Tx {
    /// Deletes audit entries older than `before`; how many.
    pub(crate) async fn prune_audit(
        &mut self,
        org: OrgId,
        before: Timestamp,
    ) -> Result<u64, StoreError> {
        let done = sqlx::query("DELETE FROM admin_audit WHERE org = $1 AND at < $2")
            .bind(org_blob(org))
            .bind(before.0)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("prune the admin audit log"))?;
        Ok(done.rows_affected())
    }

    /// Deletes requests decided (or expired) before `before`; how many.
    pub(crate) async fn prune_requests(
        &mut self,
        org: OrgId,
        before: Timestamp,
    ) -> Result<u64, StoreError> {
        let done = sqlx::query(
            "DELETE FROM change_requests WHERE org = $1 AND status <> 'pending' \
             AND COALESCE(decided_at, expires_at) < $2",
        )
        .bind(org_blob(org))
        .bind(before.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("prune decided requests"))?;
        Ok(done.rows_affected())
    }

    /// Deletes policy versions older than `before`, except the newest one
    /// and those made after the version a pending request started from;
    /// how many.
    pub(crate) async fn prune_versions(
        &mut self,
        org: OrgId,
        before: Timestamp,
    ) -> Result<u64, StoreError> {
        let done = sqlx::query(
            "DELETE FROM policies WHERE org = $1 AND created_at < $2 \
             AND version < (SELECT MAX(newest.version) FROM policies newest WHERE newest.org = $1) \
             AND NOT EXISTS (SELECT 1 FROM change_requests waiting \
                 WHERE waiting.org = $1 AND waiting.status = 'pending' \
                 AND waiting.base_version <= policies.version)",
        )
        .bind(org_blob(org))
        .bind(before.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("prune policy versions"))?;
        Ok(done.rows_affected())
    }
}
