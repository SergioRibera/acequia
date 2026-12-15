//! Versioned policy text. Rows are never updated: each save is a new version.

use acequia_core::OrgId;

use super::{Changed, RowExt as _, StoreError, Tx, org_blob};
use crate::model::{PolicyRevision, Timestamp};

impl Tx {
    /// Saves `source` as the next version and returns it.
    pub(crate) async fn insert_policy(
        &mut self,
        org: OrgId,
        source: &str,
        now: Timestamp,
    ) -> Result<PolicyRevision, StoreError> {
        self.insert_policy_version(org, source, now, true).await
    }

    /// Saves `source` as the next version; `changed` says whether the text
    /// differs from the current one (only then do netmaps depend on it).
    pub(crate) async fn insert_policy_version(
        &mut self,
        org: OrgId,
        source: &str,
        now: Timestamp,
        changed: bool,
    ) -> Result<PolicyRevision, StoreError> {
        let next = self
            .policy(org)
            .await?
            .map_or(1, |current| current.version + 1);
        let version =
            i64::try_from(next).map_err(|_| StoreError::corrupt("policy version", next))?;
        sqlx::query(
            "INSERT INTO policies (org, version, source, created_at) VALUES ($1, $2, $3, $4)",
        )
        .bind(org_blob(org))
        .bind(version)
        .bind(source)
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("save the policy"))?;
        if changed {
            self.record(Changed::Policy);
        }
        Ok(PolicyRevision {
            version: next,
            source: source.to_owned(),
            created_at: now,
        })
    }

    /// The newest policy version, if any was saved.
    pub(crate) async fn policy(
        &mut self,
        org: OrgId,
    ) -> Result<Option<PolicyRevision>, StoreError> {
        let row = sqlx::query(
            "SELECT version, source, created_at FROM policies \
             WHERE org = $1 ORDER BY version DESC LIMIT 1",
        )
        .bind(org_blob(org))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read the policy"))?;
        row.map(|row| {
            let version = row.get_int("version")?;
            Ok(PolicyRevision {
                version: u64::try_from(version)
                    .map_err(|_| StoreError::corrupt("policy version", version))?,
                source: row.get_text("source")?,
                created_at: row.get_time("created_at")?,
            })
        })
        .transpose()
    }
}
