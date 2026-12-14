//! The organization row and its revision counter.

use acequia_core::{OrgDomain, OrgId, OrgPublicKey};

use super::{RowExt as _, StoreError, Tx, org_blob};
use crate::model::{Org, Timestamp};

impl Tx {
    pub(crate) async fn insert_org(
        &mut self,
        domain: &OrgDomain,
        key: &OrgPublicKey,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO orgs (id, domain, public_key, revision, created_at) \
             VALUES ($1, $2, $3, 0, $4)",
        )
        .bind(org_blob(key.org_id()))
        .bind(domain.as_str())
        .bind(key.as_bytes().as_slice())
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("create the organization"))?;
        Ok(())
    }

    /// The organization, if `init` ran. A database holds at most one.
    pub(crate) async fn org(&mut self) -> Result<Option<Org>, StoreError> {
        let rows = sqlx::query("SELECT id, domain, public_key, revision, created_at FROM orgs")
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("read the organization"))?;
        let mut rows = rows.into_iter();
        let Some(row) = rows.next() else {
            return Ok(None);
        };
        if rows.next().is_some() {
            return Err(StoreError::corrupt(
                "organization",
                "more than one organization in one database",
            ));
        }
        let id = OrgId::from(row.get_bytes::<32>("id")?);
        let public_key = OrgPublicKey::try_from(row.get_bytes::<32>("public_key")?)
            .map_err(|error| StoreError::corrupt("organization key", error))?;
        if public_key.org_id() != id {
            return Err(StoreError::corrupt(
                "organization",
                "id does not match its public key",
            ));
        }
        let domain = OrgDomain::try_from(row.get_text("domain")?)
            .map_err(|error| StoreError::corrupt("organization domain", error))?;
        let revision = revision(row.get_int("revision")?)?;
        Ok(Some(Org {
            id,
            domain,
            public_key,
            revision,
            created_at: row.get_time("created_at")?,
        }))
    }

    /// Bumps the directory revision and returns the new value. Every write
    /// that can change a netmap calls this first: on Postgres it takes the
    /// organization row lock, so writers serialize and revision order equals
    /// commit order.
    pub(crate) async fn bump_revision(&mut self, org: OrgId) -> Result<u64, StoreError> {
        let row =
            sqlx::query("UPDATE orgs SET revision = revision + 1 WHERE id = $1 RETURNING revision")
                .bind(org_blob(org))
                .fetch_one(&mut *self.inner)
                .await
                .map_err(StoreError::query("bump the directory revision"))?;
        let bumped = revision(row.get_int("revision")?)?;
        self.bumped = Some((org, bumped));
        Ok(bumped)
    }

    /// Current directory revision.
    pub(crate) async fn revision(&mut self, org: OrgId) -> Result<u64, StoreError> {
        let row = sqlx::query("SELECT revision FROM orgs WHERE id = $1")
            .bind(org_blob(org))
            .fetch_one(&mut *self.inner)
            .await
            .map_err(StoreError::query("read the directory revision"))?;
        revision(row.get_int("revision")?)
    }
}

fn revision(value: i64) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::corrupt("revision", value))
}
