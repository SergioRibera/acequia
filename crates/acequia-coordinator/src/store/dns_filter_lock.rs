//! Who may not turn the DNS filter of their devices off.

use acequia_core::OrgId;
use acequia_core::control::admin::{DnsFilterLockSpec, Selector, Target};
use sqlx::any::AnyRow;

use super::{Changed, RowExt as _, StoreError, Tx, flag, local_blob, org_blob};

fn target(row: &AnyRow, org: OrgId) -> Result<Target, StoreError> {
    if row.get_opt_blob("group_id")?.is_some() {
        Ok(Target::Group(row.get_id(org, "group_id")?))
    } else if row.get_opt_blob("user_id")?.is_some() {
        Ok(Target::User(row.get_id(org, "user_id")?))
    } else {
        Ok(Target::Device(row.get_id(org, "device_id")?))
    }
}

/// The column a target is stored in, and its value; `None` for the ones
/// with no row of their own.
fn column(target: Target) -> Option<(&'static str, Vec<u8>)> {
    match target {
        Target::Group(id) => Some(("group_id", local_blob(id))),
        Target::User(id) => Some(("user_id", local_blob(id))),
        Target::Device(id) => Some(("device_id", local_blob(id))),
        Target::Org(_) | Target::OwnDevices | Target::Internet { .. } | Target::Shared { .. } => {
            None
        }
    }
}

impl Tx {
    /// The lock as stored; off and for nobody before it was ever set.
    pub(crate) async fn dns_filter_lock(
        &mut self,
        org: OrgId,
    ) -> Result<DnsFilterLockSpec, StoreError> {
        let Some(row) = sqlx::query("SELECT enabled, everyone FROM dns_filter_lock WHERE org = $1")
            .bind(org_blob(org))
            .fetch_optional(&mut *self.inner)
            .await
            .map_err(StoreError::query("read the DNS filter lock"))?
        else {
            return Ok(DnsFilterLockSpec::default());
        };
        let mut who = Selector::default();
        if row.get_flag("everyone")? {
            who.any_of.push(Target::Org(org));
        }
        for named in &sqlx::query(
            "SELECT excepted, group_id, user_id, device_id FROM dns_filter_lock_who \
             WHERE org = $1 ORDER BY group_id, user_id, device_id",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read who the DNS filter lock is for"))?
        {
            let side = if named.get_flag("excepted")? {
                &mut who.except
            } else {
                &mut who.any_of
            };
            side.push(target(named, org)?);
        }
        Ok(DnsFilterLockSpec {
            enabled: row.get_flag("enabled")?,
            who,
        })
    }

    /// Replaces the lock.
    pub(crate) async fn put_dns_filter_lock(
        &mut self,
        org: OrgId,
        lock: &DnsFilterLockSpec,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO dns_filter_lock (org, enabled, everyone) VALUES ($1, $2, $3) \
             ON CONFLICT (org) DO UPDATE SET enabled = $2, everyone = $3",
        )
        .bind(org_blob(org))
        .bind(flag(lock.enabled))
        .bind(flag(lock.who.any_of.contains(&Target::Org(org))))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("store the DNS filter lock"))?;
        sqlx::query("DELETE FROM dns_filter_lock_who WHERE org = $1")
            .bind(org_blob(org))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("clear who the DNS filter lock is for"))?;
        for (excepted, targets) in [(false, &lock.who.any_of), (true, &lock.who.except)] {
            for (column, id) in targets.iter().filter_map(|target| column(*target)) {
                sqlx::query(sqlx::AssertSqlSafe(format!(
                    "INSERT INTO dns_filter_lock_who (org, excepted, {column}) VALUES ($1, $2, $3)"
                )))
                .bind(org_blob(org))
                .bind(flag(excepted))
                .bind(id)
                .execute(&mut *self.inner)
                .await
                .map_err(StoreError::query("store who the DNS filter lock is for"))?;
            }
        }
        self.record(Changed::dns_filter_lock(org));
        Ok(())
    }
}
