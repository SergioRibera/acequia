//! Reads of parts of the directory: sizes and single groups' people, for
//! screens that never list a whole organization.

use std::collections::BTreeMap;

use acequia_core::control::admin::DirectoryCounts;
use acequia_core::{DnsProfileId, GroupId, OrgId};

use super::{RowExt as _, StoreError, Tx, count, local_blob, org_blob};

impl Tx {
    /// How many people, groups, devices in the network and different
    /// blocklists there are.
    pub(crate) async fn directory_counts(
        &mut self,
        org: OrgId,
    ) -> Result<DirectoryCounts, StoreError> {
        let row = sqlx::query(
            "SELECT (SELECT COUNT(*) FROM users WHERE org = $1) AS users, \
             (SELECT COUNT(*) FROM groups WHERE org = $1) AS groups, \
             (SELECT COUNT(*) FROM devices WHERE org = $1 AND revoked_at IS NULL \
              AND pending = 0) AS devices, \
             (SELECT COUNT(DISTINCT url) FROM group_blocklists WHERE org = $1) AS lists",
        )
        .bind(org_blob(org))
        .fetch_one(&mut *self.inner)
        .await
        .map_err(StoreError::query("count the directory"))?;
        Ok(DirectoryCounts {
            users: count(row.get_int("users")?, "user count")?,
            groups: count(row.get_int("groups")?, "group count")?,
            devices: count(row.get_int("devices")?, "device count")?,
            blocklists: count(row.get_int("lists")?, "blocklist count")?,
        })
    }

    /// People in `group` directly.
    pub(crate) async fn people_in(&mut self, group: GroupId) -> Result<u32, StoreError> {
        let row =
            sqlx::query("SELECT COUNT(*) AS n FROM user_groups WHERE org = $1 AND group_id = $2")
                .bind(org_blob(group.org()))
                .bind(local_blob(group))
                .fetch_one(&mut *self.inner)
                .await
                .map_err(StoreError::query("count a group's people"))?;
        count(row.get_int("n")?, "member count")
    }

    /// The DNS profile of every group that has one.
    pub(crate) async fn all_group_dns_profiles(
        &mut self,
        org: OrgId,
    ) -> Result<BTreeMap<GroupId, DnsProfileId>, StoreError> {
        sqlx::query("SELECT group_id, profile FROM group_dns_profile WHERE org = $1")
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list the groups' DNS profiles"))?
            .iter()
            .map(|row| Ok((row.get_id(org, "group_id")?, row.get_id(org, "profile")?)))
            .collect()
    }
}
