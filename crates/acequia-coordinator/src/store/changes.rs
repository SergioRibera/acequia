//! The change log: which devices, users, groups, blocklist assignments and
//! policies each revision changed.
//!
//! Writes record what they change on the transaction ([`Tx::record`]); the
//! records go to `directory_changes` under the transaction's revision when
//! it commits, so the log holds exactly the committed changes in revision
//! order. Replicas read the changes after the revision they cached and the
//! current rows of those entities ([`Tx::changed_devices`] and friends) in
//! their snapshot transaction. `orgs.changes_from` is the revision after
//! which the log is complete; pruning raises it.

use std::collections::{BTreeMap, BTreeSet};

use acequia_core::{DeviceId, GroupId, Id, IdKind, OrgId, UserId};
use sqlx::AssertSqlSafe;

use super::blocklists::blocklist_from_row;
use super::devices::{device_columns, device_from_row};
use super::groups::group_from_row;
use super::users::user_from_row;
use super::{RowExt as _, StoreError, Tx, local_blob, org_blob};
use crate::model::{Device, Group, GroupBlocklist, User};

/// Change records written per statement, as `($1, $2, $n, $n+1)` rows.
const INSERT_CHUNK: usize = 1000;

/// Something a revision changed that netmaps depend on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Changed {
    /// A device was registered, renamed, revoked or deleted, or its owner or
    /// direct groups changed.
    Device(DeviceId),
    /// A user was created or deleted, or its groups changed.
    User(UserId),
    /// A group was created or deleted, or its parents changed.
    Group(GroupId),
    /// The blocklist assignments or pins of a group changed.
    Blocklist(GroupId),
    /// A new policy version was saved.
    Policy,
}

impl Changed {
    fn kind(self) -> &'static str {
        match self {
            Self::Device(_) => "device",
            Self::User(_) => "user",
            Self::Group(_) => "group",
            Self::Blocklist(_) => "blocklist",
            Self::Policy => "policy",
        }
    }

    fn id(self) -> Vec<u8> {
        match self {
            Self::Device(id) => local_blob(id),
            Self::User(id) => local_blob(id),
            Self::Group(id) | Self::Blocklist(id) => local_blob(id),
            Self::Policy => Vec::new(),
        }
    }

    fn decode(org: OrgId, kind: &str, id: &[u8]) -> Result<Self, StoreError> {
        fn local<K: IdKind>(org: OrgId, id: &[u8]) -> Result<Id<K>, StoreError> {
            let local = <[u8; 16]>::try_from(id)
                .map_err(|_| StoreError::corrupt("change id", format!("{} bytes", id.len())))?;
            Ok(Id::new(org, local.into()))
        }
        match kind {
            "device" => local(org, id).map(Self::Device),
            "user" => local(org, id).map(Self::User),
            "group" => local(org, id).map(Self::Group),
            "blocklist" => local(org, id).map(Self::Blocklist),
            "policy" => Ok(Self::Policy),
            other => Err(StoreError::corrupt("change kind", other)),
        }
    }
}

/// Revisions `(after, through]` of one organization: the range a replica
/// catches up over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Span {
    pub(crate) org: OrgId,
    pub(crate) after: u64,
    pub(crate) through: u64,
}

impl Span {
    fn bounds(self) -> Result<(i64, i64), StoreError> {
        let bound = |revision: u64| {
            i64::try_from(revision).map_err(|_| StoreError::corrupt("revision", revision))
        };
        Ok((bound(self.after)?, bound(self.through)?))
    }
}

/// Ids of one kind changed in a span, as a subquery over `$1..$3`.
fn changed_ids(kind: &str) -> String {
    format!(
        "SELECT id FROM directory_changes \
         WHERE org = $1 AND kind = '{kind}' AND revision > $2 AND revision <= $3"
    )
}

impl Tx {
    /// Notes a change for the change log, written when the transaction
    /// commits.
    pub(crate) fn record(&mut self, change: Changed) {
        self.changes.insert(change);
    }

    /// Writes the recorded changes under the revision this transaction
    /// bumped to.
    pub(super) async fn flush_changes(&mut self) -> Result<(), StoreError> {
        if self.changes.is_empty() {
            return Ok(());
        }
        let Some((org, revision)) = self.bumped else {
            return Err(StoreError::Unversioned);
        };
        let revision =
            i64::try_from(revision).map_err(|_| StoreError::corrupt("revision", revision))?;
        let changes: Vec<Changed> = std::mem::take(&mut self.changes).into_iter().collect();
        for chunk in changes.chunks(INSERT_CHUNK) {
            let rows: Vec<String> = (0..chunk.len())
                .map(|n| format!("($1, $2, ${}, ${})", 3 + 2 * n, 4 + 2 * n))
                .collect();
            let sql = format!(
                "INSERT INTO directory_changes (org, revision, kind, id) VALUES {} \
                 ON CONFLICT DO NOTHING",
                rows.join(", ")
            );
            let mut query = sqlx::query(AssertSqlSafe(sql))
                .bind(org_blob(org))
                .bind(revision);
            for change in chunk {
                query = query.bind(change.kind()).bind(change.id());
            }
            query
                .execute(&mut *self.inner)
                .await
                .map_err(StoreError::query("record directory changes"))?;
        }
        Ok(())
    }

    /// The revision after which the change log is complete.
    pub(crate) async fn changes_from(&mut self, org: OrgId) -> Result<u64, StoreError> {
        let row = sqlx::query("SELECT changes_from FROM orgs WHERE id = $1")
            .bind(org_blob(org))
            .fetch_one(&mut *self.inner)
            .await
            .map_err(StoreError::query("read the change log floor"))?;
        let value = row.get_int("changes_from")?;
        u64::try_from(value).map_err(|_| StoreError::corrupt("change log floor", value))
    }

    /// Everything changed in `span`, or `None` when that is more than
    /// `limit` entities.
    pub(crate) async fn changes(
        &mut self,
        span: Span,
        limit: usize,
    ) -> Result<Option<BTreeSet<Changed>>, StoreError> {
        let (after, through) = span.bounds()?;
        let fetch = i64::try_from(limit.saturating_add(1)).unwrap_or(i64::MAX);
        let rows = sqlx::query(
            "SELECT DISTINCT kind, id FROM directory_changes \
             WHERE org = $1 AND revision > $2 AND revision <= $3 LIMIT $4",
        )
        .bind(org_blob(span.org))
        .bind(after)
        .bind(through)
        .bind(fetch)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read the change log"))?;
        if rows.len() > limit {
            return Ok(None);
        }
        rows.iter()
            .map(|row| Changed::decode(span.org, &row.get_text("kind")?, &row.get_blob("id")?))
            .collect::<Result<_, _>>()
            .map(Some)
    }

    /// Devices changed in `span` that still exist, revoked ones included.
    pub(crate) async fn changed_devices(&mut self, span: Span) -> Result<Vec<Device>, StoreError> {
        let (after, through) = span.bounds()?;
        let ids = changed_ids("device");
        let org = span.org;
        let rows = sqlx::query(AssertSqlSafe(format!(
            "SELECT {columns} FROM devices WHERE org = $1 AND id IN ({ids})",
            columns = device_columns!(),
        )))
        .bind(org_blob(org))
        .bind(after)
        .bind(through)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read changed devices"))?;
        let mut groups = self
            .memberships(
                format!(
                    "SELECT device_id AS member, group_id FROM device_groups \
                     WHERE org = $1 AND device_id IN ({ids})"
                ),
                span,
            )
            .await?;
        rows.iter()
            .map(|row| {
                let mut device = device_from_row(org, row)?;
                device.groups = groups.remove(&local_blob(device.id)).unwrap_or_default();
                Ok(device)
            })
            .collect()
    }

    /// Users changed in `span` that still exist.
    pub(crate) async fn changed_users(&mut self, span: Span) -> Result<Vec<User>, StoreError> {
        let (after, through) = span.bounds()?;
        let ids = changed_ids("user");
        let org = span.org;
        let rows = sqlx::query(AssertSqlSafe(format!(
            "SELECT id, name, placeholder, admin, provider, subject, created_at, \
             suspended_at, suspended_by_directory FROM users \
             WHERE org = $1 AND id IN ({ids})"
        )))
        .bind(org_blob(org))
        .bind(after)
        .bind(through)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read changed users"))?;
        let mut groups = self
            .memberships(
                format!(
                    "SELECT user_id AS member, group_id FROM user_groups \
                     WHERE org = $1 AND user_id IN ({ids})"
                ),
                span,
            )
            .await?;
        rows.iter()
            .map(|row| {
                let mut user = user_from_row(org, row)?;
                user.groups = groups.remove(&local_blob(user.id)).unwrap_or_default();
                Ok(user)
            })
            .collect()
    }

    /// Groups changed in `span` that still exist.
    pub(crate) async fn changed_groups(&mut self, span: Span) -> Result<Vec<Group>, StoreError> {
        let (after, through) = span.bounds()?;
        let ids = changed_ids("group");
        let org = span.org;
        let rows = sqlx::query(AssertSqlSafe(format!(
            "SELECT id, name, created_at FROM groups WHERE org = $1 AND id IN ({ids})"
        )))
        .bind(org_blob(org))
        .bind(after)
        .bind(through)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read changed groups"))?;
        let mut parents = self
            .memberships(
                format!(
                    "SELECT child AS member, parent AS group_id FROM group_parents \
                     WHERE org = $1 AND child IN ({ids})"
                ),
                span,
            )
            .await?;
        rows.iter()
            .map(|row| {
                let mut group = group_from_row(org, row)?;
                group.parents = parents.remove(&local_blob(group.id)).unwrap_or_default();
                Ok(group)
            })
            .collect()
    }

    /// Current blocklist assignments of the groups whose assignments changed
    /// in `span`.
    pub(crate) async fn changed_blocklists(
        &mut self,
        span: Span,
    ) -> Result<Vec<GroupBlocklist>, StoreError> {
        let (after, through) = span.bounds()?;
        let ids = changed_ids("blocklist");
        let org = span.org;
        sqlx::query(AssertSqlSafe(format!(
            "SELECT group_id, url, format, blake3, pinned_at, checked_at FROM group_blocklists \
             WHERE org = $1 AND group_id IN ({ids})"
        )))
        .bind(org_blob(org))
        .bind(after)
        .bind(through)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read changed blocklists"))?
        .iter()
        .map(|row| blocklist_from_row(org, row))
        .collect()
    }

    /// Drops the change records up to `through` and marks the log complete
    /// only after it. Replicas whose cache is older reload the directory.
    pub(crate) async fn prune_changes(
        &mut self,
        org: OrgId,
        through: u64,
    ) -> Result<(), StoreError> {
        let through =
            i64::try_from(through).map_err(|_| StoreError::corrupt("revision", through))?;
        sqlx::query("DELETE FROM directory_changes WHERE org = $1 AND revision <= $2")
            .bind(org_blob(org))
            .bind(through)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("prune the change log"))?;
        sqlx::query("UPDATE orgs SET changes_from = $2 WHERE id = $1 AND changes_from < $2")
            .bind(org_blob(org))
            .bind(through)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("raise the change log floor"))?;
        Ok(())
    }

    /// `(member, group_id)` rows of `sql` over `span`, by member local id.
    async fn memberships(
        &mut self,
        sql: String,
        span: Span,
    ) -> Result<BTreeMap<Vec<u8>, BTreeSet<GroupId>>, StoreError> {
        let (after, through) = span.bounds()?;
        let rows = sqlx::query(AssertSqlSafe(sql))
            .bind(org_blob(span.org))
            .bind(after)
            .bind(through)
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("read changed memberships"))?;
        let mut out: BTreeMap<Vec<u8>, BTreeSet<GroupId>> = BTreeMap::new();
        for row in &rows {
            out.entry(row.get_blob("member")?)
                .or_default()
                .insert(row.get_id(span.org, "group_id")?);
        }
        Ok(out)
    }
}
