//! Blocklist sources assigned to groups and their pinned content.

use acequia_core::{BlocklistFormat, GroupId, OrgId};

use sqlx::any::AnyRow;

use super::{Changed, RowExt as _, StoreError, Tx, local_blob, org_blob};
use crate::model::{BlocklistPin, GroupBlocklist, Timestamp};

impl Tx {
    /// Assigns the source at `url` to `group`, or changes its format. A pin
    /// it already had stays.
    pub(crate) async fn upsert_group_blocklist(
        &mut self,
        group: GroupId,
        url: &str,
        format: BlocklistFormat,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO group_blocklists (org, group_id, url, format) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (org, group_id, url) DO UPDATE SET format = excluded.format",
        )
        .bind(org_blob(group.org()))
        .bind(local_blob(group))
        .bind(url)
        .bind(format_name(format))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("assign a blocklist"))?;
        self.record(Changed::Blocklist(group));
        Ok(())
    }

    /// Pins `blake3` on every assignment of the source `url` in `format`
    /// whose pin differs, and marks them all checked at `now`. Returns how
    /// many assignments got the new pin.
    pub(crate) async fn pin_blocklist_source(
        &mut self,
        org: OrgId,
        url: &str,
        format: BlocklistFormat,
        blake3: &[u8; 32],
        now: Timestamp,
    ) -> Result<u64, StoreError> {
        let pinned: Vec<GroupId> = sqlx::query(
            "UPDATE group_blocklists SET blake3 = $4, pinned_at = $5 \
             WHERE org = $1 AND url = $2 AND format = $3 \
             AND (blake3 IS NULL OR blake3 <> $4) \
             RETURNING group_id",
        )
        .bind(org_blob(org))
        .bind(url)
        .bind(format_name(format))
        .bind(blake3.as_slice())
        .bind(now.0)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("pin a blocklist"))?
        .iter()
        .map(|row| row.get_id(org, "group_id"))
        .collect::<Result<_, _>>()?;
        for &group in &pinned {
            self.record(Changed::Blocklist(group));
        }
        self.mark_blocklist_checked(org, url, format, now).await?;
        Ok(pinned.len() as u64)
    }

    /// Records a fetch of the source `url` in `format` at `now`.
    pub(crate) async fn mark_blocklist_checked(
        &mut self,
        org: OrgId,
        url: &str,
        format: BlocklistFormat,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE group_blocklists SET checked_at = $4 \
             WHERE org = $1 AND url = $2 AND format = $3",
        )
        .bind(org_blob(org))
        .bind(url)
        .bind(format_name(format))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("record a blocklist check"))?;
        Ok(())
    }

    /// Pins `blake3` on one assignment, as given by an admin.
    pub(crate) async fn pin_group_blocklist(
        &mut self,
        group: GroupId,
        url: &str,
        blake3: &[u8; 32],
        now: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE group_blocklists SET blake3 = $4, pinned_at = $5 \
             WHERE org = $1 AND group_id = $2 AND url = $3",
        )
        .bind(org_blob(group.org()))
        .bind(local_blob(group))
        .bind(url)
        .bind(blake3.as_slice())
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("pin a blocklist"))?;
        self.record(Changed::Blocklist(group));
        Ok(())
    }

    /// Removes the source at `url` from `group`; `false` when it was not
    /// assigned.
    pub(crate) async fn delete_group_blocklist(
        &mut self,
        group: GroupId,
        url: &str,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "DELETE FROM group_blocklists WHERE org = $1 AND group_id = $2 AND url = $3",
        )
        .bind(org_blob(group.org()))
        .bind(local_blob(group))
        .bind(url)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("unassign a blocklist"))?;
        let removed = done.rows_affected() > 0;
        if removed {
            self.record(Changed::Blocklist(group));
        }
        Ok(removed)
    }

    /// Every assignment, ordered by group and URL.
    pub(crate) async fn group_blocklists(
        &mut self,
        org: OrgId,
    ) -> Result<Vec<GroupBlocklist>, StoreError> {
        sqlx::query(
            "SELECT group_id, url, format, blake3, pinned_at, checked_at FROM group_blocklists \
             WHERE org = $1 ORDER BY group_id, url",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list blocklists"))?
        .iter()
        .map(|row| blocklist_from_row(org, row))
        .collect()
    }
}

/// An assignment from a `group_id, url, format, blake3, pinned_at,
/// checked_at` row.
pub(super) fn blocklist_from_row(org: OrgId, row: &AnyRow) -> Result<GroupBlocklist, StoreError> {
    let format = row.get_text("format")?;
    let pin = match (row.get_opt_blob("blake3")?, row.get_opt_time("pinned_at")?) {
        (Some(hash), Some(pinned_at)) => Some(BlocklistPin {
            blake3: <[u8; 32]>::try_from(hash.as_slice())
                .map_err(|_| StoreError::corrupt("blocklist hash", "not 32 bytes"))?,
            pinned_at,
        }),
        (None, None) => None,
        _ => return Err(StoreError::corrupt("blocklist pin", "hash without time")),
    };
    Ok(GroupBlocklist {
        group: row.get_id(org, "group_id")?,
        url: row.get_text("url")?,
        format: parse_format(&format)
            .ok_or_else(|| StoreError::corrupt("blocklist format", format))?,
        pin,
        checked_at: row.get_opt_time("checked_at")?,
    })
}

/// Stored name of a blocklist format.
pub(super) const fn format_name(format: BlocklistFormat) -> &'static str {
    match format {
        BlocklistFormat::Hosts => "hosts",
        BlocklistFormat::Domains => "domains",
        BlocklistFormat::Adblock => "adblock",
    }
}

/// Format stored as `name`.
pub(super) fn parse_format(name: &str) -> Option<BlocklistFormat> {
    match name {
        "hosts" => Some(BlocklistFormat::Hosts),
        "domains" => Some(BlocklistFormat::Domains),
        "adblock" => Some(BlocklistFormat::Adblock),
        _ => None,
    }
}
