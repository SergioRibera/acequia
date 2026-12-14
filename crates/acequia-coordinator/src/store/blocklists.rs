//! Blocklists assigned to groups.

use acequia_core::{BlocklistFormat, BlocklistRef, GroupId, OrgId};

use super::{RowExt as _, StoreError, Tx, local_blob, org_blob};
use crate::model::GroupBlocklist;

impl Tx {
    /// Assigns `blocklist` to `group`, replacing the pinned hash and format
    /// of a list with the same URL.
    pub(crate) async fn upsert_group_blocklist(
        &mut self,
        group: GroupId,
        blocklist: &BlocklistRef,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO group_blocklists (org, group_id, url, blake3, format) \
             VALUES ($1, $2, $3, $4, $5) \
             ON CONFLICT (org, group_id, url) DO UPDATE \
             SET blake3 = excluded.blake3, format = excluded.format",
        )
        .bind(org_blob(group.org()))
        .bind(local_blob(group))
        .bind(blocklist.url.as_str())
        .bind(blocklist.blake3.as_slice())
        .bind(format_name(blocklist.format))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("assign a blocklist"))?;
        Ok(())
    }

    /// Removes the list at `url` from `group`; `false` when it was not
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
        Ok(done.rows_affected() > 0)
    }

    /// Every assignment, ordered by group and URL.
    pub(crate) async fn group_blocklists(
        &mut self,
        org: OrgId,
    ) -> Result<Vec<GroupBlocklist>, StoreError> {
        sqlx::query(
            "SELECT group_id, url, blake3, format FROM group_blocklists \
             WHERE org = $1 ORDER BY group_id, url",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list blocklists"))?
        .iter()
        .map(|row| {
            let format = row.get_text("format")?;
            Ok(GroupBlocklist {
                group: row.get_id(org, "group_id")?,
                blocklist: BlocklistRef {
                    url: row.get_text("url")?,
                    blake3: row.get_bytes::<32>("blake3")?,
                    format: parse_format(&format)
                        .ok_or_else(|| StoreError::corrupt("blocklist format", format))?,
                },
            })
        })
        .collect()
    }
}

/// Stored name of a blocklist format.
pub(crate) const fn format_name(format: BlocklistFormat) -> &'static str {
    match format {
        BlocklistFormat::Hosts => "hosts",
        BlocklistFormat::Domains => "domains",
        BlocklistFormat::Adblock => "adblock",
    }
}

/// Format stored as `name`.
pub(crate) fn parse_format(name: &str) -> Option<BlocklistFormat> {
    match name {
        "hosts" => Some(BlocklistFormat::Hosts),
        "domains" => Some(BlocklistFormat::Domains),
        "adblock" => Some(BlocklistFormat::Adblock),
        _ => None,
    }
}
