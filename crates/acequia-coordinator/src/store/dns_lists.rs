//! The organization's DNS block lists and the content approved of each.

use std::collections::BTreeSet;

use acequia_core::control::admin::{DNS_LIST_PART_SIZE, DnsListProblem};
use acequia_core::{BlocklistFormat, DnsListId, GroupId, OrgId};
use sqlx::any::AnyRow;

use super::blocklists::{format_name, parse_format};
use super::{Changed, RowExt as _, StoreError, Tx, flag, local_blob, org_blob};
use crate::model::{BlocklistPin, Timestamp};

/// A stored list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DnsListRow {
    pub(crate) id: DnsListId,
    /// The URL until someone names it.
    pub(crate) name: String,
    pub(crate) reason: String,
    /// What group assignments name it by ([`DnsListRow::file_url`] for a
    /// file).
    pub(crate) url: String,
    /// The imported file's name; `None` for a list with a URL.
    pub(crate) file_name: Option<String>,
    pub(crate) format: BlocklistFormat,
    pub(crate) notify: bool,
    pub(crate) requests: bool,
    pub(crate) created_at: Timestamp,
    pub(crate) pin: Option<BlocklistPin>,
    pub(crate) checked_at: Option<Timestamp>,
    pub(crate) rules: Option<u64>,
    pub(crate) problem: Option<DnsListProblem>,
}

impl DnsListRow {
    /// What stands for the URL of a list imported from a file: no node can
    /// download it, so each asks the coordinator.
    pub(crate) fn file_url(id: DnsListId) -> String {
        format!("acequia:{}", id.local())
    }
}

/// Content a file import left or a refresh downloaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ContentRow {
    pub(crate) size: u32,
    pub(crate) parts: u32,
    /// Names it blocks, once complete and checked.
    pub(crate) rules: Option<u64>,
}

const COLUMNS: &str = "id, name, reason, url, file_name, format, notify, requests, created_at, \
    blake3, pinned_at, checked_at, rules, problem";

const fn problem_name(problem: DnsListProblem) -> &'static str {
    match problem {
        DnsListProblem::Unreachable => "unreachable",
        DnsListProblem::Empty => "empty",
        DnsListProblem::TooLarge => "too-large",
    }
}

fn unsigned(value: i64, what: &'static str) -> Result<u64, StoreError> {
    u64::try_from(value).map_err(|_| StoreError::corrupt(what, value))
}

fn signed(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn list_row(row: &AnyRow, org: OrgId) -> Result<DnsListRow, StoreError> {
    let format = row.get_text("format")?;
    let pin = match (row.get_opt_blob("blake3")?, row.get_opt_time("pinned_at")?) {
        (Some(hash), Some(pinned_at)) => Some(BlocklistPin {
            blake3: <[u8; 32]>::try_from(hash.as_slice())
                .map_err(|_| StoreError::corrupt("list hash", "not 32 bytes"))?,
            pinned_at,
        }),
        (None, None) => None,
        _ => return Err(StoreError::corrupt("list pin", "hash without time")),
    };
    let problem = match row.get_opt_text("problem")?.as_deref() {
        None => None,
        Some("unreachable") => Some(DnsListProblem::Unreachable),
        Some("empty") => Some(DnsListProblem::Empty),
        Some("too-large") => Some(DnsListProblem::TooLarge),
        Some(other) => return Err(StoreError::corrupt("list problem", other.to_owned())),
    };
    Ok(DnsListRow {
        id: row.get_id(org, "id")?,
        name: row.get_text("name")?,
        reason: row.get_text("reason")?,
        url: row.get_text("url")?,
        file_name: row.get_opt_text("file_name")?,
        format: parse_format(&format).ok_or_else(|| StoreError::corrupt("list format", format))?,
        notify: row.get_flag("notify")?,
        requests: row.get_flag("requests")?,
        created_at: row.get_time("created_at")?,
        pin,
        checked_at: row.get_opt_time("checked_at")?,
        rules: row
            .get_opt_int("rules")?
            .map(|rules| unsigned(rules, "list rules"))
            .transpose()?,
        problem,
    })
}

impl Tx {
    /// Every list.
    pub(crate) async fn dns_lists(&mut self, org: OrgId) -> Result<Vec<DnsListRow>, StoreError> {
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM dns_lists WHERE org = $1 ORDER BY created_at, id"
        )))
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list DNS lists"))?
        .iter()
        .map(|row| list_row(row, org))
        .collect()
    }

    /// Stores `list`, replacing the one with its id.
    pub(crate) async fn upsert_dns_list(&mut self, list: &DnsListRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO dns_lists (org, id, name, reason, url, file_name, format, notify, \
             requests, created_at, blake3, pinned_at, checked_at, rules, problem) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15) \
             ON CONFLICT (org, id) DO UPDATE SET name = $3, reason = $4, url = $5, \
             file_name = $6, format = $7, notify = $8, requests = $9, blake3 = $11, \
             pinned_at = $12, checked_at = $13, rules = $14, problem = $15",
        )
        .bind(org_blob(list.id.org()))
        .bind(local_blob(list.id))
        .bind(list.name.as_str())
        .bind(list.reason.as_str())
        .bind(list.url.as_str())
        .bind(list.file_name.as_deref())
        .bind(format_name(list.format))
        .bind(flag(list.notify))
        .bind(flag(list.requests))
        .bind(list.created_at.0)
        .bind(list.pin.map(|pin| pin.blake3.to_vec()))
        .bind(list.pin.map(|pin| pin.pinned_at.0))
        .bind(list.checked_at.map(|at| at.0))
        .bind(list.rules.map(signed))
        .bind(list.problem.map(problem_name))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("store a DNS list"))?;
        Ok(())
    }

    /// A list for the source at `url`, called by it, unless there is one.
    pub(crate) async fn ensure_dns_list(
        &mut self,
        id: DnsListId,
        url: &str,
        format: BlocklistFormat,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO dns_lists (org, id, name, reason, url, format, notify, requests, \
             created_at) VALUES ($1, $2, $3, '', $3, $4, 0, 1, $5) \
             ON CONFLICT (org, url) DO NOTHING",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(url)
        .bind(format_name(format))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("store a DNS list"))?;
        Ok(())
    }

    pub(crate) async fn delete_dns_list(&mut self, id: DnsListId) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM dns_lists WHERE org = $1 AND id = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("delete a DNS list"))?;
        Ok(())
    }

    /// Makes the assignments of `old` follow `list`: its URL, format and
    /// pin. A list without content yet leaves them the one they had.
    /// Records the groups, whose members' netmaps or explanations change.
    pub(crate) async fn follow_dns_list(
        &mut self,
        old: &str,
        list: &DnsListRow,
    ) -> Result<(), StoreError> {
        let org = list.id.org();
        let groups: Vec<GroupId> = sqlx::query(
            "UPDATE group_blocklists SET url = $3, format = $4, blake3 = COALESCE($5, blake3), \
             pinned_at = COALESCE($6, pinned_at), checked_at = $7 \
             WHERE org = $1 AND url = $2 RETURNING group_id",
        )
        .bind(org_blob(org))
        .bind(old)
        .bind(list.url.as_str())
        .bind(format_name(list.format))
        .bind(list.pin.map(|pin| pin.blake3.to_vec()))
        .bind(list.pin.map(|pin| pin.pinned_at.0))
        .bind(list.checked_at.map(|at| at.0))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("update a DNS list's groups"))?
        .iter()
        .map(|row| row.get_id(org, "group_id"))
        .collect::<Result<_, _>>()?;
        for group in groups {
            self.record(Changed::Blocklist(group));
        }
        Ok(())
    }

    /// Pins what a download of `url` in `format` brought. `true` when the
    /// content changed.
    pub(crate) async fn pin_dns_list(
        &mut self,
        org: OrgId,
        (url, format): (&str, BlocklistFormat),
        blake3: &[u8; 32],
        rules: u64,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let pinned = sqlx::query(
            "UPDATE dns_lists SET blake3 = $4, pinned_at = $5 \
             WHERE org = $1 AND url = $2 AND format = $3 AND (blake3 IS NULL OR blake3 <> $4)",
        )
        .bind(org_blob(org))
        .bind(url)
        .bind(format_name(format))
        .bind(blake3.as_slice())
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("pin a DNS list"))?;
        sqlx::query(
            "UPDATE dns_lists SET rules = $4, checked_at = $5, problem = NULL \
             WHERE org = $1 AND url = $2 AND format = $3",
        )
        .bind(org_blob(org))
        .bind(url)
        .bind(format_name(format))
        .bind(signed(rules))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("record a DNS list's download"))?;
        Ok(pinned.rows_affected() > 0)
    }

    /// Records why the last download of `url` in `format` was not used.
    pub(crate) async fn fail_dns_list(
        &mut self,
        org: OrgId,
        (url, format): (&str, BlocklistFormat),
        problem: DnsListProblem,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE dns_lists SET problem = $4, checked_at = $5 \
             WHERE org = $1 AND url = $2 AND format = $3",
        )
        .bind(org_blob(org))
        .bind(url)
        .bind(format_name(format))
        .bind(problem_name(problem))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("record a DNS list's problem"))?;
        Ok(())
    }

    /// Makes the next refresh download the list `id`.
    pub(crate) async fn expire_dns_list(&mut self, id: DnsListId) -> Result<(), StoreError> {
        sqlx::query("UPDATE dns_lists SET checked_at = NULL WHERE org = $1 AND id = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("expire a DNS list"))?;
        Ok(())
    }

    // --- Content ---

    pub(crate) async fn list_content(
        &mut self,
        org: OrgId,
        blake3: &[u8; 32],
    ) -> Result<Option<ContentRow>, StoreError> {
        sqlx::query(
            "SELECT size, parts, rules FROM dns_list_contents WHERE org = $1 AND blake3 = $2",
        )
        .bind(org_blob(org))
        .bind(blake3.as_slice())
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read a list's content"))?
        .map(|row| {
            Ok(ContentRow {
                size: super::count(row.get_int("size")?, "content size")?,
                parts: super::count(row.get_int("parts")?, "content parts")?,
                rules: row
                    .get_opt_int("rules")?
                    .map(|rules| unsigned(rules, "content rules"))
                    .transpose()?,
            })
        })
        .transpose()
    }

    /// Opens a content of `size` bytes for its parts; keeps one it has.
    pub(crate) async fn open_list_content(
        &mut self,
        org: OrgId,
        blake3: &[u8; 32],
        size: u32,
        uploaded: bool,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO dns_list_contents (org, blake3, size, parts, uploaded, used_at) \
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT (org, blake3) DO UPDATE SET used_at = $6",
        )
        .bind(org_blob(org))
        .bind(blake3.as_slice())
        .bind(i64::from(size))
        .bind(i64::from(size.div_ceil(DNS_LIST_PART_SIZE)))
        .bind(flag(uploaded))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("open a list's content"))?;
        Ok(())
    }

    pub(crate) async fn put_list_part(
        &mut self,
        org: OrgId,
        blake3: &[u8; 32],
        part: u32,
        data: &[u8],
    ) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO dns_list_parts (org, blake3, part, data) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (org, blake3, part) DO UPDATE SET data = $4",
        )
        .bind(org_blob(org))
        .bind(blake3.as_slice())
        .bind(i64::from(part))
        .bind(data)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("store part of a list"))?;
        Ok(())
    }

    pub(crate) async fn list_part(
        &mut self,
        org: OrgId,
        blake3: &[u8; 32],
        part: u32,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        sqlx::query("SELECT data FROM dns_list_parts WHERE org = $1 AND blake3 = $2 AND part = $3")
            .bind(org_blob(org))
            .bind(blake3.as_slice())
            .bind(i64::from(part))
            .fetch_optional(&mut *self.inner)
            .await
            .map_err(StoreError::query("read part of a list"))?
            .map(|row| row.get_blob("data"))
            .transpose()
    }

    /// Parts of a content that arrived.
    pub(crate) async fn list_parts(
        &mut self,
        org: OrgId,
        blake3: &[u8; 32],
    ) -> Result<u32, StoreError> {
        let row =
            sqlx::query("SELECT COUNT(*) AS n FROM dns_list_parts WHERE org = $1 AND blake3 = $2")
                .bind(org_blob(org))
                .bind(blake3.as_slice())
                .fetch_one(&mut *self.inner)
                .await
                .map_err(StoreError::query("count parts of a list"))?;
        super::count(row.get_int("n")?, "list parts")
    }

    /// Marks a content complete, blocking `rules` names.
    pub(crate) async fn finish_list_content(
        &mut self,
        org: OrgId,
        blake3: &[u8; 32],
        rules: u64,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE dns_list_contents SET rules = $3 WHERE org = $1 AND blake3 = $2")
            .bind(org_blob(org))
            .bind(blake3.as_slice())
            .bind(signed(rules))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("finish a list's content"))?;
        Ok(())
    }

    pub(crate) async fn drop_list_content(
        &mut self,
        org: OrgId,
        blake3: &[u8; 32],
    ) -> Result<(), StoreError> {
        for sql in [
            "DELETE FROM dns_list_parts WHERE org = $1 AND blake3 = $2",
            "DELETE FROM dns_list_contents WHERE org = $1 AND blake3 = $2",
        ] {
            sqlx::query(sql)
                .bind(org_blob(org))
                .bind(blake3.as_slice())
                .execute(&mut *self.inner)
                .await
                .map_err(StoreError::query("drop a list's content"))?;
        }
        Ok(())
    }

    /// Uploaded contents no list uses.
    pub(crate) async fn unused_uploads(&mut self, org: OrgId) -> Result<u32, StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM dns_list_contents c WHERE c.org = $1 AND c.uploaded = 1 \
             AND NOT EXISTS (SELECT 1 FROM dns_lists l WHERE l.org = c.org \
             AND l.blake3 = c.blake3)",
        )
        .bind(org_blob(org))
        .fetch_one(&mut *self.inner)
        .await
        .map_err(StoreError::query("count unused uploads"))?;
        super::count(row.get_int("n")?, "unused uploads")
    }

    /// Notes the contents in use at `now` and drops the downloaded ones
    /// unused since `downloads` and the uploaded ones since `uploads`.
    pub(crate) async fn prune_list_contents(
        &mut self,
        org: OrgId,
        now: Timestamp,
        downloads: Timestamp,
        uploads: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE dns_list_contents SET used_at = $2 WHERE org = $1 AND (blake3 IN \
             (SELECT blake3 FROM dns_lists WHERE org = $1 AND blake3 IS NOT NULL) OR blake3 IN \
             (SELECT blake3 FROM group_blocklists WHERE org = $1 AND blake3 IS NOT NULL))",
        )
        .bind(org_blob(org))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("note the lists' contents in use"))?;
        let unused: Vec<[u8; 32]> = sqlx::query(
            "SELECT blake3 FROM dns_list_contents WHERE org = $1 AND \
             ((uploaded = 0 AND used_at < $2) OR (uploaded = 1 AND used_at < $3))",
        )
        .bind(org_blob(org))
        .bind(downloads.0)
        .bind(uploads.0)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("find unused contents"))?
        .iter()
        .map(|row| row.get_bytes("blake3"))
        .collect::<Result<_, _>>()?;
        for blake3 in &unused {
            self.drop_list_content(org, blake3).await?;
        }
        Ok(())
    }

    // --- Public DNS-over-HTTPS ---

    /// The groups whose members' filters also block public
    /// DNS-over-HTTPS.
    pub(crate) async fn doh_blocked(
        &mut self,
        org: OrgId,
    ) -> Result<BTreeSet<GroupId>, StoreError> {
        sqlx::query("SELECT group_id FROM group_block_doh WHERE org = $1")
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("read who has DNS-over-HTTPS blocked"))?
            .iter()
            .map(|row| row.get_id(org, "group_id"))
            .collect()
    }

    pub(crate) async fn set_doh_blocked(
        &mut self,
        group: GroupId,
        blocked: bool,
    ) -> Result<(), StoreError> {
        let sql = if blocked {
            "INSERT INTO group_block_doh (org, group_id) VALUES ($1, $2) ON CONFLICT DO NOTHING"
        } else {
            "DELETE FROM group_block_doh WHERE org = $1 AND group_id = $2"
        };
        sqlx::query(sql)
            .bind(org_blob(group.org()))
            .bind(local_blob(group))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("set whether DNS-over-HTTPS is blocked"))?;
        self.record(Changed::Blocklist(group));
        Ok(())
    }
}
