//! What members asked administrators for.

use acequia_core::control::admin::{AskBox, AskState, AskSubject};
use acequia_core::{AskId, DeviceId, OrgId, UserId};
use sqlx::any::AnyRow;

use super::admin::opt_id;
use super::{RowExt as _, StoreError, Tx, count, local_blob, org_blob};
use crate::model::Timestamp;

/// A stored ask.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AskRow {
    pub(crate) id: AskId,
    pub(crate) author: UserId,
    pub(crate) device: DeviceId,
    pub(crate) subject: AskSubject,
    pub(crate) note: String,
    pub(crate) state: AskState,
    pub(crate) created_at: Timestamp,
    pub(crate) decided_by: Option<UserId>,
    pub(crate) decided_at: Option<Timestamp>,
    pub(crate) reason: String,
}

const COLUMNS: &str = "id, author, device, kind, target, domain, note, state, created_at, \
    decided_by, decided_at, reason";

const fn state_name(state: AskState) -> &'static str {
    match state {
        AskState::Pending => "pending",
        AskState::Granted => "granted",
        AskState::Refused => "refused",
    }
}

fn ask_row(row: &AnyRow, org: OrgId) -> Result<AskRow, StoreError> {
    let subject = match row.get_text("kind")?.as_str() {
        "device" => AskSubject::Device(row.get_id(org, "target")?),
        "domain" => AskSubject::Domain(row.get_text("domain")?),
        other => return Err(StoreError::corrupt("ask kind", other.to_owned())),
    };
    let state = match row.get_text("state")?.as_str() {
        "pending" => AskState::Pending,
        "granted" => AskState::Granted,
        "refused" => AskState::Refused,
        other => return Err(StoreError::corrupt("ask state", other.to_owned())),
    };
    Ok(AskRow {
        id: row.get_id(org, "id")?,
        author: row.get_id(org, "author")?,
        device: row.get_id(org, "device")?,
        subject,
        note: row.get_text("note")?,
        state,
        created_at: row.get_time("created_at")?,
        decided_by: opt_id(row, org, "decided_by")?,
        decided_at: row.get_opt_time("decided_at")?,
        reason: row.get_text("reason")?,
    })
}

impl Tx {
    /// Stores a new ask; `false` when its author already waits for an
    /// answer about the same.
    pub(crate) async fn insert_ask(&mut self, row: &AskRow) -> Result<bool, StoreError> {
        let (kind, target, domain) = match &row.subject {
            AskSubject::Device(device) => ("device", Some(local_blob(*device)), None),
            AskSubject::Domain(domain) => ("domain", None, Some(domain.as_str())),
        };
        let done = sqlx::query(
            "INSERT INTO asks (org, id, author, device, kind, target, domain, note, state, \
             created_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending', $9) \
             ON CONFLICT DO NOTHING",
        )
        .bind(org_blob(row.id.org()))
        .bind(local_blob(row.id))
        .bind(local_blob(row.author))
        .bind(local_blob(row.device))
        .bind(kind)
        .bind(target)
        .bind(domain)
        .bind(row.note.as_str())
        .bind(row.created_at.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("store an ask"))?;
        Ok(done.rows_affected() == 1)
    }

    /// How many asks `author` made since `since`.
    pub(crate) async fn asks_since(
        &mut self,
        author: UserId,
        since: Timestamp,
    ) -> Result<u32, StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM asks WHERE org = $1 AND author = $2 AND created_at > $3",
        )
        .bind(org_blob(author.org()))
        .bind(local_blob(author))
        .bind(since.0)
        .fetch_one(&mut *self.inner)
        .await
        .map_err(StoreError::query("count a person's asks"))?;
        count(row.get_int("n")?, "asks")
    }

    pub(crate) async fn ask(&mut self, id: AskId) -> Result<Option<AskRow>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM asks WHERE org = $1 AND id = $2"
        )))
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read an ask"))?;
        row.map(|row| ask_row(&row, id.org())).transpose()
    }

    /// The asks of `mailbox` as `reader` has it, newest first.
    pub(crate) async fn asks(
        &mut self,
        reader: UserId,
        mailbox: AskBox,
        skip: u32,
        limit: usize,
    ) -> Result<Vec<AskRow>, StoreError> {
        let filter = match mailbox {
            AskBox::Mine => "author = $2",
            AskBox::Pending => "state = 'pending' AND $2 = $2",
            AskBox::Answered => "state <> 'pending' AND $2 = $2",
        };
        let org = reader.org();
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {COLUMNS} FROM asks WHERE org = $1 AND {filter} \
             ORDER BY created_at DESC, id LIMIT $3 OFFSET $4"
        )))
        .bind(org_blob(org))
        .bind(local_blob(reader))
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .bind(i64::from(skip))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list asks"))?
        .iter()
        .map(|row| ask_row(row, org))
        .collect()
    }

    /// Answers a pending ask; `false` when somebody did meanwhile.
    pub(crate) async fn answer_ask(
        &mut self,
        id: AskId,
        state: AskState,
        by: UserId,
        at: Timestamp,
        reason: &str,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE asks SET state = $3, decided_by = $4, decided_at = $5, reason = $6 \
             WHERE org = $1 AND id = $2 AND state = 'pending'",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(state_name(state))
        .bind(local_blob(by))
        .bind(at.0)
        .bind(reason)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("answer an ask"))?;
        Ok(done.rows_affected() == 1)
    }

    /// Deletes asks answered before `before`; how many.
    pub(crate) async fn prune_asks(
        &mut self,
        org: OrgId,
        before: Timestamp,
    ) -> Result<u64, StoreError> {
        let done = sqlx::query(
            "DELETE FROM asks WHERE org = $1 AND state <> 'pending' AND decided_at < $2",
        )
        .bind(org_blob(org))
        .bind(before.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("prune answered asks"))?;
        Ok(done.rows_affected())
    }
}
