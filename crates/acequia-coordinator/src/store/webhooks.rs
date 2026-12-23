//! Webhooks, the event outbox and deliveries.
//!
//! An event is written by [`Tx::insert_event`] in the transaction of the
//! change that caused it, together with one delivery per webhook that is
//! sent it, so a change that rolls back leaves neither. Workers on any
//! replica claim due deliveries with [`Store::claim_deliveries`]: one
//! conditional `UPDATE` that sets a lease (`FOR UPDATE SKIP LOCKED` on
//! Postgres, the write lock on SQLite), so two replicas never hold the same
//! delivery; only the lease holder records the attempt
//! ([`Tx::finish_delivery`]).

use std::collections::BTreeSet;

use acequia_core::control::admin::{
    DeliveryError, DeliveryState, EventSelection, EventType, WebhookContent,
};
use acequia_core::{ChangeRequestId, OrgId, UserId, WebhookId};
use sqlx::any::AnyRow;

use super::admin::opt_id;
use super::{Backend, RowExt as _, Store, StoreError, Tx, local_blob, org_blob};
use crate::model::Timestamp;

/// Why a stored webhook is not delivering.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PauseKind {
    Manual,
    Failing,
    Gone,
}

impl PauseKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Manual => "manual",
            Self::Failing => "failing",
            Self::Gone => "gone",
        }
    }

    fn parse(text: &str) -> Result<Self, StoreError> {
        match text {
            "manual" => Ok(Self::Manual),
            "failing" => Ok(Self::Failing),
            "gone" => Ok(Self::Gone),
            other => Err(StoreError::corrupt("webhook pause", other)),
        }
    }

    /// Whether new events still queue for a webhook paused this way.
    pub(crate) const fn queues(self) -> bool {
        matches!(self, Self::Failing)
    }
}

/// A stored webhook; secrets sealed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct WebhookRow {
    pub(crate) id: WebhookId,
    pub(crate) name: String,
    pub(crate) url: String,
    pub(crate) events: EventSelection,
    pub(crate) content: WebhookContent,
    pub(crate) paused: Option<PauseKind>,
    pub(crate) paused_at: Option<Timestamp>,
    pub(crate) secret: Vec<u8>,
    pub(crate) secret_created_at: Timestamp,
    pub(crate) previous_secret: Option<Vec<u8>>,
    pub(crate) previous_until: Option<Timestamp>,
    pub(crate) claim_until: Option<Timestamp>,
    pub(crate) created_by: UserId,
    pub(crate) created_at: Timestamp,
    pub(crate) request: Option<ChangeRequestId>,
    pub(crate) approved_by: Option<UserId>,
    pub(crate) last_success_at: Option<Timestamp>,
    pub(crate) failing_since: Option<Timestamp>,
    pub(crate) last_status: Option<u16>,
    pub(crate) failing_notified: bool,
    pub(crate) dropped: u64,
}

/// One event in the outbox.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EventRow {
    pub(crate) id: String,
    pub(crate) kind: EventType,
    pub(crate) occurred_at: Timestamp,
    pub(crate) revision: Option<u64>,
    /// JSON, names included.
    pub(crate) data: String,
}

/// One delivery as stored.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeliveryRow {
    pub(crate) id: String,
    pub(crate) webhook: WebhookId,
    pub(crate) event: String,
    pub(crate) event_type: EventType,
    pub(crate) attempt: u8,
    pub(crate) state: DeliveryState,
    pub(crate) next_attempt_at: Option<Timestamp>,
    pub(crate) status: Option<u16>,
    pub(crate) duration_ms: Option<u32>,
    pub(crate) error: Option<DeliveryError>,
    pub(crate) excerpt: String,
    pub(crate) created_at: Timestamp,
    pub(crate) updated_at: Option<Timestamp>,
}

/// A delivery a worker holds the lease of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Claimed {
    pub(crate) org: OrgId,
    pub(crate) id: String,
    pub(crate) webhook: WebhookId,
    pub(crate) event: String,
    pub(crate) attempt: u8,
}

/// What an attempt ended as, to record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Attempted {
    pub(crate) attempt: u8,
    pub(crate) state: DeliveryState,
    pub(crate) next_attempt_at: Option<Timestamp>,
    pub(crate) status: Option<u16>,
    pub(crate) duration_ms: u32,
    pub(crate) error: Option<DeliveryError>,
    pub(crate) excerpt: String,
    pub(crate) at: Timestamp,
}

/// Counts of a webhook's deliveries.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DeliveryCounts {
    pub(crate) queued: u32,
    pub(crate) succeeded: u32,
    pub(crate) failed: u32,
}

const WEBHOOK_COLUMNS: &str = "id, name, url, events, content, paused, paused_at, secret, \
    secret_created_at, previous_secret, previous_until, claim_until, created_by, created_at, \
    request, approved_by, last_success_at, failing_since, last_status, failing_notified, dropped";

const DELIVERY_COLUMNS: &str = "d.id, d.webhook, d.event, e.type, d.attempt, d.state, \
    d.next_attempt_at, d.status, d.duration_ms, d.error, d.excerpt, d.created_at, d.updated_at";

/// `*`, or the space-separated dotted names.
fn events_text(events: &EventSelection) -> String {
    match events {
        EventSelection::All => "*".to_owned(),
        EventSelection::Only(kinds) => kinds
            .iter()
            .map(|kind| kind.as_str())
            .collect::<Vec<_>>()
            .join(" "),
    }
}

fn events_from(text: &str) -> Result<EventSelection, StoreError> {
    if text == "*" {
        return Ok(EventSelection::All);
    }
    text.split_ascii_whitespace()
        .map(|name| {
            name.parse::<EventType>()
                .map_err(|_| StoreError::corrupt("webhook events", name))
        })
        .collect::<Result<BTreeSet<_>, _>>()
        .map(EventSelection::Only)
}

fn content_from(text: &str) -> Result<WebhookContent, StoreError> {
    match text {
        "identifiers" => Ok(WebhookContent::Identifiers),
        "full" => Ok(WebhookContent::Full),
        other => Err(StoreError::corrupt("webhook content", other)),
    }
}

fn state_from(text: &str) -> Result<DeliveryState, StoreError> {
    [
        DeliveryState::Pending,
        DeliveryState::Retrying,
        DeliveryState::Succeeded,
        DeliveryState::Failed,
        DeliveryState::Dropped,
    ]
    .into_iter()
    .find(|state| state.as_str() == text)
    .ok_or_else(|| StoreError::corrupt("delivery state", text))
}

fn error_from(text: &str) -> Result<DeliveryError, StoreError> {
    [
        DeliveryError::Timeout,
        DeliveryError::Connect,
        DeliveryError::Dns,
        DeliveryError::Tls,
        DeliveryError::Redirect,
        DeliveryError::RefusedAddress,
        DeliveryError::BodyTooLarge,
    ]
    .into_iter()
    .find(|error| error.as_str() == text)
    .ok_or_else(|| StoreError::corrupt("delivery error", text))
}

fn small<T: TryFrom<i64>>(value: i64, what: &'static str) -> Result<T, StoreError> {
    T::try_from(value).map_err(|_| StoreError::corrupt(what, value))
}

fn webhook_from_row(org: OrgId, row: &AnyRow) -> Result<WebhookRow, StoreError> {
    Ok(WebhookRow {
        id: row.get_id(org, "id")?,
        name: row.get_text("name")?,
        url: row.get_text("url")?,
        events: events_from(&row.get_text("events")?)?,
        content: content_from(&row.get_text("content")?)?,
        paused: row
            .get_opt_text("paused")?
            .map(|text| PauseKind::parse(&text))
            .transpose()?,
        paused_at: row.get_opt_time("paused_at")?,
        secret: row.get_blob("secret")?,
        secret_created_at: row.get_time("secret_created_at")?,
        previous_secret: row.get_opt_blob("previous_secret")?,
        previous_until: row.get_opt_time("previous_until")?,
        claim_until: row.get_opt_time("claim_until")?,
        created_by: row.get_id(org, "created_by")?,
        created_at: row.get_time("created_at")?,
        request: opt_id(row, org, "request")?,
        approved_by: opt_id(row, org, "approved_by")?,
        last_success_at: row.get_opt_time("last_success_at")?,
        failing_since: row.get_opt_time("failing_since")?,
        last_status: row
            .get_opt_int("last_status")?
            .map(|status| small(status, "webhook status"))
            .transpose()?,
        failing_notified: row.get_flag("failing_notified")?,
        dropped: small(row.get_int("dropped")?, "dropped events")?,
    })
}

fn delivery_from_row(org: OrgId, row: &AnyRow) -> Result<DeliveryRow, StoreError> {
    Ok(DeliveryRow {
        id: row.get_text("id")?,
        webhook: row.get_id(org, "webhook")?,
        event: row.get_text("event")?,
        event_type: row
            .get_text("type")?
            .parse()
            .map_err(|_| StoreError::corrupt("event type", "unknown"))?,
        attempt: small(row.get_int("attempt")?, "delivery attempt")?,
        state: state_from(&row.get_text("state")?)?,
        next_attempt_at: row.get_opt_time("next_attempt_at")?,
        status: row
            .get_opt_int("status")?
            .map(|status| small(status, "delivery status"))
            .transpose()?,
        duration_ms: row
            .get_opt_int("duration_ms")?
            .map(|ms| small(ms, "delivery duration"))
            .transpose()?,
        error: row
            .get_opt_text("error")?
            .map(|text| error_from(&text))
            .transpose()?,
        excerpt: row.get_text("excerpt")?,
        created_at: row.get_time("created_at")?,
        updated_at: row.get_opt_time("updated_at")?,
    })
}

/// Lowercase RFC 4648 base32 without padding.
pub(crate) fn base32(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer: u32 = 0;
    let mut bits = 0;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(DIGITS[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(DIGITS[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// The `webhook-id` of `event`'s delivery to `webhook`: stable across
/// attempts and replicas.
pub(crate) fn delivery_id(event: &str, webhook: WebhookId) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("acequia 2026-12-16 webhook delivery id");
    hasher.update(event.as_bytes());
    hasher.update(webhook.local().as_bytes());
    let digest = hasher.finalize();
    format!("msg_{}", base32(&digest.as_bytes()[..16]))
}

impl Tx {
    pub(crate) async fn insert_webhook(&mut self, row: &WebhookRow) -> Result<(), StoreError> {
        sqlx::query(
            "INSERT INTO webhooks (org, id, name, url, events, content, paused, paused_at, \
             secret, secret_created_at, claim_until, created_by, created_at, request, \
             approved_by) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(org_blob(row.id.org()))
        .bind(local_blob(row.id))
        .bind(row.name.as_str())
        .bind(row.url.as_str())
        .bind(events_text(&row.events))
        .bind(row.content.as_str())
        .bind(row.paused.map(PauseKind::as_str))
        .bind(row.paused_at.map(|at| at.0))
        .bind(row.secret.as_slice())
        .bind(row.secret_created_at.0)
        .bind(row.claim_until.map(|at| at.0))
        .bind(local_blob(row.created_by))
        .bind(row.created_at.0)
        .bind(row.request.map(local_blob))
        .bind(row.approved_by.map(local_blob))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("create a webhook"))?;
        Ok(())
    }

    pub(crate) async fn webhook(
        &mut self,
        id: WebhookId,
    ) -> Result<Option<WebhookRow>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {WEBHOOK_COLUMNS} FROM webhooks WHERE org = $1 AND id = $2"
        )))
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read a webhook"))?;
        row.map(|row| webhook_from_row(id.org(), &row)).transpose()
    }

    /// Every webhook, by name.
    pub(crate) async fn webhooks(&mut self, org: OrgId) -> Result<Vec<WebhookRow>, StoreError> {
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {WEBHOOK_COLUMNS} FROM webhooks WHERE org = $1 ORDER BY name"
        )))
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list webhooks"))?;
        rows.iter().map(|row| webhook_from_row(org, row)).collect()
    }

    pub(crate) async fn update_webhook(&mut self, row: &WebhookRow) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE webhooks SET name = $3, url = $4, events = $5, content = $6 \
             WHERE org = $1 AND id = $2",
        )
        .bind(org_blob(row.id.org()))
        .bind(local_blob(row.id))
        .bind(row.name.as_str())
        .bind(row.url.as_str())
        .bind(events_text(&row.events))
        .bind(row.content.as_str())
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("change a webhook"))?;
        Ok(())
    }

    /// Pauses (or resumes, `None`) a webhook. Resuming forgets the failing
    /// period.
    pub(crate) async fn set_webhook_paused(
        &mut self,
        id: WebhookId,
        paused: Option<PauseKind>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let query = match paused {
            Some(kind) => sqlx::query(
                "UPDATE webhooks SET paused = $3, paused_at = $4 WHERE org = $1 AND id = $2",
            )
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .bind(kind.as_str())
            .bind(now.0),
            None => sqlx::query(
                "UPDATE webhooks SET paused = NULL, paused_at = NULL, failing_since = NULL, \
                 failing_notified = 0 WHERE org = $1 AND id = $2",
            )
            .bind(org_blob(id.org()))
            .bind(local_blob(id)),
        };
        query
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("pause a webhook"))?;
        Ok(())
    }

    /// Replaces the secret; the replaced one stays valid until
    /// `previous_until`.
    pub(crate) async fn rotate_webhook_secret(
        &mut self,
        id: WebhookId,
        secret: &[u8],
        previous: &[u8],
        previous_until: Timestamp,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE webhooks SET secret = $3, secret_created_at = $4, previous_secret = $5, \
             previous_until = $6, claim_until = NULL WHERE org = $1 AND id = $2",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(secret)
        .bind(now.0)
        .bind(previous)
        .bind(previous_until.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("rotate a webhook secret"))?;
        Ok(())
    }

    /// Takes the one claim of a webhook's secret before its deadline;
    /// `false` when claimed already or too late.
    pub(crate) async fn take_webhook_claim(
        &mut self,
        id: WebhookId,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE webhooks SET claim_until = NULL \
             WHERE org = $1 AND id = $2 AND claim_until > $3",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("claim a webhook secret"))?;
        Ok(done.rows_affected() == 1)
    }

    pub(crate) async fn delete_webhook(&mut self, id: WebhookId) -> Result<bool, StoreError> {
        sqlx::query("DELETE FROM webhook_deliveries WHERE org = $1 AND webhook = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("delete a webhook's deliveries"))?;
        let done = sqlx::query("DELETE FROM webhooks WHERE org = $1 AND id = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("delete a webhook"))?;
        Ok(done.rows_affected() == 1)
    }

    /// Writes `event` and one pending delivery per webhook it goes to:
    /// those delivering or paused for failures (which keep queuing) and
    /// subscribed to its type, or only `to` when given (a test).
    pub(crate) async fn insert_event(
        &mut self,
        org: OrgId,
        event: &EventRow,
        to: Option<WebhookId>,
    ) -> Result<Vec<String>, StoreError> {
        let seq = sqlx::query(
            "UPDATE orgs SET event_seq = event_seq + 1 WHERE id = $1 RETURNING event_seq",
        )
        .bind(org_blob(org))
        .fetch_one(&mut *self.inner)
        .await
        .map_err(StoreError::query("number an event"))?
        .get_int("event_seq")?;
        let revision = event
            .revision
            .map(|revision| {
                i64::try_from(revision).map_err(|_| StoreError::corrupt("revision", revision))
            })
            .transpose()?;
        sqlx::query(
            "INSERT INTO webhook_events (org, id, type, seq, occurred_at, revision, data) \
             VALUES ($1, $2, $3, $4, $5, $6, $7)",
        )
        .bind(org_blob(org))
        .bind(event.id.as_str())
        .bind(event.kind.as_str())
        .bind(seq)
        .bind(event.occurred_at.0)
        .bind(revision)
        .bind(event.data.as_str())
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("write an event"))?;
        let rows = sqlx::query("SELECT id, events, paused FROM webhooks WHERE org = $1")
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("find an event's webhooks"))?;
        let mut deliveries = Vec::new();
        for row in &rows {
            let webhook: WebhookId = row.get_id(org, "id")?;
            let wanted = if let Some(only) = to {
                only == webhook
            } else {
                let paused = row
                    .get_opt_text("paused")?
                    .map(|text| PauseKind::parse(&text))
                    .transpose()?;
                paused.is_none_or(PauseKind::queues)
                    && events_from(&row.get_text("events")?)?.includes(event.kind)
            };
            if !wanted {
                continue;
            }
            let id = delivery_id(&event.id, webhook);
            sqlx::query(
                "INSERT INTO webhook_deliveries (org, id, webhook, event, seq, attempt, state, \
                 next_attempt_at, created_at) VALUES ($1, $2, $3, $4, $5, 0, 'pending', $6, $6)",
            )
            .bind(org_blob(org))
            .bind(id.as_str())
            .bind(local_blob(webhook))
            .bind(event.id.as_str())
            .bind(seq)
            .bind(event.occurred_at.0)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("queue a delivery"))?;
            deliveries.push(id);
        }
        Ok(deliveries)
    }

    pub(crate) async fn event(
        &mut self,
        org: OrgId,
        id: &str,
    ) -> Result<Option<EventRow>, StoreError> {
        let row = sqlx::query(
            "SELECT id, type, occurred_at, revision, data FROM webhook_events \
             WHERE org = $1 AND id = $2",
        )
        .bind(org_blob(org))
        .bind(id)
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read an event"))?;
        row.map(|row| {
            Ok(EventRow {
                id: row.get_text("id")?,
                kind: row
                    .get_text("type")?
                    .parse()
                    .map_err(|_| StoreError::corrupt("event type", "unknown"))?,
                occurred_at: row.get_time("occurred_at")?,
                revision: row
                    .get_opt_int("revision")?
                    .map(|revision| small(revision, "event revision"))
                    .transpose()?,
                data: row.get_text("data")?,
            })
        })
        .transpose()
    }

    /// Every event kept, oldest first: id, type, time and data.
    pub(crate) async fn events(
        &mut self,
        org: OrgId,
    ) -> Result<Vec<(String, String, Timestamp, String)>, StoreError> {
        sqlx::query(
            "SELECT id, type, occurred_at, data FROM webhook_events WHERE org = $1 \
             ORDER BY occurred_at, id",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read events"))?
        .iter()
        .map(|row| {
            Ok((
                row.get_text("id")?,
                row.get_text("type")?,
                row.get_time("occurred_at")?,
                row.get_text("data")?,
            ))
        })
        .collect()
    }

    /// Emits a runtime event at most once per `window` seconds per subject
    /// and type: whether this call is the one that emits it.
    pub(crate) async fn runtime_once(
        &mut self,
        org: OrgId,
        subject: &str,
        kind: EventType,
        now: Timestamp,
        window: i64,
    ) -> Result<bool, StoreError> {
        let row = sqlx::query(
            "INSERT INTO webhook_runtime (org, subject, type, at) VALUES ($1, $2, $3, $4) \
             ON CONFLICT (org, subject, type) DO UPDATE SET at = excluded.at \
             WHERE webhook_runtime.at <= $5 RETURNING at",
        )
        .bind(org_blob(org))
        .bind(subject)
        .bind(kind.as_str())
        .bind(now.0)
        .bind(now.0.saturating_sub(window))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("deduplicate a runtime event"))?;
        Ok(row.is_some())
    }

    /// A webhook's deliveries, newest first.
    pub(crate) async fn deliveries(
        &mut self,
        webhook: WebhookId,
        state: Option<DeliveryState>,
        before: Option<Timestamp>,
        limit: usize,
    ) -> Result<Vec<DeliveryRow>, StoreError> {
        let org = webhook.org();
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {DELIVERY_COLUMNS} FROM webhook_deliveries d \
             JOIN webhook_events e ON e.org = d.org AND e.id = d.event \
             WHERE d.org = $1 AND d.webhook = $2 AND ($3 IS NULL OR d.state = $3) \
             AND ($4 IS NULL OR d.created_at < $4) \
             ORDER BY d.created_at DESC, d.seq DESC LIMIT $5"
        )))
        .bind(org_blob(org))
        .bind(local_blob(webhook))
        .bind(state.map(DeliveryState::as_str))
        .bind(before.map(|at| at.0))
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list deliveries"))?;
        rows.iter().map(|row| delivery_from_row(org, row)).collect()
    }

    pub(crate) async fn delivery(
        &mut self,
        org: OrgId,
        id: &str,
    ) -> Result<Option<DeliveryRow>, StoreError> {
        let row = sqlx::query(sqlx::AssertSqlSafe(format!(
            "SELECT {DELIVERY_COLUMNS} FROM webhook_deliveries d \
             JOIN webhook_events e ON e.org = d.org AND e.id = d.event \
             WHERE d.org = $1 AND d.id = $2"
        )))
        .bind(org_blob(org))
        .bind(id)
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("read a delivery"))?;
        row.map(|row| delivery_from_row(org, &row)).transpose()
    }

    /// Queued, accepted and failed deliveries of a webhook (the last two
    /// since `since`).
    pub(crate) async fn delivery_counts(
        &mut self,
        webhook: WebhookId,
        since: Timestamp,
    ) -> Result<DeliveryCounts, StoreError> {
        let row = sqlx::query(
            "SELECT \
             COALESCE(SUM(CASE WHEN state IN ('pending', 'retrying') THEN 1 ELSE 0 END), 0) AS queued, \
             COALESCE(SUM(CASE WHEN state = 'succeeded' AND updated_at >= $3 THEN 1 ELSE 0 END), 0) AS succeeded, \
             COALESCE(SUM(CASE WHEN state IN ('retrying', 'failed') AND updated_at >= $3 THEN 1 ELSE 0 END), 0) AS failed \
             FROM webhook_deliveries WHERE org = $1 AND webhook = $2",
        )
        .bind(org_blob(webhook.org()))
        .bind(local_blob(webhook))
        .bind(since.0)
        .fetch_one(&mut *self.inner)
        .await
        .map_err(StoreError::query("count deliveries"))?;
        Ok(DeliveryCounts {
            queued: super::count(row.get_int("queued")?, "queued deliveries")?,
            succeeded: super::count(row.get_int("succeeded")?, "deliveries")?,
            failed: super::count(row.get_int("failed")?, "deliveries")?,
        })
    }

    /// Deliveries of a webhook that failed at least once and were created
    /// since `since`: what decides a pause for failures.
    pub(crate) async fn failed_since(
        &mut self,
        webhook: WebhookId,
        since: Timestamp,
    ) -> Result<u32, StoreError> {
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM webhook_deliveries WHERE org = $1 AND webhook = $2 \
             AND state IN ('retrying', 'failed') AND created_at >= $3",
        )
        .bind(org_blob(webhook.org()))
        .bind(local_blob(webhook))
        .bind(since.0)
        .fetch_one(&mut *self.inner)
        .await
        .map_err(StoreError::query("count failed deliveries"))?;
        super::count(row.get_int("n")?, "failed deliveries")
    }

    /// Records an attempt, if `lease` still holds the delivery; whether it
    /// did.
    pub(crate) async fn finish_delivery(
        &mut self,
        org: OrgId,
        id: &str,
        lease: &[u8],
        attempted: &Attempted,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE webhook_deliveries SET attempt = $4, state = $5, next_attempt_at = $6, \
             status = $7, duration_ms = $8, error = $9, excerpt = $10, updated_at = $11, \
             lease = NULL, lease_until = NULL \
             WHERE org = $1 AND id = $2 AND lease = $3",
        )
        .bind(org_blob(org))
        .bind(id)
        .bind(lease)
        .bind(i64::from(attempted.attempt))
        .bind(attempted.state.as_str())
        .bind(attempted.next_attempt_at.map(|at| at.0))
        .bind(attempted.status.map(i64::from))
        .bind(i64::from(attempted.duration_ms))
        .bind(attempted.error.map(DeliveryError::as_str))
        .bind(attempted.excerpt.as_str())
        .bind(attempted.at.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("record a delivery attempt"))?;
        Ok(done.rows_affected() == 1)
    }

    /// Takes the lease of a delivery no worker holds.
    pub(crate) async fn lease_delivery(
        &mut self,
        org: OrgId,
        id: &str,
        lease: &[u8],
        until: Timestamp,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE webhook_deliveries SET lease = $3, lease_until = $4 \
             WHERE org = $1 AND id = $2 AND lease IS NULL",
        )
        .bind(org_blob(org))
        .bind(id)
        .bind(lease)
        .bind(until.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("lease a delivery"))?;
        Ok(done.rows_affected() == 1)
    }

    /// Gives a lease back without an attempt.
    pub(crate) async fn release_delivery(
        &mut self,
        org: OrgId,
        id: &str,
        lease: &[u8],
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE webhook_deliveries SET lease = NULL, lease_until = NULL \
             WHERE org = $1 AND id = $2 AND lease = $3",
        )
        .bind(org_blob(org))
        .bind(id)
        .bind(lease)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("release a delivery"))?;
        Ok(())
    }

    /// Makes a delivery due now with its attempts kept (a manual retry);
    /// whether it was waiting or finished.
    pub(crate) async fn retry_delivery(
        &mut self,
        org: OrgId,
        id: &str,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE webhook_deliveries SET state = CASE WHEN attempt = 0 THEN 'pending' \
             ELSE 'retrying' END, attempt = CASE WHEN attempt >= 8 THEN 7 ELSE attempt END, \
             next_attempt_at = $3 \
             WHERE org = $1 AND id = $2 AND state <> 'succeeded' \
             AND (lease_until IS NULL OR lease_until <= $3)",
        )
        .bind(org_blob(org))
        .bind(id)
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("retry a delivery"))?;
        Ok(done.rows_affected() == 1)
    }

    /// Queues again, from their first attempt, what a webhook paused for
    /// failures holds and what failed since `since`; how many.
    pub(crate) async fn requeue_deliveries(
        &mut self,
        webhook: WebhookId,
        since: Timestamp,
        now: Timestamp,
    ) -> Result<u32, StoreError> {
        let done = sqlx::query(
            "UPDATE webhook_deliveries SET state = 'pending', attempt = 0, next_attempt_at = $4, \
             lease = NULL, lease_until = NULL \
             WHERE org = $1 AND webhook = $2 AND (state IN ('pending', 'retrying') \
             OR (state = 'failed' AND created_at >= $3))",
        )
        .bind(org_blob(webhook.org()))
        .bind(local_blob(webhook))
        .bind(since.0)
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("queue deliveries again"))?;
        super::count(
            i64::try_from(done.rows_affected()).unwrap_or(i64::MAX),
            "requeued deliveries",
        )
    }

    /// Records the outcome on the webhook: a success clears its failing
    /// period, a failure starts one if none is running.
    pub(crate) async fn webhook_outcome(
        &mut self,
        id: WebhookId,
        success: bool,
        status: Option<u16>,
        now: Timestamp,
    ) -> Result<(), StoreError> {
        let sql = if success {
            "UPDATE webhooks SET last_success_at = $3, failing_since = NULL, \
             failing_notified = 0, last_status = $4 WHERE org = $1 AND id = $2"
        } else {
            "UPDATE webhooks SET failing_since = COALESCE(failing_since, $3), \
             last_status = $4 WHERE org = $1 AND id = $2"
        };
        sqlx::query(sql)
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .bind(now.0)
            .bind(status.map(i64::from))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("record a webhook outcome"))?;
        Ok(())
    }

    /// Marks the failing notice sent for the current failing period;
    /// whether this call did.
    pub(crate) async fn mark_failing_notified(
        &mut self,
        id: WebhookId,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE webhooks SET failing_notified = 1 \
             WHERE org = $1 AND id = $2 AND failing_notified = 0 AND failing_since IS NOT NULL",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("mark a webhook failing"))?;
        Ok(done.rows_affected() == 1)
    }

    /// Pauses a webhook for failures unless it is paused already; whether
    /// this call did.
    pub(crate) async fn pause_failing(
        &mut self,
        id: WebhookId,
        kind: PauseKind,
        now: Timestamp,
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE webhooks SET paused = $3, paused_at = $4 \
             WHERE org = $1 AND id = $2 AND paused IS NULL",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(kind.as_str())
        .bind(now.0)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("pause a failing webhook"))?;
        Ok(done.rows_affected() == 1)
    }

    /// Drops what a webhook paused for failures holds beyond `keep`
    /// deliveries or created before `oldest`, oldest first, and counts
    /// them on the webhook; how many.
    pub(crate) async fn drop_held(
        &mut self,
        webhook: WebhookId,
        keep: u32,
        oldest: Timestamp,
        now: Timestamp,
    ) -> Result<u32, StoreError> {
        let org = webhook.org();
        let rows = sqlx::query(
            "SELECT id, created_at FROM webhook_deliveries WHERE org = $1 AND webhook = $2 \
             AND state IN ('pending', 'retrying') ORDER BY seq DESC",
        )
        .bind(org_blob(org))
        .bind(local_blob(webhook))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("list held deliveries"))?;
        let mut dropped = 0u32;
        for (at, row) in rows.iter().enumerate() {
            let created_at = row.get_time("created_at")?;
            if at < keep as usize && created_at >= oldest {
                continue;
            }
            sqlx::query(
                "UPDATE webhook_deliveries SET state = 'dropped', next_attempt_at = NULL, \
                 updated_at = $3 WHERE org = $1 AND id = $2",
            )
            .bind(org_blob(org))
            .bind(row.get_text("id")?)
            .bind(now.0)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("drop a held delivery"))?;
            dropped += 1;
        }
        if dropped > 0 {
            sqlx::query("UPDATE webhooks SET dropped = dropped + $3 WHERE org = $1 AND id = $2")
                .bind(org_blob(org))
                .bind(local_blob(webhook))
                .bind(i64::from(dropped))
                .execute(&mut *self.inner)
                .await
                .map_err(StoreError::query("count dropped deliveries"))?;
        }
        Ok(dropped)
    }

    /// Deletes deliveries and events older than `before`.
    pub(crate) async fn prune_deliveries(
        &mut self,
        org: OrgId,
        before: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM webhook_deliveries WHERE org = $1 AND created_at < $2")
            .bind(org_blob(org))
            .bind(before.0)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("prune deliveries"))?;
        sqlx::query("DELETE FROM webhook_events WHERE org = $1 AND occurred_at < $2")
            .bind(org_blob(org))
            .bind(before.0)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("prune events"))?;
        sqlx::query("DELETE FROM webhook_runtime WHERE org = $1 AND at < $2")
            .bind(org_blob(org))
            .bind(before.0)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("prune runtime events"))?;
        Ok(())
    }

    /// Tokens expiring by `until` that were not announced yet, marked
    /// announced now: each one is returned once.
    pub(crate) async fn take_expiring_tokens(
        &mut self,
        org: OrgId,
        now: Timestamp,
        until: Timestamp,
    ) -> Result<Vec<(acequia_core::TokenId, String, Timestamp)>, StoreError> {
        let rows = sqlx::query(
            "UPDATE api_tokens SET expiring_notified = 1 \
             WHERE org = $1 AND expiring_notified = 0 AND revoked_at IS NULL \
             AND expires_at IS NOT NULL AND expires_at > $2 AND expires_at <= $3 \
             RETURNING id, name, expires_at",
        )
        .bind(org_blob(org))
        .bind(now.0)
        .bind(until.0)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("find expiring API tokens"))?;
        rows.iter()
            .map(|row| {
                Ok((
                    row.get_id(org, "id")?,
                    row.get_text("name")?,
                    row.get_time("expires_at")?,
                ))
            })
            .collect()
    }

    /// The reference an invitation's system gave it.
    pub(crate) async fn invite_external_ref(
        &mut self,
        invite: acequia_core::InviteId,
    ) -> Result<Option<String>, StoreError> {
        let row = sqlx::query("SELECT external_ref FROM invites WHERE org = $1 AND id = $2")
            .bind(org_blob(invite.org()))
            .bind(local_blob(invite))
            .fetch_optional(&mut *self.inner)
            .await
            .map_err(StoreError::query("read an invite's reference"))?;
        Ok(row
            .map(|row| row.get_opt_text("external_ref"))
            .transpose()?
            .flatten())
    }

    /// The stored check value of integrations.key.
    pub(crate) async fn integrations_key_check(
        &mut self,
        org: OrgId,
    ) -> Result<Option<Vec<u8>>, StoreError> {
        sqlx::query("SELECT integrations_key_check FROM orgs WHERE id = $1")
            .bind(org_blob(org))
            .fetch_one(&mut *self.inner)
            .await
            .map_err(StoreError::query("read the integrations key check"))?
            .get_opt_blob("integrations_key_check")
    }

    /// Every webhook's sealed secrets: id, current and replaced one.
    pub(crate) async fn sealed_webhook_secrets(
        &mut self,
        org: OrgId,
    ) -> Result<Vec<(WebhookId, Vec<u8>, Option<Vec<u8>>)>, StoreError> {
        let rows = sqlx::query("SELECT id, secret, previous_secret FROM webhooks WHERE org = $1")
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("read sealed webhook secrets"))?;
        rows.iter()
            .map(|row| {
                Ok((
                    row.get_id(org, "id")?,
                    row.get_blob("secret")?,
                    row.get_opt_blob("previous_secret")?,
                ))
            })
            .collect()
    }

    /// Replaces a webhook's sealed secrets with the same secrets sealed
    /// under another key.
    pub(crate) async fn reseal_webhook_secrets(
        &mut self,
        id: WebhookId,
        secret: &[u8],
        previous: Option<&[u8]>,
    ) -> Result<(), StoreError> {
        sqlx::query(
            "UPDATE webhooks SET secret = $3, previous_secret = $4 WHERE org = $1 AND id = $2",
        )
        .bind(org_blob(id.org()))
        .bind(local_blob(id))
        .bind(secret)
        .bind(previous)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("reseal a webhook secret"))?;
        Ok(())
    }

    /// Replaces the stored check value `old` with `new`; whether it did.
    pub(crate) async fn replace_integrations_key_check(
        &mut self,
        org: OrgId,
        old: &[u8],
        new: &[u8],
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE orgs SET integrations_key_check = $3 \
             WHERE id = $1 AND integrations_key_check = $2",
        )
        .bind(org_blob(org))
        .bind(old)
        .bind(new)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("replace the integrations key check"))?;
        Ok(done.rows_affected() == 1)
    }

    /// Stores the check value when none is stored; whether it did.
    pub(crate) async fn set_integrations_key_check(
        &mut self,
        org: OrgId,
        check: &[u8],
    ) -> Result<bool, StoreError> {
        let done = sqlx::query(
            "UPDATE orgs SET integrations_key_check = $2 \
             WHERE id = $1 AND integrations_key_check IS NULL",
        )
        .bind(org_blob(org))
        .bind(check)
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("store the integrations key check"))?;
        Ok(done.rows_affected() == 1)
    }
}

impl Store {
    /// Claims up to `limit` due deliveries of webhooks that are delivering,
    /// earliest first, under a lease until `lease_until`: one conditional
    /// statement, so a delivery is held by one worker of one replica.
    ///
    /// # Errors
    ///
    /// [`StoreError::Query`].
    pub(crate) async fn claim_deliveries(
        &self,
        org: OrgId,
        now: Timestamp,
        lease: &[u8],
        lease_until: Timestamp,
        limit: usize,
    ) -> Result<Vec<Claimed>, StoreError> {
        // Postgres skips rows another replica's claim holds instead of
        // waiting for it; SQLite has one writer at a time anyway.
        let lock = match self.backend {
            Backend::Postgres => "FOR UPDATE OF d SKIP LOCKED",
            Backend::Sqlite => "",
        };
        let mut tx = self.write().await?;
        let rows = sqlx::query(sqlx::AssertSqlSafe(format!(
            "UPDATE webhook_deliveries SET lease = $1, lease_until = $2 \
             WHERE (org, id) IN (\
                 SELECT d.org, d.id FROM webhook_deliveries d \
                 JOIN webhooks w ON w.org = d.org AND w.id = d.webhook \
                 WHERE d.org = $5 AND d.state IN ('pending', 'retrying') \
                 AND d.next_attempt_at <= $3 \
                 AND (d.lease_until IS NULL OR d.lease_until <= $3) AND w.paused IS NULL \
                 ORDER BY d.next_attempt_at, d.seq LIMIT $4 {lock}) \
             AND (lease_until IS NULL OR lease_until <= $3) \
             RETURNING id, webhook, event, attempt"
        )))
        .bind(lease)
        .bind(lease_until.0)
        .bind(now.0)
        .bind(i64::try_from(limit).unwrap_or(i64::MAX))
        .bind(org_blob(org))
        .fetch_all(&mut *tx.inner)
        .await
        .map_err(StoreError::query("claim deliveries"))?;
        tx.commit().await?;
        rows.iter()
            .map(|row| {
                Ok(Claimed {
                    org,
                    id: row.get_text("id")?,
                    webhook: row.get_id(org, "webhook")?,
                    event: row.get_text("event")?,
                    attempt: small(row.get_int("attempt")?, "delivery attempt")?,
                })
            })
            .collect()
    }

    /// Deliveries of `webhook` leased now: what counts against its cap of
    /// deliveries in flight.
    ///
    /// # Errors
    ///
    /// [`StoreError::Query`].
    pub(crate) async fn leased(
        &self,
        webhook: WebhookId,
        now: Timestamp,
    ) -> Result<u32, StoreError> {
        let mut tx = self.read().await?;
        let row = sqlx::query(
            "SELECT COUNT(*) AS n FROM webhook_deliveries WHERE org = $1 AND webhook = $2 \
             AND lease_until > $3",
        )
        .bind(org_blob(webhook.org()))
        .bind(local_blob(webhook))
        .bind(now.0)
        .fetch_one(&mut *tx.inner)
        .await
        .map_err(StoreError::query("count leased deliveries"))?;
        tx.commit().await?;
        super::count(row.get_int("n")?, "leased deliveries")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_matches_rfc_4648() {
        assert_eq!(base32(b""), "");
        assert_eq!(base32(b"f"), "my");
        assert_eq!(base32(b"fo"), "mzxq");
        assert_eq!(base32(b"foo"), "mzxw6");
        assert_eq!(base32(b"foob"), "mzxw6yq");
        assert_eq!(base32(b"fooba"), "mzxw6ytb");
        assert_eq!(base32(b"foobar"), "mzxw6ytboi");
        assert_eq!(base32(&[0u8; 16]).len(), 26);
    }

    #[test]
    fn events_round_trip_through_their_text() {
        for selection in [
            EventSelection::All,
            EventSelection::Only(BTreeSet::from([EventType::InviteUsed, EventType::ExitDown])),
        ] {
            assert_eq!(events_from(&events_text(&selection)).unwrap(), selection);
        }
    }
}
