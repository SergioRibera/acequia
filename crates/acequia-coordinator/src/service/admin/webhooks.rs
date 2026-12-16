//! Webhooks as admin calls: owners create and change them through
//! [`Change::WebhookCreate`] and [`Change::WebhookUpdate`] (applied at once
//! by a sole owner, approved by another owner otherwise), and switch,
//! rotate, delete, test, retry and resume them at once (those only take
//! power away or send to a receiver already approved). Owners, network
//! admins and auditors read them and their deliveries; tokens read them
//! through `/api/v1` with `audit:read`.
//!
//! A secret is generated when the creation applies, sealed under
//! `integrations.key`, and shown once: to a sole owner in the reply, to
//! the author of an approved request through
//! [`AdminCall::WebhookClaimSecret`] within 24 hours (the approver never
//! sees it), and on every rotation.
//!
//! [`AdminCall::WebhookClaimSecret`]: acequia_core::control::admin::AdminCall::WebhookClaimSecret

use acequia_core::control::admin::{
    AdminError, AdminReply, Change, DeliveryState, DeliveryView, EventSelection, Field, PAGE_MAX,
    Role, Submitted, WEBHOOK_EVENTS_MAX, WEBHOOK_NAME_MAX, WEBHOOKS_MAX, WebhookChanges,
    WebhookContent, WebhookCreated, WebhookPause, WebhookSecret, WebhookSpec, WebhookView,
};
use acequia_core::{DeviceId, OrgPrefix, UserId, WebhookId};

use super::changes::{Effect, Prepared};
use super::{Caller, Dispatch, invalid};
use crate::Coordinator;
use crate::error::Error;
use crate::model::{Clock, Timestamp};
use crate::service::webhooks::{
    PAUSE_AFTER_SECS, ROTATION_GRACE_SECS, SECRET_CLAIM_SECS, WebhookDestinations, secret,
};
use crate::store::{DeliveryCounts, DeliveryRow, PauseKind, Tx, VersionMeta, WebhookRow};

/// Seconds a URL's name may take to resolve when it is checked.
const RESOLVE_CHECK: std::time::Duration = std::time::Duration::from_secs(3);

/// `[a-z0-9-]`, 1 to [`WEBHOOK_NAME_MAX`] characters.
fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= WEBHOOK_NAME_MAX
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn check_name(name: &str) -> Result<(), AdminError> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(invalid(
            Field::Name,
            &format!("1 to {WEBHOOK_NAME_MAX} lowercase letters, digits and dashes"),
        ))
    }
}

fn check_events(events: &EventSelection) -> Result<(), AdminError> {
    match events {
        EventSelection::All => Ok(()),
        EventSelection::Only(kinds) => {
            if kinds.is_empty() || kinds.len() > WEBHOOK_EVENTS_MAX {
                return Err(invalid(
                    Field::Events,
                    &format!("1 to {WEBHOOK_EVENTS_MAX} event types"),
                ));
            }
            if let Some(kind) = kinds.iter().find(|kind| !kind.subscribable()) {
                return Err(invalid(
                    Field::Events,
                    &format!("{kind} is only sent by a test"),
                ));
            }
            Ok(())
        }
    }
}

/// The pause as callers see it.
fn pause(row: &WebhookRow) -> Option<WebhookPause> {
    row.paused.map(|kind| match kind {
        PauseKind::Manual => WebhookPause::Manual,
        PauseKind::Gone => WebhookPause::Gone,
        PauseKind::Failing => WebhookPause::Failing {
            since: row
                .failing_since
                .or(row.paused_at)
                .map_or(row.created_at.0, |at| at.0),
        },
    })
}

/// `scheme://host[:port]` of a webhook URL; empty when it does not parse.
fn url_origin(url: &str) -> String {
    url::Url::parse(url).map_or_else(|_| String::new(), |url| url.origin().ascii_serialization())
}

fn view(row: &WebhookRow, counts: DeliveryCounts, now: Timestamp) -> WebhookView {
    WebhookView {
        id: row.id,
        name: row.name.clone(),
        url: row.url.clone(),
        events: row.events.clone(),
        content: row.content,
        enabled: row.paused.is_none(),
        paused: pause(row),
        secret_created_at: row.secret_created_at.0,
        previous_secret_until: row
            .previous_until
            .filter(|until| now < *until)
            .map(|until| until.0),
        secret_claimable_until: row
            .claim_until
            .filter(|until| now < *until)
            .map(|until| until.0),
        created_by: row.created_by,
        created_at: row.created_at.0,
        request: row.request,
        approved_by: row.approved_by,
        last_success_at: row.last_success_at.map(|at| at.0),
        failing_since: row.failing_since.map(|at| at.0),
        queued: counts.queued,
        dropped: row.dropped,
        succeeded_24h: counts.succeeded,
        failed_24h: counts.failed,
    }
}

pub(crate) fn delivery_view(row: DeliveryRow) -> DeliveryView {
    DeliveryView {
        id: row.id,
        webhook: row.webhook,
        event: row.event,
        event_type: row.event_type,
        attempt: row.attempt,
        state: row.state,
        next_attempt_at: row.next_attempt_at.map(|at| at.0),
        status: row.status,
        duration_ms: row.duration_ms,
        error: row.error,
        response_excerpt: row.excerpt,
        created_at: row.created_at.0,
        updated_at: row.updated_at.map(|at| at.0),
    }
}

impl<C: Clock> Coordinator<C> {
    /// Owners, network admins (read only) and auditors read webhooks;
    /// tokens only through `/api/v1` with `audit:read`.
    fn require_webhook_reader(caller: &Caller) -> Result<(), AdminError> {
        if caller.holds(Role::Owner)
            || caller.holds(Role::NetworkAdmin)
            || caller.holds(Role::Auditor)
        {
            Ok(())
        } else {
            Err(AdminError::Forbidden)
        }
    }

    /// Only owners in the app manage webhooks; tokens never do.
    fn require_webhook_owner(caller: &Caller) -> Result<(), AdminError> {
        caller.require_session()?;
        if caller.holds(Role::Owner) {
            Ok(())
        } else {
            Err(AdminError::Forbidden)
        }
    }

    /// Checks a URL against the rules, resolving a name outside the mesh
    /// once to refuse one that points inside a network now (it is resolved
    /// again for every attempt).
    async fn check_webhook_url(&self, url: &str) -> Result<(), AdminError> {
        let checked = crate::service::webhooks::target_check(
            url,
            &self.domain,
            OrgPrefix::from(self.org),
            self.webhooks.destinations,
        )
        .map_err(|reason| invalid(Field::Url, reason))?;
        if let Some((name, port)) = checked
            && self.webhooks.destinations == WebhookDestinations::Public
        {
            let lookup = tokio::time::timeout(
                RESOLVE_CHECK,
                tokio::net::lookup_host((name.as_str(), port)),
            )
            .await;
            // A name that does not resolve now may later; only one that
            // resolves inside a network is refused.
            if let Ok(Ok(found)) = lookup
                && found
                    .into_iter()
                    .any(|addr| !crate::service::webhooks::admitted_public(addr.ip()))
            {
                return Err(invalid(
                    Field::Url,
                    "the name resolves to an address webhooks may not reach",
                ));
            }
        }
        Ok(())
    }

    /// Prepares a webhook creation inside `tx`.
    pub(super) async fn prepare_webhook_create(
        &self,
        tx: &mut Tx,
        spec: WebhookSpec,
        version: u64,
    ) -> Result<Prepared, AdminError> {
        let existing = tx.webhooks(self.org).await?;
        check_name(&spec.name)?;
        check_events(&spec.events)?;
        self.check_webhook_url(&spec.url).await?;
        if existing.len() >= WEBHOOKS_MAX {
            return Err(invalid(
                Field::Request,
                &format!("at most {WEBHOOKS_MAX} webhooks"),
            ));
        }
        if existing.iter().any(|row| row.name == spec.name) {
            return Err(AdminError::NameTaken);
        }
        if existing.iter().any(|row| row.url == spec.url) {
            return Err(invalid(Field::Url, "another webhook uses this URL"));
        }
        let summary = format!(
            "Created the webhook {} ({} event type{}, {}).",
            spec.name,
            spec.events.len(),
            if spec.events.len() == 1 { "" } else { "s" },
            match spec.content {
                WebhookContent::Identifiers => "identifiers only",
                WebhookContent::Full => "full details",
            }
        );
        Ok(Prepared::new(
            Change::WebhookCreate(spec.clone()),
            format!("webhook:{}", spec.name),
            summary,
            Effect::WebhookCreate(Box::new(spec)),
            version,
        ))
    }

    /// Prepares a webhook change inside `tx`.
    pub(super) async fn prepare_webhook_update(
        &self,
        tx: &mut Tx,
        id: WebhookId,
        changes: WebhookChanges,
        version: u64,
    ) -> Result<Prepared, AdminError> {
        let existing = tx.webhooks(self.org).await?;
        if changes.is_empty() {
            return Err(AdminError::NoChange);
        }
        let row = existing
            .iter()
            .find(|row| row.id == id)
            .ok_or(AdminError::NotFound)?;
        if let Some(name) = &changes.name {
            check_name(name)?;
            if existing
                .iter()
                .any(|other| other.id != id && other.name == *name)
            {
                return Err(AdminError::NameTaken);
            }
        }
        if let Some(events) = &changes.events {
            check_events(events)?;
        }
        if let Some(url) = &changes.url {
            self.check_webhook_url(url).await?;
            if existing
                .iter()
                .any(|other| other.id != id && other.url == *url)
            {
                return Err(invalid(Field::Url, "another webhook uses this URL"));
            }
        }
        let same = changes.name.as_ref().is_none_or(|name| *name == row.name)
            && changes.url.as_ref().is_none_or(|url| *url == row.url)
            && changes
                .events
                .as_ref()
                .is_none_or(|events| *events == row.events)
            && changes.content.is_none_or(|content| content == row.content);
        if same {
            return Err(AdminError::NoChange);
        }
        let mut what = Vec::new();
        if changes.name.is_some() {
            what.push("name");
        }
        if changes.url.is_some() {
            what.push("URL");
        }
        if changes.events.is_some() {
            what.push("events");
        }
        if changes.content.is_some() {
            what.push("content");
        }
        let summary = format!(
            "Changed the {} of the webhook {}.",
            what.join(", "),
            row.name
        );
        Ok(Prepared::new(
            Change::WebhookUpdate {
                id,
                changes: changes.clone(),
            },
            format!("webhook:{}", id.local()),
            summary,
            Effect::WebhookUpdate {
                id,
                changes: Box::new(changes),
            },
            version,
        ))
    }

    /// Writes an applied webhook creation inside `tx`, with a fresh secret
    /// its author may see once within 24 hours.
    pub(super) async fn insert_webhook(
        &self,
        tx: &mut Tx,
        spec: &WebhookSpec,
        meta: &VersionMeta,
        now: Timestamp,
    ) -> Result<(), AdminError> {
        let created_by = meta.author.ok_or(AdminError::Forbidden)?;
        let key = self.integrations_key()?;
        let id = WebhookId::random(self.org).map_err(Error::Randomness)?;
        let bytes = secret::generate().map_err(Error::Randomness)?;
        let sealed = key
            .seal(id.local().as_bytes(), bytes.as_ref())
            .map_err(Error::Randomness)?;
        let row = WebhookRow {
            id,
            name: spec.name.clone(),
            url: spec.url.clone(),
            events: spec.events.clone(),
            content: spec.content,
            paused: (!spec.enabled).then_some(PauseKind::Manual),
            paused_at: (!spec.enabled).then_some(now),
            secret: sealed,
            secret_created_at: now,
            previous_secret: None,
            previous_until: None,
            claim_until: Some(Timestamp(now.0.saturating_add(SECRET_CLAIM_SECS))),
            created_by,
            created_at: now,
            request: meta.request,
            approved_by: meta.approver,
            last_success_at: None,
            failing_since: None,
            last_status: None,
            failing_notified: false,
            dropped: 0,
        };
        match tx.insert_webhook(&row).await {
            Ok(()) => Ok(()),
            Err(error) if error.is_unique_violation() => Err(AdminError::NameTaken),
            Err(error) => Err(error.into()),
        }
    }

    /// Writes an applied webhook change inside `tx`.
    pub(super) async fn change_webhook(
        &self,
        tx: &mut Tx,
        id: WebhookId,
        changes: &WebhookChanges,
    ) -> Result<(), AdminError> {
        let mut row = tx.webhook(id).await?.ok_or(AdminError::NotFound)?;
        if let Some(name) = &changes.name {
            row.name.clone_from(name);
        }
        if let Some(url) = &changes.url {
            row.url.clone_from(url);
        }
        if let Some(events) = &changes.events {
            row.events = events.clone();
        }
        if let Some(content) = changes.content {
            row.content = content;
        }
        match tx.update_webhook(&row).await {
            Ok(()) => Ok(()),
            Err(error) if error.is_unique_violation() => Err(AdminError::NameTaken),
            Err(error) => Err(error.into()),
        }
    }

    async fn load_webhook(&self, id: WebhookId) -> Result<WebhookRow, AdminError> {
        if id.org() != self.org {
            return Err(AdminError::NotFound);
        }
        let mut tx = self.store.read().await?;
        let row = tx.webhook(id).await?;
        tx.commit().await?;
        row.ok_or(AdminError::NotFound)
    }

    async fn webhook_view(&self, row: &WebhookRow) -> Result<WebhookView, AdminError> {
        let now = self.now();
        let mut tx = self.store.read().await?;
        let counts = tx
            .delivery_counts(row.id, Timestamp(now.0.saturating_sub(86_400)))
            .await?;
        tx.commit().await?;
        Ok(view(row, counts, now))
    }

    /// The view a reader gets: owners see the URL, everyone else its
    /// origin, since receiver paths and queries often hold credentials.
    async fn webhook_view_for(
        &self,
        caller: &Caller,
        row: &WebhookRow,
    ) -> Result<WebhookView, AdminError> {
        let mut view = self.webhook_view(row).await?;
        if !caller.holds(Role::Owner) {
            view.url = url_origin(&view.url);
        }
        Ok(view)
    }

    pub(super) async fn webhook_views(&self, caller: &Caller) -> Result<AdminReply, AdminError> {
        Self::require_webhook_reader(caller)?;
        let mut tx = self.store.read().await?;
        let rows = tx.webhooks(self.org).await?;
        tx.commit().await?;
        let mut views = Vec::with_capacity(rows.len());
        for row in &rows {
            views.push(self.webhook_view_for(caller, row).await?);
        }
        Ok(AdminReply::Webhooks(views))
    }

    pub(super) async fn webhook_detail(
        &self,
        caller: &Caller,
        id: WebhookId,
    ) -> Result<AdminReply, AdminError> {
        Self::require_webhook_reader(caller)?;
        let row = self.load_webhook(id).await?;
        Ok(AdminReply::Webhook(Box::new(
            self.webhook_view_for(caller, &row).await?,
        )))
    }

    pub(super) async fn webhook_deliveries(
        &self,
        caller: &Caller,
        id: WebhookId,
        state: Option<DeliveryState>,
        before: Option<i64>,
    ) -> Result<AdminReply, AdminError> {
        Self::require_webhook_reader(caller)?;
        self.load_webhook(id).await?;
        let mut tx = self.store.read().await?;
        let rows = tx
            .deliveries(id, state, before.map(Timestamp), PAGE_MAX)
            .await?;
        tx.commit().await?;
        Ok(AdminReply::WebhookDeliveries(
            rows.into_iter().map(delivery_view).collect(),
        ))
    }

    async fn load_delivery(&self, webhook: WebhookId, id: &str) -> Result<DeliveryRow, AdminError> {
        self.load_webhook(webhook).await?;
        let mut tx = self.store.read().await?;
        let row = tx.delivery(self.org, id).await?;
        tx.commit().await?;
        row.filter(|row| row.webhook == webhook)
            .ok_or(AdminError::NotFound)
    }

    pub(super) async fn webhook_delivery(
        &self,
        caller: &Caller,
        webhook: WebhookId,
        id: &str,
    ) -> Result<AdminReply, AdminError> {
        Self::require_webhook_reader(caller)?;
        let row = self.load_delivery(webhook, id).await?;
        Ok(AdminReply::WebhookDelivery(Box::new(delivery_view(row))))
    }

    async fn current_version(&self) -> Result<u64, AdminError> {
        let mut tx = self.store.read().await?;
        let base = tx
            .policy(self.org)
            .await?
            .map_or(0, |policy| policy.version);
        tx.commit().await?;
        Ok(base)
    }

    /// Submits a webhook creation and, when it applied at once, shows the
    /// caller its secret.
    pub(super) async fn create_webhook(
        &self,
        caller: &Caller,
        spec: WebhookSpec,
        note: &str,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
        notices: &mut Vec<Dispatch>,
    ) -> Result<AdminReply, AdminError> {
        Self::require_webhook_owner(caller)?;
        self.integrations_key()?;
        let name = spec.name.clone();
        let base = self.current_version().await?;
        let submitted = self
            .submit(
                caller,
                Change::WebhookCreate(spec),
                base,
                note,
                online,
                notices,
            )
            .await?;
        match submitted {
            AdminReply::Submitted(Submitted::Requested { id, .. }) => {
                Ok(AdminReply::WebhookCreated(WebhookCreated::Requested { id }))
            }
            AdminReply::Submitted(Submitted::Applied { .. }) => {
                let (webhook, secret) = self.claim_secret_by_name(caller.user, &name).await?;
                Ok(AdminReply::WebhookCreated(WebhookCreated::Active {
                    webhook: Box::new(webhook),
                    secret,
                }))
            }
            other => {
                tracing::error!(?other, "a webhook creation answered something else");
                Err(AdminError::Internal)
            }
        }
    }

    pub(super) async fn update_webhook_call(
        &self,
        caller: &Caller,
        id: WebhookId,
        changes: WebhookChanges,
        note: &str,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
        notices: &mut Vec<Dispatch>,
    ) -> Result<AdminReply, AdminError> {
        Self::require_webhook_owner(caller)?;
        self.load_webhook(id).await?;
        let base = self.current_version().await?;
        self.submit(
            caller,
            Change::WebhookUpdate { id, changes },
            base,
            note,
            online,
            notices,
        )
        .await
    }

    async fn claim_secret_by_name(
        &self,
        author: UserId,
        name: &str,
    ) -> Result<(WebhookView, WebhookSecret), AdminError> {
        let mut tx = self.store.read().await?;
        let row = tx
            .webhooks(self.org)
            .await?
            .into_iter()
            .find(|row| row.name == name);
        tx.commit().await?;
        let row = row.ok_or(AdminError::Internal)?;
        self.claim_secret(author, row.id).await
    }

    /// The secret of a webhook, once, for its author, before its claim
    /// deadline.
    async fn claim_secret(
        &self,
        author: UserId,
        id: WebhookId,
    ) -> Result<(WebhookView, WebhookSecret), AdminError> {
        let row = self.load_webhook(id).await?;
        // Only the author learns the secret; to anyone else there is
        // nothing to claim.
        if row.created_by != author {
            return Err(AdminError::NotFound);
        }
        let now = self.now();
        let mut tx = self.store.write().await?;
        if !tx.take_webhook_claim(id, now).await? {
            return Err(invalid(
                Field::Request,
                "the secret was already shown or its 24 hours passed; rotate it for a new one",
            ));
        }
        tx.commit().await?;
        let bytes = self
            .integrations_key()?
            .open(id.local().as_bytes(), &row.secret)
            .map_err(Error::from)?;
        tracing::info!(webhook = %id, "webhook secret shown to its author");
        let row = self.load_webhook(id).await?;
        Ok((self.webhook_view(&row).await?, secret::text(&bytes)))
    }

    pub(super) async fn claim_webhook_secret(
        &self,
        caller: &Caller,
        id: WebhookId,
    ) -> Result<AdminReply, AdminError> {
        Self::require_webhook_owner(caller)?;
        let (webhook, secret) = self.claim_secret(caller.user, id).await?;
        Ok(AdminReply::WebhookSecret {
            webhook: Box::new(webhook),
            secret,
        })
    }

    pub(super) async fn set_webhook_enabled(
        &self,
        caller: &Caller,
        id: WebhookId,
        enabled: bool,
    ) -> Result<AdminReply, AdminError> {
        Self::require_webhook_owner(caller)?;
        let row = self.load_webhook(id).await?;
        let paused = (!enabled).then_some(PauseKind::Manual);
        if row.paused == paused || (enabled && row.paused.is_none()) {
            return Err(AdminError::NoChange);
        }
        let mut tx = self.store.write().await?;
        tx.set_webhook_paused(id, paused, self.now()).await?;
        tx.commit().await?;
        tracing::info!(webhook = %id, enabled, "webhook switched");
        let row = self.load_webhook(id).await?;
        Ok(AdminReply::Webhook(Box::new(
            self.webhook_view(&row).await?,
        )))
    }

    pub(super) async fn rotate_webhook_secret(
        &self,
        caller: &Caller,
        id: WebhookId,
    ) -> Result<AdminReply, AdminError> {
        Self::require_webhook_owner(caller)?;
        let row = self.load_webhook(id).await?;
        let key = self.integrations_key()?;
        let now = self.now();
        let bytes = secret::generate().map_err(Error::Randomness)?;
        let sealed = key
            .seal(id.local().as_bytes(), bytes.as_ref())
            .map_err(Error::Randomness)?;
        let mut tx = self.store.write().await?;
        tx.rotate_webhook_secret(
            id,
            &sealed,
            &row.secret,
            Timestamp(now.0.saturating_add(ROTATION_GRACE_SECS)),
            now,
        )
        .await?;
        tx.commit().await?;
        tracing::info!(webhook = %id, "webhook secret rotated");
        let row = self.load_webhook(id).await?;
        Ok(AdminReply::WebhookSecret {
            webhook: Box::new(self.webhook_view(&row).await?),
            secret: secret::text(bytes.as_ref()),
        })
    }

    pub(super) async fn delete_webhook_call(
        &self,
        caller: &Caller,
        id: WebhookId,
    ) -> Result<AdminReply, AdminError> {
        Self::require_webhook_owner(caller)?;
        self.delete_webhook(id).await?;
        Ok(AdminReply::Done)
    }

    async fn delete_webhook(&self, id: WebhookId) -> Result<(), AdminError> {
        self.load_webhook(id).await?;
        let mut tx = self.store.write().await?;
        if !tx.delete_webhook(id).await? {
            return Err(AdminError::NotFound);
        }
        tx.commit().await?;
        tracing::info!(webhook = %id, "webhook deleted");
        Ok(())
    }

    pub(super) async fn test_webhook_call(
        &self,
        caller: &Caller,
        id: WebhookId,
    ) -> Result<AdminReply, AdminError> {
        Self::require_webhook_owner(caller)?;
        self.load_webhook(id).await?;
        let row = self.test_webhook(id).await?;
        Ok(AdminReply::WebhookDelivery(Box::new(delivery_view(row))))
    }

    pub(super) async fn retry_webhook_delivery(
        &self,
        caller: &Caller,
        webhook: WebhookId,
        id: &str,
    ) -> Result<AdminReply, AdminError> {
        Self::require_webhook_owner(caller)?;
        self.load_delivery(webhook, id).await?;
        let mut tx = self.store.write().await?;
        if !tx.retry_delivery(self.org, id, self.now()).await? {
            return Err(invalid(
                Field::Request,
                "the delivery succeeded or is being attempted now",
            ));
        }
        tx.commit().await?;
        let row = self.load_delivery(webhook, id).await?;
        Ok(AdminReply::WebhookDelivery(Box::new(delivery_view(row))))
    }

    /// Resumes a paused webhook: what it held and what failed during its
    /// failing period are sent again, oldest first.
    pub(super) async fn resume_webhook(
        &self,
        caller: &Caller,
        id: WebhookId,
    ) -> Result<AdminReply, AdminError> {
        Self::require_webhook_owner(caller)?;
        let row = self.load_webhook(id).await?;
        if row.paused.is_none() {
            return Err(AdminError::NoChange);
        }
        let now = self.now();
        // Failed deliveries go out again from the failing period, within
        // the 3 days a paused webhook holds events for.
        let since = row
            .failing_since
            .or(row.paused_at)
            .unwrap_or(now)
            .max(Timestamp(now.0.saturating_sub(PAUSE_AFTER_SECS)));
        let mut tx = self.store.write().await?;
        let requeued = tx.requeue_deliveries(id, since, now).await?;
        tx.set_webhook_paused(id, None, now).await?;
        tx.commit().await?;
        tracing::info!(webhook = %id, requeued, "webhook resumed");
        let row = self.load_webhook(id).await?;
        Ok(AdminReply::WebhookResumed {
            webhook: Box::new(self.webhook_view(&row).await?),
            requeued,
        })
    }

    /// Creates a webhook as the server operator for `owner` (who becomes
    /// its creator), applied without approval, and shows its secret.
    ///
    /// # Errors
    ///
    /// [`AdminError::NotFound`] when `owner` is unknown,
    /// [`AdminError::Forbidden`] when they are not an owner, and what
    /// preparing the webhook gives.
    pub async fn create_webhook_as_operator(
        &self,
        owner: UserId,
        spec: WebhookSpec,
    ) -> Result<(WebhookView, WebhookSecret), AdminError> {
        if owner.org() != self.org {
            return Err(AdminError::NotFound);
        }
        self.integrations_key()?;
        let mut tx = self.store.read().await?;
        self.load_user(&mut tx, owner).await?;
        let roles = tx.roles_of(owner).await?;
        tx.commit().await?;
        if !roles.contains(&Role::Owner) {
            return Err(AdminError::Forbidden);
        }
        let name = spec.name.clone();
        let meta = VersionMeta {
            author: Some(owner),
            note: "created with the coordinator CLI".to_owned(),
            ..VersionMeta::default()
        };
        self.apply_operator_change(Change::WebhookCreate(spec), meta)
            .await?;
        self.claim_secret_by_name(owner, &name).await
    }

    /// Every webhook for the server operator.
    ///
    /// # Errors
    ///
    /// [`AdminError`] on database failures.
    pub async fn webhooks_for_operator(&self) -> Result<Vec<WebhookView>, AdminError> {
        let mut tx = self.store.read().await?;
        let rows = tx.webhooks(self.org).await?;
        tx.commit().await?;
        let mut views = Vec::with_capacity(rows.len());
        for row in &rows {
            views.push(self.webhook_view(row).await?);
        }
        Ok(views)
    }

    /// Deletes a webhook as the server operator.
    ///
    /// # Errors
    ///
    /// [`AdminError::NotFound`].
    pub async fn delete_webhook_as_operator(&self, id: WebhookId) -> Result<(), AdminError> {
        self.delete_webhook(id).await
    }

    /// Tests a webhook as the server operator: one `webhook.test` attempt.
    ///
    /// # Errors
    ///
    /// [`AdminError::NotFound`], and [`AdminError::Internal`] without the
    /// integrations key.
    pub async fn test_webhook_as_operator(
        &self,
        id: WebhookId,
    ) -> Result<DeliveryView, AdminError> {
        self.load_webhook(id).await?;
        Ok(delivery_view(self.test_webhook(id).await?))
    }

    /// A webhook's deliveries for `/api/v1` and the operator, newest first.
    ///
    /// # Errors
    ///
    /// [`AdminError::NotFound`].
    pub async fn webhook_delivery_page(
        &self,
        id: WebhookId,
        state: Option<DeliveryState>,
        before: Option<i64>,
    ) -> Result<Vec<DeliveryView>, AdminError> {
        self.load_webhook(id).await?;
        let mut tx = self.store.read().await?;
        let rows = tx
            .deliveries(id, state, before.map(Timestamp), PAGE_MAX)
            .await?;
        tx.commit().await?;
        Ok(rows.into_iter().map(delivery_view).collect())
    }
}
