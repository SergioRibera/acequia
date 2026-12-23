//! Webhook events and their delivery.
//!
//! Events are written to the outbox in the transaction of the change that
//! causes them ([`Coordinator::emit`]), with one delivery per webhook they
//! go to, so a change that rolls back emits nothing. Workers on every
//! replica ([`Coordinator::deliver_webhooks`]) claim due deliveries under a
//! lease, so no delivery is attempted by two replicas at once, sign them
//! (Standard Webhooks) and send them at least once: attempts at 0 s, 5 s,
//! 5 min, 30 min, 2 h, 5 h, 10 h and 10 h, `Retry-After` honoured up to the
//! next slot, a `3xx` a failure, a `410` pausing the webhook. A webhook
//! without a success for 3 days and with at least 20 failed events is
//! paused and keeps queuing (10 000 events or 3 days at most) until an
//! owner resumes it; owners hear when it has failed for an hour and when
//! it is paused.

mod event;
pub mod secret;
mod send;
pub(crate) mod target;

use std::collections::BTreeMap;

use acequia_core::control::admin::{
    AdminEvent, DeliveryError, DeliveryState, EventType, Notice, Role, WebhookPause,
};
use acequia_core::{OrgPrefix, TokenId, UserId, WebhookId};

pub(crate) use event::{Alert, By, EventData, Exit, Invite, InviteTarget, Named, Request, id};
pub use target::WebhookDestinations;

use super::admin::{Audience, Dispatch};
use crate::Coordinator;
use crate::error::Error;
use crate::keys::IntegrationsKey;
use crate::model::{Clock, Timestamp};
use crate::store::{Attempted, Claimed, EventRow, PauseKind, Tx, WebhookRow};

/// Seconds to wait after each failed attempt; 8 attempts over about 27
/// hours.
pub const RETRY_DELAYS: [i64; 7] = [5, 300, 1_800, 7_200, 18_000, 36_000, 36_000];
/// Attempts per delivery.
pub const MAX_ATTEMPTS: u8 = 8;
/// Bytes of a payload at most.
pub const PAYLOAD_MAX: usize = 256 * 1_024;
/// A failing webhook is paused after this long without a success...
pub const PAUSE_AFTER_SECS: i64 = 3 * 86_400;
/// ...and at least this many failed events.
pub const PAUSE_AFTER_EVENTS: u32 = 20;
/// Owners hear of a webhook failing this long.
pub const FAILING_NOTICE_AFTER_SECS: i64 = 3_600;
/// Deliveries a paused webhook holds at most.
pub const HELD_MAX: u32 = 10_000;
/// Deliveries and events are kept this long.
pub const DELIVERY_RETENTION_SECS: i64 = 30 * 86_400;
/// The previous secret signs too for this long after a rotation.
pub const ROTATION_GRACE_SECS: i64 = 86_400;
/// Time the author of an approved webhook has to see its secret.
pub const SECRET_CLAIM_SECS: i64 = 86_400;
/// A worker's hold on a claimed delivery.
pub const LEASE_SECS: i64 = 60;
/// Deliveries one replica attempts at once.
pub const REPLICA_IN_FLIGHT: usize = 64;
/// Deliveries of one webhook attempted at once.
pub const WEBHOOK_IN_FLIGHT: u32 = 4;
/// Runtime events of one subject and type within this window are one.
pub const RUNTIME_WINDOW_SECS: i64 = 300;

/// What webhooks need from a replica: the key their secrets are sealed
/// under and where they may deliver.
#[derive(Clone, Debug, Default)]
pub(crate) struct Settings {
    pub(crate) key: Option<IntegrationsKey>,
    pub(crate) destinations: WebhookDestinations,
}

/// Who an admin call is made by, for the `by` of the events it causes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Actor {
    User(UserId),
    Token(TokenId),
    /// The organization's directory, over SCIM.
    Directory,
}

tokio::task_local! {
    static ACTOR: Actor;
}

/// Runs `future` with `actor` as the cause of the events it emits.
pub(crate) async fn acting<F: Future>(actor: Actor, future: F) -> F::Output {
    ACTOR.scope(actor, future).await
}

/// Who the running admin call is made by, if any.
pub(crate) fn actor() -> Option<Actor> {
    ACTOR.try_with(|actor| *actor).ok()
}

/// What [`Coordinator::reseal_integrations`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reseal {
    /// The secrets of this many webhooks were re-sealed.
    Resealed {
        /// Webhooks.
        webhooks: usize,
    },
    /// They were sealed under the new key already.
    Done,
}

/// What one round of the delivery worker did.
#[derive(Debug, Default)]
pub struct DeliveryRound {
    /// Attempts made.
    pub attempted: usize,
    /// Of them, accepted.
    pub succeeded: usize,
    /// Notices for owners.
    pub notices: Vec<Dispatch>,
}

/// An attempt ready to send.
struct Ready {
    claimed: Claimed,
    request: send::Request,
}

/// Seconds to wait before the next attempt after `made` attempts, `None`
/// when none is left. `Retry-After` moves it later, up to the next slot.
#[must_use]
pub fn next_delay(made: u8, retry_after: Option<i64>) -> Option<i64> {
    let index = usize::from(made.checked_sub(1)?);
    let slot = *RETRY_DELAYS.get(index)?;
    let following = RETRY_DELAYS.get(index + 1).copied().unwrap_or(slot);
    Some(match retry_after {
        Some(asked) if asked > slot => asked.min(following.max(slot)),
        Some(_) | None => slot,
    })
}

impl<C: Clock> Coordinator<C> {
    /// Gives this replica the integrations key, after checking it is the
    /// one the other replicas use (the first replica to start stores its
    /// check value), and where webhooks may deliver.
    ///
    /// # Errors
    ///
    /// [`Error::IntegrationsKeyMismatch`] when another key is in use,
    /// [`Error::Store`].
    pub async fn with_webhooks(
        mut self,
        key: IntegrationsKey,
        destinations: WebhookDestinations,
    ) -> Result<Self, Error> {
        let check = key.check();
        let mut tx = self.store.write().await?;
        // A replica starting at the same time may store its check first:
        // the conditional write then changes nothing and the stored value
        // is read again.
        let stored = match tx.integrations_key_check(self.org).await? {
            Some(stored) => stored,
            None if tx.set_integrations_key_check(self.org, &check).await? => check.to_vec(),
            None => tx
                .integrations_key_check(self.org)
                .await?
                .unwrap_or_default(),
        };
        tx.commit().await?;
        if stored.as_slice() != check.as_slice() {
            return Err(Error::IntegrationsKeyMismatch);
        }
        self.webhooks = Settings {
            key: Some(key),
            destinations,
        };
        Ok(self)
    }

    /// Re-seals every webhook secret, current and replaced, sealed under
    /// `old` under `new`, and records `new` as the key replicas must hold,
    /// in one transaction. Every replica must be stopped: one running
    /// with `old` could no longer open the secrets. Running it again once
    /// it committed changes nothing ([`Reseal::Done`]), so an interrupted
    /// rotation can be finished.
    ///
    /// # Errors
    ///
    /// [`Error::ReplicasRunning`] when a replica heartbeat is younger than
    /// `replica_expiry` (unless `force`), [`Error::IntegrationsKeyMismatch`]
    /// when the stored check value is neither key's, [`Error::Unseal`] when
    /// a secret does not open with `old`, [`Error::Randomness`],
    /// [`Error::Store`].
    pub async fn reseal_integrations(
        &self,
        old: &IntegrationsKey,
        new: &IntegrationsKey,
        replica_expiry: std::time::Duration,
        force: bool,
    ) -> Result<Reseal, Error> {
        let now = self.now();
        let secs = i64::try_from(replica_expiry.as_secs()).unwrap_or(i64::MAX);
        let mut tx = self.store.write().await?;
        tx.expire_replicas(self.org, Timestamp(now.0.saturating_sub(secs)))
            .await?;
        let running = tx.replicas(self.org).await?.len();
        if running > 0 && !force {
            return Err(Error::ReplicasRunning { count: running });
        }
        let (old_check, new_check) = (old.check(), new.check());
        match tx.integrations_key_check(self.org).await? {
            Some(stored) if stored.as_slice() == new_check.as_slice() => return Ok(Reseal::Done),
            Some(stored) if stored.as_slice() == old_check.as_slice() => {}
            // No replica ever started with webhooks: nothing is sealed.
            None => {}
            Some(_) => return Err(Error::IntegrationsKeyMismatch),
        }
        let sealed = tx.sealed_webhook_secrets(self.org).await?;
        let count = sealed.len();
        for (id, secret, previous) in sealed {
            let local = id.local();
            let context = local.as_bytes();
            let secret = new
                .seal(context, &old.open(context, &secret)?)
                .map_err(Error::Randomness)?;
            let previous = previous
                .map(|previous| {
                    let plain = old.open(context, &previous)?;
                    new.seal(context, &plain).map_err(Error::Randomness)
                })
                .transpose()?;
            tx.reseal_webhook_secrets(id, &secret, previous.as_deref())
                .await?;
        }
        if !tx
            .replace_integrations_key_check(self.org, &old_check, &new_check)
            .await?
            && !tx.set_integrations_key_check(self.org, &new_check).await?
        {
            return Err(Error::IntegrationsKeyMismatch);
        }
        tx.commit().await?;
        tracing::info!(
            webhooks = count,
            "webhook secrets re-sealed under the new integrations key"
        );
        Ok(Reseal::Resealed { webhooks: count })
    }

    pub(crate) fn integrations_key(&self) -> Result<&IntegrationsKey, Error> {
        self.webhooks.key.as_ref().ok_or(Error::NoIntegrationsKey)
    }

    /// Writes an event to the outbox inside `tx`, with a delivery for every
    /// webhook it goes to. Events naming who caused them take the admin
    /// call's actor when `data` names none.
    pub(crate) async fn emit(
        &self,
        tx: &mut Tx,
        kind: EventType,
        mut data: EventData,
    ) -> Result<(), Error> {
        if event::names_actor(kind)
            && data.by.is_none()
            && let Some(actor) = actor()
        {
            data.by = Some(self.by(tx, actor).await?);
        }
        let row = EventRow {
            id: event::event_id().map_err(Error::Randomness)?,
            kind,
            occurred_at: self.now(),
            revision: tx.bumped_revision(),
            data: serde_json::to_string(&data).map_err(Error::Event)?,
        };
        tx.insert_event(self.org, &row, None).await?;
        Ok(())
    }

    /// Emits a runtime event (exit nodes, posture) unless the same subject
    /// and type went out within [`RUNTIME_WINDOW_SECS`], in a transaction
    /// of its own.
    pub(crate) async fn emit_runtime(
        &self,
        subject: &str,
        kind: EventType,
        data: EventData,
    ) -> Result<(), Error> {
        let mut tx = self.store.write().await?;
        if tx
            .runtime_once(self.org, subject, kind, self.now(), RUNTIME_WINDOW_SECS)
            .await?
        {
            self.emit(&mut tx, kind, data).await?;
        }
        tx.commit().await?;
        Ok(())
    }

    /// A device and its owner, with their names, for `device.*` events.
    pub(crate) async fn device_event(
        &self,
        tx: &mut Tx,
        device: &crate::model::Device,
    ) -> Result<EventData, Error> {
        Ok(EventData {
            device: Some(Named::new(device.id, device.name.to_string())),
            user: Some(self.user_named(tx, device.owner).await?),
            ..EventData::default()
        })
    }

    /// A change request for `request.*` events: decided `decision`
    /// (`approved`, `rejected`, `withdrawn`, `expired`) as `version`.
    pub(crate) fn request_event(
        request: &crate::store::RequestRow,
        decision: Option<&str>,
        version: Option<u64>,
    ) -> EventData {
        EventData {
            request: Some(Request {
                id: id(request.id),
                author: id(request.author),
                role: request.role.as_str().to_owned(),
                summary: Some(request.summary.clone()),
            }),
            decision: decision.map(str::to_owned),
            version,
            ..EventData::default()
        }
    }

    /// A person with their name.
    pub(crate) async fn user_named(&self, tx: &mut Tx, user: UserId) -> Result<Named, Error> {
        Ok(match tx.user(user).await? {
            Some(found) => Named::new(user, found.name.to_string()),
            None => Named::bare(user),
        })
    }

    /// An invitation as events carry it.
    pub(crate) async fn invite_data(
        &self,
        tx: &mut Tx,
        invite: &crate::model::Invite,
    ) -> Result<Invite, Error> {
        let external_ref = tx.invite_external_ref(invite.id).await?;
        let target = match invite.target {
            crate::model::InviteTarget::User(user) => {
                let found = tx.user(user).await?;
                let placeholder = found
                    .as_ref()
                    .is_some_and(|found| found.kind == crate::model::UserKind::Placeholder);
                InviteTarget {
                    kind: if placeholder { "placeholder" } else { "user" }.to_owned(),
                    user: Some(match found {
                        Some(found) => Named::new(user, found.name.to_string()),
                        None => Named::bare(user),
                    }),
                }
            }
            crate::model::InviteTarget::RandomPlaceholder => InviteTarget {
                kind: "guest".to_owned(),
                user: None,
            },
        };
        let mut groups = Vec::with_capacity(invite.groups.len());
        for &group in &invite.groups {
            groups.push(match tx.group(group).await? {
                Some(found) => Named::new(group, found.name.to_string()),
                None => Named::bare(group),
            });
        }
        Ok(Invite {
            id: id(invite.id),
            selector: Some(id(invite.id)),
            target: Some(target),
            groups,
            external_ref,
        })
    }

    /// `by` for `actor`.
    async fn by(&self, tx: &mut Tx, actor: Actor) -> Result<By, Error> {
        Ok(match actor {
            Actor::User(user) => By {
                kind: "user".to_owned(),
                id: id(user),
                name: tx.user(user).await?.map(|found| found.name.to_string()),
            },
            Actor::Directory => By {
                kind: "scim".to_owned(),
                id: tx
                    .scim_connection(self.org)
                    .await?
                    .map_or_else(String::new, |row| row.id.to_string()),
                name: None,
            },
            Actor::Token(token) => By {
                kind: "token".to_owned(),
                id: id(token),
                name: tx.token(token).await?.map(|found| found.name),
            },
        })
    }

    /// Claims due deliveries, attempts them (at most
    /// [`REPLICA_IN_FLIGHT`] at once, [`WEBHOOK_IN_FLIGHT`] per webhook)
    /// and records the outcomes.
    ///
    /// # Errors
    ///
    /// [`Error::Store`]; a replica without the integrations key attempts
    /// nothing.
    pub async fn deliver_webhooks(&self) -> Result<DeliveryRound, Error> {
        let mut round = DeliveryRound::default();
        if self.webhooks.key.is_none() {
            return Ok(round);
        }
        let now = self.now();
        let lease = lease_token()?;
        let claimed = self
            .store
            .claim_deliveries(
                self.org,
                now,
                &lease,
                Timestamp(now.0.saturating_add(LEASE_SECS)),
                REPLICA_IN_FLIGHT,
            )
            .await?;
        let mut per_webhook: BTreeMap<WebhookId, u32> = BTreeMap::new();
        let mut attempts = tokio::task::JoinSet::new();
        for claimed in claimed {
            // Leases of other workers count against the webhook's cap; the
            // first look per webhook includes this round's own.
            let held = match per_webhook.get(&claimed.webhook) {
                Some(held) => *held,
                None => self.store.leased(claimed.webhook, now).await?,
            };
            let taken = per_webhook.entry(claimed.webhook).or_insert(held);
            if *taken > WEBHOOK_IN_FLIGHT {
                *taken = taken.saturating_sub(1);
                self.release(&claimed, &lease).await?;
                continue;
            }
            match self.ready(claimed, now).await? {
                Ok(ready) => {
                    attempts.spawn(async move {
                        let answer = send::send(ready.request).await;
                        (ready.claimed, answer)
                    });
                }
                Err((claimed, answer)) => {
                    round.attempted += 1;
                    self.record(&claimed, &lease, &answer, false, &mut round.notices)
                        .await?;
                }
            }
        }
        while let Some(done) = attempts.join_next().await {
            let Ok((claimed, answer)) = done else {
                // A panicked attempt keeps its lease until it lapses.
                continue;
            };
            round.attempted += 1;
            if answer.accepted() {
                round.succeeded += 1;
            }
            self.record(&claimed, &lease, &answer, false, &mut round.notices)
                .await?;
        }
        Ok(round)
    }

    async fn release(&self, claimed: &Claimed, lease: &[u8]) -> Result<(), Error> {
        let mut tx = self.store.write().await?;
        tx.release_delivery(claimed.org, &claimed.id, lease).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Builds the attempt of a claimed delivery, or the answer it gets
    /// without leaving (a payload too large, nowhere to connect).
    async fn ready(
        &self,
        claimed: Claimed,
        now: Timestamp,
    ) -> Result<Result<Ready, (Claimed, send::Answer)>, Error> {
        let mut tx = self.store.read().await?;
        let webhook = tx.webhook(claimed.webhook).await?;
        let event = tx.event(claimed.org, &claimed.event).await?;
        tx.commit().await?;
        let (Some(webhook), Some(event)) = (webhook, event) else {
            return Ok(Err((claimed, send::Answer::unsent(DeliveryError::Connect))));
        };
        let body =
            event::payload(&event, self.domain.as_str(), webhook.content).map_err(Error::Event)?;
        if body.len() > PAYLOAD_MAX {
            return Ok(Err((
                claimed,
                send::Answer::unsent(DeliveryError::BodyTooLarge),
            )));
        }
        let signatures = self.signatures(&webhook, &claimed.id, now, &body)?;
        let addrs = match self.addresses(&webhook).await? {
            Ok(addrs) => addrs,
            Err(unreachable) => {
                let error = match unreachable {
                    target::Unreachable::Dns => DeliveryError::Dns,
                    target::Unreachable::Refused => DeliveryError::RefusedAddress,
                };
                return Ok(Err((claimed, send::Answer::unsent(error))));
            }
        };
        let checked = target::check(
            &webhook.url,
            &self.domain,
            OrgPrefix::from(self.org),
            self.webhooks.destinations,
        );
        let Ok(checked) = checked else {
            return Ok(Err((
                claimed,
                send::Answer::unsent(DeliveryError::RefusedAddress),
            )));
        };
        Ok(Ok(Ready {
            request: send::Request {
                url: checked.url,
                addrs,
                id: claimed.id.clone(),
                timestamp: now.0,
                signatures,
                body,
            },
            claimed,
        }))
    }

    /// The `webhook-signature` header: the current secret's signature, and
    /// the previous one's during the grace after a rotation.
    fn signatures(
        &self,
        webhook: &WebhookRow,
        delivery: &str,
        now: Timestamp,
        body: &[u8],
    ) -> Result<String, Error> {
        let key = self.integrations_key()?;
        let local = webhook.id.local();
        let context = local.as_bytes();
        let current = key.open(context, &webhook.secret)?;
        let mut header = secret::sign(&current, delivery, now.0, body);
        if let (Some(previous), Some(until)) = (&webhook.previous_secret, webhook.previous_until)
            && now < until
        {
            let previous = key.open(context, previous)?;
            header.push(' ');
            header.push_str(&secret::sign(&previous, delivery, now.0, body));
        }
        Ok(header)
    }

    /// Where an attempt connects: the URL rechecked, names resolved now.
    async fn addresses(
        &self,
        webhook: &WebhookRow,
    ) -> Result<Result<Vec<std::net::SocketAddr>, target::Unreachable>, Error> {
        let Ok(checked) = target::check(
            &webhook.url,
            &self.domain,
            OrgPrefix::from(self.org),
            self.webhooks.destinations,
        ) else {
            return Ok(Err(target::Unreachable::Refused));
        };
        let port = checked.url.port_or_known_default().unwrap_or(443);
        Ok(match checked.host {
            target::Reach::MeshAddress(_) => Ok(Vec::new()),
            target::Reach::Address(ip) => {
                if target::admitted(ip, self.webhooks.destinations) {
                    Ok(Vec::new())
                } else {
                    Err(target::Unreachable::Refused)
                }
            }
            target::Reach::MeshName(label) => {
                let Ok(name) = acequia_core::DeviceName::try_from(label.as_str()) else {
                    return Ok(Err(target::Unreachable::Dns));
                };
                let mut tx = self.store.read().await?;
                let device = tx.live_device_by_name(self.org, &name).await?;
                tx.commit().await?;
                match device.filter(crate::model::Device::is_admitted) {
                    Some(device) => Ok(vec![std::net::SocketAddr::new(
                        std::net::IpAddr::V6(OrgPrefix::device_address(device.id)),
                        port,
                    )]),
                    None => Err(target::Unreachable::Dns),
                }
            }
            target::Reach::Name(name) => {
                target::resolve(&name, port, self.webhooks.destinations).await
            }
        })
    }

    /// Records an attempt's answer on the delivery and the webhook; a
    /// `final_attempt` (a test) is never retried and leaves the webhook's
    /// health alone.
    async fn record(
        &self,
        claimed: &Claimed,
        lease: &[u8],
        answer: &send::Answer,
        final_attempt: bool,
        notices: &mut Vec<Dispatch>,
    ) -> Result<(), Error> {
        let now = self.now();
        let made = claimed.attempt.saturating_add(1);
        let accepted = answer.accepted();
        let gone = answer.status == Some(410);
        let honoured = matches!(answer.status, Some(429 | 503))
            .then_some(answer.retry_after)
            .flatten();
        let retry = if accepted
            || gone
            || final_attempt
            || answer.error == Some(DeliveryError::BodyTooLarge)
        {
            None
        } else {
            next_delay(made, honoured)
        };
        let attempted = Attempted {
            attempt: made,
            state: if accepted {
                DeliveryState::Succeeded
            } else if retry.is_some() {
                DeliveryState::Retrying
            } else {
                DeliveryState::Failed
            },
            next_attempt_at: retry.map(|delay| Timestamp(now.0.saturating_add(delay))),
            status: answer.status,
            duration_ms: answer.duration_ms,
            error: answer.error,
            excerpt: answer.excerpt.clone(),
            at: now,
        };
        let mut tx = self.store.write().await?;
        if !tx
            .finish_delivery(claimed.org, &claimed.id, lease, &attempted)
            .await?
        {
            // The lease lapsed and another worker holds it now.
            tracing::warn!(delivery = %claimed.id, "a delivery's lease lapsed before its attempt was recorded");
            return Ok(());
        }
        if !final_attempt {
            tx.webhook_outcome(claimed.webhook, accepted, answer.status, now)
                .await?;
            if gone
                && tx
                    .pause_failing(claimed.webhook, PauseKind::Gone, now)
                    .await?
            {
                tracing::info!(webhook = %claimed.webhook, "webhook paused: the receiver answered 410");
                if let Some(webhook) = tx.webhook(claimed.webhook).await? {
                    notices.push(paused_notice(&webhook, WebhookPause::Gone));
                }
            }
        }
        tx.commit().await?;
        if !accepted && !final_attempt {
            self.check_failing(claimed.webhook, notices).await?;
        }
        Ok(())
    }

    /// Tells owners a webhook has failed for an hour, and pauses it after
    /// 3 days and 20 failed events.
    async fn check_failing(
        &self,
        webhook: WebhookId,
        notices: &mut Vec<Dispatch>,
    ) -> Result<(), Error> {
        let now = self.now();
        let mut tx = self.store.write().await?;
        let Some(row) = tx.webhook(webhook).await? else {
            return Ok(());
        };
        let Some(since) = row.failing_since else {
            return Ok(());
        };
        if row.paused.is_some() {
            return Ok(());
        }
        if now.0.saturating_sub(since.0) >= FAILING_NOTICE_AFTER_SECS
            && !row.failing_notified
            && tx.mark_failing_notified(webhook).await?
        {
            notices.push(Dispatch {
                audience: owners(),
                notice: Notice::Admin(AdminEvent::WebhookFailing {
                    webhook,
                    name: row.name.clone(),
                    status: row.last_status,
                    since: since.0,
                }),
            });
        }
        if now.0.saturating_sub(since.0) >= PAUSE_AFTER_SECS
            && tx.failed_since(webhook, since).await? >= PAUSE_AFTER_EVENTS
            && tx.pause_failing(webhook, PauseKind::Failing, now).await?
        {
            tracing::info!(%webhook, "webhook paused after 3 days of failures");
            notices.push(paused_notice(
                &row,
                WebhookPause::Failing { since: since.0 },
            ));
        }
        tx.commit().await?;
        Ok(())
    }

    /// Housekeeping of every webhook: failing notices and pauses due
    /// without a new attempt, deliveries a paused webhook holds past
    /// [`HELD_MAX`] or 3 days dropped, deliveries and events past
    /// [`DELIVERY_RETENTION_SECS`] deleted.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn sweep_webhooks(&self) -> Result<Vec<Dispatch>, Error> {
        let now = self.now();
        let mut notices = Vec::new();
        let mut tx = self.store.read().await?;
        let webhooks = tx.webhooks(self.org).await?;
        tx.commit().await?;
        for webhook in webhooks {
            match webhook.paused {
                None if webhook.failing_since.is_some() => {
                    self.check_failing(webhook.id, &mut notices).await?;
                }
                Some(PauseKind::Failing) => {
                    let mut tx = self.store.write().await?;
                    let dropped = tx
                        .drop_held(
                            webhook.id,
                            HELD_MAX,
                            Timestamp(now.0.saturating_sub(PAUSE_AFTER_SECS)),
                            now,
                        )
                        .await?;
                    tx.commit().await?;
                    if dropped > 0 {
                        tracing::info!(webhook = %webhook.id, dropped, "held deliveries dropped");
                    }
                }
                None | Some(PauseKind::Manual | PauseKind::Gone) => {}
            }
        }
        let mut tx = self.store.write().await?;
        tx.prune_deliveries(
            self.org,
            Timestamp(now.0.saturating_sub(DELIVERY_RETENTION_SECS)),
        )
        .await?;
        tx.commit().await?;
        Ok(notices)
    }

    /// Sends a `webhook.test` event to `webhook` now and waits for the
    /// answer (at most 10 seconds): one attempt, never retried.
    pub(crate) async fn test_webhook(
        &self,
        webhook: WebhookId,
    ) -> Result<crate::store::DeliveryRow, Error> {
        self.integrations_key()?;
        let now = self.now();
        let lease = lease_token()?;
        let event = EventRow {
            id: event::event_id().map_err(Error::Randomness)?,
            kind: EventType::WebhookTest,
            occurred_at: now,
            revision: None,
            data: serde_json::to_string(&EventData::default()).map_err(Error::Event)?,
        };
        let mut tx = self.store.write().await?;
        let ids = tx.insert_event(self.org, &event, Some(webhook)).await?;
        let Some(delivery) = ids.into_iter().next() else {
            return Err(Error::Store(crate::store::StoreError::corrupt(
                "webhook",
                "a test found no webhook",
            )));
        };
        tx.lease_delivery(
            self.org,
            &delivery,
            &lease,
            Timestamp(now.0.saturating_add(LEASE_SECS)),
        )
        .await?;
        tx.commit().await?;
        let claimed = Claimed {
            org: self.org,
            id: delivery.clone(),
            webhook,
            event: event.id,
            attempt: 0,
        };
        let answer = match self.ready(claimed, now).await? {
            Ok(ready) => {
                let answer = send::send(ready.request).await;
                (ready.claimed, answer)
            }
            Err(unsent) => unsent,
        };
        let mut ignored = Vec::new();
        self.record(&answer.0, &lease, &answer.1, true, &mut ignored)
            .await?;
        let mut tx = self.store.read().await?;
        let row = tx.delivery(self.org, &delivery).await?;
        tx.commit().await?;
        row.ok_or_else(|| {
            Error::Store(crate::store::StoreError::corrupt(
                "delivery",
                "a test's delivery vanished",
            ))
        })
    }
}

/// Checks a URL being written: `Some((name, port))` for a name outside the
/// mesh, which the caller may resolve once more.
pub(crate) fn target_check(
    url: &str,
    domain: &acequia_core::OrgDomain,
    prefix: OrgPrefix,
    destinations: WebhookDestinations,
) -> Result<Option<(String, u16)>, &'static str> {
    let checked = target::check(url, domain, prefix, destinations)?;
    Ok(match checked.host {
        target::Reach::Name(name) => {
            Some((name, checked.url.port_or_known_default().unwrap_or(443)))
        }
        target::Reach::MeshName(_) | target::Reach::MeshAddress(_) | target::Reach::Address(_) => {
            None
        }
    })
}

/// Whether a public webhook may connect to `ip`.
pub(crate) fn admitted_public(ip: std::net::IpAddr) -> bool {
    target::admitted(ip, WebhookDestinations::Public)
}

fn lease_token() -> Result<[u8; 16], Error> {
    let mut lease = [0u8; 16];
    getrandom::fill(&mut lease).map_err(Error::Randomness)?;
    Ok(lease)
}

fn owners() -> Audience {
    Audience::Approvers {
        role: Role::Owner,
        except: None,
    }
}

fn paused_notice(webhook: &WebhookRow, pause: WebhookPause) -> Dispatch {
    Dispatch {
        audience: owners(),
        notice: Notice::Admin(AdminEvent::WebhookPaused {
            webhook: webhook.id,
            name: webhook.name.clone(),
            pause,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_schedule_spans_eight_attempts_over_about_27_hours() {
        let delays: Vec<i64> = (1..MAX_ATTEMPTS)
            .map(|made| next_delay(made, None).unwrap())
            .collect();
        assert_eq!(delays, RETRY_DELAYS);
        assert_eq!(next_delay(MAX_ATTEMPTS, None), None);
        let total: i64 = RETRY_DELAYS.iter().sum();
        assert!((26 * 3_600..28 * 3_600).contains(&total), "{total}");
        // Retry-After waits longer, but never past the next slot.
        assert_eq!(next_delay(1, Some(60)), Some(60));
        assert_eq!(next_delay(1, Some(10_000)), Some(300));
        assert_eq!(next_delay(2, Some(1)), Some(300));
    }
}
