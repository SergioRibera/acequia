//! Self-reported device posture, schedule boundaries and the sweeps the
//! server runs: what moves netmaps without an admin.
//!
//! A report is stored on every arrival, but the revision moves only when
//! the device's compliance class (the checks it satisfies) changes: netmaps
//! read the stored class, never the clock, so every replica computes the
//! same netmap for a revision. Reports older than the organization's limit
//! are turned into the empty class by [`Coordinator::sweep_postures`],
//! through the same revision bump.

use std::collections::BTreeSet;

use acequia_core::control::admin::{AccessEvent, AdminReply, Notice};
use acequia_core::{
    CheckKind, DeviceId, MAX_POSTURE_VALUES, PostureCheck, PostureReport, PostureRequired, RuleId,
};
use acequia_policy::rules::{Effect, RuleEntry, RuleSet};

use super::super::convert;
use super::super::netmap::{Snapshot, instant};
use super::views::covered;
use super::{Audience, Dispatch};
use crate::Coordinator;
use crate::error::Error;
use crate::model::{Clock, Timestamp};
use crate::store::PostureRow;

/// Seconds between the reports a node is asked for.
pub const POSTURE_INTERVAL_SECS: u32 = 3_600;

/// The checks enabled allows require, per device, computed once for the
/// whole organization (analytics snapshots).
pub(super) fn required_by_device(
    snapshot: &Snapshot,
    org: acequia_core::OrgId,
) -> std::collections::HashMap<DeviceId, BTreeSet<PostureCheck>> {
    let mut required: std::collections::HashMap<DeviceId, BTreeSet<PostureCheck>> =
        std::collections::HashMap::new();
    for entry in RuleSet::recognise(snapshot.compiler.policy(), org).entries() {
        if let RuleEntry::Visual(rule) = entry
            && rule.enabled
            && rule.effect == Effect::Allow
            && !rule.requires.is_empty()
        {
            let checks: Vec<PostureCheck> = rule
                .requires
                .iter()
                .copied()
                .map(convert::wire_check)
                .collect();
            for device in covered(snapshot, org, &rule.who) {
                required
                    .entry(device)
                    .or_default()
                    .extend(checks.iter().copied());
            }
        }
    }
    required
}

/// Whether a device satisfying `satisfied` meets `check`.
pub(super) fn meets(satisfied: &[PostureCheck], check: PostureCheck) -> bool {
    convert::compliance(satisfied).satisfies(convert::check(check))
}

/// The checks enabled allows require of `device`, per rule. Hand-written
/// rules are not read: their scopes are Cedar.
fn requirements(snapshot: &Snapshot, device: DeviceId) -> Vec<(RuleId, Vec<PostureCheck>)> {
    let org = device.org();
    RuleSet::recognise(snapshot.compiler.policy(), org)
        .entries()
        .iter()
        .filter_map(|entry| match entry {
            RuleEntry::Visual(rule)
                if rule.enabled
                    && rule.effect == Effect::Allow
                    && !rule.requires.is_empty()
                    && covered(snapshot, org, &rule.who).contains(&device) =>
            {
                Some((
                    convert::wire_rule_id(rule.id),
                    rule.requires
                        .iter()
                        .copied()
                        .map(convert::wire_check)
                        .collect(),
                ))
            }
            RuleEntry::Visual(_) | RuleEntry::Advanced(_) => None,
        })
        .collect()
}

/// The required checks a device with `satisfied` fails, and a rule that
/// requires the first of them.
fn failing(
    required: &[(RuleId, Vec<PostureCheck>)],
    satisfied: &[PostureCheck],
) -> (BTreeSet<PostureCheck>, Option<RuleId>) {
    let compliance = convert::compliance(satisfied);
    let mut failing = BTreeSet::new();
    let mut rule = None;
    for (id, checks) in required {
        for &check in checks {
            if !compliance.satisfies(convert::check(check)) {
                failing.insert(check);
                rule.get_or_insert(*id);
            }
        }
    }
    (failing, rule)
}

impl<C: Clock> Coordinator<C> {
    /// The checks `device` must report and how often.
    ///
    /// # Errors
    ///
    /// [`Error::Store`], [`Error::Compile`].
    pub async fn posture_required(&self, device: DeviceId) -> Result<PostureRequired, Error> {
        self.on_snapshot(|snapshot| {
            let kinds: BTreeSet<CheckKind> = requirements(snapshot, device)
                .into_iter()
                .flat_map(|(_, checks)| checks)
                .map(PostureCheck::kind)
                .collect();
            let interval_secs = if kinds.is_empty() {
                0
            } else {
                POSTURE_INTERVAL_SECS
            };
            PostureRequired {
                checks: kinds.into_iter().collect(),
                interval_secs,
            }
        })
        .await
    }

    /// Stores `device`'s report. Moves the revision when its compliance
    /// class changed, and then says what its user should hear.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidPosture`] for a report with too many or repeated
    /// values, [`Error::UnknownDevice`], [`Error::DeviceRevoked`],
    /// [`Error::Store`].
    pub async fn report_posture(
        &self,
        device: DeviceId,
        report: &PostureReport,
    ) -> Result<Vec<Dispatch>, Error> {
        if report.values.len() > MAX_POSTURE_VALUES {
            return Err(Error::InvalidPosture("too many values"));
        }
        let kinds: BTreeSet<CheckKind> = report.values.iter().map(|value| value.kind()).collect();
        if kinds.len() != report.values.len() {
            return Err(Error::InvalidPosture("a check reported twice"));
        }
        let now = self.now();
        let (class, checks) = convert::class_of(&report.values);
        let mut tx = self.store.read().await?;
        self.load_live_device(&mut tx, device).await?;
        let previous = tx.posture(device).await?;
        tx.commit().await?;
        let before = previous
            .as_ref()
            .map(|row| convert::parse_class(&row.class))
            .unwrap_or_default();
        let changed = previous
            .as_ref()
            .map_or(!class.is_empty(), |row| row.class != class);
        let row = PostureRow {
            device,
            values: report.values.clone(),
            // A node clock ahead of the coordinator's does not make a
            // report fresher.
            collected_at: Timestamp(report.collected_at.min(now.0)),
            received_at: now,
            class,
        };
        let mut tx = if changed {
            self.directory_write().await?
        } else {
            self.store.write().await?
        };
        tx.upsert_posture(&row, changed).await?;
        tx.commit().await?;
        if !changed {
            return Ok(Vec::new());
        }
        tracing::debug!(%device, "posture class changed");
        self.posture_notices(device, &before, &checks).await
    }

    /// The checks the enabled rules covering `device` require of it.
    pub(super) async fn own_requirements(&self, device: DeviceId) -> Result<AdminReply, Error> {
        let required = self
            .on_snapshot(|snapshot| requirements(snapshot, device))
            .await?;
        let checks: BTreeSet<PostureCheck> = required
            .into_iter()
            .flat_map(|(_, checks)| checks)
            .collect();
        Ok(AdminReply::MyRequirements(checks.into_iter().collect()))
    }

    /// What the user of `device` hears when its class moves from `before`
    /// to `after`: the checks it now fails, or that it meets them again.
    async fn posture_notices(
        &self,
        device: DeviceId,
        before: &[PostureCheck],
        after: &[PostureCheck],
    ) -> Result<Vec<Dispatch>, Error> {
        let required = self
            .on_snapshot(|snapshot| requirements(snapshot, device))
            .await?;
        let (was, _) = failing(&required, before);
        let (now, rule) = failing(&required, after);
        let notice = if !now.is_empty() && now != was {
            Some(AccessEvent::PostureFailing {
                checks: now.into_iter().collect(),
                rule,
            })
        } else if now.is_empty() && !was.is_empty() {
            Some(AccessEvent::PostureOk)
        } else {
            None
        };
        if let Some(event) = &notice {
            let transition = if matches!(event, AccessEvent::PostureOk) {
                "ok"
            } else {
                "failing"
            };
            self.count_device_fact(
                acequia_core::control::admin::Dataset::PostureTransitions,
                device,
                (transition, ""),
                &[1],
            );
            let (kind, checks) = match event {
                AccessEvent::PostureFailing { checks, .. } => (
                    acequia_core::control::admin::EventType::PostureFailing,
                    Some(checks.iter().map(ToString::to_string).collect()),
                ),
                _ => (acequia_core::control::admin::EventType::PostureOk, None),
            };
            let mut tx = self.store.read().await?;
            let found = tx.device(device).await?;
            let mut data = match &found {
                Some(found) => self.device_event(&mut tx, found).await?,
                None => crate::service::webhooks::EventData::default(),
            };
            tx.commit().await?;
            data.checks = checks;
            self.emit_runtime(&format!("posture:{}", device.local()), kind, data)
                .await?;
        }
        Ok(notice
            .into_iter()
            .map(|event| Dispatch {
                audience: Audience::Device(device),
                notice: Notice::Access(event),
            })
            .collect())
    }

    /// Turns reports older than the organization's limit into the empty
    /// class (one revision for all of them) and tells their devices.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn sweep_postures(&self) -> Result<Vec<Dispatch>, Error> {
        let now = self.now();
        let mut tx = self.store.read().await?;
        let settings = tx.settings(self.org).await?;
        let limit = Timestamp(now.0.saturating_sub(settings.posture_stale_secs));
        let stale = tx.stale_postures(self.org, limit).await?;
        let mut before = Vec::with_capacity(stale.len());
        for &device in &stale {
            let class = tx
                .posture(device)
                .await?
                .map(|row| row.class)
                .unwrap_or_default();
            before.push((device, convert::parse_class(&class)));
        }
        tx.commit().await?;
        if stale.is_empty() {
            return Ok(Vec::new());
        }
        let mut tx = self.directory_write().await?;
        for &device in &stale {
            tx.clear_posture_class(device).await?;
        }
        tx.commit().await?;
        tracing::info!(
            devices = stale.len(),
            "stale posture reports now fail every check"
        );
        let mut notices = Vec::new();
        for (device, before) in before {
            notices.extend(self.posture_notices(device, &before, &[]).await?);
        }
        Ok(notices)
    }

    /// Moves the schedule epoch when the next boundary of an enabled
    /// schedule has passed. Every replica calls it; the conditional update
    /// lets exactly one of them bump the revision for a boundary. The new
    /// revision when this replica did.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn advance_schedule(&self) -> Result<Option<u64>, Error> {
        let now = self.now();
        let next = self
            .on_snapshot(|snapshot| {
                snapshot
                    .compiler
                    .next_boundary(instant(snapshot.epoch))
                    .map(acequia_policy::Timestamp::as_unix_seconds)
            })
            .await?;
        let Some(boundary) = next.filter(|&boundary| boundary <= now.0) else {
            return Ok(None);
        };
        let mut tx = self.store.write().await?;
        let won = tx.advance_schedule(self.org, boundary, now.0).await?;
        tx.commit().await?;
        if let Some(revision) = won {
            tracing::info!(revision, boundary, "schedule boundary reached");
        }
        Ok(won)
    }
}
