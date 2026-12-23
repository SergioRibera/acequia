//! Analytics alerts (docs/analytics.md §7.4): each sums one metric of a
//! tier A dataset over its window, within the organization or one group,
//! with the `k` rule of queries (a cell under `k` people is no value), and
//! fires a webhook event `analytics.alert` when it crosses its threshold,
//! at most once per cooldown. Every replica evaluates every few minutes
//! after a flush; the firing is a conditional write on the alert's row, so
//! one replica sends it.

use std::sync::{Arc, Mutex, PoisonError};

use acequia_core::control::admin::{AlertView, Comparison, EventType, Granularity, HOURLY_DAYS};
use acequia_core::control::analytics::HourStamp;

use super::State;
use crate::analytics::query::Plan;
use crate::error::Error;
use crate::model::Clock;
use crate::service::Coordinator;
use crate::service::webhooks::{Alert, EventData, Named};

/// Seconds between two evaluations on one replica.
const EVERY_SECS: i64 = 300;

/// When this replica last evaluated its alerts.
#[derive(Debug, Default)]
pub(crate) struct Evaluated {
    at: Mutex<Option<i64>>,
}

impl Evaluated {
    /// Whether an evaluation is due at `now` (and takes it).
    fn due(&self, now: i64, force: bool) -> bool {
        let mut at = self.at.lock().unwrap_or_else(PoisonError::into_inner);
        if !force && at.is_some_and(|last| now - last < EVERY_SECS) {
            return false;
        }
        *at = Some(now);
        true
    }
}

impl<C: Clock> Coordinator<C> {
    /// Evaluates the alerts when due (`force`: now), firing those that
    /// cross their threshold outside their cooldown. Returns how many
    /// fired.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn evaluate_analytics_alerts(&self, force: bool) -> Result<u32, Error> {
        let Some(state) = &self.analytics else {
            return Ok(0);
        };
        let now = self.now().0;
        if !state.alerts.due(now, force) {
            return Ok(0);
        }
        let mut tx = self.store.read().await?;
        let alerts = tx.analytics_alerts(self.org).await?;
        tx.commit().await?;
        if alerts.iter().all(|alert| !alert.spec.enabled) {
            return Ok(0);
        }
        let settings = self.analytics_history().await?;
        let k = settings
            .current()
            .map_or(acequia_core::control::admin::K_DEFAULT, |row| row.spec.k);
        let mut fired = 0;
        for alert in alerts.iter().filter(|alert| alert.spec.enabled) {
            let value = self.alert_value(state, alert, k, now).await?;
            let breached = value.is_some_and(|value| alert.spec.fires(value));
            let cooldown = i64::from(alert.spec.cooldown_hours) * 3_600;
            let mut tx = self.store.write().await?;
            let now_fired = tx
                .alert_evaluated(alert.id, value, now, breached.then_some(cooldown))
                .await?;
            if now_fired && let Some(value) = value {
                let group = match alert.spec.group {
                    Some(group) => {
                        let name = self
                            .on_snapshot(|snapshot| snapshot.group_names().get(&group).cloned())
                            .await?;
                        Some(match name {
                            Some(name) => Named::new(group, name),
                            None => Named::bare(group),
                        })
                    }
                    None => None,
                };
                let data = EventData {
                    alert: Some(Alert {
                        id: crate::service::webhooks::id(alert.id),
                        name: Some(alert.spec.name.clone()),
                        dataset: alert.spec.dataset.as_str().to_owned(),
                        metric: alert.spec.metric.clone(),
                        comparison: match alert.spec.comparison {
                            Comparison::Above => "above".to_owned(),
                            Comparison::Below => "below".to_owned(),
                        },
                        value,
                        threshold: alert.spec.threshold,
                        window_hours: alert.spec.window_hours,
                        group,
                    }),
                    ..EventData::default()
                };
                self.emit(&mut tx, EventType::AnalyticsAlert, data).await?;
                fired += 1;
            }
            tx.commit().await?;
        }
        Ok(fired)
    }

    /// The value `alert` watches now: the metric summed over its window
    /// (or the first metric's share of both, in percent), `None` when the
    /// cell is under `k` people.
    async fn alert_value(
        &self,
        state: &State,
        alert: &AlertView,
        k: u8,
        now: i64,
    ) -> Result<Option<i64>, Error> {
        let window = i64::from(alert.spec.window_hours) * 3_600;
        let hourly = i64::from(alert.spec.window_hours) <= i64::from(HOURLY_DAYS) * 24;
        let plan = Plan {
            dataset: alert.spec.dataset,
            granularity: if hourly {
                Granularity::Hour
            } else {
                Granularity::Day
            },
            group_by: Vec::new(),
            group: alert.spec.group.map(|group| *group.local().as_bytes()),
            from: now - window,
            to: now,
            today: HourStamp::of_secs(now).day(),
            threshold: k,
            org_threshold: k,
            people: Arc::new(self.group_people().await?),
        };
        let (part, whole) = alert.spec.metrics();
        let Some(part_value) = state.store.metric_total(self.org, &plan, part).await? else {
            return Ok(None);
        };
        let Some(whole) = whole else {
            return Ok(Some(part_value));
        };
        let Some(whole_value) = state.store.metric_total(self.org, &plan, whole).await? else {
            return Ok(None);
        };
        let total = part_value.saturating_add(whole_value);
        Ok(Some(if total == 0 {
            0
        } else {
            part_value.saturating_mul(100) / total
        }))
    }
}
