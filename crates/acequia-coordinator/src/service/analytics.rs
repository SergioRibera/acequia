//! The coordinator's side of organization analytics: the policy pushed to
//! nodes, the reports they send, and the store's upkeep
//! ([`crate::analytics`]).

use std::collections::HashMap;
use std::sync::Arc;

use acequia_core::DeviceId;
use acequia_core::control::analytics::{AnalyticsPolicy, AnalyticsReport, HourStamp};
use tokio::sync::{oneshot, watch};

use super::Coordinator;
use crate::analytics::{
    AnalyticsAckOutcome, AnalyticsStore, FlushReport, Ingest, OwnerBuckets, Pending,
    SettingsHistory, owner_bytes, policy_of, retention_days, source_id, source_label,
};
use crate::error::Error;
use crate::model::Clock;

/// What a replica holds for analytics: the store, the queue of reports
/// waiting for the flush, and the policy pushed to nodes.
#[derive(Debug)]
pub(crate) struct State {
    pub(crate) store: AnalyticsStore,
    pub(crate) ingest: Ingest,
    pub(crate) buckets: OwnerBuckets,
    pub(crate) policy: watch::Sender<Option<Arc<AnalyticsPolicy>>>,
}

impl<C: Clock> Coordinator<C> {
    /// Stores node reports in `store` (migrated by the caller); without it
    /// the coordinator pushes no analytics policy and nodes collect
    /// nothing.
    #[must_use]
    pub fn with_analytics(mut self, store: AnalyticsStore) -> Self {
        self.analytics = Some(Arc::new(State {
            store,
            ingest: Ingest::default(),
            buckets: OwnerBuckets::new(&self.key),
            policy: watch::channel(None).0,
        }));
        self
    }

    /// The analytics store, when this replica has one.
    #[must_use]
    pub fn analytics_store(&self) -> Option<&AnalyticsStore> {
        self.analytics.as_ref().map(|state| &state.store)
    }

    pub(crate) fn analytics_state(&self) -> Option<&Arc<State>> {
        self.analytics.as_ref()
    }

    /// The policy pushed to nodes, as it changes; `None` without an
    /// analytics store.
    #[must_use]
    pub fn analytics_policies(&self) -> Option<watch::Receiver<Option<Arc<AnalyticsPolicy>>>> {
        self.analytics
            .as_ref()
            .map(|state| state.policy.subscribe())
    }

    /// Reads the settings in force and publishes the policy they make, for
    /// the sessions to push when it changed.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn refresh_analytics_policy(&self) -> Result<(), Error> {
        let Some(state) = &self.analytics else {
            return Ok(());
        };
        let mut tx = self.store.read().await?;
        let settings = tx.analytics_settings(self.org).await?;
        tx.commit().await?;
        let policy = policy_of(settings.as_ref());
        state.policy.send_if_modified(|held| {
            let changed = held.as_deref() != Some(&policy);
            if changed {
                *held = Some(Arc::new(policy));
            }
            changed
        });
        Ok(())
    }

    pub(crate) async fn analytics_history(&self) -> Result<SettingsHistory, Error> {
        let mut tx = self.store.read().await?;
        let rows = tx.analytics_settings_history(self.org).await?;
        tx.commit().await?;
        Ok(SettingsHistory::from(rows))
    }

    /// Queues `report` of `device` for the next flush; the receiver
    /// answers once it is stored. Refuses reports that break the
    /// protocol's bounds and devices that are not admitted.
    ///
    /// # Errors
    ///
    /// [`Error::AnalyticsOff`] without an analytics store,
    /// [`Error::InvalidAnalytics`], [`Error::UnknownDevice`],
    /// [`Error::Store`].
    pub async fn submit_analytics(
        &self,
        device: DeviceId,
        report: AnalyticsReport,
    ) -> Result<oneshot::Receiver<AnalyticsAckOutcome>, Error> {
        let Some(state) = &self.analytics else {
            return Err(Error::AnalyticsOff);
        };
        report
            .validate()
            .map_err(|error| Error::InvalidAnalytics(error.to_string()))?;
        let (owner, groups) = self
            .on_snapshot(|snapshot| {
                let directory = &snapshot.directory;
                let groups: Vec<[u8; 16]> = directory
                    .groups_of(device)
                    .into_iter()
                    .map(|group| *group.local().as_bytes())
                    .collect();
                (directory.owner(device), groups)
            })
            .await?;
        let mut tx = self.store.read().await?;
        let found = tx.device(device).await?;
        tx.commit().await?;
        let Some(found) = found.filter(|found| found.revoked_at.is_none() && !found.pending) else {
            return Err(Error::DeviceRevoked(device));
        };
        let (reply, answer) = oneshot::channel();
        state.ingest.push(Pending {
            device,
            bucket: state
                .buckets
                .bucket(&owner_bytes(owner.or(Some(found.owner)), device)),
            groups,
            registered: HourStamp::of_secs(found.created_at.0),
            report,
            reply,
        });
        Ok(answer)
    }

    /// Makes the settings in force apply from `from` (Unix seconds), as if
    /// they were applied then: tests that cannot wait for the next hour.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    #[cfg(feature = "testing")]
    pub async fn analytics_settings_from(&self, from: i64) -> Result<(), Error> {
        let mut tx = self.store.write().await?;
        tx.backdate_analytics_settings(self.org, from).await?;
        tx.commit().await?;
        self.refresh_analytics_policy().await
    }

    /// Reports waiting for the flush on this replica.
    #[must_use]
    pub fn analytics_queued(&self) -> usize {
        self.analytics
            .as_ref()
            .map_or(0, |state| state.ingest.len())
    }

    /// Writes the queued reports in one transaction and answers them.
    ///
    /// # Errors
    ///
    /// [`Error::Store`]; the queued reports are then answered with
    /// nothing, and their nodes send again.
    pub async fn flush_analytics(&self) -> Result<FlushReport, Error> {
        let Some(state) = &self.analytics else {
            return Ok(FlushReport::default());
        };
        let pending = state.ingest.take();
        if pending.is_empty() {
            return Ok(FlushReport::default());
        }
        let started = std::time::Instant::now();
        let settings = self.analytics_history().await?;
        let mut pins = self.pin_sources(state).await?;
        let unknown = pending.iter().any(|item| {
            item.report.hours.iter().any(|hour| {
                hour.dns()
                    .is_some_and(|dns| dns.lists.iter().any(|list| !pins.contains_key(&list.pin)))
            })
        });
        if unknown {
            self.sync_analytics_pins().await?;
            pins = self.pin_sources(state).await?;
        }
        let now = HourStamp::of_secs(self.now().0);
        let flushed = state
            .store
            .flush(self.org, pending, &settings, &pins, now)
            .await?;
        let labels: HashMap<String, String> = state
            .store
            .pins(self.org)
            .await?
            .into_iter()
            .map(|pin| (pin.source, pin.label))
            .collect();
        self.metrics
            .analytics_flushed(&flushed, &labels, started.elapsed());
        Ok(flushed.report)
    }

    async fn pin_sources(&self, state: &State) -> Result<HashMap<[u8; 32], String>, Error> {
        Ok(state
            .store
            .pins(self.org)
            .await?
            .into_iter()
            .map(|pin| (pin.hash, pin.source))
            .collect())
    }

    /// Records the lists pinned now in the analytics pin history (DNS-5).
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn sync_analytics_pins(&self) -> Result<(), Error> {
        let Some(state) = &self.analytics else {
            return Ok(());
        };
        let mut tx = self.store.read().await?;
        let assignments = tx.group_blocklists(self.org).await?;
        tx.commit().await?;
        let current = assignments
            .into_iter()
            .filter_map(|assignment| {
                let pin = assignment.pin?;
                Some((
                    (
                        *assignment.group.local().as_bytes(),
                        source_id(&assignment.url, assignment.format),
                    ),
                    (
                        source_label(&assignment.url, assignment.format),
                        pin.blake3,
                        pin.pinned_at.0,
                    ),
                ))
            })
            .collect();
        state
            .store
            .sync_pins(self.org, &current, self.now().0)
            .await?;
        Ok(())
    }

    /// The daily upkeep: pins recorded, closed days rolled up, expired data
    /// deleted or dropped. Safe on several replicas at once.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn maintain_analytics(&self) -> Result<crate::analytics::MaintenanceReport, Error> {
        let Some(state) = &self.analytics else {
            return Ok(crate::analytics::MaintenanceReport::default());
        };
        self.sync_analytics_pins().await?;
        let today = HourStamp::of_secs(self.now().0).day();
        let rolled_up = state.store.roll_up(self.org, today).await?;
        let settings = self.analytics_history().await?;
        let spec = settings
            .current()
            .map(|row| row.spec.clone())
            .unwrap_or_default();
        let mut report = state
            .store
            .expire(
                self.org,
                today,
                retention_days(&spec, false),
                retention_days(&spec, true),
            )
            .await?;
        report.rolled_up = rolled_up;
        Ok(report)
    }
}
