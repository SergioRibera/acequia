//! The coordinator's side of organization analytics: the policy pushed to
//! nodes, the reports they send, and the store's upkeep
//! ([`crate::analytics`]).

mod alerts;
mod collect;
mod control;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use acequia_core::control::analytics::{
    AnalyticsPolicy, AnalyticsReport, DOMAIN_TRAFFIC, DroppedSender, HourStamp, PROTOCOL_ICMP,
    PROTOCOL_TCP, PROTOCOL_UDP, Section, TrafficLevel,
};
use acequia_core::{DeviceId, GroupId};
use acequia_policy::Compiler;
use acequia_policy::rules::RuleKey;
use tokio::sync::{oneshot, watch};

pub use collect::{Presence, SessionEnd};

/// What a replica's relay forwarded since the last sample.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RelayUsage {
    /// Frames forwarded.
    pub frames: u64,
    /// Inner bytes forwarded.
    pub bytes: u64,
    /// Clients allowed now.
    pub clients: u64,
    /// Client pairs introduced for hole punching.
    pub introductions: u64,
    /// Frames refused by the relay's budgets.
    pub refused: u64,
    /// Per device: bytes sent and received, frames sent and received.
    pub devices: Vec<(DeviceId, [u64; 4])>,
}

use super::Coordinator;
use crate::analytics::metric::Denial;
use crate::analytics::query::hex;
use crate::analytics::query::overlap::People;
use crate::analytics::{
    AnalyticsAckOutcome, AnalyticsStore, FlushContext, FlushReport, Ingest, OwnerBuckets, Pending,
    SettingsHistory, owner_bytes, policy_of, retention_days, source_id, source_label,
};
use crate::error::Error;
use crate::model::Clock;

/// Why a sender's first packets were dropped, as the policy explains the
/// pair now, and the rule that decided it (its local id, hex; empty when
/// none did): `blocked` by a block rule, `not_now` (an allow outside its
/// schedule or posture), `other_port` (an allow for other ports),
/// `no_rule`, `allowed` (the policy allows it: the receiver's view was
/// behind), `unknown` (a device no longer in the directory).
pub(crate) fn attribute(
    compiler: &Compiler,
    sender: DeviceId,
    receiver: DeviceId,
    protocol: u8,
    port: u16,
) -> (&'static str, String) {
    use acequia_core::Transport;
    use acequia_policy::Verdict;
    let transport = match protocol {
        PROTOCOL_TCP => Some(Transport::Tcp(port)),
        PROTOCOL_UDP => Some(Transport::Udp(port)),
        PROTOCOL_ICMP => Some(Transport::Icmp),
        _ => None,
    };
    let Ok(explanation) = compiler.explain(sender, receiver, transport, None) else {
        return ("unknown", String::new());
    };
    let rule = |findings: &[acequia_policy::Finding]| {
        findings
            .first()
            .map_or_else(String::new, |finding| match &finding.rule {
                RuleKey::Rule(id) => hex(id.local().as_bytes()),
                RuleKey::Policy(_) => "policy".to_owned(),
            })
    };
    match explanation.verdict {
        Verdict::BlockedByRule => ("blocked", rule(&explanation.deciding)),
        Verdict::NotNow => ("not_now", rule(&explanation.unmet)),
        Verdict::Allowed => ("allowed", rule(&explanation.deciding)),
        Verdict::NoRule if !explanation.other_ports.is_empty() => {
            ("other_port", rule(&explanation.other_ports))
        }
        Verdict::NoRule => ("no_rule", String::new()),
    }
}

/// What a replica holds for analytics: the store, the queue of reports
/// waiting for the flush, and the policy pushed to nodes.
#[derive(Debug)]
pub(crate) struct State {
    pub(crate) store: AnalyticsStore,
    pub(crate) ingest: Ingest,
    pub(crate) buckets: OwnerBuckets,
    pub(crate) policy: watch::Sender<Option<Arc<AnalyticsPolicy>>>,
    pub(crate) events: collect::Events,
    pub(crate) alerts: alerts::Evaluated,
    control: std::sync::Mutex<control::ControlSample>,
    /// When scheduled rules' windows were last looked at.
    windows_checked: std::sync::Mutex<Option<i64>>,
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
            events: collect::Events::default(),
            alerts: alerts::Evaluated::default(),
            control: std::sync::Mutex::default(),
            windows_checked: std::sync::Mutex::default(),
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
        mut report: AnalyticsReport,
    ) -> Result<oneshot::Receiver<AnalyticsAckOutcome>, Error> {
        let Some(state) = &self.analytics else {
            return Err(Error::AnalyticsOff);
        };
        report
            .validate()
            .map_err(|error| Error::InvalidAnalytics(error.to_string()))?;
        // The dropped senders are explained here, in memory, and taken out
        // of the report: only the reason, the rule and the sender's owner
        // bucket go on to the flush.
        let dropped: Vec<(HourStamp, Vec<DroppedSender>)> = report
            .hours
            .iter_mut()
            .filter_map(|hour| {
                hour.sections
                    .iter_mut()
                    .find_map(|section| match section {
                        Section::Policy(policy) => Some(std::mem::take(&mut policy.dropped)),
                        _ => None,
                    })
                    .map(|senders| (hour.hour, senders))
            })
            .collect();
        let buckets = state.buckets.clone();
        let (owner, groups, denials) = self
            .on_snapshot(|snapshot| {
                let directory = &snapshot.directory;
                let groups: Vec<[u8; 16]> = directory
                    .groups_of(device)
                    .into_iter()
                    .map(|group| *group.local().as_bytes())
                    .collect();
                let mut denials: BTreeMap<HourStamp, Vec<Denial>> = BTreeMap::new();
                for (hour, senders) in &dropped {
                    for sender in senders {
                        if sender.device.org() != device.org() {
                            continue;
                        }
                        let (reason, rule) = attribute(
                            &snapshot.compiler,
                            sender.device,
                            device,
                            sender.protocol,
                            sender.port,
                        );
                        let bucket = buckets
                            .bucket(&owner_bytes(directory.owner(sender.device), sender.device));
                        denials.entry(*hour).or_default().push(Denial {
                            reason,
                            rule,
                            packets: sender.packets,
                            sender: bucket,
                        });
                    }
                }
                (directory.owner(device), groups, denials)
            })
            .await?;
        drop(dropped);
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
            denials,
        });
        Ok(answer)
    }

    /// A session of `device` was identified: counts it from now (presence,
    /// and the device's first session of the day). `None` without an
    /// analytics store.
    pub async fn presence_start(&self, device: DeviceId) -> Option<Presence> {
        let state = self.analytics.as_ref()?;
        let snapshot = self
            .on_snapshot(|snapshot| {
                let directory = &snapshot.directory;
                let groups: Vec<[u8; 16]> = directory
                    .groups_of(device)
                    .into_iter()
                    .map(|group| *group.local().as_bytes())
                    .collect();
                (directory.owner(device), groups)
            })
            .await;
        let (owner, groups) = match snapshot {
            Ok(found) => found,
            Err(error) => {
                tracing::debug!(%error, "presence not counted");
                return None;
            }
        };
        let now = self.now().0;
        let created = match self.store.read().await {
            Ok(mut tx) => {
                let found = tx.device(device).await.ok().flatten();
                let _ = tx.commit().await;
                found.map(|found| found.created_at.0)
            }
            Err(_) => None,
        };
        let new =
            created.is_some_and(|at| HourStamp::of_secs(at).day() == HourStamp::of_secs(now).day());
        Some(state.events.start(
            *device.local().as_bytes(),
            groups,
            state.buckets.bucket(&owner_bytes(owner, device)),
            new,
            now,
        ))
    }

    /// The session counted by `presence` ended.
    pub fn presence_end(&self, presence: &Presence, why: SessionEnd) {
        if let Some(state) = &self.analytics {
            state.events.end(presence, why, self.now().0);
        }
    }

    /// A connect or lookup of the session counted by `presence` was
    /// answered `outcome` (`connect_delivered`, `lookup_found`, …).
    pub fn count_outcome(&self, presence: &Presence, outcome: &'static str) {
        if let Some(state) = &self.analytics {
            state.events.outcome(presence, outcome, self.now().0);
        }
    }

    /// Adds `values` to `dataset`'s organization cell with `keys`, in the
    /// hour now: what the coordinator counts as it happens.
    pub(crate) fn count_fact(
        &self,
        dataset: acequia_core::control::admin::Dataset,
        keys: (&str, &str),
        values: &[i64],
    ) {
        if let Some(state) = &self.analytics {
            state.events.count(
                dataset,
                keys,
                crate::analytics::metric::Values::of(values),
                self.now().0,
            );
        }
    }

    /// Adds `values` to `device`'s row of a per-device `dataset` for the
    /// day now (kept only while the organization keeps per-device data).
    pub(crate) fn count_device_fact(
        &self,
        dataset: acequia_core::control::admin::Dataset,
        device: DeviceId,
        keys: (&str, &str),
        values: &[i64],
    ) {
        if let Some(state) = &self.analytics {
            state.events.count_device(
                dataset,
                *device.local().as_bytes(),
                keys,
                crate::analytics::metric::Values::of(values),
                self.now().0,
            );
        }
    }

    /// An approved exit node's session started (`up`) or ended on this
    /// replica (EXI-1).
    pub async fn record_exit_presence(&self, device: DeviceId, up: bool) {
        let Some(state) = &self.analytics else {
            return;
        };
        let exit = self
            .on_snapshot(|snapshot| snapshot.directory.is_exit_node(device))
            .await
            .unwrap_or(false);
        if !exit {
            return;
        }
        if let Err(error) = state
            .store
            .exit_presence(self.org, *device.local().as_bytes(), up, self.now().0)
            .await
        {
            tracing::warn!(%error, "exit-node availability not recorded");
        }
    }

    /// What this replica's relay forwarded since the last sample (RLY-1),
    /// and per device (RLY-2).
    pub fn record_relay(&self, replica: [u8; 16], usage: &RelayUsage) {
        let Some(state) = &self.analytics else {
            return;
        };
        let now = self.now().0;
        let saturate = |value: u64| i64::try_from(value).unwrap_or(i64::MAX);
        state.events.count(
            acequia_core::control::admin::Dataset::RelayUsage,
            (&hex(&replica), ""),
            crate::analytics::metric::Values {
                peak: saturate(usage.clients),
                ..crate::analytics::metric::Values::of(&[
                    saturate(usage.frames),
                    saturate(usage.bytes),
                    saturate(usage.introductions),
                    saturate(usage.refused),
                ])
            },
            now,
        );
        for (device, traffic) in &usage.devices {
            state.events.count_device(
                acequia_core::control::admin::Dataset::RelayDevice,
                *device.local().as_bytes(),
                ("", ""),
                crate::analytics::metric::Values::of(&traffic.map(saturate)),
                now,
            );
        }
    }

    /// An explanation was asked for.
    pub(crate) fn count_explained(&self, verdict: &'static str, view: &'static str) {
        if let Some(state) = &self.analytics {
            state.events.explained(verdict, view, self.now().0);
        }
    }

    /// The access rule behind each inbound rule `node` holds: its netmap's
    /// group rules and the rules of the devices that connected in
    /// (`inbound`), as the policy grants them now. Policies without a rule
    /// id name none and are left out.
    ///
    /// # Errors
    ///
    /// [`Error::Store`], [`Error::Compile`].
    pub async fn rule_tags(
        &self,
        node: DeviceId,
        inbound: &[DeviceId],
    ) -> Result<acequia_core::control::analytics::RuleTags, Error> {
        use acequia_core::control::analytics::{RULE_TAGS_MAX, RuleTag};
        self.on_snapshot(|snapshot| {
            let compiler = &snapshot.compiler;
            let mut tags: Vec<RuleTag> = Vec::new();
            let mut push = |rule: Option<acequia_policy::rules::RuleId>,
                            inbound: acequia_core::InboundRule| {
                if let Some(rule) = rule {
                    let tag = RuleTag {
                        rule: super::convert::wire_rule_id(rule),
                        inbound,
                    };
                    if tags.len() < RULE_TAGS_MAX && !tags.contains(&tag) {
                        tags.push(tag);
                    }
                }
            };
            if let Ok(group) = compiler.group_rule_tags(node) {
                for (rule, inbound) in group {
                    push(rule, inbound);
                }
            }
            for &peer in inbound {
                if let Ok(Some(rules)) = compiler.allows_tagged(peer, node) {
                    for (rule, inbound) in rules {
                        push(rule, inbound);
                    }
                }
            }
            acequia_core::control::analytics::RuleTags { tags }
        })
        .await
    }

    /// Writes this replica's row of the day (CON-6) from its metrics.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn record_control_health(&self, replica: [u8; 16]) -> Result<(), Error> {
        let Some(state) = &self.analytics else {
            return Ok(());
        };
        let day = HourStamp::of_secs(self.now().0).day();
        let (bounds, held) = self.store.stats().held();
        let row = state
            .control
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .sample(day, &self.metrics, bounds, &held);
        state
            .store
            .write_control_day(self.org, day, replica, &row)
            .await?;
        Ok(())
    }

    /// Control sessions this replica counts as live for analytics.
    #[must_use]
    pub fn analytics_live_sessions(&self) -> usize {
        self.analytics
            .as_ref()
            .map_or(0, |state| state.events.live_sessions())
    }

    /// The people in each group now, for telling groups a few people
    /// apart. Suspended ones count: what their devices reported before is
    /// still in the figures, and they may be back tomorrow.
    pub(crate) async fn group_people(&self) -> Result<People, Error> {
        let mut tx = self.store.read().await?;
        let suspended = tx.suspended_devices(self.org).await?;
        tx.commit().await?;
        self.on_snapshot(|snapshot| {
            let directory = &snapshot.directory;
            let mut people = People::default();
            let mut add = |device, owner, groups: BTreeSet<GroupId>| {
                people.add(
                    owner_bytes(owner, device),
                    groups.into_iter().map(|group| *group.local().as_bytes()),
                );
            };
            for device in directory.devices() {
                add(device, directory.owner(device), directory.groups_of(device));
            }
            for device in suspended {
                let own = device.groups.into_iter();
                let groups = own.chain(directory.user_groups(device.owner));
                add(
                    device.id,
                    Some(device.owner),
                    directory.with_ancestors(groups),
                );
            }
            people
        })
        .await
    }

    /// The owner buckets of each group's members, for the peers' side of
    /// group pairs.
    async fn group_owner_buckets(
        &self,
        state: &State,
    ) -> Result<HashMap<[u8; 16], Vec<u8>>, Error> {
        let buckets = state.buckets.clone();
        self.on_snapshot(|snapshot| {
            let directory = &snapshot.directory;
            let mut members: HashMap<[u8; 16], std::collections::BTreeSet<u8>> = HashMap::new();
            for device in directory.devices() {
                let bucket = buckets.bucket(&owner_bytes(directory.owner(device), device));
                for group in directory.groups_of(device) {
                    members
                        .entry(*group.local().as_bytes())
                        .or_default()
                        .insert(bucket);
                }
            }
            members
                .into_iter()
                .map(|(group, buckets)| (group, buckets.into_iter().collect()))
                .collect()
        })
        .await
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
        let started = std::time::Instant::now();
        let settings = self.analytics_history().await?;
        let now_secs = self.now().0;
        let coordinator = state.events.take(&settings, now_secs);
        if pending.is_empty() && coordinator.is_empty() {
            return Ok(FlushReport::default());
        }
        let pairs = pending.iter().any(|item| {
            item.report.hours.iter().any(|hour| {
                hour.group_pairs().is_some()
                    && TrafficLevel::from_code(settings.level_for_hour(DOMAIN_TRAFFIC, hour.hour))
                        .group_pairs()
            })
        });
        let context = FlushContext {
            peers: if pairs {
                self.group_owner_buckets(state).await?
            } else {
                HashMap::new()
            },
            coordinator,
        };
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
            .flush(self.org, pending, &settings, &pins, now, context)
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
        let since = state
            .windows_checked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .replace(now_secs);
        if let Err(error) = self.track_schedule_windows(since).await {
            tracing::warn!(%error, "schedule windows not recorded");
        }
        if let Err(error) = self.evaluate_analytics_alerts(false).await {
            tracing::warn!(%error, "analytics alerts not evaluated");
        }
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
        if let Err(error) = self.snapshot_rule_coverage(today).await {
            tracing::warn!(%error, "rule coverage not recorded");
        }
        for day in [today.saturating_sub(1), today] {
            if let Err(error) = self.snapshot_facts(day).await {
                tracing::warn!(%error, day, "coordinator analytics not recorded");
            }
        }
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
        report.orphaned = self.forget_removed_devices(state).await?;
        Ok(report)
    }

    /// Deletes the per-device rows of devices no longer in the directory:
    /// those of a person deleted or erased, also when their last report was
    /// still in a replica's memory at the time.
    async fn forget_removed_devices(&self, state: &State) -> Result<u64, Error> {
        // The store first: a device registered in between is in the
        // directory by the time it is looked for.
        let reported = state.store.devices(self.org).await?;
        let mut tx = self.store.read().await?;
        let registered = tx.device_ids(self.org).await?;
        tx.commit().await?;
        let gone: std::collections::BTreeSet<DeviceId> =
            reported.difference(&registered).copied().collect();
        Ok(state.store.erase_devices(self.org, &gone).await?)
    }
}
