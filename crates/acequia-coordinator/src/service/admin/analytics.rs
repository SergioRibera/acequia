//! Analytics in the admin API: the settings change
//! ([`Change::AnalyticsSettings`]: owners; a rise needs another owner when
//! there are several, a lowering applies at once), and the audited reads
//! (queries and exports) of owners, network admins and auditors.

use std::collections::HashMap;
use std::sync::Arc;

use acequia_core::control::admin::{
    ALERTS_MAX, AdminError, AdminReply, AlertSpec, AnalyticsDomainsSpec, AnalyticsDomainsView,
    AnalyticsMoreDomainsSpec, AnalyticsMoreDomainsView, AnalyticsQuery, AnalyticsResult,
    AnalyticsRow, AnalyticsSettingsSpec, AnalyticsSettingsView, Change, Column, Coverage, Dataset,
    Dimension, ExportDay, Field, Granularity, HOURLY_DAYS, K_RANGE, QUERY_DAYS_MAX,
    RESULT_ROWS_MAX, RETENTION_DAYS, Role, Tier,
};
use acequia_core::control::analytics::{
    DOMAIN_CONNECTIVITY, DOMAIN_EXIT, DOMAIN_INVENTORY, DOMAIN_POLICY, DOMAIN_TRAFFIC, DnsLevel,
    HourStamp, PURPOSE_MAX, TrafficLevel,
};
use acequia_core::{AlertId, GroupId};
use acequia_policy::rules::{RuleEntry, RuleSet, Target};

use super::changes::{Effect, Prepared};
use super::{Caller, Permission, bounded, invalid};
use crate::analytics::query::{Plan, hex};
use crate::analytics::{dns_from, level_from, retention_days};
use crate::model::Clock;
use crate::service::Coordinator;
use crate::store::{AnalyticsSettingsRow, DomainsFrom, MoreFrom, Tx};

fn traffic_name(level: TrafficLevel) -> &'static str {
    match level {
        TrafficLevel::Off => "Off",
        TrafficLevel::Counts => "Counts",
        TrafficLevel::CountsAndGroupPairs => "Counts and group pairs",
    }
}

fn on_off(on: bool) -> &'static str {
    if on { "On" } else { "Off" }
}

/// The history line of a change of the connectivity, traffic and policy
/// levels.
fn domains_summary(before: AnalyticsDomainsSpec, after: AnalyticsDomainsSpec) -> String {
    let mut parts = Vec::new();
    if before.connectivity != after.connectivity {
        parts.push(format!(
            "connectivity: {} → {}",
            on_off(before.connectivity),
            on_off(after.connectivity)
        ));
    }
    if before.traffic != after.traffic {
        parts.push(format!(
            "traffic: {} → {}",
            traffic_name(before.traffic),
            traffic_name(after.traffic)
        ));
    }
    if before.policy != after.policy {
        parts.push(format!(
            "policy: {} → {}",
            on_off(before.policy),
            on_off(after.policy)
        ));
    }
    format!("Analytics: {}.", parts.join(", "))
}

/// The history line of a change of the exit-node and inventory levels.
fn more_summary(before: AnalyticsMoreDomainsSpec, after: AnalyticsMoreDomainsSpec) -> String {
    let mut parts = Vec::new();
    if before.exit != after.exit {
        parts.push(format!(
            "exit nodes: {} → {}",
            on_off(before.exit),
            on_off(after.exit)
        ));
    }
    if before.inventory != after.inventory {
        parts.push(format!(
            "inventory: {} → {}",
            on_off(before.inventory),
            on_off(after.inventory)
        ));
    }
    format!("Analytics: {}.", parts.join(", "))
}

/// The subject of every analytics settings change.
pub(super) const SUBJECT: &str = "analytics";

/// Repeated identical reads by one actor within this many seconds are one
/// audit row.
const READ_COLLAPSE_SECS: i64 = 600;

fn level_name(level: DnsLevel) -> &'static str {
    match level {
        DnsLevel::Off => "Off",
        DnsLevel::Counts => "Counts",
        DnsLevel::CountsAndDomains => "Counts and domains",
    }
}

/// The history line of a change from `before` to `after`.
fn summary(before: &AnalyticsSettingsSpec, after: &AnalyticsSettingsSpec) -> String {
    let mut parts = Vec::new();
    if before.dns != after.dns {
        parts.push(format!(
            "DNS: {} → {}",
            level_name(before.dns),
            level_name(after.dns)
        ));
    }
    if before.per_device != after.per_device {
        parts.push(format!(
            "per device: {}",
            if after.per_device { "on" } else { "off" }
        ));
    }
    if before.retention_days != after.retention_days {
        parts.push(format!("retention: {} days", after.retention_days));
    }
    if before.k != after.k {
        parts.push(format!("k: {}", after.k));
    }
    if before.purpose != after.purpose {
        parts.push("purpose changed".to_owned());
    }
    format!("Analytics: {}.", parts.join(", "))
}

/// Checks owners' settings.
fn validate(spec: &AnalyticsSettingsSpec) -> Result<(), AdminError> {
    if !RETENTION_DAYS.contains(&spec.retention_days) {
        return Err(invalid(
            Field::Request,
            &format!(
                "retention from {} to {} days",
                RETENTION_DAYS.start(),
                RETENTION_DAYS.end()
            ),
        ));
    }
    if !K_RANGE.contains(&spec.k) {
        return Err(invalid(
            Field::Request,
            &format!("k from {} to {}", K_RANGE.start(), K_RANGE.end()),
        ));
    }
    bounded(&spec.purpose, PURPOSE_MAX, Field::Description, true)?;
    let collects = spec.dns.counts() || spec.per_device;
    if collects && spec.purpose.trim().is_empty() {
        return Err(invalid(
            Field::Description,
            "say why the organization collects before turning anything on",
        ));
    }
    Ok(())
}

/// Why a query is refused, as `code: detail` (the API answers the code).
fn refused(code: &str, detail: &str) -> AdminError {
    invalid(Field::Request, &format!("{code}: {detail}"))
}

impl<C: Clock> Coordinator<C> {
    /// Prepares an analytics settings change on the settings in force.
    pub(super) async fn prepare_analytics(
        &self,
        tx: &mut Tx,
        spec: AnalyticsSettingsSpec,
        version: u64,
    ) -> Result<Prepared, AdminError> {
        validate(&spec)?;
        let current = tx.analytics_settings(self.org).await?;
        let before = current
            .as_ref()
            .map(|row| row.spec.clone())
            .unwrap_or_default();
        if before == spec {
            return Err(AdminError::NoChange);
        }
        let domains = current.as_ref().map(|row| row.domains).unwrap_or_default();
        let more = current.as_ref().map(|row| row.more).unwrap_or_default();
        if (domains.collects() || more.collects()) && spec.purpose.trim().is_empty() {
            return Err(invalid(
                Field::Description,
                "say why the organization collects while anything is collected",
            ));
        }
        let mut prepared = Prepared::new(
            Change::AnalyticsSettings(spec.clone()),
            SUBJECT.to_owned(),
            summary(&before, &spec),
            Effect::AnalyticsSettings(Box::new(spec.clone())),
            version,
        );
        prepared.immediate = !spec.raises(&before);
        prepared.set_inverse(Change::AnalyticsSettings(before));
        Ok(prepared)
    }

    /// Writes an analytics settings change inside the version's
    /// transaction.
    pub(super) async fn write_analytics(
        &self,
        tx: &mut Tx,
        spec: &AnalyticsSettingsSpec,
    ) -> Result<(), AdminError> {
        let current = tx.analytics_settings(self.org).await?;
        let now = self.now().0;
        let row = AnalyticsSettingsRow {
            version: current
                .as_ref()
                .map_or(1, |row| row.version.saturating_add(1)),
            spec: spec.clone(),
            applied_at: now,
            dns_from: dns_from(current.as_ref(), spec.dns, now),
            domains: current.as_ref().map(|row| row.domains).unwrap_or_default(),
            domains_from: current
                .as_ref()
                .map(|row| row.domains_from)
                .unwrap_or_default(),
            more: current.as_ref().map(|row| row.more).unwrap_or_default(),
            more_from: current
                .as_ref()
                .map(|row| row.more_from)
                .unwrap_or_default(),
        };
        tx.insert_analytics_settings(self.org, &row).await?;
        Ok(())
    }

    /// Prepares a change of the connectivity, traffic and policy levels.
    pub(super) async fn prepare_analytics_domains(
        &self,
        tx: &mut Tx,
        spec: AnalyticsDomainsSpec,
        version: u64,
    ) -> Result<Prepared, AdminError> {
        let current = tx.analytics_settings(self.org).await?;
        let before = current.as_ref().map(|row| row.domains).unwrap_or_default();
        if before == spec {
            return Err(AdminError::NoChange);
        }
        let purpose = current
            .as_ref()
            .map(|row| row.spec.purpose.trim().to_owned())
            .unwrap_or_default();
        if spec.collects() && purpose.is_empty() {
            return Err(invalid(
                Field::Description,
                "say why the organization collects before turning anything on",
            ));
        }
        let mut prepared = Prepared::new(
            Change::AnalyticsDomains(spec),
            SUBJECT.to_owned(),
            domains_summary(before, spec),
            Effect::AnalyticsDomains(Box::new(spec)),
            version,
        );
        prepared.immediate = !spec.raises(&before);
        prepared.set_inverse(Change::AnalyticsDomains(before));
        Ok(prepared)
    }

    /// Writes a change of the connectivity, traffic and policy levels
    /// inside the version's transaction.
    pub(super) async fn write_analytics_domains(
        &self,
        tx: &mut Tx,
        spec: &AnalyticsDomainsSpec,
    ) -> Result<(), AdminError> {
        let current = tx.analytics_settings(self.org).await?;
        let now = self.now().0;
        let before = current.as_ref();
        let row = AnalyticsSettingsRow {
            version: before.map_or(1, |row| row.version.saturating_add(1)),
            spec: before.map(|row| row.spec.clone()).unwrap_or_default(),
            applied_at: now,
            dns_from: before.map_or(now, |row| row.dns_from),
            domains: *spec,
            domains_from: DomainsFrom {
                connectivity: level_from(
                    before,
                    DOMAIN_CONNECTIVITY,
                    u8::from(spec.connectivity),
                    false,
                    now,
                ),
                traffic: level_from(
                    before,
                    DOMAIN_TRAFFIC,
                    spec.traffic.code(),
                    spec.traffic.group_pairs(),
                    now,
                ),
                policy: level_from(before, DOMAIN_POLICY, u8::from(spec.policy), false, now),
            },
            more: before.map(|row| row.more).unwrap_or_default(),
            more_from: before.map(|row| row.more_from).unwrap_or_default(),
        };
        tx.insert_analytics_settings(self.org, &row).await?;
        Ok(())
    }

    /// Prepares a change of the exit-node and inventory levels.
    pub(super) async fn prepare_analytics_more(
        &self,
        tx: &mut Tx,
        spec: AnalyticsMoreDomainsSpec,
        version: u64,
    ) -> Result<Prepared, AdminError> {
        let current = tx.analytics_settings(self.org).await?;
        let before = current.as_ref().map(|row| row.more).unwrap_or_default();
        if before == spec {
            return Err(AdminError::NoChange);
        }
        let purpose = current
            .as_ref()
            .map(|row| row.spec.purpose.trim().to_owned())
            .unwrap_or_default();
        if spec.collects() && purpose.is_empty() {
            return Err(invalid(
                Field::Description,
                "say why the organization collects before turning anything on",
            ));
        }
        let mut prepared = Prepared::new(
            Change::AnalyticsMoreDomains(spec),
            SUBJECT.to_owned(),
            more_summary(before, spec),
            Effect::AnalyticsMoreDomains(Box::new(spec)),
            version,
        );
        prepared.immediate = !spec.raises(&before);
        prepared.set_inverse(Change::AnalyticsMoreDomains(before));
        Ok(prepared)
    }

    /// Writes a change of the exit-node and inventory levels inside the
    /// version's transaction.
    pub(super) async fn write_analytics_more(
        &self,
        tx: &mut Tx,
        spec: &AnalyticsMoreDomainsSpec,
    ) -> Result<(), AdminError> {
        let current = tx.analytics_settings(self.org).await?;
        let now = self.now().0;
        let before = current.as_ref();
        let row = AnalyticsSettingsRow {
            version: before.map_or(1, |row| row.version.saturating_add(1)),
            spec: before.map(|row| row.spec.clone()).unwrap_or_default(),
            applied_at: now,
            dns_from: before.map_or(now, |row| row.dns_from),
            domains: before.map(|row| row.domains).unwrap_or_default(),
            domains_from: before.map(|row| row.domains_from).unwrap_or_default(),
            more: *spec,
            more_from: MoreFrom {
                exit: level_from(before, DOMAIN_EXIT, u8::from(spec.exit), false, now),
                inventory: level_from(
                    before,
                    DOMAIN_INVENTORY,
                    u8::from(spec.inventory),
                    false,
                    now,
                ),
            },
        };
        tx.insert_analytics_settings(self.org, &row).await?;
        Ok(())
    }

    /// [`AdminCall::AnalyticsMoreDomains`](acequia_core::control::admin::AdminCall::AnalyticsMoreDomains).
    pub(super) async fn analytics_more_view(
        &self,
        caller: &Caller,
    ) -> Result<AdminReply, AdminError> {
        Self::analytics_reader(caller)?;
        let mut tx = self.store.read().await?;
        let current = tx.analytics_settings(self.org).await?;
        tx.commit().await?;
        let from = current
            .as_ref()
            .map(|row| row.more_from)
            .unwrap_or_default();
        Ok(AdminReply::AnalyticsMoreDomains(AnalyticsMoreDomainsView {
            version: current.as_ref().map_or(0, |row| row.version),
            spec: current.as_ref().map(|row| row.more).unwrap_or_default(),
            exit_from: from.exit,
            inventory_from: from.inventory,
        }))
    }

    /// [`AdminCall::AnalyticsDomains`](acequia_core::control::admin::AdminCall::AnalyticsDomains).
    pub(super) async fn analytics_domains_view(
        &self,
        caller: &Caller,
    ) -> Result<AdminReply, AdminError> {
        Self::analytics_reader(caller)?;
        let mut tx = self.store.read().await?;
        let current = tx.analytics_settings(self.org).await?;
        tx.commit().await?;
        let from = current
            .as_ref()
            .map(|row| row.domains_from)
            .unwrap_or_default();
        Ok(AdminReply::AnalyticsDomains(AnalyticsDomainsView {
            version: current.as_ref().map_or(0, |row| row.version),
            spec: current.as_ref().map(|row| row.domains).unwrap_or_default(),
            connectivity_from: from.connectivity,
            traffic_from: from.traffic,
            policy_from: from.policy,
        }))
    }

    /// Owners manage alerts; not through tokens.
    fn alert_owner(caller: &Caller) -> Result<(), AdminError> {
        if caller.token().is_none() && caller.holds(Role::Owner) {
            Ok(())
        } else {
            Err(AdminError::Forbidden)
        }
    }

    fn check_alert(&self, spec: &AlertSpec) -> Result<(), AdminError> {
        spec.validate()
            .map_err(|error| invalid(Field::Request, &error.to_string()))?;
        if spec.group.is_some_and(|group| group.org() != self.org) {
            return Err(AdminError::NotFound);
        }
        Ok(())
    }

    /// [`AdminCall::AnalyticsAlerts`](acequia_core::control::admin::AdminCall::AnalyticsAlerts).
    pub(super) async fn analytics_alerts(&self, caller: &Caller) -> Result<AdminReply, AdminError> {
        Self::analytics_reader(caller)?;
        let mut tx = self.store.read().await?;
        let alerts = tx.analytics_alerts(self.org).await?;
        tx.commit().await?;
        Ok(AdminReply::AnalyticsAlerts(alerts))
    }

    /// Creates (`id` is `None`) or replaces an alert.
    pub(super) async fn save_analytics_alert(
        &self,
        caller: &Caller,
        id: Option<AlertId>,
        spec: AlertSpec,
    ) -> Result<AdminReply, AdminError> {
        Self::alert_owner(caller)?;
        self.check_alert(&spec)?;
        if let Some(group) = spec.group {
            self.known_group(group).await?;
        }
        let replace = id.is_some();
        let id = match id {
            Some(id) if id.org() != self.org => return Err(AdminError::NotFound),
            Some(id) => id,
            None => AlertId::random(self.org).map_err(|_| AdminError::Internal)?,
        };
        let now = self.now().0;
        let mut tx = self.store.write().await?;
        let alerts = tx.analytics_alerts(self.org).await?;
        if replace && !alerts.iter().any(|alert| alert.id == id) {
            return Err(AdminError::NotFound);
        }
        if !replace && alerts.len() >= ALERTS_MAX {
            return Err(invalid(
                Field::Request,
                &format!("at most {ALERTS_MAX} alerts"),
            ));
        }
        if !tx.save_analytics_alert(id, &spec, now, replace).await? {
            return Err(AdminError::NameTaken);
        }
        let saved = tx
            .analytics_alerts(self.org)
            .await?
            .into_iter()
            .find(|alert| alert.id == id)
            .ok_or(AdminError::Internal)?;
        tx.commit().await?;
        let action = if replace {
            "analytics.alert.update"
        } else {
            "analytics.alert.create"
        };
        self.record_audit(
            caller,
            action,
            &format!("{} {}", id.local(), spec.dataset.as_str()),
        )
        .await?;
        Ok(AdminReply::AnalyticsAlert(Box::new(saved)))
    }

    /// Deletes an alert.
    pub(super) async fn delete_analytics_alert(
        &self,
        caller: &Caller,
        id: AlertId,
    ) -> Result<AdminReply, AdminError> {
        Self::alert_owner(caller)?;
        if id.org() != self.org {
            return Err(AdminError::NotFound);
        }
        let mut tx = self.store.write().await?;
        let deleted = tx.delete_analytics_alert(id).await?;
        tx.commit().await?;
        if !deleted {
            return Err(AdminError::NotFound);
        }
        self.record_audit(caller, "analytics.alert.delete", &id.local().to_string())
            .await?;
        Ok(AdminReply::Done)
    }

    async fn known_group(&self, group: GroupId) -> Result<(), AdminError> {
        let known = self
            .on_snapshot(|snapshot| snapshot.group_names().contains_key(&group))
            .await?;
        if known {
            Ok(())
        } else {
            Err(AdminError::NotFound)
        }
    }

    /// Records today's rule coverage (POL-3): per visual rule, the devices
    /// on each side, the pairs its scopes span (an upper bound: other rules
    /// and blocks are not subtracted), the exit users it grants, whether
    /// it is enabled and scheduled. Replaces the day's snapshot.
    ///
    /// # Errors
    ///
    /// [`crate::error::Error`].
    pub(crate) async fn snapshot_rule_coverage(&self, day: u32) -> Result<(), crate::error::Error> {
        let Some(state) = self.analytics_state() else {
            return Ok(());
        };
        let org = self.org;
        let rows = self
            .on_snapshot(|snapshot| {
                RuleSet::recognise(snapshot.compiler.policy(), org)
                    .entries()
                    .iter()
                    .filter_map(|entry| match entry {
                        RuleEntry::Visual(rule) => Some(rule),
                        RuleEntry::Advanced(_) => None,
                    })
                    .map(|rule| {
                        let senders = super::views::covered(snapshot, org, &rule.who).len();
                        let receivers = super::views::covered(snapshot, org, &rule.reaches).len();
                        let internet = rule
                            .reaches
                            .any_of
                            .iter()
                            .any(|target| matches!(target, Target::Internet { .. }));
                        let count = |n: usize| i64::try_from(n).unwrap_or(i64::MAX);
                        (
                            hex(rule.id.local().as_bytes()),
                            [
                                count(senders),
                                count(receivers),
                                count(senders).saturating_mul(count(receivers)),
                                if internet { count(senders) } else { 0 },
                                i64::from(rule.enabled),
                                i64::from(rule.schedule.is_some()),
                            ],
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .await?;
        state.store.write_coverage(self.org, day, &rows).await?;
        Ok(())
    }

    /// Opens and closes the windows of scheduled rules (POL-6) as their
    /// schedules say at `now`; a change seen since `since` is recorded at
    /// the instant it happened.
    ///
    /// # Errors
    ///
    /// [`crate::error::Error`].
    pub(crate) async fn track_schedule_windows(
        &self,
        since: Option<i64>,
    ) -> Result<(), crate::error::Error> {
        let Some(state) = self.analytics_state() else {
            return Ok(());
        };
        let org = self.org;
        let now = self.now().0;
        let at = acequia_policy::Timestamp::from_unix_seconds(now);
        let scheduled = self
            .on_snapshot(|snapshot| {
                RuleSet::recognise(snapshot.compiler.policy(), org)
                    .entries()
                    .iter()
                    .filter_map(|entry| match entry {
                        RuleEntry::Visual(rule) if rule.enabled => {
                            let schedule = rule.schedule.as_ref()?;
                            // The instant it changed, when that was since the
                            // last look.
                            let changed = since
                                .map(acequia_policy::Timestamp::from_unix_seconds)
                                .and_then(|since| schedule.next_change(since))
                                .map(acequia_policy::Timestamp::as_unix_seconds)
                                .filter(|changed| *changed <= now)
                                .unwrap_or(now);
                            let devices = super::views::covered(snapshot, org, &rule.who).len();
                            Some((
                                hex(rule.id.local().as_bytes()),
                                schedule.is_active(at),
                                changed,
                                i64::try_from(devices).unwrap_or(i64::MAX),
                            ))
                        }
                        _ => None,
                    })
                    .collect::<Vec<_>>()
            })
            .await?;
        let open = state.store.open_windows(self.org).await?;
        for (rule, active, changed, devices) in &scheduled {
            match (active, open.contains(rule)) {
                (true, false) => {
                    state
                        .store
                        .open_window(self.org, rule, *changed, *devices)
                        .await?;
                }
                (false, true) => state.store.close_window(self.org, rule, *changed).await?,
                _ => {}
            }
        }
        // A rule that lost its schedule, was disabled or removed closes.
        for rule in &open {
            if !scheduled.iter().any(|(known, ..)| known == rule) {
                state.store.close_window(self.org, rule, now).await?;
            }
        }
        Ok(())
    }

    /// Who may read analytics: owners, network admins and auditors.
    fn analytics_reader(caller: &Caller) -> Result<(), AdminError> {
        caller.require(Permission::Read)?;
        if caller.holds(Role::Owner)
            || caller.holds(Role::NetworkAdmin)
            || caller.holds(Role::Auditor)
        {
            Ok(())
        } else {
            Err(AdminError::Forbidden)
        }
    }

    /// Who may read `dataset` (docs/analytics.md §7.2): owners, network
    /// admins and auditors read every dataset; people admins read the
    /// enrollment, identity, directory, inventory and stability datasets
    /// at tier A (their tier B only for enrollment and inventory).
    fn dataset_reader(caller: &Caller, dataset: Dataset) -> Result<(), AdminError> {
        if Self::analytics_reader(caller).is_ok() {
            return Ok(());
        }
        caller.require(Permission::Read)?;
        let people = matches!(
            dataset,
            Dataset::EnrollmentInvites
                | Dataset::EnrollmentRegistrations
                | Dataset::IdentitySignIns
                | Dataset::DirectoryCounts
                | Dataset::Inventory
                | Dataset::InventoryDevice
                | Dataset::Stability
        );
        if people && caller.holds(Role::PeopleAdmin) {
            Ok(())
        } else {
            Err(AdminError::Forbidden)
        }
    }

    /// [`AdminCall::AnalyticsSettings`](acequia_core::control::admin::AdminCall::AnalyticsSettings).
    pub(super) async fn analytics_settings_view(
        &self,
        caller: &Caller,
    ) -> Result<AdminReply, AdminError> {
        Self::analytics_reader(caller)?;
        let mut tx = self.store.read().await?;
        let current = tx.analytics_settings(self.org).await?;
        let since = self.now().0 - 30 * 86_400;
        let reads = tx.count_audit(self.org, "analytics.", since).await?;
        tx.commit().await?;
        Ok(AdminReply::AnalyticsSettings(Box::new(
            AnalyticsSettingsView {
                version: current.as_ref().map_or(0, |row| row.version),
                spec: current
                    .as_ref()
                    .map(|row| row.spec.clone())
                    .unwrap_or_default(),
                dns_from: current.as_ref().map_or(0, |row| row.dns_from),
                applied_at: current.as_ref().map_or(0, |row| row.applied_at),
                reads_30d: reads,
            },
        )))
    }

    /// Turns `query` into a plan within what the caller and the settings
    /// allow.
    async fn plan(&self, query: &AnalyticsQuery) -> Result<Plan, AdminError> {
        if self.analytics_state().is_none() {
            return Err(refused("domain_off", "this coordinator keeps no analytics"));
        }
        let settings = self.analytics_history().await?;
        let spec = settings
            .current()
            .map(|row| row.spec.clone())
            .unwrap_or_default();
        let now = self.now().0;
        let tier = query.dataset.tier();
        if query.group_by.len() > 3 {
            return Err(refused(
                "dimension_not_allowed",
                "group by at most three dimensions",
            ));
        }
        let allowed = query.dataset.dimensions();
        if let Some(dimension) = query
            .group_by
            .iter()
            .find(|dimension| !allowed.contains(dimension))
        {
            return Err(refused(
                "dimension_not_allowed",
                &format!(
                    "{} cannot be grouped by {}",
                    query.dataset.as_str(),
                    dimension.as_str()
                ),
            ));
        }
        if query.from >= query.to || query.to - query.from > i64::from(QUERY_DAYS_MAX) * 86_400 {
            return Err(refused(
                "invalid_range",
                "from before to, at most 400 days apart",
            ));
        }
        let keep = retention_days(&spec, tier != Tier::A);
        let first_day = HourStamp::of_secs(now).day().saturating_sub(keep);
        if query.from < i64::from(first_day) * 86_400 {
            return Err(refused(
                "range_out_of_retention",
                &format!("data is kept {keep} days"),
            ));
        }
        let hourly_ok = query.from >= now - i64::from(HOURLY_DAYS) * 86_400;
        let daily_only = matches!(
            query.dataset,
            Dataset::DnsBlockedDomains | Dataset::DnsDevice | Dataset::ControlHealth
        ) || crate::analytics::metric::source(query.dataset)
            .is_some_and(|source| source.table != crate::analytics::metric::Table::Hourly);
        if query.granularity == Granularity::Hour && (!hourly_ok || daily_only) {
            return Err(refused(
                "granularity_not_allowed",
                "hourly buckets only within the last 14 days, and not for this dataset",
            ));
        }
        if tier == Tier::B && !spec.per_device {
            return Err(refused(
                "tier_not_allowed",
                "the organization keeps no per-device data",
            ));
        }
        let group = match query.group {
            Some(group) if group.org() != self.org => return Err(AdminError::NotFound),
            Some(group) => Some(*group.local().as_bytes()),
            None => None,
        };
        // Domain cells need `k_domain` people; every other cell, a domain
        // row's list included, needs `k`.
        let by_domain = query.group_by.contains(&Dimension::Domain);
        let threshold = if by_domain { spec.k_domain() } else { spec.k };
        Ok(Plan {
            dataset: query.dataset,
            granularity: query.granularity,
            group_by: query.group_by.clone(),
            group,
            from: query.from,
            to: query.to,
            today: HourStamp::of_secs(now).day(),
            threshold,
            org_threshold: spec.k,
            people: Arc::new(self.group_people().await?),
        })
    }

    /// Runs `plan` and names its ids.
    async fn run(&self, plan: &Plan) -> Result<AnalyticsResult, AdminError> {
        let state = self
            .analytics_state()
            .ok_or_else(|| refused("domain_off", "this coordinator keeps no analytics"))?;
        let computed = state.store.compute(self.org, plan).await?;
        let mut labels: HashMap<String, String> = HashMap::new();
        if !computed.groups.is_empty() {
            let names = self
                .on_snapshot(|snapshot| {
                    snapshot
                        .group_names()
                        .iter()
                        .map(|(id, name)| (hex(id.local().as_bytes()), name.clone()))
                        .collect::<HashMap<_, _>>()
                })
                .await?;
            for group in &computed.groups {
                let id = hex(group);
                if let Some(name) = names.get(&id) {
                    labels.insert(id, name.clone());
                }
            }
        }
        if !computed.sources.is_empty() {
            for pin in state.store.pins(self.org).await? {
                labels.insert(pin.source, pin.label);
            }
        }
        if !computed.rules.is_empty() {
            let org = self.org;
            let names = self
                .on_snapshot(|snapshot| {
                    RuleSet::recognise(snapshot.compiler.policy(), org)
                        .entries()
                        .iter()
                        .filter_map(|entry| {
                            Some((
                                hex(entry.id()?.local().as_bytes()),
                                entry.name()?.to_owned(),
                            ))
                        })
                        .collect::<HashMap<_, _>>()
                })
                .await?;
            for rule in &computed.rules {
                if let Some(name) = names.get(rule) {
                    labels.insert(rule.clone(), name.clone());
                }
            }
        }
        if !computed.devices.is_empty() {
            let mut tx = self.store.read().await?;
            for device in tx.devices(self.org).await? {
                let id = hex(device.id.local().as_bytes());
                if computed.devices.iter().any(|seen| hex(seen) == id) {
                    labels.insert(id, device.name.to_string());
                }
            }
            tx.commit().await?;
        }
        self.integration_labels(&computed, &mut labels).await?;
        let used: std::collections::BTreeSet<&String> = computed
            .rows
            .iter()
            .flat_map(|row| row.keys.iter())
            .collect();
        labels.retain(|id, _| used.contains(id));
        let coverage = self.coverage(plan).await?;
        let mut rows: Vec<AnalyticsRow> = computed
            .rows
            .into_iter()
            .map(|row| AnalyticsRow {
                keys: row.keys,
                values: row.values,
            })
            .collect();
        rows.truncate(RESULT_ROWS_MAX);
        let mut labels: Vec<(String, String)> = labels.into_iter().collect();
        labels.sort();
        Ok(AnalyticsResult {
            dataset: plan.dataset,
            granularity: plan.granularity,
            columns: computed
                .columns
                .into_iter()
                .map(|(name, kind)| Column {
                    name,
                    kind: kind.to_owned(),
                })
                .collect(),
            rows,
            labels,
            suppressed: computed.suppressed,
            k: plan.threshold,
            coverage,
        })
    }

    /// Names of the tokens and webhooks `computed` names.
    async fn integration_labels(
        &self,
        computed: &crate::analytics::query::Computed,
        labels: &mut HashMap<String, String>,
    ) -> Result<(), AdminError> {
        if computed.tokens.is_empty() && computed.webhooks.is_empty() {
            return Ok(());
        }
        let mut tx = self.store.read().await?;
        if !computed.tokens.is_empty() {
            for token in tx.tokens(self.org).await? {
                labels.insert(hex(token.id.local().as_bytes()), token.name);
            }
        }
        if !computed.webhooks.is_empty() {
            for webhook in tx.webhooks(self.org).await? {
                labels.insert(hex(webhook.id.local().as_bytes()), webhook.name);
            }
        }
        tx.commit().await?;
        Ok(())
    }

    async fn coverage(&self, plan: &Plan) -> Result<Coverage, AdminError> {
        let state = self
            .analytics_state()
            .ok_or_else(|| refused("domain_off", "this coordinator keeps no analytics"))?;
        let mut tx = self.store.read().await?;
        let expected = tx
            .devices(self.org)
            .await?
            .iter()
            .filter(|device| device.revoked_at.is_none() && !device.pending)
            .count();
        tx.commit().await?;
        let (reporting, dropped) = state
            .store
            .coverage(
                self.org,
                HourStamp::of_secs(plan.from),
                HourStamp::of_secs(plan.to),
            )
            .await?;
        Ok(Coverage {
            devices_expected: u32::try_from(expected).unwrap_or(u32::MAX),
            devices_reporting: reporting,
            hours_dropped: dropped,
        })
    }

    /// Records an analytics read or export, one audit row per actor and
    /// subject within [`READ_COLLAPSE_SECS`].
    async fn audit_read(
        &self,
        caller: &Caller,
        action: &str,
        subject: &str,
    ) -> Result<(), AdminError> {
        let Some(state) = self.analytics_state() else {
            return Ok(());
        };
        let actor = match caller.token() {
            Some(token) => format!("token:{}", token.local()),
            None => format!("user:{}", caller.user.local()),
        };
        let full = format!("{action} {subject}");
        let now = self.now().0;
        if state
            .store
            .collapse_read(self.org, &actor, &full, now, READ_COLLAPSE_SECS)
            .await?
        {
            self.record_audit(caller, action, subject).await?;
        }
        Ok(())
    }

    /// [`AdminCall::AnalyticsQuery`](acequia_core::control::admin::AdminCall::AnalyticsQuery).
    pub(super) async fn analytics_query(
        &self,
        caller: &Caller,
        query: AnalyticsQuery,
    ) -> Result<AdminReply, AdminError> {
        Self::dataset_reader(caller, query.dataset)?;
        let plan = self.plan(&query).await?;
        let result = self.run(&plan).await?;
        let dims: Vec<&str> = query
            .group_by
            .iter()
            .map(|dimension| dimension.as_str())
            .collect();
        let subject = format!(
            "{} {}..{} by={} filter={}",
            query.dataset.as_str(),
            crate::model::Timestamp(query.from),
            crate::model::Timestamp(query.to),
            dims.join(","),
            query
                .group
                .map_or_else(|| "org".to_owned(), |group| group.local().to_string()),
        );
        self.audit_read(caller, "analytics.read", &subject).await?;
        Ok(AdminReply::AnalyticsResult(Box::new(result)))
    }

    /// [`AdminCall::AnalyticsExports`](acequia_core::control::admin::AdminCall::AnalyticsExports).
    pub(super) async fn analytics_exports(
        &self,
        caller: &Caller,
        dataset: Dataset,
        from_day: u32,
        to_day: u32,
    ) -> Result<AdminReply, AdminError> {
        Self::dataset_reader(caller, dataset)?;
        let state = self
            .analytics_state()
            .ok_or_else(|| refused("domain_off", "this coordinator keeps no analytics"))?;
        if to_day < from_day || to_day - from_day > QUERY_DAYS_MAX {
            return Err(refused(
                "invalid_range",
                "from before to, at most 400 days apart",
            ));
        }
        let current_day = HourStamp::of_secs(self.now().0).day();
        let days = state
            .store
            .export_days(
                self.org,
                dataset,
                from_day,
                to_day.min(current_day.saturating_sub(1)),
            )
            .await?;
        Ok(AdminReply::AnalyticsExports(
            days.into_iter()
                .map(|(day, rows)| ExportDay { dataset, day, rows })
                .collect(),
        ))
    }

    /// [`AdminCall::AnalyticsExportParquet`](acequia_core::control::admin::AdminCall::AnalyticsExportParquet):
    /// one closed UTC day as Parquet, the same columns as the CSV file.
    pub(super) async fn analytics_export_parquet(
        &self,
        caller: &Caller,
        dataset: Dataset,
        day: u32,
    ) -> Result<AdminReply, AdminError> {
        let (result, subject) = self.export_day(caller, dataset, day).await?;
        let labels: HashMap<String, String> = result.labels.iter().cloned().collect();
        let file = crate::analytics::parquet::write(&result.columns, &result.rows, &labels)
            .map_err(|error| {
                tracing::warn!(%error, dataset = dataset.as_str(), "parquet export failed");
                AdminError::Internal
            })?;
        self.audit_read(caller, "analytics.export", &format!("{subject} parquet"))
            .await?;
        Ok(AdminReply::AnalyticsParquet(file))
    }

    /// One closed UTC day of `dataset`, every dimension, and its audit
    /// subject.
    async fn export_day(
        &self,
        caller: &Caller,
        dataset: Dataset,
        day: u32,
    ) -> Result<(AnalyticsResult, String), AdminError> {
        Self::dataset_reader(caller, dataset)?;
        let today = HourStamp::of_secs(self.now().0).day();
        if day >= today {
            return Err(refused(
                "day_not_closed",
                "only days that ended are exported",
            ));
        }
        let query = AnalyticsQuery {
            dataset,
            from: i64::from(day) * 86_400,
            to: i64::from(day + 1) * 86_400,
            granularity: Granularity::Day,
            group_by: dataset.dimensions().to_vec(),
            group: None,
        };
        let plan = self.plan(&query).await?;
        let result = self.run(&plan).await?;
        let subject = format!(
            "{} {}",
            dataset.as_str(),
            crate::model::Timestamp(query.from)
        );
        Ok((result, subject))
    }

    /// [`AdminCall::AnalyticsExport`](acequia_core::control::admin::AdminCall::AnalyticsExport):
    /// one closed UTC day as CSV, every dimension of the dataset.
    pub(super) async fn analytics_export(
        &self,
        caller: &Caller,
        dataset: Dataset,
        day: u32,
    ) -> Result<AdminReply, AdminError> {
        let (result, subject) = self.export_day(caller, dataset, day).await?;
        let labels: HashMap<String, String> = result.labels.iter().cloned().collect();
        let csv = crate::analytics::query::csv(&result.columns, &result.rows, &labels);
        self.audit_read(caller, "analytics.export", &subject)
            .await?;
        Ok(AdminReply::AnalyticsCsv(csv))
    }
}
