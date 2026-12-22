//! Analytics in the admin API: the settings change
//! ([`Change::AnalyticsSettings`]: owners; a rise needs another owner when
//! there are several, a lowering applies at once), and the audited reads
//! (queries and exports) of owners, network admins and auditors.

use std::collections::HashMap;

use acequia_core::control::admin::{
    AdminError, AdminReply, AnalyticsQuery, AnalyticsResult, AnalyticsRow, AnalyticsSettingsSpec,
    AnalyticsSettingsView, Change, Column, Coverage, Dataset, Dimension, ExportDay, Field,
    Granularity, HOURLY_DAYS, K_RANGE, QUERY_DAYS_MAX, RESULT_ROWS_MAX, RETENTION_DAYS, Role, Tier,
};
use acequia_core::control::analytics::{DnsLevel, HourStamp, PURPOSE_MAX};

use super::changes::{Effect, Prepared};
use super::{Caller, Permission, bounded, invalid};
use crate::analytics::query::{Plan, hex};
use crate::analytics::{dns_from, retention_days};
use crate::model::Clock;
use crate::service::Coordinator;
use crate::store::{AnalyticsSettingsRow, Tx};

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
        };
        tx.insert_analytics_settings(self.org, &row).await?;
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
            Dataset::DnsBlockedDomains | Dataset::DnsDevice
        );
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
        Self::analytics_reader(caller)?;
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
        Self::analytics_reader(caller)?;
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

    /// [`AdminCall::AnalyticsExport`](acequia_core::control::admin::AdminCall::AnalyticsExport):
    /// one closed UTC day as CSV, every dimension of the dataset.
    pub(super) async fn analytics_export(
        &self,
        caller: &Caller,
        dataset: Dataset,
        day: u32,
    ) -> Result<AdminReply, AdminError> {
        Self::analytics_reader(caller)?;
        let today = HourStamp::of_secs(self.now().0).day();
        if day >= today {
            return Err(refused(
                "day_not_closed",
                "only days that ended are exported",
            ));
        }
        let group_by: Vec<Dimension> = dataset.dimensions().to_vec();
        let query = AnalyticsQuery {
            dataset,
            from: i64::from(day) * 86_400,
            to: i64::from(day + 1) * 86_400,
            granularity: Granularity::Day,
            group_by,
            group: None,
        };
        let plan = self.plan(&query).await?;
        let result = self.run(&plan).await?;
        let labels: HashMap<String, String> = result.labels.iter().cloned().collect();
        let csv = crate::analytics::query::csv(&result.columns, &result.rows, &labels);
        let subject = format!(
            "{} {}",
            dataset.as_str(),
            crate::model::Timestamp(query.from)
        );
        self.audit_read(caller, "analytics.export", &subject)
            .await?;
        Ok(AdminReply::AnalyticsCsv(csv))
    }
}
