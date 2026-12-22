//! `/api/v1/analytics/*` (docs/analytics.md §7): the dataset catalog,
//! queries, settings, coverage and daily exports, for data teams. Every
//! call runs the same admin calls the app makes, so roles, the `k`
//! threshold and the audit of reads apply unchanged; scopes add
//! `analytics:content` for blocked names and `analytics:export` for the
//! daily files.

use std::collections::BTreeMap;

use acequia_core::control::admin::{
    AdminCall, AdminError, AdminReply, AnalyticsQuery, AnalyticsResult, Dataset, Dimension,
    Granularity, Scope, Tier,
};
use acequia_core::{GroupId, LocalId};
use hyper::StatusCode;
use serde::Serialize;
use utoipa::ToSchema;

use super::routes::{admin_call, unexpected};
use super::{Context, Fail, Reply};
use crate::model::{Clock, Timestamp};

/// One dataset of the catalog.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct DatasetDescription {
    /// `dns.queries`, `dns.blocks_by_list`, ….
    pub id: String,
    /// `A` (aggregates), `B` (per device) or `C` (content).
    pub tier: String,
    /// The collection domain: `dns`, `connectivity`, `traffic`, `policy`,
    /// or `always` for what the coordinator itself holds.
    pub domain: String,
    /// Whether the organization collects it now.
    pub enabled: bool,
    /// Days its data is kept.
    pub retention_days: u32,
    /// Its metrics, in column order.
    pub metrics: Vec<String>,
    /// Dimensions a query may group it by.
    pub group_by: Vec<String>,
    /// The scope a token needs to read it.
    pub scope: String,
}

/// A query's answer.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct AnalyticsResultBody {
    /// The dataset.
    pub dataset: String,
    /// `hour` or `day`.
    pub granularity: String,
    /// Columns: the dimensions grouped by, then the metrics.
    pub columns: Vec<ColumnBody>,
    /// Rows: dimension values (times RFC 3339, ids 32 or 16 hex digits,
    /// `other` for folded cells) then metric values.
    #[schema(value_type = Vec<Vec<Object>>)]
    pub rows: Vec<Vec<serde_json::Value>>,
    /// Names of the ids in rows.
    pub labels: BTreeMap<String, String>,
    /// Cells folded for having fewer than `k` people.
    pub suppressed: Suppressed,
    /// Devices that reported in the range.
    pub coverage: CoverageBody,
}

/// A result column.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ColumnBody {
    /// Name.
    pub name: String,
    /// `timestamp`, `id`, `text` or `count`.
    #[serde(rename = "type")]
    pub kind: String,
}

/// What the `k` threshold folded.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct Suppressed {
    /// Cells folded.
    pub cells: u32,
    /// Always `k`.
    pub reason: String,
    /// The threshold in force (people).
    pub k: u8,
}

/// Devices that reported.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct CoverageBody {
    /// Devices that were not revoked.
    pub devices_expected: u32,
    /// Devices that reported in or after the range.
    pub devices_reporting: u32,
    /// Hours nodes lost to their buffers' bounds.
    pub hours_dropped: u32,
}

/// The analytics settings in force.
#[derive(Debug, Serialize, ToSchema)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "one switch per collection domain, as the API answers them"
)]
pub(crate) struct AnalyticsSettingsBody {
    /// History index; 0 before anything was set.
    pub version: u32,
    /// `off`, `counts` or `counts_and_domains`.
    pub dns: String,
    /// When the DNS level applies (RFC 3339).
    pub dns_from: String,
    /// Per-device data kept.
    pub per_device: bool,
    /// Days data is kept.
    pub retention_days: u16,
    /// People a breakdown cell needs.
    pub k: u8,
    /// People a blocked name needs.
    pub k_domain: u8,
    /// Why the organization collects, as members read it.
    pub purpose: String,
    /// Connectivity collected.
    pub connectivity: bool,
    /// When the connectivity level applies (RFC 3339).
    pub connectivity_from: String,
    /// `off`, `counts` or `counts_and_group_pairs`.
    pub traffic: String,
    /// When the traffic level applies (RFC 3339).
    pub traffic_from: String,
    /// Policy collected.
    pub policy: bool,
    /// When the policy level applies (RFC 3339).
    pub policy_from: String,
    /// Exit-node serving and use collected.
    pub exit: bool,
    /// When the exit level applies (RFC 3339).
    pub exit_from: String,
    /// Inventory and stability collected.
    pub inventory: bool,
    /// When the inventory level applies (RFC 3339).
    pub inventory_from: String,
}

/// The name of a traffic level.
const fn traffic_name(level: acequia_core::control::analytics::TrafficLevel) -> &'static str {
    use acequia_core::control::analytics::TrafficLevel;
    match level {
        TrafficLevel::Off => "off",
        TrafficLevel::Counts => "counts",
        TrafficLevel::CountsAndGroupPairs => "counts_and_group_pairs",
    }
}

/// The exit-node and inventory levels.
async fn more_domains<C: Clock>(
    ctx: &mut Context<'_, C>,
) -> Result<acequia_core::control::admin::AnalyticsMoreDomainsView, Fail> {
    match admin_call(ctx, AdminCall::AnalyticsMoreDomains)
        .await
        .map_err(refused)?
    {
        AdminReply::AnalyticsMoreDomains(view) => Ok(view),
        other => Err(unexpected(&other)),
    }
}

/// The connectivity, traffic and policy levels.
async fn domains<C: Clock>(
    ctx: &mut Context<'_, C>,
) -> Result<acequia_core::control::admin::AnalyticsDomainsView, Fail> {
    match admin_call(ctx, AdminCall::AnalyticsDomains)
        .await
        .map_err(refused)?
    {
        AdminReply::AnalyticsDomains(view) => Ok(view),
        other => Err(unexpected(&other)),
    }
}

/// One daily file.
#[derive(Debug, Serialize, ToSchema)]
pub(crate) struct ExportListing {
    /// The dataset.
    pub dataset: String,
    /// The UTC day (`2026-12-21`).
    pub date: String,
    /// Rows it holds.
    pub rows: u32,
    /// Where to fetch it as CSV.
    pub href: String,
    /// Where to fetch it as Parquet.
    pub parquet: String,
}

/// A refusal of an analytics call: the coordinator's `code: detail`
/// problems become their own codes.
fn refused(error: AdminError) -> Fail {
    if let AdminError::Invalid(problems) = &error
        && let Some(problem) = problems.first()
        && let Some((code, detail)) = problem.message.split_once(": ")
    {
        let code: Option<&'static str> = [
            "range_out_of_retention",
            "dimension_not_allowed",
            "domain_off",
            "tier_not_allowed",
            "granularity_not_allowed",
            "invalid_range",
            "day_not_closed",
        ]
        .into_iter()
        .find(|known| *known == code);
        if let Some(code) = code {
            return Fail::new(StatusCode::UNPROCESSABLE_ENTITY, code).detail(detail.to_owned());
        }
    }
    Fail::from(error)
}

fn scope_missing(scope: Scope) -> Fail {
    let mut fail = Fail::new(StatusCode::FORBIDDEN, "scope_missing")
        .detail(format!("this call needs the {scope} scope"));
    fail.scope = Some(scope);
    fail
}

/// The scope reading `dataset` needs beyond `analytics:read`.
const fn dataset_scope(dataset: Dataset) -> Scope {
    match dataset.tier() {
        Tier::A | Tier::B => Scope::AnalyticsRead,
        Tier::C => Scope::AnalyticsContent,
    }
}

fn dataset_param<C>(ctx: &Context<'_, C>) -> Result<Dataset, Fail> {
    ctx.param("dataset")
        .ok_or_else(|| Fail::invalid("dataset", "missing", "name a dataset"))?
        .parse()
        .map_err(|message: String| Fail::invalid("dataset", "invalid", message))
}

/// An instant parameter: RFC 3339 (`2026-12-01T00:00:00Z`) or Unix seconds.
fn instant<C>(ctx: &Context<'_, C>, name: &str) -> Result<i64, Fail> {
    let text = ctx
        .param(name)
        .ok_or_else(|| Fail::invalid(name, "missing", "an RFC 3339 time or Unix seconds"))?;
    text.parse::<i64>()
        .ok()
        .or_else(|| parse_rfc3339(text))
        .ok_or_else(|| Fail::invalid(name, "invalid", "an RFC 3339 time or Unix seconds"))
}

/// `YYYY-MM-DD` or `YYYY-MM-DDTHH:MM:SSZ` as Unix seconds.
pub(crate) fn parse_rfc3339(text: &str) -> Option<i64> {
    let (date, time) = text.split_once('T').unwrap_or((text, "00:00:00Z"));
    let mut parts = date.split('-').map(str::parse::<i64>);
    let (Some(Ok(year)), Some(Ok(month)), Some(Ok(day)), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let time = time.strip_suffix('Z')?;
    let mut clock = time.split(':').map(str::parse::<i64>);
    let (Some(Ok(hour)), Some(Ok(minute)), Some(Ok(second)), None) =
        (clock.next(), clock.next(), clock.next(), clock.next())
    else {
        return None;
    };
    // Howard Hinnant's days_from_civil.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

fn date(day: u32) -> String {
    let text = Timestamp(i64::from(day) * 86_400).to_string();
    text.split_once('T')
        .map_or(text.clone(), |(date, _)| date.to_owned())
}

fn result_body(result: AnalyticsResult) -> AnalyticsResultBody {
    AnalyticsResultBody {
        dataset: result.dataset.as_str().to_owned(),
        granularity: match result.granularity {
            Granularity::Hour => "hour",
            Granularity::Day => "day",
        }
        .to_owned(),
        columns: result
            .columns
            .into_iter()
            .map(|column| ColumnBody {
                name: column.name,
                kind: column.kind,
            })
            .collect(),
        rows: result
            .rows
            .into_iter()
            .map(|row| {
                row.keys
                    .into_iter()
                    .map(serde_json::Value::from)
                    .chain(row.values.into_iter().map(serde_json::Value::from))
                    .collect()
            })
            .collect(),
        labels: result.labels.into_iter().collect(),
        suppressed: Suppressed {
            cells: result.suppressed,
            reason: "k".to_owned(),
            k: result.k,
        },
        coverage: CoverageBody {
            devices_expected: result.coverage.devices_expected,
            devices_reporting: result.coverage.devices_reporting,
            hours_dropped: result.coverage.hours_dropped,
        },
    }
}

#[utoipa::path(
    get, path = "/api/v1/analytics/datasets", tag = "analytics",
    responses(
        (status = 200, description = "The datasets of this coordinator", body = Vec<DatasetDescription>),
        (status = 403, description = "`scope_missing` (`analytics:read`) or `forbidden`", body = super::schema::Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// The catalog of datasets: tier, whether collected, retention, metrics
/// and dimensions. Needs `analytics:read`.
pub(super) async fn datasets<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let settings = match admin_call(ctx, AdminCall::AnalyticsSettings)
        .await
        .map_err(refused)?
    {
        AdminReply::AnalyticsSettings(view) => *view,
        other => return Err(unexpected(&other)),
    };
    let spec = settings.spec;
    let domains = domains(ctx).await?.spec;
    let more = more_domains(ctx).await?.spec;
    let body: Vec<DatasetDescription> = Dataset::ALL
        .into_iter()
        .map(|dataset| {
            use acequia_core::control::admin::DatasetDomain;
            let tier = dataset.tier();
            let (domain, on, content) = match dataset.domain() {
                DatasetDomain::Dns => ("dns", spec.dns.counts(), spec.dns.domains()),
                DatasetDomain::Connectivity => {
                    ("connectivity", domains.connectivity, domains.connectivity)
                }
                DatasetDomain::Traffic => (
                    "traffic",
                    domains.traffic.counts(),
                    domains.traffic.group_pairs(),
                ),
                DatasetDomain::Policy => ("policy", domains.policy, domains.policy),
                DatasetDomain::Exit => ("exit", more.exit, more.exit),
                DatasetDomain::Inventory => ("inventory", more.inventory, more.inventory),
                DatasetDomain::Always => ("always", true, true),
            };
            DatasetDescription {
                id: dataset.as_str().to_owned(),
                tier: format!("{tier:?}"),
                domain: domain.to_owned(),
                enabled: match tier {
                    Tier::A => on,
                    Tier::B => on && spec.per_device,
                    Tier::C => content,
                },
                retention_days: crate::analytics::retention_days(&spec, tier != Tier::A),
                metrics: dataset
                    .metrics()
                    .iter()
                    .map(|metric| (*metric).to_owned())
                    .collect(),
                group_by: dataset
                    .dimensions()
                    .iter()
                    .map(|dimension| dimension.as_str().to_owned())
                    .collect(),
                scope: dataset_scope(dataset).as_str().to_owned(),
            }
        })
        .collect();
    Reply::json(StatusCode::OK, &body)
}

#[utoipa::path(
    get, path = "/api/v1/analytics/query", tag = "analytics",
    params(
        ("dataset" = String, Query, description = "A dataset id from `/analytics/datasets`"),
        ("group_by" = Option<Vec<String>>, Query, description = "Up to three of the dataset's dimensions (repeat the parameter)"),
        ("group" = Option<String>, Query, description = "Only this group's cells"),
        ("from" = String, Query, description = "Start, inclusive (RFC 3339 or Unix seconds)"),
        ("to" = String, Query, description = "End, exclusive"),
        ("granularity" = Option<String>, Query, description = "`hour` (within the last 14 days) or `day` (default)"),
    ),
    responses(
        (status = 200, description = "Rows, with names in `labels`; every call is an audited read", body = AnalyticsResultBody),
        (status = 403, description = "`scope_missing` (`analytics:read`, or `analytics:content` for blocked names) or `forbidden`", body = super::schema::Problem, content_type = "application/problem+json"),
        (status = 422, description = "`range_out_of_retention`, `dimension_not_allowed`, `domain_off`, `tier_not_allowed`, `granularity_not_allowed` or `invalid`", body = super::schema::Problem, content_type = "application/problem+json"),
    ),
    security(("bearer" = []))
)]
/// Runs a query. Cells under the organization's `k` people fold into
/// `other`. Needs `analytics:read` (and `analytics:content` for
/// `dns.blocked_domains`).
pub(super) async fn query<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let dataset = dataset_param(ctx)?;
    let needed = dataset_scope(dataset);
    if !ctx.token.may(needed) {
        return Err(scope_missing(needed));
    }
    let group_by = ctx
        .query
        .iter()
        .filter(|(key, _)| key == "group_by")
        .map(|(_, value)| {
            value
                .parse::<Dimension>()
                .map_err(|message| Fail::invalid("group_by", "invalid", message))
        })
        .collect::<Result<Vec<_>, _>>()?;
    let granularity = match ctx.param("granularity") {
        None | Some("day") => Granularity::Day,
        Some("hour") => Granularity::Hour,
        Some(_) => return Err(Fail::invalid("granularity", "invalid", "hour or day")),
    };
    let group = ctx
        .param("group")
        .map(|text| {
            text.parse::<LocalId>()
                .map(|local| GroupId::new(ctx.coordinator.org_id(), local))
                .map_err(|_| Fail::invalid("group", "invalid", "32 hexadecimal digits"))
        })
        .transpose()?;
    let query = AnalyticsQuery {
        dataset,
        from: instant(ctx, "from")?,
        to: instant(ctx, "to")?,
        granularity,
        group_by,
        group,
    };
    match admin_call(ctx, AdminCall::AnalyticsQuery(query))
        .await
        .map_err(refused)?
    {
        AdminReply::AnalyticsResult(result) => Reply::json(StatusCode::OK, &result_body(*result)),
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/analytics/settings", tag = "analytics",
    responses(
        (status = 200, description = "What the organization collects", body = AnalyticsSettingsBody),
    ),
    security(("bearer" = []))
)]
/// What the organization collects, since when, and for how long. Needs
/// `analytics:read`.
pub(super) async fn settings<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    match admin_call(ctx, AdminCall::AnalyticsSettings)
        .await
        .map_err(refused)?
    {
        AdminReply::AnalyticsSettings(view) => {
            let spec = &view.spec;
            let domains = domains(ctx).await?;
            let more = more_domains(ctx).await?;
            Reply::json(
                StatusCode::OK,
                &AnalyticsSettingsBody {
                    version: view.version,
                    dns: match spec.dns {
                        acequia_core::control::analytics::DnsLevel::Off => "off",
                        acequia_core::control::analytics::DnsLevel::Counts => "counts",
                        acequia_core::control::analytics::DnsLevel::CountsAndDomains => {
                            "counts_and_domains"
                        }
                    }
                    .to_owned(),
                    dns_from: Timestamp(view.dns_from).to_string(),
                    per_device: spec.per_device,
                    retention_days: spec.retention_days,
                    k: spec.k,
                    k_domain: spec.k_domain(),
                    purpose: spec.purpose.clone(),
                    connectivity: domains.spec.connectivity,
                    connectivity_from: Timestamp(domains.connectivity_from).to_string(),
                    traffic: traffic_name(domains.spec.traffic).to_owned(),
                    traffic_from: Timestamp(domains.traffic_from).to_string(),
                    policy: domains.spec.policy,
                    policy_from: Timestamp(domains.policy_from).to_string(),
                    exit: more.spec.exit,
                    exit_from: Timestamp(more.exit_from).to_string(),
                    inventory: more.spec.inventory,
                    inventory_from: Timestamp(more.inventory_from).to_string(),
                },
            )
        }
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/analytics/coverage", tag = "analytics",
    params(
        ("from" = String, Query, description = "Start, inclusive"),
        ("to" = String, Query, description = "End, exclusive"),
    ),
    responses((status = 200, description = "Devices that reported", body = CoverageBody)),
    security(("bearer" = []))
)]
/// Devices that reported in a range and hours nodes lost. Needs
/// `analytics:read`; an audited read.
pub(super) async fn coverage<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let query = AnalyticsQuery {
        dataset: Dataset::DnsQueries,
        from: instant(ctx, "from")?,
        to: instant(ctx, "to")?,
        granularity: Granularity::Day,
        group_by: Vec::new(),
        group: None,
    };
    match admin_call(ctx, AdminCall::AnalyticsQuery(query))
        .await
        .map_err(refused)?
    {
        AdminReply::AnalyticsResult(result) => Reply::json(
            StatusCode::OK,
            &CoverageBody {
                devices_expected: result.coverage.devices_expected,
                devices_reporting: result.coverage.devices_reporting,
                hours_dropped: result.coverage.hours_dropped,
            },
        ),
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/analytics/exports", tag = "analytics",
    params(
        ("dataset" = String, Query, description = "A dataset id"),
        ("from" = String, Query, description = "First day (`2026-12-01`)"),
        ("to" = String, Query, description = "Last day, inclusive"),
    ),
    responses((status = 200, description = "Closed days holding data", body = Vec<ExportListing>)),
    security(("bearer" = []))
)]
/// The daily files of a dataset. Needs `analytics:export` (and
/// `analytics:content` for blocked names).
pub(super) async fn exports<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let dataset = dataset_param(ctx)?;
    let needed = dataset_scope(dataset);
    if !ctx.token.may(needed) {
        return Err(scope_missing(needed));
    }
    let day = |secs: i64| u32::try_from(secs.div_euclid(86_400)).unwrap_or(0);
    let call = AdminCall::AnalyticsExports {
        dataset,
        from_day: day(instant(ctx, "from")?),
        to_day: day(instant(ctx, "to")?),
    };
    match admin_call(ctx, call).await.map_err(refused)? {
        AdminReply::AnalyticsExports(days) => Reply::json(
            StatusCode::OK,
            &days
                .into_iter()
                .map(|file| ExportListing {
                    dataset: file.dataset.as_str().to_owned(),
                    date: date(file.day),
                    rows: file.rows,
                    href: format!(
                        "/api/v1/analytics/exports/{}/{}.csv",
                        file.dataset.as_str(),
                        date(file.day)
                    ),
                    parquet: format!(
                        "/api/v1/analytics/exports/{}/{}.parquet",
                        file.dataset.as_str(),
                        date(file.day)
                    ),
                })
                .collect::<Vec<_>>(),
        ),
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/analytics/exports/{dataset}/{date}.csv", tag = "analytics",
    params(
        ("dataset" = String, Path, description = "A dataset id"),
        ("date" = String, Path, description = "A closed UTC day (`2026-12-21`)"),
    ),
    responses((status = 200, description = "The day as CSV: `time`, the dataset's dimensions (ids with a `_label` column), its metrics", content_type = "text/csv")),
    security(("bearer" = []))
)]
/// One closed day of a dataset as CSV; an audited export. Needs
/// `analytics:export` (and `analytics:content` for blocked names).
pub(super) async fn export<C: Clock>(
    ctx: &mut Context<'_, C>,
    dataset: Dataset,
    day: u32,
) -> Result<Reply, Fail> {
    let needed = dataset_scope(dataset);
    if !ctx.token.may(needed) {
        return Err(scope_missing(needed));
    }
    match admin_call(ctx, AdminCall::AnalyticsExport { dataset, day })
        .await
        .map_err(refused)?
    {
        AdminReply::AnalyticsCsv(csv) => Ok(Reply::csv(csv)),
        other => Err(unexpected(&other)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/analytics/exports/{dataset}/{date}.parquet", tag = "analytics",
    params(
        ("dataset" = String, Path, description = "A dataset id"),
        ("date" = String, Path, description = "A closed UTC day (`2026-12-21`)"),
    ),
    responses((status = 200, description = "The day as Parquet: the CSV file's columns, `time` as a UTC timestamp in milliseconds, ids and texts as UTF-8, metrics as 64-bit integers", content_type = "application/vnd.apache.parquet")),
    security(("bearer" = []))
)]
/// One closed day of a dataset as Parquet; an audited export. Needs
/// `analytics:export` (and `analytics:content` for content datasets).
pub(super) async fn export_parquet<C: Clock>(
    ctx: &mut Context<'_, C>,
    dataset: Dataset,
    day: u32,
) -> Result<Reply, Fail> {
    let needed = dataset_scope(dataset);
    if !ctx.token.may(needed) {
        return Err(scope_missing(needed));
    }
    match admin_call(ctx, AdminCall::AnalyticsExportParquet { dataset, day })
        .await
        .map_err(refused)?
    {
        AdminReply::AnalyticsParquet(file) => Ok(Reply::parquet(file)),
        other => Err(unexpected(&other)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instants_parse_as_written() {
        assert_eq!(parse_rfc3339("1970-01-02"), Some(86_400));
        assert_eq!(
            parse_rfc3339("2026-12-01T00:00:00Z").map(|secs| Timestamp(secs).to_string()),
            Some("2026-12-01T00:00:00Z".to_owned())
        );
        assert_eq!(parse_rfc3339("2026-13-01"), None);
        assert_eq!(date(20_808), "2026-12-21");
    }
}
