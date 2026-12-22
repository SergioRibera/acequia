//! Organization analytics over the service's relay of the admin API: the
//! coordinator's settings, queries and exports as they are.

use acequia_core::control::admin::{self as core, AdminCall, AdminReply};

use super::{Admin, unexpected};
use crate::backend::{
    AnalyticsQuery, AnalyticsResult, AnalyticsSettingsSpec, AnalyticsSettingsView, Dataset,
    ExportDay, Pending, Submitted,
};

pub(in super::super) fn analytics_settings(admin: &Admin) -> Pending<AnalyticsSettingsView> {
    admin.run(
        async |a| match a.call(AdminCall::AnalyticsSettings).await? {
            AdminReply::AnalyticsSettings(view) => Ok(*view),
            _ => Err(unexpected()),
        },
    )
}

pub(in super::super) fn analytics_query(
    admin: &Admin,
    query: AnalyticsQuery,
) -> Pending<AnalyticsResult> {
    admin.run(
        async move |a| match a.call(AdminCall::AnalyticsQuery(query)).await? {
            AdminReply::AnalyticsResult(result) => Ok(*result),
            _ => Err(unexpected()),
        },
    )
}

pub(in super::super) fn analytics_exports(
    admin: &Admin,
    dataset: Dataset,
    from_day: u32,
    to_day: u32,
) -> Pending<Vec<ExportDay>> {
    admin.run(async move |a| {
        match a
            .call(AdminCall::AnalyticsExports {
                dataset,
                from_day,
                to_day,
            })
            .await?
        {
            AdminReply::AnalyticsExports(days) => Ok(days),
            _ => Err(unexpected()),
        }
    })
}

pub(in super::super) fn analytics_export(
    admin: &Admin,
    dataset: Dataset,
    day: u32,
) -> Pending<String> {
    admin.run(
        async move |a| match a.call(AdminCall::AnalyticsExport { dataset, day }).await? {
            AdminReply::AnalyticsCsv(csv) => Ok(csv),
            _ => Err(unexpected()),
        },
    )
}

pub(in super::super) fn set_analytics(
    admin: &Admin,
    spec: AnalyticsSettingsSpec,
) -> Pending<Submitted> {
    admin.run(async move |a| {
        let me = a.me().await?;
        let submitted = a
            .submit_core(core::Change::AnalyticsSettings(spec), String::new())
            .await?;
        Ok(a.submitted(&me, &submitted))
    })
}
