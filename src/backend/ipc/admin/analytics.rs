//! Organization analytics over the service's relay of the admin API: the
//! coordinator's settings, queries and exports as they are.

use acequia_core::control::admin::{self as core, AdminCall, AdminReply};

use super::{Admin, unexpected};
use crate::backend::{
    AlertId, AlertSpec, AlertView, AnalyticsDomainsSpec, AnalyticsDomainsView,
    AnalyticsMoreDomainsSpec, AnalyticsMoreDomainsView, AnalyticsQuery, AnalyticsResult,
    AnalyticsSettingsSpec, AnalyticsSettingsView, Dataset, ExportDay, Pending, Submitted,
};

pub(in super::super) fn analytics_domains(admin: &Admin) -> Pending<AnalyticsDomainsView> {
    admin.run(async |a| match a.call(AdminCall::AnalyticsDomains).await? {
        AdminReply::AnalyticsDomains(view) => Ok(view),
        _ => Err(unexpected()),
    })
}

pub(in super::super) fn set_analytics_domains(
    admin: &Admin,
    spec: AnalyticsDomainsSpec,
) -> Pending<Submitted> {
    admin.run(async move |a| {
        let me = a.me().await?;
        let submitted = a
            .submit_core(core::Change::AnalyticsDomains(spec), String::new())
            .await?;
        Ok(a.submitted(&me, &submitted).await)
    })
}

pub(in super::super) fn analytics_more_domains(admin: &Admin) -> Pending<AnalyticsMoreDomainsView> {
    admin.run(
        async |a| match a.call(AdminCall::AnalyticsMoreDomains).await? {
            AdminReply::AnalyticsMoreDomains(view) => Ok(view),
            _ => Err(unexpected()),
        },
    )
}

pub(in super::super) fn set_analytics_more_domains(
    admin: &Admin,
    spec: AnalyticsMoreDomainsSpec,
) -> Pending<Submitted> {
    admin.run(async move |a| {
        let me = a.me().await?;
        let submitted = a
            .submit_core(core::Change::AnalyticsMoreDomains(spec), String::new())
            .await?;
        Ok(a.submitted(&me, &submitted).await)
    })
}

pub(in super::super) fn analytics_alerts(admin: &Admin) -> Pending<Vec<AlertView>> {
    admin.run(async |a| match a.call(AdminCall::AnalyticsAlerts).await? {
        AdminReply::AnalyticsAlerts(alerts) => Ok(alerts),
        _ => Err(unexpected()),
    })
}

pub(in super::super) fn save_analytics_alert(
    admin: &Admin,
    id: Option<AlertId>,
    spec: AlertSpec,
) -> Pending<AlertView> {
    admin.run(async move |a| {
        let call = match id {
            Some(id) => AdminCall::AnalyticsAlertUpdate { id, spec },
            None => AdminCall::AnalyticsAlertCreate(spec),
        };
        match a.call(call).await? {
            AdminReply::AnalyticsAlert(alert) => Ok(*alert),
            _ => Err(unexpected()),
        }
    })
}

pub(in super::super) fn delete_analytics_alert(admin: &Admin, id: AlertId) -> Pending<()> {
    admin.run(
        async move |a| match a.call(AdminCall::AnalyticsAlertDelete { id }).await? {
            AdminReply::Done => Ok(()),
            _ => Err(unexpected()),
        },
    )
}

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
        Ok(a.submitted(&me, &submitted).await)
    })
}
