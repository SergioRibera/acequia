//! The organization's DNS rules, over the control session.

use acequia_core::DnsRuleId;
use acequia_core::control::admin::{self as core, AdminCall, AdminReply, DnsRuleSpec};

use super::super::convert::Names;
use super::{Admin, unexpected, unknown};
use crate::backend::types::{
    DnsExplained, DnsExplainedRule, DnsFilterLockForm, DnsFilterLockInfo, DnsRule, DnsRuleForm,
    DnsRuleReach, Effect, Submitted, Target,
};
use crate::backend::{BackendError, Pending};

impl Names<'_> {
    fn dns_rule(&mut self, view: &core::DnsRuleView, telling: &[DnsRuleId]) -> DnsRule {
        let rule = &view.rule;
        DnsRule {
            id: view.id,
            form: DnsRuleForm {
                name: rule.name.clone(),
                effect: match rule.effect {
                    core::Effect::Allow => Effect::Allow,
                    core::Effect::Block => Effect::Block,
                },
                enabled: rule.enabled,
                who: self.selector(&rule.who),
                lists: rule.lists.clone(),
                names: rule.names.clone(),
                block_doh: rule.block_doh,
                schedule: rule.schedule.as_ref().map(Into::into),
                until: rule.until,
                tell: telling.contains(&view.id),
            },
            expired: view.expired,
            active: view.active,
            changes_at: view.changes_at,
            people: view.people,
            devices: view.devices,
            broken: view.broken,
        }
    }

    fn dns_rule_back(&self, form: DnsRuleForm) -> DnsRuleSpec {
        DnsRuleSpec {
            name: form.name,
            effect: match form.effect {
                Effect::Allow => core::Effect::Allow,
                Effect::Block => core::Effect::Block,
            },
            enabled: form.enabled,
            who: self.selector_back(&form.who),
            lists: form.lists,
            names: form.names,
            block_doh: form.block_doh,
            schedule: form.schedule.map(|schedule| schedule.to_spec()),
            until: form.until,
        }
    }
}

impl Admin {
    async fn filter_lock_info(&self, reply: AdminReply) -> Result<DnsFilterLockInfo, BackendError> {
        let AdminReply::DnsFilterLock(view) = reply else {
            return Err(unexpected());
        };
        Ok(self
            .names(None, |n| DnsFilterLockInfo {
                form: DnsFilterLockForm {
                    enabled: view.lock.enabled,
                    who: n.selector(&view.lock.who),
                },
                people: view.people,
                devices: view.devices,
            })
            .await)
    }

    pub(super) async fn dns_rule_views(&self) -> Result<Vec<core::DnsRuleView>, BackendError> {
        match self.call(AdminCall::DnsRules).await? {
            AdminReply::DnsRules(rules) => Ok(rules),
            _ => Err(unexpected()),
        }
    }

    /// The rules that tell; none with a coordinator that knows no such
    /// thing.
    async fn dns_rules_telling(&self) -> Result<Vec<DnsRuleId>, BackendError> {
        match self.call(AdminCall::DnsRulesTelling).await {
            Ok(AdminReply::DnsRulesTelling(telling)) => Ok(telling),
            Ok(_) => Err(unexpected()),
            Err(error) => {
                log::debug!("which DNS rules tell was not read: {error:?}");
                Ok(Vec::new())
            }
        }
    }

    async fn dns_rule_change(
        &self,
        id: Option<DnsRuleId>,
        form: DnsRuleForm,
    ) -> Result<core::Change, BackendError> {
        self.directory().await?;
        let org = self.me().await?.device.org();
        let tell = form.tell && form.blocks_names();
        let told = match id {
            Some(id) => self.dns_rules_telling().await?.contains(&id),
            None => false,
        };
        let rule = self
            .names(Some(org), |n| n.dns_rule_back(form.clone()))
            .await;
        Ok(match id {
            // Plain changes otherwise: any coordinator takes them.
            id if tell || told => core::Change::DnsRuleSave { id, rule, tell },
            Some(id) => core::Change::DnsRuleUpdate { id, rule },
            None => core::Change::DnsRuleCreate(rule),
        })
    }

    async fn submit_rule(
        &self,
        change: core::Change,
        note: String,
    ) -> Result<Submitted, BackendError> {
        let me = self.me().await?;
        let submitted = self.submit_core(change, note).await?;
        Ok(self.submitted(&me, &submitted).await)
    }
}

pub(in super::super) fn dns_rules(admin: &Admin) -> Pending<Vec<DnsRule>> {
    admin.run(async |a| {
        a.directory().await?;
        let views = a.dns_rule_views().await?;
        let telling = a.dns_rules_telling().await?;
        Ok(a.names(None, |n| {
            views
                .iter()
                .map(|view| n.dns_rule(view, &telling))
                .collect()
        })
        .await)
    })
}

pub(in super::super) fn dns_filter_lock(admin: &Admin) -> Pending<DnsFilterLockInfo> {
    admin.run(async |a| {
        a.directory().await?;
        let reply = a.call(AdminCall::DnsFilterLock).await?;
        a.filter_lock_info(reply).await
    })
}

pub(in super::super) fn set_dns_filter_lock(
    admin: &Admin,
    form: DnsFilterLockForm,
) -> Pending<DnsFilterLockInfo> {
    admin.run(async move |a| {
        a.directory().await?;
        let org = a.me().await?.device.org();
        let who = a.names(Some(org), |n| n.selector_back(&form.who)).await;
        let lock = core::DnsFilterLockSpec {
            enabled: form.enabled,
            who,
        };
        let reply = a.call(AdminCall::DnsFilterLockSet { lock }).await?;
        a.filter_lock_info(reply).await
    })
}

pub(in super::super) fn preview_dns_rule(
    admin: &Admin,
    id: Option<DnsRuleId>,
    form: DnsRuleForm,
) -> Pending<DnsRuleReach> {
    admin.run(async move |a| {
        let change = a.dns_rule_change(id, form).await?;
        match a
            .call(AdminCall::Preview {
                change,
                base_version: a.me().await?.policy_version,
            })
            .await?
        {
            AdminReply::Preview(preview) => Ok(DnsRuleReach {
                devices: preview.impact.updated_nodes,
                needs_approval: preview.needs_approval,
            }),
            _ => Err(unexpected()),
        }
    })
}

pub(in super::super) fn save_dns_rule(
    admin: &Admin,
    id: Option<DnsRuleId>,
    form: DnsRuleForm,
    note: String,
) -> Pending<Submitted> {
    admin.run(async move |a| {
        let change = a.dns_rule_change(id, form).await?;
        a.submit_rule(change, note).await
    })
}

pub(in super::super) fn turn_dns_rule(
    admin: &Admin,
    id: DnsRuleId,
    enabled: bool,
) -> Pending<Submitted> {
    admin.run(async move |a| {
        a.directory().await?;
        a.submit_rule(core::Change::DnsRuleEnable { id, enabled }, String::new())
            .await
    })
}

pub(in super::super) fn delete_dns_rule(admin: &Admin, id: DnsRuleId) -> Pending<Submitted> {
    admin.run(async move |a| {
        a.directory().await?;
        a.submit_rule(core::Change::DnsRuleDelete { id }, String::new())
            .await
    })
}

pub(in super::super) fn explain_dns(
    admin: &Admin,
    who: Target,
    name: String,
) -> Pending<DnsExplained> {
    admin.run(async move |a| {
        a.directory().await?;
        let who = a
            .names(None, |n| n.target_back(&who))
            .await
            .ok_or_else(unknown)?;
        let AdminReply::DnsExplanation(found) = a.call(AdminCall::DnsExplain { who, name }).await?
        else {
            return Err(unexpected());
        };
        let views = a.dns_rule_views().await?;
        let telling = a.dns_rules_telling().await?;
        let AdminReply::DnsLists(lists) = a.call(AdminCall::DnsLists).await? else {
            return Err(unexpected());
        };
        let list_name = |id| {
            lists
                .iter()
                .find(|list| list.id == id)
                .map(|list| list.list.name.clone())
        };
        Ok(a.names(None, |n| DnsExplained {
            who: n.target(&found.who),
            name: found.name.clone(),
            outcome: found.outcome,
            until: found.until,
            rules: found
                .rules
                .iter()
                .filter_map(|explained| {
                    // Deleted between both answers: nothing to show of it.
                    let view = views.iter().find(|view| view.id == explained.id)?;
                    Some(DnsExplainedRule {
                        rule: n.dns_rule(view, &telling),
                        role: explained.role,
                        list: explained.list.and_then(list_name),
                    })
                })
                .collect(),
            unread: found
                .unread
                .iter()
                .filter_map(|id| list_name(*id))
                .collect(),
        })
        .await)
    })
}
