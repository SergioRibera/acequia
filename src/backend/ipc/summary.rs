//! What a change did, in the app's words. The coordinator writes an
//! English summary next to every version and request; the app tells the
//! same change from its typed form, with the names it knows.

use acequia_i18n::t;
use std::collections::HashMap;

use acequia_core::RuleId;
use acequia_core::control::admin::{self as core, Change, Member};

use super::state::Directory;

/// Names of rules by id, for changes that only carry the id.
pub(super) type RuleNames = HashMap<RuleId, String>;

/// The name in the coordinator's summary of a change that carries only an
/// id: what follows `verb`, without the full stop.
fn named<'a>(summary: &'a str, verb: &str) -> &'a str {
    let name = summary.strip_prefix(verb).unwrap_or(summary);
    name.strip_suffix('.').unwrap_or(name)
}

/// The Spanish summary of `change`; `fallback` (the coordinator's) when
/// none fits.
pub(super) fn describe(
    change: Option<&Change>,
    dir: &Directory,
    rules: &RuleNames,
    fallback: &str,
) -> String {
    let rule_named = |id: &RuleId| {
        rules.get(id).map_or_else(
            || t!("backend-rule-2").to_owned(),
            |name| t!("backend-rule-3", name = name),
        )
    };
    let Some(change) = change else {
        return fallback.to_owned();
    };
    match change {
        Change::RuleCreate(spec) => t!("backend-created-rule", spec = spec.name),
        // The coordinator stores a creation as an update of the id drawn
        // at submission; only its own summary tells them apart.
        Change::RuleUpdate { rule, .. } if fallback.starts_with("Created ") => {
            t!("backend-created-rule-2", rule = rule.name)
        }
        Change::RuleUpdate { rule, .. } => t!("backend-edited-rule", rule = rule.name),
        Change::RuleDelete { id } => t!("backend-deleted-3", value = rule_named(id)),
        Change::RuleEnable { id, enabled: true } => t!("backend-turned-on", value = rule_named(id)),
        Change::RuleEnable { id, enabled: false } => {
            t!("backend-turned-off", value = rule_named(id))
        }
        Change::DnsProfileAssign { group, profile } => {
            if profile.is_some() {
                t!(
                    "backend-changed-dns-profile-of",
                    value = dir.group_name(*group)
                )
            } else {
                t!(
                    "backend-removed-dns-filter-of",
                    value = dir.group_name(*group)
                )
            }
        }
        Change::DnsAllowedDomains { group, domains } => t!(
            "backend-left-allowed-in",
            value = t!(
                "count-domains",
                count = u64::try_from(domains.len()).unwrap_or(u64::MAX)
            ),
            value2 = dir.group_name(*group)
        ),
        Change::DnsRuleCreate(rule) => t!("backend-added-dns-rule", rule = rule.name),
        // As with lists.
        Change::DnsRuleUpdate { rule, .. } if fallback.starts_with("Added ") => {
            t!("backend-added-dns-rule", rule = rule.name)
        }
        Change::DnsRuleUpdate { rule, .. } | Change::DnsRuleSave { rule, .. } => {
            t!("backend-edited-dns-rule", rule = rule.name)
        }
        Change::DnsRuleDelete { .. } => t!(
            "backend-deleted-dns-rule",
            rule = named(fallback, "Deleted the DNS rule ")
        ),
        Change::DnsRuleEnable { enabled: true, .. } => t!(
            "backend-turned-on-dns-rule",
            rule = named(fallback, "Turned on the DNS rule ")
        ),
        Change::DnsRuleEnable { enabled: false, .. } => t!(
            "backend-turned-off-dns-rule",
            rule = named(fallback, "Turned off the DNS rule ")
        ),
        Change::DnsListCreate(list) => t!("backend-added-dns-list", list = list.name),
        // Stored like rule creations: only the coordinator's own summary
        // tells an addition from an edit.
        Change::DnsListUpdate { list, .. } if fallback.starts_with("Added ") => {
            t!("backend-added-dns-list", list = list.name)
        }
        Change::DnsListUpdate { list, .. } => t!("backend-edited-dns-list", list = list.name),
        Change::DnsListDelete { .. } => t!("backend-deleted-dns-list").to_owned(),
        Change::DnsGroupLists { group, filter } if filter.lists.is_empty() => t!(
            "backend-removed-dns-filter-of",
            value = dir.group_name(*group)
        ),
        Change::DnsGroupLists { group, filter } => t!(
            "backend-changed-dns-lists-of",
            group = dir.group_name(*group),
            count = filter.lists.len()
        ),
        Change::ExitNodeApprove {
            device,
            approve: true,
        } => t!(
            "backend-approved-exit-node",
            value = dir.device_name(*device)
        ),
        Change::ExitNodeApprove {
            device,
            approve: false,
        } => t!(
            "backend-rejected-exit-node",
            value = dir.device_name(*device)
        ),
        Change::ShareCreate(share) => t!(
            "backend-shared-with",
            value = dir.group_name(share.group),
            partner_domain = share.partner_domain
        ),
        Change::ShareUpdate { share, .. } => {
            t!(
                "backend-edited-what-s-shared-with",
                partner_domain = share.partner_domain
            )
        }
        Change::ShareEnable { enabled: true, .. } => t!("backend-turned-on-share").to_owned(),
        Change::ShareEnable { enabled: false, .. } => t!("backend-paused-share").to_owned(),
        Change::ShareDelete { .. } => t!("backend-stopped-sharing-group").to_owned(),
        Change::Restore { version } => t!("backend-took-rules-back-to-v", version = version),
        Change::Undo { version } => t!("backend-undid-v", version = version),
        Change::RoleSet { user, role, member } => {
            let role = super::admin::app_role(*role).label();
            let user = dir.user_name(*user);
            if *member {
                t!("backend-gave-role", user = user, role = role)
            } else {
                t!("backend-took-role-from", user = user, role = role)
            }
        }
        Change::Membership {
            group,
            member,
            join,
        } => {
            let who = match member {
                Member::User(user) => dir.user_name(*user),
                Member::Device(device) => dir.device_name(*device),
                Member::Group(nested) => t!("backend-group", value = dir.group_name(*nested)),
            };
            let group = dir.group_name(*group);
            if *join {
                t!("backend-added-to", who = who, group = group)
            } else {
                t!("backend-removed-from", who = who, group = group)
            }
        }
        Change::TokenCreate(spec) => t!("backend-created-token", spec = spec.name),
        Change::WebhookCreate(spec) => t!("backend-created-webhook", spec = spec.name),
        Change::WebhookUpdate { changes, .. } => changes.name.as_ref().map_or_else(
            || t!("backend-edited-webhook").to_owned(),
            |name| t!("backend-edited-webhook-2", name = name),
        ),
        Change::AnalyticsSettings(spec) => t!(
            "backend-changed-analytics",
            level = crate::backend::types::level_text(spec.dns)
        ),
        Change::Reauthentication(spec) if spec.enabled() => {
            t!("backend-asks-devices-to-prove", days = spec.period_days)
        }
        Change::Reauthentication(_) => t!("backend-stopped-asking-devices").to_owned(),
        Change::AnalyticsDomains(_) | Change::AnalyticsMoreDomains(_) => {
            t!("backend-changed-analytics-domains").to_owned()
        }
    }
}

/// The note of a version, unless it is the coordinator's own label for
/// changes made with its command line.
pub(super) fn note(note: &str) -> Option<String> {
    (!note.is_empty() && note != OPERATOR_NOTE).then(|| note.to_owned())
}

/// What the coordinator writes as the note of changes applied with its
/// command line.
const OPERATOR_NOTE: &str = "applied with the coordinator CLI";

/// Rule names of a rule list, by id.
pub(super) fn rule_names(rules: &[core::RuleSummary]) -> RuleNames {
    rules
        .iter()
        .filter_map(|summary| match &summary.rule {
            core::RuleView::Visual { id, rule } => Some((*id, rule.name.clone())),
            core::RuleView::Advanced { id, name, .. } => id.zip(name.clone()),
        })
        .collect()
}
