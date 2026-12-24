//! `/api/v1/dns`: block lists, DNS rules and why a name is blocked.

use acequia_core::control::admin::{
    AdminCall, AdminReply, Change, DnsExplanation as ExplanationView, DnsListSource, DnsListView,
    DnsOutcome, DnsRuleRole, DnsRuleSpec, DnsRuleView, Effect, ScheduleSpec, Selector, Target,
};
use acequia_core::schedule::Schedule;
use acequia_core::{DnsRuleId, Id, IdKind, OrgId};
use hyper::StatusCode;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

use super::routes::{admin_call, field_id, unexpected};
use super::schema::{Page, id, time};
use super::{Context, Fail, Reply};
use crate::model::Clock;

/// A block list rules can name.
#[derive(Debug, Serialize, ToSchema)]
pub struct DnsList {
    /// Id.
    pub id: String,
    /// Name.
    pub name: String,
    /// Where it is downloaded from; `null` for an imported file.
    pub url: Option<String>,
    /// Names it blocks; `null` before its first download.
    pub names: Option<u64>,
}

impl From<DnsListView> for DnsList {
    fn from(view: DnsListView) -> Self {
        Self {
            id: id(view.id),
            name: view.list.name,
            url: match view.list.source {
                DnsListSource::Url(url) => Some(url),
                DnsListSource::File { .. } => None,
            },
            names: view.rules,
        }
    }
}

/// Whom a DNS rule names.
#[derive(Debug, Default, Serialize, Deserialize, ToSchema)]
#[serde(default, deny_unknown_fields)]
pub struct DnsWho {
    /// The whole organization.
    pub everyone: bool,
    /// Group ids.
    pub groups: Vec<String>,
    /// User ids: every device of theirs.
    pub users: Vec<String>,
    /// Device ids.
    pub devices: Vec<String>,
}

impl DnsWho {
    fn of(targets: &[Target]) -> Self {
        let mut who = Self::default();
        for target in targets {
            match *target {
                Target::Org(_) => who.everyone = true,
                Target::Group(group) => who.groups.push(id(group)),
                Target::User(user) => who.users.push(id(user)),
                Target::Device(device) => who.devices.push(id(device)),
                Target::OwnDevices | Target::Internet { .. } | Target::Shared { .. } => {}
            }
        }
        who
    }

    fn targets(&self, org: OrgId, field: &str) -> Result<Vec<Target>, Fail> {
        let mut targets = Vec::new();
        if self.everyone {
            targets.push(Target::Org(org));
        }
        targets.extend(
            ids(org, &format!("{field}.groups"), &self.groups)?
                .into_iter()
                .map(Target::Group),
        );
        targets.extend(
            ids(org, &format!("{field}.users"), &self.users)?
                .into_iter()
                .map(Target::User),
        );
        targets.extend(
            ids(org, &format!("{field}.devices"), &self.devices)?
                .into_iter()
                .map(Target::Device),
        );
        Ok(targets)
    }
}

fn ids<K: IdKind>(org: OrgId, field: &str, texts: &[String]) -> Result<Vec<Id<K>>, Fail> {
    texts
        .iter()
        .map(|text| field_id(org, field, text))
        .collect()
}

/// `block` or `allow`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum DnsEffect {
    /// Its names do not resolve.
    Block,
    /// Its names resolve whatever a rule as close or less close blocks.
    Allow,
}

/// What a DNS rule says. It names a list, a domain or public encrypted DNS.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct DnsRuleBody {
    /// 1 to 60 characters; people see it when one of its `domains` is what
    /// blocks.
    pub name: String,
    /// Block or allow.
    pub effect: DnsEffect,
    /// On or off.
    #[serde(default = "on")]
    pub enabled: bool,
    /// Whom it is for. A rule for a person or a device beats one for a
    /// group, which beats one for everyone.
    pub who: DnsWho,
    /// Whom it leaves out.
    #[serde(default)]
    pub except: DnsWho,
    /// List ids, at most 32.
    #[serde(default)]
    pub lists: Vec<String>,
    /// Domains with their subdomains, at most 200.
    #[serde(default)]
    pub domains: Vec<String>,
    /// Also block public DNS-over-HTTPS servers; blocks only.
    #[serde(default)]
    pub block_encrypted_dns: bool,
    /// Tell people with a notification when one of `domains` is what
    /// blocks; blocks only. Left out of an update, it stays as it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notify: Option<bool>,
    /// Days, hours and time zone it applies in, as
    /// `mon-fri 09:00-18:00 Europe/Madrid`; `null` for always.
    #[serde(default)]
    pub hours: Option<String>,
    /// When it ends (RFC 3339); it is then turned off.
    #[serde(default)]
    pub until: Option<String>,
}

const fn on() -> bool {
    true
}

impl DnsRuleBody {
    pub(crate) fn of(rule: DnsRuleSpec, tell: bool) -> Self {
        Self {
            name: rule.name,
            effect: match rule.effect {
                Effect::Block => DnsEffect::Block,
                Effect::Allow => DnsEffect::Allow,
            },
            enabled: rule.enabled,
            who: DnsWho::of(&rule.who.any_of),
            except: DnsWho::of(&rule.who.except),
            lists: rule.lists.into_iter().map(id).collect(),
            domains: rule.names,
            block_encrypted_dns: rule.block_doh,
            notify: Some(tell),
            hours: rule
                .schedule
                .as_ref()
                .and_then(|spec| Schedule::try_from(spec).ok())
                .map(|schedule| schedule.to_string()),
            until: rule.until.map(time),
        }
    }

    /// The change that writes it, as the rule `id` or as a new one.
    pub(super) fn change(self, org: OrgId, id: Option<DnsRuleId>) -> Result<Change, Fail> {
        let tell = self.notify;
        let rule = self.spec(org)?;
        Ok(match (tell, id) {
            (Some(tell), id) => Change::DnsRuleSave { id, rule, tell },
            (None, Some(id)) => Change::DnsRuleUpdate { id, rule },
            (None, None) => Change::DnsRuleCreate(rule),
        })
    }

    fn spec(self, org: OrgId) -> Result<DnsRuleSpec, Fail> {
        let schedule: Option<ScheduleSpec> = self
            .hours
            .map(|text| {
                text.parse::<Schedule>()
                    .map(|schedule| schedule.to_spec())
                    .map_err(|error| {
                        Fail::invalid("change.rule.hours", "invalid", error.to_string())
                    })
            })
            .transpose()?;
        let until = self
            .until
            .map(|text| {
                super::analytics::parse_rfc3339(&text).ok_or_else(|| {
                    Fail::invalid("change.rule.until", "invalid", "an RFC 3339 time")
                })
            })
            .transpose()?;
        Ok(DnsRuleSpec {
            name: self.name,
            effect: match self.effect {
                DnsEffect::Block => Effect::Block,
                DnsEffect::Allow => Effect::Allow,
            },
            enabled: self.enabled,
            who: Selector {
                any_of: self.who.targets(org, "change.rule.who")?,
                except: self.except.targets(org, "change.rule.except")?,
            },
            lists: ids(org, "change.rule.lists", &self.lists)?,
            names: self.domains,
            block_doh: self.block_encrypted_dns,
            schedule,
            until,
        })
    }
}

/// A DNS rule.
#[derive(Debug, Serialize, ToSchema)]
pub struct DnsRule {
    /// Id.
    pub id: String,
    /// What it says.
    pub rule: DnsRuleBody,
    /// It ended and was turned off.
    pub expired: bool,
    /// It applies now: on, not over, and inside its hours.
    pub active: bool,
    /// When `active` changes by itself.
    pub changes_at: Option<String>,
    /// People it is for.
    pub people: u32,
    /// Devices it is for.
    pub devices: u32,
    /// It names somebody or something that no longer exists.
    pub broken: bool,
}

impl DnsRule {
    fn of(view: DnsRuleView, telling: &[DnsRuleId]) -> Self {
        Self {
            id: id(view.id),
            rule: DnsRuleBody::of(view.rule, telling.contains(&view.id)),
            expired: view.expired,
            active: view.active,
            changes_at: view.changes_at.map(time),
            people: view.people,
            devices: view.devices,
            broken: view.broken,
        }
    }
}

/// One rule that names the domain asked about.
#[derive(Debug, Serialize, ToSchema)]
pub struct DnsExplainedRule {
    /// The rule's id.
    pub rule: String,
    /// `wins`, `beaten`, `closed` (outside its hours) or `not_for_them`.
    pub role: &'static str,
    /// The list that holds the domain; `null` when the rule itself does.
    pub list: Option<String>,
}

/// Why a domain is blocked, or is not.
#[derive(Debug, Serialize, ToSchema)]
pub struct DnsExplanation {
    /// The domain, as it was understood.
    pub domain: String,
    /// `blocked`, `allowed` (a rule lets it through) or `open` (no rule
    /// concerns it).
    pub outcome: &'static str,
    /// When that changes by itself.
    pub until: Option<String>,
    /// The rules that name it, the one that decides first.
    pub rules: Vec<DnsExplainedRule>,
    /// Lists without content on the coordinator yet, not looked at.
    pub unread_lists: Vec<String>,
}

impl From<ExplanationView> for DnsExplanation {
    fn from(view: ExplanationView) -> Self {
        Self {
            domain: view.name,
            outcome: match view.outcome {
                DnsOutcome::Open => "open",
                DnsOutcome::Allowed => "allowed",
                DnsOutcome::Blocked => "blocked",
            },
            until: view.until.map(time),
            rules: view
                .rules
                .into_iter()
                .map(|rule| DnsExplainedRule {
                    rule: id(rule.id),
                    role: match rule.role {
                        DnsRuleRole::Wins => "wins",
                        DnsRuleRole::Beaten => "beaten",
                        DnsRuleRole::Closed => "closed",
                        DnsRuleRole::NotForThem => "not_for_them",
                    },
                    list: rule.list.map(id),
                })
                .collect(),
            unread_lists: view.unread.into_iter().map(id).collect(),
        }
    }
}

#[utoipa::path(
    get, path = "/api/v1/dns/lists", tag = "dns",
    responses((status = 200, description = "Every block list", body = Page<DnsList>)),
    security(("bearer" = []))
)]
/// Block lists. Needs `rules:read`.
pub(super) async fn lists<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    match admin_call(ctx, AdminCall::DnsLists).await? {
        AdminReply::DnsLists(lists) => Reply::json(
            StatusCode::OK,
            &Page {
                items: lists.into_iter().map(DnsList::from).collect(),
                next_cursor: None,
            },
        ),
        reply => Err(unexpected(&reply)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/dns/rules", tag = "dns",
    responses((status = 200, description = "Every DNS rule, by name", body = Page<DnsRule>)),
    security(("bearer" = []))
)]
/// DNS rules and whether each applies now. Needs `rules:read`; `POST
/// /changes` edits them.
pub(super) async fn rules<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let telling = match admin_call(ctx, AdminCall::DnsRulesTelling).await? {
        AdminReply::DnsRulesTelling(telling) => telling,
        reply => return Err(unexpected(&reply)),
    };
    match admin_call(ctx, AdminCall::DnsRules).await? {
        AdminReply::DnsRules(rules) => Reply::json(
            StatusCode::OK,
            &Page {
                items: rules
                    .into_iter()
                    .map(|view| DnsRule::of(view, &telling))
                    .collect(),
                next_cursor: None,
            },
        ),
        reply => Err(unexpected(&reply)),
    }
}

#[utoipa::path(
    get, path = "/api/v1/dns/explain", tag = "dns",
    params(
        ("domain" = String, Query, description = "The domain name"),
        ("user" = Option<String>, Query, description = "A person's id; this or `device`"),
        ("device" = Option<String>, Query, description = "A device's id; this or `user`"),
    ),
    responses((status = 200, description = "What happens to the domain and which rules say so", body = DnsExplanation)),
    security(("bearer" = []))
)]
/// Why a domain is blocked for a person or a device, or is not. Needs
/// `rules:read`.
pub(super) async fn explain<C: Clock>(ctx: &mut Context<'_, C>) -> Result<Reply, Fail> {
    let org = ctx.coordinator.org_id();
    let who = match (ctx.param("user"), ctx.param("device")) {
        (Some(user), None) => Target::User(field_id(org, "user", user)?),
        (None, Some(device)) => Target::Device(field_id(org, "device", device)?),
        _ => {
            return Err(Fail::invalid(
                "user",
                "invalid",
                "either `user` or `device`",
            ));
        }
    };
    let name = ctx
        .param("domain")
        .ok_or_else(|| Fail::invalid("domain", "missing", "a domain name"))?
        .to_owned();
    match admin_call(ctx, AdminCall::DnsExplain { who, name }).await? {
        AdminReply::DnsExplanation(view) => {
            Reply::json(StatusCode::OK, &DnsExplanation::from(*view))
        }
        reply => Err(unexpected(&reply)),
    }
}
