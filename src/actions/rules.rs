//! What administrators decide about who reaches what: access rules, the
//! changes that wait for another administrator, exit nodes and the DNS
//! filter of the organization.

use app_actions::{Error, PassedFile};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};

use super::find::rule_label;
use super::member::ExitNode;
use super::{Answer, Kind, Nothing, Runner, content, view};
use crate::backend::{
    BackendError, Change, ChangeRequest, Condition, DNS_LIST_FILE_MAX, DnsFilterLockForm, DnsList,
    DnsListSource, DnsListSpec, DnsOutcome, DnsRule, DnsRuleForm, DnsRuleRole, Effect,
    ExitApproval, HistoryFilter, Impact, Mailbox, Moment, PickScope, PickedText, PortRange,
    PostureCheck, Protocol, RequestDetail, RequestId, RequestStatus, Rule as AccessRule,
    RuleFilter, RuleId, RuleKind, Schedule, Selector, Submitted, Verdict, app_version, domain_of,
    iso, parse_time,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    #[serde(default)]
    query: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RuleName {
    rule: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rule {
    rule: String,
    #[serde(default)]
    note: String,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum EffectName {
    Allow,
    Block,
}

impl From<EffectName> for Effect {
    fn from(name: EffectName) -> Self {
        match name {
            EffectName::Allow => Self::Allow,
            EffectName::Block => Self::Block,
        }
    }
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Requirement {
    SystemUpToDate,
    DiskEncrypted,
    ScreenLock,
    Firewall,
    AcequiaVersion,
}

impl From<Requirement> for PostureCheck {
    fn from(name: Requirement) -> Self {
        match name {
            Requirement::SystemUpToDate => Self::OsCurrent,
            Requirement::DiskEncrypted => Self::DiskEncrypted,
            Requirement::ScreenLock => Self::ScreenLock,
            Requirement::Firewall => Self::Firewall,
            Requirement::AcequiaVersion => Self::ClientVersion,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hours {
    days: Vec<String>,
    from: String,
    to: String,
    zone: Option<String>,
}

/// Tells an argument that is `null`, which takes something away, from one
/// that is not there.
#[expect(
    clippy::option_option,
    reason = "left out, taken away and given are three things"
)]
fn given<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::deserialize(deserializer).map(Some)
}

/// The parts of a rule to set; `create-rule` needs `who` and `reaches`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RuleParts {
    /// The one to change.
    rule: Option<String>,
    name: Option<String>,
    description: Option<String>,
    effect: Option<EffectName>,
    who: Option<Vec<String>>,
    who_except: Option<Vec<String>>,
    reaches: Option<Vec<String>>,
    reaches_except: Option<Vec<String>>,
    ports: Option<Vec<String>>,
    #[expect(
        clippy::option_option,
        reason = "left out, taken away and given are three things"
    )]
    #[serde(default, deserialize_with = "given")]
    schedule: Option<Option<Hours>>,
    requires: Option<Vec<Requirement>>,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Reach {
    from: String,
    to: String,
    port: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ChangeBox {
    #[serde(rename = "box")]
    mailbox: Option<BoxName>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum BoxName {
    ToApprove,
    Mine,
    Closed,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ChangeReference {
    change: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ChangeDecision {
    change: String,
    /// Shown to whoever allows the action: a reference says nothing.
    summary: String,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Version {
    version: u64,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct HistoryOf {
    rule: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewDnsList {
    name: String,
    url: Option<String>,
    file: Option<String>,
    #[serde(default)]
    reason: String,
    format: Option<ListFormat>,
    #[serde(default)]
    notify: bool,
    #[serde(default = "yes")]
    people_may_ask: bool,
}

const fn yes() -> bool {
    true
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum ListFormat {
    Hosts,
    Domains,
    Adblock,
}

impl From<ListFormat> for acequia_core::BlocklistFormat {
    fn from(name: ListFormat) -> Self {
        match name {
            ListFormat::Hosts => Self::Hosts,
            ListFormat::Domains => Self::Domains,
            ListFormat::Adblock => Self::Adblock,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ListName {
    list: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewDnsRule {
    name: String,
    effect: EffectName,
    who: Vec<String>,
    #[serde(default)]
    who_except: Vec<String>,
    #[serde(default)]
    lists: Vec<String>,
    #[serde(default)]
    names: Vec<String>,
    #[serde(default)]
    block_browser_dns: bool,
    schedule: Option<Hours>,
    until: Option<String>,
    #[serde(default)]
    tell_people: bool,
    #[serde(default)]
    note: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DnsRuleName {
    rule: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DnsQuestion {
    who: String,
    name: String,
}

fn port(text: &str) -> Result<PortRange, Error> {
    let wrong = || {
        Error::InvalidArguments(format!(
            "'{text}' is not like tcp/22, udp/1000-2000 or icmp"
        ))
    };
    if text == "icmp" {
        return Ok(PortRange {
            protocol: Protocol::Icmp,
            from: 0,
            to: 0,
        });
    }
    let (protocol, range) = text.split_once('/').ok_or_else(wrong)?;
    let protocol = match protocol {
        "tcp" => Protocol::Tcp,
        "udp" => Protocol::Udp,
        _ => return Err(wrong()),
    };
    let (from, to) = range.split_once('-').unwrap_or((range, range));
    let number = |text: &str| {
        text.parse::<u16>()
            .ok()
            .filter(|port| *port > 0)
            .map(u32::from)
            .ok_or_else(wrong)
    };
    let (from, to) = (number(from)?, number(to)?);
    if from > to {
        return Err(wrong());
    }
    Ok(PortRange { protocol, from, to })
}

impl Hours {
    fn schedule(self, device_zone: &str) -> Result<Schedule, Error> {
        let mut days = [false; 7];
        for name in &self.days {
            let day = view::DAYS
                .iter()
                .position(|day| day == name)
                .ok_or_else(|| {
                    Error::InvalidArguments(format!(
                        "'{name}' is none of {}",
                        view::DAYS.join(", ")
                    ))
                })?;
            days[day] = true;
        }
        let time = |text: &str| {
            let (hour, minute) = text.split_once(':')?;
            let (hour, minute) = (hour.parse().ok()?, minute.parse().ok()?);
            (hour < 24 && minute < 60).then_some((hour, minute))
        };
        let read = |text: &str| {
            time(text).ok_or_else(|| Error::InvalidArguments(format!("'{text}' is not like 09:30")))
        };
        Ok(Schedule {
            days,
            from: read(&self.from)?,
            to: read(&self.to)?,
            zone: self.zone.unwrap_or_else(|| device_zone.to_owned()),
        })
    }
}

fn impact(impact: &Impact) -> Value {
    json!({
        "devices_gaining_access": impact.gain,
        "devices_losing_access": impact.lose,
        "connected_devices_losing_access": impact.connected_losing,
    })
}

const fn status(status: RequestStatus) -> &'static str {
    match status {
        RequestStatus::Pending => "waiting",
        RequestStatus::Approved => "approved",
        RequestStatus::Rejected => "rejected",
        RequestStatus::Withdrawn => "withdrawn",
        RequestStatus::Expired => "expired",
        RequestStatus::Stale => "outdated",
    }
}

impl Runner {
    fn zone(&self) -> String {
        self.backend.clock().zone().to_owned()
    }

    pub(super) async fn rules(&self, wanted: Query) -> Result<Answer, Error> {
        let found = self
            .backend
            .rules_list(RuleFilter::All, wanted.query)
            .await?;
        Ok(Answer::list("rules", &found.rules, |rule| {
            (rule_label(rule), view::rule(rule))
        }))
    }

    pub(super) async fn rule(&self, wanted: RuleName) -> Result<Answer, Error> {
        let found = self.rule_called(&wanted.rule).await?;
        let rule = self.backend.rule(found.id).await?;
        Ok(Answer::said(view::rule_sentence(&rule)).with(view::rule(&rule)))
    }

    /// Sends a change the way the editor does: checked first, so that what is
    /// wrong with it is said field by field.
    async fn submit(&self, change: Change, note: String) -> Result<Submitted, Error> {
        let preview = self.backend.changes_preview(change.clone()).await?;
        if !preview.errors.is_empty() {
            return Err(BackendError::Invalid(preview.errors).into());
        }
        Ok(self.backend.changes_submit(change, note).await?)
    }

    async fn apply(&self, mut rule: AccessRule, parts: RuleParts) -> Result<AccessRule, Error> {
        if let Some(name) = parts.name {
            rule.name = name;
        }
        if let Some(description) = parts.description {
            rule.description = description;
        }
        if let Some(effect) = parts.effect {
            rule.effect = effect.into();
        }
        for (names, scope, targets) in [
            (parts.who, PickScope::Who, &mut rule.who.any_of),
            (parts.who_except, PickScope::Who, &mut rule.who.except),
            (parts.reaches, PickScope::Reaches, &mut rule.reaches.any_of),
            (
                parts.reaches_except,
                PickScope::Reaches,
                &mut rule.reaches.except,
            ),
        ] {
            if let Some(names) = names {
                *targets = self.selector(&names, &[], scope).await?.any_of;
            }
        }
        if let Some(ports) = parts.ports {
            rule.ports = ports
                .iter()
                .map(|text| port(text))
                .collect::<Result<_, _>>()?;
        }
        if let Some(schedule) = parts.schedule {
            rule.schedule = schedule
                .map(|hours| hours.schedule(&self.zone()))
                .transpose()?;
        }
        if let Some(requires) = parts.requires {
            rule.requires = requires.into_iter().map(Into::into).collect();
        }
        Ok(rule)
    }

    pub(super) async fn create_rule(&self, mut parts: RuleParts) -> Result<Submitted, Error> {
        if parts.rule.is_some() {
            return Err(Error::InvalidArguments(
                "'rule' names one to change, and this creates one".to_owned(),
            ));
        }
        if parts.who.is_none() || parts.reaches.is_none() {
            return Err(Error::InvalidArguments(
                "'who' and 'reaches' are needed".to_owned(),
            ));
        }
        let note = std::mem::take(&mut parts.note);
        let blank = AccessRule {
            id: RuleId(0),
            name: String::new(),
            description: String::new(),
            effect: Effect::Allow,
            enabled: true,
            who: Selector::default(),
            reaches: Selector::default(),
            ports: Vec::new(),
            schedule: None,
            requires: Vec::new(),
            client_version: app_version(),
            kind: RuleKind::Visual,
            source: None,
            version: 0,
            devices: 0,
            pending: None,
            error: None,
        };
        let rule = self.apply(blank, parts).await?;
        self.submit(Change::RuleCreate(Box::new(rule)), note).await
    }

    pub(super) async fn change_rule(&self, mut parts: RuleParts) -> Result<Submitted, Error> {
        let name = parts
            .rule
            .take()
            .ok_or_else(|| Error::InvalidArguments("'rule' is missing".to_owned()))?;
        let note = std::mem::take(&mut parts.note);
        let found = self.rule_called(&name).await?;
        let before = self.backend.rule(found.id).await?;
        if before.kind == RuleKind::Advanced {
            return Err(Error::Failed(format!(
                "'{name}' is written by hand and cannot be changed this way"
            )));
        }
        let after = self.apply(before.clone(), parts).await?;
        if after == before {
            return Err(Error::InvalidArguments("that changes nothing".to_owned()));
        }
        let change = Change::RuleUpdate {
            before: Box::new(before),
            after: Box::new(after),
        };
        self.submit(change, note).await
    }

    pub(super) async fn turn_rule(&self, wanted: Rule, on: bool) -> Result<Submitted, Error> {
        let rule = Box::new(self.rule_called(&wanted.rule).await?);
        let change = Change::RuleEnable { rule, enabled: on };
        self.submit(change, wanted.note).await
    }

    pub(super) async fn delete_rule(&self, wanted: Rule) -> Result<Submitted, Error> {
        let rule = self.rule_called(&wanted.rule).await?;
        self.submit(Change::RuleDelete(Box::new(rule)), wanted.note)
            .await
    }

    pub(super) async fn explain(&self, wanted: Reach) -> Result<Answer, Error> {
        let from = self.device_called(&wanted.from).await?.id;
        let to = self.device_called(&wanted.to).await?.id;
        let found = self
            .backend
            .explain(from, to, wanted.port, Moment::Now)
            .await?;
        let verdict = match found.verdict {
            Verdict::Allowed => "allowed",
            Verdict::BlockedByRule => "blocked-by-rule",
            Verdict::NoRule => "no-rule-allows-it",
            Verdict::NotNow => "not-at-this-time",
        };
        let conditions: Vec<Value> = found
            .conditions
            .iter()
            .map(|condition| match condition {
                Condition::Met(text) => json!({"met": true, "text": text}),
                Condition::OutsideSchedule(text) | Condition::Unmet(text) => {
                    json!({"met": false, "text": text})
                }
            })
            .collect();
        let labels = |rules: &[AccessRule]| rules.iter().map(rule_label).collect::<Vec<_>>();
        Ok(Answer::said(found.summary.clone()).with(json!({
            "verdict": verdict,
            "summary": found.summary,
            "deciding_rules": labels(&found.deciding),
            "overridden_rules": labels(&found.overridden),
            "conditions": conditions,
        })))
    }

    fn change_view(&self, change: &ChangeRequest, revision: Option<u64>) -> Value {
        json!({
            "change": self.reference(Kind::Change, change.id.0, revision),
            "summary": change.summary,
            "author": change.author,
            "yours": change.mine,
            "seconds_ago": change.when.0,
            "state": status(change.status),
            "devices_gaining_access": change.gain,
            "devices_losing_access": change.lose,
        })
    }

    pub(super) async fn changes(&self, wanted: ChangeBox) -> Result<Answer, Error> {
        let mailbox = match wanted.mailbox {
            None | Some(BoxName::ToApprove) => Mailbox::ToApprove,
            Some(BoxName::Mine) => Mailbox::Mine,
            Some(BoxName::Closed) => Mailbox::Closed,
        };
        let found = self.backend.requests_list(mailbox).await?;
        Ok(Answer::list("changes", &found, |change| {
            (
                format!("{}: {}", change.author, change.summary),
                self.change_view(change, None),
            )
        }))
    }

    pub(super) async fn change(&self, wanted: ChangeReference) -> Result<Answer, Error> {
        let id = RequestId(self.referred(Kind::Change, &wanted.change)?.id);
        let detail = self.backend.request(id).await?;
        let mut data = self.change_view(&detail.request, Some(detail.revision));
        let differences: Vec<Value> = detail
            .diff
            .iter()
            .map(|row| json!({"field": row.field, "before": row.before, "after": row.after}))
            .collect();
        data["note"] = json!(detail.note);
        data["differences"] = json!(differences);
        data["impact"] = impact(&detail.impact);
        data["rule"] = json!(detail.change.rule().map(view::rule));
        data["decided_by"] = json!(detail.decided_by);
        data["reason"] = json!(detail.reason);
        Ok(Answer::said(detail.request.summary).with(data))
    }

    /// The change `wanted` names, with the revision its reader saw, once its
    /// summary is the one the person was shown.
    async fn reviewed(&self, wanted: &ChangeDecision) -> Result<(RequestDetail, u64), Error> {
        let reference = self.referred(Kind::Change, &wanted.change)?;
        let revision = reference.revision.ok_or_else(|| {
            Error::InvalidArguments("take the reference from show-change".to_owned())
        })?;
        let detail = self.backend.request(RequestId(reference.id)).await?;
        if detail.request.summary != wanted.summary {
            return Err(Error::InvalidArguments(format!(
                "the summary of that change is '{}'",
                detail.request.summary
            )));
        }
        Ok((detail, revision))
    }

    pub(super) async fn approve_change(&self, wanted: ChangeDecision) -> Result<Answer, Error> {
        if !wanted.reason.is_empty() {
            return Err(Error::InvalidArguments(
                "an approval takes no reason".to_owned(),
            ));
        }
        let (detail, revision) = self.reviewed(&wanted).await?;
        let version = self
            .backend
            .approve_request(detail.request.id, revision)
            .await?;
        Ok(Answer::default().with(json!({"version": version})))
    }

    pub(super) async fn reject_change(&self, wanted: ChangeDecision) -> Result<Answer, Error> {
        let (detail, revision) = self.reviewed(&wanted).await?;
        self.backend
            .reject_request(detail.request.id, revision, wanted.reason)
            .await?;
        Ok(Answer::default())
    }

    pub(super) async fn withdraw_change(&self, wanted: ChangeDecision) -> Result<Answer, Error> {
        let (detail, _) = self.reviewed(&wanted).await?;
        self.backend.withdraw_request(detail.request.id).await?;
        Ok(Answer::default())
    }

    pub(super) async fn history(&self, wanted: HistoryOf) -> Result<Answer, Error> {
        let filter = match wanted.rule {
            Some(name) => HistoryFilter::Rule(self.rule_called(&name).await?.id),
            None => HistoryFilter::All,
        };
        let page = self.backend.history(filter, None).await?;
        let answer = Answer::list("versions", &page.items, |version| {
            let data = json!({
                "version": version.version,
                "author": version.author,
                "when": version.when,
                "summary": version.summary,
                "approved_by": version.approver,
                "note": version.note,
                "current": version.current,
            });
            (format!("{}: {}", version.version, version.summary), data)
        });
        Ok(answer.more(page.more))
    }

    pub(super) async fn undo(&self, wanted: Version) -> Result<Submitted, Error> {
        let change = Change::Undo {
            version: wanted.version,
        };
        self.submit(change, wanted.note).await
    }

    pub(super) async fn restore(&self, wanted: Version) -> Result<Submitted, Error> {
        let change = Change::Restore {
            version: wanted.version,
        };
        self.submit(change, wanted.note).await
    }

    pub(super) async fn all_exit_nodes(&self, _: Nothing) -> Result<Answer, Error> {
        let exits = self.backend.exit_node_admin().await?;
        Ok(Answer::list("exit_nodes", &exits, |exit| {
            let approval = match exit.approval {
                ExitApproval::Pending => "waiting",
                ExitApproval::Approved => "approved",
                ExitApproval::Rejected => "rejected",
            };
            let data = json!({
                "name": exit.name,
                "detail": exit.detail,
                "approval": approval,
                "online": exit.online,
                "latency_ms": exit.latency_ms,
                "people_using_it": exit.users_now,
                "rules": exit.rules,
            });
            (exit.name.clone(), data)
        }))
    }

    pub(super) async fn decide_exit(
        &self,
        wanted: ExitNode,
        approve: bool,
    ) -> Result<Submitted, Error> {
        let exit = self.exit_called(&wanted.exit_node).await?;
        Ok(self.backend.decide_exit_node(exit.device, approve).await?)
    }

    pub(super) async fn dns_lists(&self, _: Nothing) -> Result<Answer, Error> {
        let lists = self.backend.dns_lists().await?;
        Ok(Answer::list("lists", &lists, |list: &DnsList| {
            let source = match &list.spec.source {
                DnsListSource::Url(url) => json!({"url": url}),
                DnsListSource::File { name, .. } => json!({"file": name}),
            };
            let used_by: Vec<&str> = list.used_by.iter().map(|(_, name)| name.as_str()).collect();
            let data = json!({
                "name": list.spec.name,
                "reason": list.spec.reason,
                "source": source,
                "names": list.rules,
                "changed_seconds_ago": view::seconds(list.changed),
                "download_failed": list.problem.is_some(),
                "used_by_rules": used_by,
                "notifies": list.spec.notify,
                "people_may_ask": list.spec.requests,
            });
            (list.spec.name.clone(), data)
        }))
    }

    pub(super) async fn add_dns_list(
        &self,
        wanted: NewDnsList,
        files: Vec<PassedFile>,
    ) -> Result<Submitted, Error> {
        let (source, picked) = match (wanted.url, wanted.file) {
            (Some(url), None) => (DnsListSource::Url(url), None),
            (None, Some(name)) => {
                let content = content(files, &name, DNS_LIST_FILE_MAX.into())?;
                let source = DnsListSource::File {
                    blake3: *blake3::hash(&content).as_bytes(),
                    name: name.clone(),
                };
                let content = content.into();
                (source, Some(PickedText { name, content }))
            }
            _ => {
                return Err(Error::InvalidArguments(
                    "give either 'url' or 'file'".to_owned(),
                ));
            }
        };
        let format = match (wanted.format, &picked) {
            (Some(format), _) => format.into(),
            (None, Some(picked)) => picked.format(),
            (None, None) => {
                return Err(Error::InvalidArguments(
                    "'format' is needed with 'url'".to_owned(),
                ));
            }
        };
        let spec = DnsListSpec {
            name: wanted.name,
            reason: wanted.reason,
            source,
            format,
            notify: wanted.notify,
            requests: wanted.people_may_ask,
        };
        Ok(self.backend.save_dns_list(None, spec, picked).await?)
    }

    pub(super) async fn refresh_dns_list(&self, wanted: ListName) -> Result<Answer, Error> {
        let list = self.dns_list_called(&wanted.list).await?;
        self.backend.refresh_dns_list(list.id).await?;
        Ok(Answer::default())
    }

    pub(super) async fn delete_dns_list(&self, wanted: ListName) -> Result<Submitted, Error> {
        let list = self.dns_list_called(&wanted.list).await?;
        Ok(self.backend.delete_dns_list(list.id).await?)
    }

    pub(super) async fn dns_rules(&self, _: Nothing) -> Result<Answer, Error> {
        let lists = self.backend.dns_lists().await?;
        let rules = self.backend.dns_rules().await?;
        Ok(Answer::list("rules", &rules, |rule: &DnsRule| {
            let form = &rule.form;
            let used: Vec<&str> = lists
                .iter()
                .filter(|list| form.lists.contains(&list.id))
                .map(|list| list.spec.name.as_str())
                .collect();
            let data = json!({
                "name": form.name,
                "effect": view::effect(form.effect),
                "enabled": form.enabled,
                "applies_now": rule.active,
                "who": view::targets(&form.who.any_of),
                "who_except": view::targets(&form.who.except),
                "lists": used,
                "names": form.names,
                "block_browser_dns": form.block_doh,
                "schedule": form.schedule.as_ref().map(view::schedule),
                "until": form.until.map(iso),
                "people": rule.people,
                "devices": rule.devices,
            });
            (form.name.clone(), data)
        }))
    }

    pub(super) async fn create_dns_rule(&self, wanted: NewDnsRule) -> Result<Submitted, Error> {
        let mut lists = Vec::new();
        for name in &wanted.lists {
            lists.push(self.dns_list_called(name).await?.id);
        }
        let names = wanted
            .names
            .iter()
            .map(|name| {
                domain_of(name)
                    .ok_or_else(|| Error::InvalidArguments(format!("'{name}' is not a name")))
            })
            .collect::<Result<_, _>>()?;
        let until = wanted
            .until
            .map(|text| {
                parse_time(&text).ok_or_else(|| {
                    Error::InvalidArguments(format!("'{text}' is not like 2026-12-31T18:00:00Z"))
                })
            })
            .transpose()?;
        if wanted.who.is_empty() {
            return Err(Error::InvalidArguments("'who' is empty".to_owned()));
        }
        let form = DnsRuleForm {
            name: wanted.name,
            effect: wanted.effect.into(),
            enabled: true,
            who: self
                .selector(&wanted.who, &wanted.who_except, PickScope::Who)
                .await?,
            lists,
            names,
            block_doh: wanted.block_browser_dns,
            schedule: wanted
                .schedule
                .map(|hours| hours.schedule(&self.zone()))
                .transpose()?,
            until,
            tell: wanted.tell_people,
        };
        Ok(self.backend.save_dns_rule(None, form, wanted.note).await?)
    }

    pub(super) async fn turn_dns_rule(
        &self,
        wanted: DnsRuleName,
        on: bool,
    ) -> Result<Submitted, Error> {
        let rule = self.dns_rule_called(&wanted.rule).await?;
        Ok(self.backend.turn_dns_rule(rule.id, on).await?)
    }

    pub(super) async fn delete_dns_rule(&self, wanted: DnsRuleName) -> Result<Submitted, Error> {
        let rule = self.dns_rule_called(&wanted.rule).await?;
        Ok(self.backend.delete_dns_rule(rule.id).await?)
    }

    pub(super) async fn explain_dns(&self, wanted: DnsQuestion) -> Result<Answer, Error> {
        let name = domain_of(&wanted.name)
            .ok_or_else(|| Error::InvalidArguments(format!("'{}' is not a name", wanted.name)))?;
        let who = self.target(&wanted.who, PickScope::Who).await?;
        let found = self.backend.explain_dns(who, name).await?;
        let outcome = match found.outcome {
            DnsOutcome::Open => "resolves",
            DnsOutcome::Allowed => "allowed",
            DnsOutcome::Blocked => "blocked",
        };
        let rules: Vec<Value> = found
            .rules
            .iter()
            .map(|explained| {
                let part = match explained.role {
                    DnsRuleRole::Wins => "decides",
                    DnsRuleRole::Beaten => "another-one-wins",
                    DnsRuleRole::Closed => "outside-its-hours",
                    DnsRuleRole::NotForThem => "not-for-them",
                };
                json!({
                    "rule": explained.rule.form.name,
                    "effect": view::effect(explained.rule.form.effect),
                    "part": part,
                    "list": explained.list,
                })
            })
            .collect();
        Ok(
            Answer::said(format!("{}: {outcome}", found.name)).with(json!({
                "name": found.name,
                "who": view::target(&found.who),
                "outcome": outcome,
                "until": found.until.map(iso),
                "rules": rules,
                "lists_not_read": found.unread,
            })),
        )
    }

    /// Keeps whom the lock is for.
    pub(super) async fn lock_dns_filter(&self, _: Nothing, locked: bool) -> Result<Answer, Error> {
        let now = self.backend.dns_filter_lock().await?.form;
        self.backend
            .set_dns_filter_lock(DnsFilterLockForm {
                enabled: locked,
                ..now
            })
            .await?;
        Ok(Answer::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ports_are_read_as_they_are_shown() {
        for text in ["tcp/22", "udp/1000-2000", "icmp"] {
            assert_eq!(view::port(&port(text).unwrap()), text);
        }
        for text in ["", "22", "tcp/", "tcp/0", "tcp/70000", "udp/9-8", "sctp/1"] {
            assert!(port(text).is_err(), "{text}");
        }
    }

    #[test]
    fn hours_are_checked_and_take_the_zone_of_the_device() {
        let hours = |day: &str, from: &str| Hours {
            days: vec![day.to_owned()],
            from: from.to_owned(),
            to: "18:00".to_owned(),
            zone: None,
        };
        let schedule = hours("tue", "09:30").schedule("America/La_Paz").unwrap();
        assert_eq!(
            schedule.days,
            [false, true, false, false, false, false, false]
        );
        assert_eq!((schedule.from, schedule.to), ((9, 30), (18, 0)));
        assert_eq!(schedule.zone, "America/La_Paz");
        assert!(hours("martes", "09:30").schedule("").is_err());
        assert!(hours("tue", "24:00").schedule("").is_err());
    }
}
