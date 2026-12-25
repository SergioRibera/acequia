//! DNS rules: what administrators see and edit, which of them each device
//! gets, and why a name is blocked or is not.

use std::collections::{BTreeMap, BTreeSet};

use acequia_core::control::admin::{
    AdminError, AdminReply, Change, DNS_RULE_LISTS_MAX, DNS_RULE_NAME_MAX, DNS_RULE_NAMES_MAX,
    DNS_RULE_WHO_MAX, DNS_RULES_MAX, DNS_RULES_NAMES_MAX, DnsExplainedRule, DnsExplanation,
    DnsOutcome, DnsRuleRole, DnsRuleSpec, DnsRuleView, Effect as RuleEffect, Field, Selector,
    Target,
};
use acequia_core::control::{DnsLevel, DnsListNote, DnsLists, DnsRule, DnsRules, DnsTelling};
use acequia_core::schedule::Schedule;
use acequia_core::{
    BlocklistFormat, BlocklistRef, DeviceId, DnsListId, DnsRuleId, GroupId, NodeDns, OrgId, UserId,
};
use acequia_dns::{Blocklist, Considered, Filter, FilterBuilder, FilterRule};

use super::Coordinator;
use super::admin::{Effect, Prepared, bounded, covered, domain_ok, invalid};
use super::convert;
use super::dns_lists::ListWords;
use super::netmap::Snapshot;
use crate::error::Error;
use crate::model::{Clock, Timestamp};
use crate::store::{Changed, DnsRuleRow, Tx};

/// Changes of the rules' hours looked at to tell when an answer changes.
const CHANGES_LOOKED_AT: usize = 64;

/// A list as rules use it.
#[derive(Clone, Debug)]
struct RuleList {
    /// What nodes download, once the coordinator has approved content.
    pinned: Option<BlocklistRef>,
    words: ListWords,
}

/// The rules in force and the lists they name, at a snapshot's revision.
#[derive(Clone, Debug, Default)]
pub(super) struct DnsState {
    /// The rules that are on.
    rules: BTreeMap<DnsRuleId, DnsRuleRow>,
    lists: BTreeMap<DnsListId, RuleList>,
    /// Whose filter stays on, while the lock is.
    lock: Option<Selector>,
}

/// Whom rules are matched against: everything a selector may name them by.
struct Subject(BTreeSet<Target>);

impl Subject {
    fn device(snapshot: &Snapshot, device: DeviceId) -> Self {
        let directory = &snapshot.directory;
        let mut targets: BTreeSet<Target> = directory
            .groups_of(device)
            .into_iter()
            .map(Target::Group)
            .collect();
        targets.extend(directory.owner(device).map(Target::User));
        targets.extend([Target::Org(device.org()), Target::Device(device)]);
        Self(targets)
    }

    fn user(snapshot: &Snapshot, user: UserId) -> Self {
        let directory = &snapshot.directory;
        let mut targets: BTreeSet<Target> = directory
            .with_ancestors(directory.user_groups(user))
            .into_iter()
            .map(Target::Group)
            .collect();
        targets.extend([Target::Org(user.org()), Target::User(user)]);
        Self(targets)
    }

    /// How close `who` names them; `None` when it does not, or excepts
    /// them.
    fn level(&self, who: &Selector) -> Option<DnsLevel> {
        if who.except.iter().any(|target| self.0.contains(target)) {
            return None;
        }
        who.any_of
            .iter()
            .filter(|target| self.0.contains(target))
            .filter_map(|target| match target {
                Target::Org(_) => Some(DnsLevel::Everyone),
                Target::Group(_) => Some(DnsLevel::Group),
                Target::User(_) | Target::Device(_) => Some(DnsLevel::Person),
                Target::OwnDevices | Target::Internet { .. } | Target::Shared { .. } => None,
            })
            .max()
    }
}

impl DnsState {
    pub(super) async fn read(tx: &mut Tx, org: OrgId) -> Result<Self, Error> {
        let lock = tx.dns_filter_lock(org).await?;
        Ok(Self {
            lock: lock.enabled.then_some(lock.who),
            rules: tx
                .dns_rules(org)
                .await?
                .into_iter()
                .filter(|row| row.rule.enabled)
                .map(|row| (row.id, row))
                .collect(),
            lists: tx
                .dns_lists(org)
                .await?
                .into_iter()
                .map(|list| {
                    let pinned = list.pin.map(|pin| BlocklistRef {
                        url: list.url.clone(),
                        blake3: pin.blake3,
                        format: list.format,
                    });
                    let words = ListWords::of(&list);
                    (list.id, RuleList { pinned, words })
                })
                .collect(),
        })
    }

    /// Whom the rule `id` is for, while it is on; the lock too, under the
    /// id its changes are recorded with.
    pub(super) fn who(&self, id: DnsRuleId) -> Option<&Selector> {
        if Changed::DnsRule(id) == Changed::dns_filter_lock(id.org()) {
            return self.lock.as_ref();
        }
        Some(&self.rules.get(&id)?.rule.who)
    }

    /// The rules for `subject` with their level.
    fn of<'a>(&'a self, subject: &'a Subject) -> impl Iterator<Item = (&'a DnsRuleRow, DnsLevel)> {
        self.rules
            .values()
            .filter_map(|row| Some((row, subject.level(&row.rule.who)?)))
    }

    /// The approved lists the rules for `subject` name.
    fn lists<'a>(&'a self, subject: &'a Subject) -> impl Iterator<Item = &'a RuleList> {
        let named: BTreeSet<DnsListId> = self
            .of(subject)
            .flat_map(|(row, _)| row.rule.lists.iter().copied())
            .collect();
        named.into_iter().filter_map(|id| self.lists.get(&id))
    }

    /// What nodes that know no rules apply: every list a rule blocks with,
    /// at any hour, and the names always allowed, unless a closer rule
    /// blocks. They may block more than the rules say, never less.
    fn for_older(&self, subject: &Subject) -> NodeDns {
        let rules: Vec<_> = self.of(subject).collect();
        let blocks = |row: &DnsRuleRow| row.rule.effect == RuleEffect::Block;
        let closest_block = rules
            .iter()
            .filter(|(row, _)| blocks(row))
            .map(|(_, level)| *level)
            .max();
        NodeDns {
            blocklists: rules
                .iter()
                .filter(|(row, _)| blocks(row))
                .flat_map(|(row, _)| &row.rule.lists)
                .filter_map(|id| self.lists.get(id)?.pinned.clone())
                .collect(),
            upstream: Vec::new(),
            allowed: rules
                .iter()
                .filter(|(row, level)| {
                    !blocks(row)
                        && row.rule.schedule.is_none()
                        && row.rule.until.is_none()
                        && closest_block.is_none_or(|block| *level >= block)
                })
                .flat_map(|(row, _)| row.rule.names.iter().cloned())
                .collect(),
        }
    }

    /// The rules for `subject` as its node applies them, and which tell.
    fn for_node(&self, subject: &Subject, now: i64) -> (DnsTelling, DnsRules) {
        let mut telling = DnsTelling::default();
        let mut told = DnsRules {
            now,
            ..DnsRules::default()
        };
        let mut positions: BTreeMap<DnsListId, u16> = BTreeMap::new();
        for (row, level) in self.of(subject) {
            let rule = &row.rule;
            let mut lists = Vec::with_capacity(rule.lists.len());
            for id in &rule.lists {
                if let Some(at) = positions.get(id) {
                    lists.push(*at);
                    continue;
                }
                let Some(pinned) = self.lists.get(id).and_then(|list| list.pinned.clone()) else {
                    continue;
                };
                let Ok(at) = u16::try_from(told.lists.len()) else {
                    continue;
                };
                told.lists.push(pinned);
                positions.insert(*id, at);
                lists.push(at);
            }
            if lists.is_empty() && rule.names.is_empty() && !rule.block_doh {
                continue;
            }
            if row.tell
                && rule.effect == RuleEffect::Block
                && !rule.names.is_empty()
                && let Ok(at) = u16::try_from(told.rules.len())
            {
                telling.rules.push(at);
            }
            told.rules.push(DnsRule {
                label: if rule.names.is_empty() {
                    String::new()
                } else {
                    rule.name.clone()
                },
                allows: rule.effect == RuleEffect::Allow,
                level,
                lists,
                names: rule.names.clone(),
                block_doh: rule.block_doh,
                schedule: rule.schedule.clone(),
                until: rule.until,
            });
        }
        (telling, told)
    }
}

impl Snapshot {
    /// What `device`'s netmap says about DNS.
    pub(super) fn node_dns(&self, device: DeviceId) -> NodeDns {
        self.dns.for_older(&Subject::device(self, device))
    }

    /// Whether a rule for `device` names the list pinned as `blake3`.
    pub(super) fn applies_list(&self, device: DeviceId, blake3: &[u8; 32]) -> bool {
        self.dns
            .lists(&Subject::device(self, device))
            .filter_map(|list| list.pinned.as_ref())
            .any(|pinned| pinned.blake3 == *blake3)
    }

    /// The lists the rules for `device` name, in words.
    pub(super) fn list_notes(&self, device: DeviceId) -> DnsLists {
        let subject = Subject::device(self, device);
        let notes: BTreeSet<DnsListNote> = self
            .dns
            .lists(&subject)
            .filter_map(|list| Some(list.words.note(list.pinned.as_ref()?.blake3)))
            .collect();
        DnsLists {
            lists: notes.into_iter().take(DnsLists::MAX).collect(),
            block_doh: self.dns.of(&subject).any(|(row, _)| row.rule.block_doh),
        }
    }

    /// The groups of `device` a rule that blocks is for.
    pub(super) fn filtering_groups(&self, device: DeviceId) -> Vec<GroupId> {
        let subject = Subject::device(self, device);
        let named: BTreeSet<GroupId> = self
            .dns
            .of(&subject)
            .filter(|(row, _)| row.rule.effect == RuleEffect::Block)
            .flat_map(|(row, _)| &row.rule.who.any_of)
            .filter_map(|target| match target {
                Target::Group(group) if subject.0.contains(target) => Some(*group),
                _ => None,
            })
            .collect();
        named.into_iter().collect()
    }

    /// The devices `who` covers now.
    pub(super) fn dns_devices(&self, org: OrgId, who: &Selector) -> BTreeSet<DeviceId> {
        covered(self, org, &convert::selector(who))
    }

    /// How many people and devices `who` covers now.
    pub(super) fn dns_reach(&self, org: OrgId, who: &Selector) -> (u32, u32) {
        let devices = self.dns_devices(org, who);
        let people: BTreeSet<UserId> = devices
            .iter()
            .filter_map(|&device| self.directory.owner(device))
            .collect();
        (count(people.len()), count(devices.len()))
    }

    /// Whether the DNS filter of `device` stays on.
    pub(super) fn dns_filter_locked(&self, device: DeviceId) -> bool {
        self.dns
            .lock
            .as_ref()
            .is_some_and(|who| Subject::device(self, device).level(who).is_some())
    }

    /// Whether what a selector names still exists.
    pub(super) fn exists(&self, target: Target) -> bool {
        match target {
            Target::Org(_) => true,
            Target::Group(group) => self.directory.contains_group(group),
            Target::User(user) => self.directory.contains_user(user),
            Target::Device(device) => self.directory.contains_device(device),
            Target::OwnDevices | Target::Internet { .. } | Target::Shared { .. } => false,
        }
    }

    /// Whether everybody and everything `who` names still exists.
    fn all_exist(&self, who: &Selector) -> bool {
        who.any_of
            .iter()
            .chain(&who.except)
            .all(|target| self.exists(*target))
    }

    fn view(&self, row: DnsRuleRow, now: Timestamp) -> DnsRuleView {
        let (people, devices) = self.dns_reach(row.id.org(), &row.rule.who);
        let state = in_force(&row.rule, now);
        DnsRuleView {
            id: row.id,
            broken: !self.all_exist(&row.rule.who),
            rule: row.rule,
            expired: row.expired,
            active: state.active,
            changes_at: state.changes_at,
            people,
            devices,
            created_by: row.created_by,
            created_at: row.created_at.0,
        }
    }
}

fn count(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// Whether a rule applies, and when that changes by itself.
struct InForce {
    active: bool,
    changes_at: Option<i64>,
}

fn in_force(rule: &DnsRuleSpec, now: Timestamp) -> InForce {
    let (active, changes_at) = match filter_rule(rule, DnsLevel::Everyone, Vec::new()) {
        Some(one) if rule.enabled => Filter::builder()
            .rule(one)
            .build()
            .states(now.0)
            .first()
            .copied()
            .unwrap_or_default(),
        _ => (false, None),
    };
    InForce { active, changes_at }
}

/// `rule` for a filter; `None` when its hours no longer read (a zone the
/// server does not know).
fn filter_rule(rule: &DnsRuleSpec, level: DnsLevel, lists: Vec<usize>) -> Option<FilterRule> {
    Some(FilterRule {
        label: rule.name.clone(),
        allow: rule.effect == RuleEffect::Allow,
        level,
        lists,
        names: rule.names.clone(),
        block_doh: rule.block_doh,
        schedule: rule
            .schedule
            .as_ref()
            .map(Schedule::try_from)
            .transpose()
            .ok()?,
        until: rule.until,
        tell: false,
    })
}

/// What one list says of the name asked about: a list as small as that.
struct Finding {
    list: DnsListId,
    says: Blocklist,
}

/// The rules of an explanation over what their lists say.
struct Candidates {
    /// In the filter's order.
    rules: Vec<DnsRuleId>,
    lists: Vec<DnsListId>,
    filter: Filter,
}

impl Candidates {
    fn new<'a>(
        rules: impl Iterator<Item = (&'a DnsRuleRow, DnsLevel)>,
        findings: &[Finding],
    ) -> Self {
        let mut ids = Vec::new();
        let mut builder = Filter::builder();
        for (row, level) in rules {
            let lists = findings
                .iter()
                .enumerate()
                .filter(|(_, finding)| row.rule.lists.contains(&finding.list))
                .map(|(at, _)| at)
                .collect();
            if let Some(rule) = filter_rule(&row.rule, level, lists) {
                ids.push(row.id);
                builder = builder.rule(rule);
            }
        }
        Self {
            rules: ids,
            lists: findings.iter().map(|finding| finding.list).collect(),
            filter: findings
                .iter()
                .map(|finding| finding.says.clone())
                .fold(builder, FilterBuilder::blocklist)
                .build(),
        }
    }

    fn outcome(&self, name: &str, now: i64) -> DnsOutcome {
        match self.filter.consider(name, now).first() {
            Some(one) if one.active && one.allows => DnsOutcome::Allowed,
            Some(one) if one.active => DnsOutcome::Blocked,
            Some(_) | None => DnsOutcome::Open,
        }
    }

    /// When the outcome changes by itself.
    fn until(&self, name: &str, now: i64) -> Option<i64> {
        let named: BTreeSet<usize> = self
            .filter
            .consider(name, now)
            .iter()
            .map(|one| one.rule)
            .collect();
        let outcome = self.outcome(name, now);
        let mut at = now;
        for _ in 0..CHANGES_LOOKED_AT {
            at = self
                .filter
                .states(at)
                .iter()
                .enumerate()
                .filter(|(rule, _)| named.contains(rule))
                .filter_map(|(_, (_, changes))| *changes)
                .filter(|&changes| changes > at)
                .min()?;
            if self.outcome(name, at) != outcome {
                return Some(at);
            }
        }
        None
    }

    fn explained(
        &self,
        name: &str,
        now: i64,
        role: impl Fn(&Considered, bool) -> DnsRuleRole,
    ) -> Vec<DnsExplainedRule> {
        let mut seen = BTreeSet::new();
        let mut rules = Vec::new();
        for one in self.filter.consider(name, now) {
            let Some(id) = self.rules.get(one.rule).filter(|id| seen.insert(**id)) else {
                continue;
            };
            rules.push(DnsExplainedRule {
                id: *id,
                role: role(&one, rules.is_empty()),
                list: one.list.and_then(|at| self.lists.get(at).copied()),
            });
        }
        rules
    }
}

/// What `content` says of `name`: nothing, or a list with only that.
fn what_it_says(format: BlocklistFormat, content: &[u8], name: &str) -> Option<Blocklist> {
    let whole = Filter::builder()
        .blocklist(Blocklist::parse(format, content))
        .rule(FilterRule {
            label: String::new(),
            allow: false,
            level: DnsLevel::Everyone,
            lists: vec![0],
            names: Vec::new(),
            block_doh: false,
            schedule: None,
            until: None,
            tell: false,
        })
        .build();
    let found = whole.consider(name, 0);
    if found.is_empty() {
        return None;
    }
    let lines: String = found
        .iter()
        .map(|one| {
            if one.allows {
                format!("@@||{name}^\n")
            } else {
                format!("||{name}^\n")
            }
        })
        .collect();
    Some(Blocklist::parse(BlocklistFormat::Adblock, lines.as_bytes()))
}

/// The subject of changes to a rule: itself, and the group whose own rule
/// it is or was, which the changes of that group's filtering write too.
fn subject(id: DnsRuleId, group: Option<GroupId>) -> String {
    let own = format!("dnsrule:{}", id.local());
    match group {
        Some(group) => format!("{own}+dns:{}", group.local()),
        None => own,
    }
}

/// The change that writes the rule `id` whole.
const fn saved(id: DnsRuleId, rule: DnsRuleSpec, tell: bool) -> Change {
    Change::DnsRuleSave {
        id: Some(id),
        rule,
        tell,
    }
}

/// `change` as answers show it: older apps do not read
/// [`Change::DnsRuleSave`].
pub(super) fn shown(change: Change) -> Change {
    match change {
        Change::DnsRuleSave {
            id: Some(id), rule, ..
        } => Change::DnsRuleUpdate { id, rule },
        Change::DnsRuleSave { id: None, rule, .. } => Change::DnsRuleCreate(rule),
        change => change,
    }
}

impl<C: Clock> Coordinator<C> {
    pub(super) async fn dns_rule_views(&self) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        let rows = tx.dns_rules(self.org).await?;
        tx.commit().await?;
        let now = self.now();
        let views = self
            .on_snapshot(move |snapshot| {
                rows.into_iter()
                    .map(|row| snapshot.view(row, now))
                    .collect()
            })
            .await?;
        Ok(AdminReply::DnsRules(views))
    }

    /// The rules that tell when one of their names blocks.
    pub(super) async fn dns_rules_telling(&self) -> Result<AdminReply, AdminError> {
        let mut tx = self.store.read().await?;
        let rows = tx.dns_rules(self.org).await?;
        tx.commit().await?;
        Ok(AdminReply::DnsRulesTelling(
            rows.iter()
                .filter(|row| row.tell)
                .map(|row| row.id)
                .collect(),
        ))
    }

    /// The DNS rules for `node`.
    ///
    /// # Errors
    ///
    /// [`Error::Compile`], [`Error::Store`].
    pub async fn dns_rules_of(&self, node: DeviceId) -> Result<DnsRules, Error> {
        Ok(self.told_dns_rules_of(node).await?.1)
    }

    /// The DNS rules for `node`, and which of them tell.
    ///
    /// # Errors
    ///
    /// [`Error::Compile`], [`Error::Store`].
    pub async fn told_dns_rules_of(&self, node: DeviceId) -> Result<(DnsTelling, DnsRules), Error> {
        let now = self.now().0;
        self.on_snapshot(move |snapshot| {
            snapshot.dns.for_node(&Subject::device(snapshot, node), now)
        })
        .await
    }

    /// Turns off the rules that ended.
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn end_dns_rules(&self) -> Result<usize, Error> {
        let now = self.now();
        // Read first: every replica asks this often, and writing takes the
        // organization's lock.
        let due = self
            .on_snapshot(move |snapshot| {
                snapshot
                    .dns
                    .rules
                    .values()
                    .any(|row| row.rule.until.is_some_and(|until| until <= now.0))
            })
            .await?;
        if !due {
            return Ok(0);
        }
        let mut tx = self.directory_write().await?;
        let ended = tx.end_dns_rules(self.org, now).await?;
        if ended == 0 {
            return Ok(0);
        }
        tx.commit().await?;
        tracing::info!(rules = ended, "DNS rules ended");
        Ok(ended)
    }

    /// Why `name` is blocked for `who`, or is not.
    pub(super) async fn explain_dns(
        &self,
        who: Target,
        name: &str,
        limited: Option<UserId>,
    ) -> Result<AdminReply, AdminError> {
        let name = name.trim().trim_end_matches('.').to_lowercase();
        if !domain_ok(&name) {
            return Err(invalid(Field::Request, "not a domain name"));
        }
        let org = self.org;
        let (state, subject) = self
            .on_snapshot(move |snapshot| {
                let subject = match who {
                    Target::Device(device)
                        if device.org() == org && snapshot.directory.contains_device(device) =>
                    {
                        Subject::device(snapshot, device)
                    }
                    Target::User(user)
                        if user.org() == org && snapshot.directory.contains_user(user) =>
                    {
                        Subject::user(snapshot, user)
                    }
                    _ => return None,
                };
                Some((snapshot.dns.clone(), subject))
            })
            .await?
            .ok_or(AdminError::NotFound)?;
        if let Some(user) = limited
            && !self.previews.allow(user)
        {
            return Err(AdminError::Limited);
        }
        let (findings, unread) = self.look_up_lists(&state, &name).await?;
        let now = self.now().0;
        let theirs = Candidates::new(state.of(&subject), &findings);
        let others = Candidates::new(
            state
                .rules
                .values()
                .filter(|row| subject.level(&row.rule.who).is_none())
                .map(|row| (row, DnsLevel::Everyone)),
            &findings,
        );
        let mut rules = theirs.explained(&name, now, |one, first| match one {
            one if !one.active => DnsRuleRole::Closed,
            _ if first => DnsRuleRole::Wins,
            _ => DnsRuleRole::Beaten,
        });
        rules.extend(others.explained(&name, now, |_, _| DnsRuleRole::NotForThem));
        Ok(AdminReply::DnsExplanation(Box::new(DnsExplanation {
            who,
            outcome: theirs.outcome(&name, now),
            until: theirs.until(&name, now),
            name,
            rules,
            unread,
        })))
    }

    /// What each list a rule names says of `name`, and the lists without
    /// content to look at. One list is held in memory at a time.
    async fn look_up_lists(
        &self,
        state: &DnsState,
        name: &str,
    ) -> Result<(Vec<Finding>, Vec<DnsListId>), AdminError> {
        let _turn = self.previews.turn().await;
        let named: BTreeSet<DnsListId> = state
            .rules
            .values()
            .flat_map(|row| row.rule.lists.iter().copied())
            .collect();
        let mut findings = Vec::new();
        let mut unread = Vec::new();
        for id in named {
            let Some(pinned) = state.lists.get(&id).and_then(|list| list.pinned.as_ref()) else {
                unread.push(id);
                continue;
            };
            let mut tx = self.store.read().await?;
            let content = self.read_content(&mut tx, &pinned.blake3).await?;
            tx.commit().await?;
            let Some(content) = content else {
                unread.push(id);
                continue;
            };
            let (format, name) = (pinned.format, name.to_owned());
            let says = tokio::task::spawn_blocking(move || what_it_says(format, &content, &name))
                .await
                .map_err(|error| {
                    tracing::error!(%error, "looking a name up in a list failed");
                    AdminError::Internal
                })?;
            findings.extend(says.map(|says| Finding { list: id, says }));
        }
        Ok((findings, unread))
    }

    /// Prepares a change of a rule.
    pub(super) async fn prepare_dns_rule(
        &self,
        tx: &mut Tx,
        change: Change,
        version: u64,
    ) -> Result<Prepared, AdminError> {
        let rows = tx.dns_rules(self.org).await?;
        let find = |id: DnsRuleId| {
            rows.iter()
                .find(|row| row.id == id)
                .cloned()
                .ok_or(AdminError::NotFound)
        };
        match change {
            Change::DnsRuleCreate(spec) => {
                let id = DnsRuleId::random(self.org).map_err(Error::Randomness)?;
                self.prepare_dns_rule_edit(tx, id, (spec, None), &rows, version)
                    .await
            }
            Change::DnsRuleUpdate { id, rule } => {
                self.prepare_dns_rule_edit(tx, id, (rule, None), &rows, version)
                    .await
            }
            Change::DnsRuleSave { id, rule, tell } => {
                let id = match id {
                    Some(id) => id,
                    None => DnsRuleId::random(self.org).map_err(Error::Randomness)?,
                };
                self.prepare_dns_rule_edit(tx, id, (rule, Some(tell)), &rows, version)
                    .await
            }
            Change::DnsRuleDelete { id } => {
                let old = find(id)?;
                let mut prepared = Prepared::new(
                    Change::DnsRuleDelete { id },
                    subject(id, old.group),
                    format!("Deleted the DNS rule {}.", old.rule.name),
                    Effect::DnsRuleDelete {
                        id,
                        who: old.rule.who.clone(),
                    },
                    version,
                );
                prepared.set_inverse(saved(id, old.rule, old.tell));
                Ok(prepared)
            }
            Change::DnsRuleEnable { id, enabled } => {
                let mut row = find(id)?;
                if row.rule.enabled == enabled {
                    return Err(AdminError::NoChange);
                }
                let group = row.group;
                row.rule.enabled = enabled;
                self.check_end(&row.rule)?;
                row.expired = false;
                let mut prepared = Prepared::new(
                    Change::DnsRuleEnable { id, enabled },
                    subject(id, group.or_else(|| row.plain_group())),
                    format!(
                        "Turned {} the DNS rule {}.",
                        if enabled { "on" } else { "off" },
                        row.rule.name
                    ),
                    Effect::DnsRule {
                        before: Some(row.rule.who.clone()),
                        row: Box::new(row),
                    },
                    version,
                );
                prepared.set_inverse(Change::DnsRuleEnable {
                    id,
                    enabled: !enabled,
                });
                Ok(prepared)
            }
            _ => Err(AdminError::Internal),
        }
    }

    /// Refuses a rule that is on and over.
    fn check_end(&self, rule: &DnsRuleSpec) -> Result<(), AdminError> {
        if rule.enabled && rule.until.is_some_and(|until| until <= self.now().0) {
            return Err(invalid(
                Field::Until,
                "it already ended; choose a later end",
            ));
        }
        Ok(())
    }

    /// A rule created, or edited when there is one with `id`; without a
    /// word on whether it tells, that stays as it is.
    async fn prepare_dns_rule_edit(
        &self,
        tx: &mut Tx,
        id: DnsRuleId,
        (spec, tell): (DnsRuleSpec, Option<bool>),
        rows: &[DnsRuleRow],
        version: u64,
    ) -> Result<Prepared, AdminError> {
        if id.org() != self.org {
            return Err(AdminError::NotFound);
        }
        let old = rows.iter().find(|row| row.id == id);
        let others: usize = rows
            .iter()
            .filter(|row| row.id != id)
            .map(|row| row.rule.names.len())
            .sum();
        let rule = self.checked_rule(tx, spec, others).await?;
        // Only a rule that blocks names of its own has something to tell.
        let tell = tell.unwrap_or_else(|| old.is_some_and(|old| old.tell))
            && rule.effect == RuleEffect::Block
            && !rule.names.is_empty();
        if old.is_some_and(|old| old.rule == rule && old.tell == tell && !old.expired) {
            return Err(AdminError::NoChange);
        }
        if old.is_none() && rows.len() >= DNS_RULES_MAX {
            return Err(invalid(Field::Request, "too many DNS rules"));
        }
        let row = DnsRuleRow {
            id,
            rule: rule.clone(),
            tell,
            expired: false,
            group: None,
            created_at: old.map_or_else(|| self.now(), |old| old.created_at),
            // Whoever submits it, once it is written.
            created_by: old.and_then(|old| old.created_by),
        };
        let group = old.and_then(|old| old.group).or_else(|| row.plain_group());
        let (verb, inverse) = match old {
            Some(old) => ("Edited", saved(id, old.rule.clone(), old.tell)),
            None => ("Added", Change::DnsRuleDelete { id }),
        };
        let mut prepared = Prepared::new(
            saved(id, rule, tell),
            subject(id, group),
            format!("{verb} the DNS rule {}.", row.rule.name),
            Effect::DnsRule {
                before: old.map(|old| old.rule.who.clone()),
                row: Box::new(row),
            },
            version,
        );
        prepared.set_inverse(inverse);
        Ok(prepared)
    }

    /// `spec` as it is stored, or what is wrong with it. `others`: names
    /// the other rules hold.
    async fn checked_rule(
        &self,
        tx: &mut Tx,
        spec: DnsRuleSpec,
        others: usize,
    ) -> Result<DnsRuleSpec, AdminError> {
        let name = spec.name.trim().to_owned();
        if name.is_empty() {
            return Err(invalid(Field::Name, "the rule needs a name"));
        }
        bounded(&name, DNS_RULE_NAME_MAX, Field::Name, false)?;
        let who = self.checked_who(tx, &spec.who).await?;
        let known: BTreeSet<DnsListId> = tx
            .dns_lists(self.org)
            .await?
            .iter()
            .map(|list| list.id)
            .collect();
        let lists: BTreeSet<DnsListId> = spec.lists.into_iter().collect();
        if lists.len() > DNS_RULE_LISTS_MAX {
            return Err(invalid(Field::Request, "too many lists"));
        }
        if !lists.is_subset(&known) {
            return Err(AdminError::NotFound);
        }
        let names: BTreeSet<String> = spec
            .names
            .iter()
            .map(|name| name.trim().trim_end_matches('.').to_lowercase())
            .collect();
        if names.len() > DNS_RULE_NAMES_MAX || names.len() + others > DNS_RULES_NAMES_MAX {
            return Err(invalid(Field::Domains, "too many names; use a list"));
        }
        if let Some(bad) = names.iter().find(|name| !domain_ok(name)) {
            return Err(invalid(Field::Domains, &format!("`{bad}` is not a domain")));
        }
        let block_doh = spec.block_doh && spec.effect == RuleEffect::Block;
        if lists.is_empty() && names.is_empty() && !block_doh {
            return Err(invalid(
                Field::Domains,
                "choose a list or write a name for the rule",
            ));
        }
        if let Some(hours) = &spec.schedule {
            convert::schedule(hours).map_err(|problem| AdminError::Invalid(vec![problem]))?;
        }
        let rule = DnsRuleSpec {
            name,
            effect: spec.effect,
            enabled: spec.enabled,
            who,
            lists: lists.into_iter().collect(),
            names: names.into_iter().collect(),
            block_doh,
            schedule: spec.schedule,
            until: spec.until,
        };
        self.check_end(&rule)?;
        Ok(rule)
    }

    /// [`Self::existing_who`], refused when nobody is left.
    async fn checked_who(&self, tx: &mut Tx, who: &Selector) -> Result<Selector, AdminError> {
        let found = self.existing_who(tx, who).await?;
        if found.any_of.is_empty() {
            return Err(invalid(Field::Who, "choose whom the rule is for"));
        }
        Ok(found)
    }

    /// `who` in a fixed order, without whoever no longer exists.
    pub(super) async fn existing_who(
        &self,
        tx: &mut Tx,
        who: &Selector,
    ) -> Result<Selector, AdminError> {
        if who.any_of.len() + who.except.len() > DNS_RULE_WHO_MAX {
            return Err(invalid(Field::Who, "too many people, groups and devices"));
        }
        let mut found = Selector::default();
        for (from, to) in [
            (&who.any_of, &mut found.any_of),
            (&who.except, &mut found.except),
        ] {
            for target in from.iter().copied().collect::<BTreeSet<_>>() {
                let exists = match target {
                    Target::Org(org) => org == self.org,
                    Target::Group(id) => id.org() == self.org && tx.group(id).await?.is_some(),
                    Target::User(id) => id.org() == self.org && tx.user(id).await?.is_some(),
                    Target::Device(id) => {
                        id.org() == self.org
                            && tx.device(id).await?.is_some_and(|device| device.is_live())
                    }
                    Target::OwnDevices | Target::Internet { .. } | Target::Shared { .. } => {
                        return Err(invalid(
                            Field::Who,
                            "DNS rules are for everyone, groups, people and devices",
                        ));
                    }
                };
                if exists {
                    to.push(target);
                }
            }
        }
        Ok(found)
    }

    /// The rules that name `target`, other than as the group's own ones,
    /// which go with it.
    pub(super) async fn dns_rules_naming(
        &self,
        tx: &mut Tx,
        target: Target,
    ) -> Result<Vec<String>, Error> {
        Ok(tx
            .dns_rules(self.org)
            .await?
            .into_iter()
            .filter(|row| match target {
                Target::Group(group) => row.group != Some(group),
                _ => true,
            })
            .filter(|row| {
                row.rule.who.any_of.contains(&target) || row.rule.who.except.contains(&target)
            })
            .map(|row| row.rule.name)
            .collect())
    }

    /// An id and a date for a group's own rule, when it has none yet.
    pub(super) fn fresh_rule(&self) -> Result<(DnsRuleId, Timestamp), Error> {
        let id = DnsRuleId::random(self.org).map_err(Error::Randomness)?;
        Ok((id, self.now()))
    }
}
