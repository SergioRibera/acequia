//! Changes of access: each one is prepared against the current state
//! (validated, its new policy text or table write computed, its impact
//! measured), then applied as exactly one policy version in a transaction
//! that checks nothing moved since it was prepared.
//!
//! Every change has a subject (`rule:<id>`, `dns:<group>`, `dnslist:<id>`, `exit:<device>`,
//! `share:<id>`, `role:<user>:<role>`, `member:<group>:<member>`, or
//! `rules:*` for a restore, which touches every rule). A request is stale
//! when a version after its base changed the same subject; otherwise it is
//! rebased on the current state.

use std::collections::BTreeSet;

use acequia_core::control::admin::{
    self as wire, AdminError, AdminReply, Change, DOMAINS_MAX, Field, Impact, Member, NOTE_MAX,
    Notice, Preview, Role, Submitted,
};
use acequia_core::{
    BlocklistFormat, ChangeRequestId, DeviceId, DnsListId, DnsProfileId, DnsRuleId, GroupId,
    OrgDomain, RuleId, ShareId, UserId,
};
use acequia_policy::rules::{RuleEntry, RuleSet, summarize_change};
use acequia_policy::{Change as Edit, Compiler, ImpactOptions, Policy};

use super::super::convert;
use super::super::netmap::{Snapshot, instant};
use super::previews::PreviewKey;
use super::views::SnapshotCatalog;
use super::{Audience, Caller, Dispatch, MAX_PENDING_PER_AUTHOR, Permission, bounded, invalid};
use crate::Coordinator;
use crate::error::Error;
use crate::model::{Clock, Timestamp};
use crate::service::Reach;
use crate::store::{DnsListRow, DnsRuleRow, RequestRow, ShareRow, Tx, VersionMeta};

/// Peer budget impact warnings are measured against: the coordinator's
/// default cap of outbound peers per netmap.
pub const PEER_CAP: usize = 20_000;

/// Exceptions a rule may carry at all; past
/// [`acequia_policy::rules::EXCEPTIONS_MAX`] it is a warning, past this a
/// refusal (each one is a term of the rule's Cedar condition).
const EXCEPTIONS_HARD_MAX: usize = 200;

/// Example pairs an impact carries.
const EXAMPLES: usize = 5;

/// Attempts to apply a change while other writers move the policy.
const APPLY_ATTEMPTS: usize = 3;

/// Who a change is applied for: whose accounts it may reach, and whose
/// budget of measurements pays for it.
#[derive(Clone, Copy, Debug)]
struct Applier {
    /// Checked when the change is written.
    reach: Reach,
    /// `None` for approvals and the operator.
    limited: Option<UserId>,
}

/// The subject of changes to a rule.
pub(super) fn rule_subject(id: RuleId) -> String {
    format!("rule:{}", id.local())
}

/// Subject of a restore: every rule.
const ALL_RULES: &str = "rules:*";

/// Whether two subjects concern the same thing.
pub(super) fn conflicts(a: &str, b: &str) -> bool {
    // A subject of several parts concerns each.
    a.split('+')
        .any(|part| b.split('+').any(|other| part == other))
        || (a == ALL_RULES && b.starts_with("rule:"))
        || (b == ALL_RULES && a.starts_with("rule:"))
}

/// What applying a change writes.
#[derive(Clone, Debug)]
pub(in crate::service) enum Effect {
    /// A new policy text.
    Policy(String),
    Exit {
        device: DeviceId,
        approve: bool,
    },
    DnsProfile {
        group: GroupId,
        profile: Option<DnsProfileId>,
        lists: Vec<(String, BlocklistFormat)>,
        block_doh: bool,
    },
    DnsDomains {
        group: GroupId,
        domains: BTreeSet<String>,
    },
    Share(Box<ShareRow>),
    ShareDelete(ShareId),
    Role {
        user: UserId,
        role: Role,
        member: bool,
    },
    Membership {
        group: GroupId,
        member: Member,
        join: bool,
    },
    /// An unclaimed API token.
    Token(Box<wire::TokenSpec>),
    /// A new webhook with a fresh secret.
    WebhookCreate(Box<wire::WebhookSpec>),
    /// A webhook's name, URL, events or content.
    WebhookUpdate {
        id: acequia_core::WebhookId,
        changes: Box<wire::WebhookChanges>,
    },
    /// New analytics settings.
    AnalyticsSettings(Box<wire::AnalyticsSettingsSpec>),
    /// New connectivity, traffic and policy levels.
    AnalyticsDomains(Box<wire::AnalyticsDomainsSpec>),
    /// New exit-node and inventory levels.
    AnalyticsMoreDomains(Box<wire::AnalyticsMoreDomainsSpec>),
    /// A new re-authentication setting.
    Reauthentication(Box<wire::ReauthenticationSpec>),
    DnsList(Box<DnsListRow>),
    DnsListDelete(DnsListId),
    /// A DNS rule; `before`: whom it was for, when it is not new.
    DnsRule {
        before: Option<wire::Selector>,
        row: Box<DnsRuleRow>,
    },
    /// A deleted DNS rule and whom it was for.
    DnsRuleDelete {
        id: DnsRuleId,
        who: wire::Selector,
    },
    /// What a group filters DNS with.
    DnsGroupLists {
        group: GroupId,
        lists: Vec<DnsListId>,
        block_doh: bool,
    },
}

/// A change ready to apply.
#[derive(Clone, Debug)]
pub(in crate::service) struct Prepared {
    /// The concrete change (an undo resolved to the change it makes).
    pub(super) change: Change,
    pub(super) subject: String,
    pub(super) summary: String,
    rule: Option<RuleId>,
    inverse: Option<Change>,
    effect: Effect,
    /// The policy version it was prepared against.
    pub(super) version: u64,
    warnings: Vec<wire::ImpactWarning>,
    /// The candidate policy, for rule changes.
    candidate: Option<Policy>,
    /// Applies without approval whoever makes it: it only collects less.
    pub(super) immediate: bool,
}

impl Prepared {
    /// Sets what undoes the change.
    pub(in crate::service) fn set_inverse(&mut self, inverse: Change) {
        self.inverse = Some(inverse);
    }

    /// A change that touches neither rules nor access and has no inverse.
    pub(in crate::service) const fn new(
        change: Change,
        subject: String,
        summary: String,
        effect: Effect,
        version: u64,
    ) -> Self {
        Self {
            change,
            subject,
            summary,
            rule: None,
            inverse: None,
            effect,
            version,
            warnings: Vec::new(),
            candidate: None,
            immediate: false,
        }
    }
}

/// The role a change is made as: the specific role when the caller holds
/// it, owner otherwise; `None` when the caller may not make it.
fn acting_role(caller: &Caller, change: &Change) -> Option<Role> {
    let (specific, permission) = match change {
        Change::RuleCreate(_)
        | Change::RuleUpdate { .. }
        | Change::RuleDelete { .. }
        | Change::RuleEnable { .. }
        | Change::DnsProfileAssign { .. }
        | Change::DnsAllowedDomains { .. }
        | Change::DnsListCreate(_)
        | Change::DnsListUpdate { .. }
        | Change::DnsListDelete { .. }
        | Change::DnsGroupLists { .. }
        | Change::DnsRuleCreate(_)
        | Change::DnsRuleUpdate { .. }
        | Change::DnsRuleDelete { .. }
        | Change::DnsRuleEnable { .. }
        | Change::DnsRuleSave { .. }
        | Change::ExitNodeApprove { .. }
        | Change::ShareCreate(_)
        | Change::ShareUpdate { .. }
        | Change::ShareEnable { .. }
        | Change::ShareDelete { .. }
        | Change::Restore { .. }
        | Change::Undo { .. } => (Some(Role::NetworkAdmin), Permission::Network),
        Change::Membership { .. } => (Some(Role::PeopleAdmin), Permission::People),
        Change::RoleSet { .. } => (None, Permission::Owner),
        // Tokens never manage integrations. Owners create tokens as owners;
        // people admins (when owners allow it) as people admins, so the
        // approval rules of their role apply.
        // Webhooks send organization data outside it: owners only, from
        // the app.
        Change::WebhookCreate(_) | Change::WebhookUpdate { .. } => {
            return (caller.token().is_none() && caller.holds(Role::Owner)).then_some(Role::Owner);
        }
        // What members' devices report is the organization's to decide:
        // owners, as owners (tokens are never owners).
        // How long a device goes without its person is theirs too.
        Change::Reauthentication(_)
        | Change::AnalyticsSettings(_)
        | Change::AnalyticsDomains(_)
        | Change::AnalyticsMoreDomains(_) => {
            return caller.holds(Role::Owner).then_some(Role::Owner);
        }
        Change::TokenCreate(_) => {
            if caller.token().is_some() {
                return None;
            }
            return if caller.holds(Role::Owner) {
                Some(Role::Owner)
            } else if caller.holds(Role::PeopleAdmin) {
                Some(Role::PeopleAdmin)
            } else {
                None
            };
        }
    };
    if !caller.may(permission) {
        return None;
    }
    match specific {
        Some(role) if caller.holds(role) => Some(role),
        Some(_) | None => Some(Role::Owner),
    }
}

pub(in crate::service) fn domain_ok(domain: &str) -> bool {
    OrgDomain::try_from(domain).is_ok()
}

fn problems(errors: &[acequia_policy::rules::RuleError]) -> AdminError {
    AdminError::Invalid(errors.iter().map(convert::problem).collect())
}

impl<C: Clock> Coordinator<C> {
    /// Prepares `change` against the current state. `undo_base` is set
    /// while preparing the inverse of a version: the subject must not have
    /// changed since.
    #[expect(clippy::too_many_lines, reason = "one arm per kind of change")]
    async fn prepare(&self, change: Change) -> Result<Prepared, AdminError> {
        let mut tx = self.store.read().await?;
        let current = tx.policy(self.org).await?;
        let version = current.as_ref().map_or(0, |policy| policy.version);
        let source = current.map(|policy| policy.source).unwrap_or_default();
        let prepared = match change {
            Change::Undo { version: undone } => {
                let row = tx
                    .policy_version(self.org, undone)
                    .await?
                    .ok_or(AdminError::NotFound)?;
                let inverse = row
                    .meta
                    .inverse
                    .ok_or_else(|| invalid(Field::Request, "this version cannot be undone"))?;
                let subject = row.meta.subject.unwrap_or_default();
                if let Some(changed_in) = changed_since(&mut tx, self.org, undone, &subject).await?
                {
                    return Err(AdminError::Stale { changed_in });
                }
                tx.commit().await?;
                let mut prepared = Box::pin(self.prepare(inverse)).await?;
                prepared.summary = format!("Undid version {undone}: {}", prepared.summary);
                return Ok(prepared);
            }
            Change::Restore { version: restored } => {
                let row = tx
                    .policy_version(self.org, restored)
                    .await?
                    .ok_or(AdminError::NotFound)?;
                if row.source == source {
                    return Err(AdminError::NoChange);
                }
                let candidate = Policy::parse(&row.source).map_err(|_| AdminError::Internal)?;
                Prepared {
                    change: Change::Restore { version: restored },
                    subject: ALL_RULES.to_owned(),
                    summary: format!("Restored the rules of version {restored}."),
                    rule: None,
                    inverse: Some(Change::Restore { version }),
                    effect: Effect::Policy(row.source),
                    version,
                    warnings: Vec::new(),
                    candidate: Some(candidate),
                    immediate: false,
                }
            }
            Change::RuleCreate(_)
            | Change::RuleUpdate { .. }
            | Change::RuleDelete { .. }
            | Change::RuleEnable { .. } => {
                tx.commit().await?;
                return self.prepare_rule(change, &source, version).await;
            }
            Change::ExitNodeApprove { device, approve } => {
                if device.org() != self.org {
                    return Err(AdminError::NotFound);
                }
                self.load_live_device(&mut tx, device).await?;
                let exit = tx.exit_node(device).await?.ok_or(AdminError::NotFound)?;
                let target = if approve {
                    wire::ExitState::Approved
                } else {
                    wire::ExitState::Rejected
                };
                if exit.state == target {
                    return Err(AdminError::NoChange);
                }
                let name = tx
                    .device(device)
                    .await?
                    .map_or_else(String::new, |found| found.name.to_string());
                Prepared {
                    change: Change::ExitNodeApprove { device, approve },
                    subject: format!("exit:{}", device.local()),
                    summary: format!(
                        "{} exit node {name} ({}).",
                        if approve { "Approved" } else { "Rejected" },
                        exit.region
                    ),
                    rule: None,
                    inverse: Some(Change::ExitNodeApprove {
                        device,
                        approve: !approve,
                    }),
                    effect: Effect::Exit { device, approve },
                    version,
                    warnings: Vec::new(),
                    candidate: None,
                    immediate: false,
                }
            }
            Change::DnsProfileAssign { group, profile } => {
                let found = self.load_group(&mut tx, group).await?;
                let profiles = tx.dns_profiles(self.org).await?;
                let (lists, block_doh) = match profile {
                    None => (Vec::new(), false),
                    Some(profile) => {
                        let row = profiles
                            .iter()
                            .find(|row| row.id == profile)
                            .ok_or(AdminError::NotFound)?;
                        (row.lists.clone(), row.block_doh)
                    }
                };
                let previous = tx.group_dns_profile(group).await?;
                let held = self.restore_group_filter(&mut tx, group).await?;
                let unfiltered = matches!(&held, Change::DnsGroupLists { filter, .. }
                    if filter.lists.is_empty() && !filter.block_doh);
                if previous == profile && (profile.is_some() || unfiltered) {
                    return Err(AdminError::NoChange);
                }
                let name = profile
                    .and_then(|profile| profiles.iter().find(|row| row.id == profile))
                    .map_or_else(|| "no filtering".to_owned(), |row| row.name.clone());
                Prepared {
                    change: Change::DnsProfileAssign { group, profile },
                    subject: format!("dns:{}", group.local()),
                    summary: format!("Set DNS filtering of {} to {name}.", found.name),
                    rule: None,
                    inverse: Some(match previous {
                        None if !unfiltered => held,
                        profile => Change::DnsProfileAssign { group, profile },
                    }),
                    effect: Effect::DnsProfile {
                        group,
                        profile,
                        lists,
                        block_doh,
                    },
                    version,
                    warnings: Vec::new(),
                    candidate: None,
                    immediate: false,
                }
            }
            Change::DnsAllowedDomains { group, domains } => {
                let found = self.load_group(&mut tx, group).await?;
                if domains.len() > DOMAINS_MAX {
                    return Err(invalid(Field::Request, "too many allowed domains"));
                }
                let domains: BTreeSet<String> = domains
                    .iter()
                    .map(|domain| domain.trim().trim_end_matches('.').to_lowercase())
                    .collect();
                if let Some(bad) = domains.iter().find(|domain| !domain_ok(domain)) {
                    return Err(invalid(Field::Request, &format!("`{bad}` is not a domain")));
                }
                let previous = tx
                    .allowed_domains(self.org, Some(group))
                    .await?
                    .remove(&group)
                    .unwrap_or_default();
                if previous == domains {
                    return Err(AdminError::NoChange);
                }
                Prepared {
                    change: Change::DnsAllowedDomains {
                        group,
                        domains: domains.iter().cloned().collect(),
                    },
                    subject: format!("dns:{}", group.local()),
                    summary: format!("Set {} allowed domains for {}.", domains.len(), found.name),
                    rule: None,
                    inverse: Some(Change::DnsAllowedDomains {
                        group,
                        domains: previous.into_iter().collect(),
                    }),
                    effect: Effect::DnsDomains { group, domains },
                    version,
                    warnings: Vec::new(),
                    candidate: None,
                    immediate: false,
                }
            }
            Change::ShareCreate(_)
            | Change::ShareUpdate { .. }
            | Change::ShareEnable { .. }
            | Change::ShareDelete { .. } => {
                let shares = tx.shares(self.org).await?;
                self.prepare_share(change, &shares, version)?
            }
            Change::RoleSet { user, role, member } => {
                let found = self.load_user(&mut tx, user).await?;
                if matches!(found.kind, crate::model::UserKind::Placeholder) && member {
                    return Err(invalid(Field::Request, "placeholders hold no roles"));
                }
                let holders = tx.role_members(self.org).await?;
                let holds = holders
                    .iter()
                    .any(|(held, holder, _)| *held == role && *holder == user);
                if holds == member {
                    return Err(AdminError::NoChange);
                }
                if role == Role::Owner && !member {
                    self.keep_an_owner(&mut tx, user).await?;
                }
                Prepared {
                    change: Change::RoleSet { user, role, member },
                    subject: format!("role:{}:{role}", user.local()),
                    summary: format!(
                        "{} {} the {role} role.",
                        if member { "Gave" } else { "Took from" },
                        found.name
                    ),
                    rule: None,
                    inverse: Some(Change::RoleSet {
                        user,
                        role,
                        member: !member,
                    }),
                    effect: Effect::Role { user, role, member },
                    version,
                    warnings: Vec::new(),
                    candidate: None,
                    immediate: false,
                }
            }
            change @ (Change::DnsListCreate(_)
            | Change::DnsListUpdate { .. }
            | Change::DnsListDelete { .. }
            | Change::DnsGroupLists { .. }) => {
                self.prepare_dns_list(&mut tx, change, version).await?
            }
            change @ (Change::DnsRuleCreate(_)
            | Change::DnsRuleUpdate { .. }
            | Change::DnsRuleDelete { .. }
            | Change::DnsRuleEnable { .. }
            | Change::DnsRuleSave { .. }) => {
                self.prepare_dns_rule(&mut tx, change, version).await?
            }
            Change::TokenCreate(spec) => self.prepare_token(&mut tx, spec, version).await?,
            Change::AnalyticsSettings(spec) => {
                self.prepare_analytics(&mut tx, spec, version).await?
            }
            Change::AnalyticsDomains(spec) => {
                self.prepare_analytics_domains(&mut tx, spec, version)
                    .await?
            }
            Change::AnalyticsMoreDomains(spec) => {
                self.prepare_analytics_more(&mut tx, spec, version).await?
            }
            Change::Reauthentication(spec) => {
                self.prepare_reauthentication(&mut tx, spec, version)
                    .await?
            }
            Change::WebhookCreate(spec) => {
                self.prepare_webhook_create(&mut tx, spec, version).await?
            }
            Change::WebhookUpdate { id, changes } => {
                if id.org() != self.org {
                    return Err(AdminError::NotFound);
                }
                self.prepare_webhook_update(&mut tx, id, changes, version)
                    .await?
            }
            Change::Membership {
                group,
                member,
                join,
            } => {
                let found = self.load_group(&mut tx, group).await?;
                let (name, already) = match member {
                    Member::User(user) => {
                        let user = self.load_user(&mut tx, user).await?;
                        (user.name.to_string(), user.groups.contains(&group))
                    }
                    Member::Device(device) => {
                        let device = self.load_live_device(&mut tx, device).await?;
                        (device.name.to_string(), device.groups.contains(&group))
                    }
                    Member::Group(child) => {
                        let child = self.load_group(&mut tx, child).await?;
                        (child.name.to_string(), child.parents.contains(&group))
                    }
                };
                if already == join {
                    return Err(AdminError::NoChange);
                }
                if let (Member::Group(child), true) = (member, join) {
                    let nesting = tx.all_group_parents(self.org).await?;
                    let mut pending = vec![group];
                    let mut seen = BTreeSet::new();
                    while let Some(at) = pending.pop() {
                        if at == child {
                            return Err(invalid(
                                Field::Request,
                                "a group cannot be nested in itself",
                            ));
                        }
                        if seen.insert(at)
                            && let Some(parents) = nesting.get(&at)
                        {
                            pending.extend(parents.iter().copied());
                        }
                    }
                }
                let member_key = match member {
                    Member::User(id) => format!("u{}", id.local()),
                    Member::Device(id) => format!("d{}", id.local()),
                    Member::Group(id) => format!("g{}", id.local()),
                };
                Prepared {
                    change: Change::Membership {
                        group,
                        member,
                        join,
                    },
                    subject: format!("member:{}:{member_key}", group.local()),
                    summary: format!(
                        "{} {name} {} {}.",
                        if join { "Added" } else { "Removed" },
                        if join { "to" } else { "from" },
                        found.name
                    ),
                    rule: None,
                    inverse: Some(Change::Membership {
                        group,
                        member,
                        join: !join,
                    }),
                    effect: Effect::Membership {
                        group,
                        member,
                        join,
                    },
                    version,
                    warnings: Vec::new(),
                    candidate: None,
                    immediate: false,
                }
            }
        };
        tx.commit().await?;
        Ok(prepared)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "validation, summary and inverse of one rule change"
    )]
    async fn prepare_rule(
        &self,
        change: Change,
        source: &str,
        version: u64,
    ) -> Result<Prepared, AdminError> {
        let policy = Policy::parse(source).map_err(|error| {
            tracing::error!(%error, "the stored policy does not parse");
            AdminError::Internal
        })?;
        let shared = self.received_shares().await?;
        let org = self.org;
        let fresh = RuleId::random(org).map_err(Error::Randomness)?;
        self.on_snapshot(move |snapshot| {
            let catalog = SnapshotCatalog {
                org,
                directory: &snapshot.directory,
                shared: &shared,
            };
            let mut set = RuleSet::recognise(&policy, org);
            let before_of = |set: &RuleSet, id: RuleId| set.get(convert::rule_id(id)).cloned();
            let (id, before) = match &change {
                Change::RuleCreate(_) => (fresh, None),
                Change::RuleUpdate { id, .. }
                | Change::RuleDelete { id }
                | Change::RuleEnable { id, .. } => {
                    if id.org() != org {
                        return Err(AdminError::NotFound);
                    }
                    (*id, before_of(&set, *id))
                }
                _ => return Err(AdminError::Internal),
            };
            let mut warnings = Vec::new();
            match &change {
                Change::RuleCreate(spec) | Change::RuleUpdate { rule: spec, .. } => {
                    if spec.who.except.len() > EXCEPTIONS_HARD_MAX
                        || spec.reaches.except.len() > EXCEPTIONS_HARD_MAX
                    {
                        return Err(invalid(Field::Except, "too many exceptions"));
                    }
                    let rule = convert::rule(id, spec)
                        .map_err(|problem| AdminError::Invalid(vec![problem]))?;
                    warnings = set
                        .upsert(rule, &catalog)
                        .map_err(|invalid| problems(&invalid.errors))?;
                }
                Change::RuleDelete { .. } => {
                    if !set.remove(convert::rule_id(id)) {
                        return Err(AdminError::NotFound);
                    }
                }
                Change::RuleEnable { enabled, .. } => {
                    if before
                        .as_ref()
                        .is_some_and(|entry| entry.enabled() == *enabled)
                    {
                        return Err(AdminError::NoChange);
                    }
                    if !set.set_enabled(convert::rule_id(id), *enabled) {
                        return Err(AdminError::NotFound);
                    }
                }
                _ => return Err(AdminError::Internal),
            }
            let after = set.get(convert::rule_id(id)).cloned();
            let new_source = set.to_cedar();
            if new_source == source {
                return Err(AdminError::NoChange);
            }
            let candidate = Policy::parse(&new_source).map_err(|error| {
                tracing::error!(%error, "an emitted rule set does not parse");
                AdminError::Internal
            })?;
            let visual = |entry: &Option<RuleEntry>| match entry {
                Some(RuleEntry::Visual(rule)) => Some(rule.clone()),
                Some(RuleEntry::Advanced(_)) | None => None,
            };
            let summary = match (&before, &after) {
                (Some(RuleEntry::Advanced(rule)), _) | (_, Some(RuleEntry::Advanced(rule))) => {
                    let name = rule
                        .name
                        .clone()
                        .unwrap_or_else(|| "hand-written rule".to_owned());
                    match &change {
                        Change::RuleDelete { .. } => format!("Deleted rule {name}."),
                        Change::RuleEnable { enabled, .. } => format!(
                            "Turned {} rule {name}.",
                            if *enabled { "on" } else { "off" }
                        ),
                        _ => format!("Edited rule {name}."),
                    }
                }
                _ => summarize_change(visual(&before).as_ref(), visual(&after).as_ref()),
            };
            let inverse = match (&before, &change) {
                (None, _) => Some(Change::RuleDelete { id }),
                (Some(_), Change::RuleEnable { enabled, .. }) => Some(Change::RuleEnable {
                    id,
                    enabled: !enabled,
                }),
                (Some(RuleEntry::Visual(rule)), _) => Some(Change::RuleUpdate {
                    id,
                    rule: convert::wire_rule(rule),
                }),
                (Some(RuleEntry::Advanced(_)), _) => None,
            };
            let concrete = match change {
                Change::RuleCreate(spec) => Change::RuleUpdate { id, rule: spec },
                other => other,
            };
            Ok(Prepared {
                change: concrete,
                subject: rule_subject(id),
                summary,
                rule: Some(id),
                inverse,
                effect: Effect::Policy(new_source),
                version,
                warnings: warnings.iter().map(convert::warning).collect(),
                candidate: Some(candidate),
                immediate: false,
            })
        })
        .await?
    }

    #[expect(clippy::too_many_lines, reason = "one arm per kind of share change")]
    fn prepare_share(
        &self,
        change: Change,
        shares: &[ShareRow],
        version: u64,
    ) -> Result<Prepared, AdminError> {
        let existing = |id: ShareId| {
            shares
                .iter()
                .find(|share| share.id == id && share.direction == wire::ShareDirection::Offered)
                .cloned()
                .ok_or(AdminError::NotFound)
        };
        let row = |id: ShareId, spec: &wire::ShareSpec, created_at: Timestamp| {
            Box::new(ShareRow {
                id,
                direction: wire::ShareDirection::Offered,
                group: spec.group,
                partner: spec.partner,
                partner_domain: spec.partner_domain.clone(),
                ports: spec.ports.clone(),
                enabled: spec.enabled,
                created_at,
            })
        };
        let spec_of = |share: &ShareRow| wire::ShareSpec {
            group: share.group,
            partner: share.partner,
            partner_domain: share.partner_domain.clone(),
            ports: share.ports.clone(),
            enabled: share.enabled,
        };
        let check = |spec: &wire::ShareSpec| -> Result<(), AdminError> {
            if spec.group.org() != self.org || spec.partner == self.org {
                return Err(invalid(
                    Field::Request,
                    "share one of your groups with a partner",
                ));
            }
            bounded(&spec.partner_domain, 253, Field::Request, false)?;
            if spec.ports.len() > acequia_policy::rules::PORTS_MAX {
                return Err(invalid(Field::Ports, "too many ports"));
            }
            Ok(())
        };
        let (id, effect, inverse, summary) = match change {
            Change::ShareCreate(spec) => {
                check(&spec)?;
                let id = ShareId::random(self.org).map_err(Error::Randomness)?;
                (
                    id,
                    Effect::Share(row(id, &spec, self.now())),
                    Some(Change::ShareDelete { id }),
                    format!("Offered a share to {}.", spec.partner_domain),
                )
            }
            Change::ShareUpdate { id, share: spec } => {
                check(&spec)?;
                let old = existing(id)?;
                (
                    id,
                    Effect::Share(row(id, &spec, old.created_at)),
                    Some(Change::ShareUpdate {
                        id,
                        share: spec_of(&old),
                    }),
                    format!("Edited the share with {}.", spec.partner_domain),
                )
            }
            Change::ShareEnable { id, enabled } => {
                let old = existing(id)?;
                if old.enabled == enabled {
                    return Err(AdminError::NoChange);
                }
                let mut spec = spec_of(&old);
                spec.enabled = enabled;
                (
                    id,
                    Effect::Share(row(id, &spec, old.created_at)),
                    Some(Change::ShareEnable {
                        id,
                        enabled: !enabled,
                    }),
                    format!(
                        "Turned {} the share with {}.",
                        if enabled { "on" } else { "off" },
                        old.partner_domain
                    ),
                )
            }
            Change::ShareDelete { id } => {
                let old = existing(id)?;
                (
                    id,
                    Effect::ShareDelete(id),
                    Some(Change::ShareUpdate {
                        id,
                        share: spec_of(&old),
                    }),
                    format!("Withdrew the share with {}.", old.partner_domain),
                )
            }
            _ => return Err(AdminError::Internal),
        };
        let concrete = match &effect {
            Effect::Share(share) => Change::ShareUpdate {
                id,
                share: spec_of(share),
            },
            _ => Change::ShareDelete { id },
        };
        Ok(Prepared {
            change: concrete,
            subject: format!("share:{}", id.local()),
            summary,
            rule: None,
            inverse,
            effect,
            version,
            warnings: Vec::new(),
            candidate: None,
            immediate: false,
        })
    }

    /// Impact measurements this replica compiled (not served from kept
    /// ones).
    #[must_use]
    pub fn impact_measurements(&self) -> u64 {
        self.previews.computed()
    }

    /// What `prepared` does to access, measured on the current snapshot,
    /// spending `limited`'s budget of measurements when the result is not
    /// kept yet (previews, request views, edits and submissions, which an
    /// administrator can repeat at will; approvals and the operator are
    /// not limited).
    pub(super) async fn measure_for(
        &self,
        prepared: &Prepared,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
        limited: Option<UserId>,
    ) -> Result<Impact, AdminError> {
        let measurement = self
            .on_snapshot(|snapshot| Measurement::of(snapshot, prepared))
            .await??;
        let mut measured = match measurement {
            Measurement::Nothing => {
                let mut impact = Impact::default();
                impact.warnings.extend(prepared.warnings.iter().cloned());
                return Ok(impact);
            }
            Measurement::Done(impact) => *impact,
            Measurement::Compile(job) => self.compile(*job, limited).await?,
        };
        measured.connected_losing = measured
            .losses
            .keys()
            .copied()
            .filter(|&device| online(device))
            .collect();
        let mut impact = convert::impact(&measured);
        impact.warnings.extend(prepared.warnings.iter().cloned());
        Ok(impact)
    }

    /// Runs `job` on the blocking pool, in this replica's turn, unless its
    /// result is kept.
    async fn compile(
        &self,
        job: CompileJob,
        limited: Option<UserId>,
    ) -> Result<acequia_policy::Impact, AdminError> {
        if let Some(kept) = self.previews.cached(&job.key) {
            return Ok(kept);
        }
        if let Some(user) = limited
            && !self.previews.allow(user)
        {
            return Err(AdminError::Limited);
        }
        let _turn = self.previews.turn().await;
        // Another call may have measured the same change while this one
        // waited for its turn.
        if let Some(kept) = self.previews.cached(&job.key) {
            return Ok(kept);
        }
        let key = job.key.clone();
        let impact = tokio::task::spawn_blocking(move || job.run())
            .await
            .map_err(|error| {
                tracing::error!(%error, "measuring a change failed");
                AdminError::Internal
            })??;
        self.previews.keep(key, impact.clone());
        Ok(impact)
    }

    /// Writes `prepared` as one version, checking the policy did not move
    /// since it was prepared. `Ok(None)` when it did (prepare again).
    #[expect(
        clippy::too_many_lines,
        reason = "one arm per kind of effect, in one transaction"
    )]
    async fn write(
        &self,
        prepared: &Prepared,
        meta: VersionMeta,
        base: Option<u64>,
        seen: Option<u64>,
        reach: Reach,
    ) -> Result<Option<u64>, AdminError> {
        let mut tx = self.directory_write().await?;
        let current = tx.policy(self.org).await?;
        if current.as_ref().map_or(0, |policy| policy.version) != prepared.version {
            return Ok(None);
        }
        // Checked under the organization lock, so no version on the same
        // subject can slip in between the check and the write.
        if let Some(base) = base
            && let Some(changed_in) =
                changed_since(&mut tx, self.org, base, &prepared.subject).await?
        {
            return Err(if meta.request.is_some() {
                AdminError::Stale { changed_in }
            } else {
                AdminError::StaleBase {
                    current: prepared.version,
                }
            });
        }
        let current_source = current.map(|policy| policy.source).unwrap_or_default();
        let now = self.now();
        let (source, changed) = match &prepared.effect {
            Effect::Policy(source) => (source.clone(), *source != current_source),
            Effect::Exit { device, approve } => {
                let state = if *approve {
                    wire::ExitState::Approved
                } else {
                    wire::ExitState::Rejected
                };
                tx.set_exit_state(*device, state, meta.approver.or(meta.author), now)
                    .await?;
                (current_source, false)
            }
            Effect::DnsProfile {
                group,
                profile,
                lists,
                block_doh,
            } => {
                self.assign_profile(&mut tx, *group, *profile, lists, *block_doh)
                    .await?;
                (current_source, false)
            }
            Effect::DnsDomains { group, domains } => {
                tx.set_allowed_domains(*group, domains, self.fresh_rule()?)
                    .await?;
                (current_source, false)
            }
            Effect::Share(share) => {
                tx.upsert_share(share).await?;
                (current_source, false)
            }
            Effect::ShareDelete(id) => {
                tx.delete_share(*id).await?;
                (current_source, false)
            }
            Effect::Role { user, role, member } => {
                if *role == Role::Owner && !*member {
                    self.keep_an_owner(&mut tx, *user).await?;
                }
                tx.set_role(*role, *user, *member, now).await?;
                (current_source, false)
            }
            Effect::Membership {
                group,
                member,
                join,
            } => {
                // Under the organization lock: a role granted or a member
                // added since the change was checked counts.
                self.check_membership_reach(&mut tx, *group, *member, *join, reach)
                    .await?;
                match (member, join) {
                    (Member::User(user), true) => tx.add_user_group(*user, *group).await?,
                    (Member::User(user), false) => tx.remove_user_group(*user, *group).await?,
                    (Member::Device(device), true) => tx.add_device_group(*device, *group).await?,
                    (Member::Device(device), false) => {
                        tx.remove_device_group(*device, *group).await?
                    }
                    (Member::Group(child), true) => tx.add_group_parent(*child, *group).await?,
                    (Member::Group(child), false) => tx.remove_group_parent(*child, *group).await?,
                };
                (current_source, false)
            }
            Effect::Token(spec) => {
                self.insert_token(&mut tx, spec, &meta, now).await?;
                (current_source, false)
            }
            Effect::WebhookCreate(spec) => {
                self.insert_webhook(&mut tx, spec, &meta, now).await?;
                (current_source, false)
            }
            Effect::WebhookUpdate { id, changes } => {
                self.change_webhook(&mut tx, *id, changes).await?;
                (current_source, false)
            }
            Effect::AnalyticsSettings(spec) => {
                self.write_analytics(&mut tx, spec).await?;
                (current_source, false)
            }
            Effect::AnalyticsDomains(spec) => {
                self.write_analytics_domains(&mut tx, spec).await?;
                (current_source, false)
            }
            Effect::AnalyticsMoreDomains(spec) => {
                self.write_analytics_more(&mut tx, spec).await?;
                (current_source, false)
            }
            Effect::DnsList(list) => {
                tx.upsert_dns_list(list).await?;
                tx.touch_list_rules(self.org, &list.url).await?;
                (current_source, false)
            }
            Effect::DnsListDelete(id) => {
                tx.delete_dns_list(*id).await?;
                (current_source, false)
            }
            Effect::DnsRule { before, row } => {
                let mut row = DnsRuleRow::clone(row);
                if before.is_none() {
                    row.created_by = meta.author;
                }
                tx.put_dns_rule(&row).await?;
                (current_source, false)
            }
            Effect::DnsRuleDelete { id, .. } => {
                tx.delete_dns_rule(*id).await?;
                (current_source, false)
            }
            Effect::DnsGroupLists {
                group,
                lists,
                block_doh,
            } => {
                tx.set_group_dns_profile(*group, None).await?;
                tx.set_group_lists(*group, lists, *block_doh, self.fresh_rule()?)
                    .await?;
                (current_source, false)
            }
            Effect::Reauthentication(spec) => {
                self.save_reauthentication(&mut tx, spec).await?;
                (current_source, false)
            }
        };
        let saved = tx
            .insert_policy_version(self.org, &source, now, changed)
            .await?;
        if changed {
            // The new text's schedules are evaluated from now.
            tx.set_schedule_epoch(self.org, now.0).await?;
        }
        tx.insert_version_meta(self.org, saved.version, &meta)
            .await?;
        // The request is approved in the same transaction: of two approvers
        // racing, one applies and the other finds it decided; an update by
        // its author since the approver looked, or either of them losing
        // the role meanwhile, refuses it.
        if let Some(request) = meta.request {
            let pending = tx
                .request(request)
                .await?
                .filter(|row| row.status == wire::RequestStatus::Pending && now < row.expires_at);
            let Some(row) = pending else {
                return Err(AdminError::NotPending(wire::RequestStatus::Approved));
            };
            if seen.is_some_and(|seen| seen != row.revision) {
                return Err(AdminError::StaleBase {
                    current: row.revision,
                });
            }
            let mut deciders = vec![row.author];
            deciders.extend(meta.approver);
            for user in deciders {
                let suspended = tx
                    .user(user)
                    .await?
                    .is_some_and(|found| found.suspended.is_some());
                let roles = tx.roles_of(user).await?;
                if suspended || !roles.contains(&row.role) && !roles.contains(&Role::Owner) {
                    return Err(AdminError::Forbidden);
                }
            }
            tx.decide_request(
                row.id,
                wire::RequestStatus::Approved,
                meta.approver,
                now,
                "",
                Some(saved.version),
            )
            .await?;
            let data = Self::request_event(&row, Some("approved"), Some(saved.version));
            self.emit(&mut tx, wire::EventType::RequestDecided, data)
                .await?;
        }
        tx.commit().await?;
        if matches!(
            prepared.effect,
            Effect::AnalyticsSettings(_)
                | Effect::AnalyticsDomains(_)
                | Effect::AnalyticsMoreDomains(_)
        ) && let Err(error) = self.refresh_analytics_policy().await
        {
            tracing::warn!(%error, "analytics policy not refreshed; the revision poll will");
        }
        if matches!(
            prepared.effect,
            Effect::DnsList(_) | Effect::DnsProfile { .. } | Effect::DnsGroupLists { .. }
        ) {
            self.lists_due.notify_one();
        }
        Ok(Some(saved.version))
    }

    /// Replaces what a group filters with by a profile's lists.
    async fn assign_profile(
        &self,
        tx: &mut Tx,
        group: GroupId,
        profile: Option<DnsProfileId>,
        lists: &[(String, BlocklistFormat)],
        block_doh: bool,
    ) -> Result<(), Error> {
        tx.set_group_dns_profile(group, profile).await?;
        for (url, format) in lists {
            self.ensure_list(tx, url, *format).await?;
        }
        let ids: Vec<DnsListId> = tx
            .dns_lists(self.org)
            .await?
            .into_iter()
            .filter(|list| lists.iter().any(|(url, _)| *url == list.url))
            .map(|list| list.id)
            .collect();
        tx.set_group_lists(group, &ids, block_doh, self.fresh_rule()?)
            .await?;
        Ok(())
    }

    /// Prepares and writes a change as one version, retrying when another
    /// writer moved the policy in between. The change must be within
    /// `by.reach` when written; measurements not kept yet are spent from
    /// `by.limited`'s budget.
    async fn apply(
        &self,
        change: &Change,
        mut meta: VersionMeta,
        base: Option<u64>,
        seen: Option<u64>,
        by: Applier,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
    ) -> Result<(u64, Prepared), AdminError> {
        for _ in 0..APPLY_ATTEMPTS {
            let prepared = self.prepare(change.clone()).await?;
            let impact = self.measure_for(&prepared, online, by.limited).await?;
            meta.summary.clone_from(&prepared.summary);
            meta.subject = Some(prepared.subject.clone());
            meta.rule = prepared.rule;
            meta.change = Some(prepared.change.clone());
            meta.inverse.clone_from(&prepared.inverse);
            meta.impact = Some(impact);
            if let Some(version) = self
                .write(&prepared, meta.clone(), base, seen, by.reach)
                .await?
            {
                tracing::info!(version, subject = %prepared.subject, "change applied");
                return Ok((version, prepared));
            }
        }
        Err(AdminError::Limited)
    }

    /// Checks a change edited against `base` still applies: stale when a
    /// newer version changed its subject.
    async fn check_base(&self, prepared: &Prepared, base: u64) -> Result<(), AdminError> {
        let mut tx = self.store.read().await?;
        let changed = changed_since(&mut tx, self.org, base, &prepared.subject).await?;
        tx.commit().await?;
        match changed {
            Some(_) => Err(AdminError::StaleBase {
                current: prepared.version,
            }),
            None => Ok(()),
        }
    }

    /// Pending requests on a subject conflicting with `subject`, but not
    /// `except`.
    pub(super) async fn pending_on(
        &self,
        subject: &str,
        except: Option<ChangeRequestId>,
    ) -> Result<Vec<RequestRow>, Error> {
        let mut tx = self.store.read().await?;
        let pending = tx.requests(self.org, true, 10_000).await?;
        tx.commit().await?;
        Ok(pending
            .into_iter()
            .filter(|request| Some(request.id) != except && conflicts(&request.subject, subject))
            .collect())
    }

    pub(super) async fn preview(
        &self,
        caller: &Caller,
        change: Change,
        base_version: u64,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
    ) -> Result<AdminReply, AdminError> {
        let role = acting_role(caller, &change).ok_or(AdminError::Forbidden)?;
        self.check_change_reach(caller, &change).await?;
        let prepared = self.prepare(change).await?;
        self.check_base(&prepared, base_version).await?;
        let started = std::time::Instant::now();
        let impact = self
            .measure_for(&prepared, online, Some(caller.user))
            .await?;
        let kind = crate::metrics::variant_name(&prepared.change);
        self.count_fact(
            acequia_core::control::admin::Dataset::ImpactPreviews,
            (kind, ""),
            &[
                1,
                i64::from(impact.updated_nodes),
                i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX),
            ],
        );
        let needs_approval = self.role_size(role).await? > 1;
        let pending_conflict = self
            .pending_on(&prepared.subject, None)
            .await?
            .first()
            .map(|request| request.id);
        Ok(AdminReply::Preview(Box::new(Preview {
            impact,
            summary: prepared.summary,
            needs_approval,
            pending_conflict,
        })))
    }

    pub(super) async fn role_size(&self, role: Role) -> Result<usize, Error> {
        let mut tx = self.store.read().await?;
        let members = tx.role_members(self.org).await?;
        tx.commit().await?;
        Ok(members.iter().filter(|(held, _, _)| *held == role).count())
    }

    pub(super) async fn submit(
        &self,
        caller: &Caller,
        change: Change,
        base_version: u64,
        note: &str,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
        notices: &mut Vec<Dispatch>,
    ) -> Result<AdminReply, AdminError> {
        bounded(note, NOTE_MAX, Field::Note, true)?;
        let role = acting_role(caller, &change).ok_or(AdminError::Forbidden)?;
        self.check_change_reach(caller, &change).await?;
        let prepared = self.prepare(change.clone()).await?;
        self.check_base(&prepared, base_version).await?;
        if prepared.immediate || self.role_size(role).await? <= 1 {
            let meta = VersionMeta {
                author: Some(caller.user),
                author_token: caller.token(),
                note: note.to_owned(),
                ..VersionMeta::default()
            };
            let by = Applier {
                reach: caller.reach(),
                limited: Some(caller.user),
            };
            let (version, applied) = self
                .apply(&change, meta, Some(base_version), None, by, online)
                .await?;
            self.applied_notices(&applied, version, None, notices)
                .await?;
            return Ok(AdminReply::Submitted(Submitted::Applied { version }));
        }
        let mut tx = self.store.read().await?;
        let settings = tx.settings(self.org).await?;
        tx.commit().await?;
        // On the caller's budget like a preview: withdrawing frees a place
        // under the cap of pending requests, so the cap alone does not bound
        // submissions. One following its preview finds the result kept.
        let impact = self
            .measure_for(&prepared, online, Some(caller.user))
            .await?;
        let pending_conflict = self
            .pending_on(&prepared.subject, None)
            .await?
            .first()
            .map(|request| request.id);
        let now = self.now();
        let row = RequestRow {
            id: ChangeRequestId::random(self.org).map_err(Error::Randomness)?,
            author: caller.user,
            role,
            base_version: prepared.version.max(base_version),
            subject: prepared.subject.clone(),
            change: requested(change, &prepared),
            summary: prepared.summary.clone(),
            note: note.to_owned(),
            status: wire::RequestStatus::Pending,
            impact,
            created_at: now,
            expires_at: Timestamp(now.0.saturating_add(settings.request_expiry_secs)),
            decided_by: None,
            decided_at: None,
            reason: String::new(),
            applied_version: None,
            revision: 0,
            author_token: caller.token(),
        };
        // Counted and inserted under one lock, so concurrent submissions
        // cannot pass the cap together.
        let mut tx = self.store.write().await?;
        tx.lock_requests(self.org).await?;
        if tx.pending_by(caller.user).await? >= MAX_PENDING_PER_AUTHOR {
            return Err(AdminError::TooManyPending {
                max: MAX_PENDING_PER_AUTHOR,
            });
        }
        tx.insert_request(&row).await?;
        let data = Self::request_event(&row, None, None);
        self.emit(&mut tx, wire::EventType::RequestCreated, data)
            .await?;
        tx.commit().await?;
        tracing::info!(request = %row.id, subject = %row.subject, "change request created");
        notices.push(Dispatch {
            audience: Audience::Approvers {
                role,
                except: Some(caller.user),
            },
            notice: Notice::Admin(wire::AdminEvent::RequestCreated {
                id: row.id,
                author: caller.user,
                summary: row.summary,
            }),
        });
        Ok(AdminReply::Submitted(Submitted::Requested {
            id: row.id,
            pending_conflict,
        }))
    }

    /// Notices after a version was applied: admins refresh, and authors of
    /// requests on the same subject learn theirs became stale.
    pub(super) async fn applied_notices(
        &self,
        applied: &Prepared,
        version: u64,
        request: Option<ChangeRequestId>,
        notices: &mut Vec<Dispatch>,
    ) -> Result<(), Error> {
        notices.push(Dispatch {
            audience: Audience::Admins,
            notice: Notice::PolicyChanged { version },
        });
        if let Change::TokenCreate(spec) = &applied.change
            && spec.lifetime == wire::TokenLifetime::Never
        {
            let mut tx = self.store.read().await?;
            let token = tx.token_by_name(self.org, &spec.name).await?;
            let author = tx.policy_version(self.org, version).await?;
            tx.commit().await?;
            if let (Some(token), Some(author)) = (token, author.and_then(|row| row.meta.author)) {
                notices.push(Dispatch {
                    audience: Audience::Approvers {
                        role: Role::Owner,
                        except: None,
                    },
                    notice: Notice::Admin(wire::AdminEvent::TokenWithoutExpiry {
                        token: token.id,
                        name: token.name,
                        by: author,
                    }),
                });
            }
        }
        for stale in self.pending_on(&applied.subject, request).await? {
            notices.push(Dispatch {
                audience: Audience::Users(BTreeSet::from([stale.author])),
                notice: Notice::Admin(wire::AdminEvent::RequestStale {
                    id: stale.id,
                    changed_in: version,
                }),
            });
        }
        Ok(())
    }

    /// Re-prepares a request's change on the current state.
    pub(super) async fn reprepare(&self, request: &RequestRow) -> Result<Prepared, AdminError> {
        if let Some(changed_in) = self.stale_in(request).await? {
            return Err(AdminError::Stale { changed_in });
        }
        self.prepare(request.change.clone()).await
    }

    /// The version that made `request` stale, if any.
    pub(super) async fn stale_in(&self, request: &RequestRow) -> Result<Option<u64>, Error> {
        let mut tx = self.store.read().await?;
        let changed =
            changed_since(&mut tx, self.org, request.base_version, &request.subject).await?;
        tx.commit().await?;
        Ok(changed)
    }

    /// Applies a request's change, at the revision `request` holds, as a
    /// version approved by `approver`, within the approver's reach.
    /// Approving decides the request, so it is not on a budget.
    pub(super) async fn apply_request(
        &self,
        request: &RequestRow,
        approver: &Caller,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
    ) -> Result<(u64, Prepared), AdminError> {
        self.reprepare(request).await?;
        let meta = VersionMeta {
            author: Some(request.author),
            author_token: request.author_token,
            approver: Some(approver.user),
            request: Some(request.id),
            note: request.note.clone(),
            ..VersionMeta::default()
        };
        let by = Applier {
            reach: approver.reach(),
            limited: None,
        };
        self.apply(
            &request.change,
            meta,
            Some(request.base_version),
            Some(request.revision),
            by,
            online,
        )
        .await
    }

    /// Prepares a change for a request: what a request stores, measured
    /// on `caller`'s budget.
    pub(super) async fn prepare_request(
        &self,
        caller: &Caller,
        change: Change,
        online: &(dyn Fn(DeviceId) -> bool + Sync),
    ) -> Result<(Prepared, Impact), AdminError> {
        let prepared = self.prepare(change).await?;
        let impact = self
            .measure_for(&prepared, online, Some(caller.user))
            .await?;
        Ok((prepared, impact))
    }

    /// Applies `change` as the server operator (the coordinator CLI): one
    /// version without author or approval, for bootstrapping (the first
    /// owner) and operating without the app.
    ///
    /// # Errors
    ///
    /// What preparing or applying the change gives ([`AdminError`]).
    pub async fn apply_as_operator(&self, change: Change) -> Result<u64, AdminError> {
        let meta = VersionMeta {
            note: "applied with the coordinator CLI".to_owned(),
            ..VersionMeta::default()
        };
        let by = Applier {
            reach: Reach::Anyone,
            limited: None,
        };
        let (version, _) = self
            .apply(&change, meta, None, None, by, &|_| false)
            .await?;
        Ok(version)
    }

    /// Applies `change` as the server operator with `meta` (an author on
    /// whose behalf it is made, say): one version without approval.
    pub(super) async fn apply_operator_change(
        &self,
        change: Change,
        meta: VersionMeta,
    ) -> Result<u64, AdminError> {
        let by = Applier {
            reach: Reach::Anyone,
            limited: None,
        };
        let (version, _) = self
            .apply(&change, meta, None, None, by, &|_| false)
            .await?;
        Ok(version)
    }

    pub(super) fn acting_role_for(caller: &Caller, change: &Change) -> Option<Role> {
        acting_role(caller, change)
    }

    /// Checks a membership change stays within the caller's reach before
    /// any work is spent on it: a people admin changes the groups of people
    /// without roles only (their own included), adds them only to groups
    /// holding no role holder, and nests or unnests only groups holding no
    /// role holder, so they cannot grant themselves or another
    /// administrator access, nor cut an owner off. Checked again
    /// when the change is written, under the organization lock.
    pub(super) async fn check_change_reach(
        &self,
        caller: &Caller,
        change: &Change,
    ) -> Result<(), AdminError> {
        if let Change::TokenCreate(spec) = change {
            // Delegation never widens: only roles the caller may hand out.
            return if self.delegable_roles(caller).await?.contains(&spec.role) {
                Ok(())
            } else {
                Err(AdminError::Forbidden)
            };
        }
        let Change::Membership {
            group,
            member,
            join,
        } = change
        else {
            return Ok(());
        };
        let mut tx = self.store.read().await?;
        self.check_membership_reach(&mut tx, *group, *member, *join, caller.reach())
            .await?;
        tx.commit().await?;
        Ok(())
    }
}

/// What a request stores: a rule creation keeps the id it was prepared
/// with, so approval creates that rule.
fn requested(change: Change, prepared: &Prepared) -> Change {
    match change {
        Change::RuleCreate(_) => prepared.change.clone(),
        other => other,
    }
}

/// The first version after `base` whose subject conflicts with `subject`.
async fn changed_since(
    tx: &mut Tx,
    org: acequia_core::OrgId,
    base: u64,
    subject: &str,
) -> Result<Option<u64>, Error> {
    Ok(tx
        .subjects_since(org, base)
        .await?
        .into_iter()
        .find(|(_, changed)| {
            changed
                .as_deref()
                .is_some_and(|changed| conflicts(changed, subject))
        })
        .map(|(version, _)| version))
}

/// A fresh compiler of `policy` over `directory` at the schedule `epoch`.
fn fresh(
    policy: &Policy,
    directory: &acequia_policy::Directory,
    epoch: i64,
) -> Result<Compiler, AdminError> {
    policy
        .compiler_at(directory, instant(epoch))
        .map_err(|error| {
            tracing::error!(%error, "cannot compile a candidate directory");
            AdminError::Internal
        })
}

/// How a change is measured, decided on the snapshot.
enum Measurement {
    /// Nothing to measure.
    Nothing,
    /// Measured already: cheap enough to do under the snapshot.
    Done(Box<acequia_policy::Impact>),
    /// A compilation, run off the snapshot.
    Compile(Box<CompileJob>),
}

impl Measurement {
    /// These devices filter DNS another way; no access changes.
    fn updated(devices: impl IntoIterator<Item = DeviceId>) -> Self {
        let updated = devices
            .into_iter()
            .map(|device| (device, acequia_policy::Affected::Inbound))
            .collect();
        Self::Done(Box::new(acequia_policy::Impact {
            updated,
            ..acequia_policy::Impact::default()
        }))
    }

    fn of(snapshot: &Snapshot, prepared: &Prepared) -> Result<Self, AdminError> {
        // A compiler equal to the snapshot's, sharing its index: the
        // snapshot can move on while the job runs (its next update copies
        // the index instead of changing it under the job).
        let before = || snapshot.compiler.with_policy(snapshot.compiler.policy());
        let job = |after, edits| {
            Ok(Self::Compile(Box::new(CompileJob {
                key: PreviewKey {
                    change: measured_change(prepared),
                    version: prepared.version,
                    revision: snapshot.revision(),
                    epoch: snapshot.epoch,
                },
                before: before(),
                after,
                edits,
                epoch: snapshot.epoch,
            })))
        };
        match &prepared.effect {
            Effect::Policy(_) => match &prepared.candidate {
                Some(candidate) => job(After::Policy(candidate.clone()), vec![Edit::Policy]),
                None => Ok(Self::Nothing),
            },
            Effect::Exit { device, approve } => {
                let mut directory = snapshot.directory.clone();
                directory.set_exit_node(*device, *approve);
                job(After::Directory(directory), vec![Edit::Device(*device)])
            }
            Effect::Membership {
                group,
                member,
                join,
            } => {
                let (directory, edit) = membership(snapshot, *group, *member, *join);
                job(After::Directory(directory), vec![edit])
            }
            Effect::DnsProfile { group, .. }
            | Effect::DnsDomains { group, .. }
            | Effect::DnsGroupLists { group, .. } => {
                Ok(Self::updated(snapshot.compiler.devices_in(*group)))
            }
            Effect::DnsRule { before, row } => {
                let org = row.id.org();
                let mut devices = snapshot.dns_devices(org, &row.rule.who);
                if let Some(before) = before {
                    devices.extend(snapshot.dns_devices(org, before));
                }
                Ok(Self::updated(devices))
            }
            Effect::DnsRuleDelete { id, who } => {
                Ok(Self::updated(snapshot.dns_devices(id.org(), who)))
            }
            Effect::Share(_)
            | Effect::ShareDelete(_)
            | Effect::Role { .. }
            | Effect::Token(_)
            | Effect::WebhookCreate(_)
            | Effect::WebhookUpdate { .. }
            | Effect::AnalyticsSettings(_)
            | Effect::AnalyticsDomains(_)
            | Effect::AnalyticsMoreDomains(_)
            | Effect::Reauthentication(_)
            | Effect::DnsList(_)
            | Effect::DnsListDelete(_) => Ok(Self::Done(Box::default())),
        }
    }
}

/// The change a measurement is kept under. A rule creation is prepared
/// with a fresh rule id, which changes nothing about access: it is kept as
/// the creation it was asked as, so previewing it again finds it.
fn measured_change(prepared: &Prepared) -> Change {
    match (&prepared.change, &prepared.inverse) {
        (Change::RuleUpdate { id, rule }, Some(Change::RuleDelete { id: undo })) if id == undo => {
            Change::RuleCreate(rule.clone())
        }
        (change, _) => change.clone(),
    }
}

/// The state a change leads to.
enum After {
    /// A candidate policy over the same directory.
    Policy(Policy),
    /// The same policy over a changed directory.
    Directory(acequia_policy::Directory),
}

/// A measurement that compiles, with everything it needs owned.
struct CompileJob {
    key: PreviewKey,
    before: Compiler,
    after: After,
    edits: Vec<Edit>,
    epoch: i64,
}

impl CompileJob {
    /// Compiles the state after the change and compares. Who is connected
    /// is left out: the caller fills it in, so the result can be kept.
    fn run(self) -> Result<acequia_policy::Impact, AdminError> {
        let after = match &self.after {
            After::Policy(candidate) => self.before.with_policy(candidate),
            After::Directory(directory) => fresh(self.before.policy(), directory, self.epoch)?,
        };
        let options = ImpactOptions {
            online: None,
            peer_cap: Some(PEER_CAP),
            examples: EXAMPLES,
        };
        Ok(Compiler::impact(&self.before, &after, &self.edits, options))
    }
}

/// The snapshot's directory with one membership changed, and the compiler
/// change it is.
fn membership(
    snapshot: &Snapshot,
    group: GroupId,
    member: Member,
    join: bool,
) -> (acequia_policy::Directory, Edit) {
    let mut directory = snapshot.directory.clone();
    let edit = match member {
        Member::Device(device) => {
            let mut groups = snapshot.directory.device_groups(device);
            if join {
                groups.insert(group);
            } else {
                groups.remove(&group);
            }
            directory.add_device(device, directory.owner(device), groups);
            Edit::Device(device)
        }
        Member::User(user) => {
            let mut groups = snapshot.directory.user_groups(user);
            if join {
                groups.insert(group);
            } else {
                groups.remove(&group);
            }
            directory.add_user(user, groups);
            Edit::User(user)
        }
        Member::Group(child) => {
            let mut parents = snapshot.directory.group_parents(child);
            if join {
                parents.insert(group);
            } else {
                parents.remove(&group);
            }
            directory.add_group(child, parents);
            Edit::Group(child)
        }
    };
    (directory, edit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_conflict_with_every_rule() {
        assert!(conflicts("rules:*", "rule:abc"));
        assert!(conflicts("rule:abc", "rules:*"));
        assert!(conflicts("rule:abc", "rule:abc"));
        assert!(!conflicts("rule:abc", "rule:def"));
        assert!(!conflicts("rules:*", "dns:abc"));
    }

    #[test]
    fn problems_keep_every_rule_error() {
        let error = problems(&[acequia_policy::rules::RuleError::NameEmpty]);
        assert!(matches!(error, AdminError::Invalid(found) if found.len() == 1));
    }
}
