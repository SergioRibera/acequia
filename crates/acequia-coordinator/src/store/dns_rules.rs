//! DNS rules, and what each group's own rules say: the lists and allowed
//! names the commands about groups edit.

use std::collections::{BTreeMap, BTreeSet};

use acequia_core::control::admin::{DnsRuleSpec, Effect, ScheduleSpec, Selector, Target};
use acequia_core::{BlocklistFormat, DnsListId, DnsRuleId, GroupId, OrgId, UserId};
use sqlx::any::AnyRow;

use super::{Changed, RowExt as _, StoreError, Tx, flag, local_blob, org_blob};
use crate::model::{GroupBlocklist, Timestamp};

/// A stored rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DnsRuleRow {
    pub(crate) id: DnsRuleId,
    pub(crate) rule: DnsRuleSpec,
    /// Tells the person when a name of the rule's own blocks.
    pub(crate) tell: bool,
    /// It ended and was turned off.
    pub(crate) expired: bool,
    /// The group whose own rule this is, as last stored.
    pub(crate) group: Option<GroupId>,
    pub(crate) created_at: Timestamp,
    pub(crate) created_by: Option<UserId>,
}

impl DnsRuleRow {
    /// The group this could be the own rule of: it says no more than the
    /// commands about groups can.
    pub(crate) fn plain_group(&self) -> Option<GroupId> {
        let rule = &self.rule;
        let [Target::Group(group)] = rule.who.any_of.as_slice() else {
            return None;
        };
        let plain = rule.enabled
            && rule.who.except.is_empty()
            && rule.schedule.is_none()
            && rule.until.is_none()
            && !self.tell
            && match rule.effect {
                Effect::Block => rule.names.is_empty(),
                Effect::Allow => rule.lists.is_empty(),
            };
        plain.then_some(*group)
    }

    /// Whether it names nothing to block or allow.
    fn is_empty(&self) -> bool {
        self.rule.lists.is_empty() && self.rule.names.is_empty() && !self.rule.block_doh
    }
}

const fn effect_name(effect: Effect) -> &'static str {
    match effect {
        Effect::Block => "block",
        Effect::Allow => "allow",
    }
}

fn small<T: TryFrom<i64>>(value: i64, what: &'static str) -> Result<T, StoreError> {
    T::try_from(value).map_err(|_| StoreError::corrupt(what, value))
}

/// How a target is stored; `None` for one DNS rules do not take.
fn target_parts(target: Target) -> Option<(&'static str, Vec<u8>)> {
    match target {
        Target::Org(_) => Some(("org", Vec::new())),
        Target::Group(id) => Some(("group", local_blob(id))),
        Target::User(id) => Some(("user", local_blob(id))),
        Target::Device(id) => Some(("device", local_blob(id))),
        Target::OwnDevices | Target::Internet { .. } | Target::Shared { .. } => None,
    }
}

fn rule_row(row: &AnyRow, org: OrgId) -> Result<DnsRuleRow, StoreError> {
    let effect = match row.get_text("effect")?.as_str() {
        "block" => Effect::Block,
        "allow" => Effect::Allow,
        other => return Err(StoreError::corrupt("DNS rule effect", other)),
    };
    let schedule = match (
        row.get_opt_int("hours_days")?,
        row.get_opt_int("hours_from")?,
        row.get_opt_int("hours_to")?,
        row.get_opt_text("hours_zone")?,
    ) {
        (Some(days), Some(from), Some(to), Some(zone)) => Some(ScheduleSpec {
            days: small(days, "DNS rule days")?,
            from: small(from, "DNS rule hours")?,
            to: small(to, "DNS rule hours")?,
            zone,
        }),
        _ => None,
    };
    Ok(DnsRuleRow {
        id: row.get_id(org, "id")?,
        rule: DnsRuleSpec {
            name: row.get_text("name")?,
            effect,
            enabled: row.get_flag("enabled")?,
            who: Selector::default(),
            lists: Vec::new(),
            names: Vec::new(),
            block_doh: row.get_flag("block_doh")?,
            schedule,
            until: row.get_opt_int("until_at")?,
        },
        tell: row.get_flag("tell")?,
        expired: row.get_flag("expired")?,
        group: row
            .get_opt_blob("group_id")?
            .map(|_| row.get_id(org, "group_id"))
            .transpose()?,
        created_at: row.get_time("created_at")?,
        created_by: row
            .get_opt_blob("created_by")?
            .map(|_| row.get_id(org, "created_by"))
            .transpose()?,
    })
}

impl Tx {
    /// Every rule, by name.
    pub(crate) async fn dns_rules(&mut self, org: OrgId) -> Result<Vec<DnsRuleRow>, StoreError> {
        let mut rules: BTreeMap<DnsRuleId, DnsRuleRow> = BTreeMap::new();
        for row in &sqlx::query("SELECT * FROM dns_rules WHERE org = $1")
            .bind(org_blob(org))
            .fetch_all(&mut *self.inner)
            .await
            .map_err(StoreError::query("list DNS rules"))?
        {
            let rule = rule_row(row, org)?;
            rules.insert(rule.id, rule);
        }
        for row in &sqlx::query(
            "SELECT rule, excepted, kind, target FROM dns_rule_who WHERE org = $1 \
             ORDER BY kind, target",
        )
        .bind(org_blob(org))
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("read who DNS rules are for"))?
        {
            let Some(held) = rules.get_mut(&row.get_id(org, "rule")?) else {
                continue;
            };
            let target = match row.get_text("kind")?.as_str() {
                "org" => Target::Org(org),
                "group" => Target::Group(row.get_id(org, "target")?),
                "user" => Target::User(row.get_id(org, "target")?),
                "device" => Target::Device(row.get_id(org, "target")?),
                other => return Err(StoreError::corrupt("DNS rule target", other)),
            };
            let who = &mut held.rule.who;
            if row.get_flag("excepted")? {
                who.except.push(target);
            } else {
                who.any_of.push(target);
            }
        }
        for row in
            &sqlx::query("SELECT rule, list FROM dns_rule_lists WHERE org = $1 ORDER BY list")
                .bind(org_blob(org))
                .fetch_all(&mut *self.inner)
                .await
                .map_err(StoreError::query("read the lists of DNS rules"))?
        {
            if let Some(held) = rules.get_mut(&row.get_id(org, "rule")?) {
                held.rule.lists.push(row.get_id(org, "list")?);
            }
        }
        for row in
            &sqlx::query("SELECT rule, name FROM dns_rule_names WHERE org = $1 ORDER BY name")
                .bind(org_blob(org))
                .fetch_all(&mut *self.inner)
                .await
                .map_err(StoreError::query("read the names of DNS rules"))?
        {
            if let Some(held) = rules.get_mut(&row.get_id(org, "rule")?) {
                held.rule.names.push(row.get_text("name")?);
            }
        }
        let mut rules: Vec<DnsRuleRow> = rules.into_values().collect();
        rules.sort_by_cached_key(|row| (row.rule.name.to_lowercase(), row.id));
        Ok(rules)
    }

    /// The group whose own rule `row` is: it is as plain as one, and the
    /// group has no other.
    async fn own_group(&mut self, row: &DnsRuleRow) -> Result<Option<GroupId>, StoreError> {
        let Some(group) = row.plain_group() else {
            return Ok(None);
        };
        let taken = sqlx::query(
            "SELECT 1 AS one FROM dns_rules WHERE org = $1 AND group_id = $2 \
             AND effect = $3 AND id <> $4",
        )
        .bind(org_blob(row.id.org()))
        .bind(local_blob(group))
        .bind(effect_name(row.rule.effect))
        .bind(local_blob(row.id))
        .fetch_optional(&mut *self.inner)
        .await
        .map_err(StoreError::query("look for a group's own DNS rule"))?;
        Ok(taken.is_none().then_some(group))
    }

    /// Stores `row`, replacing the one with its id. It is its group's own
    /// rule when it is as plain as one and the group has none.
    pub(crate) async fn put_dns_rule(&mut self, row: &DnsRuleRow) -> Result<(), StoreError> {
        let org = row.id.org();
        let rule = &row.rule;
        let group = self.own_group(row).await?;
        let hours = rule.schedule.as_ref();
        sqlx::query(
            "INSERT INTO dns_rules (org, id, name, effect, enabled, block_doh, hours_days, \
             hours_from, hours_to, hours_zone, until_at, expired, group_id, created_at, created_by, tell) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16) \
             ON CONFLICT (org, id) DO UPDATE SET name = $3, effect = $4, enabled = $5, \
             block_doh = $6, hours_days = $7, hours_from = $8, hours_to = $9, hours_zone = $10, \
             until_at = $11, expired = $12, group_id = $13, tell = $16",
        )
        .bind(org_blob(org))
        .bind(local_blob(row.id))
        .bind(rule.name.as_str())
        .bind(effect_name(rule.effect))
        .bind(flag(rule.enabled))
        .bind(flag(rule.block_doh))
        .bind(hours.map(|hours| i64::from(hours.days)))
        .bind(hours.map(|hours| i64::from(hours.from)))
        .bind(hours.map(|hours| i64::from(hours.to)))
        .bind(hours.map(|hours| hours.zone.as_str()))
        .bind(rule.until)
        .bind(flag(row.expired))
        .bind(group.map(local_blob))
        .bind(row.created_at.0)
        .bind(row.created_by.map(local_blob))
        .bind(flag(row.tell))
        .execute(&mut *self.inner)
        .await
        .map_err(StoreError::query("store a DNS rule"))?;
        for table in ["dns_rule_who", "dns_rule_lists", "dns_rule_names"] {
            sqlx::query(sqlx::AssertSqlSafe(format!(
                "DELETE FROM {table} WHERE org = $1 AND rule = $2"
            )))
            .bind(org_blob(org))
            .bind(local_blob(row.id))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("clear a DNS rule"))?;
        }
        for (excepted, targets) in [(false, &rule.who.any_of), (true, &rule.who.except)] {
            for (kind, target) in targets.iter().filter_map(|target| target_parts(*target)) {
                sqlx::query(
                    "INSERT INTO dns_rule_who (org, rule, excepted, kind, target) \
                     VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
                )
                .bind(org_blob(org))
                .bind(local_blob(row.id))
                .bind(flag(excepted))
                .bind(kind)
                .bind(target)
                .execute(&mut *self.inner)
                .await
                .map_err(StoreError::query("store who a DNS rule is for"))?;
            }
        }
        for list in &rule.lists {
            sqlx::query(
                "INSERT INTO dns_rule_lists (org, rule, list) VALUES ($1, $2, $3) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(org_blob(org))
            .bind(local_blob(row.id))
            .bind(local_blob(*list))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("store a DNS rule's list"))?;
        }
        for name in &rule.names {
            sqlx::query(
                "INSERT INTO dns_rule_names (org, rule, name) VALUES ($1, $2, $3) \
                 ON CONFLICT DO NOTHING",
            )
            .bind(org_blob(org))
            .bind(local_blob(row.id))
            .bind(name.as_str())
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("store a DNS rule's name"))?;
        }
        self.record(Changed::DnsRule(row.id));
        Ok(())
    }

    pub(crate) async fn delete_dns_rule(&mut self, id: DnsRuleId) -> Result<(), StoreError> {
        sqlx::query("DELETE FROM dns_rules WHERE org = $1 AND id = $2")
            .bind(org_blob(id.org()))
            .bind(local_blob(id))
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("delete a DNS rule"))?;
        self.record(Changed::DnsRule(id));
        Ok(())
    }

    /// Turns off the rules that ended by `now`; how many.
    pub(crate) async fn end_dns_rules(
        &mut self,
        org: OrgId,
        now: Timestamp,
    ) -> Result<usize, StoreError> {
        let ended: Vec<DnsRuleId> = sqlx::query(
            "UPDATE dns_rules SET enabled = 0, expired = 1 \
             WHERE org = $1 AND enabled = 1 AND until_at <= $2 RETURNING id",
        )
        .bind(org_blob(org))
        .bind(now.0)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("end DNS rules"))?
        .iter()
        .map(|row| row.get_id(org, "id"))
        .collect::<Result<_, _>>()?;
        for id in &ended {
            self.record(Changed::DnsRule(*id));
        }
        Ok(ended.len())
    }

    /// Records the rules that name the list at `url`: what their devices
    /// apply changed. How many.
    pub(crate) async fn touch_list_rules(
        &mut self,
        org: OrgId,
        url: &str,
    ) -> Result<u64, StoreError> {
        let rules: Vec<DnsRuleId> = sqlx::query(
            "SELECT rule FROM dns_rule_lists WHERE org = $1 AND list IN \
             (SELECT id FROM dns_lists WHERE org = $1 AND url = $2)",
        )
        .bind(org_blob(org))
        .bind(url)
        .fetch_all(&mut *self.inner)
        .await
        .map_err(StoreError::query("find the rules of a DNS list"))?
        .iter()
        .map(|row| row.get_id(org, "rule"))
        .collect::<Result<_, _>>()?;
        for rule in &rules {
            self.record(Changed::DnsRule(*rule));
        }
        Ok(rules.len() as u64)
    }

    // --- What a group applies: its own rules ---

    /// The own rule of `group`, or a new one with the id and date
    /// `fresh`.
    async fn group_rule(
        &mut self,
        group: GroupId,
        effect: Effect,
        fresh: (DnsRuleId, Timestamp),
    ) -> Result<DnsRuleRow, StoreError> {
        if let Some(row) = self
            .dns_rules(group.org())
            .await?
            .into_iter()
            .find(|row| row.group == Some(group) && row.rule.effect == effect)
        {
            return Ok(row);
        }
        let name = self
            .group(group)
            .await?
            .map_or_else(String::new, |group| group.name.to_string());
        Ok(DnsRuleRow {
            id: fresh.0,
            rule: DnsRuleSpec {
                name,
                effect,
                enabled: true,
                who: Selector {
                    any_of: vec![Target::Group(group)],
                    except: Vec::new(),
                },
                lists: Vec::new(),
                names: Vec::new(),
                block_doh: false,
                schedule: None,
                until: None,
            },
            tell: false,
            expired: false,
            group: Some(group),
            created_at: fresh.1,
            created_by: None,
        })
    }

    /// Stores the own rule of a group, or deletes it once it says nothing.
    async fn put_group_rule(&mut self, row: &DnsRuleRow) -> Result<(), StoreError> {
        if row.is_empty() {
            self.delete_dns_rule(row.id).await
        } else {
            self.put_dns_rule(row).await
        }
    }

    /// Replaces the lists `group` applies and whether it blocks public
    /// DNS-over-HTTPS.
    pub(crate) async fn set_group_lists(
        &mut self,
        group: GroupId,
        lists: &[DnsListId],
        block_doh: bool,
        fresh: (DnsRuleId, Timestamp),
    ) -> Result<(), StoreError> {
        let mut row = self.group_rule(group, Effect::Block, fresh).await?;
        row.rule.lists = lists.to_vec();
        row.rule.block_doh = block_doh;
        self.put_group_rule(&row).await
    }

    /// Adds the list at `url`, which exists, to what `group` applies.
    pub(crate) async fn add_group_blocklist(
        &mut self,
        group: GroupId,
        url: &str,
        fresh: (DnsRuleId, Timestamp),
    ) -> Result<(), StoreError> {
        let mut row = self.group_rule(group, Effect::Block, fresh).await?;
        for list in self.dns_lists(group.org()).await? {
            if list.url == url && !row.rule.lists.contains(&list.id) {
                row.rule.lists.push(list.id);
            }
        }
        self.put_group_rule(&row).await
    }

    /// Takes the list at `url` from what `group` applies; `false` when it
    /// did not apply it.
    pub(crate) async fn delete_group_blocklist(
        &mut self,
        group: GroupId,
        url: &str,
        fresh: (DnsRuleId, Timestamp),
    ) -> Result<bool, StoreError> {
        let mut row = self.group_rule(group, Effect::Block, fresh).await?;
        let gone: BTreeSet<DnsListId> = self
            .dns_lists(group.org())
            .await?
            .into_iter()
            .filter(|list| list.url == url)
            .map(|list| list.id)
            .collect();
        let before = row.rule.lists.len();
        row.rule.lists.retain(|list| !gone.contains(list));
        if row.rule.lists.len() == before {
            return Ok(false);
        }
        self.put_group_rule(&row).await?;
        Ok(true)
    }

    /// Every list a group applies by its own rule, ordered by group and
    /// URL.
    pub(crate) async fn group_blocklists(
        &mut self,
        org: OrgId,
    ) -> Result<Vec<GroupBlocklist>, StoreError> {
        let lists: BTreeMap<DnsListId, _> = self
            .dns_lists(org)
            .await?
            .into_iter()
            .map(|list| (list.id, list))
            .collect();
        let mut assigned: Vec<GroupBlocklist> = self
            .dns_rules(org)
            .await?
            .iter()
            .filter(|row| row.rule.effect == Effect::Block)
            .filter_map(|row| Some((row.group?, &row.rule.lists)))
            .flat_map(|(group, named)| named.iter().map(move |list| (group, list)))
            .filter_map(|(group, list)| {
                let list = lists.get(list)?;
                Some(GroupBlocklist {
                    group,
                    url: list.url.clone(),
                    format: list.format,
                    pin: list.pin,
                    checked_at: list.checked_at,
                })
            })
            .collect();
        assigned.sort();
        Ok(assigned)
    }

    /// The groups whose own rule also blocks public DNS-over-HTTPS.
    pub(crate) async fn doh_blocked(
        &mut self,
        org: OrgId,
    ) -> Result<BTreeSet<GroupId>, StoreError> {
        Ok(self
            .dns_rules(org)
            .await?
            .iter()
            .filter(|row| row.rule.block_doh)
            .filter_map(|row| row.group)
            .collect())
    }

    /// The names each group's own rule allows (those of `group` alone when
    /// given).
    pub(crate) async fn allowed_domains(
        &mut self,
        org: OrgId,
        group: Option<GroupId>,
    ) -> Result<BTreeMap<GroupId, BTreeSet<String>>, StoreError> {
        Ok(self
            .dns_rules(org)
            .await?
            .into_iter()
            .filter(|row| row.rule.effect == Effect::Allow)
            .filter_map(|row| Some((row.group?, row.rule.names.into_iter().collect())))
            .filter(|(found, _)| group.is_none_or(|group| group == *found))
            .collect())
    }

    /// Replaces the names a group's own rule allows.
    pub(crate) async fn set_allowed_domains(
        &mut self,
        group: GroupId,
        domains: &BTreeSet<String>,
        fresh: (DnsRuleId, Timestamp),
    ) -> Result<(), StoreError> {
        let mut row = self.group_rule(group, Effect::Allow, fresh).await?;
        row.rule.names = domains.iter().cloned().collect();
        self.put_group_rule(&row).await
    }

    /// Approves `blake3` as the content of the list at `url`.
    pub(crate) async fn approve_list_content(
        &mut self,
        org: OrgId,
        url: &str,
        blake3: &[u8; 32],
        now: Timestamp,
    ) -> Result<(), StoreError> {
        sqlx::query("UPDATE dns_lists SET blake3 = $3, pinned_at = $4 WHERE org = $1 AND url = $2")
            .bind(org_blob(org))
            .bind(url)
            .bind(blake3.as_slice())
            .bind(now.0)
            .execute(&mut *self.inner)
            .await
            .map_err(StoreError::query("pin a DNS list"))?;
        self.touch_list_rules(org, url).await?;
        Ok(())
    }
}

/// Stored name of a blocklist format.
pub(super) const fn format_name(format: BlocklistFormat) -> &'static str {
    match format {
        BlocklistFormat::Hosts => "hosts",
        BlocklistFormat::Domains => "domains",
        BlocklistFormat::Adblock => "adblock",
    }
}

/// Format stored as `name`.
pub(super) fn parse_format(name: &str) -> Option<BlocklistFormat> {
    match name {
        "hosts" => Some(BlocklistFormat::Hosts),
        "domains" => Some(BlocklistFormat::Domains),
        "adblock" => Some(BlocklistFormat::Adblock),
        _ => None,
    }
}
