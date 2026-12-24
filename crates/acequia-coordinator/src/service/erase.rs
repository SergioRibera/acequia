//! Erasing one person: their account, devices and everything stored about
//! them go, and records of what happened name a pseudonym instead.
//!
//! The pseudonym comes from the account's random id, which the records keep:
//! entries about the same person can still be told to be about one person,
//! and by whom they were made, without saying who that was.

mod text;

use std::collections::BTreeSet;

use acequia_core::control::admin::{Change, DnsListSource, Role, RuleSpec};
use acequia_core::{DeviceId, TokenId, UserId};
use acequia_policy::rules::Target;

use self::text::Redactor;
use super::Coordinator;
use super::webhooks::EventData;
use crate::error::Error;
use crate::model::{Clock, Device, ExternalIdentity, User, UserKind};
use crate::store::{TextColumn, Tx};

/// How a person is erased.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ErasureOptions {
    /// Other names the person is known by in notes and descriptions:
    /// replaced like the current one.
    pub also: Vec<String>,
    /// Go on although configuration in use still names them
    /// ([`ErasurePlan::in_use`]): it stays as it is.
    pub keep_mentions: bool,
}

/// What erasing a person does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ErasurePlan {
    /// The person.
    pub user: User,
    /// What records call them afterwards.
    pub pseudonym: String,
    /// Names and addresses replaced in records, the current name first.
    pub names: Vec<String>,
    /// Their devices, revoked ones included: revoked and removed.
    pub devices: Vec<Device>,
    /// Roles they hold.
    pub roles: BTreeSet<Role>,
    /// API tokens they created, by name: they stop working and go.
    pub tokens: Vec<String>,
    /// Webhooks they created, by name: they stop delivering and go.
    pub webhooks: Vec<String>,
    /// Change requests they made, which go.
    pub requests: u64,
    /// Configuration in use that names them or their devices: what it is
    /// and its name.
    pub in_use: Vec<Mention>,
}

/// Something in use that names a person.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mention {
    /// What it is (`rule`, `group`, …).
    pub kind: &'static str,
    /// Its name, or the text naming the person.
    pub name: String,
}

impl std::fmt::Display for Mention {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} `{}`", self.kind, self.name)
    }
}

/// What an erasure did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Erased {
    /// Devices removed.
    pub devices: usize,
    /// Records that named the person and name the pseudonym now.
    pub records: u64,
    /// Rows about their devices deleted from the analytics store.
    pub analytics: u64,
}

/// `erased-` and the start of the account's id.
fn pseudonym(user: UserId) -> String {
    format!("erased-{}", short(&user.local().to_string()))
}

fn device_pseudonym(device: DeviceId) -> String {
    format!("erased-device-{}", short(&device.local().to_string()))
}

fn short(id: &str) -> &str {
    id.get(..8).unwrap_or(id)
}

/// Everything known about the person before anything changes.
pub(super) struct Person {
    pub(super) plan: ErasurePlan,
    pub(super) identity: Option<ExternalIdentity>,
    /// The API tokens they created.
    pub(super) tokens: Vec<TokenId>,
    pub(super) redactor: Redactor,
}

impl<C: Clock> Coordinator<C> {
    /// What erasing `user` would do. Changes nothing.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::LastOwner`] for the only owner
    /// who is not suspended,
    /// [`Error::Store`].
    pub async fn plan_erasure(
        &self,
        user: UserId,
        options: &ErasureOptions,
    ) -> Result<ErasurePlan, Error> {
        let mut tx = self.store.read().await?;
        let person = self.person(&mut tx, user, options).await?;
        self.keep_an_owner(&mut tx, user).await?;
        tx.commit().await?;
        Ok(person.plan)
    }

    /// Erases `user`, as the operator, in one transaction; then removes the
    /// rows about their devices from the analytics store.
    ///
    /// Copies elsewhere are out of reach: backups, what webhooks already
    /// delivered, logs, and what other devices keep locally.
    ///
    /// # Errors
    ///
    /// As [`Self::plan_erasure`]; [`Error::InUse`] when configuration in
    /// use names them and the options do not keep it.
    pub async fn erase_user(
        &self,
        user: UserId,
        options: &ErasureOptions,
    ) -> Result<Erased, Error> {
        let mut tx = self.directory_write().await?;
        tx.lock_requests(self.org).await?;
        let Person {
            plan,
            identity,
            tokens,
            mut redactor,
        } = self.person(&mut tx, user, options).await?;
        self.keep_an_owner(&mut tx, user).await?;
        if !plan.in_use.is_empty() && !options.keep_mentions {
            return Err(Error::InUse {
                mentions: plan.in_use,
            });
        }
        // What stays in use is called the same in the records.
        for mention in &plan.in_use {
            redactor.keep(&mention.name);
        }
        let now = self.now();
        let devices: BTreeSet<DeviceId> = plan.devices.iter().map(|device| device.id).collect();
        for device in plan.devices.iter().filter(|device| device.is_live()) {
            // The rewriting below takes the names out of these events too.
            self.revoke_in(&mut tx, device.clone(), "admin", now)
                .await?;
        }
        tx.delete_logins_of(user, identity.as_ref()).await?;
        tx.delete_token_traces(user).await?;
        tx.delete_scim_lookalikes(user).await?;
        tx.delete_user(user).await?;

        let records = self
            .rewrite_records(&mut tx, user, &devices, &redactor)
            .await?;
        let names = stored_names(&plan);
        tx.forget_netmaps_with(self.org, self.store.backend(), &names)
            .await?;
        tx.audit(self.operator(), "user.erase", &user.to_string(), now)
            .await?;
        tx.commit().await?;

        // A netmap computed before the commit may have been stored after it.
        let mut tx = self.store.write().await?;
        tx.forget_netmaps_with(self.org, self.store.backend(), &names)
            .await?;
        tx.commit().await?;
        let analytics = match &self.analytics {
            Some(state) => state.store.erase_person(user, &devices, &tokens).await?,
            None => 0,
        };
        tracing::info!(%user, devices = devices.len(), records, analytics, "person erased");
        Ok(Erased {
            devices: devices.len(),
            records,
            analytics,
        })
    }

    /// Rewrites SQLite files without the space deleted rows were in
    /// ([`crate::store::Store::compact`]).
    ///
    /// # Errors
    ///
    /// [`Error::Store`].
    pub async fn compact(&self) -> Result<(), Error> {
        self.store.compact().await?;
        if let Some(state) = &self.analytics {
            state.store.compact().await?;
        }
        Ok(())
    }

    /// Closes the connections to both databases.
    pub async fn close(&self) {
        self.store.close().await;
        if let Some(state) = &self.analytics {
            state.store.close().await;
        }
    }

    /// Reads everything about `user` and what names them.
    pub(super) async fn person(
        &self,
        tx: &mut Tx,
        user: UserId,
        options: &ErasureOptions,
    ) -> Result<Person, Error> {
        let user = self.load_user(tx, user).await?;
        let roles = tx.roles_of(user.id).await?;
        let (devices, others): (Vec<Device>, Vec<Device>) = tx
            .devices(self.org)
            .await?
            .into_iter()
            .partition(|device| device.owner == user.id);
        let names = self.names_of(tx, &user, &devices, options).await?;

        let pseudonym = pseudonym(user.id);
        let mut redactor = Redactor::default();
        for name in &names {
            redactor.word(name, &pseudonym);
        }
        for device in &devices {
            let shared = others.iter().any(|other| other.name == device.name);
            if !shared {
                redactor.host(device.name.as_str(), &device_pseudonym(device.id));
            }
        }
        let origins = tx.user_origins(self.org).await?;
        for other in tx.users(self.org).await? {
            if other.id != user.id {
                redactor.keep(other.name.as_str());
                if let Some(address) = origins.get(&other.id).and_then(|from| from.note.as_deref())
                {
                    redactor.keep(address);
                }
            }
        }
        let mut in_use = self
            .mentions(tx, &user, &devices, &others, &redactor)
            .await?;
        let (tokens, webhooks) = (tx.tokens(self.org).await?, tx.webhooks(self.org).await?);
        for (kind, name) in tokens
            .iter()
            .filter(|token| token.created_by != user.id && token.revoked_at.is_none())
            .map(|token| ("API token", &token.name))
            .chain(
                webhooks
                    .iter()
                    .filter(|webhook| webhook.created_by != user.id)
                    .flat_map(|webhook| {
                        [("webhook", &webhook.name), ("webhook URL", &webhook.url)]
                    }),
            )
            .filter(|(_, name)| redactor.touches(name))
        {
            in_use.push(Mention {
                kind,
                // A URL may carry a credential in its path.
                name: if kind == "webhook URL" {
                    origin_of(name)
                } else {
                    name.clone()
                },
            });
        }
        let mine = tokens.iter().filter(|token| token.created_by == user.id);
        Ok(Person {
            identity: match &user.kind {
                UserKind::Member { identity } => identity.clone(),
                UserKind::Placeholder => None,
            },
            tokens: mine.clone().map(|token| token.id).collect(),
            plan: ErasurePlan {
                pseudonym,
                names,
                devices,
                roles,
                tokens: mine.map(|token| token.name.clone()).collect(),
                webhooks: webhooks
                    .iter()
                    .filter(|webhook| webhook.created_by == user.id)
                    .map(|webhook| webhook.name.clone())
                    .collect(),
                requests: tx.requests_by(user.id).await?,
                in_use,
                user,
            },
            redactor,
        })
    }

    /// Every name and address `user` is known by: the current ones, those
    /// the records tie to their id, and those the operator adds.
    async fn names_of(
        &self,
        tx: &mut Tx,
        user: &User,
        devices: &[Device],
        options: &ErasureOptions,
    ) -> Result<Vec<String>, Error> {
        let mut names = vec![user.name.as_str().to_owned()];
        names.extend(tx.contact_email(user.id).await?);
        if let Some(known) = tx.scim_user_of(user.id).await? {
            names.extend(known.person.names().map(str::to_owned));
        }
        let renamed = format!("{} ", user.id);
        for subject in tx.audit_names(self.org).await? {
            if let Some(name) = subject.strip_prefix(&renamed) {
                names.push(name.to_owned());
            }
        }
        // The entry of their creation has no id. It is theirs when it is
        // the only one of that second.
        for (action, prefix) in [("user.create", ""), ("invite.create", "placeholder ")] {
            let created = tx
                .audit_subjects_at(self.org, action, user.created_at)
                .await?;
            if let [subject] = created.as_slice()
                && let Some(name) = subject.strip_prefix(prefix)
            {
                let name = name.split(" groups=").next().unwrap_or(name);
                let name = name.strip_suffix(" approval").unwrap_or(name);
                names.push(name.to_owned());
            }
        }
        let id = super::webhooks::id(user.id);
        for data in tx.texts(self.org, TextColumn::EVENT_DATA).await? {
            // Most events are about others: only those with the id are read.
            if data.contains(&id)
                && let Ok(mut event) = serde_json::from_str::<EventData>(&data)
            {
                names.extend(event.names_of(&id));
            }
        }
        names.extend(options.also.iter().cloned());
        let taken: BTreeSet<&str> = devices.iter().map(|device| device.name.as_str()).collect();
        let mut seen = BTreeSet::new();
        names.retain(|name| {
            let name = name.trim();
            !name.is_empty() && !taken.contains(name) && seen.insert(name.to_owned())
        });
        Ok(names)
    }

    /// Configuration in use naming the person or their devices, by id or in
    /// text.
    async fn mentions(
        &self,
        tx: &mut Tx,
        user: &User,
        devices: &[Device],
        others: &[Device],
        redactor: &Redactor,
    ) -> Result<Vec<Mention>, Error> {
        let mut found = Vec::new();
        let mut rules: BTreeSet<String> = self
            .rules_naming(tx, Target::User(user.id))
            .await?
            .into_iter()
            .collect();
        for device in devices {
            rules.extend(self.rules_naming(tx, Target::Device(device.id)).await?);
        }
        found.extend(rules.into_iter().map(|name| Mention { kind: "rule", name }));
        if let Some(policy) = tx.policy(self.org).await?
            && let Some(rewritten) = redactor.redact_policy(&policy.source)
        {
            // The lines that would change, as they are.
            for (line, _) in policy
                .source
                .lines()
                .zip(rewritten.lines())
                .filter(|(before, after)| before != after)
            {
                found.push(Mention {
                    kind: "policy text",
                    name: line.trim().to_owned(),
                });
            }
        }
        for (kind, column) in TextColumn::IN_USE {
            for name in tx.texts(self.org, column).await? {
                if redactor.touches(&name) {
                    found.push(Mention { kind, name });
                }
            }
        }
        for device in others.iter().filter(|device| device.is_live()) {
            if redactor.touches(device.name.as_str()) {
                found.push(Mention {
                    kind: "device of another person",
                    name: device.name.as_str().to_owned(),
                });
            }
        }
        for exit in tx.exit_nodes(self.org).await? {
            if others.iter().any(|device| device.id == exit.device)
                && redactor.touches(&exit.region)
            {
                found.push(Mention {
                    kind: "exit node region",
                    name: exit.region,
                });
            }
        }
        Ok(found)
    }

    /// Puts pseudonyms in every record that names the person or their
    /// devices; how many changed.
    async fn rewrite_records(
        &self,
        tx: &mut Tx,
        user: UserId,
        devices: &BTreeSet<DeviceId>,
        redactor: &Redactor,
    ) -> Result<u64, Error> {
        let org = self.org;
        // `user.rename <id> <name>`, `device.rename <id> <name>`: the name
        // is theirs whatever it is.
        let theirs: Vec<(String, String)> = devices
            .iter()
            .map(|&device| (format!("{device} "), device_pseudonym(device)))
            .chain([(format!("{user} "), pseudonym(user))])
            .collect();
        let with_name = tx.audit_names(org).await?;
        let mut changed = tx
            .rewrite_texts(org, TextColumn::AUDIT_SUBJECT, |subject| {
                let new = with_name.contains(subject).then(|| {
                    theirs.iter().find_map(|(id, name)| {
                        subject.starts_with(id).then(|| format!("{id}{name}"))
                    })
                });
                new.flatten().or_else(|| redactor.redact(subject))
            })
            .await?;
        let ids: std::collections::HashMap<String, String> = devices
            .iter()
            .map(|&device| (super::webhooks::id(device), device_pseudonym(device)))
            .chain([(super::webhooks::id(user), pseudonym(user))])
            .collect();
        changed += tx
            .rewrite_texts(org, TextColumn::EVENT_DATA, |data| {
                let Ok(mut event) = serde_json::from_str::<EventData>(data) else {
                    // Not an event this version reads: as text, which keeps
                    // it JSON because pseudonyms need no escaping.
                    return redactor.redact(data);
                };
                let before = event.clone();
                event.rename(|id| ids.get(id).cloned());
                event.each_text(|text| {
                    if let Some(new) = redactor.redact(text) {
                        *text = new;
                    }
                });
                (event != before)
                    .then(|| serde_json::to_string(&event).ok())
                    .flatten()
            })
            .await?;
        for column in TextColumn::RECORDS {
            changed += tx
                .rewrite_texts(org, column, |text| redactor.redact(text))
                .await?;
        }
        changed += tx
            .rewrite_changes(org, |change| {
                let mut hit = false;
                each_text(change, &mut |text| {
                    if let Some(new) = redactor.redact(text) {
                        *text = new;
                        hit = true;
                    }
                });
                hit
            })
            .await?;
        changed += tx
            .rewrite_old_policies(org, |source| redactor.redact_policy(source))
            .await?;
        Ok(changed)
    }
}

/// Names of the person and their devices as other nodes' netmaps hold them.
fn stored_names(plan: &ErasurePlan) -> Vec<String> {
    plan.names
        .iter()
        .cloned()
        .chain(
            plan.devices
                .iter()
                .map(|device| device.name.as_str().to_owned()),
        )
        .collect()
}

/// Scheme and host of `url`.
pub(super) fn origin_of(url: &str) -> String {
    url::Url::parse(url).map_or_else(|_| String::new(), |url| url.origin().ascii_serialization())
}

/// Every text of `change` someone wrote. Domains, zones and list URLs are
/// not about people.
fn each_text(change: &mut Change, visit: &mut dyn FnMut(&mut String)) {
    let mut rule = |rule: &mut RuleSpec| {
        visit(&mut rule.name);
        visit(&mut rule.description);
    };
    match change {
        Change::RuleCreate(spec) | Change::RuleUpdate { rule: spec, .. } => rule(spec),
        Change::TokenCreate(token) => visit(&mut token.name),
        Change::WebhookCreate(webhook) => {
            visit(&mut webhook.name);
            visit(&mut webhook.url);
        }
        Change::WebhookUpdate { changes, .. } => {
            changes.name.as_mut().map(&mut *visit);
            changes.url.as_mut().map(&mut *visit);
        }
        Change::AnalyticsSettings(settings) => visit(&mut settings.purpose),
        Change::DnsRuleCreate(rule)
        | Change::DnsRuleUpdate { rule, .. }
        | Change::DnsRuleSave { rule, .. } => {
            visit(&mut rule.name);
        }
        Change::DnsListCreate(list) | Change::DnsListUpdate { list, .. } => {
            visit(&mut list.name);
            visit(&mut list.reason);
            if let DnsListSource::File { name, .. } = &mut list.source {
                visit(name);
            }
        }
        Change::RuleDelete { .. }
        | Change::RuleEnable { .. }
        | Change::DnsProfileAssign { .. }
        | Change::DnsAllowedDomains { .. }
        | Change::DnsListDelete { .. }
        | Change::DnsGroupLists { .. }
        | Change::DnsRuleDelete { .. }
        | Change::DnsRuleEnable { .. }
        | Change::ExitNodeApprove { .. }
        | Change::ShareCreate(_)
        | Change::ShareUpdate { .. }
        | Change::ShareEnable { .. }
        | Change::ShareDelete { .. }
        | Change::Restore { .. }
        | Change::Undo { .. }
        | Change::RoleSet { .. }
        | Change::Membership { .. }
        | Change::AnalyticsDomains(_)
        | Change::AnalyticsMoreDomains(_)
        | Change::Reauthentication(_) => {}
    }
}
