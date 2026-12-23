//! Everything held about one person.

use std::collections::{BTreeMap, BTreeSet};

use acequia_core::control::admin::{AskBox, AskState, AskSubject, RequestStatus};
use acequia_core::{DeviceId, PostureValue, UserId};
use serde::Serialize;

use super::super::erase;
use super::{
    DeviceEntry, EXPORT_VERSION, InviteEntry, PERSON_FORMAT, Person, ProvisionedPerson, TokenEntry,
    WebhookEntry, id, time,
};
use crate::analytics::AnalyticsRow;
use crate::error::Error;
use crate::model::{Clock, InviteTarget};
use crate::service::{Coordinator, ErasureOptions};
use crate::store::{PostureRow, TextColumn, Tx};

/// Everything the coordinator holds about a person, read in one snapshot
/// (analytics, in another store, in its own).
///
/// Other people appear by id only, except where someone wrote their name
/// in a text kept here.
#[derive(Debug, Serialize)]
pub struct PersonExport {
    format: &'static str,
    version: u32,
    exported_at: String,
    person: Person,
    /// Every name and address the records give them.
    known_as: Vec<String>,
    /// What the identity provider said about them, or about somebody with
    /// their address or name whom nobody has told apart yet.
    provisioned: Vec<ProvisionedPerson>,
    devices: Vec<OwnDevice>,
    invites: Vec<InviteEntry>,
    tokens: Vec<TokenEntry>,
    token_activity: Vec<Activity>,
    webhooks: Vec<WebhookEntry>,
    change_requests: Vec<Request>,
    /// What they asked administrators for, and asks they answered.
    asks: Vec<Ask>,
    policy_versions: Vec<Applied>,
    /// Configuration in use that names them.
    named_by: Vec<Named>,
    /// Every note, summary, reason and line of a policy version, past or in
    /// force, that names them.
    texts: BTreeSet<String>,
    /// What they did and what was done to them.
    audit: Vec<Audit>,
    events: Vec<Event>,
    sign_ins: Vec<SignIn>,
    /// Rows of the analytics store about their devices, by table.
    analytics: BTreeMap<&'static str, Vec<AnalyticsRow>>,
}

impl PersonExport {
    /// The person's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.person.name
    }
}

#[derive(Debug, Serialize)]
struct OwnDevice {
    #[serde(flatten)]
    device: DeviceEntry,
    /// The last report, if any.
    posture: Option<Posture>,
}

#[derive(Debug, Serialize)]
struct Posture {
    collected_at: String,
    received_at: String,
    values: BTreeMap<&'static str, serde_json::Value>,
}

impl From<PostureRow> for Posture {
    fn from(row: PostureRow) -> Self {
        Self {
            collected_at: time(row.collected_at),
            received_at: time(row.received_at),
            values: row
                .values
                .into_iter()
                .map(|value| match value {
                    PostureValue::OsCurrent(met) => ("os_current", met.into()),
                    PostureValue::DiskEncrypted(met) => ("disk_encrypted", met.into()),
                    PostureValue::ScreenLock(met) => ("screen_lock", met.into()),
                    PostureValue::Firewall(met) => ("firewall", met.into()),
                    PostureValue::ClientVersion(version) => {
                        ("client_version", version.to_string().into())
                    }
                })
                .collect(),
        }
    }
}

#[derive(Debug, Serialize)]
struct Activity {
    token: String,
    at: String,
    method: String,
    route: String,
    status: u16,
    error_code: Option<String>,
    object: Option<String>,
    client: String,
}

#[derive(Debug, Serialize)]
struct Request {
    id: String,
    author: String,
    summary: String,
    note: String,
    status: &'static str,
    created_at: String,
    decided_by: Option<String>,
    decided_at: Option<String>,
    reason: String,
}

#[derive(Debug, Serialize)]
struct Ask {
    id: String,
    author: String,
    from_device: String,
    /// The device or the name asked for.
    subject: String,
    note: String,
    state: &'static str,
    created_at: String,
    decided_by: Option<String>,
    decided_at: Option<String>,
    reason: String,
}

#[derive(Debug, Serialize)]
struct Applied {
    version: u64,
    created_at: String,
    author: Option<String>,
    approver: Option<String>,
    summary: String,
    note: String,
}

#[derive(Debug, Serialize)]
struct Named {
    kind: &'static str,
    name: String,
}

#[derive(Debug, Serialize)]
struct Audit {
    at: String,
    actor: String,
    action: String,
    subject: String,
    token: Option<String>,
}

#[derive(Debug, Serialize)]
struct Event {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    occurred_at: String,
    data: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct SignIn {
    provider: String,
    subject: Option<String>,
    display: Option<String>,
    started_at: String,
}

const fn status(status: RequestStatus) -> &'static str {
    match status {
        RequestStatus::Pending => "pending",
        RequestStatus::Approved => "approved",
        RequestStatus::Rejected => "rejected",
        RequestStatus::Withdrawn => "withdrawn",
        RequestStatus::Expired => "expired",
        RequestStatus::Stale => "stale",
    }
}

/// Finds the texts that are about the person: by name, or by their id or a
/// device's.
struct About {
    person: erase::Person,
    ids: Vec<String>,
}

impl About {
    fn new(person: erase::Person) -> Self {
        let ids = std::iter::once(id(person.plan.user.id))
            .chain(person.plan.devices.iter().map(|device| id(device.id)))
            .chain(person.tokens.iter().map(|token| id(*token)))
            .collect();
        Self { person, ids }
    }

    fn names(&self, text: &str) -> bool {
        self.ids.iter().any(|id| text.contains(id.as_str()))
            || self.person.redactor.redact(text).is_some()
    }
}

impl<C: Clock> Coordinator<C> {
    /// Everything held about `user`. `also` are other names they are known
    /// by, looked for in notes and descriptions too.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::Store`].
    pub async fn export_person(
        &self,
        user: UserId,
        also: Vec<String>,
    ) -> Result<PersonExport, Error> {
        let mut tx = self.store.read().await?;
        let options = ErasureOptions {
            also,
            keep_mentions: false,
        };
        let about = About::new(self.person(&mut tx, user, &options).await?);
        let mut export = self.held_about(&mut tx, &about).await?;
        tx.commit().await?;
        if let Some(state) = &self.analytics {
            let devices: BTreeSet<DeviceId> = about
                .person
                .plan
                .devices
                .iter()
                .map(|device| device.id)
                .collect();
            export.analytics = state
                .store
                .person_rows(user, &devices, &about.person.tokens)
                .await?;
        }
        Ok(export)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "one entry per section of the document"
    )]
    async fn held_about(&self, tx: &mut Tx, about: &About) -> Result<PersonExport, Error> {
        let plan = &about.person.plan;
        let user = plan.user.id;
        let origins = tx.user_origins(self.org).await?;
        let exits = tx.exit_nodes(self.org).await?;
        let mut devices = Vec::new();
        for device in &plan.devices {
            devices.push(OwnDevice {
                device: DeviceEntry::new(device, &exits),
                posture: tx.posture(device.id).await?.map(Posture::from),
            });
        }
        let sources = tx.invite_origins(self.org).await?;
        let mut invites = Vec::new();
        for invite in tx.invites(self.org).await? {
            let origin = sources.get(&invite.id);
            let joined_with = plan
                .devices
                .iter()
                .any(|device| device.invite == Some(invite.id));
            let noted = origin
                .and_then(|origin| origin.note.as_deref())
                .is_some_and(|note| about.names(note));
            if joined_with
                || noted
                || invite.target == InviteTarget::User(user)
                || tx.invite_creator(invite.id).await? == Some(user)
            {
                invites.push(InviteEntry::new(&invite, origin));
            }
        }
        let mut token_activity = Vec::new();
        for token in &about.person.tokens {
            for row in tx
                .activity(self.org, Some(*token), None, usize::MAX)
                .await?
            {
                token_activity.push(Activity {
                    token: id(row.token),
                    at: time(row.at),
                    method: row.method,
                    route: row.route,
                    status: row.status,
                    error_code: row.error_code,
                    object: row.object,
                    client: row.client.to_string(),
                });
            }
        }
        Ok(PersonExport {
            format: PERSON_FORMAT,
            version: EXPORT_VERSION,
            exported_at: time(self.now()),
            person: Person::new(
                &plan.user,
                plan.roles.iter().map(|role| role.as_str()).collect(),
                origins.get(&user),
            ),
            known_as: plan.names.clone(),
            provisioned: tx
                .scim_people_about(user)
                .await?
                .into_iter()
                .map(ProvisionedPerson::from)
                .collect(),
            devices,
            invites,
            tokens: tx
                .tokens(self.org)
                .await?
                .iter()
                .filter(|token| token.created_by == user)
                .map(TokenEntry::new)
                .collect(),
            token_activity,
            webhooks: tx
                .webhooks(self.org)
                .await?
                .iter()
                .filter(|webhook| webhook.created_by == user)
                .map(WebhookEntry::new)
                .collect(),
            change_requests: self.requests_about(tx, about).await?,
            asks: self.asks_about(tx, about).await?,
            policy_versions: self.versions_about(tx, about).await?,
            texts: self.texts_about(tx, about).await?,
            named_by: plan
                .in_use
                .iter()
                .map(|mention| Named {
                    kind: mention.kind,
                    name: mention.name.clone(),
                })
                .collect(),
            audit: tx
                .audit_page(self.org, None, usize::MAX)
                .await?
                .into_iter()
                .filter(|row| row.actor == user || about.names(&row.subject))
                .map(|row| Audit {
                    at: time(row.at),
                    actor: id(row.actor),
                    action: row.action,
                    subject: row.subject,
                    token: row.token.map(id),
                })
                .collect(),
            events: tx
                .events(self.org)
                .await?
                .into_iter()
                .filter(|(.., data)| about.names(data))
                .map(|(id, kind, at, data)| Event {
                    id,
                    kind,
                    occurred_at: time(at),
                    data: serde_json::from_str(&data).unwrap_or(serde_json::Value::String(data)),
                })
                .collect(),
            sign_ins: tx
                .logins_of(user, about.person.identity.as_ref())
                .await?
                .into_iter()
                .map(|(provider, subject, display, at)| SignIn {
                    provider,
                    subject,
                    display,
                    started_at: time(at),
                })
                .collect(),
            analytics: BTreeMap::new(),
        })
    }

    async fn texts_about(&self, tx: &mut Tx, about: &About) -> Result<BTreeSet<String>, Error> {
        let mut found = BTreeSet::new();
        for column in TextColumn::RECORDS {
            let texts = tx.texts(self.org, column).await?;
            found.extend(texts.into_iter().filter(|text| about.names(text)));
        }
        let versions = tx
            .policy_versions(self.org, None, None, None, usize::MAX)
            .await?;
        for version in versions {
            // One at a time: a text may be large.
            let Some(row) = tx.policy_version(self.org, version.version).await? else {
                continue;
            };
            found.extend(
                row.source
                    .lines()
                    .filter(|line| about.names(line))
                    .map(|line| line.trim().to_owned()),
            );
        }
        Ok(found)
    }

    async fn requests_about(&self, tx: &mut Tx, about: &About) -> Result<Vec<Request>, Error> {
        let user = about.person.plan.user.id;
        let mut requests = tx.requests(self.org, true, usize::MAX).await?;
        requests.extend(tx.requests(self.org, false, usize::MAX).await?);
        Ok(requests
            .into_iter()
            .filter(|request| {
                request.author == user
                    || request.decided_by == Some(user)
                    || [&request.summary, &request.note, &request.reason]
                        .into_iter()
                        .any(|text| about.names(text))
            })
            .map(|request| Request {
                id: id(request.id),
                author: id(request.author),
                summary: request.summary,
                note: request.note,
                status: status(request.status),
                created_at: time(request.created_at),
                decided_by: request.decided_by.map(id),
                decided_at: request.decided_at.map(time),
                reason: request.reason,
            })
            .collect())
    }

    async fn asks_about(&self, tx: &mut Tx, about: &About) -> Result<Vec<Ask>, Error> {
        let user = about.person.plan.user.id;
        let mut asks = tx.asks(user, AskBox::Pending, 0, usize::MAX).await?;
        asks.extend(tx.asks(user, AskBox::Answered, 0, usize::MAX).await?);
        Ok(asks
            .into_iter()
            .filter(|ask| {
                ask.author == user
                    || ask.decided_by == Some(user)
                    || about.names(&ask.note)
                    || about.names(&ask.reason)
            })
            .map(|ask| Ask {
                id: id(ask.id),
                author: id(ask.author),
                from_device: id(ask.device),
                subject: match ask.subject {
                    AskSubject::Device(device) => id(device),
                    AskSubject::Domain(domain) => domain,
                },
                note: ask.note,
                state: match ask.state {
                    AskState::Pending => "pending",
                    AskState::Granted => "granted",
                    AskState::Refused => "refused",
                },
                created_at: time(ask.created_at),
                decided_by: ask.decided_by.map(id),
                decided_at: ask.decided_at.map(time),
                reason: ask.reason,
            })
            .collect())
    }

    async fn versions_about(&self, tx: &mut Tx, about: &About) -> Result<Vec<Applied>, Error> {
        let user = Some(about.person.plan.user.id);
        Ok(tx
            .policy_versions(self.org, None, None, None, usize::MAX)
            .await?
            .into_iter()
            .filter(|row| {
                row.meta.author == user
                    || row.meta.approver == user
                    || about.names(&row.meta.summary)
                    || about.names(&row.meta.note)
            })
            .map(|row| Applied {
                version: row.version,
                created_at: time(row.created_at),
                author: row.meta.author.map(id),
                approver: row.meta.approver.map(id),
                summary: row.meta.summary,
                note: row.meta.note,
            })
            .collect())
    }
}
