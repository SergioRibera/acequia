//! What administrators do with people, devices, groups and the organization.
//! The coordinator checks the role of whoever is signed in, as always.

use acequia_i18n::t;
use app_actions::Error;
use serde::Deserialize;
use serde_json::{Value, json};

use super::find::exact;
use super::member::Device;
use super::{Answer, Kind, Nothing, Runner, view};
use crate::backend::{
    AnalyticsRange, AskBox, AskId, Comparison, Dataset, DeliveryState, Dimension, GroupSummary,
    Invite, InviteFor, InviteId, InviteState, InviteUses, MembershipChange, MyDevice, NewInvite,
    OrgSettings, PostureItem, Role, ScimLeaver, ScimState, Submitted, TokenState, UserState,
    UserSummary, iso, provider_name, result_label,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Query {
    #[serde(default)]
    query: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PendingDevice {
    device: String,
    code: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewInvitation {
    #[serde(rename = "for")]
    target: InvitationFor,
    /// Of the new or the existing person.
    person: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    /// Devices it registers; one when left out.
    uses: Option<u32>,
    expires_days: Option<u32>,
    needs_approval: Option<bool>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum InvitationFor {
    NewPerson,
    Person,
    Guest,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Invitation {
    invitation: String,
    /// Shown to whoever allows the action: a reference says nothing.
    #[serde(rename = "for")]
    target: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Person {
    person: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewPersonName {
    person: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewDeviceName {
    device: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Group {
    group: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewGroup {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewGroupName {
    group: String,
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Members {
    group: String,
    people: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RoleMember {
    person: String,
    role: RoleName,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RoleName {
    Owner,
    NetworkAdmin,
    PeopleAdmin,
    Auditor,
}

impl From<RoleName> for Role {
    fn from(name: RoleName) -> Self {
        match name {
            RoleName::Owner => Self::Owner,
            RoleName::NetworkAdmin => Self::NetworkAdmin,
            RoleName::PeopleAdmin => Self::PeopleAdmin,
            RoleName::Auditor => Self::Auditor,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Asked {
    #[serde(default)]
    answered: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AskAnswer {
    request: String,
    /// Shown to whoever allows the action: a reference says nothing.
    person: String,
    subject: String,
    granted: bool,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Settings {
    requirement_report_hours: Option<u32>,
    change_expiry_days: Option<u32>,
    people_admins_create_tokens: Option<bool>,
    lock_connection: Option<bool>,
    lock_exempts_admins: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AnalyticsRequest {
    dataset: String,
    range: Option<RangeName>,
    group_by: Option<Vec<String>>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RangeName {
    Day,
    Week,
    Month,
    Quarter,
}

impl From<RangeName> for AnalyticsRange {
    fn from(name: RangeName) -> Self {
        match name {
            RangeName::Day => Self::Day,
            RangeName::Week => Self::Week,
            RangeName::Month => Self::Month,
            RangeName::Quarter => Self::Quarter,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Alert {
    alert: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Token {
    token: String,
    #[serde(default)]
    reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Webhook {
    webhook: String,
}

/// A device in the list of its person.
pub(super) fn owned(device: &MyDevice) -> (String, Value) {
    let data = json!({
        "name": device.name,
        "kind": view::kind(device.kind),
        "system": device.os,
        "this_device": device.this_device,
        "state": view::path_word(&device.path),
        "expires_in_days": device.key_expires_days,
    });
    (device.name.clone(), data)
}

fn person(person: &UserSummary) -> (String, Value) {
    let state = match person.state {
        UserState::Active => "active",
        UserState::Guest => "guest",
        UserState::Suspended => "suspended",
    };
    let data = json!({
        "name": person.name,
        "email": person.email,
        "devices": person.devices,
        "admin": person.admin,
        "groups": person.groups,
        "state": state,
    });
    (person.name.clone(), data)
}

fn group(group: &GroupSummary) -> (String, Value) {
    let data = json!({
        "name": group.name,
        "people": group.people,
        "devices": group.devices,
        "rules": group.rules,
        "only_owners_change_it": group.owner_only,
    });
    (group.name.clone(), data)
}

/// Leaves out the code and the link, which let anyone in.
fn invitation(invite: &Invite) -> Value {
    let state = match invite.state {
        InviteState::Active => "active",
        InviteState::Used => "used",
        InviteState::Expired => "expired",
        InviteState::Revoked => "revoked",
    };
    let uses = match invite.uses {
        InviteUses::One => Some(1),
        InviteUses::Many(uses) => Some(uses),
        InviteUses::Unlimited => None,
    };
    json!({
        "for": invite.target,
        "groups": invite.groups,
        "used": invite.used,
        "uses": uses,
        "expires_in_days": invite.expires_days,
        "needs_approval": invite.needs_approval,
        "state": state,
    })
}

fn settings(settings: &OrgSettings) -> Value {
    json!({
        "requirement_report_hours": settings.posture_stale_hours,
        "change_expiry_days": settings.request_expiry_days,
        "people_admins_create_tokens": settings.people_admins_create_tokens,
        "lock_connection": settings.lock_connection,
        "lock_exempts_admins": settings.lock_exempts_admins,
    })
}

const fn delivery(state: DeliveryState) -> &'static str {
    match state {
        DeliveryState::Pending => "pending",
        DeliveryState::Retrying => "retrying",
        DeliveryState::Succeeded => "delivered",
        DeliveryState::Failed => "failed",
        DeliveryState::Dropped => "dropped",
    }
}

impl Runner {
    pub(super) async fn organization(&self, _: Nothing) -> Result<Answer, Error> {
        let found = self.backend.admin_overview().await?;
        let data = json!({
            "people": found.users,
            "groups": found.groups,
            "rules": found.rules,
            "pending_devices": found.approvals,
            "active_invitations": found.active_invites,
            "changes_to_approve": found.requests,
            "requests_to_answer": found.asks,
            "dns_lists": found.dns_lists,
            "exit_nodes": found.exit_nodes,
            "infrastructure_warnings": found.infra_warnings,
        });
        let text = t!(
            "actions-organization",
            people = found.users,
            groups = found.groups,
            rules = found.rules,
            devices = found.approvals
        );
        Ok(Answer::said(text).with(data))
    }

    pub(super) async fn pending_devices(&self, _: Nothing) -> Result<Answer, Error> {
        let waiting = self.backend.approvals().await?;
        Ok(Answer::list("devices", &waiting, |device| {
            let data = json!({
                "name": device.name,
                "kind": view::kind(device.kind),
                "joined_with": device.via,
                "code": device.code,
                "seconds_ago": device.when.0,
            });
            (format!("{} ({})", device.name, device.code), data)
        }))
    }

    pub(super) async fn decide_device(
        &self,
        wanted: PendingDevice,
        approve: bool,
    ) -> Result<Answer, Error> {
        let waiting = self.backend.approvals().await?;
        let named = waiting
            .into_iter()
            .filter(|device| device.code.eq_ignore_ascii_case(wanted.code.trim()));
        let device = exact("device with that code", &wanted.device, named, |device| {
            vec![device.name.clone()]
        })?;
        self.backend.decide_approval(device.device, approve).await?;
        Ok(Answer::default())
    }

    pub(super) async fn invitations(&self, _: Nothing) -> Result<Answer, Error> {
        let invites = self.backend.invites().await?;
        Ok(Answer::list("invitations", &invites, |invite| {
            let mut data = invitation(invite);
            data["invitation"] = json!(self.reference(Kind::Invitation, invite.id.0, None));
            (invite.target.clone(), data)
        }))
    }

    /// The link lets a device in, so it goes to the person's clipboard and
    /// not to the client.
    pub(super) async fn create_invitation(&self, wanted: NewInvitation) -> Result<Answer, Error> {
        let missing = || Error::InvalidArguments("'person' is missing".to_owned());
        let target = match (wanted.target, wanted.person) {
            (InvitationFor::NewPerson, Some(name)) => InviteFor::NewPerson(name),
            (InvitationFor::Person, Some(name)) => {
                InviteFor::Existing(self.person_called(&name).await?.id)
            }
            (InvitationFor::Guest, None) => InviteFor::Guest,
            (InvitationFor::Guest, Some(_)) => {
                return Err(Error::InvalidArguments("a guest has no name".to_owned()));
            }
            (InvitationFor::NewPerson | InvitationFor::Person, None) => return Err(missing()),
        };
        let mut groups = Vec::new();
        for name in &wanted.groups {
            groups.push(self.group_called(name).await?.id);
        }
        let created = self
            .backend
            .create_invite(NewInvite {
                target,
                groups,
                uses: match wanted.uses {
                    None | Some(1) => InviteUses::One,
                    Some(0) => {
                        return Err(Error::InvalidArguments("'uses' starts at 1".to_owned()));
                    }
                    Some(uses) => InviteUses::Many(uses),
                },
                expires_days: wanted.expires_days.unwrap_or(7),
                needs_approval: wanted.needs_approval.unwrap_or(false),
            })
            .await?;
        let secret = created.link.clone().unwrap_or_else(|| created.code.clone());
        if !self.desk.copy_secret(secret).await {
            // Nobody could ever read it.
            self.backend.revoke_invite(created.id).await?;
            return Err(Error::Failed(t!("actions-no-clipboard").to_owned()));
        }
        Ok(Answer::said(t!("actions-invitation-copied")).with(invitation(&created)))
    }

    pub(super) async fn revoke_invitation(&self, wanted: Invitation) -> Result<Answer, Error> {
        let id = InviteId(self.referred(Kind::Invitation, &wanted.invitation)?.id);
        let invites = self.backend.invites().await?;
        let invite = invites
            .iter()
            .find(|invite| invite.id == id)
            .ok_or_else(|| Error::NotFound(format!("no invitation '{}'", wanted.invitation)))?;
        if invite.target != wanted.target {
            return Err(Error::InvalidArguments(format!(
                "'{}' is for {}",
                wanted.invitation, invite.target
            )));
        }
        self.backend.revoke_invite(id).await?;
        Ok(Answer::default())
    }

    pub(super) async fn people(&self, wanted: Query) -> Result<Answer, Error> {
        let page = self.backend.users(wanted.query, None).await?;
        Ok(Answer::list("people", &page.items, person).more(page.more))
    }

    pub(super) async fn person(&self, wanted: Person) -> Result<Answer, Error> {
        let found = self.person_called(&wanted.person).await?;
        let detail = self.backend.user(found.id).await?;
        let (text, mut data) = person(&detail.summary);
        let devices: Vec<Value> = detail.devices.iter().map(|item| owned(item).1).collect();
        data["devices"] = json!(devices);
        data["signs_in_with"] = json!(detail.provider);
        data["since"] = json!(detail.since);
        Ok(Answer::said(text).with(data))
    }

    pub(super) async fn rename_person(&self, wanted: NewPersonName) -> Result<Answer, Error> {
        let found = self.person_called(&wanted.person).await?;
        self.backend.rename_user(found.id, wanted.name).await?;
        Ok(Answer::default())
    }

    pub(super) async fn suspend(&self, wanted: Person, suspended: bool) -> Result<Answer, Error> {
        let found = self.person_called(&wanted.person).await?;
        self.backend.suspend_user(found.id, suspended).await?;
        Ok(Answer::default())
    }

    pub(super) async fn delete_person(&self, wanted: Person) -> Result<Answer, Error> {
        let found = self.person_called(&wanted.person).await?;
        self.backend.delete_user(found.id).await?;
        Ok(Answer::default())
    }

    pub(super) async fn rename_device(&self, wanted: NewDeviceName) -> Result<Answer, Error> {
        let device = self.device_called(&wanted.device).await?;
        self.backend.rename_device(device.id, wanted.name).await?;
        Ok(Answer::default())
    }

    pub(super) async fn revoke_device(&self, wanted: Device) -> Result<Answer, Error> {
        let device = self.device_called(&wanted.device).await?;
        self.backend.revoke_device(device.id).await?;
        Ok(Answer::default())
    }

    pub(super) async fn renew_device(&self, wanted: Device) -> Result<Answer, Error> {
        let device = self.device_called(&wanted.device).await?;
        self.backend.renew_device(device.id).await?;
        Ok(Answer::default())
    }

    pub(super) async fn device_requirements(&self, wanted: Device) -> Result<Answer, Error> {
        let device = self.device_called(&wanted.device).await?;
        let posture = self.backend.posture(device.id).await?;
        let show = |item: &PostureItem| {
            let data = json!({
                "requirement": view::check(item.check),
                "met": item.meets,
                "detail": item.detail,
            });
            (format!("{}: {}", item.check.label(), item.detail), data)
        };
        let mut answer = Answer::list("requirements", &posture.items, show);
        if let Some(data) = &mut answer.data {
            data["reported_seconds_ago"] = view::seconds(posture.reported);
            data["too_old"] = json!(posture.stale);
        }
        Ok(answer)
    }

    pub(super) async fn groups(&self, wanted: Query) -> Result<Answer, Error> {
        let page = self.backend.groups(wanted.query, None).await?;
        Ok(Answer::list("groups", &page.items, group).more(page.more))
    }

    pub(super) async fn group(&self, wanted: Group) -> Result<Answer, Error> {
        let found = self.group_called(&wanted.group).await?;
        let detail = self.backend.group(found.id).await?;
        let (_, mut data) = group(&detail.summary);
        data["members"] = json!(detail.members);
        data["members_total"] = json!(detail.members_total);
        data["dns_zone"] = json!(detail.zone);
        data["managed_by"] = json!(detail.managed_by);
        data["rules"] = json!(detail.rules.iter().map(view::rule).collect::<Vec<_>>());
        Ok(Answer::said(detail.members.join("\n")).with(data))
    }

    pub(super) async fn create_group(&self, wanted: NewGroup) -> Result<Answer, Error> {
        self.backend.create_group(wanted.name).await?;
        Ok(Answer::default())
    }

    pub(super) async fn rename_group(&self, wanted: NewGroupName) -> Result<Answer, Error> {
        let found = self.group_called(&wanted.group).await?;
        self.backend.rename_group(found.id, wanted.name).await?;
        Ok(Answer::default())
    }

    pub(super) async fn delete_group(&self, wanted: Group) -> Result<Answer, Error> {
        let found = self.group_called(&wanted.group).await?;
        self.backend.delete_group(found.id).await?;
        Ok(Answer::default())
    }

    pub(super) async fn move_people(
        &self,
        wanted: Members,
        join: bool,
    ) -> Result<Submitted, Error> {
        let group = self.group_called(&wanted.group).await?.id;
        let mut changes = Vec::new();
        for name in &wanted.people {
            let user = self.person_called(name).await?.id;
            changes.push(MembershipChange { group, user, join });
        }
        if changes.is_empty() {
            return Err(Error::InvalidArguments("'people' is empty".to_owned()));
        }
        Ok(self.backend.change_membership(changes).await?)
    }

    pub(super) async fn roles(&self, _: Nothing) -> Result<Answer, Error> {
        let mut roles = Vec::new();
        for role in Role::ALL {
            roles.push(self.backend.role(role).await?);
        }
        Ok(Answer::list("roles", &roles, |role| {
            let people: Vec<&str> = role
                .members
                .iter()
                .map(|member| member.name.as_str())
                .collect();
            let data = json!({
                "role": view::role(role.role),
                "people": people,
                "allows": role.permissions,
                "you_may_change_it": role.can_assign,
            });
            (
                format!("{}: {}", role.role.label(), people.join(", ")),
                data,
            )
        }))
    }

    pub(super) async fn set_role(&self, wanted: RoleMember, held: bool) -> Result<Answer, Error> {
        let found = self.person_called(&wanted.person).await?;
        self.backend
            .set_role_member(wanted.role.into(), found.id, held)
            .await?;
        Ok(Answer::default())
    }

    pub(super) async fn asks(&self, wanted: Asked) -> Result<Answer, Error> {
        let mailbox = if wanted.answered {
            AskBox::Answered
        } else {
            AskBox::Pending
        };
        let page = self.backend.asks(mailbox, 0).await?;
        Ok(self.ask_list(&page.items).more(page.more))
    }

    pub(super) async fn answer_ask(&self, wanted: AskAnswer) -> Result<Answer, Error> {
        let id = AskId(self.referred(Kind::Request, &wanted.request)?.id);
        let mut skip = 0;
        let ask = loop {
            let page = self.backend.asks(AskBox::Pending, skip).await?;
            skip += page.items.len();
            let more = page.more && !page.items.is_empty();
            if let Some(ask) = page.items.into_iter().find(|ask| ask.id == id) {
                break ask;
            }
            if !more {
                return Err(Error::NotFound(format!(
                    "'{}' is not waiting for an answer",
                    wanted.request
                )));
            }
        };
        if ask.author.label() != wanted.person || ask.subject.name() != wanted.subject {
            return Err(Error::InvalidArguments(format!(
                "'{}' is of {} for {}",
                wanted.request,
                ask.author.label(),
                ask.subject.name()
            )));
        }
        self.backend
            .answer_ask(id, wanted.granted, wanted.reason)
            .await?;
        Ok(Answer::default())
    }

    pub(super) async fn settings(&self, _: Nothing) -> Result<Answer, Error> {
        let found = self.backend.org_settings().await?;
        let again = self.backend.reauthentication().await?;
        let lock = self.backend.dns_filter_lock().await?;
        let mut data = settings(&found);
        data["sign_in_again_every_days"] = json!(again.period_days);
        data["dns_filter_locked"] = json!(lock.form.enabled);
        data["dns_filter_locked_for"] = json!(view::targets(&lock.form.who.any_of));
        let text = t!(
            "actions-settings",
            hours = found.posture_stale_hours,
            days = found.request_expiry_days,
            again = again.period_days
        );
        Ok(Answer::said(text).with(data))
    }

    pub(super) async fn change_settings(&self, wanted: Settings) -> Result<Answer, Error> {
        let now = self.backend.org_settings().await?;
        let changed = OrgSettings {
            posture_stale_hours: wanted
                .requirement_report_hours
                .unwrap_or(now.posture_stale_hours),
            request_expiry_days: wanted.change_expiry_days.unwrap_or(now.request_expiry_days),
            people_admins_create_tokens: wanted
                .people_admins_create_tokens
                .unwrap_or(now.people_admins_create_tokens),
            lock_connection: wanted.lock_connection.unwrap_or(now.lock_connection),
            lock_exempts_admins: wanted
                .lock_exempts_admins
                .unwrap_or(now.lock_exempts_admins),
        };
        if changed == now {
            return Err(Error::InvalidArguments("that changes nothing".to_owned()));
        }
        let kept = self.backend.set_org_settings(changed).await?;
        Ok(Answer::default().with(settings(&kept)))
    }

    pub(super) async fn infrastructure(&self, _: Nothing) -> Result<Answer, Error> {
        let found = self.backend.infrastructure().await?;
        let nodes: Vec<_> = found
            .coordinators
            .iter()
            .map(|node| ("coordinator", node))
            .chain(found.relays.iter().map(|node| ("relay", node)))
            .collect();
        let mut answer = Answer::list("servers", &nodes, |(kind, node)| {
            let data = json!({
                "name": node.name,
                "kind": kind,
                "detail": node.detail,
                "state": view::path_word(&node.path),
                "exit_node": node.exit,
            });
            (view::with_path(&node.name, &node.path), data)
        });
        if let Some(data) = &mut answer.data {
            data["warning"] = json!(found.warning);
        }
        Ok(answer)
    }

    pub(super) async fn analytics(&self, wanted: AnalyticsRequest) -> Result<Answer, Error> {
        let dataset: Dataset = wanted.dataset.parse().map_err(|_| {
            let known: Vec<&str> = Dataset::ALL.iter().map(|item| item.as_str()).collect();
            Error::InvalidArguments(format!(
                "'{}' is none of {}",
                wanted.dataset,
                known.join(", ")
            ))
        })?;
        let group_by = match wanted.group_by {
            Some(names) => names
                .iter()
                .map(|name| name.parse().map_err(Error::InvalidArguments))
                .collect::<Result<Vec<Dimension>, Error>>()?,
            None => dataset
                .dimensions()
                .iter()
                .copied()
                .filter(|dimension| *dimension == Dimension::Time)
                .collect(),
        };
        let range = wanted.range.map_or(AnalyticsRange::Week, Into::into);
        let query = range.query(dataset, group_by, self.backend.analytics_now());
        let result = self.backend.analytics_query(query).await?;
        let show = |row: &crate::backend::AnalyticsRow| {
            let keys = row.keys.iter().map(|key| json!(result_label(&result, key)));
            let values = row.values.iter().map(|value| json!(value));
            let cells: serde_json::Map<String, Value> = result
                .columns
                .iter()
                .map(|column| column.name.clone())
                .zip(keys.chain(values))
                .collect();
            let line = cells
                .iter()
                .map(|(name, value)| format!("{name}: {value}"))
                .collect::<Vec<_>>()
                .join(", ");
            (line, Value::Object(cells))
        };
        let mut answer = Answer::list("rows", &result.rows, show);
        if let Some(data) = &mut answer.data {
            data["devices_reporting"] = json!(result.coverage.devices_reporting);
            data["devices_expected"] = json!(result.coverage.devices_expected);
            data["hidden_for_privacy"] = json!(result.suppressed);
        }
        Ok(answer)
    }

    pub(super) async fn alerts(&self, _: Nothing) -> Result<Answer, Error> {
        let alerts = self.backend.analytics_alerts().await?;
        Ok(Answer::list("alerts", &alerts, |alert| {
            let spec = &alert.spec;
            let data = json!({
                "name": spec.name,
                "dataset": spec.dataset.as_str(),
                "metric": spec.metric,
                "comparison": match spec.comparison {
                    Comparison::Above => "above",
                    Comparison::Below => "below",
                },
                "threshold": spec.threshold,
                "window_hours": spec.window_hours,
                "enabled": spec.enabled,
            });
            (spec.name.clone(), data)
        }))
    }

    pub(super) async fn delete_alert(&self, wanted: Alert) -> Result<Answer, Error> {
        let alerts = self.backend.analytics_alerts().await?;
        let alert = exact("alert", &wanted.alert, alerts, |alert| {
            vec![alert.spec.name.clone()]
        })?;
        self.backend.delete_analytics_alert(alert.id).await?;
        Ok(Answer::default())
    }

    pub(super) async fn tokens(&self, _: Nothing) -> Result<Answer, Error> {
        let tokens = self.backend.tokens().await?.tokens;
        Ok(Answer::list("tokens", &tokens, |token| {
            let state = match token.state {
                TokenState::Unclaimed => "unclaimed",
                TokenState::Active => "active",
                TokenState::Expired => "expired",
                TokenState::Revoked => "revoked",
            };
            let data = json!({
                "name": token.name,
                "role": view::role(token.role),
                "scopes": token.scopes.iter().map(|scope| scope.as_str()).collect::<Vec<_>>(),
                "networks": token.networks,
                "created_by": token.created_by,
                "yours": token.mine,
                "state": state,
                "expires_in_seconds": token.expires_in,
                "last_used_seconds_ago": token.last_used.as_ref().map(|used| used.ago.0),
            });
            (token.name.clone(), data)
        }))
    }

    pub(super) async fn revoke_token(&self, wanted: Token) -> Result<Answer, Error> {
        let token = self.token_called(&wanted.token).await?;
        self.backend.revoke_token(token.id, wanted.reason).await?;
        Ok(Answer::default())
    }

    /// Leaves out the path of the URL, where services put a secret.
    pub(super) async fn webhooks(&self, _: Nothing) -> Result<Answer, Error> {
        let webhooks = self.backend.webhooks().await?;
        Ok(Answer::list("webhooks", &webhooks, |webhook| {
            let data = json!({
                "name": webhook.name,
                "host": webhook.host(),
                "on": webhook.paused.is_none(),
                "failing_for_seconds": view::seconds(webhook.failing_since),
                "last_success_seconds_ago": view::seconds(webhook.last_success),
                "queued": webhook.queued,
                "delivered_last_day": webhook.succeeded_24h,
                "failed_last_day": webhook.failed_24h,
                "created_by": webhook.created_by,
            });
            (format!("{} ({})", webhook.name, webhook.host()), data)
        }))
    }

    pub(super) async fn turn_webhook(&self, wanted: Webhook, on: bool) -> Result<Answer, Error> {
        let webhook = self.webhook_called(&wanted.webhook).await?;
        self.backend.set_webhook_enabled(webhook.id, on).await?;
        Ok(Answer::default())
    }

    pub(super) async fn test_webhook(&self, wanted: Webhook) -> Result<Answer, Error> {
        let webhook = self.webhook_called(&wanted.webhook).await?;
        let sent = self.backend.test_webhook(webhook.id).await?;
        let state = delivery(sent.state);
        let answered = sent
            .status
            .map(|status| format!("{}: HTTP {status}", webhook.name));
        let answer = answered.map_or_else(Answer::default, Answer::said);
        Ok(answer.with(json!({
            "state": state,
            "status": sent.status,
            "took_ms": sent.duration_ms,
            "at": iso(sent.time),
        })))
    }

    pub(super) async fn delete_webhook(&self, wanted: Webhook) -> Result<Answer, Error> {
        let webhook = self.webhook_called(&wanted.webhook).await?;
        self.backend.delete_webhook(webhook.id).await?;
        Ok(Answer::default())
    }

    pub(super) async fn directory(&self, _: Nothing) -> Result<Answer, Error> {
        let status = self.backend.scim().await?;
        let Some(live) = status.live() else {
            return Ok(Answer::said(t!("actions-nothing")).with(json!({"connected": false})));
        };
        let provider = provider_name(live.provider);
        let state = match live.state {
            ScimState::Waiting => "waiting",
            ScimState::Connected => "connected",
            ScimState::Failing => "failing",
            ScimState::Disconnected => "disconnected",
        };
        Ok(Answer::said(provider).with(json!({
            "connected": true,
            "provider": provider,
            "state": state,
            "people": live.people,
            "people_not_linked": live.unlinked,
            "groups": live.groups,
            "revokes_who_leaves": live.on_leave == ScimLeaver::Revoke,
            "last_call_seconds_ago": view::seconds(live.last_call),
        })))
    }
}
