//! The organization's directory (SCIM) over the control session: owners
//! change it, people admins and auditors read it, network admins its state.

use acequia_core::LocalId;
use acequia_core::control::admin::{self as core, AdminCall, AdminReply, PAGE_MAX};

use super::super::convert::ago;
use super::{Admin, page, unexpected};
use crate::backend::types::{
    Page, ScimConnection, ScimCredentials, ScimEvent, ScimGroup, ScimLeaver, ScimMapping,
    ScimPerson, ScimProvider, ScimState, ScimStatus, ScimTarget, Secret, provider_name,
};
use crate::backend::{BackendError, Pending};

fn skipping(skip: usize) -> u32 {
    u32::try_from(skip).unwrap_or(u32::MAX)
}

impl Admin {
    async fn credentials(&self, call: AdminCall) -> Result<ScimCredentials, BackendError> {
        match self.call(call).await? {
            AdminReply::ScimCredentials(credentials) => Ok(ScimCredentials {
                token: Secret::new(credentials.token.expose()),
                url: credentials.url,
            }),
            _ => Err(unexpected()),
        }
    }

    /// Whose directory decides who is in `group`, if one does and the
    /// caller may read it.
    pub(super) async fn manager_of(&self, group: acequia_core::GroupId) -> Option<String> {
        let Ok(AdminReply::Scim(view)) = self.call(AdminCall::Scim).await else {
            return None;
        };
        let connection = view
            .connection
            .filter(|c| c.state != ScimState::Disconnected)?;
        let mut skip = 0;
        loop {
            let Ok(AdminReply::ScimGroups(groups)) =
                self.call(AdminCall::ScimGroups { skip }).await
            else {
                return None;
            };
            if groups
                .iter()
                .any(|g| g.target == core::ScimTarget::Group(group))
            {
                return Some(provider_name(connection.provider).to_owned());
            }
            if groups.len() < PAGE_MAX {
                return None;
            }
            skip = skip.saturating_add(skipping(groups.len()));
        }
    }
}

pub(in super::super) fn scim(admin: &Admin) -> Pending<ScimStatus> {
    admin.run(async |a| {
        let AdminReply::Scim(view) = a.call(AdminCall::Scim).await? else {
            return Err(unexpected());
        };
        Ok(ScimStatus {
            served: view.served,
            connection: view.connection.map(|c| ScimConnection {
                provider: c.provider,
                state: c.state,
                on_leave: c.on_leave,
                since: ago(c.created_at),
                last_call: c.last_success_at.map(ago),
                people: c.people,
                unlinked: c.unlinked,
                groups: c.groups,
            }),
        })
    })
}

pub(in super::super) fn scim_groups(admin: &Admin, skip: usize) -> Pending<Page<ScimGroup>> {
    admin.run(async move |a| {
        let call = AdminCall::ScimGroups {
            skip: skipping(skip),
        };
        let AdminReply::ScimGroups(found) = a.call(call).await? else {
            return Err(unexpected());
        };
        let groups = a
            .names(None, |n| {
                found
                    .iter()
                    .map(|view| ScimGroup {
                        id: view.id,
                        name: view.name.clone(),
                        people: view.people,
                        target: match view.target {
                            core::ScimTarget::Unassigned => ScimTarget::Unassigned,
                            core::ScimTarget::Ignored => ScimTarget::Ignored,
                            core::ScimTarget::Group(id) => ScimTarget::Group {
                                id: n.ids.group(id),
                                name: n.dir.group_name(id),
                            },
                        },
                    })
                    .collect()
            })
            .await;
        Ok(page(groups))
    })
}

pub(in super::super) fn scim_events(admin: &Admin, skip: usize) -> Pending<Page<ScimEvent>> {
    admin.run(async move |a| {
        let call = AdminCall::ScimEvents {
            skip: skipping(skip),
        };
        match a.call(call).await? {
            AdminReply::ScimEvents(found) => Ok(page(
                found
                    .into_iter()
                    .map(|event| ScimEvent {
                        when: ago(event.at),
                        kind: event.kind,
                        subject: event.subject,
                        devices: event.devices,
                    })
                    .collect(),
            )),
            _ => Err(unexpected()),
        }
    })
}

pub(in super::super) fn scim_people(admin: &Admin, skip: usize) -> Pending<Page<ScimPerson>> {
    admin.run(async move |a| {
        let call = AdminCall::ScimPeople {
            skip: skipping(skip),
        };
        let AdminReply::ScimPeople(found) = a.call(call).await? else {
            return Err(unexpected());
        };
        let people = a
            .names(None, |n| {
                found
                    .iter()
                    .map(|view| ScimPerson {
                        id: view.id,
                        user_name: view.user_name.clone(),
                        name: view.display_name.clone(),
                        candidate: view
                            .candidate
                            .map(|user| (n.ids.user(user), n.dir.user_name(user))),
                    })
                    .collect()
            })
            .await;
        Ok(page(people))
    })
}

pub(in super::super) fn connect_scim(
    admin: &Admin,
    provider: ScimProvider,
    on_leave: ScimLeaver,
) -> Pending<ScimCredentials> {
    admin.run(async move |a| {
        a.credentials(AdminCall::ScimConnect { provider, on_leave })
            .await
    })
}

pub(in super::super) fn rotate_scim(admin: &Admin) -> Pending<ScimCredentials> {
    admin.run(async |a| a.credentials(AdminCall::ScimRotate).await)
}

pub(in super::super) fn set_scim_on_leave(admin: &Admin, on_leave: ScimLeaver) -> Pending<()> {
    admin.run(async move |a| a.done(AdminCall::ScimOnLeave { on_leave }).await)
}

pub(in super::super) fn disconnect_scim(admin: &Admin, reactivate: bool) -> Pending<()> {
    admin.run(async move |a| a.done(AdminCall::ScimDisconnect { reactivate }).await)
}

pub(in super::super) fn map_scim_group(
    admin: &Admin,
    group: LocalId,
    to: ScimMapping,
) -> Pending<()> {
    admin.run(async move |a| {
        let to = match to {
            ScimMapping::Nothing => core::ScimMapping::Nothing,
            ScimMapping::Ignore => core::ScimMapping::Ignore,
            ScimMapping::Existing(id) => core::ScimMapping::Existing(a.remote_group(id)?),
            ScimMapping::New(name) => core::ScimMapping::New(name),
        };
        a.done(AdminCall::ScimMap { group, to }).await
    })
}

pub(in super::super) fn link_scim_person(
    admin: &Admin,
    person: LocalId,
    same: bool,
) -> Pending<()> {
    admin.run(async move |a| a.done(AdminCall::ScimLink { person, same }).await)
}
