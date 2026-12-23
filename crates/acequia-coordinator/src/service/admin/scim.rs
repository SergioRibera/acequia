//! The organization's directory (SCIM) for the admin screens. Owners
//! change it; people admins and auditors read all of it, network admins
//! its state. API tokens never do.

use acequia_core::control::admin::{
    self as wire, AdminError, AdminReply, Field, PAGE_MAX, Role, ScimMapping, ScimView,
};
use acequia_core::{LocalId, ScimToken};

use super::{Caller, Permission, invalid, refused};
use crate::Coordinator;
use crate::model::{Clock, GroupName};
use crate::service::scim::{
    Disconnect, MapTo, OnDeactivate, ScimError, ScimEventKind, ScimProvider, ScimState, ScimTarget,
};

pub(crate) const fn provider(provider: ScimProvider) -> wire::ScimProvider {
    match provider {
        ScimProvider::Okta => wire::ScimProvider::Okta,
        ScimProvider::Entra => wire::ScimProvider::Entra,
        ScimProvider::Authentik => wire::ScimProvider::Authentik,
        ScimProvider::Generic => wire::ScimProvider::Generic,
    }
}

const fn stored_provider(provider: wire::ScimProvider) -> ScimProvider {
    match provider {
        wire::ScimProvider::Okta => ScimProvider::Okta,
        wire::ScimProvider::Entra => ScimProvider::Entra,
        wire::ScimProvider::Authentik => ScimProvider::Authentik,
        wire::ScimProvider::Generic => ScimProvider::Generic,
    }
}

const fn stored_leaver(what: wire::ScimLeaver) -> OnDeactivate {
    match what {
        wire::ScimLeaver::Suspend => OnDeactivate::Suspend,
        wire::ScimLeaver::Revoke => OnDeactivate::Revoke,
    }
}

const fn event_kind(kind: ScimEventKind) -> wire::ScimEventKind {
    match kind {
        ScimEventKind::UserCreated => wire::ScimEventKind::UserCreated,
        ScimEventKind::UserUpdated => wire::ScimEventKind::UserUpdated,
        ScimEventKind::UserSuspended => wire::ScimEventKind::UserSuspended,
        ScimEventKind::UserReactivated => wire::ScimEventKind::UserReactivated,
        ScimEventKind::UserRevoked => wire::ScimEventKind::UserRevoked,
        ScimEventKind::UserLinked => wire::ScimEventKind::UserLinked,
        ScimEventKind::UserUnlinked => wire::ScimEventKind::UserUnlinked,
        ScimEventKind::GroupMembers => wire::ScimEventKind::GroupMembers,
        ScimEventKind::GroupUnassigned => wire::ScimEventKind::GroupUnassigned,
        ScimEventKind::Rejected => wire::ScimEventKind::Rejected,
    }
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn page<T>(items: Vec<T>, skip: u32) -> impl Iterator<Item = T> {
    items
        .into_iter()
        .skip(usize::try_from(skip).unwrap_or(usize::MAX))
        .take(PAGE_MAX)
}

fn directory_error(error: ScimError) -> AdminError {
    match error {
        ScimError::NotFound => AdminError::NotFound,
        ScimError::LastOwner => AdminError::LastOwner,
        ScimError::Other(error) => refused(error),
        error => invalid(Field::Request, &error.to_string()),
    }
}

impl Caller {
    fn reads_directory(&self) -> Result<(), AdminError> {
        if self.may(Permission::People) || self.holds(Role::Auditor) {
            Ok(())
        } else {
            Err(AdminError::Forbidden)
        }
    }

    fn changes_directory(&self) -> Result<(), AdminError> {
        self.require(Permission::Owner)?;
        self.require_session()
    }
}

impl<C: Clock> Coordinator<C> {
    fn scim_credentials(&self, token: &ScimToken) -> AdminReply {
        AdminReply::ScimCredentials(wire::ScimCredentials {
            url: self.scim_server.url.clone(),
            token: wire::ScimSecret::from(token.to_string()),
        })
    }

    pub(super) async fn scim_view(&self, caller: &Caller) -> Result<AdminReply, AdminError> {
        caller.require(Permission::Read)?;
        let status = self.scim_status().await.map_err(refused)?;
        Ok(AdminReply::Scim(ScimView {
            served: self.scim_server.enabled,
            url: self.scim_server.url.clone(),
            connection: status.map(|status| wire::ScimConnection {
                provider: provider(status.provider),
                state: match status.state {
                    ScimState::Waiting => wire::ScimState::Waiting,
                    ScimState::Connected => wire::ScimState::Connected,
                    ScimState::Failing => wire::ScimState::Failing,
                    ScimState::Disconnected => wire::ScimState::Disconnected,
                },
                on_leave: match status.on_deactivate {
                    OnDeactivate::Suspend => wire::ScimLeaver::Suspend,
                    OnDeactivate::Revoke => wire::ScimLeaver::Revoke,
                },
                created_at: status.created_at.0,
                last_success_at: status.last_success_at.map(|at| at.0),
                people: status.people,
                unlinked: count(status.unlinked),
                groups: status.groups,
            }),
        }))
    }

    pub(super) async fn scim_group_views(
        &self,
        caller: &Caller,
        skip: u32,
    ) -> Result<AdminReply, AdminError> {
        caller.reads_directory()?;
        let mut groups = self.scim_all_groups().await.map_err(refused)?;
        groups.sort_by(|a, b| a.display_name.cmp(&b.display_name).then(a.id.cmp(&b.id)));
        Ok(AdminReply::ScimGroups(
            page(groups, skip)
                .map(|group| wire::ScimGroupView {
                    id: group.id,
                    name: group.display_name,
                    people: count(group.members.len()),
                    target: match group.target {
                        ScimTarget::Unassigned => wire::ScimTarget::Unassigned,
                        ScimTarget::Ignored => wire::ScimTarget::Ignored,
                        ScimTarget::Group(id) => wire::ScimTarget::Group(id),
                    },
                })
                .collect(),
        ))
    }

    pub(super) async fn scim_event_views(
        &self,
        caller: &Caller,
        skip: u32,
    ) -> Result<AdminReply, AdminError> {
        caller.reads_directory()?;
        let wanted = skip.saturating_add(count(PAGE_MAX));
        let events = self.scim_events(wanted).await.map_err(refused)?;
        Ok(AdminReply::ScimEvents(
            page(events, skip)
                .map(|event| wire::ScimEvent {
                    at: event.at.0,
                    kind: event_kind(event.kind),
                    subject: event.subject,
                    detail: event.detail,
                    devices: event.devices,
                })
                .collect(),
        ))
    }

    pub(super) async fn scim_people_views(
        &self,
        caller: &Caller,
        skip: u32,
    ) -> Result<AdminReply, AdminError> {
        caller.reads_directory()?;
        let people = self.scim_unlinked().await.map_err(refused)?;
        Ok(AdminReply::ScimPeople(
            page(people, skip)
                .map(|found| wire::ScimPerson {
                    id: found.id,
                    user_name: found.person.user_name,
                    display_name: found.person.display_name,
                    candidate: found.candidate,
                })
                .collect(),
        ))
    }

    pub(super) async fn connect_scim(
        &self,
        caller: &Caller,
        provider: wire::ScimProvider,
        on_leave: wire::ScimLeaver,
    ) -> Result<AdminReply, AdminError> {
        caller.changes_directory()?;
        let token = self
            .scim_connect(stored_provider(provider), stored_leaver(on_leave))
            .await
            .map_err(refused)?;
        Ok(self.scim_credentials(&token))
    }

    pub(super) async fn rotate_scim(&self, caller: &Caller) -> Result<AdminReply, AdminError> {
        caller.changes_directory()?;
        let token = self.scim_rotate().await.map_err(refused)?;
        Ok(self.scim_credentials(&token))
    }

    pub(super) async fn set_scim_on_leave(
        &self,
        caller: &Caller,
        on_leave: wire::ScimLeaver,
    ) -> Result<AdminReply, AdminError> {
        caller.changes_directory()?;
        self.scim_set_on_deactivate(stored_leaver(on_leave))
            .await
            .map_err(refused)?;
        Ok(AdminReply::Done)
    }

    pub(super) async fn disconnect_scim(
        &self,
        caller: &Caller,
        reactivate: bool,
    ) -> Result<AdminReply, AdminError> {
        caller.changes_directory()?;
        let how = if reactivate {
            Disconnect::Reactivate
        } else {
            Disconnect::KeepSuspended
        };
        self.scim_disconnect(how).await.map_err(refused)?;
        Ok(AdminReply::Done)
    }

    pub(super) async fn map_scim_group(
        &self,
        caller: &Caller,
        group: LocalId,
        to: ScimMapping,
    ) -> Result<AdminReply, AdminError> {
        caller.changes_directory()?;
        let to = match to {
            ScimMapping::Nothing => MapTo::Nothing,
            ScimMapping::Ignore => MapTo::Ignore,
            ScimMapping::Existing(id) if id.org() != self.org => return Err(AdminError::NotFound),
            ScimMapping::Existing(id) => MapTo::Existing(id),
            ScimMapping::New(name) => MapTo::New(
                GroupName::try_from(name.as_str())
                    .map_err(|error| invalid(Field::Name, &error.to_string()))?,
            ),
        };
        self.scim_map(&group.to_string(), to)
            .await
            .map_err(directory_error)?;
        Ok(AdminReply::Done)
    }

    pub(super) async fn link_scim_person(
        &self,
        caller: &Caller,
        person: LocalId,
        same: bool,
    ) -> Result<AdminReply, AdminError> {
        caller.changes_directory()?;
        let person = person.to_string();
        if same {
            self.scim_link(&person).await
        } else {
            self.scim_separate(&person).await
        }
        .map_err(directory_error)?;
        Ok(AdminReply::Done)
    }
}
