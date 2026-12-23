//! The mock organization's directory (boards S01 to S12).

use acequia_core::LocalId;

use crate::backend::BackendError;
use crate::backend::types::{
    Ago, GroupId, ScimConnection, ScimCredentials, ScimEvent, ScimEventKind, ScimGroup, ScimLeaver,
    ScimMapping, ScimPerson, ScimProvider, ScimState, ScimStatus, ScimTarget, Secret, UserId,
};

/// The mock's directory; not connected until a test or a screen does.
#[derive(Debug, Default)]
pub(super) struct Scim {
    connection: Option<ScimConnection>,
    groups: Vec<ScimGroup>,
    people: Vec<ScimPerson>,
    events: Vec<ScimEvent>,
    rotations: u8,
    /// The coordinator's configuration does not serve it.
    pub(super) off: bool,
}

fn id(n: u8) -> LocalId {
    LocalId::from([n; 16])
}

impl Scim {
    /// Okta connected, with a group nothing is mapped to and a person to
    /// tell from an account.
    pub(super) fn connected() -> Self {
        let group = |n, name: &str, people, target| ScimGroup {
            id: id(n),
            name: name.into(),
            people,
            target,
        };
        let event = |minutes: u64, kind, subject: &str, devices| ScimEvent {
            when: Ago(minutes * 60),
            kind,
            subject: subject.into(),
            devices,
        };
        Self {
            connection: Some(ScimConnection {
                provider: ScimProvider::Okta,
                state: ScimState::Connected,
                on_leave: ScimLeaver::Suspend,
                since: Ago(20 * 86_400),
                last_call: Some(Ago(240)),
                people: 38,
                unlinked: 1,
                groups: 3,
            }),
            groups: vec![
                group(
                    1,
                    "Ingeniería",
                    21,
                    ScimTarget::Group {
                        id: GroupId(10),
                        name: "devs".into(),
                    },
                ),
                group(2, "Finanzas", 6, ScimTarget::Unassigned),
                group(3, "Todos", 38, ScimTarget::Ignored),
            ],
            people: vec![ScimPerson {
                id: id(9),
                user_name: "ana@acme.example".into(),
                name: Some("Ana Paz".into()),
                candidate: Some((UserId(2), "ana".into())),
            }],
            events: vec![
                event(4, ScimEventKind::GroupUnassigned, "Finanzas", 0),
                event(30, ScimEventKind::UserUnlinked, "ana@acme.example", 0),
                event(120, ScimEventKind::UserSuspended, "marta@acme.example", 2),
                event(600, ScimEventKind::UserCreated, "bruno@acme.example", 0),
                event(1_500, ScimEventKind::GroupMembers, "Ingeniería", 0),
            ],
            rotations: 0,
            off: false,
        }
    }

    pub(super) fn state(&mut self, state: ScimState) {
        if let Some(connection) = &mut self.connection {
            connection.state = state;
            if state == ScimState::Waiting {
                connection.last_call = None;
            }
        }
    }

    pub(super) fn status(&self) -> ScimStatus {
        ScimStatus {
            served: !self.off,
            connection: self.connection.clone(),
        }
    }

    pub(super) fn groups(&self) -> Vec<ScimGroup> {
        self.groups.clone()
    }
    pub(super) fn people(&self) -> Vec<ScimPerson> {
        self.people.clone()
    }
    pub(super) fn events(&self) -> Vec<ScimEvent> {
        self.events.clone()
    }

    /// Whose directory decides who is in the group.
    pub(super) fn manager_of(&self, group: GroupId) -> Option<String> {
        let status = self.status();
        let connection = status.live()?;
        self.groups
            .iter()
            .any(|g| matches!(&g.target, ScimTarget::Group { id, .. } if *id == group))
            .then(|| crate::backend::provider_name(connection.provider).to_owned())
    }

    fn credentials(&self) -> ScimCredentials {
        ScimCredentials {
            url: Some("https://acequia.acme.example/scim/v2".into()),
            token: Secret::new(format!("aqs_{:0>64}", self.rotations)),
        }
    }

    pub(super) fn connect(
        &mut self,
        provider: ScimProvider,
        on_leave: ScimLeaver,
    ) -> Result<ScimCredentials, BackendError> {
        if self.status().live().is_some() {
            return Err(BackendError::Refused("ya hay un directorio".into()));
        }
        self.connection = Some(ScimConnection {
            provider,
            state: ScimState::Waiting,
            on_leave,
            since: Ago(0),
            last_call: None,
            people: 0,
            unlinked: 0,
            groups: 0,
        });
        Ok(self.credentials())
    }

    pub(super) fn rotate(&mut self) -> ScimCredentials {
        self.rotations += 1;
        self.credentials()
    }

    pub(super) const fn on_leave(&mut self, on_leave: ScimLeaver) {
        if let Some(connection) = &mut self.connection {
            connection.on_leave = on_leave;
        }
    }

    /// `name` names an existing group.
    pub(super) fn map(&mut self, group: LocalId, to: ScimMapping, name: String) {
        if let Some(found) = self.groups.iter_mut().find(|g| g.id == group) {
            found.target = match to {
                ScimMapping::Nothing => ScimTarget::Unassigned,
                ScimMapping::Ignore => ScimTarget::Ignored,
                ScimMapping::Existing(id) => ScimTarget::Group { id, name },
                ScimMapping::New(name) => ScimTarget::Group {
                    id: GroupId(9_000),
                    name,
                },
            };
        }
    }

    pub(super) fn link(&mut self, person: LocalId) {
        self.people.retain(|p| p.id != person);
        if let Some(connection) = &mut self.connection {
            connection.unlinked = u32::try_from(self.people.len()).unwrap_or(u32::MAX);
        }
    }
}
