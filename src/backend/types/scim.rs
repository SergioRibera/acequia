//! The organization's directory over SCIM (design/integrations.md 5.5,
//! boards S01 to S12).

use acequia_i18n::t;

use acequia_core::LocalId;
pub use acequia_core::control::admin::{ScimEventKind, ScimLeaver, ScimProvider, ScimState};

use super::{Ago, GroupId, Secret, UserId};

/// What the provider calls itself.
#[must_use]
pub fn provider_name(provider: ScimProvider) -> &'static str {
    match provider {
        ScimProvider::Okta => "Okta",
        ScimProvider::Entra => "Microsoft Entra ID",
        ScimProvider::Authentik => "Authentik",
        ScimProvider::Generic => t!("scim-other-provider"),
    }
}

/// Whether SCIM is served, and its connection.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ScimStatus {
    /// The coordinator's configuration serves it.
    pub served: bool,
    pub connection: Option<ScimConnection>,
}

impl ScimStatus {
    /// The connection while it manages people.
    #[must_use]
    pub fn live(&self) -> Option<&ScimConnection> {
        self.connection
            .as_ref()
            .filter(|c| c.state != ScimState::Disconnected)
    }
}

/// The directory's connection and what it holds.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ScimConnection {
    pub provider: ScimProvider,
    pub state: ScimState,
    pub on_leave: ScimLeaver,
    pub since: Ago,
    /// The last good call.
    pub last_call: Option<Ago>,
    pub people: u32,
    /// People waiting for an owner to say whose account they are.
    pub unlinked: u32,
    pub groups: u32,
}

/// What to give the provider; the token is shown once.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ScimCredentials {
    /// `None` when the coordinator does not know its public URL.
    pub url: Option<String>,
    pub token: Secret,
}

/// What a directory group is mapped to.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ScimTarget {
    Unassigned,
    Ignored,
    Group { id: GroupId, name: String },
}

/// A group of the directory.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ScimGroup {
    pub id: LocalId,
    pub name: String,
    pub people: u32,
    pub target: ScimTarget,
}

/// What to map a directory group to.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ScimMapping {
    Nothing,
    Ignore,
    Existing(GroupId),
    New(String),
}

/// Something the directory did.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ScimEvent {
    pub when: Ago,
    pub kind: ScimEventKind,
    pub subject: String,
    pub devices: u32,
}

/// Somebody who shares an address or name with an account that exists.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ScimPerson {
    pub id: LocalId,
    pub user_name: String,
    pub name: Option<String>,
    /// The account that may be theirs.
    pub candidate: Option<(UserId, String)>,
}
