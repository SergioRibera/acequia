//! The organization's directory (SCIM 2.0) as administrators see it.

use std::fmt;

use serde::{Deserialize, Serialize};
use zeroize::Zeroize as _;

use crate::{GroupId, LocalId, UserId};

/// Whose directory it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScimProvider {
    /// Okta.
    Okta,
    /// Microsoft Entra ID.
    Entra,
    /// Authentik.
    Authentik,
    /// Any other SCIM 2.0 client.
    Generic,
}

/// What happens to somebody the directory turns off or deletes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScimLeaver {
    /// They are suspended: everything returns with them.
    Suspend,
    /// They are suspended, and their devices and invitations revoked.
    Revoke,
}

/// How the connection does.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScimState {
    /// No good call yet.
    Waiting,
    /// The last calls were good.
    Connected,
    /// Its calls carry a token that is no longer good, or stopped.
    Failing,
    /// Disconnected: the records stay and manage nobody.
    Disconnected,
}

/// The directory's connection and what it holds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimConnection {
    /// Whose it is.
    pub provider: ScimProvider,
    /// How it does.
    pub state: ScimState,
    /// What happens to people it turns off.
    pub on_leave: ScimLeaver,
    /// When it was connected (Unix seconds).
    pub created_at: i64,
    /// The last good call (Unix seconds).
    pub last_success_at: Option<i64>,
    /// People it told about.
    pub people: u32,
    /// Of them, waiting for an owner to say whose account they are.
    pub unlinked: u32,
    /// Groups it told about.
    pub groups: u32,
}

/// The answer to [`super::AdminCall::Scim`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimView {
    /// The coordinator's configuration serves SCIM.
    pub served: bool,
    /// The URL to give the provider; `None` when the coordinator does not
    /// know its public one.
    pub url: Option<String>,
    /// The connection, also after disconnecting.
    pub connection: Option<ScimConnection>,
}

/// The directory's token. `Debug` hides it and the text is wiped on drop.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimSecret(String);

impl ScimSecret {
    /// The text the provider is given.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl From<String> for ScimSecret {
    fn from(text: String) -> Self {
        Self(text)
    }
}

impl Drop for ScimSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for ScimSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ScimSecret(..)")
    }
}

/// What to give the provider, shown once.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimCredentials {
    /// The URL; `None` as in [`ScimView::url`].
    pub url: Option<String>,
    /// The token.
    pub token: ScimSecret,
}

/// What a directory group is mapped to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScimTarget {
    /// Nothing yet.
    Unassigned,
    /// Nothing, by choice.
    Ignored,
    /// The group whose people are this one's.
    Group(GroupId),
}

/// A group of the directory.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimGroupView {
    /// The id the provider knows it by.
    pub id: LocalId,
    /// Its name.
    pub name: String,
    /// People in it.
    pub people: u32,
    /// What it is mapped to.
    pub target: ScimTarget,
}

/// What to map a directory group to.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScimMapping {
    /// Nothing: the group it was mapped to keeps its people.
    Nothing,
    /// Nothing, by choice.
    Ignore,
    /// A group that exists: its people become the directory's.
    Existing(GroupId),
    /// A new group with this name.
    New(String),
}

/// What the directory did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScimEventKind {
    /// An account was created.
    UserCreated,
    /// A person's details changed.
    UserUpdated,
    /// A person was suspended.
    UserSuspended,
    /// A person's suspension was lifted.
    UserReactivated,
    /// A person was suspended and lost devices and invitations.
    UserRevoked,
    /// A person was linked to an account that existed.
    UserLinked,
    /// A person waits for somebody to say whose account they are.
    UserUnlinked,
    /// A mapped group's people changed.
    GroupMembers,
    /// A group arrived that nothing is mapped to.
    GroupUnassigned,
    /// A change was refused.
    Rejected,
}

/// Something the directory did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimEvent {
    /// When (Unix seconds).
    pub at: i64,
    /// What.
    pub kind: ScimEventKind,
    /// The person's sign-in name or the group's name.
    pub subject: String,
    /// More about it (English).
    pub detail: String,
    /// Devices that lost or got back their access.
    pub devices: u32,
}

/// Somebody the directory told about who shares an address or name with an
/// account that exists.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScimPerson {
    /// The id the provider knows them by.
    pub id: LocalId,
    /// Their sign-in name.
    pub user_name: String,
    /// Their name as shown.
    pub display_name: Option<String>,
    /// The account that may be theirs.
    pub candidate: Option<UserId>,
}
