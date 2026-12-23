//! People without access, as administrators see them.

use serde::{Deserialize, Serialize};

use crate::UserId;

/// A suspended person ([`super::AdminCall::SuspendedUsers`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuspendedUser {
    /// The person.
    pub user: UserId,
    /// Their name.
    pub name: String,
    /// Since when, Unix seconds.
    pub since: i64,
    /// The organization's directory (SCIM) suspended them: it is lifted
    /// there.
    pub by_directory: bool,
}
