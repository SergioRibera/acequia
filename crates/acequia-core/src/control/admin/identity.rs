//! The identity providers of an organization, as administrators see them.

use serde::{Deserialize, Serialize};

use crate::control::{ProviderId, ProviderName};

/// An identity provider ([`super::AdminCall::IdentityProviders`]). It is
/// configured on the coordinator; nothing secret of it is here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdentityProviderView {
    /// What the coordinator's configuration names it by.
    pub id: ProviderId,
    /// What the sign-in button says.
    pub name: ProviderName,
    /// What accounts name it by: the issuer, or the namespace of an OAuth
    /// 2.0 server.
    pub issuer: String,
    /// When not empty, only accounts with an address in these domains are
    /// admitted.
    pub domains: Vec<String>,
    /// People who sign in with it.
    pub users: u32,
}
