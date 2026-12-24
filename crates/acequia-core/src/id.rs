//! Identifiers. Every entity id is `(OrgId, LocalId)`: nothing is addressed by
//! a bare local id outside its own organization, so federated entities need no
//! separate id space.

use std::fmt;
use std::hash::Hash;
use std::marker::PhantomData;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::{OrgId, bytes};

/// Random 128-bit identifier, unique within one organization.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LocalId(#[serde(with = "bytes")] [u8; 16]);

impl LocalId {
    /// Generates a fresh id from the operating system's random source.
    ///
    /// # Errors
    ///
    /// Fails when the operating system cannot provide randomness.
    pub fn random() -> Result<Self, getrandom::Error> {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)?;
        Ok(Self(bytes))
    }

    /// Raw id bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl From<[u8; 16]> for LocalId {
    fn from(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for LocalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        bytes::write_hex(f, &self.0)
    }
}

impl FromStr for LocalId {
    type Err = ParseIdError;

    /// Parses the 32 hex digits [`LocalId`]'s `Display` writes.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        bytes::parse_hex(text)
            .map(Self)
            .ok_or_else(|| ParseIdError::new(text))
    }
}

impl fmt::Debug for LocalId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

mod sealed {
    pub trait Sealed {}
}

/// Kind of entity an [`Id`] names. Sealed: the set of entities is closed.
pub trait IdKind: sealed::Sealed + Copy + Ord + Hash + fmt::Debug {
    /// Short name used in `Debug` output.
    const NAME: &'static str;
}

macro_rules! id_kinds {
    ($($(#[$doc:meta])* $kind:ident => $alias:ident;)*) => {$(
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
        pub enum $kind {}

        impl sealed::Sealed for $kind {}

        impl IdKind for $kind {
            const NAME: &'static str = stringify!($alias);
        }

        #[doc = concat!("Identifier of a [`", stringify!($kind), "`].")]
        pub type $alias = Id<$kind>;
    )*};
}

id_kinds! {
    /// A person, or the placeholder user an invite code registers devices under.
    User => UserId;
    /// A device: one node of the mesh.
    Device => DeviceId;
    /// A group of users and devices; a policy subject, not an address range.
    Group => GroupId;
    /// An invite code.
    Invite => InviteId;
    /// An access rule: one or more Cedar policies sharing `@rule`.
    Rule => RuleId;
    /// A change request waiting for approval.
    ChangeRequest => ChangeRequestId;
    /// A DNS filtering profile.
    DnsProfile => DnsProfileId;
    /// A share offered to or received from a partner organization.
    Share => ShareId;
    /// An API token of the coordinator's HTTP admin API.
    Token => TokenId;
    /// A webhook of the organization.
    Webhook => WebhookId;
    /// An analytics alert of the organization.
    Alert => AlertId;
    /// Something a member asked administrators for.
    Ask => AskId;
    /// A DNS block list of the organization.
    DnsList => DnsListId;
    /// A DNS rule of the organization.
    DnsRule => DnsRuleId;
}

/// Organization-scoped identifier of an entity of kind `K`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(bound = "")]
pub struct Id<K: IdKind> {
    org: OrgId,
    local: LocalId,
    #[serde(skip)]
    kind: PhantomData<K>,
}

impl<K: IdKind> Id<K> {
    /// Id `local` within organization `org`.
    #[must_use]
    pub const fn new(org: OrgId, local: LocalId) -> Self {
        Self {
            org,
            local,
            kind: PhantomData,
        }
    }

    /// Fresh random id within organization `org`.
    ///
    /// # Errors
    ///
    /// Fails when the operating system cannot provide randomness.
    pub fn random(org: OrgId) -> Result<Self, getrandom::Error> {
        LocalId::random().map(|local| Self::new(org, local))
    }

    /// Organization the entity belongs to.
    #[must_use]
    pub const fn org(&self) -> OrgId {
        self.org
    }

    /// Id within the organization.
    #[must_use]
    pub const fn local(&self) -> LocalId {
        self.local
    }
}

impl<K: IdKind> fmt::Display for Id<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.org, self.local)
    }
}

impl<K: IdKind> FromStr for Id<K> {
    type Err = ParseIdError;

    /// Parses `<org hex>/<local hex>`, the form `Display` writes.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let (org, local) = text
            .split_once('/')
            .ok_or_else(|| ParseIdError::new(text))?;
        let org = org.parse().map_err(|_| ParseIdError::new(text))?;
        let local = local.parse().map_err(|_| ParseIdError::new(text))?;
        Ok(Self::new(org, local))
    }
}

/// Text that is not an identifier in the form its `Display` writes.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{text}` is not a valid identifier")]
pub struct ParseIdError {
    /// The rejected text.
    pub text: String,
}

impl ParseIdError {
    pub(crate) fn new(text: &str) -> Self {
        Self {
            text: text.to_owned(),
        }
    }
}

impl<K: IdKind> fmt::Debug for Id<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}({self})", K::NAME)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_of_different_orgs_differ() {
        let local = LocalId::from([1; 16]);
        let a = DeviceId::new(OrgId::from([1; 32]), local);
        let b = DeviceId::new(OrgId::from([2; 32]), local);
        assert_ne!(a, b);
        assert_eq!(a.local(), b.local());
    }

    #[test]
    fn ids_parse_from_their_display() {
        let id = GroupId::new(OrgId::from([0xab; 32]), LocalId::from([0x0c; 16]));
        assert_eq!(id.to_string().parse::<GroupId>().unwrap(), id);
        assert!("nope".parse::<GroupId>().is_err());
        assert!(format!("{}/zz", id.org()).parse::<GroupId>().is_err());
    }

    #[test]
    fn random_ids_differ() {
        let org = OrgId::from([0; 32]);
        assert_ne!(UserId::random(org).unwrap(), UserId::random(org).unwrap());
    }
}
