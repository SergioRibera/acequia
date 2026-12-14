//! Identifiers. Every entity id is `(OrgId, LocalId)`: nothing is addressed by
//! a bare local id outside its own organization, so federated entities need no
//! separate id space.

use std::fmt;
use std::hash::Hash;
use std::marker::PhantomData;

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
    fn random_ids_differ() {
        let org = OrgId::from([0; 32]);
        assert_ne!(UserId::random(org).unwrap(), UserId::random(org).unwrap());
    }
}
