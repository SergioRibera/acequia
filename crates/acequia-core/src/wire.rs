//! Organization-relative encoding of identifiers.
//!
//! Almost every id a node receives belongs to its own organization, and an
//! [`OrgId`] is 32 bytes. Inside a [`scoped`] encoding or decoding, an
//! [`OrgId`] equal to the scope's home organization travels as a one-byte
//! tag instead (so a [`crate::DeviceId`] takes 18 bytes instead of 50);
//! ids of other organizations keep their full form. Outside a scope every
//! [`OrgId`] travels in full, and a home tag cannot be decoded.
//!
//! Both ends agree on the home organization from the session: the
//! coordinator serves one organization, and the node learns it from the
//! hello. The scope lives in a thread-local set only for the duration of one
//! synchronous encode or decode call, so it never leaks across calls.

// The `HOME` initializer is `const`; clippy still reports it on targets
// with emulated thread locals (Android), where the macro expands otherwise.
#![cfg_attr(
    target_os = "android",
    allow(
        clippy::missing_const_for_thread_local,
        reason = "false positive on emulated thread locals"
    )
)]

use std::cell::Cell;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::{OrgId, bytes};

thread_local! {
    static HOME: Cell<Option<OrgId>> = const { Cell::new(None) };
}

/// Runs `f` with `home` as the organization whose ids travel relative.
/// Restores the previous scope afterwards, also when `f` panics.
pub(crate) fn scoped<T>(home: Option<OrgId>, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<OrgId>);
    impl Drop for Restore {
        fn drop(&mut self) {
            HOME.with(|cell| cell.set(self.0));
        }
    }
    let _restore = Restore(HOME.with(|cell| cell.replace(home)));
    f()
}

fn home() -> Option<OrgId> {
    HOME.with(Cell::get)
}

/// Wire form of an [`OrgId`].
#[derive(Serialize, Deserialize)]
enum WireOrg {
    /// The scope's home organization.
    Home,
    /// Any organization, in full.
    Other(#[serde(with = "bytes")] [u8; 32]),
}

impl Serialize for OrgId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if home() == Some(*self) {
            WireOrg::Home.serialize(serializer)
        } else {
            WireOrg::Other(*self.as_bytes()).serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for OrgId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        match WireOrg::deserialize(deserializer)? {
            WireOrg::Other(bytes) => Ok(Self::from(bytes)),
            WireOrg::Home => home().ok_or_else(|| {
                D::Error::custom("organization-relative id outside an organization scope")
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{DeviceId, LocalId};

    fn encode(home: Option<OrgId>, id: DeviceId) -> Vec<u8> {
        scoped(home, || postcard::to_stdvec(&id).unwrap())
    }

    fn decode(home: Option<OrgId>, bytes: &[u8]) -> Result<DeviceId, postcard::Error> {
        scoped(home, || postcard::from_bytes(bytes))
    }

    #[test]
    fn home_ids_drop_their_organization() {
        let home = OrgId::from([1; 32]);
        let id = DeviceId::new(home, LocalId::from([2; 16]));
        let relative = encode(Some(home), id);
        assert_eq!(relative.len(), 18);
        assert_eq!(decode(Some(home), &relative).unwrap(), id);
        // Without the scope the tag means nothing.
        assert!(decode(None, &relative).is_err());

        let full = encode(None, id);
        assert_eq!(full.len(), 51);
        assert_eq!(decode(None, &full).unwrap(), id);
        assert_eq!(decode(Some(home), &full).unwrap(), id);
    }

    #[test]
    fn foreign_ids_stay_whole_and_decode_in_any_scope() {
        let home = OrgId::from([1; 32]);
        let id = DeviceId::new(OrgId::from([9; 32]), LocalId::from([2; 16]));
        let bytes = encode(Some(home), id);
        assert_eq!(bytes, encode(None, id));
        assert_eq!(decode(Some(OrgId::from([5; 32])), &bytes).unwrap(), id);
    }

    #[test]
    fn the_scope_is_restored_after_a_panic() {
        let home = OrgId::from([1; 32]);
        let caught = std::panic::catch_unwind(|| scoped(Some(home), || panic!("boom")));
        assert!(caught.is_err());
        assert_eq!(super::home(), None);
    }
}
