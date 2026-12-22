//! What the wire layout of a serde type looks like from outside: the
//! variants of an enum, and whether postcard bytes name a variant this
//! build does not know.
//!
//! Wire enums only grow by appending variants (docs/compatibility.md), and
//! postcard writes an enum as its variant index (a varint) followed by the
//! variant's fields. A message from a newer peer whose top-level variant
//! this build does not know therefore starts with an index at or past the
//! number of variants it knows; [`unknown_variant`] recognises that, so a
//! receiver can answer or skip it with a typed outcome instead of treating
//! the bytes as garbage.

use std::fmt;

use serde::Deserialize;
use serde::de::{self, Visitor};

/// The variant names of the enum `T` deserializes as, in index order;
/// `None` when `T` is not an enum. `Box<T>` and other transparent
/// wrappers answer for the enum they hold.
#[must_use]
pub fn enum_variants<'de, T: Deserialize<'de>>() -> Option<&'static [&'static str]> {
    match T::deserialize(Probe) {
        Err(Probed::Enum(variants)) => Some(variants),
        Ok(_) | Err(Probed::Other) => None,
    }
}

/// The variant index `body` starts with when it is one this build does not
/// know for the enum `T` (at or past its last variant). `None` when the
/// index is known, `T` is not an enum or `body` holds no index.
#[must_use]
pub fn unknown_variant<'de, T: Deserialize<'de>>(body: &[u8]) -> Option<u32> {
    let known = enum_variants::<T>()?.len();
    let (index, _) = postcard::take_from_bytes::<u32>(body).ok()?;
    let at_or_past = usize::try_from(index).map_or(true, |index| index >= known);
    at_or_past.then_some(index)
}

/// A deserializer that answers nothing and reports the variants of the
/// first enum it is asked for.
struct Probe;

#[derive(Debug)]
enum Probed {
    Enum(&'static [&'static str]),
    Other,
}

impl fmt::Display for Probed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("shape probe")
    }
}

impl std::error::Error for Probed {}

impl de::Error for Probed {
    fn custom<T: fmt::Display>(_msg: T) -> Self {
        Self::Other
    }
}

impl<'de> de::Deserializer<'de> for Probe {
    type Error = Probed;

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Probed> {
        Err(Probed::Other)
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _name: &'static str,
        variants: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Probed> {
        Err(Probed::Enum(variants))
    }

    fn is_human_readable(&self) -> bool {
        false
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct identifier ignored_any
    }
}

#[cfg(test)]
mod tests {
    use serde::{Deserialize, Serialize};

    use super::*;

    #[derive(Serialize, Deserialize)]
    enum Old {
        A,
        B(u8),
    }

    #[derive(Serialize, Deserialize)]
    enum New {
        A,
        B(u8),
        C { x: u8 },
    }

    #[test]
    fn enums_report_their_variants() {
        assert_eq!(enum_variants::<Old>(), Some(&["A", "B"][..]));
        assert_eq!(enum_variants::<Box<Old>>(), Some(&["A", "B"][..]));
        assert_eq!(enum_variants::<Result<Old, u8>>(), Some(&["Ok", "Err"][..]));
        assert_eq!(enum_variants::<u32>(), None);
    }

    #[test]
    fn appended_variants_are_recognised() {
        let newer = postcard::to_stdvec(&New::C { x: 3 }).unwrap();
        assert!(postcard::from_bytes::<Old>(&newer).is_err());
        assert_eq!(unknown_variant::<Old>(&newer), Some(2));
        let known = postcard::to_stdvec(&New::B(1)).unwrap();
        assert_eq!(unknown_variant::<Old>(&known), None);
        assert_eq!(unknown_variant::<Old>(&[]), None);
        assert_eq!(unknown_variant::<u8>(&newer), None);
    }
}
