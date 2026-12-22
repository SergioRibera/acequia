//! The variant name of a serde-serializable enum, as a `&'static str`.
//!
//! Protocol enums (`ClientMessage`, `ServerMessage`, `AdminCall`, the
//! rejection reasons) are closed sets whose names make good metric labels,
//! but a hand-written match per enum would drift with every new variant.
//! serde hands the variant name to the serializer as `&'static str`; this
//! serializer takes it and stops, without serializing any field, so no
//! value of the message (ids, names, addresses) can reach a label.

use serde::Serialize;
use serde::ser::{self, Impossible};

/// The variant `value` is, or `"other"` when it is not an enum.
#[must_use]
pub fn variant_name<T: Serialize + ?Sized>(value: &T) -> &'static str {
    match value.serialize(VariantName) {
        Err(Stop(Some(name))) => name,
        Ok(()) | Err(Stop(None)) => "other",
    }
}

/// Ends serialization, with the variant name when one was reached.
#[derive(Debug)]
struct Stop(Option<&'static str>);

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0.unwrap_or("not an enum"))
    }
}

impl std::error::Error for Stop {}

impl ser::Error for Stop {
    fn custom<T: std::fmt::Display>(_msg: T) -> Self {
        Self(None)
    }
}

struct VariantName;

macro_rules! not_an_enum {
    ($($method:ident($($arg:ty),*)),* $(,)?) => {
        $(fn $method(self, $(_: $arg),*) -> Result<(), Stop> {
            Err(Stop(None))
        })*
    };
}

impl ser::Serializer for VariantName {
    type Ok = ();
    type Error = Stop;
    type SerializeSeq = Impossible<(), Stop>;
    type SerializeTuple = Impossible<(), Stop>;
    type SerializeTupleStruct = Impossible<(), Stop>;
    type SerializeTupleVariant = Impossible<(), Stop>;
    type SerializeMap = Impossible<(), Stop>;
    type SerializeStruct = Impossible<(), Stop>;
    type SerializeStructVariant = Impossible<(), Stop>;

    not_an_enum!(
        serialize_bool(bool),
        serialize_i8(i8),
        serialize_i16(i16),
        serialize_i32(i32),
        serialize_i64(i64),
        serialize_u8(u8),
        serialize_u16(u16),
        serialize_u32(u32),
        serialize_u64(u64),
        serialize_f32(f32),
        serialize_f64(f64),
        serialize_char(char),
        serialize_str(&str),
        serialize_bytes(&[u8]),
        serialize_none(),
        serialize_unit(),
        serialize_unit_struct(&'static str),
    );

    fn serialize_some<T: Serialize + ?Sized>(self, value: &T) -> Result<(), Stop> {
        value.serialize(self)
    }

    fn serialize_unit_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
    ) -> Result<(), Stop> {
        Err(Stop(Some(variant)))
    }

    fn serialize_newtype_struct<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        value: &T,
    ) -> Result<(), Stop> {
        value.serialize(self)
    }

    fn serialize_newtype_variant<T: Serialize + ?Sized>(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        _value: &T,
    ) -> Result<(), Stop> {
        Err(Stop(Some(variant)))
    }

    fn serialize_seq(self, _len: Option<usize>) -> Result<Self::SerializeSeq, Stop> {
        Err(Stop(None))
    }

    fn serialize_tuple(self, _len: usize) -> Result<Self::SerializeTuple, Stop> {
        Err(Stop(None))
    }

    fn serialize_tuple_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleStruct, Stop> {
        Err(Stop(None))
    }

    fn serialize_tuple_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeTupleVariant, Stop> {
        Err(Stop(Some(variant)))
    }

    fn serialize_map(self, _len: Option<usize>) -> Result<Self::SerializeMap, Stop> {
        Err(Stop(None))
    }

    fn serialize_struct(
        self,
        _name: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStruct, Stop> {
        Err(Stop(None))
    }

    fn serialize_struct_variant(
        self,
        _name: &'static str,
        _index: u32,
        variant: &'static str,
        _len: usize,
    ) -> Result<Self::SerializeStructVariant, Stop> {
        Err(Stop(Some(variant)))
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::control::{AuthRejection, ClientMessage, ControlError, Keepalive};

    use super::variant_name;

    #[test]
    fn names_every_variant_shape_without_its_fields() {
        assert_eq!(variant_name(&AuthRejection::Revoked), "Revoked");
        assert_eq!(
            variant_name(&ClientMessage::Keepalive(Keepalive { seq: 7 })),
            "Keepalive"
        );
        assert_eq!(variant_name(&ClientMessage::Leave), "Leave");
        assert_eq!(
            variant_name(&ControlError::DeviceKeyTaken),
            "DeviceKeyTaken"
        );
        assert_eq!(
            variant_name(&Some(AuthRejection::KeyMismatch)),
            "KeyMismatch"
        );
        assert_eq!(variant_name(&42_u32), "other");
    }
}
