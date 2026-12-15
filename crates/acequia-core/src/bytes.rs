//! Serde helpers for fixed-size byte arrays.
//!
//! serde only implements arrays up to 32 elements and encodes them as tuples;
//! these helpers encode any `[u8; N]` as a byte string so compact codecs keep
//! it as raw bytes.

use std::fmt;

use serde::de::{Error, SeqAccess, Visitor};
use serde::{Deserializer, Serializer};

pub(crate) fn serialize<S: Serializer, const N: usize>(
    bytes: &[u8; N],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_bytes(bytes)
}

pub(crate) fn deserialize<'de, D: Deserializer<'de>, const N: usize>(
    deserializer: D,
) -> Result<[u8; N], D::Error> {
    deserializer.deserialize_bytes(ArrayVisitor::<N>)
}

struct ArrayVisitor<const N: usize>;

impl<'de, const N: usize> Visitor<'de> for ArrayVisitor<N> {
    type Value = [u8; N];

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{N} bytes")
    }

    fn visit_bytes<E: Error>(self, v: &[u8]) -> Result<Self::Value, E> {
        v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut out = [0u8; N];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = seq
                .next_element()?
                .ok_or_else(|| A::Error::invalid_length(i, &self))?;
        }
        if seq.next_element::<u8>()?.is_some() {
            return Err(A::Error::invalid_length(N + 1, &self));
        }
        Ok(out)
    }
}

/// Writes `bytes` as lowercase hex.
pub(crate) fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    bytes.iter().try_for_each(|b| write!(f, "{b:02x}"))
}

/// Parses exactly `N` bytes of hex (either case).
pub(crate) fn parse_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    let digits = text.as_bytes();
    if digits.len() != N * 2 {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, _) = digits.as_chunks::<2>();
    for (byte, &[high, low]) in out.iter_mut().zip(pairs) {
        *byte = (hex_value(high)? << 4) | hex_value(low)?;
    }
    Some(out)
}

fn hex_value(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

/// RFC 4648 base32 alphabet, lowercase.
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Encodes `bytes` as unpadded lowercase RFC 4648 base32.
pub(crate) fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let mut buffer = 0u16;
    let mut bits = 0u8;
    for &byte in bytes {
        buffer = (buffer << 8) | u16::from(byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(base32_digit(buffer >> bits));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(base32_digit(buffer << (5 - bits)));
    }
    out
}

fn base32_digit(value: u16) -> char {
    char::from(BASE32[usize::from(value & 0x1f)])
}

/// Decodes unpadded RFC 4648 base32 (either case). Rejects non-zero
/// trailing bits so every byte string has exactly one encoding.
pub(crate) fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let mut buffer = 0u16;
    let mut bits = 0u8;
    for digit in text.bytes() {
        let value = BASE32
            .iter()
            .position(|&d| d == digit.to_ascii_lowercase())?;
        buffer = (buffer << 5) | u16::try_from(value).ok()?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(buffer >> bits).ok()?);
            buffer &= (1 << bits) - 1;
        }
    }
    (bits < 5 && buffer == 0).then_some(out)
}

/// RFC 4648 section 5 alphabet (URL and file name safe).
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Encodes `bytes` as unpadded base64url.
pub(crate) fn base64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for &byte in bytes {
        buffer = (buffer << 8) | u32::from(byte);
        bits += 8;
        while bits >= 6 {
            bits -= 6;
            out.push(base64url_digit(buffer >> bits));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(base64url_digit(buffer << (6 - bits)));
    }
    out
}

fn base64url_digit(value: u32) -> char {
    char::from(BASE64URL[(value & 0x3f) as usize])
}

/// Decodes unpadded base64url. Rejects padding, other alphabets and
/// non-zero trailing bits, so every byte string has exactly one encoding.
pub(crate) fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for digit in text.bytes() {
        let value = BASE64URL.iter().position(|&d| d == digit)?;
        buffer = (buffer << 6) | u32::try_from(value).ok()?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(buffer >> bits).ok()?);
            buffer &= (1 << bits) - 1;
        }
    }
    // A lone digit holds 6 bits, never a whole byte.
    (bits < 6 && buffer == 0).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_round_trips_every_length() {
        let data: Vec<u8> = (0u8..=40).map(|n| n.wrapping_mul(37)).collect();
        for len in 0..data.len() {
            let encoded = base32_encode(&data[..len]);
            assert_eq!(base32_decode(&encoded).unwrap(), &data[..len], "{len}");
            assert_eq!(
                base32_decode(&encoded.to_ascii_uppercase()).unwrap(),
                &data[..len]
            );
        }
    }

    #[test]
    fn base32_matches_rfc_4648_vectors() {
        assert_eq!(base32_encode(b"foobar"), "mzxw6ytboi");
        assert_eq!(base32_encode(b"f"), "my");
    }

    #[test]
    fn base32_rejects_bad_input() {
        assert!(base32_decode("m1").is_none());
        // `mz` leaves non-zero trailing bits.
        assert!(base32_decode("mz").is_none());
    }

    #[test]
    fn base64url_round_trips_every_length() {
        let data: Vec<u8> = (0u8..=40).map(|n| n.wrapping_mul(53)).collect();
        for len in 0..data.len() {
            let encoded = base64url_encode(&data[..len]);
            assert_eq!(base64url_decode(&encoded).unwrap(), &data[..len], "{len}");
        }
    }

    #[test]
    fn base64url_matches_rfc_4648_vectors() {
        assert_eq!(base64url_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64url_encode(b"fo"), "Zm8");
        assert_eq!(base64url_encode(&[0xfb, 0xff]), "-_8");
    }

    #[test]
    fn base64url_rejects_bad_input() {
        assert!(base64url_decode("Zm8=").is_none());
        assert!(base64url_decode("Zm+v").is_none());
        // `Zm9` leaves non-zero trailing bits.
        assert!(base64url_decode("Zm9").is_none());
        // One digit cannot hold a byte.
        assert!(base64url_decode("Z").is_none());
    }

    #[test]
    fn hex_parses_exact_length() {
        assert_eq!(parse_hex::<2>("0aFf"), Some([0x0a, 0xff]));
        assert_eq!(parse_hex::<2>("0aF"), None);
        assert_eq!(parse_hex::<1>("zz"), None);
    }
}
