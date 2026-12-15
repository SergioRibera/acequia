//! Wire format: a varint protocol version, then the postcard body.
//!
//! The version is read before the body, so a peer speaking another version
//! gets [`CodecError::UnsupportedVersion`] instead of a garbled decode. Bodies
//! must be consumed exactly: trailing bytes are an error.

use serde::Serialize;
use serde::de::DeserializeOwned;

/// Version of the messages in this crate.
pub const PROTOCOL_VERSION: u32 = 1;

/// Why a message could not be encoded or decoded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CodecError {
    /// The message is longer than the receiver accepts.
    #[error("message of {len} bytes exceeds the limit of {max}")]
    TooLarge {
        /// Message length.
        len: usize,
        /// The limit.
        max: usize,
    },
    /// The message speaks another protocol version.
    #[error("protocol version {found} is not supported (this end speaks {PROTOCOL_VERSION})")]
    UnsupportedVersion {
        /// Version in the message.
        found: u32,
    },
    /// The body does not decode, a field is invalid or bytes are left over.
    #[error("malformed message")]
    Malformed,
    /// The value could not be serialized (a bug).
    #[error("cannot encode the message")]
    Encode,
}

/// Encodes `value` behind the protocol version.
///
/// # Errors
///
/// [`CodecError::Encode`] when serialization fails.
pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, CodecError> {
    let out = postcard::to_stdvec(&PROTOCOL_VERSION).map_err(|_| CodecError::Encode)?;
    postcard::to_extend(value, out).map_err(|_| CodecError::Encode)
}

/// Decodes a message of at most `max` bytes.
///
/// # Errors
///
/// [`CodecError`] when the message is too long, of another version,
/// malformed or followed by trailing bytes.
pub fn decode<T: DeserializeOwned>(bytes: &[u8], max: usize) -> Result<T, CodecError> {
    if bytes.len() > max {
        return Err(CodecError::TooLarge {
            len: bytes.len(),
            max,
        });
    }
    let (version, body) =
        postcard::take_from_bytes::<u32>(bytes).map_err(|_| CodecError::Malformed)?;
    if version != PROTOCOL_VERSION {
        return Err(CodecError::UnsupportedVersion { found: version });
    }
    let (value, rest) = postcard::take_from_bytes::<T>(body).map_err(|_| CodecError::Malformed)?;
    if !rest.is_empty() {
        return Err(CodecError::Malformed);
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{MAX_REQUEST_BYTES, Request};

    #[test]
    fn round_trips_behind_the_version() {
        let request = Request::Peers {
            offset: 3,
            limit: 10,
        };
        let bytes = encode(&request).unwrap();
        assert_eq!(bytes[0], 1, "version 1 is one varint byte");
        assert_eq!(
            decode::<Request>(&bytes, MAX_REQUEST_BYTES).unwrap(),
            request
        );
    }

    #[test]
    fn rejects_other_versions_before_the_body() {
        let mut bytes = encode(&Request::Status).unwrap();
        bytes[0] = 2;
        assert_eq!(
            decode::<Request>(&bytes, MAX_REQUEST_BYTES),
            Err(CodecError::UnsupportedVersion { found: 2 })
        );
        // A huge varint version is still read as a version, not a body.
        let bytes = [0xff, 0xff, 0xff, 0xff, 0x0f, 0];
        assert_eq!(
            decode::<Request>(&bytes, MAX_REQUEST_BYTES),
            Err(CodecError::UnsupportedVersion { found: u32::MAX })
        );
    }

    #[test]
    fn rejects_oversized_truncated_and_trailing_input() {
        let big = vec![1u8; MAX_REQUEST_BYTES + 1];
        assert!(matches!(
            decode::<Request>(&big, MAX_REQUEST_BYTES),
            Err(CodecError::TooLarge { .. })
        ));
        assert_eq!(
            decode::<Request>(&[], MAX_REQUEST_BYTES),
            Err(CodecError::Malformed)
        );
        assert_eq!(
            decode::<Request>(&[1], MAX_REQUEST_BYTES),
            Err(CodecError::Malformed)
        );
        let mut bytes = encode(&Request::Status).unwrap();
        bytes.push(0);
        assert_eq!(
            decode::<Request>(&bytes, MAX_REQUEST_BYTES),
            Err(CodecError::Malformed)
        );
        // An unknown variant index.
        assert_eq!(
            decode::<Request>(&[1, 0x7f], MAX_REQUEST_BYTES),
            Err(CodecError::Malformed)
        );
    }

    #[test]
    fn length_prefixes_cannot_claim_more_than_the_input() {
        // An operator name whose length prefix claims a gigabyte.
        let mut bytes = encode(&Request::SetOperator { user: None }).unwrap();
        // Replace `None` (0) by `Some` (1) and a length of 2^30.
        bytes.pop();
        bytes.extend_from_slice(&[1, 0x80, 0x80, 0x80, 0x80, 0x04]);
        assert_eq!(
            decode::<Request>(&bytes, MAX_REQUEST_BYTES),
            Err(CodecError::Malformed)
        );
    }
}
