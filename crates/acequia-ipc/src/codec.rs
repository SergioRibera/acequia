//! Wire format: a varint protocol version, then the postcard body.
//!
//! The version is read before the body, so a peer speaking another version
//! gets [`CodecError::UnsupportedVersion`] instead of a garbled decode. Bodies
//! must be consumed exactly: trailing bytes are an error.
//!
//! Protocol 1 is frozen (docs/compatibility.md): enums only grow by
//! appending variants. A message whose top-level variant (or, for a
//! [`Response`] and an [`AppMessage`], the variant inside it) is newer than
//! this build decodes to [`CodecError::Unsupported`], so an older peer
//! answers or skips it instead of treating it as garbage.

use acequia_core::control::admin::AdminCall;
use acequia_core::shape;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::tunnel::AppMessage;
use crate::types::{IpcError, Reply, Request, Response};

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
    /// The message is a variant a newer peer appended (index `index`);
    /// this build does not know it.
    #[error("message variant {index} is newer than this version")]
    Unsupported {
        /// Index of the unknown variant.
        index: u32,
    },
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
    let (value, rest) = postcard::take_from_bytes::<T>(body).map_err(|_| {
        shape::unknown_variant::<T>(body).map_or(CodecError::Malformed, |index| {
            CodecError::Unsupported { index }
        })
    })?;
    if !rest.is_empty() {
        return Err(CodecError::Malformed);
    }
    Ok(value)
}

/// [`decode`] for a [`Response`]: a reply or an error of a variant this
/// build does not know is [`CodecError::Unsupported`].
///
/// # Errors
///
/// As [`decode`].
pub fn decode_response(bytes: &[u8], max: usize) -> Result<Response, CodecError> {
    decode::<Response>(bytes, max).map_err(|error| match error {
        CodecError::Malformed => inner_variant(bytes, |tag, inner| match tag {
            0 => shape::unknown_variant::<Reply>(inner),
            1 => shape::unknown_variant::<IpcError>(inner),
            _ => None,
        })
        .map_or(CodecError::Malformed, |index| CodecError::Unsupported {
            index,
        }),
        other => other,
    })
}

/// [`decode`] for an [`AppMessage`]: a request of a variant this build does
/// not know is [`CodecError::Unsupported`].
///
/// # Errors
///
/// As [`decode`].
pub fn decode_app_message(bytes: &[u8], max: usize) -> Result<AppMessage, CodecError> {
    decode::<AppMessage>(bytes, max).map_err(|error| match error {
        CodecError::Malformed => inner_variant(bytes, |tag, inner| {
            (tag == 0).then(|| newer_request(inner)).flatten()
        })
        .map_or(CodecError::Malformed, |index| CodecError::Unsupported {
            index,
        }),
        other => other,
    })
}

/// [`decode`] for a [`Request`]: a request, or an admin call
/// ([`Request::Admin`]), of a variant this build does not know is
/// [`CodecError::Unsupported`].
///
/// # Errors
///
/// As [`decode`].
pub fn decode_request(bytes: &[u8], max: usize) -> Result<Request, CodecError> {
    decode::<Request>(bytes, max).map_err(|error| match error {
        CodecError::Malformed => postcard::take_from_bytes::<u32>(bytes)
            .ok()
            .and_then(|(_, body)| newer_request(body))
            .map_or(CodecError::Malformed, |index| CodecError::Unsupported {
                index,
            }),
        other => other,
    })
}

/// The unknown variant index `body` (a [`Request`]) names: of the request,
/// or of the admin call it carries.
fn newer_request(body: &[u8]) -> Option<u32> {
    if let Some(index) = shape::unknown_variant::<Request>(body) {
        return Some(index);
    }
    let (tag, call) = postcard::take_from_bytes::<u32>(body).ok()?;
    let admin = shape::enum_variants::<Request>()?
        .iter()
        .position(|name| *name == "Admin")?;
    if usize::try_from(tag).ok()? != admin {
        return None;
    }
    shape::unknown_variant::<AdminCall>(call)
}

/// Reads the version and the outer variant tag of `bytes` and asks `inner`
/// about what follows the tag.
fn inner_variant(bytes: &[u8], inner: impl FnOnce(u32, &[u8]) -> Option<u32>) -> Option<u32> {
    let (_, body) = postcard::take_from_bytes::<u32>(bytes).ok()?;
    let (tag, rest) = postcard::take_from_bytes::<u32>(body).ok()?;
    inner(tag, rest)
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
    }

    /// A request, reply, error or app message a newer peer appended is
    /// recognised as such, not as garbage.
    #[test]
    fn newer_variants_are_unsupported() {
        let count = |variants: Option<&[&str]>| u8::try_from(variants.unwrap().len()).unwrap();
        let request = count(shape::enum_variants::<Request>());
        assert_eq!(
            decode::<Request>(&[1, request, 0], MAX_REQUEST_BYTES),
            Err(CodecError::Unsupported {
                index: u32::from(request)
            })
        );
        // A known variant with a bad body stays malformed.
        assert_eq!(
            decode::<Request>(&[1, 0, 0], MAX_REQUEST_BYTES),
            Err(CodecError::Malformed)
        );
        let reply = count(shape::enum_variants::<Reply>());
        assert_eq!(
            decode_response(&[1, 0, reply], MAX_REQUEST_BYTES),
            Err(CodecError::Unsupported {
                index: u32::from(reply)
            })
        );
        let error = count(shape::enum_variants::<IpcError>());
        assert_eq!(
            decode_response(&[1, 1, error], MAX_REQUEST_BYTES),
            Err(CodecError::Unsupported {
                index: u32::from(error)
            })
        );
        assert_eq!(
            decode_app_message(&[1, 0, request], MAX_REQUEST_BYTES),
            Err(CodecError::Unsupported {
                index: u32::from(request)
            })
        );
        assert_eq!(
            decode_app_message(&[1, 2], MAX_REQUEST_BYTES),
            Err(CodecError::Unsupported { index: 2 })
        );
        // An admin call a newer app appended, alone and from the phone app.
        let calls = count(shape::enum_variants::<AdminCall>());
        let mut admin = encode(&Request::Admin(Box::new(AdminCall::WhoAmI))).unwrap();
        *admin.last_mut().unwrap() = calls;
        assert_eq!(
            decode_request(&admin, MAX_REQUEST_BYTES),
            Err(CodecError::Unsupported {
                index: u32::from(calls)
            })
        );
        let mut app = vec![1, 0];
        app.extend_from_slice(&admin[1..]);
        assert_eq!(
            decode_app_message(&app, MAX_REQUEST_BYTES),
            Err(CodecError::Unsupported {
                index: u32::from(calls)
            })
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
