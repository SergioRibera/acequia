//! Frame encoding: a varint protocol version followed by the postcard body.
//!
//! Bodies are encoded relative to a home organization when the caller
//! knows one (the coordinator's organization, which a node learns from the
//! hello): ids of that organization travel without their 32-byte
//! [`OrgId`], see `crate::wire`. Both ends of a session pass the same home.

use serde::Serialize;
use serde::de::DeserializeOwned;

use super::{ClientMessage, ProtocolVersion, ReplicaMessage, ServerMessage, VersionRange};
use crate::{OrgId, shape, wire};

mod sealed {
    pub trait Sealed {}
}

/// A message type that travels in an [`Envelope`]: [`ClientMessage`],
/// [`ServerMessage`] or, between coordinator replicas, [`ReplicaMessage`].
/// Sealed.
pub trait Message: sealed::Sealed + Serialize + DeserializeOwned {}

impl sealed::Sealed for ClientMessage {}
impl Message for ClientMessage {}
impl sealed::Sealed for ServerMessage {}
impl Message for ServerMessage {}
impl sealed::Sealed for ReplicaMessage {}
impl Message for ReplicaMessage {}

/// One control frame: a message and the protocol version it is encoded at.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Envelope<M> {
    /// Version of the body's layout.
    pub version: ProtocolVersion,
    /// The message.
    pub message: M,
}

/// Why a frame could not be encoded.
#[derive(Debug, thiserror::Error)]
pub enum EncodeError {
    /// This build does not speak the version.
    #[error("protocol {version} is not supported (this build speaks {supported})")]
    UnsupportedVersion {
        /// Requested version.
        version: ProtocolVersion,
        /// Versions this build speaks.
        supported: VersionRange,
    },
    /// postcard failed to serialize the body.
    #[error("cannot encode control message")]
    Body(#[source] postcard::Error),
}

/// Why bytes are not a valid frame. The session should be closed (after
/// answering [`super::ControlError::UnsupportedVersion`] when that is the
/// cause), except after [`DecodeError::Unsupported`], which the receiver
/// answers or skips (docs/compatibility.md).
#[derive(Debug, thiserror::Error)]
pub enum DecodeError {
    /// The frame does not even hold a version header.
    #[error("control frame has no valid version header")]
    Header(#[source] postcard::Error),
    /// The frame uses a version this build does not speak; the body was not
    /// read.
    #[error("control frame uses protocol {found}, this build speaks {supported}")]
    UnsupportedVersion {
        /// Version in the frame.
        found: ProtocolVersion,
        /// Versions this build speaks.
        supported: VersionRange,
    },
    /// The body is not a valid message for its version.
    #[error("malformed {version} control message")]
    Body {
        /// Version in the frame.
        version: ProtocolVersion,
        /// What postcard rejected.
        #[source]
        source: postcard::Error,
    },
    /// Bytes follow the message.
    #[error("{count} unexpected bytes after the control message")]
    TrailingBytes {
        /// How many.
        count: usize,
    },
    /// The message is a variant a newer peer appended to `version`
    /// (docs/compatibility.md); this build does not know it. The frame is
    /// well formed as far as this build can tell: the session may go on.
    #[error("{version} control message variant {index} is newer than this build")]
    Unsupported {
        /// Version in the frame.
        version: ProtocolVersion,
        /// Index of the unknown variant.
        index: u32,
    },
}

/// Encodes any value the way frame bodies are encoded, with the ids of
/// `home` relative to it: for measuring what parts of a message cost on
/// the wire.
///
/// # Errors
///
/// [`EncodeError::Body`] if serialization fails.
pub fn encode_value<T: Serialize>(value: &T, home: Option<OrgId>) -> Result<Vec<u8>, EncodeError> {
    wire::scoped(home, || postcard::to_stdvec(value)).map_err(EncodeError::Body)
}

/// Decodes one whole value [`encode_value`] wrote with the same `home`
/// (how the coordinator stores changes and impacts).
///
/// # Errors
///
/// When the bytes are not exactly one value.
pub fn decode_value<T: DeserializeOwned>(
    bytes: &[u8],
    home: Option<OrgId>,
) -> Result<T, postcard::Error> {
    wire::scoped(home, || postcard::from_bytes(bytes))
}

impl Envelope<ClientMessage> {
    /// The request id of `frame` when it is an admin call
    /// ([`ClientMessage::Admin`]) of a variant a newer node appended to
    /// [`super::admin::AdminCall`]: the coordinator answers that call
    /// refused instead of treating the frame as garbage.
    #[must_use]
    pub fn newer_admin_call(frame: &[u8]) -> Option<super::RequestId> {
        let (_, body) = postcard::take_from_bytes::<u16>(frame).ok()?;
        let (tag, rest) = postcard::take_from_bytes::<u32>(body).ok()?;
        let admin = shape::enum_variants::<ClientMessage>()?
            .iter()
            .position(|name| *name == "Admin")?;
        if usize::try_from(tag).ok()? != admin {
            return None;
        }
        let (id, call) = postcard::take_from_bytes::<u32>(rest).ok()?;
        shape::unknown_variant::<super::admin::AdminCall>(call)?;
        Some(super::RequestId(id))
    }
}

impl<M: Message> Envelope<M> {
    /// `message` at the session's negotiated `version`.
    #[must_use]
    pub const fn new(version: ProtocolVersion, message: M) -> Self {
        Self { version, message }
    }

    /// Encodes the frame, with the ids of `home` relative to it.
    ///
    /// # Errors
    ///
    /// [`EncodeError::UnsupportedVersion`] when this build does not speak
    /// `version`, [`EncodeError::Body`] if serialization fails.
    pub fn encode(&self, home: Option<OrgId>) -> Result<Vec<u8>, EncodeError> {
        let supported = ProtocolVersion::SUPPORTED;
        if !supported.contains(self.version) {
            return Err(EncodeError::UnsupportedVersion {
                version: self.version,
                supported,
            });
        }
        let mut out = postcard::to_stdvec(&self.version.0).map_err(EncodeError::Body)?;
        out.extend(
            wire::scoped(home, || postcard::to_stdvec(&self.message)).map_err(EncodeError::Body)?,
        );
        Ok(out)
    }

    /// Decodes one whole frame encoded with the same `home`.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] when the header is missing, the version is not
    /// supported (checked before the body is read), the body is malformed
    /// (including ids relative to a home when `home` is `None`) or bytes
    /// trail it.
    pub fn decode(bytes: &[u8], home: Option<OrgId>) -> Result<Self, DecodeError> {
        let (version, body) =
            postcard::take_from_bytes::<u16>(bytes).map_err(DecodeError::Header)?;
        let version = ProtocolVersion(version);
        let supported = ProtocolVersion::SUPPORTED;
        if !supported.contains(version) {
            return Err(DecodeError::UnsupportedVersion {
                found: version,
                supported,
            });
        }
        let (message, rest) =
            wire::scoped(home, || postcard::take_from_bytes::<M>(body)).map_err(|source| {
                match shape::unknown_variant::<M>(body) {
                    Some(index) => DecodeError::Unsupported { version, index },
                    None => DecodeError::Body { version, source },
                }
            })?;
        if !rest.is_empty() {
            return Err(DecodeError::TrailingBytes { count: rest.len() });
        }
        Ok(Self { version, message })
    }
}
