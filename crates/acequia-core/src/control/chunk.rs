//! Netmap updates too large for one frame travel as a transfer of
//! [`NetmapChunk`]s.
//!
//! The coordinator encodes the update as a [`NetmapPayload`], cuts the bytes
//! into chunks of at most [`CHUNK_SIZE`] and sends them in order on the
//! reliable stream; the node acknowledges each one ([`super::ChunkAck`]) so
//! no more than a few chunks are in flight, reassembles them and applies the
//! update only once every chunk arrived (all or nothing).

use std::fmt;

use serde::{Deserialize, Serialize};

use super::{EncodeError, ServerMessage};
use crate::{Netmap, NetmapDelta, OrgId, wire};

/// Payload bytes per chunk. With the frame header a chunk stays far below
/// what zudp reassembles (1 024 fragments of about one MTU).
pub const CHUNK_SIZE: usize = 128 * 1024;

/// Identifies one transfer within a session; the coordinator never reuses
/// one in a session.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct TransferId(pub u64);

impl fmt::Display for TransferId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "t{}", self.0)
    }
}

/// One part of a chunked netmap update.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetmapChunk {
    /// The transfer it belongs to.
    pub transfer: TransferId,
    /// Position in the transfer, from 0.
    pub index: u32,
    /// Chunks in the transfer.
    pub count: u32,
    /// Bytes of the whole payload, so the node can refuse a transfer larger
    /// than it accepts before buffering any of it.
    pub size: u64,
    /// This chunk's slice of the encoded [`NetmapPayload`].
    pub data: Vec<u8>,
}

impl fmt::Debug for NetmapChunk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetmapChunk")
            .field("transfer", &self.transfer)
            .field("index", &self.index)
            .field("count", &self.count)
            .field("size", &self.size)
            .field("data", &self.data.len())
            .finish()
    }
}

/// What a transfer carries once reassembled.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum NetmapPayload {
    /// A full netmap, as [`ServerMessage::Snapshot`].
    Snapshot(Netmap),
    /// Changes, as [`ServerMessage::Delta`].
    Delta(NetmapDelta),
}

/// Why reassembled bytes are not a payload.
#[derive(Debug, thiserror::Error)]
pub enum PayloadError {
    /// postcard rejected the bytes.
    #[error("malformed netmap payload")]
    Malformed(#[source] postcard::Error),
    /// Bytes follow the payload.
    #[error("{count} unexpected bytes after the netmap payload")]
    TrailingBytes {
        /// How many.
        count: usize,
    },
}

impl NetmapPayload {
    /// The payload's bytes, with the ids of `home` relative to it (as in
    /// [`super::Envelope::encode`]).
    ///
    /// # Errors
    ///
    /// [`EncodeError::Body`] if serialization fails.
    pub fn encode(&self, home: Option<OrgId>) -> Result<Vec<u8>, EncodeError> {
        wire::scoped(home, || postcard::to_stdvec(self)).map_err(EncodeError::Body)
    }

    /// Reads a reassembled payload encoded with the same `home`.
    ///
    /// # Errors
    ///
    /// [`PayloadError`] when the bytes are not exactly one payload.
    pub fn decode(bytes: &[u8], home: Option<OrgId>) -> Result<Self, PayloadError> {
        let (payload, rest) = wire::scoped(home, || postcard::take_from_bytes::<Self>(bytes))
            .map_err(PayloadError::Malformed)?;

        if !rest.is_empty() {
            return Err(PayloadError::TrailingBytes { count: rest.len() });
        }
        Ok(payload)
    }

    /// The single message carrying the payload when it fits one frame.
    #[must_use]
    pub fn into_message(self) -> ServerMessage {
        match self {
            Self::Snapshot(netmap) => ServerMessage::Snapshot(Box::new(netmap)),
            Self::Delta(delta) => ServerMessage::Delta(Box::new(delta)),
        }
    }
}

/// Cuts `payload` into the chunks of `transfer`, each holding at most
/// `chunk_size` bytes (at least one).
///
/// # Panics
///
/// When `chunk_size` is zero or the payload needs more than `u32::MAX`
/// chunks.
#[must_use]
pub fn split(transfer: TransferId, payload: &[u8], chunk_size: usize) -> Vec<NetmapChunk> {
    assert!(chunk_size > 0, "invariant: chunks hold at least one byte");
    let pieces: Vec<&[u8]> = if payload.is_empty() {
        vec![payload]
    } else {
        payload.chunks(chunk_size).collect()
    };
    let count = u32::try_from(pieces.len()).expect("invariant: fewer than 2^32 chunks");
    let size = u64::try_from(payload.len()).expect("invariant: payload length fits u64");
    (0..)
        .zip(pieces)
        .map(|(index, data)| NetmapChunk {
            transfer,
            index,
            count,
            size,
            data: data.to_vec(),
        })
        .collect()
}
