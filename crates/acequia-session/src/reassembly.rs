//! Reassembly of chunked netmap transfers, bounded in size.

use acequia_core::OrgId;
use acequia_core::control::{NetmapChunk, NetmapPayload, PayloadError, TransferId};

/// What a chunk did to the transfer.
#[derive(Debug)]
pub(crate) enum Step {
    /// The chunk was buffered; more follow.
    Pending,
    /// The last chunk arrived: the whole payload.
    Complete(Box<NetmapPayload>),
    /// A leftover of a transfer already given up; nothing to do.
    Ignored,
}

/// Why a transfer was given up. The partial payload is dropped and the node
/// asks for a snapshot.
#[derive(Debug, thiserror::Error)]
pub(crate) enum ChunkError {
    /// The transfer is larger than this node accepts.
    #[error("netmap transfer of {size} bytes exceeds the limit of {limit}")]
    TooLarge {
        /// Announced size.
        size: u64,
        /// The node's limit.
        limit: usize,
    },
    /// A chunk does not continue the transfer in progress.
    #[error("chunk {index} of {transfer} does not continue the transfer in progress")]
    OutOfOrder {
        /// Its transfer.
        transfer: TransferId,
        /// Its index.
        index: u32,
    },
    /// The chunks disagree with the announced size or count.
    #[error("chunks of {0} do not add up to the announced size")]
    Inconsistent(TransferId),
    /// The reassembled bytes are not a payload.
    #[error("reassembled netmap payload is malformed")]
    Malformed(#[source] PayloadError),
}

/// The transfer in progress, if any.
#[derive(Debug)]
pub(crate) struct Reassembly {
    limit: usize,
    partial: Option<Partial>,
}

#[derive(Debug)]
struct Partial {
    transfer: TransferId,
    count: u32,
    size: u64,
    next: u32,
    data: Vec<u8>,
}

impl Reassembly {
    /// Accepts transfers of at most `limit` bytes.
    pub(crate) const fn new(limit: usize) -> Self {
        Self {
            limit,
            partial: None,
        }
    }

    /// Whether a transfer is in progress.
    #[cfg(test)]
    pub(crate) const fn in_progress(&self) -> bool {
        self.partial.is_some()
    }

    /// Drops the transfer in progress; says whether there was one.
    pub(crate) fn discard(&mut self) -> bool {
        self.partial.take().is_some()
    }

    /// Takes the next chunk. The first chunk of a transfer starts it,
    /// dropping any transfer in progress (the coordinator gave that one up).
    ///
    /// # Errors
    ///
    /// [`ChunkError`]; the transfer in progress is dropped.
    pub(crate) fn push(
        &mut self,
        chunk: &NetmapChunk,
        home: Option<OrgId>,
    ) -> Result<Step, ChunkError> {
        if chunk.index == 0 {
            self.partial = None;
            let fits = usize::try_from(chunk.size).is_ok_and(|size| size <= self.limit);
            if !fits {
                return Err(ChunkError::TooLarge {
                    size: chunk.size,
                    limit: self.limit,
                });
            }
            if chunk.count == 0 {
                return Err(ChunkError::Inconsistent(chunk.transfer));
            }
            self.partial = Some(Partial {
                transfer: chunk.transfer,
                count: chunk.count,
                size: chunk.size,
                next: 0,
                data: Vec::new(),
            });
        }
        let Some(partial) = self.partial.as_mut() else {
            return Ok(Step::Ignored);
        };
        let continues = partial.transfer == chunk.transfer
            && partial.next == chunk.index
            && partial.count == chunk.count
            && partial.size == chunk.size;
        if !continues {
            self.partial = None;
            return Err(ChunkError::OutOfOrder {
                transfer: chunk.transfer,
                index: chunk.index,
            });
        }
        let total = partial.data.len().saturating_add(chunk.data.len());
        if u64::try_from(total).map_or(true, |total| total > partial.size) {
            let transfer = partial.transfer;
            self.partial = None;
            return Err(ChunkError::Inconsistent(transfer));
        }
        partial.data.extend_from_slice(&chunk.data);
        partial.next += 1;
        if partial.next < partial.count {
            return Ok(Step::Pending);
        }
        let Some(done) = self.partial.take() else {
            return Ok(Step::Ignored);
        };
        if u64::try_from(done.data.len()).ok() != Some(done.size) {
            return Err(ChunkError::Inconsistent(done.transfer));
        }
        NetmapPayload::decode(&done.data, home)
            .map(|payload| Step::Complete(Box::new(payload)))
            .map_err(ChunkError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use acequia_core::control::split;
    use acequia_core::{DeviceId, LocalId, Netmap, OrgSigningKey};

    use super::*;

    fn payload() -> NetmapPayload {
        let org = OrgSigningKey::from_secret(&[3; 32]).public_key().org_id();
        NetmapPayload::Snapshot(Netmap::empty(DeviceId::new(org, LocalId::from([1; 16]))))
    }

    fn chunks(transfer: u64, size: usize) -> Vec<NetmapChunk> {
        split(TransferId(transfer), &payload().encode(None).unwrap(), size)
    }

    #[test]
    fn chunks_in_order_rebuild_the_payload() {
        let chunks = chunks(1, 5);
        assert!(chunks.len() > 2);
        let mut reassembly = Reassembly::new(1024);
        let last = chunks.len() - 1;
        for (at, chunk) in chunks.into_iter().enumerate() {
            match reassembly.push(&chunk, None).unwrap() {
                Step::Pending => assert!(at < last),
                Step::Complete(payload) => {
                    assert_eq!(at, last);
                    assert_eq!(*payload, super::tests::payload());
                }
                Step::Ignored => panic!("chunk {at} ignored"),
            }
        }
        assert!(!reassembly.in_progress());
    }

    #[test]
    fn transfers_over_the_limit_are_refused_before_buffering() {
        let mut reassembly = Reassembly::new(8);
        let first = NetmapChunk {
            transfer: TransferId(1),
            index: 0,
            count: 1_000,
            size: 1 << 40,
            data: vec![0; 4],
        };
        assert!(matches!(
            reassembly.push(&first, None),
            Err(ChunkError::TooLarge { size, limit: 8 }) if size == 1 << 40
        ));
        assert!(!reassembly.in_progress());
    }

    #[test]
    fn chunks_carrying_more_than_announced_are_refused() {
        let mut reassembly = Reassembly::new(64);
        let chunk = |index| NetmapChunk {
            transfer: TransferId(1),
            index,
            count: 3,
            size: 6,
            data: vec![0; 4],
        };
        assert!(matches!(
            reassembly.push(&chunk(0), None),
            Ok(Step::Pending)
        ));
        assert!(matches!(
            reassembly.push(&chunk(1), None),
            Err(ChunkError::Inconsistent(TransferId(1)))
        ));
        assert!(!reassembly.in_progress());
    }

    #[test]
    fn a_missing_chunk_gives_the_transfer_up() {
        let mut chunks = chunks(1, 5).into_iter();
        let mut reassembly = Reassembly::new(1024);
        assert!(matches!(
            reassembly.push(&chunks.next().unwrap(), None),
            Ok(Step::Pending)
        ));
        let _lost = chunks.next();
        assert!(matches!(
            reassembly.push(&chunks.next().unwrap(), None),
            Err(ChunkError::OutOfOrder { index: 2, .. })
        ));
        // Leftovers of the abandoned transfer are ignored.
        assert!(matches!(
            reassembly.push(&chunks.next().unwrap(), None),
            Ok(Step::Ignored)
        ));
    }

    #[test]
    fn a_new_transfer_replaces_one_in_progress() {
        let mut reassembly = Reassembly::new(1024);
        let old = chunks(1, 5);
        assert!(matches!(reassembly.push(&old[0], None), Ok(Step::Pending)));
        let mut outcome = None;
        for chunk in chunks(2, 5) {
            outcome = Some(reassembly.push(&chunk, None).unwrap());
        }
        assert!(matches!(outcome, Some(Step::Complete(_))));
        // A chunk of another transfer in the middle of one is out of order.
        assert!(matches!(reassembly.push(&old[0], None), Ok(Step::Pending)));
        assert!(matches!(
            reassembly.push(&chunks(3, 5)[1], None),
            Err(ChunkError::OutOfOrder { .. })
        ));
    }

    #[test]
    fn garbage_payloads_are_malformed() {
        let mut reassembly = Reassembly::new(64);
        let chunk = NetmapChunk {
            transfer: TransferId(9),
            index: 0,
            count: 1,
            size: 3,
            data: vec![0xff; 3],
        };
        assert!(matches!(
            reassembly.push(&chunk, None),
            Err(ChunkError::Malformed(_))
        ));
    }

    #[test]
    fn a_short_transfer_is_inconsistent() {
        let mut reassembly = Reassembly::new(64);
        let chunk = NetmapChunk {
            transfer: TransferId(9),
            index: 0,
            count: 1,
            size: 10,
            data: vec![0; 3],
        };
        assert!(matches!(
            reassembly.push(&chunk, None),
            Err(ChunkError::Inconsistent(TransferId(9)))
        ));
    }
}
