//! What a node is told about the lists its DNS filter applies, besides
//! their pins in the netmap: how to explain a blocked name to the person
//! using the device, and whether they may ask for it.

use serde::{Deserialize, Serialize};

use crate::bytes;

/// The lists of the node's groups in words
/// ([`super::ServerMessage::DnsLists`]); sent after identification and
/// whenever they change. A coordinator that sends it also serves the
/// lists' content ([`super::admin::AdminCall::DnsListPart`]).
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct DnsLists {
    /// One entry per pinned list with a name; at most
    /// [`DnsLists::MAX`] are kept.
    pub lists: Vec<DnsListNote>,
    /// Also block the public DNS-over-HTTPS endpoints, which would answer
    /// what the lists block.
    pub block_doh: bool,
}

impl DnsLists {
    /// Notes a node keeps from one message; the rest are ignored.
    pub const MAX: usize = 256;
}

/// One list in words.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug, Serialize, Deserialize)]
pub struct DnsListNote {
    /// The pin it goes with ([`crate::BlocklistRef::blake3`]).
    #[serde(with = "bytes")]
    pub blake3: [u8; 32],
    /// Its name.
    pub name: String,
    /// Why it blocks, for the person whose lookup it blocked; may be empty.
    pub reason: String,
    /// Tell the person with a system notification when it blocks a name.
    pub notify: bool,
    /// Offer to ask an administrator for the name.
    pub requests: bool,
}
