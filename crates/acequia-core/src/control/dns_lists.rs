//! What a node is told about the lists its DNS filter applies, besides
//! their pins in the netmap: how to explain a blocked name to the person
//! using the device, and whether they may ask for it.

use serde::{Deserialize, Serialize};

use super::admin;
use crate::{BlocklistRef, bytes};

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

/// The DNS rules for one node ([`super::ServerMessage::DnsRules`]), sent
/// after identification and whenever they change. They replace the lists
/// and allowed names of its netmap, which say the same without hours, ends
/// or levels to older nodes.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct DnsRules {
    /// The coordinator's time (Unix seconds), so that changing the
    /// device's clock moves no window.
    pub now: i64,
    /// The lists the rules name, each once.
    pub lists: Vec<BlocklistRef>,
    /// The rules, in no particular order; at most [`DnsRules::MAX`] are
    /// kept.
    pub rules: Vec<DnsRule>,
}

impl DnsRules {
    /// Rules a node keeps from one message; the rest are ignored.
    pub const MAX: usize = admin::DNS_RULES_MAX;
}

/// How close to the device a rule was written: the closer one wins.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum DnsLevel {
    /// For everyone.
    Everyone,
    /// For a group of theirs.
    Group,
    /// For the person or the device.
    Person,
}

/// A DNS rule as a node applies it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DnsRule {
    /// What the person sees when a name of `names` is what blocks; empty
    /// for a rule without names.
    pub label: String,
    /// Lets names through instead of blocking them.
    pub allows: bool,
    /// Its level for this node.
    pub level: DnsLevel,
    /// Positions in [`DnsRules::lists`].
    pub lists: Vec<u16>,
    /// Names, with their subdomains.
    pub names: Vec<String>,
    /// Also block public DNS-over-HTTPS.
    pub block_doh: bool,
    /// When it applies; always when `None`.
    pub schedule: Option<admin::ScheduleSpec>,
    /// When it ends (Unix seconds).
    pub until: Option<i64>,
}

/// The rules that tell the person when a name of [`DnsRule::names`] is
/// what blocks ([`super::ServerMessage::DnsTelling`]). Lists have their own
/// switch ([`DnsListNote::notify`]).
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct DnsTelling {
    /// Positions in [`DnsRules::rules`] of the message that follows.
    pub rules: Vec<u16>,
}
