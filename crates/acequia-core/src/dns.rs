//! DNS settings the coordinator gives each node, applied by the node's stub
//! resolver (`acequia-dns`).

use std::collections::BTreeSet;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::bytes;

/// How a blocklist file lists blocked names.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub enum BlocklistFormat {
    /// `hosts` file lines (`0.0.0.0 ads.example`).
    Hosts,
    /// One domain per line; each blocks the domain and its subdomains.
    Domains,
    /// Adblock-style network rules (`||ads.example^`); other rules are ignored.
    Adblock,
}

/// A blocklist a node must apply. The node downloads it from `url` and uses
/// it only if its BLAKE3 hash matches `blake3`, so the coordinator pins the
/// exact content without shipping it in the netmap.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Serialize, Deserialize)]
pub struct BlocklistRef {
    /// Where to fetch the list.
    pub url: String,
    /// BLAKE3 hash of the exact bytes the coordinator approved.
    #[serde(with = "bytes")]
    pub blake3: [u8; 32],
    /// Line format.
    pub format: BlocklistFormat,
}

/// DNS settings of one node.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct NodeDns {
    /// Blocklists from every group the node belongs to.
    pub blocklists: BTreeSet<BlocklistRef>,
    /// Resolvers for names outside the mesh. Empty: the resolvers the
    /// operating system had before the stub took over.
    pub upstream: Vec<IpAddr>,
    /// Names never blocked, with their subdomains: the allowed domains of
    /// every group the node belongs to.
    pub allowed: BTreeSet<String>,
}
