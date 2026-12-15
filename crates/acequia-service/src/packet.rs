//! Packet handling shared by every platform: IP header views, checksums,
//! the per-peer packet batch, and the GSO/GRO work at the TUN boundary.

mod batch;
pub mod checksum;
pub mod gro;
pub mod gso;
pub mod ip;

pub use batch::{BatchFull, PeerBatch};
pub use gro::{CoalesceConfig, Coalescer};
pub use gso::{GsoError, GsoKind, Segmented, VirtioNetHdr};
pub use ip::{Fragment, IpHeader, ParseError, Ports};
