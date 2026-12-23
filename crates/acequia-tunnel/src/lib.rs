//! acequia tunnel core: what a node does with packets and peers whatever
//! made its tunnel device, shared by the desktop client service
//! (`acequia-service`) and the mobile tunnel (the Android `VpnService` in
//! the app, the iOS packet tunnel extension).
//!
//! Layers, from the wire inwards:
//!
//! - [`dataplane::PacketIo`]: the seam to the encrypted data plane. Packets
//!   travel in [`packet::PeerBatch`]es addressed by peer `DeviceId`; zudp
//!   implements it, [`dataplane::LoopbackHub`] stands in for tests.
//! - [`engine::Engine`]: per-packet work between a tunnel device and the
//!   data plane: routing by destination, IPv4 alias translation
//!   ([`translate`]), the inbound filter with connection tracking
//!   ([`filter`]), exit traffic ([`exit`]), GSO splitting and GRO
//!   coalescing for Linux offloading devices ([`packet`]), and the gate
//!   that holds the first packets of a pair until the coordinator
//!   introduced it.
//! - [`view::EffectiveView`]: the held netmap plus the on-demand pairs,
//!   which every consumer works from.
//! - [`mesh::Mesh`]: the view plus what follows it outside the packet
//!   path (aliases, the DNS stub's records, the data plane's allowlist),
//!   and [`requests`]: connects and lookups of peers on demand.
//! - [`dns`]: the stub's address and, where the node has no socket on the
//!   tunnel interface, the stub inside the tunnel.
//! - [`state::StateDir`]: the device key, identity, held netmap and pairs
//!   across restarts.

#![forbid(unsafe_code)]

pub mod account;
pub mod analytics;
mod block_notices;
#[cfg(feature = "fetch")]
pub mod blocklists;
pub mod dataplane;
pub mod dns;
pub mod dns_history;
pub mod engine;
pub mod exit;
pub mod filter;
pub mod logs;
pub mod mesh;
#[cfg(all(feature = "mobile", unix))]
pub mod mobile;
pub mod node;
pub mod ongoing;
pub mod packet;
pub mod posture;
pub mod requests;
pub mod saved;
pub mod state;
pub mod status;
#[cfg(any(test, feature = "test-support"))]
pub mod testing;
pub mod translate;
#[cfg(feature = "fetch")]
pub mod update;
pub mod view;

/// An error and its causes on one line.
#[must_use]
pub fn error_chain(error: &dyn std::error::Error) -> String {
    let mut message = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        message.push_str(": ");
        message.push_str(&cause.to_string());
        source = cause.source();
    }
    message
}
