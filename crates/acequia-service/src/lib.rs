//! acequia client service: the privileged daemon that owns the tunnel
//! device, the node's addresses and routes, the inbound packet filter and
//! the system DNS integration. The acequia app (UI/tray) talks to it over
//! istmo IPC.
//!
//! Layers, from the wire inwards:
//!
//! - [`dataplane::PacketIo`]: the seam to the encrypted data plane. Packets
//!   travel in [`packet::PeerBatch`]es addressed by peer `DeviceId`; zudp
//!   implements it, [`dataplane::LoopbackHub`] stands in for tests.
//! - [`engine::Engine`]: per-packet work between the TUN device and the
//!   data plane: routing by destination, IPv4 alias translation
//!   ([`translate`]), the inbound filter with connection tracking
//!   ([`filter`]), GSO splitting and GRO coalescing ([`packet`]).
//! - [`tun`]: the TUN device (Linux: `IFF_VNET_HDR` with TSO/USO offloads).
//! - [`netconf`]: link, addresses and routes of the TUN device.
//! - [`dns`]: pointing the system resolver at the `acequia-dns` stub.

pub mod dataplane;
pub mod dns;
pub mod engine;
pub mod filter;
pub mod netconf;
pub mod packet;
#[cfg(test)]
mod test_support;
pub mod translate;
pub mod tun;
