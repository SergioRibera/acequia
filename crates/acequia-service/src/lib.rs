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
//! - istmo's desktop VPN primitives ([`istmo_vpn::desktop`]) on Linux,
//!   macOS and Windows: the TUN device (Linux: `IFF_VNET_HDR` with TSO/USO
//!   offloads), the interface's addresses and routes ([`netconf`] derives
//!   them from the netmap), the system resolver ([`dns`] routes the mesh
//!   zones to the stub) and network change notifications.
//!
//! Around them, the daemon ([`Daemon`]): configuration ([`config`]),
//! persistent state ([`state`]), the control session (`acequia-session`),
//! the IPC endpoint the app and the CLI use ([`ipc`], `acequia-ipc`) and
//! the recent log lines it serves ([`logs`]), and the device posture it
//! reports to the coordinator ([`posture`]). Updates are found by the tunnel
//! core and installed with the host's package tool (`update`).

#![forbid(unsafe_code)]

pub mod config;
mod daemon;
pub mod dns;
pub mod ipc;
pub mod netconf;
pub mod posture;
pub mod state;
mod unit;
mod update;

// The tunnel core, under the paths this crate has always exposed.
pub use acequia_tunnel::{dataplane, engine, exit, filter, logs, packet, translate};

pub use daemon::{Daemon, DaemonError};

/// The service's name in diagnostics reports and crash reports.
pub const SERVICE_COMPONENT: &str = "acequia-service";

/// Directory of the state directory where the service records its crashes
/// ([`acequia_ipc::diagnostics::crash`]); diagnostics reports include them.
pub const CRASH_DIR: &str = "crashes";
