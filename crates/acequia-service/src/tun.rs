//! The TUN device as the engine uses it: frames of a virtio-net header plus
//! an IP packet, read without waiting once the device is readable, and
//! written as one vectored write per frame.
//!
//! Linux: [`linux::Tun`] (`IFF_TUN | IFF_NO_PI | IFF_VNET_HDR`, TSO/USO and
//! checksum offloads, optional multiqueue). macOS (utun) and Windows
//! (Wintun) implement [`TunIo`] later; both lack virtio headers and report
//! no coalescing.

#[cfg(target_os = "linux")]
#[expect(
    unsafe_code,
    reason = "creating the device needs ioctl and AsyncFd::register"
)]
pub mod linux;

use std::future::Future;
use std::io::{self, IoSlice};

use crate::packet::CoalesceConfig;

/// One queue of a TUN device.
pub trait TunIo: Send + Sync {
    /// Waits until a frame may be read.
    ///
    /// # Errors
    ///
    /// The device failed.
    fn readable(&self) -> impl Future<Output = io::Result<()>> + Send;

    /// Reads one frame (virtio-net header and packet) into `buf` without
    /// waiting. `Ok(None)` when no frame is queued.
    ///
    /// # Errors
    ///
    /// The device failed.
    fn try_read(&self, buf: &mut [u8]) -> io::Result<Option<usize>>;

    /// Writes one frame given as slices: virtio-net header first.
    ///
    /// # Errors
    ///
    /// The kernel refused the frame or the device failed.
    fn write_frame(&self, frame: &[IoSlice<'_>]) -> impl Future<Output = io::Result<()>> + Send;

    /// What the device accepts coalesced.
    fn coalesce(&self) -> CoalesceConfig;
}
