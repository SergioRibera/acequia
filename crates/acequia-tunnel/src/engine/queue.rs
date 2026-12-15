//! One tunnel queue as the pumps use it: a reader for the outbound pump
//! (the queue's only reader) and a writer for the inbound one.
//!
//! On desktop they are istmo's [`TokioTunReader`] and [`TokioTunWriter`],
//! waiting on the tokio runtime that polls them; on Android and iOS the
//! mobile tunnel device implements them; unit tests stand in for either.
//!
//! [`TokioTunReader`]: istmo_vpn::desktop::TokioTunReader
//! [`TokioTunWriter`]: istmo_vpn::desktop::TokioTunWriter

use std::future::Future;
use std::io::{self, IoSlice};

use crate::packet::CoalesceConfig;

/// How frames are laid out on a tunnel queue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FrameFormat {
    /// One bare IP packet per frame (Android, iOS, macOS utun, Windows
    /// Wintun, Linux without offloads).
    Ip,
    /// A 10-byte virtio-net header followed by an IP packet, which may be a
    /// GSO super-packet of up to 64 KiB (Linux with offloads).
    VirtioNet,
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
impl From<istmo_vpn::desktop::FrameFormat> for FrameFormat {
    fn from(format: istmo_vpn::desktop::FrameFormat) -> Self {
        match format {
            istmo_vpn::desktop::FrameFormat::Ip => Self::Ip,
            istmo_vpn::desktop::FrameFormat::VirtioNet => Self::VirtioNet,
        }
    }
}

/// The reading half of a queue.
pub trait QueueReader: Send {
    /// How frames are laid out.
    fn frame_format(&self) -> FrameFormat;

    /// Waits for one frame and reads it into `buf`.
    ///
    /// # Errors
    ///
    /// The device failed or was removed.
    fn recv(&mut self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send;

    /// Reads one frame if one is queued, without waiting.
    ///
    /// # Errors
    ///
    /// The device failed or was removed.
    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>>;
}

/// The writing half of a queue.
pub trait QueueWriter: Send + Sync {
    /// How frames are laid out.
    fn frame_format(&self) -> FrameFormat;

    /// What the device accepts coalesced.
    fn coalesce(&self) -> CoalesceConfig;

    /// Writes one frame given as slices (the virtio header first).
    ///
    /// # Errors
    ///
    /// The OS refused the frame or the device failed.
    fn send_vectored(&self, frame: &[IoSlice<'_>]) -> impl Future<Output = io::Result<()>> + Send;
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
mod desktop {
    use std::future::Future;
    use std::io::{self, IoSlice};

    use istmo_vpn::desktop::{TokioTunReader, TokioTunWriter};

    use super::{FrameFormat, QueueReader, QueueWriter};
    use crate::packet::CoalesceConfig;

    impl QueueReader for TokioTunReader {
        fn frame_format(&self) -> FrameFormat {
            Self::frame_format(self).into()
        }

        fn recv(&mut self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
            Self::recv(self, buf)
        }

        fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
            Self::try_recv(self, buf)
        }
    }

    impl QueueWriter for TokioTunWriter {
        fn frame_format(&self) -> FrameFormat {
            Self::frame_format(self).into()
        }

        fn coalesce(&self) -> CoalesceConfig {
            self.offloads().coalesce()
        }

        fn send_vectored(
            &self,
            frame: &[IoSlice<'_>],
        ) -> impl Future<Output = io::Result<()>> + Send {
            Self::send_vectored(self, frame)
        }
    }
}
