//! One TUN queue as the pumps use it: istmo's [`TunReader`] for the
//! outbound pump (the queue's only reader) and [`TunWriter`] for the
//! inbound one. The traits let unit tests stand in for the device.

use std::future::Future;
use std::io::{self, IoSlice};

use istmo_vpn::desktop::{FrameFormat, TunReader, TunWriter};

use crate::packet::CoalesceConfig;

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

impl QueueReader for TunReader {
    fn frame_format(&self) -> FrameFormat {
        Self::frame_format(self)
    }

    fn recv(&mut self, buf: &mut [u8]) -> impl Future<Output = io::Result<usize>> + Send {
        Self::recv(self, buf)
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        Self::try_recv(self, buf)
    }
}

impl QueueWriter for TunWriter {
    fn frame_format(&self) -> FrameFormat {
        Self::frame_format(self)
    }

    fn coalesce(&self) -> CoalesceConfig {
        self.offloads().coalesce()
    }

    fn send_vectored(&self, frame: &[IoSlice<'_>]) -> impl Future<Output = io::Result<()>> + Send {
        Self::send_vectored(self, frame)
    }
}
