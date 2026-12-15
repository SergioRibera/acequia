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

/// A queue's reader that waits for frames on tokio's reactor instead of
/// istmo's (`async-io`'s, on a thread of its own): the outbound pump then
/// wakes on the runtime thread that polls it, without a cross-thread hop
/// per wakeup.
#[cfg(unix)]
#[derive(Debug)]
pub struct TokioReader(tokio::io::unix::AsyncFd<Registered>);

/// The reader as tokio's registration owns it: its descriptor stays open
/// and the same for as long as the registration lives.
#[cfg(unix)]
#[derive(Debug)]
struct Registered(TunReader);

#[cfg(unix)]
impl std::os::fd::AsRawFd for Registered {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        std::os::fd::AsRawFd::as_raw_fd(&std::os::fd::AsFd::as_fd(&self.0))
    }
}

#[cfg(unix)]
impl TryFrom<TunReader> for TokioReader {
    type Error = io::Error;

    /// Registers the reader's descriptor with the current tokio runtime.
    #[expect(
        unsafe_code,
        reason = "tokio's registration needs the descriptor to outlive it"
    )]
    fn try_from(reader: TunReader) -> io::Result<Self> {
        // SAFETY: the registration owns the reader, whose queue keeps the
        // descriptor open (and the same) until the reader is dropped, which
        // happens only with the registration.
        let registered = unsafe {
            tokio::io::unix::AsyncFd::register_with_interest(
                Registered(reader),
                tokio::io::Interest::READABLE,
            )
        };
        registered.map(Self).map_err(io::Error::from)
    }
}

#[cfg(unix)]
impl QueueReader for TokioReader {
    fn frame_format(&self) -> FrameFormat {
        self.0.get_ref().0.frame_format()
    }

    async fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut ready = self.0.readable_mut().await?;
            match ready.get_inner_mut().0.try_recv(buf)? {
                Some(len) => return Ok(len),
                None => ready.clear_ready(),
            }
        }
    }

    fn try_recv(&mut self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        self.0.get_mut().0.try_recv(buf)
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
