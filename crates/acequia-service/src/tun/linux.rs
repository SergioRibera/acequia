//! Linux TUN device with virtio-net headers and offloads.
//!
//! Each queue is a non-blocking `/dev/net/tun` descriptor attached with
//! `IFF_TUN | IFF_NO_PI | IFF_VNET_HDR` (plus `IFF_MULTI_QUEUE` for more
//! than one queue), registered with tokio through [`AsyncFd`]. Offloads
//! (`TUNSETOFFLOAD`): checksum, TSO4/TSO6 and, from Linux 6.2, USO4/USO6,
//! falling back to fewer when the kernel refuses. The interface lives as
//! long as a queue is open; closing the last one removes it with its
//! addresses and routes.

use std::fs::{File, OpenOptions};
use std::io::{self, IoSlice, Read, Write};
use std::num::NonZeroUsize;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

use super::TunIo;
use crate::packet::CoalesceConfig;
use crate::packet::gso::VNET_HDR_LEN;

const CLONE_DEVICE: &str = "/dev/net/tun";
/// `IFNAMSIZ`, including the terminating NUL.
const IFNAMSIZ: usize = 16;

/// How to create the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunConfig {
    /// Interface name, at most 15 bytes; `%d` lets the kernel number it.
    pub name: String,
    /// Queues (descriptors) to open; more than one sets `IFF_MULTI_QUEUE`.
    pub queues: NonZeroUsize,
    /// Ask for checksum and segmentation offloads.
    pub offload: bool,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: "acequia%d".to_owned(),
            queues: NonZeroUsize::MIN,
            offload: true,
        }
    }
}

/// Why the device could not be created.
#[derive(Debug, thiserror::Error)]
pub enum TunError {
    /// The name is empty, too long or contains NUL.
    #[error("invalid interface name {0:?}")]
    InvalidName(String),
    /// `/dev/net/tun` could not be opened.
    #[error("cannot open {CLONE_DEVICE}")]
    Open(#[source] io::Error),
    /// A TUN ioctl failed (usually missing `CAP_NET_ADMIN`).
    #[error("{op} failed")]
    Ioctl {
        /// The ioctl.
        op: &'static str,
        /// Cause.
        #[source]
        source: io::Error,
    },
    /// The descriptor could not be registered with tokio.
    #[error("cannot register the TUN descriptor with the runtime")]
    Register(#[source] io::Error),
}

/// Offloads the kernel accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Offloads {
    /// `TUN_F_CSUM`: reads may carry partial checksums.
    pub csum: bool,
    /// `TUN_F_TSO4 | TUN_F_TSO6`: TCP super-packets both ways.
    pub tso: bool,
    /// `TUN_F_USO4 | TUN_F_USO6`: UDP super-packets both ways.
    pub uso: bool,
}

/// A TUN interface and its queues.
#[derive(Debug)]
pub struct Tun {
    name: String,
    offloads: Offloads,
    queues: Vec<TunQueue>,
}

/// One queue: read and write frames on it from one task.
#[derive(Debug)]
pub struct TunQueue {
    fd: AsyncFd<File>,
    coalesce: CoalesceConfig,
}

/// `struct ifreq` with the `ifr_flags` member: name, flags and the rest of
/// the union (40 bytes on 64-bit targets, which also covers 32-bit ones).
#[repr(C)]
struct IfReq {
    name: [u8; IFNAMSIZ],
    flags: libc::c_short,
    _rest: [u8; 22],
}

impl Tun {
    /// Creates (or attaches to) the interface. Must run inside a tokio
    /// runtime.
    ///
    /// # Errors
    ///
    /// [`TunError`] when the name is invalid, the process lacks
    /// `CAP_NET_ADMIN`, or the kernel refuses the device.
    pub fn open(config: &TunConfig) -> Result<Self, TunError> {
        let mut name = config.name.clone();
        let multi = config.queues.get() > 1;
        let mut files = Vec::with_capacity(config.queues.get());
        for _ in 0..config.queues.get() {
            let (file, actual) = attach(&name, multi)?;
            // Later queues attach to the name the kernel chose.
            name = actual;
            files.push(file);
        }
        let first = files
            .first()
            .ok_or_else(|| TunError::InvalidName(name.clone()))?;
        set_vnet_hdr_len(first)?;
        let offloads = if config.offload {
            negotiate_offloads(first)?
        } else {
            set_offload(first, 0).map_err(|source| TunError::Ioctl {
                op: "TUNSETOFFLOAD",
                source,
            })?;
            Offloads::default()
        };
        let coalesce = CoalesceConfig {
            tcp: offloads.tso,
            udp: offloads.uso,
        };
        let queues = files
            .into_iter()
            .map(|file| {
                // SAFETY: `file` owns its descriptor, which stays open and
                // unchanged until the `AsyncFd` (and with it the `File`) is
                // dropped; `File::as_raw_fd` always returns that descriptor.
                let fd = unsafe {
                    AsyncFd::register_with_interest(file, Interest::READABLE | Interest::WRITABLE)
                }
                .map_err(|error| TunError::Register(error.into_parts().1))?;
                Ok(TunQueue { fd, coalesce })
            })
            .collect::<Result<Vec<_>, TunError>>()?;
        tracing::info!(interface = %name, queues = queues.len(), ?offloads, "TUN device open");
        Ok(Self {
            name,
            offloads,
            queues,
        })
    }

    /// Interface name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Offloads in effect.
    #[must_use]
    pub const fn offloads(&self) -> Offloads {
        self.offloads
    }

    /// The queues.
    #[must_use]
    pub fn queues(&self) -> &[TunQueue] {
        &self.queues
    }

    /// The queues, to hand each to its own task.
    #[must_use]
    pub fn into_queues(self) -> Vec<TunQueue> {
        self.queues
    }
}

fn attach(name: &str, multi_queue: bool) -> Result<(File, String), TunError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= IFNAMSIZ || bytes.contains(&0) {
        return Err(TunError::InvalidName(name.to_owned()));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(CLONE_DEVICE)
        .map_err(TunError::Open)?;
    let mut flags = libc::IFF_TUN | libc::IFF_NO_PI | libc::IFF_VNET_HDR;
    if multi_queue {
        flags |= libc::IFF_MULTI_QUEUE;
    }
    let mut request = IfReq {
        name: [0; IFNAMSIZ],
        flags: libc::c_short::try_from(flags)
            .map_err(|_| TunError::InvalidName(name.to_owned()))?,
        _rest: [0; 22],
    };
    request.name[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: `file` is an open descriptor of the TUN clone device and
    // `request` is a live, writable `struct ifreq`-compatible buffer of at
    // least `sizeof(struct ifreq)` bytes for the duration of the call; the
    // kernel writes the chosen interface name back into it.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETIFF, &raw mut request) };
    if rc < 0 {
        return Err(TunError::Ioctl {
            op: "TUNSETIFF",
            source: io::Error::last_os_error(),
        });
    }
    let len = request
        .name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(IFNAMSIZ);
    let actual = String::from_utf8_lossy(&request.name[..len]).into_owned();
    Ok((file, actual))
}

fn set_vnet_hdr_len(file: &File) -> Result<(), TunError> {
    let len = libc::c_int::try_from(VNET_HDR_LEN).unwrap_or(10);
    // SAFETY: valid descriptor; the kernel reads one `int` through the
    // pointer, which points to a live local.
    let rc = unsafe { libc::ioctl(file.as_raw_fd(), libc::TUNSETVNETHDRSZ, &raw const len) };
    if rc < 0 {
        return Err(TunError::Ioctl {
            op: "TUNSETVNETHDRSZ",
            source: io::Error::last_os_error(),
        });
    }
    Ok(())
}

fn set_offload(file: &File, flags: libc::c_uint) -> io::Result<()> {
    // SAFETY: valid descriptor; TUNSETOFFLOAD takes its flags by value.
    let rc = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            libc::TUNSETOFFLOAD,
            libc::c_ulong::from(flags),
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Asks for the most offloads the kernel accepts: USO only exists since
/// Linux 6.2 and older kernels answer `EINVAL`.
fn negotiate_offloads(file: &File) -> Result<Offloads, TunError> {
    let tso = libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6;
    let attempts = [
        (
            tso | libc::TUN_F_USO4 | libc::TUN_F_USO6,
            Offloads {
                csum: true,
                tso: true,
                uso: true,
            },
        ),
        (
            tso,
            Offloads {
                csum: true,
                tso: true,
                uso: false,
            },
        ),
        (
            libc::TUN_F_CSUM,
            Offloads {
                csum: true,
                tso: false,
                uso: false,
            },
        ),
    ];
    let mut last = None;
    for (flags, offloads) in attempts {
        match set_offload(file, flags) {
            Ok(()) => return Ok(offloads),
            Err(error) => last = Some(error),
        }
    }
    Err(TunError::Ioctl {
        op: "TUNSETOFFLOAD",
        source: last.unwrap_or_else(|| io::Error::from(io::ErrorKind::Unsupported)),
    })
}

impl TunIo for TunQueue {
    async fn readable(&self) -> io::Result<()> {
        // The guard is dropped without clearing readiness: `try_read`
        // clears it when the queue runs dry.
        self.fd.readable().await.map(drop)
    }

    fn try_read(&self, buf: &mut [u8]) -> io::Result<Option<usize>> {
        match self
            .fd
            .try_io(Interest::READABLE, |mut file| file.read(buf))
        {
            Ok(len) => Ok(Some(len)),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn write_frame(&self, frame: &[IoSlice<'_>]) -> io::Result<()> {
        // TUN writes are atomic: one frame per call, all or nothing.
        self.fd
            .async_io(Interest::WRITABLE, |mut file| file.write_vectored(frame))
            .await
            .map(drop)
    }

    fn coalesce(&self) -> CoalesceConfig {
        self.coalesce
    }
}
