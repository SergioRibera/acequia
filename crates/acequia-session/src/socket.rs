//! Options the host sets on the node's underlay sockets.
//!
//! The control session and the data plane each own a zudp socket that must
//! reach the coordinator, the relay and peers over the physical network,
//! even while the tunnel holds the default route (an exit node in use).
//! The host keeps them out of the tunnel per socket (a firewall mark, an
//! interface binding, Android's `protect`), never per destination: a host
//! route per peer endpoint would let a peer that reports some website's
//! address pull the user's traffic to that website out of the tunnel.
//!
//! A [`SocketHook`] runs on every underlay socket once it is bound, rebinds
//! after a network change included, and again on the live socket when the
//! host asks ([`Session::reapply_socket_hook`](crate::Session::reapply_socket_hook)).

use std::fmt;
use std::sync::Arc;

/// An underlay socket as the hook gets it.
#[cfg(unix)]
pub type UnderlaySocket<'a> = std::os::fd::BorrowedFd<'a>;
/// An underlay socket as the hook gets it.
#[cfg(windows)]
pub type UnderlaySocket<'a> = std::os::windows::io::BorrowedSocket<'a>;

type HookFn = dyn Fn(UnderlaySocket<'_>) -> std::io::Result<()> + Send + Sync;

/// What runs on every underlay socket the node opens. Cheap to clone.
#[derive(Clone)]
pub struct SocketHook(Arc<HookFn>);

impl SocketHook {
    /// A hook running `hook`. Its error fails the bind of a new socket.
    #[must_use]
    pub fn new(
        hook: impl Fn(UnderlaySocket<'_>) -> std::io::Result<()> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(hook))
    }

    /// Runs the hook on `socket`.
    ///
    /// # Errors
    ///
    /// What the hook returned.
    pub fn apply(&self, socket: UnderlaySocket<'_>) -> std::io::Result<()> {
        (self.0)(socket)
    }

    /// Runs the hook on a zudp data socket.
    ///
    /// # Errors
    ///
    /// What the hook returned.
    pub fn apply_zudp(&self, socket: &zudp::SocketHandle<'_>) -> std::io::Result<()> {
        #[cfg(unix)]
        let borrowed = std::os::fd::AsFd::as_fd(socket);
        #[cfg(windows)]
        let borrowed = std::os::windows::io::AsSocket::as_socket(socket);
        self.apply(borrowed)
    }

    /// `builder` with the hook run on every data socket it binds.
    #[must_use]
    pub fn install(&self, builder: zudp::Zudp) -> zudp::Zudp {
        let hook = self.clone();
        builder.configure_socket(move |socket| hook.apply_zudp(socket))
    }
}

impl fmt::Debug for SocketHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SocketHook")
    }
}
