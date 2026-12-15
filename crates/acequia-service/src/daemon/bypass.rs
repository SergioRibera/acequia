//! Keeping the node's own underlay sockets out of a tunnel that holds the
//! default route (an exit node in use, or the kill switch holding traffic).
//!
//! The control session and the data plane must still reach the
//! coordinator, the relay and peers over the physical network. They are
//! exempted per socket with istmo's [`SocketBypass`] (Linux: a firewall
//! mark and policy rules ahead of the main table; macOS and Windows: a
//! binding to the physical interface), never per destination: a host route
//! for each peer endpoint would let a peer that reports some website's
//! address pull the user's traffic to that website out of the tunnel, past
//! the exit node and the kill switch. Every other socket of the host keeps
//! following the tunnel's routes, whatever its destination.
//!
//! [`UnderlayBypass::hook`] is the [`SocketHook`] both transports run on
//! every socket they bind (rebinds included); while no bypass is active it
//! does nothing.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use acequia_session::{SocketHook, UnderlaySocket};
use istmo_vpn::desktop::{
    BypassChange, Interface, Journal, LinkError, SocketBypass, SocketBypassConfig,
};

use super::blocklists::error_chain;

/// The socket bypass shared by the daemon, its tunnel and the hooks the
/// transports run. Cheap to clone.
#[derive(Debug, Clone, Default)]
pub(crate) struct UnderlayBypass {
    inner: Arc<Inner>,
}

#[derive(Debug, Default)]
struct Inner {
    active: RwLock<Option<SocketBypass>>,
    /// A socket was bound while [`UnderlayBypass::refresh`] held the
    /// bypass: it must get the hook again.
    missed: AtomicBool,
}

impl Inner {
    fn apply(&self, socket: UnderlaySocket<'_>) -> std::io::Result<()> {
        let active = self.active.read().unwrap_or_else(PoisonError::into_inner);
        if let Some(bypass) = active.as_ref() {
            bypass.apply(&socket)
        } else {
            self.missed.store(true, Ordering::Relaxed);
            Ok(())
        }
    }
}

impl UnderlayBypass {
    /// What the transports run on each socket they bind.
    pub(crate) fn hook(&self) -> SocketHook {
        let inner = Arc::clone(&self.inner);
        SocketHook::new(move |socket| inner.apply(socket))
    }

    pub(crate) fn is_active(&self) -> bool {
        self.inner
            .active
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_some()
    }

    /// Starts exempting the hooked sockets from `tunnel`, journaled in
    /// `journal`. Sockets bound from now on get the exemption; the live
    /// ones need [`SocketHook`] run again by the caller.
    ///
    /// # Errors
    ///
    /// [`LinkError`] when the rules or the table cannot be installed
    /// (Linux) or the routing table cannot be read.
    pub(crate) async fn start(
        &self,
        tunnel: &Interface,
        journal: Journal,
    ) -> Result<(), LinkError> {
        if self.is_active() {
            return Ok(());
        }
        let bypass = SocketBypass::new(tunnel, &SocketBypassConfig::default(), journal).await?;
        #[cfg(target_os = "linux")]
        warn_strict_rp_filter(&bypass);
        self.inner.missed.store(false, Ordering::Relaxed);
        *self
            .inner
            .active
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(bypass);
        Ok(())
    }

    /// Follows the physical default gateways after the network changed;
    /// true when the live sockets must get the hook again (the default
    /// route left through another interface on macOS or Windows, or a
    /// socket was bound meanwhile).
    pub(crate) async fn refresh(&self) -> bool {
        let taken = self
            .inner
            .active
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let Some(mut bypass) = taken else {
            return false;
        };
        let change = bypass.refresh().await;
        #[cfg(target_os = "linux")]
        if matches!(change, Ok(BypassChange::Rerouted)) {
            warn_strict_rp_filter(&bypass);
        }
        *self
            .inner
            .active
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(bypass);
        let missed = self.inner.missed.swap(false, Ordering::Relaxed);
        match change {
            Ok(change) => change == BypassChange::ReapplySockets || missed,
            Err(error) => {
                tracing::warn!(
                    error = %error_chain(&error),
                    "cannot follow the default gateway for the tunnel's own sockets"
                );
                missed
            }
        }
    }

    /// Stops exempting sockets: their traffic follows the routing table
    /// again.
    pub(crate) async fn stop(&self) {
        let taken = self
            .inner
            .active
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(bypass) = taken
            && let Err(error) = bypass.cleanup().await
        {
            tracing::warn!(
                error = %error_chain(&error),
                "cannot remove the socket bypass; the next start retries"
            );
        }
    }
}

/// Strict reverse path filtering on the physical interface drops the
/// replies to exempted sockets (they come from addresses the main table
/// routes into the tunnel); loose mode accepts them. The daemon does not
/// change the host's sysctls: it says what to change.
#[cfg(target_os = "linux")]
fn warn_strict_rp_filter(bypass: &SocketBypass) {
    let Some(gateway) = bypass.gateway(false) else {
        return;
    };
    let interface = gateway.interface().name();
    let read = |scope: &str| {
        std::fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{scope}/rp_filter"))
            .ok()
            .and_then(|text| text.trim().parse::<u8>().ok())
    };
    // The kernel applies the stricter of `all` and the interface.
    if read("all").max(read(interface)) == Some(1) {
        tracing::warn!(
            interface,
            "strict reverse path filtering (rp_filter = 1) drops the replies the exit node's \
             bypass needs: set net.ipv4.conf.all.rp_filter and net.ipv4.conf.{interface}.rp_filter \
             to 2 (loose)"
        );
    }
}
