//! The acequia packet tunnel extension on iOS.
//!
//! iOS runs the tunnel in an extension of the app, a process of its own
//! that the system ends above about 50 MiB. istmo-build generates the
//! extension target from the app's `istmo.toml`
//! (`[[app.ios_extension]] point = "packet-tunnel"`, crate
//! `crates/acequia-ios-tunnel`) and links this static library into it:
//! istmo-vpn's `IstmoPacketTunnelProvider` calls the tunnel handler below,
//! which runs the tunnel core (`acequia_tunnel::mobile::MobileTunnel`).
//! No interface, no Freya: the app talks to the tunnel through the
//! provider's messages.
//!
//! Of the saved networks the extension loads only the active one (its
//! identity, preferences and held netmap); the others stay files until a
//! switch, which the app sends as a provider message and the running
//! tunnel applies with new network settings, so the memory budget is one
//! network's.
//!
//! On every other target the crate is empty.

#[cfg(target_os = "ios")]
mod extension {
    use std::sync::LazyLock;

    use acequia_tunnel::mobile::MobileTunnel;
    use tracing_subscriber::layer::SubscriberExt as _;

    /// The handler istmo calls; the same one for the extension's lifetime.
    static TUNNEL: LazyLock<MobileTunnel> = LazyLock::new(|| {
        let tunnel = MobileTunnel::default();
        // Recent lines for the app's log view; nothing else is installed
        // (the extension has no console).
        let subscriber = tracing_subscriber::registry().with(tunnel.logs().layer());
        if tracing::subscriber::set_global_default(subscriber).is_err() {
            // Another subscriber was installed first; keep it.
        }
        tunnel
    });

    /// istmo's host for the tunnel handler: forwards to [`TUNNEL`].
    #[derive(Debug, Default)]
    pub(crate) struct Handler;

    impl istmo_vpn::TunnelHandler for Handler {
        async fn start(
            &self,
            trigger: istmo_vpn::StartTrigger,
            options: Vec<u8>,
        ) -> Result<(), istmo_vpn::TunnelError> {
            TUNNEL.start(trigger, options).await
        }

        async fn stop(&self, reason: istmo_vpn::StopReason) {
            TUNNEL.stop(reason).await;
        }

        async fn lifecycle(&self, event: istmo_vpn::LifecycleEvent) {
            TUNNEL.lifecycle(event).await;
        }

        async fn app_message(&self, message: Vec<u8>) -> Result<Vec<u8>, istmo_vpn::TunnelError> {
            TUNNEL.app_message(message).await
        }
    }

    istmo::runtime!(
        plugins: [
            istmo_vpn::TunnelClient,
        ],
        hosts: [
            istmo_vpn::TunnelHandler => Handler,
        ],
    );
}
