//! `acequia` — Self-hosted, open source mesh VPN with policy-driven access and DNS filtering
//!
//! One crate, three shells:
//!
//! - Desktop binary — `src/main.rs`, on an in-process runtime (`src/desktop.rs`).
//! - Android `cdylib`, loaded by `IstmoGameActivity` — `mobile_main` below.
//! - iOS `staticlib`, linked into the Xcode app — same `mobile_main`.

pub mod app;
pub mod backend;
pub mod platform;
pub mod ui;

#[cfg(any(target_os = "android", target_os = "ios"))]
mod mobile;

#[cfg(not(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
)))]
pub mod desktop;

use istmo::plugins::AppLifecycle;
use istmo::plugins::DeepLinks;
#[cfg(not(target_os = "android"))]
use istmo::plugins::Documents;

// Plugin crates (`istmo-data-store`, `istmo-vpn`, …) are wired
// automatically from their manifests; built-in `istmo::plugins` clients
// are listed here. On Android the tunnel runs in this process, so the app
// also hosts istmo-vpn's tunnel handler; on iOS the packet tunnel
// extension (`crates/acequia-ios-tunnel`) hosts it.
// `Documents`: the desktop shell's launch arguments and single-instance
// forwarding, through which `acequia://` invite links arrive.
#[cfg(not(target_os = "android"))]
istmo::runtime!(
    plugins: [
        AppLifecycle,
        DeepLinks,
        Documents,
    ],
);

#[cfg(target_os = "android")]
istmo::runtime!(
    plugins: [
        AppLifecycle,
        DeepLinks,
    ],
    hosts: [
        istmo_vpn::TunnelHandler => acequia_tunnel::mobile::MobileTunnel::default(),
    ],
);

#[cfg(any(
    target_os = "android",
    target_os = "ios",
    target_os = "tvos",
    target_os = "watchos",
    target_os = "visionos",
))]
#[istmo::mobile_app]
fn mobile_main() {
    #[cfg(target_os = "android")]
    android_logger::init_once(
        android_logger::Config::default().with_max_level(log::LevelFilter::Info),
    );

    let runtime = match istmo::Runtime::global() {
        Ok(runtime) => runtime,
        Err(err) => {
            log::error!("istmo runtime is not running: {err}");
            return;
        }
    };

    app::App::new(runtime).run_mobile();
}
