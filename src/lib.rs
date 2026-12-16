//! `acequia` — Self-hosted, open source mesh VPN with policy-driven access and DNS filtering
//!
//! One crate, two features and three shells:
//!
//! - `gui`: the Freya app. Desktop binary (`src/main.rs`, and
//!   `src/bin/acequia-app.rs` for Windows) on an in-process runtime
//!   (`src/desktop.rs`); Android `cdylib`, loaded by `IstmoGameActivity`,
//!   and iOS `staticlib`, linked into the Xcode app — both `mobile_main`
//!   below.
//! - `cli`: the command line of the client service ([`cli`]), desktop only.
//!
//! Desktop builds enable both (the defaults); servers and headless
//! machines build `--no-default-features --features cli`, which links no
//! graphics stack; phones build `gui` alone.

#[cfg(all(
    feature = "cli",
    not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
    ))
))]
pub mod cli;

#[cfg(feature = "gui")]
pub mod app;
#[cfg(feature = "gui")]
pub mod backend;
#[cfg(feature = "gui")]
pub mod platform;
#[cfg(feature = "gui")]
pub mod ui;

#[cfg(all(feature = "gui", any(target_os = "android", target_os = "ios")))]
mod mobile;

#[cfg(all(
    feature = "gui",
    not(any(
        target_os = "android",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
    ))
))]
pub mod desktop;

#[cfg(feature = "gui")]
use istmo::plugins::AppLifecycle;
#[cfg(feature = "gui")]
use istmo::plugins::DeepLinks;
#[cfg(all(feature = "gui", not(target_os = "android")))]
use istmo::plugins::Documents;
#[cfg(all(feature = "gui", target_os = "android"))]
use istmo::plugins::SafeArea;
#[cfg(feature = "gui")]
use istmo::plugins::{DeviceInfoClient, ThemePreferenceClient};

// Plugin crates (`istmo-data-store`, `istmo-vpn`, …) are wired
// automatically from their manifests; built-in `istmo::plugins` clients
// are listed here. On Android the tunnel runs in this process, so the app
// also hosts istmo-vpn's tunnel handler; on iOS the packet tunnel
// extension (`crates/acequia-ios-tunnel`) hosts it.
// `Documents`: the desktop shell's launch arguments and single-instance
// forwarding, through which `acequia://` invite links arrive.
// `DeviceInfoClient`: the default device name; `ThemePreferenceClient`:
// following the system's light or dark mode; `SafeArea` (phones): the
// insets around notches and system bars.
#[cfg(all(feature = "gui", not(target_os = "android")))]
istmo::runtime!(
    plugins: [
        AppLifecycle,
        DeepLinks,
        Documents,
        DeviceInfoClient,
        ThemePreferenceClient,
    ],
);

#[cfg(all(feature = "gui", target_os = "android"))]
istmo::runtime!(
    plugins: [
        AppLifecycle,
        DeepLinks,
        DeviceInfoClient,
        ThemePreferenceClient,
        SafeArea,
    ],
    hosts: [
        istmo_vpn::TunnelHandler => acequia_tunnel::mobile::MobileTunnel::default(),
    ],
);

#[cfg(all(
    feature = "gui",
    any(
        target_os = "android",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
    )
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
