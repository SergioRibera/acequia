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

#[cfg(all(feature = "gui", target_os = "linux"))]
pub mod actions;
#[cfg(feature = "gui")]
pub mod app;
#[cfg(feature = "gui")]
pub mod app_log;
#[cfg(feature = "gui")]
pub mod backend;
#[cfg(feature = "gui")]
pub mod platform;
#[cfg(feature = "gui")]
pub mod ui;

#[cfg(all(feature = "gui", any(target_os = "android", target_os = "ios")))]
mod mobile;

#[cfg(feature = "gui")]
pub mod soft_keyboard;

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
use istmo::plugins::{DeviceInfoClient, SystemInfoClient, ThemePreferenceClient};

// Plugin crates (`istmo-data-store`, `istmo-vpn`, …) are wired
// automatically from their manifests; built-in `istmo::plugins` clients
// are listed here. On Android this library also hosts istmo-vpn's tunnel
// handler, which istmo calls in the `:tunnel` process it loads the
// library into headless (the app's process registers it too and never
// calls it); on iOS the packet tunnel extension
// (`crates/acequia-ios-tunnel`) hosts it.
// `Documents`: the desktop shell's launch arguments and single-instance
// forwarding, through which `acequia://` invite links arrive.
// `DeviceInfoClient`: the default device name; `ThemePreferenceClient`:
// following the system's light or dark mode; `SystemInfoClient`: the
// system's interface languages; `SafeArea` (phones): the insets around
// notches and system bars.
#[cfg(all(feature = "gui", not(target_os = "android")))]
istmo::runtime!(
    plugins: [
        AppLifecycle,
        DeepLinks,
        Documents,
        DeviceInfoClient,
        ThemePreferenceClient,
        SystemInfoClient,
    ],
);

#[cfg(all(feature = "gui", target_os = "android"))]
istmo::runtime!(
    plugins: [
        AppLifecycle,
        DeepLinks,
        DeviceInfoClient,
        ThemePreferenceClient,
        SystemInfoClient,
        SafeArea,
    ],
    hosts: [
        istmo_vpn::TunnelHandler => crate::tunnel_handler(),
    ],
);

/// The tunnel handler, with logcat set up: in the `:tunnel` process
/// nothing else runs that would (`mobile_main` runs only with an
/// activity). Its first start installs the `tracing` subscriber that keeps
/// recent lines for the app (`Request::Logs`, diagnostics) and hands them
/// on to logcat.
#[cfg(all(feature = "gui", target_os = "android"))]
fn tunnel_handler() -> acequia_tunnel::mobile::MobileTunnel {
    init_logcat();
    acequia_tunnel::mobile::MobileTunnel::forwarding_logs(std::sync::Arc::new(|level, line| {
        let level = match level {
            tracing::Level::ERROR => log::Level::Error,
            tracing::Level::WARN => log::Level::Warn,
            tracing::Level::INFO => log::Level::Info,
            tracing::Level::DEBUG => log::Level::Debug,
            // `Level` is a struct of constants: TRACE is the rest.
            _ => log::Level::Trace,
        };
        log::log!(level, "{line}");
    }))
    .telling_blocks(std::sync::Arc::new(|blocked, rules| {
        platform::tell_blocked(&blocked, rules);
    }))
}

/// Logs (the tunnel's `tracing` events too, through `log`) to logcat;
/// the first call per process sets it up.
#[cfg(all(feature = "gui", target_os = "android"))]
fn init_logcat() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let logger = android_logger::AndroidLogger::new(
            android_logger::Config::default().with_max_level(log::LevelFilter::Info),
        );
        // Only fails when another logger is already in place.
        let _ = app_log::install(logger, log::LevelFilter::Info);
    });
}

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
    init_logcat();

    let runtime = match istmo::Runtime::global() {
        Ok(runtime) => runtime,
        Err(err) => {
            log::error!("istmo runtime is not running: {err}");
            return;
        }
    };
    // istmo's directories are known once its runtime runs.
    app::App::record_crashes();

    app::App::new(runtime).run_mobile();
}
