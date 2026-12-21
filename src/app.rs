//! Shared shell: picks the backend and starts the interface. Desktop shows
//! it as the tray popover (`crate::desktop`), phones full screen.

use std::rc::Rc;
use std::sync::Arc;

use istmo::Runtime;

use crate::backend::BackendHandle;
use crate::backend::mock::{MockBackend, MockConfig, Scenario};
use crate::platform::IstmoPlatform;
use crate::ui::shell::{Feed, PlatformHandle, Root, UiConfig};
use crate::ui::theme::{FormFactor, Insets, ThemeMode};

/// Application state shared by every shell.
#[derive(Debug)]
pub struct App {
    runtime: Arc<Runtime>,
}

/// Mock scenario named by `ACEQUIA_SCENARIO` (debug builds).
fn scenario(name: &str) -> Scenario {
    match name {
        "admin" => Scenario::Admin,
        "sole-admin" => Scenario::SoleAdmin,
        "auditor" => Scenario::Auditor,
        "onboarding" => Scenario::Onboarding,
        "pending" => Scenario::PendingApproval,
        "service-missing" => Scenario::ServiceMissing,
        "guest" => Scenario::Guest,
        _ => Scenario::Member,
    }
}

/// The mock, configured from the environment (debug builds only).
fn mock_from_env() -> MockBackend {
    let scale = std::env::var("ACEQUIA_SCALE")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let latency = std::env::var("ACEQUIA_LATENCY_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(250);
    MockBackend::new(
        MockConfig::default()
            .scenario(scenario(
                &std::env::var("ACEQUIA_SCENARIO").unwrap_or_default(),
            ))
            .scale(scale)
            .latency(std::time::Duration::from_millis(latency)),
    )
}

impl App {
    #[must_use]
    pub const fn new(runtime: Arc<Runtime>) -> Self {
        Self { runtime }
    }

    /// Runtime the plugin clients are acquired from.
    #[must_use]
    pub const fn runtime(&self) -> &Arc<Runtime> {
        &self.runtime
    }

    /// The data layer: the acequia service on desktop, or the mock when a
    /// debug build sets `ACEQUIA_BACKEND=mock`.
    #[must_use]
    pub fn backend() -> BackendHandle {
        #[cfg(debug_assertions)]
        if std::env::var("ACEQUIA_BACKEND").is_ok_and(|v| v == "mock") {
            return BackendHandle(Rc::new(mock_from_env()));
        }
        #[cfg(not(any(target_os = "android", target_os = "ios")))]
        {
            BackendHandle(Rc::new(crate::backend::ipc::IpcBackend::default()))
        }
        // Phones: the tunnel the OS runs, through istmo's VPN plugin.
        #[cfg(any(target_os = "android", target_os = "ios"))]
        match istmo_vpn::VpnClient::acquire() {
            Ok(vpn) => {
                let transport: Arc<dyn acequia_ipc::transport::Transport> =
                    crate::backend::tunnel::TunnelTransport::new(vpn);
                BackendHandle(Rc::new(crate::backend::ipc::IpcBackend::new(
                    acequia_ipc::Client::from(transport),
                )))
            }
            Err(error) => {
                log::error!("the VPN plugin is not available ({error}); running on the mock");
                BackendHandle(Rc::new(mock_from_env()))
            }
        }
    }

    /// Configuration of one window of the interface.
    #[must_use]
    #[expect(
        clippy::too_many_arguments,
        reason = "each is one thing the platform shell knows at start: services, form, insets and theme now and their later changes, links"
    )]
    pub fn config(
        &self,
        platform: Rc<IstmoPlatform>,
        form: FormFactor,
        insets: Insets,
        insets_feed: Feed<Insets>,
        system_dark: bool,
        theme_feed: Feed<bool>,
        links: Feed<String>,
    ) -> UiConfig {
        UiConfig {
            backend: Self::backend(),
            platform: PlatformHandle(platform),
            form,
            insets,
            insets_feed,
            theme: ThemeMode::System,
            system_dark,
            theme_feed,
            links,
            start: None,
            settings: crate::ui::store::SettingsFile::in_dir(istmo::path::data_dir()),
        }
    }

    /// Desktop entry point: the tray icon and its popover.
    #[cfg(not(any(target_os = "android", target_os = "ios")))]
    pub fn run_desktop(self) {
        crate::desktop::run(&self);
    }
}

/// The root element for a config.
pub fn root(config: UiConfig) -> impl Fn() -> Root {
    move || Root {
        config: config.clone(),
    }
}
