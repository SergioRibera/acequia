//! Shared shell: picks the backend and starts the interface. Desktop shows
//! it as the tray popover (`crate::desktop`), phones full screen.

use std::rc::Rc;
use std::sync::Arc;

use istmo::Runtime;

use crate::backend::BackendHandle;
use crate::backend::mock::{MockBackend, MockConfig, Scenario};
use crate::platform::IstmoPlatform;
use crate::ui::shell::{Feed, PlatformHandle, Root, UiConfig};
use crate::ui::theme::{FormFactor, Insets, SystemTheme, ThemeMode};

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
    let mock = MockBackend::new(
        MockConfig::default()
            .scenario(scenario(
                &std::env::var("ACEQUIA_SCENARIO").unwrap_or_default(),
            ))
            .scale(scale)
            .latency(std::time::Duration::from_millis(latency)),
    );
    // `ACEQUIA_LOCKED=1`: the organization keeps the connection on.
    if std::env::var("ACEQUIA_LOCKED").is_ok_and(|v| v == "1") {
        mock.with_world(|w| w.lock_connection(true));
    }
    mock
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
                    crate::backend::tunnel::TunnelTransport::with(
                        Arc::new(crate::backend::tunnel::IstmoTunnel(vpn)),
                        istmo::path::data_dir().join("tunnel-status"),
                    );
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

    /// Where the app records its crashes.
    #[must_use]
    pub fn crash_dir() -> std::path::PathBuf {
        istmo::path::data_dir().join("crashes")
    }

    /// Records the app's panics for the next diagnostics report; call
    /// once, early in the app's process.
    pub fn record_crashes() {
        acequia_ipc::diagnostics::crash::CrashDir::new(
            Self::crash_dir(),
            "acequia-app",
            env!("CARGO_PKG_VERSION"),
        )
        .install();
    }

    /// Where the app's own settings live.
    #[must_use]
    pub fn settings() -> crate::ui::store::SettingsFile {
        crate::ui::store::SettingsFile::in_dir(istmo::path::data_dir())
    }

    /// The interface's view of istmo's theme preference: dark mode and
    /// the system's text size (the default look without one).
    #[must_use]
    pub fn system_theme(preference: Option<&istmo::plugins::ThemePreference>) -> SystemTheme {
        preference.map_or_else(SystemTheme::default, |p| SystemTheme {
            dark: p.color_scheme == istmo::plugins::ColorScheme::Dark,
            text_scale: p.font_scale,
        })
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
        system: SystemTheme,
        theme_feed: Feed<SystemTheme>,
        links: Feed<String>,
        languages: Vec<String>,
        language_feed: Feed<Vec<String>>,
    ) -> UiConfig {
        UiConfig {
            backend: Self::backend(),
            platform: PlatformHandle(platform),
            form,
            insets,
            insets_feed,
            theme: ThemeMode::System,
            system,
            theme_feed,
            links,
            start: None,
            settings: Self::settings(),
            languages,
            language_feed,
        }
    }

    /// The system's preferred interface languages from istmo's system info
    /// (BCP-47 tags, most preferred first), and a thread per stream that
    /// hands every later change to `send` until it returns `false`.
    /// Runtimes whose native side predates the languages stream publish
    /// only the locale, which then stands in for them. The system's time
    /// zone comes from the same place and is followed here too.
    pub fn system_languages<F>(&self, send: F) -> Vec<String>
    where
        F: Fn(Vec<String>) -> bool + Send + Clone + 'static,
    {
        use istmo::plugins::SystemInfoClient;

        fn read(client: &SystemInfoClient) -> Vec<String> {
            if let Ok(Some(languages)) = client.current_languages() {
                return languages.tags;
            }
            client
                .current_locale()
                .ok()
                .flatten()
                .map(|locale| vec![locale.bcp47])
                .unwrap_or_default()
        }

        let Ok(client) = SystemInfoClient::from_runtime(&self.runtime) else {
            return Vec::new();
        };
        if let Ok(Some(zone)) = client.current_timezone() {
            crate::backend::clock::set_device_zone(&zone.id);
        }
        let zones = client.timezone_stream();
        let follow_zone = move || {
            while let Ok(zone) = zones.recv() {
                crate::backend::clock::set_device_zone(&zone.id);
            }
        };
        let now = read(&client);
        let languages = client.languages_stream();
        let feed = {
            let (client, send) = (client.clone(), send.clone());
            move || {
                while languages.recv().is_ok() {
                    if !send(read(&client)) {
                        return;
                    }
                }
            }
        };
        let locale = client.locale_stream();
        let fallback = move || {
            while locale.recv().is_ok() {
                if !send(read(&client)) {
                    return;
                }
            }
        };
        for (name, run) in [
            (
                "acequia-languages",
                Box::new(feed) as Box<dyn FnOnce() + Send>,
            ),
            ("acequia-locale", Box::new(fallback)),
            ("acequia-time-zone", Box::new(follow_zone)),
        ] {
            if let Err(error) = std::thread::Builder::new().name(name.into()).spawn(run) {
                log::warn!("the system language or time zone is not followed: {error}");
            }
        }
        now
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
