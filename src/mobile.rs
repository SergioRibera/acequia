//! Phone shell: the interface full screen, with the safe-area insets and
//! the theme from istmo.

use std::rc::Rc;

use freya::prelude::*;
use futures_channel::mpsc::unbounded;

use crate::app::{App, root};
use crate::platform::IstmoPlatform;
use crate::ui::shell::Feed;
use crate::ui::theme::{FONT_FAMILY, FONTS, FormFactor, Insets};

/// Insets reported by the OS, or the boards' status bar and home indicator.
fn insets() -> Insets {
    istmo::plugins::SafeArea::acquire()
        .ok()
        .and_then(|s| s.current().ok().flatten())
        .map_or(
            Insets {
                top: 44.,
                bottom: 28.,
            },
            |s| Insets {
                top: s.system_bars.top.max(s.display_cutout.top),
                bottom: s.system_bars.bottom,
            },
        )
}

impl App {
    /// Mobile entry point: the same interface, full screen.
    pub fn run_mobile(self) {
        run(&self);
    }
}

fn run(app: &App) {
    let platform = Rc::new(IstmoPlatform::new(app.runtime()));
    let theme = istmo::plugins::ThemePreferenceClient::from_runtime(app.runtime()).ok();
    let dark = theme
        .as_ref()
        .and_then(|t| t.current().ok().flatten())
        .is_some_and(|t| t.color_scheme == istmo::plugins::ColorScheme::Dark);
    let (theme_tx, theme_rx) = unbounded::<bool>();
    if let Some(theme) = theme {
        let stream = theme.stream();
        let _ = std::thread::Builder::new()
            .name("acequia-theme-feed".into())
            .spawn(move || {
                while let Ok(pref) = stream.recv() {
                    if theme_tx
                        .unbounded_send(pref.color_scheme == istmo::plugins::ColorScheme::Dark)
                        .is_err()
                    {
                        return;
                    }
                }
            });
    }
    let (link_tx, link_rx) = unbounded::<String>();
    if let Ok(deep_links) = istmo::plugins::DeepLinks::from_runtime(app.runtime()) {
        let stream = deep_links.stream();
        let _ = std::thread::Builder::new()
            .name("acequia-links".into())
            .spawn(move || {
                while let Ok(link) = stream.recv() {
                    if link_tx.unbounded_send(link.uri).is_err() {
                        return;
                    }
                }
            });
    }
    let config = app.config(
        platform,
        FormFactor::Phone,
        insets(),
        dark,
        Feed::new(theme_rx),
        Feed::new(link_rx),
    );
    let window = WindowConfig::new(root(config)).with_title("acequia");
    let mut launch_config = LaunchConfig::new().with_window(window);
    for (name, bytes) in FONTS {
        launch_config = launch_config.with_font(name, bytes);
    }
    let launch_config = launch_config.with_default_font(FONT_FAMILY);

    #[cfg(target_os = "android")]
    {
        use winit::event_loop::EventLoop;
        use winit::platform::android::EventLoopBuilderExtAndroid;

        // Freya's default event loop does not carry the `AndroidApp` that
        // `#[istmo::mobile_app]` stashed; build it here and hand it over.
        let Some(android) = istmo::android::android_app() else {
            log::error!("no AndroidApp: #[istmo::mobile_app] must run first");
            return;
        };
        match EventLoop::<NativeEvent>::with_user_event()
            .with_android_app(android)
            .build()
        {
            Ok(event_loop) => launch(launch_config.with_event_loop(event_loop)),
            Err(err) => log::error!("android event loop: {err}"),
        }
    }
    #[cfg(not(target_os = "android"))]
    launch(launch_config);
}
