//! Phone shell: the interface full screen, with the safe-area insets,
//! the theme and the languages from istmo.

use std::rc::Rc;

use freya::prelude::*;

use crate::app::{App, root};
use crate::backend::offload::ui_channel;
use crate::platform::IstmoPlatform;
use crate::ui::shell::Feed;
use crate::ui::theme::{FONT_FAMILY, FONTS, FormFactor, Insets};

/// What the OS reports, in logical pixels.
const fn insets_of(s: istmo::plugins::SafeAreaInsets) -> Insets {
    let padding = s.padding();
    Insets {
        top: padding.top,
        bottom: padding.bottom,
        keyboard: s.ime.bottom,
    }
}

/// Insets until the OS reports them: none on Android, whose activity
/// publishes them before the first frame; the boards' status bar and home
/// indicator elsewhere.
const UNREPORTED: Insets = if cfg!(target_os = "android") {
    Insets {
        top: 0.,
        bottom: 0.,
        keyboard: 0.,
    }
} else {
    Insets {
        top: 44.,
        bottom: 28.,
        keyboard: 0.,
    }
};

/// The insets now, and every later change (bars, rotation, the keyboard's
/// animation) as a feed.
fn follow_insets() -> (Insets, Feed<Insets>) {
    let Ok(safe_area) = istmo::plugins::SafeArea::acquire() else {
        return (UNREPORTED, Feed::none());
    };
    let now = safe_area
        .current()
        .ok()
        .flatten()
        .map_or(UNREPORTED, insets_of);
    let (tx, rx) = ui_channel::<Insets>();
    let stream = safe_area.stream();
    let _ = std::thread::Builder::new()
        .name("acequia-insets".into())
        .spawn(move || {
            while let Ok(s) = stream.recv() {
                if tx.send(insets_of(s)).is_err() {
                    return;
                }
            }
        });
    (now, Feed::new(rx))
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
    // Dark mode and the text size (Android's font scale) follow the OS.
    let system = App::system_theme(
        theme
            .as_ref()
            .and_then(|t| t.current().ok().flatten())
            .as_ref(),
    );
    let (theme_tx, theme_rx) = ui_channel::<crate::ui::theme::SystemTheme>();
    if let Some(theme) = theme {
        let stream = theme.stream();
        let _ = std::thread::Builder::new()
            .name("acequia-theme-feed".into())
            .spawn(move || {
                while let Ok(pref) = stream.recv() {
                    if theme_tx.send(App::system_theme(Some(&pref))).is_err() {
                        return;
                    }
                }
            });
    }
    let (link_tx, link_rx) = ui_channel::<String>();
    if let Ok(deep_links) = istmo::plugins::DeepLinks::from_runtime(app.runtime()) {
        let stream = deep_links.stream();
        let _ = std::thread::Builder::new()
            .name("acequia-links".into())
            .spawn(move || {
                while let Ok(link) = stream.recv() {
                    if link_tx.send(link.uri).is_err() {
                        return;
                    }
                }
            });
    }
    // The interface languages of the system (or of this app, Android 13+).
    let (language_tx, language_rx) = ui_channel::<Vec<String>>();
    let languages = app.system_languages(move |languages| language_tx.send(languages).is_ok());
    let (insets, insets_feed) = follow_insets();
    let config = app.config(
        platform,
        FormFactor::Phone,
        insets,
        insets_feed,
        system,
        Feed::new(theme_rx),
        Feed::new(link_rx),
        languages,
        Feed::new(language_rx),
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
            Ok(event_loop) => {
                install_ui_wake(&event_loop);
                soft_keyboard::follow(app.runtime(), &event_loop);
                launch(launch_config.with_event_loop(event_loop));
            }
            Err(err) => log::error!("android event loop: {err}"),
        }
    }
    #[cfg(not(target_os = "android"))]
    launch(launch_config);
}

/// Results of worker threads also ask the window to poll its tasks, the
/// same event Freya's own task wakes send (`PollRunner`). Android has one
/// window, whose id is the same for every window winit makes there.
#[cfg(target_os = "android")]
fn install_ui_wake(event_loop: &winit::event_loop::EventLoop<NativeEvent>) {
    use freya_winit::renderer::{NativeWindowEvent, NativeWindowEventAction};

    let proxy = event_loop.create_proxy();
    crate::backend::offload::set_ui_wake(move || {
        let _ = proxy.send_event(NativeEvent::Window(NativeWindowEvent {
            window_id: winit::window::WindowId::from(0),
            action: NativeWindowEventAction::PollRunner,
        }));
    });
}

/// Hands the on-screen keyboard's edits ([`crate::soft_keyboard`]) to the
/// window from a thread of its own.
#[cfg(target_os = "android")]
mod soft_keyboard {
    use std::sync::Arc;

    use freya::prelude::{Code, Key, Modifiers};
    use freya_core::integration::{KeyboardEventName, PlatformEvent};
    use freya_winit::renderer::{NativeEvent, NativeWindowEvent, NativeWindowEventAction};
    use istmo::Runtime;
    use winit::event_loop::{EventLoop, EventLoopProxy};

    use crate::soft_keyboard::{CAPACITY, CHANNEL, Edit};

    pub(super) fn follow(runtime: &Arc<Runtime>, event_loop: &EventLoop<NativeEvent>) {
        let edits = runtime.early_events().queue(CHANNEL, CAPACITY).subscribe();
        let proxy = event_loop.create_proxy();
        let _ = std::thread::Builder::new()
            .name("acequia-soft-keyboard".into())
            .spawn(move || {
                while let Ok(bytes) = edits.recv() {
                    let Some(edit) = Edit::decode(&bytes) else {
                        log::warn!("soft keyboard: malformed edit ignored");
                        continue;
                    };
                    for (key, code) in edit.keys() {
                        if !press(&proxy, &key, code) {
                            return;
                        }
                    }
                }
            });
    }

    /// Key down then key up; false once the window is gone.
    fn press(proxy: &EventLoopProxy<NativeEvent>, key: &Key, code: Code) -> bool {
        [KeyboardEventName::KeyDown, KeyboardEventName::KeyUp]
            .into_iter()
            .all(|name| {
                proxy
                    .send_event(NativeEvent::Window(NativeWindowEvent {
                        window_id: winit::window::WindowId::from(0),
                        action: NativeWindowEventAction::PlatformEvent(PlatformEvent::Keyboard {
                            name,
                            key: key.clone(),
                            code,
                            modifiers: Modifiers::empty(),
                        }),
                    }))
                    .is_ok()
            })
    }
}
