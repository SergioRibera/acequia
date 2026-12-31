//! Root of the interface: providers, event loop, tab shell and overlays.

use std::rc::Rc;
use std::time::Duration;

use freya::prelude::*;
use futures_util::StreamExt;

use crate::backend::{BackendEvent, BackendHandle, Enrollment, Notice, NoticeChannel};
use crate::ui::background::{BackgroundState, BatteryState, Later, NotificationAccess, SystemPage};
use crate::ui::kit::{Action, OnSelect, SnackView, TabBar};
use crate::ui::language::{self, Lang};
use crate::ui::nav::{Nav, Route, Tab};
use crate::ui::screens;
use crate::ui::screens::rules::Draft;
use crate::ui::store::{Saved, SettingsFile, Snacks, Store};
use crate::ui::theme::{FONT_FAMILY, FormFactor, Insets, Look, SystemTheme, ThemeMode};

/// Platform services the interface asks for (istmo plugins in the app,
/// recorders in tests).
pub trait Platform {
    /// Shows an OS notification (design/policy-editor.md 3.4).
    fn notify(&self, notice: &Notice);
    /// Copies text to the clipboard.
    fn copy(&self, text: &str);
    /// Copies a secret (an invite link) to the clipboard, marked sensitive
    /// where the OS supports it so clipboard history, sync and previews
    /// skip it, and cleared after a while if the clipboard still holds it.
    fn copy_secret(&self, text: &str);
    /// Text on the clipboard, for "Pegar".
    fn paste(&self) -> PasteFuture;
    /// A device name made from the one the OS shows for this device, to
    /// prefill J02; `None` when the platform tells none.
    fn device_name(&self) -> Option<String> {
        None
    }
    /// Opens the camera QR scanner (MJ02) and returns the invite link it
    /// read; `Ok(None)` when the person backed out.
    fn scan_invite(&self) -> ScanFuture {
        let scanned = crate::backend::offload::offload("acequia-scan", || {
            crate::backend::links::scan_invite()
        });
        Box::pin(async move {
            scanned
                .await
                .unwrap_or(Err(crate::backend::links::ScanProblem::Unavailable))
        })
    }
    /// Opens a URL or a system settings page.
    fn open(&self, url: &str);
    /// Shares text through the system share sheet.
    fn share(&self, text: &str);
    /// Whether this platform can start the app at login.
    fn autostart_available(&self) -> bool {
        true
    }
    /// Turns start-at-login on or off; resolves once the OS answered.
    fn set_autostart(&self, on: bool) -> PlatformFuture<Result<(), String>>;
    /// While the organization keeps the connection on (`on`), the app is
    /// kept running: started with the system and again whenever it exits.
    /// Off, a keep-alive this set up gives way to the person's own
    /// choice, `start_with_system`; without one nothing changes.
    fn keep_running(
        &self,
        on: bool,
        _start_with_system: bool,
    ) -> PlatformFuture<Result<(), String>> {
        if on {
            self.set_autostart(true)
        } else {
            Box::pin(async { Ok(()) })
        }
    }
    /// Hands a text file to the system share sheet, or the clipboard where
    /// there is no share sheet; resolves with what happened.
    fn export_text(&self, name: &str, text: String) -> PlatformFuture<Result<Exported, String>>;
    /// Asks for a text file and reads it, up to `max` bytes; `None` when
    /// the person backs out.
    fn pick_text(
        &self,
        max: u64,
    ) -> PlatformFuture<Result<Option<crate::backend::PickedText>, crate::backend::PickProblem>>
    {
        log::debug!("no file picker here (up to {max} bytes)");
        Box::pin(async { Err(crate::backend::PickProblem::Unavailable) })
    }
    /// The app's own recorded crashes, newest first, for the diagnostics
    /// report (none where the app records none).
    fn app_crashes(&self) -> Vec<acequia_ipc::diagnostics::CrashReport> {
        Vec::new()
    }
    /// The app's own recent log lines, oldest first, for the diagnostics
    /// report (none where the app keeps none).
    fn app_logs(&self) -> Vec<String> {
        Vec::new()
    }
    /// Whether the app is in front, which decides snackbar or OS notification.
    fn foreground(&self) -> bool;
    /// Hides the tray popover (Escape at a root screen).
    fn dismiss(&self);
    /// The tray popover had the focus and lost it.
    fn focus_lost(&self) {}
    /// Whether the OS may stop the app in the background and offers the
    /// settings against it (Android): the first-connection permission
    /// flow, the "Segundo plano" section of Ajustes and the home banner.
    fn background_controls(&self) -> bool {
        false
    }
    /// Whether the app starts with the system (desktop), as the OS
    /// reports it; `None` where it cannot tell.
    fn autostart(&self) -> Later<Option<bool>> {
        Box::pin(async { None })
    }
    /// What the OS allows the app in the background now. Never shows UI.
    fn background(&self) -> Later<BackgroundState> {
        Box::pin(async { BackgroundState::default() })
    }
    /// Asks for the notification permission when it was never asked
    /// (the system dialog), and answers the state it ends in.
    fn request_notifications(&self) -> Later<NotificationAccess> {
        Box::pin(async { NotificationAccess::NotRequired })
    }
    /// Asks the person to exempt the app from battery optimization (the
    /// system dialog, or the battery page where a vendor removed it) and
    /// answers the state it ends in.
    fn request_battery_exemption(&self) -> Later<BatteryState> {
        Box::pin(async { BatteryState::NotApplicable })
    }
    /// Opens a system settings page.
    fn open_settings(&self, page: SystemPage) {
        log::debug!("no system settings page {page:?} here");
    }
    /// The interface now shows `lang`: what lives outside the window
    /// follows (the tray menu, the phone tunnel's notification).
    fn language_changed(&self, _lang: Lang) {}
}

/// A platform call the UI awaits.
pub type PlatformFuture<T> = std::pin::Pin<Box<dyn std::future::Future<Output = T>>>;

/// Where [`Platform::export_text`] put the text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exported {
    /// The person picked a target in the share sheet.
    Shared,
    /// The person closed the share sheet.
    Dismissed,
    /// Copied to the clipboard (no share sheet on this system).
    Copied,
}

/// What [`Platform::paste`] resolves to: the clipboard's text, if any.
pub type PasteFuture = std::pin::Pin<Box<dyn std::future::Future<Output = Option<String>>>>;

/// What [`Platform::scan_invite`] resolves to.
pub type ScanFuture = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    Option<crate::backend::IncomingInvite>,
                    crate::backend::links::ScanProblem,
                >,
            >,
    >,
>;

/// Shared handle to the [`Platform`].
#[derive(Clone)]
pub struct PlatformHandle(pub Rc<dyn Platform>);

impl PartialEq for PlatformHandle {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

impl std::fmt::Debug for PlatformHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlatformHandle")
    }
}

impl std::ops::Deref for PlatformHandle {
    type Target = dyn Platform;
    fn deref(&self) -> &Self::Target {
        self.0.as_ref()
    }
}

/// How one window of the interface starts.
#[derive(Clone, PartialEq)]
pub struct UiConfig {
    pub backend: BackendHandle,
    pub platform: PlatformHandle,
    pub form: FormFactor,
    pub insets: Insets,
    /// Later changes of the insets (rotation, the keyboard showing).
    pub insets_feed: Feed<Insets>,
    pub theme: ThemeMode,
    /// The OS theme (dark mode, text size) when the window opens.
    pub system: SystemTheme,
    /// Later changes of the OS theme (istmo theme preference).
    pub theme_feed: Feed<SystemTheme>,
    /// `acequia://` links to open (notification taps, tray menu, OS).
    pub links: Feed<String>,
    /// Starting route on the network tab (screenshots and deep links).
    pub start: Option<(Tab, Route)>,
    /// Where the app's own settings (theme, notices, background flags)
    /// are kept across restarts.
    pub settings: SettingsFile,
    /// The system's preferred languages when the window opens (BCP-47
    /// tags, most preferred first; istmo's system info).
    pub languages: Vec<String>,
    /// Later changes of the system's preferred languages.
    pub language_feed: Feed<Vec<String>>,
}

/// Values pushed into the interface from outside (OS theme changes, deep
/// links from notifications and the tray). The root takes the receiver once.
pub struct Feed<T>(pub Rc<std::cell::RefCell<Option<futures_channel::mpsc::UnboundedReceiver<T>>>>);

impl<T> Feed<T> {
    #[must_use]
    pub fn new(rx: futures_channel::mpsc::UnboundedReceiver<T>) -> Self {
        Self(Rc::new(std::cell::RefCell::new(Some(rx))))
    }

    /// A feed nothing writes to.
    #[must_use]
    pub fn none() -> Self {
        Self(Rc::new(std::cell::RefCell::new(None)))
    }

    /// Takes the receiver for as long as the returned lease lives; a
    /// window that closes gives it back, so a window opened again (the
    /// tray reopening the popover) keeps receiving.
    fn lease(&self) -> Option<Lease<T>> {
        let rx = self.0.borrow_mut().take()?;
        Some(Lease {
            feed: self.clone(),
            rx: Some(rx),
        })
    }
}

/// A feed's receiver on loan to one window; returned when dropped.
pub struct Lease<T> {
    feed: Feed<T>,
    rx: Option<futures_channel::mpsc::UnboundedReceiver<T>>,
}

impl<T> Lease<T> {
    #[expect(
        clippy::future_not_send,
        reason = "a lease belongs to one window and is awaited on the UI thread"
    )]
    async fn recv(&mut self) -> Option<T> {
        match self.rx.as_mut() {
            Some(rx) => rx.next().await,
            None => None,
        }
    }
}

impl<T> Drop for Lease<T> {
    fn drop(&mut self) {
        if let Some(rx) = self.rx.take() {
            *self.feed.0.borrow_mut() = Some(rx);
        }
    }
}

impl<T> Clone for Feed<T> {
    fn clone(&self) -> Self {
        Self(Rc::clone(&self.0))
    }
}

impl<T> Default for Feed<T> {
    fn default() -> Self {
        Self::none()
    }
}

impl<T> PartialEq for Feed<T> {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

#[must_use]
pub fn use_platform() -> PlatformHandle {
    use_consume::<PlatformHandle>()
}

/// The platform from context outside of a hook position (inside builders).
fn use_platform_peek() -> PlatformHandle {
    consume_context::<PlatformHandle>()
}

/// The root component.
#[derive(Clone, PartialEq)]
pub struct Root {
    pub config: UiConfig,
}

impl Component for Root {
    fn render(&self) -> impl IntoElement {
        let config = self.config.clone();
        use_provide_context(|| config.backend.clone());
        use_provide_context(|| config.platform.clone());
        let settings_file = config.settings.clone();
        let store = use_provide_context(|| {
            let mut nav = Nav::default();
            if let Some((tab, route)) = config.start.clone() {
                nav.open(tab, route);
            }
            let saved = config.settings.load();
            Store {
                status: State::create(None),
                peers: State::create(None),
                nav: State::create(nav),
                snacks: State::create(Snacks::default()),
                draft: State::create(Draft::default()),
                theme: State::create(saved.theme.unwrap_or(config.theme)),
                settings: State::create(saved.local),
                revision: State::create(0),
                live: State::create(0),
                asked_up: State::create(None),
                join: State::create(Vec::new()),
                invite: State::create(screens::invites::InviteDraft::blank()),
                networks: State::create(None),
                switch: State::create(None),
                switcher: State::create(false),
                confirm_switch: State::create(None),
                sign_in_after: State::create(None),
                held_invite: State::create(None),
                background: State::create(None),
                background_flow: State::create(screens::background::Flow::default()),
                updates: State::create(None),
                unblock: State::create(None),
                integrations: screens::integrations::Drafts::create(),
                dns: screens::dns_rules::Drafts::create(),
            }
        });
        // Every change of the app's own settings is written at once, so
        // they survive the process (phones end it whenever they like).
        let mut last_saved = use_state(|| None::<Saved>);
        use_side_effect(move || {
            let saved = Saved {
                theme: Some(*store.theme.read()),
                local: store.settings.read().clone(),
            };
            if last_saved.peek().as_ref() != Some(&saved) {
                settings_file.save(&saved);
                last_saved.set(Some(saved));
            }
        });
        screens::background::use_background(store, config.platform.clone());
        let initial_languages = config.languages.clone();
        let system_languages = use_state(|| initial_languages);
        let language_feed = config.language_feed.clone();
        use_hook(move || {
            if let Some(mut lease) = language_feed.lease() {
                let mut system_languages = system_languages;
                spawn(async move {
                    while let Some(languages) = lease.recv().await {
                        system_languages.set_if_modified(languages);
                    }
                });
            }
        });
        let lang = store
            .settings
            .read()
            .language
            .resolve(&system_languages.read());
        // Before any child renders, so every text of this pass is in it.
        language::apply(lang);
        let language_platform = config.platform.clone();
        use_side_effect_with_deps(&lang, move |lang| {
            language_platform.language_changed(*lang);
        });
        let initial_system = config.system;
        let system = use_state(|| initial_system);
        let feed = config.theme_feed.clone();
        use_hook(move || {
            if let Some(mut lease) = feed.lease() {
                let mut system = system;
                spawn(async move {
                    while let Some(theme) = lease.recv().await {
                        system.set_if_modified(theme);
                    }
                });
            }
        });
        let text_scale = crate::ui::kit::clamp_scale(system.read().text_scale);
        // Before any child renders, like the language.
        crate::ui::kit::set_text_scale(text_scale);
        let mut look = use_provide_context(|| {
            State::create(Look {
                palette: config.theme.palette(system.peek().dark),
                form: config.form,
                insets: config.insets,
                text_scale,
            })
        });
        let _ = crate::ui::kit::ActiveField::provide();
        let initial_insets = config.insets;
        let insets_state = use_state(|| initial_insets);
        let insets_feed = config.insets_feed.clone();
        use_hook(move || {
            if let Some(mut lease) = insets_feed.lease() {
                let mut insets_state = insets_state;
                spawn(async move {
                    while let Some(insets) = lease.recv().await {
                        insets_state.set_if_modified(insets);
                    }
                });
            }
        });
        let form = config.form;
        use_side_effect(move || {
            let theme = *system.read();
            let palette = store.theme.read().palette(theme.dark);
            look.set_if_modified(Look {
                palette,
                form,
                insets: *insets_state.read(),
                text_scale: crate::ui::kit::clamp_scale(theme.text_scale),
            });
        });
        let insets = *insets_state.read();

        let links = config.links.clone();
        use_hook(move || {
            if let Some(mut lease) = links.lease() {
                spawn(async move {
                    while let Some(link) = lease.recv().await {
                        screens::open_link(store, &link);
                    }
                });
            }
        });
        let focus_platform = config.platform.clone();
        let was_in_front = use_hook(|| Rc::new(std::cell::Cell::new(false)));
        let tray = config.form == FormFactor::Tray;
        let focused = freya::prelude::Platform::get()
            .current_window()
            .is_app_focused;
        let focus_backend = config.backend.clone();
        use_side_effect(move || {
            let in_front = *focused.read();
            // A new window has no focus yet, which is not losing it.
            if was_in_front.replace(in_front) && tray && !in_front {
                focus_platform.focus_lost();
            }
            // Back in front: show what changed meanwhile at once.
            if in_front {
                let backend = focus_backend.clone();
                crate::ui::store::detach(async move { refresh_now(&backend, store, true).await });
            }
        });
        // The organization's lock follows the status, however it arrived
        // (first read, event, refresh): applied once per change.
        let lock_platform = config.platform.clone();
        let applied_lock = use_hook(|| Rc::new(std::cell::Cell::new(None::<bool>)));
        use_side_effect(move || {
            let Some(locked) = store.status.read().as_ref().map(|s| s.locked) else {
                return;
            };
            if applied_lock.get() != Some(locked) {
                applied_lock.set(Some(locked));
                keep_running(&lock_platform, store, locked);
            }
        });
        let backend = config.backend.clone();
        let platform = config.platform;
        use_hook(move || {
            let mut status = store.status;
            let mut peers = store.peers;
            let status_backend = backend.clone();
            let initial_peers = backend.peers();
            let initial_networks = backend.networks();
            let initial_updates = backend.updates();
            let mut networks = store.networks;
            let mut switch = store.switch;
            let mut known_updates = store.updates;
            spawn(async move {
                // The root waits on the first status: keep asking until one
                // arrives instead of showing the loader for good.
                loop {
                    match status_backend.status().await {
                        Ok(s) => {
                            status.set(Some(s));
                            break;
                        }
                        Err(error) => {
                            log::warn!("reading the status failed, retrying: {error}");
                            crate::backend::sleep(std::time::Duration::from_secs(2)).await;
                        }
                    }
                }
                if let Ok(p) = initial_peers.await {
                    peers.set(Some(p));
                }
                if let Ok(n) = initial_networks.await {
                    networks.set(Some(n));
                }
                // An older service, or a phone whose tunnel is off, says
                // nothing about updates.
                if let Ok(updates) = initial_updates.await {
                    known_updates.set(Some(updates));
                }
            });
            spawn(refresh_while_open(backend.clone(), store, focused));
            let mut events = backend.events();
            let mut live = store.live;
            let switcher_backend = backend.clone();
            let refetch_backend = backend.clone();
            spawn(async move {
                while let Some(event) = events.next().await {
                    match event {
                        BackendEvent::Status(s) => {
                            // On phones the tunnel runs in another process
                            // and may not have answered the first reads:
                            // read the networks and peers again until they
                            // arrive.
                            let missing =
                                networks.peek().as_ref().is_none_or(|n| n.list.is_empty());
                            status.set_if_modified(Some(s));
                            *live.write() += 1;
                            if missing {
                                let again = refetch_backend.networks();
                                let again_peers = refetch_backend.peers();
                                crate::ui::store::detach(async move {
                                    if let Ok(n) = again.await
                                        && !n.list.is_empty()
                                    {
                                        networks.set(Some(n));
                                    }
                                    if let Ok(p) = again_peers.await {
                                        peers.set(Some(p));
                                    }
                                });
                            }
                        }
                        BackendEvent::Peers(p) => {
                            peers.set_if_modified(Some(p));
                            *live.write() += 1;
                        }
                        BackendEvent::Approvals(n) => {
                            if let Some(s) = status.write().as_mut() {
                                s.pending_approvals = n;
                            }
                        }
                        BackendEvent::Notice(notice) => deliver(&platform, store, notice),
                        BackendEvent::Updates(updates) => {
                            let mut settings = store.settings;
                            let mut told = settings.peek().clone();
                            if let Some(notice) = screens::updates::news(&mut told, &updates) {
                                settings.set(told);
                                deliver(&platform, store, notice);
                            }
                            known_updates.set(Some(updates));
                        }
                        BackendEvent::Networks(n) => networks.set(Some(n)),
                        BackendEvent::Switch(progress) => switch.set(progress),
                        BackendEvent::Switched { from, to } => {
                            screens::networks::switched(store, &switcher_backend, from, to);
                        }
                    }
                }
            });
        });

        let p = look.read().palette;
        let status = store.status.read().clone();
        let joining = !store.join.read().is_empty();
        let background_flow = store.background_flow.read().is_open();
        let body: Element = match status.as_ref().map(|s| &s.enrollment) {
            _ if joining => screens::join::JoinFlow.into_element(),
            _ if background_flow => screens::background::BackgroundFlow.into_element(),
            None => crate::ui::kit::loading(p).into_element(),
            Some(Enrollment::None) => screens::onboarding::Onboarding.into_element(),
            Some(Enrollment::Pending { device, code }) => screens::onboarding::Waiting {
                device: device.clone(),
                code: code.clone(),
            }
            .into_element(),
            Some(Enrollment::ServiceMissing) => screens::onboarding::ServiceMissing.into_element(),
            Some(Enrollment::Enrolled) => Tabs.into_element(),
        };
        rect()
            .expanded()
            .background(p.ground)
            .color(p.ink)
            .font_family(FONT_FAMILY)
            .content(Content::flex())
            .on_global_key_down(move |e: Event<KeyboardEventData>| {
                if matches!(e.key, Key::Named(NamedKey::BrowserBack | NamedKey::GoBack)) {
                    go_back(store);
                }
            })
            .maybe(insets.top > 0., |r| {
                r.child(
                    rect()
                        .width(Size::fill())
                        .height(Size::px(insets.top))
                        .background(p.ground),
                )
            })
            .child(
                rect()
                    .width(Size::fill())
                    .height(Size::flex(1.))
                    // A new language or text size remounts the screens, so
                    // each one builds its text again; the store keeps where
                    // it was.
                    .key((lang.tag(), text_scale.to_bits()))
                    .child(body),
            )
            .maybe(insets.bottom_clear() > 0., |r| {
                r.child(
                    rect()
                        .width(Size::fill())
                        .height(Size::px(insets.bottom_clear()))
                        .background(p.ground),
                )
            })
            .child(SnackHost)
    }
}

/// How often what the screens show of the device is read again while
/// the window is in front: counters (DNS blocks, peers' paths and round
/// trips) move without the service publishing anything, and an event
/// lost on the way (a tunnel started by the OS, a subscription that was
/// being made again) must not leave the screen behind for good.
const REFRESH_EVERY: Duration = Duration::from_secs(5);

/// The peer list is read every this many refreshes.
const PEERS_EVERY: u32 = 2;

/// Reads the status (and the peers) again every [`REFRESH_EVERY`] while
/// the window is in front. Runs until the window closes.
#[expect(
    clippy::future_not_send,
    reason = "a task of the UI executor, which polls it on the window's thread"
)]
async fn refresh_while_open(backend: BackendHandle, store: Store, focused: State<bool>) {
    let mut tick = 0_u32;
    loop {
        crate::backend::sleep(REFRESH_EVERY).await;
        if !*focused.peek() {
            continue;
        }
        tick = tick.wrapping_add(1);
        refresh_now(&backend, store, tick.is_multiple_of(PEERS_EVERY)).await;
    }
}

/// While the organization keeps the connection on (`locked`), the app is
/// kept running: it starts with the system and again whenever it is
/// closed or killed, and the setting shows locked. Once released, the
/// person's own "start with the system" applies again; their saved
/// choice is never overwritten.
fn keep_running(platform: &PlatformHandle, store: Store, locked: bool) {
    if !platform.autostart_available() {
        return;
    }
    let start_with_system = store.settings.peek().autostart;
    let changed = platform.keep_running(locked, start_with_system);
    crate::ui::store::detach(async move {
        if let Err(error) = changed.await {
            log::warn!("cannot keep the app running ({locked}): {error}");
        }
    });
}

/// Reads the status (and the peers when `with_peers`) again and bumps
/// [`Store::live`] so live screens reload. Nothing happens before the
/// first status or while a toggle follows the connection itself.
#[expect(
    clippy::future_not_send,
    reason = "a task of the UI executor, which polls it on the window's thread"
)]
async fn refresh_now(backend: &BackendHandle, store: Store, with_peers: bool) {
    if store.status.peek().is_none() || store.asked_up.peek().is_some() {
        return;
    }
    let mut status = store.status;
    let mut peers = store.peers;
    let mut live = store.live;
    let read = backend.status();
    let read_peers = with_peers.then(|| backend.peers());
    if let Ok(now) = read.await
        && store.asked_up.peek().is_none()
    {
        status.set_if_modified(Some(now));
    }
    if let Some(read_peers) = read_peers
        && let Ok(now) = read_peers.await
    {
        peers.set_if_modified(Some(now));
    }
    *live.write() += 1;
}

/// Android's back button or gesture: closes what is on top, or goes back
/// one screen. At a root screen it does nothing (the activity stays).
fn go_back(store: Store) {
    if store.background_flow.peek().is_open() {
        screens::background::skip(store);
        return;
    }
    let mut join = store.join;
    if !join.peek().is_empty() {
        join.write().pop();
        return;
    }
    let mut confirm = store.confirm_switch;
    if confirm.peek().is_some() {
        confirm.set(None);
        return;
    }
    let mut switcher = store.switcher;
    if *switcher.peek() {
        switcher.set(false);
        return;
    }
    let enrolled = store
        .status
        .peek()
        .as_ref()
        .is_some_and(|s| s.enrollment == Enrollment::Enrolled);
    let mut nav = store.nav;
    if enrolled {
        nav.write().back();
    } else {
        nav.write().back_onboarding();
    }
}

/// What the interface does for the person while it has no window: a tray
/// app starts without one, and Wayland closes it instead of hiding it.
#[derive(Debug)]
pub struct Unattended {
    platform: PlatformHandle,
    settings: SettingsFile,
    /// The organization's lock as last applied.
    locked: Option<bool>,
}

impl Unattended {
    #[must_use]
    pub const fn new(platform: PlatformHandle, settings: SettingsFile) -> Self {
        Self {
            platform,
            settings,
            locked: None,
        }
    }

    /// The interface handled an event: it may have applied another lock,
    /// so the next one here is applied whatever it says.
    pub const fn yielded(&mut self) {
        self.locked = None;
    }

    /// Follows the organization's lock and tells the person what they have
    /// to know.
    #[expect(
        clippy::future_not_send,
        reason = "runs on the thread of the event loop, like the interface"
    )]
    pub async fn handle(&mut self, event: BackendEvent) {
        match event {
            BackendEvent::Status(status) if self.locked != Some(status.locked) => {
                self.locked = Some(status.locked);
                if !self.platform.autostart_available() {
                    return;
                }
                let start_with_system = self.settings.load().local.autostart;
                let kept = self.platform.keep_running(status.locked, start_with_system);
                if let Err(error) = kept.await {
                    log::warn!("cannot keep the app running ({}): {error}", status.locked);
                }
            }
            BackendEvent::Notice(notice) => self.tell(&notice),
            BackendEvent::Updates(updates) => {
                let mut saved = self.settings.load();
                if let Some(notice) = screens::updates::news(&mut saved.local, &updates) {
                    self.settings.save(&saved);
                    self.tell(&notice);
                }
            }
            BackendEvent::Status(_)
            | BackendEvent::Peers(_)
            | BackendEvent::Approvals(_)
            | BackendEvent::Networks(_)
            | BackendEvent::Switch(_)
            | BackendEvent::Switched { .. } => {}
        }
    }

    fn tell(&self, notice: &Notice) {
        let os = matches!(notice.channel, NoticeChannel::Os | NoticeChannel::Adaptive);
        if os && self.settings.load().local.notifications {
            self.platform.notify(notice);
        }
    }
}

/// OS notification or snackbar, per the notice's channel: adaptive
/// notices go to the OS when the app is in the background.
fn deliver(platform: &PlatformHandle, store: Store, notice: Notice) {
    let os = match notice.channel {
        NoticeChannel::Os => true,
        NoticeChannel::Adaptive => !platform.foreground(),
        NoticeChannel::Tunnel if store.settings.peek().notifications => return,
        NoticeChannel::Tunnel | NoticeChannel::Snackbar => false,
    };
    if os && store.settings.peek().notifications {
        platform.notify(&notice);
        return;
    }
    let mut snack = crate::ui::kit::Snack::info(notice.id.clone(), notice.title.clone());
    if let Some(action) = notice.action.clone() {
        let link = notice.link;
        snack = snack.action(action, move || screens::open_link(store, &link));
    }
    store.snack(snack);
}

/// Tabs: the current screen of the selected tab plus the tab bar.
#[derive(Clone, Copy, PartialEq)]
struct Tabs;

impl Component for Tabs {
    fn render(&self) -> impl IntoElement {
        let store = crate::ui::store::use_store();
        let nav = store.nav.read().clone();
        let status = store.status.read().clone();
        let admin = status.as_ref().and_then(|s| s.admin).is_some();
        let badge = status.as_ref().map_or(0, |s| s.pending_approvals);
        let route = nav.current().clone();
        // The tab bar steps aside while the keyboard is up, so the field
        // being typed in keeps the room above the keyboard.
        let keyboard = crate::ui::theme::use_look().insets.keyboard_up();
        let hides = route.hides_tabs() || keyboard;
        let tabs: Vec<Tab> = if admin {
            vec![Tab::Network, Tab::Dns, Tab::Admin, Tab::Settings]
        } else {
            vec![Tab::Network, Tab::Dns, Tab::Settings]
        };
        let mut nav_state = store.nav;
        let select = OnSelect::new(move |i| {
            if let Some(tab) = tabs.get(i).copied() {
                nav_state.write().select(tab);
            }
        });
        rect()
            .expanded()
            .content(Content::flex())
            .on_global_key_down({
                let platform = crate::ui::shell::use_platform_peek();
                let mut switcher = store.switcher;
                move |e: Event<KeyboardEventData>| {
                    // An open dialog or sheet takes Escape for itself.
                    if e.key != Key::Named(NamedKey::Escape) || crate::ui::kit::modal_open() {
                        return;
                    }
                    if *switcher.peek() {
                        switcher.set(false);
                    } else if !nav_state.write().back() {
                        platform.dismiss();
                    }
                }
            })
            .child(
                rect().width(Size::fill()).height(Size::flex(1.)).child(
                    rect()
                        .expanded()
                        .key(format!("{:?}{}", route, nav.depth()))
                        .child(screens::ScreenHost { route }),
                ),
            )
            .maybe(!hides, |r| {
                r.child(TabBar {
                    selected: nav.tab,
                    admin,
                    badge,
                    on_select: select,
                })
            })
            .maybe(*store.switcher.read(), |r| {
                r.child(screens::networks::SwitcherPanel)
            })
            .maybe(store.confirm_switch.read().is_some(), |r| {
                r.child(screens::networks::ConfirmSwitch)
            })
    }
}

/// Floating snackbar, 12 px above the bottom bar and never in the flow.
#[derive(Clone, Copy, PartialEq)]
struct SnackHost;

impl Component for SnackHost {
    fn render(&self) -> impl IntoElement {
        let store = crate::ui::store::use_store();
        let look = crate::ui::theme::use_look();
        let mut snacks = store.snacks;
        let visible = snacks.read().visible.clone();
        let Some((id, snack)) = visible else {
            return rect().into_element();
        };
        let route = store.nav.read().current().clone();
        let enrolled = store
            .status
            .read()
            .as_ref()
            .is_some_and(|s| s.enrollment == Enrollment::Enrolled);
        let bar = if !enrolled {
            0.
        } else if route.hides_tabs() {
            61.
        } else if look.insets.keyboard_up() {
            0.
        } else {
            57.
        };
        let bottom = bar + 12. + look.insets.bottom_clear();
        rect()
            .position(Position::new_global().bottom(bottom).left(0.))
            .layer(Layer::Overlay)
            .width(Size::window_percent(100.))
            .padding((0., 16.))
            .center()
            .child(
                // Each message is a snackbar of its own, with its own time.
                rect().key(id).width(Size::fill()).child(SnackView {
                    snack,
                    on_dismiss: Action::new(move || snacks.write().dismiss(id)),
                }),
            )
            .into_element()
    }
}
