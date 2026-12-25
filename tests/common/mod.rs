//! Headless harness: the real interface on the mock backend, driven like a
//! person would (clicks, typing, keys) and rendered to PNG.

#![allow(
    dead_code,
    reason = "each test binary uses a different part of the harness"
)]
#![allow(
    unreachable_pub,
    clippy::redundant_pub_crate,
    reason = "shared by several test binaries"
)]

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::Duration;

pub mod a11y;
pub mod lab;
#[cfg(unix)]
pub mod service;

use acequia::backend::mock::{MockBackend, MockConfig};
use acequia::backend::{BackendHandle, Notice};
use acequia::ui::background::{
    BackgroundState, BatteryState, Later, NotificationAccess, SystemPage,
};
use acequia::ui::nav::{Route, Tab};
use acequia::ui::shell::{Feed, Platform, PlatformHandle, Root, UiConfig};
use acequia::ui::store::SettingsFile;
use acequia::ui::theme::{FONTS, FormFactor, Insets, SystemTheme, ThemeMode};
use freya::prelude::*;
use freya_testing::TestingRunner;

macro_rules! text_of {
    ($element:expr) => {
        Label::try_downcast($element)
            .map(|l| l.text.to_string())
            .or_else(|| {
                Paragraph::try_downcast($element)
                    .map(|p| p.spans.iter().map(|s| s.text.as_ref()).collect::<String>())
            })
    };
}

/// Characters beyond ASCII the UI may show: Spanish letters, accents and
/// opening marks.
pub const SPANISH: &str = "áéíóúñüÁÉÍÓÚÑÜ¿¡";

/// The first character of `text` that the UI must never show: anything
/// beyond ASCII but [`SPANISH`]. Arrows, middle dots, bullets, check and
/// cross marks, the ellipsis character, guillemets, typographic dashes
/// and quotes, and emoji are all refused.
#[must_use]
pub fn decorative(text: &str) -> Option<char> {
    text.chars()
        .find(|c| !(c.is_ascii() || SPANISH.contains(*c)))
}

/// Platform services that only record what the interface asked for.
#[derive(Debug, Default)]
pub struct Recorder {
    pub notified: RefCell<Vec<Notice>>,
    pub copied: RefCell<Vec<String>>,
    /// Secrets copied with `copy_secret` (also in `copied`).
    pub secrets: RefCell<Vec<String>>,
    /// What "Pegar" finds on the clipboard.
    pub clipboard: RefCell<Option<String>>,
    /// The device name the OS tells (J02's default).
    pub device_name: RefCell<Option<String>>,
    /// What the QR scanner reads next (`None`: the person backed out).
    pub scanned: RefCell<Option<String>>,
    pub opened: RefCell<Vec<String>>,
    pub shared: RefCell<Vec<String>>,
    pub autostart: Cell<Option<bool>>,
    /// Every `keep_running` asked for: (kept running, start with the
    /// system).
    pub kept: RefCell<Vec<(bool, bool)>>,
    /// The OS refuses autostart changes.
    pub autostart_fails: Cell<bool>,
    /// Text files handed to the share sheet, by name.
    pub exported: RefCell<Vec<(String, String)>>,
    /// The app's own log lines the diagnostics report takes.
    pub app_logs: RefCell<Vec<String>>,
    pub background: Cell<bool>,
    /// What the file picker answers; `None` when the person backs out.
    pub picked:
        RefCell<Option<Result<acequia::backend::PickedText, acequia::backend::PickProblem>>>,
    pub dismissed: Cell<u32>,
    /// What the OS allows in the background; `Some` makes this an Android
    /// phone with background controls.
    pub allowed: Cell<Option<BackgroundState>>,
    /// What the notification permission dialog answers.
    pub notification_answer: Cell<NotificationAccess>,
    /// What the battery exemption dialog answers.
    pub battery_answer: Cell<BatteryState>,
    /// System settings pages opened.
    pub settings_opened: RefCell<Vec<SystemPage>>,
}

impl Platform for Recorder {
    fn notify(&self, notice: &Notice) {
        self.notified.borrow_mut().push(notice.clone());
    }
    fn copy(&self, text: &str) {
        self.copied.borrow_mut().push(text.to_owned());
    }
    fn copy_secret(&self, text: &str) {
        self.secrets.borrow_mut().push(text.to_owned());
        self.copy(text);
    }
    fn paste(&self) -> acequia::ui::shell::PasteFuture {
        let text = self.clipboard.borrow().clone();
        Box::pin(async move { text })
    }
    fn device_name(&self) -> Option<String> {
        self.device_name.borrow().clone()
    }
    fn scan_invite(&self) -> acequia::ui::shell::ScanFuture {
        let scanned = self.scanned.borrow_mut().take();
        Box::pin(async move {
            Ok(scanned.and_then(|link| acequia::backend::IncomingInvite::from_uri(link, None)))
        })
    }
    fn open(&self, url: &str) {
        self.opened.borrow_mut().push(url.to_owned());
    }
    fn share(&self, text: &str) {
        self.shared.borrow_mut().push(text.to_owned());
    }
    fn set_autostart(&self, on: bool) -> acequia::ui::shell::PlatformFuture<Result<(), String>> {
        if self.autostart_fails.get() {
            return Box::pin(async { Err("el sistema lo rechazó".to_owned()) });
        }
        self.autostart.set(Some(on));
        Box::pin(async { Ok(()) })
    }
    fn keep_running(
        &self,
        on: bool,
        start_with_system: bool,
    ) -> acequia::ui::shell::PlatformFuture<Result<(), String>> {
        self.kept.borrow_mut().push((on, start_with_system));
        Box::pin(async { Ok(()) })
    }
    fn export_text(
        &self,
        name: &str,
        text: String,
    ) -> acequia::ui::shell::PlatformFuture<Result<acequia::ui::shell::Exported, String>> {
        self.exported.borrow_mut().push((name.to_owned(), text));
        Box::pin(async { Ok(acequia::ui::shell::Exported::Shared) })
    }
    fn pick_text(
        &self,
        _max: u64,
    ) -> acequia::ui::shell::PlatformFuture<
        Result<Option<acequia::backend::PickedText>, acequia::backend::PickProblem>,
    > {
        let picked = self.picked.borrow().clone().transpose();
        Box::pin(async move { picked })
    }
    fn app_logs(&self) -> Vec<String> {
        self.app_logs.borrow().clone()
    }
    fn foreground(&self) -> bool {
        !self.background.get()
    }
    fn dismiss(&self) {
        self.dismissed.set(self.dismissed.get() + 1);
    }
    fn background_controls(&self) -> bool {
        self.allowed.get().is_some()
    }
    fn background(&self) -> Later<BackgroundState> {
        let state = self.allowed.get().unwrap_or_default();
        Box::pin(async move { state })
    }
    fn request_notifications(&self) -> Later<NotificationAccess> {
        let answer = self.notification_answer.get();
        if let Some(mut state) = self.allowed.get() {
            state.notifications = answer;
            self.allowed.set(Some(state));
        }
        Box::pin(async move { answer })
    }
    fn request_battery_exemption(&self) -> Later<BatteryState> {
        let answer = self.battery_answer.get();
        if let Some(mut state) = self.allowed.get() {
            state.battery = answer;
            self.allowed.set(Some(state));
        }
        Box::pin(async move { answer })
    }
    fn open_settings(&self, page: SystemPage) {
        self.settings_opened.borrow_mut().push(page);
    }
}

/// How to start one test window.
#[derive(Clone)]
pub struct Opts {
    pub mock: MockConfig,
    pub form: FormFactor,
    pub dark: bool,
    pub start: Option<(Tab, Route)>,
    pub scale: f64,
    /// Links the OS hands over at start (deep links, notification taps).
    pub links: Vec<String>,
    /// Where the app's own settings live (nowhere by default).
    pub settings: SettingsFile,
    /// What the OS allows in the background; `Some` makes the window an
    /// Android phone with background controls.
    pub allowed: Option<BackgroundState>,
    /// The system's preferred languages (Spanish: the boards' copy).
    pub languages: Vec<String>,
    /// The system's text scale (1: the boards' sizes).
    pub text_scale: f32,
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            mock: MockConfig::default(),
            form: FormFactor::Tray,
            dark: false,
            start: None,
            scale: 1.,
            links: Vec::new(),
            settings: SettingsFile::default(),
            allowed: None,
            languages: vec!["es-AR".to_owned()],
            text_scale: 1.,
        }
    }
}

/// Texts on screen and their top-left corners, in logical pixels.
pub type Frame = Vec<(String, f64, f64)>;

pub struct Harness {
    pub runner: TestingRunner,
    pub backend: MockBackend,
    pub platform: Rc<Recorder>,
    scale: f64,
    width: f64,
    height: f64,
    link_tx: Option<futures_channel::mpsc::UnboundedSender<String>>,
    insets_tx: futures_channel::mpsc::UnboundedSender<Insets>,
    /// The insets the window started with.
    pub insets: Insets,
}

impl Harness {
    pub fn new(opts: Opts) -> Self {
        Self::with(opts, |_| {})
    }

    /// Builds the window after `setup` tweaks the mock.
    pub fn with(opts: Opts, setup: impl FnOnce(&MockBackend)) -> Self {
        let backend = MockBackend::new(opts.mock);
        setup(&backend);
        let handle = BackendHandle(Rc::new(backend.clone()));
        Self::build(opts, backend, handle)
    }

    /// Builds the window on another backend (the real IPC one); `backend`
    /// stays an untouched mock.
    pub fn with_backend(opts: Opts, handle: BackendHandle) -> Self {
        let backend = MockBackend::new(opts.mock);
        Self::build(opts, backend, handle)
    }

    /// Builds the window on the mock with other platform services (the
    /// istmo-backed ones over a test runtime); `platform` stays an unused
    /// recorder.
    pub fn with_platform(opts: Opts, services: PlatformHandle) -> Self {
        let backend = MockBackend::new(opts.mock);
        let handle = BackendHandle(Rc::new(backend.clone()));
        Self::build_on(opts, backend, handle, Some(services))
    }

    fn build(opts: Opts, backend: MockBackend, handle: BackendHandle) -> Self {
        Self::build_on(opts, backend, handle, None)
    }

    /// Builds the window on the mock and records where every text sits in
    /// each of its first `frames` frames, before anything settles.
    pub fn recorded(opts: Opts, frames: usize) -> (Self, Vec<Frame>) {
        let backend = MockBackend::new(opts.mock);
        let handle = BackendHandle(Rc::new(backend.clone()));
        let mut recorded = Vec::new();
        let harness = Self::build_with(opts, backend, handle, None, Some((frames, &mut recorded)));
        (harness, recorded)
    }

    /// Where every drawn text is now, in logical pixels: subtrees hidden
    /// from assistive technology (not drawn yet) are left out.
    pub fn frame(&self) -> Frame {
        fn walk(node: &freya_testing::TestingNode, scale: f64, out: &mut Frame) {
            let element = node.element();
            let mut builder = element.accessibility().builder.clone();
            element.finish_accessibility(&mut builder);
            if builder.is_hidden() {
                return;
            }
            if let Some(text) = text_of!(element.as_ref()) {
                let area = node.layout().area;
                out.push((
                    text,
                    f64::from(area.min_x()) / scale,
                    f64::from(area.min_y()) / scale,
                ));
            }
            for child in &node.children() {
                walk(child, scale, out);
            }
        }
        let mut out = Vec::new();
        if let Some(root) = self.runner.find(|node, _| Some(node)) {
            walk(&root, self.scale, &mut out);
        }
        out
    }

    fn build_on(
        opts: Opts,
        backend: MockBackend,
        handle: BackendHandle,
        services: Option<PlatformHandle>,
    ) -> Self {
        Self::build_with(opts, backend, handle, services, None)
    }

    fn build_with(
        opts: Opts,
        backend: MockBackend,
        handle: BackendHandle,
        services: Option<PlatformHandle>,
        record: Option<(usize, &mut Vec<Frame>)>,
    ) -> Self {
        let platform = Rc::new(Recorder::default());
        platform.allowed.set(opts.allowed);
        let services = services.unwrap_or_else(|| PlatformHandle(platform.clone()));
        let (width, height, insets) = match opts.form {
            FormFactor::Tray => (360., 600., Insets::default()),
            FormFactor::Phone => (
                390.,
                844.,
                Insets {
                    top: 44.,
                    bottom: 28.,
                    keyboard: 0.,
                },
            ),
        };
        let (link_tx, link_rx) = futures_channel::mpsc::unbounded();
        let (insets_tx, insets_rx) = futures_channel::mpsc::unbounded();
        for link in &opts.links {
            let _ = link_tx.unbounded_send(link.clone());
        }
        let config = UiConfig {
            backend: handle,
            platform: services,
            form: opts.form,
            insets,
            insets_feed: Feed::new(insets_rx),
            theme: ThemeMode::System,
            system: SystemTheme {
                dark: opts.dark,
                text_scale: opts.text_scale,
            },
            theme_feed: Feed::none(),
            links: Feed::new(link_rx),
            start: opts.start,
            settings: opts.settings.clone(),
            languages: opts.languages.clone(),
            language_feed: Feed::none(),
        };
        let scale = opts.scale;
        #[expect(clippy::cast_possible_truncation, reason = "scales are 1 or 2")]
        let physical = (width * scale as f32, height * scale as f32);
        let (mut runner, ()) = TestingRunner::new(
            move || Root {
                config: config.clone(),
            },
            physical.into(),
            |_| {},
            scale,
        );
        for (name, bytes) in FONTS {
            runner.set_fonts(HashMap::from([(name, bytes)]));
        }
        runner.set_default_fonts(&["Inter".into()]);
        let mut harness = Self {
            runner,
            backend,
            platform,
            scale,
            width: f64::from(width),
            height: f64::from(height),
            link_tx: None,
            insets_tx,
            insets,
        };
        if let Some((frames, out)) = record {
            for _ in 0..frames {
                harness.runner.poll_n(Duration::from_millis(1), 1);
                out.push(harness.frame());
            }
        }
        harness.settle();
        harness.link_tx = Some(link_tx);
        harness.settle();
        harness
    }

    /// The OS hands the app a link while it runs (a tapped invite link).
    pub fn open_link(&mut self, link: &str) {
        if let Some(tx) = &self.link_tx {
            let _ = tx.unbounded_send(link.to_owned());
        }
        self.settle();
    }

    /// The OS reports new insets (the keyboard showing or hiding).
    pub fn set_insets(&mut self, insets: Insets) {
        let _ = self.insets_tx.unbounded_send(insets);
        self.settle();
    }

    /// Every text on screen must be free of decorative characters.
    pub fn assert_no_glyphs(&self, board: &str) {
        for text in self.texts() {
            if let Some(c) = decorative(&text) {
                panic!(
                    "{board}: decorative character {c:?} (U+{:04X}) in {text:?}",
                    c as u32
                );
            }
        }
    }

    /// Waits real time until `text` is on screen (up to 10 s), for
    /// backends that answer from another process or thread.
    pub fn wait_for(&mut self, text: &str) {
        for _ in 0..500 {
            if self.has(text) {
                return;
            }
            self.wait(20);
        }
        panic!("{text} never appeared; texts: {:?}", self.texts());
    }

    /// Lets spawned tasks and layout run to completion.
    pub fn settle(&mut self) {
        self.runner.poll_n(Duration::from_millis(1), 12);
    }

    /// Waits real time (latency injection, snackbar timers).
    pub fn wait(&mut self, ms: u64) {
        self.runner
            .poll(Duration::from_millis(4), Duration::from_millis(ms));
    }

    /// Fails when a child of a row that centers its children is off the
    /// row's middle: a row with a minimum height centers them in its
    /// natural height, so they stick to its top.
    pub fn assert_rows_centered(&self, board: &str) {
        fn walk(node: &freya_testing::TestingNode, out: &mut Vec<String>) {
            out.extend(text_of!(node.element().as_ref()));
            for child in node.children() {
                walk(&child, out);
            }
        }
        let off = self.runner.find_many(|node, element| {
            let row = Rect::try_downcast(element)?;
            let layout = &row.layout.layout;
            if layout.direction != Direction::Horizontal
                || layout.cross_alignment != Alignment::Center
                // Its lines are centered each on its own.
                || layout.content.is_wrap()
                || !node.is_visible()
            {
                return None;
            }
            let inner = node.layout().inner_area;
            let middle = inner.min_y() + inner.height() / 2.;
            let worst = node
                .children()
                .iter()
                .map(|child| {
                    let area = child.layout().area;
                    area.min_y() + area.height() / 2. - middle
                })
                .fold(
                    0_f32,
                    |worst, off| {
                        if off.abs() > worst.abs() { off } else { worst }
                    },
                );
            (worst.abs() > 1.).then(|| {
                let mut texts = Vec::new();
                walk(&node, &mut texts);
                format!("{worst} px: {texts:?}")
            })
        });
        assert!(off.is_empty(), "{board}: rows off their middle: {off:#?}");
    }

    /// Writes the current frame to `<SCREENSHOT_DIR>/<name>.png`.
    pub fn shot(&mut self, name: &str) -> PathBuf {
        self.settle();
        let announces = self.runner.find(|_, element| {
            let role = element.accessibility().builder.role();
            matches!(role, AccessibilityRole::Status | AccessibilityRole::Alert).then_some(())
        });
        if announces.is_some() {
            // A snackbar rises into place.
            self.wait(260);
        }
        self.assert_no_glyphs(name);
        self.assert_rows_centered(name);
        // TEXTS_DIR keeps the texts of each board, to compare with Penpot.
        if let Ok(dir) = std::env::var("TEXTS_DIR") {
            let _ = std::fs::create_dir_all(&dir);
            let _ = std::fs::write(
                PathBuf::from(dir).join(format!("{name}.txt")),
                self.texts().join("\n"),
            );
        }
        let dir = std::env::var("SCREENSHOT_DIR").map_or_else(
            |_| PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("screens"),
            PathBuf::from,
        );
        let path = dir.join(format!("{name}.png"));
        std::fs::create_dir_all(path.parent().unwrap_or(&dir)).expect("screenshot directory");
        self.runner.render_to_file(&path);
        path
    }

    /// Every text on screen (labels and paragraphs), in tree order.
    pub fn texts(&self) -> Vec<String> {
        self.runner.find_many(|_, element| text_of!(element))
    }

    pub fn has(&self, text: &str) -> bool {
        self.texts().iter().any(|t| t == text)
    }

    /// Whether some text contains `part`, ignoring case.
    pub fn has_part(&self, part: &str) -> bool {
        let part = part.to_lowercase();
        self.texts()
            .iter()
            .any(|t| t.to_lowercase().contains(&part))
    }

    /// Centres of the texts equal to `text`, in physical pixels.
    fn locate_all(&self, text: &str) -> Vec<(f64, f64)> {
        self.runner.find_many(|node, element| {
            (text_of!(element)? == text).then(|| {
                let area = node.layout().area;
                (f64::from(area.center().x), f64::from(area.center().y))
            })
        })
    }

    fn locate(&mut self, text: &str) -> Option<(f64, f64)> {
        // A screen fed by a spawned task may need a few more frames.
        for _ in 0..20 {
            if let Some(found) = self.locate_all(text).first().copied() {
                return Some(found);
            }
            self.settle();
        }
        None
    }

    /// Clicks the first text `text`; panics with what is on screen otherwise.
    pub fn click(&mut self, text: &str) {
        let (x, y) = self
            .locate(text)
            .unwrap_or_else(|| panic!("no {text} on screen; texts: {:?}", self.texts()));
        self.runner.click_cursor((x, y));
        self.settle();
    }

    /// Clicks the last occurrence of `text` (e.g. the second "Agregar").
    pub fn click_last(&mut self, text: &str) {
        let (x, y) = *self
            .locate_all(text)
            .last()
            .unwrap_or_else(|| panic!("no {text} on screen; texts: {:?}", self.texts()));
        self.runner.click_cursor((x, y));
        self.settle();
    }

    /// Scrolls until `text` is clear of the header and of the bars below.
    pub fn reveal(&mut self, text: &str) {
        for _ in 0..12 {
            let (_, y) = self.position(text);
            if y < 100. {
                self.scroll(180., 300., 100.);
            } else if y > self.height - 160. {
                self.scroll(180., 300., -100.);
            } else {
                return;
            }
        }
    }

    /// Clicks the switch on the same line as `text`, at the right edge.
    pub fn click_toggle_of(&mut self, text: &str) {
        let (_, y) = self
            .locate(text)
            .unwrap_or_else(|| panic!("no {text} on screen; texts: {:?}", self.texts()));
        let x = (self.width - 46.) * self.scale;
        self.runner.click_cursor((x, y));
        self.settle();
    }

    /// Clicks the switch of a result row by its name.
    pub fn click_result_toggle(&mut self, text: &str) {
        let (_, y) = self.position(text);
        // The switch is centred on the row: under the name, whose detail
        // takes one line or two.
        self.click_at(self.width - 46., y + 13.);
    }

    /// Clicks the trailing action of a stack header (add, more).
    pub fn click_header_action(&mut self) {
        let width = self.width;
        let top = f64::from(self.insets.top);
        self.click_at(width - 28., top + 28.);
    }

    /// Centre of the first text `text`, in logical pixels.
    pub fn position(&mut self, text: &str) -> (f64, f64) {
        let (x, y) = self
            .locate(text)
            .unwrap_or_else(|| panic!("no {text} on screen; texts: {:?}", self.texts()));
        (x / self.scale, y / self.scale)
    }

    /// A finger presses at `from` (logical pixels), moves by `dy` in
    /// `steps` moves `step_ms` apart and lifts.
    pub fn drag_touch(&mut self, from: (f64, f64), dy: f64, steps: u32, step_ms: u64) {
        let s = self.scale;
        let (x, y) = from;
        self.runner.press_touch((x * s, y * s));
        self.settle();
        for i in 1..=steps {
            let at = y + dy * f64::from(i) / f64::from(steps);
            self.runner.move_touch((x * s, at * s));
            self.wait(step_ms);
        }
        self.runner.release_touch((x * s, (y + dy) * s));
        self.settle();
    }

    /// Drags with the mouse by (`dx`, `dy`) logical pixels in `steps`
    /// moves, `step_ms` apart, and lets go.
    pub fn drag_mouse(&mut self, from: (f64, f64), by: (f64, f64), steps: u32, step_ms: u64) {
        let s = self.scale;
        let (x, y) = from;
        self.runner.move_cursor((x * s, y * s));
        self.runner.press_cursor((x * s, y * s));
        for i in 1..=steps {
            let part = f64::from(i) / f64::from(steps);
            self.runner
                .move_cursor((by.0.mul_add(part, x) * s, by.1.mul_add(part, y) * s));
            self.wait(step_ms);
        }
        self.runner.release_cursor(((x + by.0) * s, (y + by.1) * s));
        self.settle();
    }

    /// Clicks at logical coordinates.
    pub fn click_at(&mut self, x: f64, y: f64) {
        self.runner.click_cursor((x * self.scale, y * self.scale));
        self.settle();
    }

    /// Clicks the first text containing `part`.
    pub fn click_part(&mut self, part: &str) {
        let target = self
            .texts()
            .into_iter()
            .find(|t| t.contains(part))
            .unwrap_or_else(|| panic!("nothing contains {part:?}; texts: {:?}", self.texts()));
        self.click(&target);
    }

    pub fn hover(&mut self, text: &str) {
        let (x, y) = self
            .locate(text)
            .unwrap_or_else(|| panic!("no {text} on screen"));
        self.runner.move_cursor((x, y));
        self.settle();
    }

    pub fn type_text(&mut self, text: &str) {
        for c in text.chars() {
            self.runner.write_text(c);
        }
        self.settle();
    }

    pub fn key(&mut self, key: Key) {
        self.runner.press_key(key);
        self.settle();
    }

    pub fn tab(&mut self) {
        self.key(Key::Named(NamedKey::Tab));
    }

    pub fn scroll(&mut self, x: f64, y: f64, dy: f64) {
        self.runner
            .scroll((x * self.scale, y * self.scale), (0., dy));
        self.settle();
    }
}
