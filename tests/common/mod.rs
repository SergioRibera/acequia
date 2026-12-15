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

#[cfg(unix)]
pub mod service;

use acequia::backend::mock::{MockBackend, MockConfig};
use acequia::backend::{BackendHandle, Notice};
use acequia::ui::nav::{Route, Tab};
use acequia::ui::shell::{Feed, Platform, PlatformHandle, Root, UiConfig};
use acequia::ui::theme::{FONTS, FormFactor, Insets, ThemeMode};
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

/// Platform services that only record what the interface asked for.
#[derive(Debug, Default)]
pub struct Recorder {
    pub notified: RefCell<Vec<Notice>>,
    pub copied: RefCell<Vec<String>>,
    pub opened: RefCell<Vec<String>>,
    pub shared: RefCell<Vec<String>>,
    pub autostart: Cell<Option<bool>>,
    pub background: Cell<bool>,
    pub dismissed: Cell<u32>,
}

impl Platform for Recorder {
    fn notify(&self, notice: &Notice) {
        self.notified.borrow_mut().push(notice.clone());
    }
    fn copy(&self, text: &str) {
        self.copied.borrow_mut().push(text.to_owned());
    }
    fn open(&self, url: &str) {
        self.opened.borrow_mut().push(url.to_owned());
    }
    fn share(&self, text: &str) {
        self.shared.borrow_mut().push(text.to_owned());
    }
    fn set_autostart(&self, on: bool) {
        self.autostart.set(Some(on));
    }
    fn foreground(&self) -> bool {
        !self.background.get()
    }
    fn dismiss(&self) {
        self.dismissed.set(self.dismissed.get() + 1);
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
}

impl Default for Opts {
    fn default() -> Self {
        Self {
            mock: MockConfig::default(),
            form: FormFactor::Tray,
            dark: false,
            start: None,
            scale: 1.,
        }
    }
}

pub struct Harness {
    pub runner: TestingRunner,
    pub backend: MockBackend,
    pub platform: Rc<Recorder>,
    scale: f64,
    width: f64,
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

    fn build(opts: Opts, backend: MockBackend, handle: BackendHandle) -> Self {
        let platform = Rc::new(Recorder::default());
        let (width, height, insets) = match opts.form {
            FormFactor::Tray => (360., 600., Insets::default()),
            FormFactor::Phone => (
                390.,
                844.,
                Insets {
                    top: 44.,
                    bottom: 28.,
                },
            ),
        };
        let config = UiConfig {
            backend: handle,
            platform: PlatformHandle(platform.clone()),
            form: opts.form,
            insets,
            theme: ThemeMode::System,
            system_dark: opts.dark,
            theme_feed: Feed::none(),
            links: Feed::none(),
            start: opts.start,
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
        };
        harness.settle();
        harness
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
        panic!("«{text}» never appeared; texts: {:?}", self.texts());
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

    /// Writes the current frame to `<SCREENSHOT_DIR>/<name>.png`.
    pub fn shot(&mut self, name: &str) -> PathBuf {
        self.settle();
        let dir = std::env::var("SCREENSHOT_DIR").map_or_else(
            |_| PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("screens"),
            PathBuf::from,
        );
        std::fs::create_dir_all(&dir).expect("screenshot directory");
        let path = dir.join(format!("{name}.png"));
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

    fn locate(&self, text: &str) -> Option<(f64, f64)> {
        self.locate_all(text).first().copied()
    }

    /// Clicks the first text `text`; panics with what is on screen otherwise.
    pub fn click(&mut self, text: &str) {
        let (x, y) = self
            .locate(text)
            .unwrap_or_else(|| panic!("no «{text}» on screen; texts: {:?}", self.texts()));
        self.runner.click_cursor((x, y));
        self.settle();
    }

    /// Clicks the last occurrence of `text` (e.g. the second "Agregar").
    pub fn click_last(&mut self, text: &str) {
        let (x, y) = *self
            .locate_all(text)
            .last()
            .unwrap_or_else(|| panic!("no «{text}» on screen; texts: {:?}", self.texts()));
        self.runner.click_cursor((x, y));
        self.settle();
    }

    /// Clicks the switch on the same line as `text`, at the right edge.
    pub fn click_toggle_of(&mut self, text: &str) {
        let (_, y) = self
            .locate(text)
            .unwrap_or_else(|| panic!("no «{text}» on screen; texts: {:?}", self.texts()));
        let x = (self.width - 46.) * self.scale;
        self.runner.click_cursor((x, y));
        self.settle();
    }

    /// Clicks the trailing action of a stack header (add, more).
    pub fn click_header_action(&mut self) {
        let width = self.width;
        self.click_at(width - 28., 28.);
    }

    /// Clicks at logical coordinates.
    pub fn click_at(&mut self, x: f64, y: f64) {
        self.runner.click_cursor((x * self.scale, y * self.scale));
        self.settle();
    }

    pub fn hover(&mut self, text: &str) {
        let (x, y) = self
            .locate(text)
            .unwrap_or_else(|| panic!("no «{text}» on screen"));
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
