//! Banner, `EmptyState`, Dialog, bottom sheet, floating Snackbar, Verdict,
//! Pill and icon tiles.

use acequia_i18n::t;
use freya::prelude::*;

use super::{Action, Btn, interactive, line, text, use_interaction};
use crate::ui::icons::{Icon, IconName};
use crate::ui::theme::{Palette, use_look};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    Info,
    Success,
    Warning,
    Danger,
}

impl Tone {
    #[must_use]
    pub const fn colors(self, p: Palette) -> (Color, Color) {
        match self {
            Self::Info => (p.info_subtle, p.info),
            Self::Success => (p.success_subtle, p.success),
            Self::Warning => (p.warning_subtle, p.warning),
            Self::Danger => (p.danger_subtle, p.danger),
        }
    }

    #[must_use]
    pub const fn icon(self) -> IconName {
        match self {
            Self::Info => IconName::Info,
            Self::Success => IconName::Check,
            Self::Warning | Self::Danger => IconName::Alert,
        }
    }
}

/// Banner: info, success, warning and danger, with an optional action.
#[derive(Clone, PartialEq)]
pub struct Banner {
    tone: Tone,
    title: String,
    body: String,
    actions: Vec<(String, Action)>,
    icon: Option<IconName>,
}

impl Banner {
    pub fn new(tone: Tone, title: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            tone,
            title: title.into(),
            body: body.into(),
            actions: Vec::new(),
            icon: None,
        }
    }
    /// Adds an action link; a second one sits next to the first ("Más
    /// tarde" after "Corregir").
    #[must_use]
    pub fn action(mut self, label: impl Into<String>, action: impl FnMut() + 'static) -> Self {
        self.actions.push((label.into(), Action::new(action)));
        self
    }
    #[must_use]
    pub const fn icon(mut self, icon: IconName) -> Self {
        self.icon = Some(icon);
        self
    }
}

impl Component for Banner {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let (bg, ink) = self.tone.colors(p);
        // Problems interrupt; information waits its turn.
        let announce = match self.tone {
            Tone::Danger => super::Announce::Assertive,
            Tone::Info | Tone::Success | Tone::Warning => super::Announce::Polite,
        };
        let name = if self.body.is_empty() {
            self.title.clone()
        } else {
            format!("{}. {}", self.title, self.body)
        };
        rect()
            .horizontal()
            .content(Content::flex())
            .width(Size::fill())
            .spacing(10.)
            .padding(12.)
            .corner_radius(10.)
            .background(bg)
            .a11y_role(if announce == super::Announce::Assertive {
                AccessibilityRole::Alert
            } else {
                AccessibilityRole::Status
            })
            .a11y_alt(name)
            .a11y_builder(super::live(announce))
            .child(rect().padding((1., 0., 0., 0.)).child(Icon::new(
                self.icon.unwrap_or_else(|| self.tone.icon()),
                16.,
                ink,
            )))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .spacing(2.)
                    .child(text(self.title.clone(), 13., 600, ink).width(Size::fill()))
                    .maybe(!self.body.is_empty(), |r| {
                        r.child(text(self.body.clone(), 13., 400, p.ink).width(Size::fill()))
                    })
                    .maybe(!self.actions.is_empty(), |r| {
                        let mut links = rect().horizontal().spacing(16.);
                        for (label, action) in self.actions.clone() {
                            links = links.child(TextLink::new(label, ink, action));
                        }
                        r.child(links)
                    }),
            )
    }
}

/// Inline text action ("Ver detalles", "Reintentar ahora").
#[derive(Clone, PartialEq)]
pub struct TextLink {
    label: String,
    color: Color,
    action: Action,
}

impl TextLink {
    pub fn new(label: impl Into<String>, color: Color, action: Action) -> Self {
        Self {
            label: label.into(),
            color,
            action,
        }
    }
}

impl Component for TextLink {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        // On phones the link is a 48 dp target around its text.
        let target = if look.form.is_phone() { 48. } else { 0. };
        let mut el = rect()
            .padding((2., 0.))
            .min_height(Size::px(target))
            .min_width(Size::px(target))
            .main_align(Alignment::center())
            .corner_radius(4.)
            .child(
                text(self.label.clone(), 13., 600, self.color)
                    .maybe(hovered, |l| l.text_decoration(TextDecoration::Underline)),
            );
        if state.keyboard_focused() {
            el = el.shadow(p.focus_ring()).shadow(p.focus_gap());
        }
        interactive(
            el,
            state,
            true,
            AccessibilityRole::Link,
            Some(self.action.clone()),
        )
    }
}

/// Empty states: icon in a circle, title, body and an optional button.
#[derive(Clone, PartialEq)]
pub struct EmptyState {
    icon: IconName,
    title: String,
    body: String,
    button: Option<(String, IconName, Action)>,
}

impl EmptyState {
    pub fn new(icon: IconName, title: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            icon,
            title: title.into(),
            body: body.into(),
            button: None,
        }
    }
    #[must_use]
    pub fn button(
        mut self,
        label: impl Into<String>,
        icon: IconName,
        action: impl FnMut() + 'static,
    ) -> Self {
        self.button = Some((label.into(), icon, Action::new(action)));
        self
    }
}

impl Component for EmptyState {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        rect()
            .width(Size::fill())
            .padding((28., 24.))
            .spacing(8.)
            .cross_align(Alignment::center())
            .background(p.surface)
            .child(
                rect()
                    .width(Size::px(48.))
                    .height(Size::px(48.))
                    .corner_radius(24.)
                    .background(p.sunken)
                    .center()
                    .child(Icon::new(self.icon, 22., p.ink_subtle)),
            )
            .child(rect().height(Size::px(4.)))
            .child(
                text(self.title.clone(), 15., 600, p.ink)
                    .text_align(TextAlign::Center)
                    .width(Size::fill()),
            )
            .child(
                text(self.body.clone(), 13., 400, p.ink_muted)
                    .text_align(TextAlign::Center)
                    .width(Size::fill()),
            )
            .maybe_child(self.button.clone().map(|(label, icon, action)| {
                rect().padding((4., 0., 0., 0.)).child(
                    Btn::new(label)
                        .secondary()
                        .icon(icon)
                        .on_press(move || action.call()),
                )
            }))
    }
}

/// A modal layer: scrim plus a centred dialog (tray) or a draggable
/// bottom sheet (phone, or when `sheet` is asked for).
#[must_use]
pub fn modal(palette: Palette, sheet: bool, on_dismiss: Action, content: Element) -> Element {
    modal_sized(palette, sheet, 312., on_dismiss, content)
}

/// [`modal`] named `label` for assistive technology (the dialog's title).
#[must_use]
pub fn modal_labelled(
    palette: Palette,
    sheet: bool,
    label: String,
    on_dismiss: Action,
    content: Element,
) -> Element {
    layer(palette, sheet, 312., Some(label), on_dismiss, content)
}

/// [`modal`] with the dialog width of the board (312 confirm, 328 approval).
#[must_use]
pub fn modal_sized(
    palette: Palette,
    sheet: bool,
    width: f32,
    on_dismiss: Action,
    content: Element,
) -> Element {
    layer(palette, sheet, width, None, on_dismiss, content)
}

fn layer(
    palette: Palette,
    sheet: bool,
    width: f32,
    label: Option<String>,
    on_dismiss: Action,
    content: Element,
) -> Element {
    if sheet {
        return super::BottomSheet::new(
            rect()
                .width(Size::fill())
                .spacing(16.)
                .child(content)
                .into_element(),
            on_dismiss,
        )
        .label(label)
        .into_element();
    }
    Dialog {
        palette,
        width,
        label,
        on_dismiss,
        content,
    }
    .into_element()
}

/// The centred dialog of [`modal`]: it holds the focus while open (see
/// [`FocusScope`](super::FocusScope)) and Escape closes it.
#[derive(Clone, PartialEq)]
struct Dialog {
    palette: Palette,
    width: f32,
    label: Option<String>,
    on_dismiss: Action,
    content: Element,
}

impl Component for Dialog {
    fn render(&self) -> impl IntoElement {
        let palette = self.palette;
        let scope = super::use_focus_scope();
        let dismiss = self.on_dismiss.clone();
        let keys = scope.clone();
        rect()
            .position(Position::new_global().top(0.).left(0.))
            .layer(Layer::Overlay)
            .width(Size::window_percent(100.))
            .height(Size::window_percent(100.))
            .background(palette.scrim)
            .main_align(Alignment::center())
            .cross_align(Alignment::center())
            .padding(Gaps::new_all(16.))
            .on_global_key_down(move |e: Event<KeyboardEventData>| {
                keys.on_key(&e);
                if e.key == Key::Named(NamedKey::Escape) {
                    dismiss.call();
                }
            })
            .child(
                rect()
                    .width(Size::fill())
                    .max_width(Size::px(self.width))
                    .background(palette.surface)
                    .padding(Gaps::new(20., 20., 16., 20.))
                    .spacing(16.)
                    .corner_radius(CornerRadius::new_all(14.))
                    .border(
                        Border::new()
                            .width(1.)
                            .alignment(BorderAlignment::Inner)
                            .fill(palette.border),
                    )
                    .shadow(palette.elevation(8., 24., 0.2))
                    .a11y_id(scope.id)
                    .a11y_focusable(true)
                    .a11y_role(AccessibilityRole::Dialog)
                    .a11y_alt(
                        self.label
                            .clone()
                            .unwrap_or_else(|| t!("kit-dialog").to_owned()),
                    )
                    .a11y_builder(accesskit::Node::set_modal)
                    .child(self.content.clone()),
            )
    }
}

/// Confirm dialog: title naming the object, body naming the consequence.
#[derive(Clone, PartialEq)]
pub struct ConfirmDialog {
    pub title: String,
    pub body: String,
    pub confirm: String,
    pub danger: bool,
    pub busy: bool,
    pub on_confirm: Action,
    pub on_cancel: Action,
}

impl Component for ConfirmDialog {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let confirm = self.on_confirm.clone();
        let cancel = self.on_cancel.clone();
        let body = rect()
            .width(Size::fill())
            .spacing(16.)
            .child(text(self.title.clone(), 16., 600, p.ink).width(Size::fill()))
            .child(text(self.body.clone(), 14., 400, p.ink_muted).width(Size::fill()))
            .child(
                rect()
                    .horizontal()
                    .width(Size::fill())
                    .main_align(Alignment::end())
                    .spacing(8.)
                    .child(
                        Btn::new(t!("kit-cancel"))
                            .secondary()
                            .on_press(move || cancel.call()),
                    )
                    .child(
                        Btn::new(self.confirm.clone())
                            .kind(if self.danger {
                                super::ButtonKind::Danger
                            } else {
                                super::ButtonKind::Primary
                            })
                            .loading(self.busy)
                            .on_press(move || confirm.call()),
                    ),
            );
        modal_labelled(
            p,
            look.form.is_phone(),
            self.title.clone(),
            self.on_cancel.clone(),
            body.into_element(),
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SnackTone {
    Success,
    Error,
    Info,
    Warning,
    /// Work in progress: a spinner and a verb ("Creando invitación").
    Loading,
}

/// One snackbar message.
#[derive(Clone, PartialEq, Debug)]
pub struct Snack {
    /// Subject: a new snack with the same subject replaces the visible one.
    pub subject: String,
    pub message: String,
    pub tone: SnackTone,
    pub action: Option<(String, Action)>,
}

impl Snack {
    pub fn success(subject: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            subject: subject.into(),
            message: message.into(),
            tone: SnackTone::Success,
            action: None,
        }
    }
    pub fn error(subject: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            tone: SnackTone::Error,
            ..Self::success(subject, message)
        }
    }
    pub fn info(subject: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            tone: SnackTone::Info,
            ..Self::success(subject, message)
        }
    }
    pub fn warning(subject: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            tone: SnackTone::Warning,
            ..Self::success(subject, message)
        }
    }
    pub fn loading(subject: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            tone: SnackTone::Loading,
            ..Self::success(subject, message)
        }
    }
    #[must_use]
    pub fn action(mut self, label: impl Into<String>, action: impl FnMut() + 'static) -> Self {
        self.action = Some((label.into(), Action::new(action)));
        self
    }
}

/// Floating snackbar body (positioned by the shell above the bottom bar).
#[derive(Clone, PartialEq)]
pub struct SnackView {
    pub snack: Snack,
    pub on_dismiss: Action,
    pub hovered: State<bool>,
}

impl Component for SnackView {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let mut hovered = self.hovered;
        let (icon, tint) = match self.snack.tone {
            SnackTone::Success => (IconName::Check, p.toast_accent),
            SnackTone::Error => (IconName::Alert, p.toast_danger),
            SnackTone::Info => (IconName::Info, p.toast_accent),
            SnackTone::Warning => (IconName::Alert, Palette::DARK.warning),
            SnackTone::Loading => (IconName::Loader, p.toast_accent),
        };
        let lead: Element = if self.snack.tone == SnackTone::Loading {
            super::Spinner::new(16., tint).into_element()
        } else {
            Icon::new(icon, 16., tint).into_element()
        };
        let dismiss = self.on_dismiss.clone();
        rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .width(Size::fill())
            .max_width(Size::px(if look.form.is_phone() { 358. } else { 328. }))
            .min_height(Size::px(44.))
            .padding((0., 4., 0., 12.))
            .spacing(10.)
            .corner_radius(10.)
            .background(p.toast)
            .shadow(
                Shadow::new()
                    .y(6.)
                    .blur(20.)
                    .color(p.shadow.with_af32(0.28)),
            )
            .a11y_role(if self.snack.tone == SnackTone::Error {
                AccessibilityRole::Alert
            } else {
                AccessibilityRole::Status
            })
            .a11y_alt(self.snack.message.clone())
            .a11y_builder(super::live(if self.snack.tone == SnackTone::Error {
                super::Announce::Assertive
            } else {
                super::Announce::Polite
            }))
            .on_pointer_enter(move |_| hovered.set(true))
            .on_pointer_leave(move |_| hovered.set(false))
            .on_key_down(move |e: Event<KeyboardEventData>| {
                if e.key == Key::Named(NamedKey::Escape) {
                    dismiss.call();
                }
            })
            .child(lead)
            .child(
                rect()
                    .width(Size::flex(1.))
                    .a11y_builder(super::hidden)
                    .child(
                        text(self.snack.message.clone(), 13., 500, p.toast_ink)
                            .max_lines(2)
                            .width(Size::fill()),
                    ),
            )
            .maybe_child(
                self.snack
                    .action
                    .clone()
                    .map(|(label, action)| SnackAction {
                        label,
                        action,
                        dismiss: self.on_dismiss.clone(),
                    }),
            )
            .maybe(self.snack.action.is_none(), |r| {
                r.child(rect().width(Size::px(10.)))
            })
    }
}

#[derive(Clone, PartialEq)]
struct SnackAction {
    label: String,
    action: Action,
    dismiss: Action,
}

impl Component for SnackAction {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        let action = self.action.clone();
        let dismiss = self.dismiss.clone();
        let target = look.form.target().max(44.);
        let el = rect()
            .min_height(Size::px(target))
            .min_width(Size::px(target))
            .padding((0., 10.))
            .center()
            .corner_radius(8.)
            .background(if hovered {
                p.toast_ink.with_af32(0.08)
            } else {
                Color::TRANSPARENT
            })
            .maybe(state.keyboard_focused(), |r| {
                r.shadow(Shadow::new().spread(2.).color(p.toast_accent))
            })
            .child(line(self.label.clone(), 13., 600, p.toast_accent));
        interactive(
            el,
            state,
            true,
            AccessibilityRole::Button,
            Some(Action::new(move || {
                action.call();
                dismiss.call();
            })),
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PillTone {
    Gain,
    Loss,
    Wait,
    Info,
    Neutral,
}

/// Pill: padding 2 by 8, radius 6, 11/600.
#[must_use]
pub fn pill(label: &str, tone: PillTone, p: Palette) -> Rect {
    let (bg, ink) = match tone {
        PillTone::Gain => (p.success_subtle, p.success),
        PillTone::Loss => (p.danger_subtle, p.danger),
        PillTone::Wait => (p.warning_subtle, p.warning),
        PillTone::Info => (p.info_subtle, p.info),
        PillTone::Neutral => (p.sunken, p.ink_muted),
    };
    rect()
        .padding((2., 8.))
        .corner_radius(6.)
        .background(bg)
        .child(line(label.to_owned(), 11., 600, ink))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TileTone {
    Neutral,
    Accent,
    Info,
    Warning,
    Danger,
    Success,
}

/// 32 px icon tile of result rows.
#[must_use]
pub fn tile(icon: IconName, tone: TileTone, p: Palette) -> Rect {
    let (bg, ink) = match tone {
        TileTone::Neutral => (p.sunken, p.ink_muted),
        TileTone::Accent => (p.accent_subtle, p.accent_ink),
        TileTone::Info => (p.info_subtle, p.info),
        TileTone::Warning => (p.warning_subtle, p.warning),
        TileTone::Danger => (p.danger_subtle, p.danger),
        TileTone::Success => (p.success_subtle, p.success),
    };
    rect()
        .width(Size::px(32.))
        .height(Size::px(32.))
        .corner_radius(8.)
        .background(bg)
        .center()
        .child(Icon::new(icon, 16., ink))
}

/// Verdict block: icon plus title plus body, with a tinted border.
#[must_use]
pub fn verdict(tone: Tone, icon: IconName, title: &str, body: &str, p: Palette) -> Rect {
    let (bg, ink) = tone.colors(p);
    rect()
        .width(Size::fill())
        .padding(12.)
        .spacing(6.)
        .corner_radius(10.)
        .background(bg)
        .border(
            Border::new()
                .width(1.)
                .alignment(BorderAlignment::Inner)
                .fill(ink),
        )
        .a11y_role(AccessibilityRole::Status)
        .a11y_builder(super::live(super::Announce::Polite))
        .child(
            rect()
                .horizontal()
                .spacing(8.)
                .cross_align(Alignment::center())
                .child(Icon::new(icon, 18., ink))
                .child(line(title.to_owned(), 15., 700, ink)),
        )
        .maybe(!body.is_empty(), |r| {
            r.child(text(body.to_owned(), 13., 400, p.ink).width(Size::fill()))
        })
}

/// Informational footnote with a small info icon.
#[must_use]
pub fn note(content: &str, p: Palette) -> Rect {
    rect()
        .horizontal()
        .content(Content::flex())
        .width(Size::fill())
        .spacing(6.)
        .child(
            rect()
                .padding((1., 0., 0., 0.))
                .child(Icon::new(IconName::Info, 14., p.ink_subtle)),
        )
        .child(text(content.to_owned(), 12., 400, p.ink_subtle).width(Size::flex(1.)))
}

/// Loading placeholder for a whole screen body.
#[must_use]
pub fn loading(p: Palette) -> Rect {
    rect()
        .width(Size::fill())
        .height(Size::px(160.))
        .center()
        .a11y_role(AccessibilityRole::ProgressIndicator)
        .a11y_alt(t!("kit-loading").to_owned())
        .a11y_builder(super::busy(true))
        .child(super::Spinner::new(22., p.ink_subtle))
}
