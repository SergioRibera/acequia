//! Banner, `EmptyState`, Dialog, bottom sheet, floating Snackbar, Verdict,
//! Pill and icon tiles.

use std::time::{Duration, Instant};

use acequia_i18n::t;
use freya::animation::{
    AnimNum, Ease, Function, OnChange, OnCreation, use_animation_with_dependencies,
};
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
        let look = use_look();
        let p = look.palette;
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
                        // The links' targets on phones reach into the text
                        // above and the padding below.
                        let reach = if look.form.is_phone() { -14. } else { 0. };
                        let mut links = rect().horizontal().spacing(16.).margin((reach, 0.));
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
        let pad = if look.form.is_phone() { 16. } else { 2. };
        let mut el = rect().padding((pad, 0.)).corner_radius(4.).child(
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
        super::card(p)
            .padding((28., 24.))
            .spacing(8.)
            .cross_align(Alignment::center())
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

/// Movement before a press on the snackbar becomes a drag.
const SNACK_SLOP: f32 = 6.;

/// Release speed (logical pixels per second) that throws it away.
const SNACK_FLING: f32 = 600.;

/// Share of its width it is dragged sideways to go.
const SNACK_FAR: f32 = 0.35;

/// How far down it is dragged to go.
const SNACK_DOWN: f32 = 28.;

/// Where it comes from and leaves to when nobody drags it.
const SNACK_RISE: f32 = 28.;

/// Length of its moves.
const SNACK_MS: u64 = 200;

/// How often it looks at whether its time is over.
const SNACK_TICK: Duration = Duration::from_millis(100);

/// Where the snackbar is, from its resting place.
#[derive(Clone, Copy, PartialEq, Debug, Default)]
struct Shift {
    x: f32,
    y: f32,
}

impl Shift {
    /// How much of it is seen, for a snackbar `width` wide.
    fn opacity(self, width: f32) -> f32 {
        let side = self.x.abs() / width.max(1.);
        let down = self.y.max(0.) / SNACK_RISE;
        (1. - side.max(down)).clamp(0., 1.)
    }

    /// Where a drag released here at `speed` leaves to; `None` when it
    /// goes back to its place.
    fn thrown(self, speed: Self, width: f32) -> Option<Self> {
        let sideways = self.x.abs() > width * SNACK_FAR
            || (speed.x.abs() > SNACK_FLING && speed.x * self.x > 0.);
        if sideways {
            return Some(Self {
                x: width.copysign(self.x),
                y: 0.,
            });
        }
        (self.y > SNACK_DOWN || (speed.y > SNACK_FLING && self.y > 0.)).then_some(Self {
            x: 0.,
            y: self.y.max(0.) + SNACK_RISE,
        })
    }
}

/// An animated move of the snackbar.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Glide {
    from: Shift,
    to: Shift,
    /// It is gone at the end.
    leaving: bool,
}

/// A press on the snackbar that may become a drag.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Pull {
    start: Shift,
    last: Shift,
    at: Instant,
    speed: Shift,
    /// The axis it follows, once it moved enough.
    sideways: Option<bool>,
}

fn pointer_at(e: &Event<PointerEventData>) -> Shift {
    let at = e.global_location();
    #[expect(clippy::cast_possible_truncation, reason = "window coordinates")]
    let at = Shift {
        x: at.x as f32,
        y: at.y as f32,
    };
    at
}

/// Floating snackbar body (positioned by the shell above the bottom bar).
///
/// It rises into place, stays while the pointer is on it, goes with a tap
/// or a drag to either side or down, and by itself after 4 seconds (8 with
/// an action).
#[derive(Clone, PartialEq)]
pub struct SnackView {
    pub snack: Snack,
    pub on_dismiss: Action,
}

impl Component for SnackView {
    #[expect(
        clippy::too_many_lines,
        reason = "one gesture: rising, dragging, waiting and leaving together"
    )]
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let mut hovered = use_state(|| false);
        let mut width = use_state(|| 0_f32);
        let mut pull = use_state(|| None::<Pull>);
        let mut drag = use_state(|| None::<Shift>);
        let mut glide = use_state(|| Glide {
            from: Shift {
                x: 0.,
                y: SNACK_RISE,
            },
            to: Shift::default(),
            leaving: false,
        });
        let animation = use_animation_with_dependencies(&*glide.read(), |conf, _| {
            conf.on_creation(OnCreation::Run);
            conf.on_change(OnChange::Rerun);
            AnimNum::new(0., 1.)
                .time(SNACK_MS)
                .function(Function::Cubic)
                .ease(Ease::Out)
        });
        let moved = *glide.read();
        let done = animation.get().value();
        let shift = drag.read().unwrap_or(Shift {
            x: (moved.to.x - moved.from.x).mul_add(done, moved.from.x),
            y: (moved.to.y - moved.from.y).mul_add(done, moved.from.y),
        });

        let mut leave = move |to: Shift| {
            if glide.peek().leaving {
                return;
            }
            let from = drag.peek().unwrap_or_default();
            drag.set(None);
            glide.set(Glide {
                from,
                to,
                leaving: true,
            });
        };
        let sink = Shift {
            x: 0.,
            y: SNACK_RISE,
        };

        let stays = Duration::from_secs(if self.snack.action.is_some() { 8 } else { 4 });
        let gone = self.on_dismiss.clone();
        use_hook(move || {
            spawn(async move {
                let mut since = Instant::now();
                while since.elapsed() < stays && !glide.peek().leaving {
                    crate::backend::sleep(SNACK_TICK).await;
                    // Whoever reads or holds it gets all its time again.
                    if *hovered.peek() || pull.peek().is_some() {
                        since = Instant::now();
                    }
                }
                leave(sink);
                crate::backend::sleep(Duration::from_millis(SNACK_MS)).await;
                gone.call();
            });
        });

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
        let body = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .width(Size::fill())
            .max_width(Size::px(if look.form.is_phone() { 358. } else { 328. }))
            .padding((0., 4., 0., 12.))
            .spacing(10.)
            .corner_radius(10.)
            .background(p.toast)
            .opacity(shift.opacity(*width.read()))
            .shadow(
                Shadow::new()
                    .y(6.)
                    .blur(20.)
                    .color(p.shadow.with_af32(0.28)),
            )
            .cursor(CursorIcon::Pointer)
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
            .on_sized(move |e: Event<SizedEventData>| width.set_if_modified(e.area.width()))
            // A finger enters and never leaves: it holds with its press.
            .on_pointer_enter(move |e: Event<PointerEventData>| {
                hovered.set(matches!(e.data(), PointerEventData::Mouse(_)));
            })
            .on_pointer_leave(move |_| hovered.set(false))
            .on_pointer_down(move |e: Event<PointerEventData>| {
                let at = pointer_at(&e);
                pull.set(Some(Pull {
                    start: at,
                    last: at,
                    at: Instant::now(),
                    speed: Shift::default(),
                    sideways: None,
                }));
            })
            .on_capture_global_pointer_move(move |e: Event<PointerEventData>| {
                let Some(mut held) = *pull.peek() else {
                    return;
                };
                let at = pointer_at(&e);
                let (dx, dy) = (at.x - held.start.x, at.y - held.start.y);
                let sideways = match held.sideways {
                    Some(sideways) => sideways,
                    None if dx.abs().max(dy.abs()) < SNACK_SLOP => return,
                    None => dx.abs() > dy.abs(),
                };
                held.sideways = Some(sideways);
                let now = Instant::now();
                let dt = now.duration_since(held.at).as_secs_f32().max(1. / 240.);
                held.speed = Shift {
                    x: 0.2f32.mul_add(held.speed.x, 0.8 * (at.x - held.last.x) / dt),
                    y: 0.2f32.mul_add(held.speed.y, 0.8 * (at.y - held.last.y) / dt),
                };
                held.last = at;
                held.at = now;
                pull.set(Some(held));
                e.prevent_default();
                drag.set(Some(if sideways {
                    Shift { x: dx, y: 0. }
                } else {
                    // Up there is nowhere to go: it barely gives.
                    Shift {
                        x: 0.,
                        y: if dy > 0. { dy } else { dy / 8. },
                    }
                }));
            })
            .on_capture_global_pointer_up(move |e: Event<PointerEventData>| {
                let Some(held) = *pull.peek() else {
                    return;
                };
                pull.set(None);
                let Some(from) = *drag.peek() else {
                    return;
                };
                // The release of a drag is not a tap.
                e.prevent_default();
                let speed = if held.at.elapsed() > Duration::from_millis(100) {
                    Shift::default()
                } else {
                    held.speed
                };
                if let Some(to) = from.thrown(speed, *width.peek()) {
                    leave(to);
                } else {
                    drag.set(None);
                    glide.set(Glide {
                        from,
                        to: Shift::default(),
                        leaving: false,
                    });
                }
            })
            .on_press(move |e: Event<PressEventData>| {
                e.stop_propagation();
                leave(sink);
            })
            .child(super::at_least(44., lead))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .padding((6., 0.))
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
                        dismiss: Action::new(move || leave(sink)),
                    }),
            )
            .maybe(self.snack.action.is_none(), |r| {
                r.child(rect().width(Size::px(10.)))
            });
        rect()
            .width(Size::fill())
            .cross_align(Alignment::center())
            .offset_x(shift.x)
            .offset_y(shift.y)
            .child(body)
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
            .height(Size::px(target + crate::ui::kit::grow(13.)))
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
