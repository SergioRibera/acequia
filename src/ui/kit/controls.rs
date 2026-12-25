//! Btn, `IconButton`, Switch, `ChipItem`, Segmented, Input, Search, Avatar,
//! Badge and Status.

use acequia_i18n::t;
use freya::animation::{
    AnimNum, AnimatedValue, Ease, Function, OnChange, OnCreation, OnFinish, use_animation,
    use_animation_with_dependencies,
};
use freya::prelude::*;

use super::{Action, line, text};
use crate::backend::PeerPath;
use crate::ui::icons::{Icon, IconName};
use crate::ui::theme::{Palette, use_look};

/// Shared hover / press / keyboard-focus state of interactive elements.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Interaction {
    pub hovered: State<bool>,
    pub pressed: State<bool>,
    pub a11y: AccessibilityId,
    pub focus: Memo<Focus>,
}

impl Interaction {
    #[must_use]
    pub fn keyboard_focused(&self) -> bool {
        *self.focus.read() == Focus::Keyboard
    }
}

/// Hook building an [`Interaction`].
#[must_use]
pub fn use_interaction() -> Interaction {
    let hovered = use_state(|| false);
    let pressed = use_state(|| false);
    let a11y = use_a11y();
    let focus = use_focus(a11y);
    super::use_scope_member(a11y);
    Interaction {
        hovered,
        pressed,
        a11y,
        focus,
    }
}

/// Wires hover, press and focus handlers onto a container.
#[must_use]
pub fn interactive(
    element: Rect,
    mut state: Interaction,
    enabled: bool,
    role: AccessibilityRole,
    on_press: Option<Action>,
) -> Rect {
    let base = element
        .a11y_id(state.a11y)
        .a11y_role(role)
        .a11y_focusable(enabled)
        .a11y_enabled(enabled)
        .on_pointer_enter(move |_| state.hovered.set(true))
        .on_pointer_leave(move |_| {
            state.hovered.set(false);
            state.pressed.set(false);
        })
        .on_pointer_down(move |_| state.pressed.set(true))
        .on_global_pointer_up(move |_| state.pressed.set_if_modified(false));
    match (enabled, on_press) {
        (true, Some(action)) => {
            base.cursor(CursorIcon::Pointer)
                .on_press(move |e: Event<PressEventData>| {
                    // Nested controls (a switch inside a card) must not also press the card.
                    e.stop_propagation();
                    action.call();
                })
        }
        (false, _) => base.cursor(CursorIcon::NotAllowed),
        (true, None) => base,
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ButtonKind {
    #[default]
    Primary,
    Secondary,
    Ghost,
    Danger,
}

/// Btn of the library: 4 kinds by default/hover/pressed/focus/disabled/loading.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent builder options of one control"
)]
#[derive(Clone, PartialEq)]
pub struct Btn {
    label: String,
    kind: ButtonKind,
    icon: Option<IconName>,
    loading: bool,
    enabled: bool,
    fill: bool,
    small: bool,
    on_press: Option<Action>,
}

impl Btn {
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            kind: ButtonKind::Primary,
            icon: None,
            loading: false,
            enabled: true,
            fill: false,
            small: false,
            on_press: None,
        }
    }
    /// 32 high with a 13 px label (inline actions such as "Pegar").
    #[must_use]
    pub const fn small(mut self) -> Self {
        self.small = true;
        self
    }
    #[must_use]
    pub const fn kind(mut self, kind: ButtonKind) -> Self {
        self.kind = kind;
        self
    }
    #[must_use]
    pub const fn secondary(self) -> Self {
        self.kind(ButtonKind::Secondary)
    }
    #[must_use]
    pub const fn ghost(self) -> Self {
        self.kind(ButtonKind::Ghost)
    }
    #[must_use]
    pub const fn danger(self) -> Self {
        self.kind(ButtonKind::Danger)
    }
    #[must_use]
    pub const fn icon(mut self, icon: IconName) -> Self {
        self.icon = Some(icon);
        self
    }
    #[must_use]
    pub const fn loading(mut self, loading: bool) -> Self {
        self.loading = loading;
        self
    }
    #[must_use]
    pub const fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
    #[must_use]
    pub const fn fill(mut self) -> Self {
        self.fill = true;
        self
    }
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        self
    }
}

impl Component for Btn {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        let pressed = *state.pressed.read();
        let enabled = self.enabled && !self.loading;
        let (bg, ink, border) = match self.kind {
            ButtonKind::Primary => (
                if pressed || hovered {
                    p.accent_hover
                } else {
                    p.accent
                },
                p.on_accent,
                None,
            ),
            ButtonKind::Secondary => (
                if pressed || hovered {
                    p.sunken
                } else {
                    p.surface
                },
                p.ink,
                Some(p.border_strong),
            ),
            ButtonKind::Ghost => (
                if pressed || hovered {
                    p.accent_subtle
                } else {
                    Color::TRANSPARENT
                },
                p.accent_ink,
                None,
            ),
            ButtonKind::Danger => (
                if pressed || hovered {
                    p.danger.with_af32(0.9)
                } else {
                    p.danger
                },
                p.on_danger,
                None,
            ),
        };
        let height = match (look.form.is_phone(), self.small) {
            (true, _) => 48.,
            (false, true) => 32.,
            (false, false) => 36.,
        };
        let mut el = rect()
            .horizontal()
            .center()
            .spacing(if self.small { 6. } else { 8. })
            // Grows with the system's text size instead of clipping it.
            .height(Size::px(
                height + crate::ui::kit::grow(if self.small { 13. } else { 14. }),
            ))
            .padding((
                0.,
                if self.fill {
                    8.
                } else if self.small {
                    12.
                } else {
                    16.
                },
            ))
            .corner_radius(8.)
            .background(bg)
            .maybe(self.fill, |r| r.width(Size::fill()))
            .opacity(if self.enabled { 1. } else { 0.4 })
            .a11y_alt(self.label.clone())
            .a11y_builder(super::busy(self.loading));
        if let Some(b) = border {
            el = el.border(
                Border::new()
                    .width(1.)
                    .alignment(BorderAlignment::Inner)
                    .fill(b),
            );
        }
        if pressed && enabled {
            el = el.shadow(
                Shadow::new()
                    .y(1.)
                    .blur(2.)
                    .color(Color::BLACK.with_af32(0.2)),
            );
        }
        if state.keyboard_focused() {
            el = el.shadow(p.focus_ring()).shadow(p.focus_gap());
        }
        let el = el
            .maybe(self.loading, |r| r.child(Spinner::new(16., ink)))
            .map(self.icon.filter(|_| !self.loading), |r, icon| {
                r.child(Icon::new(icon, 16., ink))
            })
            .child(line(
                self.label.clone(),
                if self.small { 13. } else { 14. },
                600,
                ink,
            ));
        interactive(
            el,
            state,
            enabled,
            AccessibilityRole::Button,
            self.on_press.clone(),
        )
    }
}

/// Rotating loader icon.
#[derive(Clone, Copy, PartialEq)]
pub struct Spinner {
    size: f32,
    color: Color,
}

impl Spinner {
    #[must_use]
    pub const fn new(size: f32, color: Color) -> Self {
        Self { size, color }
    }
}

impl Component for Spinner {
    fn render(&self) -> impl IntoElement {
        let animation = use_animation(|conf| {
            conf.on_creation(OnCreation::Run);
            conf.on_finish(OnFinish::restart());
            AnimNum::new(0., 360.).time(900)
        });
        rect()
            .width(Size::px(self.size))
            .height(Size::px(self.size))
            .rotate(animation.get().value())
            .child(Icon::new(IconName::Loader, self.size, self.color))
    }
}

/// 32 px icon button (header back, add, more, copy).
#[derive(Clone, PartialEq)]
pub struct IconButton {
    icon: IconName,
    label: String,
    color: Option<Color>,
    size: f32,
    compact: bool,
    enabled: bool,
    on_press: Option<Action>,
}

impl IconButton {
    pub fn new(icon: IconName, label: impl Into<String>) -> Self {
        Self {
            icon,
            label: label.into(),
            color: None,
            size: 18.,
            compact: false,
            enabled: true,
            on_press: None,
        }
    }
    /// Inline button the size of its icon (copy next to an address).
    #[must_use]
    pub const fn compact(mut self) -> Self {
        self.compact = true;
        self
    }
    #[must_use]
    pub const fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
    #[must_use]
    pub const fn icon_size(mut self, size: f32) -> Self {
        self.size = size;
        self
    }
    #[must_use]
    pub const fn color(mut self, color: Color) -> Self {
        self.color = Some(color);
        self
    }
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        self
    }
}

impl Component for IconButton {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let enabled = self.enabled;
        let bg = if !enabled {
            Color::TRANSPARENT
        } else if *state.pressed.read() {
            p.border
        } else if *state.hovered.read() {
            p.sunken
        } else {
            Color::TRANSPARENT
        };
        // Inline buttons hug their icon on the desktop; on phones every
        // button is a 48 dp target.
        let size = if self.compact && !look.form.is_phone() {
            self.size + 4.
        } else {
            look.form.target().max(32.)
        };
        let mut el = rect()
            .width(Size::px(size))
            .height(Size::px(size))
            .corner_radius(if self.compact { 4. } else { 8. })
            .center()
            .opacity(if enabled { 1. } else { 0.4 })
            .background(bg)
            .a11y_alt(self.label.clone())
            .child(Icon::new(
                self.icon,
                self.size,
                self.color.unwrap_or(p.ink_muted),
            ));
        if state.keyboard_focused() {
            el = el.shadow(p.focus_ring()).shadow(p.focus_gap());
        }
        interactive(
            el,
            state,
            enabled,
            AccessibilityRole::Button,
            self.on_press.clone(),
        )
    }
}

/// Switch: 36 by 20, knob 16.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent builder options of one control"
)]
#[derive(Clone, PartialEq)]
pub struct Toggle {
    on: bool,
    enabled: bool,
    label: String,
    /// Muted "locked" look of a switch the organization enforces.
    locked: bool,
    /// The change is being applied: a spinner in the knob, no presses.
    loading: bool,
    on_change: Option<Action>,
}

impl Toggle {
    pub fn new(on: bool, label: impl Into<String>) -> Self {
        Self {
            on,
            enabled: true,
            label: label.into(),
            locked: false,
            loading: false,
            on_change: None,
        }
    }
    #[must_use]
    pub const fn loading(mut self, loading: bool) -> Self {
        self.loading = loading;
        self
    }
    #[must_use]
    pub const fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
    #[must_use]
    pub const fn locked(mut self, locked: bool) -> Self {
        self.locked = locked;
        self
    }
    #[must_use]
    pub fn on_change(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_change = Some(Action::new(action));
        self
    }
}

impl Component for Toggle {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let state = use_interaction();
        let on = self.on;
        let knob = use_animation_with_dependencies(&on, |conf, on| {
            conf.on_creation(OnCreation::Finish);
            conf.on_change(OnChange::Rerun);
            let anim = AnimNum::new(0., 16.)
                .time(180)
                .function(Function::Cubic)
                .ease(Ease::Out);
            if *on { anim } else { anim.into_reversed() }
        });
        let offset = knob.get().value();
        let (track, knob_fill, border) = if on {
            (p.accent, p.on_accent, None)
        } else {
            (p.sunken, p.ink_muted, Some(p.border_strong))
        };
        let mut el = rect()
            .width(Size::px(36.))
            .height(Size::px(20.))
            .corner_radius(10.)
            .padding(2.)
            .background(track)
            .offset_x(offset)
            .opacity(if self.locked && on {
                0.45
            } else if self.loading {
                0.8
            } else if self.enabled {
                1.
            } else {
                0.4
            })
            .child(
                rect()
                    .width(Size::px(16.))
                    .height(Size::px(16.))
                    .corner_radius(8.)
                    .background(knob_fill)
                    .center()
                    .maybe(self.loading, |r| {
                        r.child(Spinner::new(12., if on { p.accent } else { p.ink_subtle }))
                    }),
            );
        if let Some(b) = border {
            el = el.border(
                Border::new()
                    .width(1.)
                    .alignment(BorderAlignment::Inner)
                    .fill(b),
            );
        }
        if state.keyboard_focused() {
            el = el.shadow(p.focus_ring()).shadow(p.focus_gap());
        }
        // Touch targets grow to the form factor (48 on phones) without
        // changing the drawing.
        let target = use_look().form.target().max(28.);
        let hit = rect()
            .padding(((target - 20.) / 2., ((target - 36.) / 2.).max(4.)))
            .center()
            .a11y_alt(self.label.clone())
            .a11y_builder(super::toggled(on))
            .a11y_builder(super::busy(self.loading))
            .child(el);
        interactive(
            hit,
            state,
            self.enabled && !self.locked && !self.loading,
            AccessibilityRole::Switch,
            self.on_change.clone(),
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ChipTone {
    /// White with border (filters off).
    #[default]
    Outline,
    /// Accent subtle with check (filter on, selected).
    Selected,
    /// Grey fill (group names inside cards).
    Filled,
    Info,
    Warning,
    Danger,
    /// Exit node target: blue.
    Exit,
    /// Partner resource: amber.
    Partner,
    /// Exception: red outline.
    Except,
    /// Something chosen in a picker field: removable with the trailing x.
    Input,
    /// A chosen value that is no longer valid: red, still removable.
    InputError,
}

/// `ChipItem`, 26 high, radius 13.
#[derive(Clone, PartialEq)]
pub struct ChipItem {
    label: String,
    tone: ChipTone,
    icon: Option<IconName>,
    no_icon: bool,
    on_press: Option<Action>,
}

impl ChipItem {
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            tone: ChipTone::Outline,
            icon: None,
            no_icon: false,
            on_press: None,
        }
    }
    #[must_use]
    pub const fn tone(mut self, tone: ChipTone) -> Self {
        self.tone = tone;
        self
    }
    #[must_use]
    pub const fn icon(mut self, icon: IconName) -> Self {
        self.icon = Some(icon);
        self
    }
    /// Drops the leading icon a tone draws by default (the check of a
    /// selected filter), for chosen values shown without a filter.
    #[must_use]
    pub const fn icon_none(mut self) -> Self {
        self.no_icon = true;
        self
    }
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        self
    }
}

impl Component for ChipItem {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let state = use_interaction();
        let hovered = *state.hovered.read() && self.on_press.is_some();
        let pressed = *state.pressed.read() && self.on_press.is_some();
        let (bg, ink, border) = match self.tone {
            ChipTone::Input => (
                if pressed {
                    p.chip_pressed
                } else if hovered {
                    p.chip_hover
                } else {
                    p.accent_subtle
                },
                p.accent_ink,
                None,
            ),
            ChipTone::InputError => (p.danger_subtle, p.danger, Some(p.danger)),
            ChipTone::Outline => (
                if hovered { p.sunken } else { p.surface },
                p.ink_muted,
                Some(p.border),
            ),
            ChipTone::Selected => (p.accent_subtle, p.accent_ink, None),
            ChipTone::Filled => (if hovered { p.border } else { p.sunken }, p.ink_muted, None),
            ChipTone::Info | ChipTone::Exit => (p.info_subtle, p.info, None),
            ChipTone::Warning | ChipTone::Partner => (p.warning_subtle, p.warning, None),
            ChipTone::Danger => (p.danger_subtle, p.danger, None),
            ChipTone::Except => (p.surface, p.danger, Some(p.danger)),
        };
        let icon = self
            .icon
            .or(match self.tone {
                ChipTone::Selected => Some(IconName::Check),
                ChipTone::InputError => Some(IconName::Alert),
                _ => None,
            })
            .filter(|_| !self.no_icon);
        let removable = matches!(self.tone, ChipTone::Input | ChipTone::InputError);
        let icon_size = if matches!(self.tone, ChipTone::Exit | ChipTone::Partner) {
            12.
        } else {
            14.
        };
        let width = crate::ui::measure::text_width(&self.label, 12., 500)
            + if removable { 16. } else { 20. }
            + icon.map_or(0., |_| icon_size + 4.)
            + if removable { 18. } else { 0. };
        let mut el = rect()
            .horizontal()
            .cross_align(Alignment::center())
            .spacing(4.)
            .width(Size::px(width))
            .height(Size::px(26. + crate::ui::kit::grow(12.)))
            .padding((
                0.,
                if removable { 6. } else { 10. },
                0.,
                if icon.is_some() && !removable {
                    8.
                } else {
                    10.
                },
            ))
            .corner_radius(13.)
            .background(bg)
            .map(icon, |r, i| r.child(Icon::new(i, icon_size, ink)))
            .child(text(self.label.clone(), 12., 500, ink).max_lines(1))
            .maybe(removable, |r| r.child(Icon::new(IconName::X, 14., ink)));
        if removable {
            el = el.a11y_alt(t!("kit-remove", value = self.label));
        }
        if let Some(b) = border {
            el = el.border(
                Border::new()
                    .width(1.)
                    .alignment(BorderAlignment::Inner)
                    .fill(b),
            );
        }
        if state.keyboard_focused() {
            el = el.shadow(p.focus_ring()).shadow(p.focus_gap());
        }
        let enabled = self.on_press.is_some();
        // A chip that does something is a 48 px target on phones; the
        // drawing keeps its 26 px.
        let look = use_look();
        let target = if enabled && look.form.is_phone() {
            look.form.target()
        } else {
            0.
        };
        let el = if target > 0. {
            rect()
                .height(Size::px(target + crate::ui::kit::grow(12.)))
                .width(Size::px(width.max(target)))
                .center()
                .child(el)
        } else {
            el
        };
        // A filter chip says whether it is on.
        let name = if removable {
            t!("kit-remove", value = self.label)
        } else {
            self.label.clone()
        };
        let filter = enabled && matches!(self.tone, ChipTone::Selected | ChipTone::Outline);
        let el = el.a11y_alt(name).maybe(filter, |r| {
            r.a11y_builder(super::selected(self.tone == ChipTone::Selected))
        });
        interactive(
            el,
            state,
            enabled,
            AccessibilityRole::Button,
            self.on_press.clone(),
        )
    }
}

/// Segmented control: equal segments, the selected one raised.
#[derive(Clone, PartialEq)]
pub struct Segmented {
    options: Vec<String>,
    selected: usize,
    on_select: Option<OnSelect>,
}

/// Callback receiving the index of the picked option.
#[derive(Clone)]
pub struct OnSelect(pub std::rc::Rc<std::cell::RefCell<dyn FnMut(usize)>>);

impl OnSelect {
    pub fn new(f: impl FnMut(usize) + 'static) -> Self {
        Self(std::rc::Rc::new(std::cell::RefCell::new(f)))
    }
    /// Runs the callback; a re-entrant call is ignored.
    pub fn call(&self, index: usize) {
        if let Ok(mut f) = self.0.try_borrow_mut() {
            f(index);
        }
    }
}

impl PartialEq for OnSelect {
    fn eq(&self, other: &Self) -> bool {
        std::rc::Rc::ptr_eq(&self.0, &other.0)
    }
}

impl std::fmt::Debug for Segmented {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Segmented")
            .field("selected", &self.selected)
            .finish_non_exhaustive()
    }
}

impl Segmented {
    #[must_use]
    pub fn new(options: &[&str], selected: usize) -> Self {
        Self {
            options: options.iter().map(|o| (*o).to_owned()).collect(),
            selected,
            on_select: None,
        }
    }
    #[must_use]
    pub fn on_select(mut self, f: impl FnMut(usize) + 'static) -> Self {
        self.on_select = Some(OnSelect::new(f));
        self
    }
}

impl Component for Segmented {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        // Left and Right move between segments, choosing as they go.
        let group = super::use_arrow_group(true);
        let mut row = rect()
            .horizontal()
            .content(Content::flex())
            .width(Size::fill())
            .height(Size::px(
                if look.form.is_phone() {
                    look.form.target() + 4.
                } else {
                    32.
                } + crate::ui::kit::grow(13.),
            ))
            .padding(2.)
            .spacing(2.)
            .corner_radius(8.)
            .background(p.sunken)
            .a11y_role(AccessibilityRole::TabList)
            .on_key_down(move |e: Event<KeyboardEventData>| group.on_key(&e));
        // Equal parts, unless a label needs more than its own.
        let widths: Vec<f32> = self
            .options
            .iter()
            .map(|o| crate::ui::measure::text_width(o, 13., 600) + 16.)
            .collect();
        #[expect(clippy::cast_precision_loss, reason = "a handful of segments")]
        let part = look.form.content() / self.options.len().max(1) as f32;
        let equal = widths.iter().all(|w| *w <= part);
        for (i, option) in self.options.iter().enumerate() {
            let selected = i == self.selected;
            let on_select = self.on_select.clone();
            row = row.child(Segment {
                label: option.clone(),
                share: if equal { 1. } else { widths[i] },
                selected,
                on_press: on_select.map(|f| Action::new(move || f.call(i))),
            });
        }
        row
    }
}

#[derive(Clone, PartialEq)]
struct Segment {
    label: String,
    /// Its part of the control's width, next to the others'.
    share: f32,
    selected: bool,
    on_press: Option<Action>,
}

impl Component for Segment {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        super::use_arrow_member(state.a11y, true, self.on_press.clone());
        let hovered = *state.hovered.read();
        let mut el = rect()
            .width(Size::flex(self.share))
            .height(Size::fill())
            .center()
            .a11y_builder(super::selected(self.selected))
            .corner_radius(6.)
            .background(if self.selected {
                p.surface
            } else if hovered {
                p.border.with_af32(0.5)
            } else {
                Color::TRANSPARENT
            })
            .child(line(
                self.label.clone(),
                13.,
                if self.selected { 600 } else { 500 },
                if self.selected { p.ink } else { p.ink_muted },
            ));
        if self.selected {
            el = el.border(
                Border::new()
                    .width(1.)
                    .alignment(BorderAlignment::Inner)
                    .fill(p.border),
            );
        }
        if state.keyboard_focused() {
            el = el.shadow(p.focus_ring()).shadow(p.focus_gap());
        }
        interactive(
            el,
            state,
            true,
            AccessibilityRole::Tab,
            self.on_press.clone(),
        )
    }
}

/// Labelled text input with helper and error, built on Freya's `Input`.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent builder options of one control"
)]
#[derive(Clone, PartialEq)]
pub struct TextField {
    label: Option<String>,
    value: State<String>,
    placeholder: String,
    helper: Option<String>,
    error: Option<String>,
    enabled: bool,
    password: bool,
    auto_focus: bool,
    read_only: bool,
    loading: bool,
    mono: bool,
    on_submit: Option<Action>,
}

impl TextField {
    #[must_use]
    pub const fn new(value: State<String>) -> Self {
        Self {
            label: None,
            value,
            placeholder: String::new(),
            helper: None,
            error: None,
            enabled: true,
            password: false,
            auto_focus: false,
            read_only: false,
            loading: false,
            mono: false,
            on_submit: None,
        }
    }
    /// Shown but fixed by someone else (the helper says who).
    #[must_use]
    pub const fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }
    /// Checking the value ("Comprobando el coordinador").
    #[must_use]
    pub const fn loading(mut self, loading: bool) -> Self {
        self.loading = loading;
        self
    }
    /// Monospaced value (links, codes).
    #[must_use]
    pub const fn mono(mut self) -> Self {
        self.mono = true;
        self
    }
    #[must_use]
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }
    #[must_use]
    pub fn placeholder(mut self, placeholder: impl Into<String>) -> Self {
        self.placeholder = placeholder.into();
        self
    }
    #[must_use]
    pub fn helper(mut self, helper: impl Into<String>) -> Self {
        self.helper = Some(helper.into());
        self
    }
    #[must_use]
    pub fn error(mut self, error: Option<String>) -> Self {
        self.error = error;
        self
    }
    #[must_use]
    pub const fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
    #[must_use]
    pub const fn password(mut self) -> Self {
        self.password = true;
        self
    }
    #[must_use]
    pub const fn auto_focus(mut self) -> Self {
        self.auto_focus = true;
        self
    }
    #[must_use]
    pub fn on_submit(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_submit = Some(Action::new(action));
        self
    }
}

impl Component for TextField {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let mut hovered = use_state(|| false);
        let has_error = self.error.is_some();
        let editable = self.enabled && !self.read_only;
        let border = if has_error {
            p.danger
        } else if self.read_only {
            Color::TRANSPARENT
        } else if *hovered.read() && editable {
            p.ink_muted
        } else {
            p.border_strong
        };
        let focus_border = if has_error { p.danger } else { p.focus };
        let body = if self.mono { 12. } else { look.form.body() };
        let height = (super::scaled(body) - body)
            .mul_add(1.35, if look.form.is_phone() { 48. } else { 36. });
        let on_submit = self.on_submit.clone();
        let trailing: Option<Element> = if self.loading {
            Some(Spinner::new(16., p.focus).into_element())
        } else if self.read_only {
            Some(Icon::new(IconName::Lock, 16., p.ink_subtle).into_element())
        } else {
            None
        };
        let tracker = super::use_field_tracker();
        let mut input = Input::new(self.value)
            .a11y_id(tracker.a11y)
            .placeholder(self.placeholder.clone())
            .enabled(editable)
            .auto_focus(self.auto_focus)
            .width(Size::fill())
            .height(Size::px(height))
            .background(if editable { p.surface } else { p.sunken })
            .focus_background(if editable { p.surface } else { p.sunken })
            .border_fill(border)
            .focus_border_fill(if self.read_only {
                Color::TRANSPARENT
            } else {
                focus_border
            })
            .color(if self.read_only { p.ink_muted } else { p.ink })
            .placeholder_color(p.ink_subtle)
            .corner_radius(CornerRadius::new_all(8.))
            .padding(Gaps::new(
                if look.form.is_phone() { 12. } else { 8.5 },
                12.,
                8.,
                12.,
            ))
            .on_submit(move |_| {
                if let Some(action) = &on_submit {
                    action.call();
                }
            });
        if self.password {
            input = input.mode(InputMode::new_password());
        }
        if let Some(t) = trailing {
            input = input.trailing(t);
        }
        let field = rect()
            .width(Size::fill())
            .font_size(super::scaled(body))
            .maybe(self.mono, |r| r.font_family(crate::ui::theme::MONO_FAMILY))
            .on_pointer_enter(move |_| hovered.set(true))
            .on_pointer_leave(move |_| hovered.set(false))
            .on_sized(move |e: Event<SizedEventData>| tracker.sized(&e.area))
            .maybe(has_error, |r| {
                r.border(
                    Border::new()
                        .width(1.)
                        .alignment(BorderAlignment::Inner)
                        .fill(p.danger),
                )
                .corner_radius(8.)
            })
            .child(input);
        // Freya's input names itself after its value or placeholder; the
        // group around it carries the field's label.
        rect()
            .width(Size::fill())
            .spacing(6.)
            .opacity(if self.enabled { 1. } else { 0.6 })
            .map(self.label.clone(), |r, l| {
                r.a11y_role(AccessibilityRole::Group).a11y_alt(l)
            })
            .map(self.label.clone(), |r, l| {
                r.child(line(l, 13., 500, p.ink_muted))
            })
            .child(field)
            .map(self.error.clone(), |r, e| r.child(FieldMessage::error(e)))
            .map(self.helper.clone().filter(|_| !has_error), |r, h| {
                r.child(super::hint(h, p))
            })
    }
}

/// Red error line with an alert icon under a field.
#[derive(Clone, PartialEq, Eq)]
pub struct FieldMessage {
    message: String,
}

impl FieldMessage {
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl Component for FieldMessage {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        rect()
            .horizontal()
            .width(Size::fill())
            .spacing(6.)
            .cross_align(Alignment::start())
            .child(rect().padding((2., 0., 0., 0.)).child(Icon::new(
                IconName::Alert,
                14.,
                p.danger,
            )))
            .child(text(self.message.clone(), 12., 400, p.danger).width(Size::flex(1.)))
            .content(Content::flex())
            // Errors are read out at once when they appear or change.
            .a11y_role(AccessibilityRole::Alert)
            .a11y_alt(self.message.clone())
            .a11y_builder(super::live(super::Announce::Assertive))
    }
}

/// Search field: sunken fill, magnifier, clear button when filled.
#[derive(Clone, PartialEq, Eq)]
pub struct SearchField {
    value: State<String>,
    placeholder: String,
    auto_focus: bool,
    loading: bool,
    enabled: bool,
}

impl SearchField {
    pub fn new(value: State<String>, placeholder: impl Into<String>) -> Self {
        Self {
            value,
            placeholder: placeholder.into(),
            auto_focus: false,
            loading: false,
            enabled: true,
        }
    }
    /// Results are on their way: a spinner after the clear button.
    #[must_use]
    pub const fn loading(mut self, loading: bool) -> Self {
        self.loading = loading;
        self
    }
    #[must_use]
    pub const fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
    #[must_use]
    pub const fn auto_focus(mut self) -> Self {
        self.auto_focus = true;
        self
    }
}

impl Component for SearchField {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let value = self.value;
        let mut hovered = use_state(|| false);
        let filled = !value.read().is_empty();
        let loading = self.loading;
        let height = (super::scaled(look.form.body()) - look.form.body())
            .mul_add(1.35, if look.form.is_phone() { 48. } else { 36. });
        let tracker = super::use_field_tracker();
        let input = Input::new(value)
            .a11y_id(tracker.a11y)
            .placeholder(self.placeholder.clone())
            .auto_focus(self.auto_focus)
            .enabled(self.enabled)
            .width(Size::fill())
            .height(Size::px(height))
            .background(p.sunken)
            .focus_background(p.sunken)
            .border_fill(if *hovered.read() && self.enabled {
                p.border
            } else {
                Color::TRANSPARENT
            })
            .focus_border_fill(p.focus)
            .color(p.ink)
            .placeholder_color(p.ink_subtle)
            .corner_radius(CornerRadius::new_all(8.))
            .padding(Gaps::new(
                if look.form.is_phone() { 12. } else { 8.5 },
                8.,
                8.,
                8.,
            ))
            .leading(rect().padding((0., 0., 0., 2.)).child(Icon::new(
                IconName::Search,
                16.,
                p.ink_subtle,
            )))
            .maybe(filled || loading, |i| {
                i.trailing(
                    rect()
                        .horizontal()
                        .cross_align(Alignment::center())
                        .spacing(4.)
                        .maybe(filled, |r| {
                            r.child(
                                IconButton::new(IconName::X, t!("kit-clear-search"))
                                    .icon_size(16.)
                                    .color(p.ink_muted)
                                    .on_press(move || {
                                        let mut value = value;
                                        value.set(String::new());
                                    }),
                            )
                        })
                        .maybe(loading, |r| r.child(Spinner::new(16., p.focus))),
                )
            });
        rect()
            .width(Size::fill())
            .font_size(super::scaled(look.form.body()))
            .opacity(if self.enabled { 1. } else { 0.45 })
            .on_pointer_enter(move |_| hovered.set(true))
            .on_pointer_leave(move |_| hovered.set(false))
            .on_sized(move |e: Event<SizedEventData>| tracker.sized(&e.area))
            .child(input)
    }
}

/// Avatar: initials on accent subtle, or the guest silhouette.
#[must_use]
pub fn avatar(initials: &str, size: f32, palette: Palette) -> Rect {
    let guest = initials.is_empty();
    rect()
        .width(Size::px(size))
        .height(Size::px(size))
        .corner_radius(size / 2.)
        .center()
        .background(if guest {
            palette.sunken
        } else {
            palette.accent_subtle
        })
        .maybe(guest, |r| {
            r.border(
                Border::new()
                    .width(1.)
                    .alignment(BorderAlignment::Inner)
                    .fill(palette.border_strong),
            )
        })
        .maybe(guest, |r| {
            r.child(Icon::new(IconName::User, size / 2., palette.ink_subtle))
        })
        .maybe(!guest, |r| {
            r.child(text(initials.to_owned(), 12., 600, palette.accent_ink))
        })
}

/// Count badge: red for things to act on, grey for totals.
#[must_use]
pub fn badge(count: u32, alert: bool, palette: Palette) -> Rect {
    let (bg, ink) = if alert {
        (palette.danger, palette.on_danger)
    } else {
        (palette.sunken, palette.ink_muted)
    };
    let height = 18. + super::grow(11.);
    rect()
        .height(Size::px(height))
        .min_width(Size::px(height - 1.))
        .padding((0., 5.))
        .corner_radius(height / 2.)
        .center()
        .background(bg)
        .child(text(count.to_string(), 11., 600, ink))
}

/// Status mark: a shape per state, never colour alone.
#[must_use]
pub fn status_mark(path: &PeerPath, palette: Palette) -> Rect {
    let frame = rect().width(Size::px(12.)).height(Size::px(12.)).center();
    match path {
        PeerPath::Direct { .. } | PeerPath::Online => frame.child(
            rect()
                .width(Size::px(10.))
                .height(Size::px(10.))
                .corner_radius(5.)
                .background(palette.status_connected),
        ),
        PeerPath::Relay { .. } => frame.child(
            rect()
                .width(Size::px(8.))
                .height(Size::px(8.))
                .corner_radius(1.5)
                .rotate(45.)
                .background(palette.status_relay),
        ),
        PeerPath::Connecting => frame.child(Spinner::new(12., palette.status_connecting)),
        PeerPath::Offline { .. } => frame.child(
            rect()
                .width(Size::px(10.))
                .height(Size::px(10.))
                .corner_radius(5.)
                .border(
                    Border::new()
                        .width(2.)
                        .alignment(BorderAlignment::Inner)
                        .fill(palette.status_disconnected),
                ),
        ),
        PeerPath::Blocked => {
            frame.child(Icon::new(IconName::Ban, 12., palette.status_blocked).stroke(2.5))
        }
        PeerPath::Unknown => frame,
    }
}

/// Radio mark of the exit node and network pickers.
#[must_use]
pub fn radio_mark(selected: bool, enabled: bool, palette: Palette) -> Rect {
    let border = if selected {
        palette.accent
    } else {
        palette.border_strong
    };
    rect()
        .width(Size::px(22.))
        .height(Size::px(22.))
        .corner_radius(11.)
        .center()
        .opacity(if enabled { 1. } else { 0.4 })
        .border(
            Border::new()
                .width(if selected { 6. } else { 1.5 })
                .alignment(BorderAlignment::Inner)
                .fill(border),
        )
        .background(palette.surface)
}

/// Day toggle of the schedule picker: 36 high, radius 18.
#[derive(Clone, PartialEq)]
pub struct DayToggle {
    label: String,
    full: String,
    on: bool,
    on_press: Option<Action>,
}

impl DayToggle {
    pub fn new(label: &str, full: &str, on: bool, action: impl FnMut() + 'static) -> Self {
        Self {
            label: label.into(),
            full: full.into(),
            on,
            on_press: Some(Action::new(action)),
        }
    }
}

impl Component for DayToggle {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        let mut el = rect()
            .width(Size::flex(1.))
            .height(Size::px(
                look.form.target().max(36.) + crate::ui::kit::grow(13.),
            ))
            .corner_radius(18.)
            .center()
            .background(if self.on {
                p.accent
            } else if hovered {
                p.sunken
            } else {
                p.surface
            })
            .a11y_alt(self.full.clone())
            .a11y_builder({
                let on = self.on;
                move |n| {
                    n.set_toggled(if on {
                        accesskit::Toggled::True
                    } else {
                        accesskit::Toggled::False
                    });
                }
            })
            // Wrapped so the node is named after the whole day ("Lunes"),
            // not the letter drawn.
            .child(rect().child(text(
                self.label.clone(),
                13.,
                600,
                if self.on { p.on_accent } else { p.ink_muted },
            )));
        if !self.on {
            el = el.border(
                Border::new()
                    .width(1.)
                    .alignment(BorderAlignment::Inner)
                    .fill(p.border),
            );
        }
        if state.keyboard_focused() {
            el = el.shadow(p.focus_ring()).shadow(p.focus_gap());
        }
        interactive(
            el,
            state,
            true,
            AccessibilityRole::Button,
            self.on_press.clone(),
        )
    }
}
