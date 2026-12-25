//! Selection controls of page 01: Checkbox, Radio, `PickerRow`,
//! `PickerField` and `SelectCard`.

use freya::prelude::*;

use super::{Action, ChipItem, ChipTone, Spinner, interactive, line, text, use_interaction};
use crate::ui::icons::{Icon, IconName};
use crate::ui::theme::{Palette, use_look};

/// What a checkbox shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mark {
    Off,
    On,
    /// Part of a group is chosen ("3 de 8 dispositivos elegidos").
    Mixed,
}

/// Pointer and keyboard state a mark is drawn with, taken from the row or
/// card that owns it.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent pointer, keyboard and validity flags of one control"
)]
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct MarkState {
    pub hovered: bool,
    pub pressed: bool,
    pub focused: bool,
    pub enabled: bool,
    pub error: bool,
}

impl MarkState {
    #[must_use]
    pub const fn enabled() -> Self {
        Self {
            hovered: false,
            pressed: false,
            focused: false,
            enabled: true,
            error: false,
        }
    }
}

fn mark_frame(radius: f32, s: MarkState, p: Palette) -> Rect {
    rect()
        .width(Size::px(18.))
        .height(Size::px(18.))
        .corner_radius(radius)
        .center()
        .opacity(if s.enabled { 1. } else { 0.4 })
        .maybe(s.focused, |r| {
            r.shadow(p.focus_ring()).shadow(p.focus_gap())
        })
}

fn outline(width: f32, color: Color) -> Border {
    Border::new()
        .width(width)
        .alignment(BorderAlignment::Inner)
        .fill(color)
}

/// The 18 px checkbox square (off, on, mixed by default, hover, focus,
/// pressed, disabled and error).
#[must_use]
pub fn checkbox_box(mark: Mark, s: MarkState, p: Palette) -> Rect {
    let active = s.enabled && (s.hovered || s.pressed);
    match mark {
        Mark::Off => {
            let stroke = if s.error {
                outline(2., p.danger)
            } else {
                outline(1.5, if active { p.ink } else { p.border_strong })
            };
            mark_frame(4., s, p)
                .background(if s.pressed && s.enabled {
                    p.sunken
                } else {
                    p.surface
                })
                .border(stroke)
        }
        Mark::On | Mark::Mixed => {
            let fill = if s.error {
                p.danger
            } else if active {
                p.accent_hover
            } else {
                p.accent
            };
            let icon = if mark == Mark::On {
                IconName::Check
            } else {
                IconName::Minus
            };
            mark_frame(4., s, p)
                .background(fill)
                .child(Icon::new(icon, 14., p.on_accent))
        }
    }
}

/// The 18 px radio circle (off and on by the same states as the checkbox).
#[must_use]
pub fn radio_circle(on: bool, s: MarkState, p: Palette) -> Rect {
    let active = s.enabled && (s.hovered || s.pressed);
    let stroke = if s.error {
        outline(2., p.danger)
    } else if on {
        outline(1.5, if active { p.accent_hover } else { p.accent })
    } else {
        outline(1.5, if active { p.ink } else { p.border_strong })
    };
    let dot = if s.error { p.danger } else { p.accent };
    mark_frame(9., s, p)
        .background(if s.pressed && s.enabled {
            p.sunken
        } else {
            p.surface
        })
        .border(stroke)
        .maybe(on, |r| {
            r.child(
                rect()
                    .width(Size::px(8.))
                    .height(Size::px(8.))
                    .corner_radius(4.)
                    .background(dot),
            )
        })
}

/// A labelled checkbox on its own (a settings line, a confirmation).
#[derive(Clone, PartialEq)]
pub struct CheckOption {
    mark: Mark,
    label: String,
    enabled: bool,
    error: bool,
    on_press: Option<Action>,
}

impl CheckOption {
    pub fn new(mark: Mark, label: impl Into<String>) -> Self {
        Self {
            mark,
            label: label.into(),
            enabled: true,
            error: false,
            on_press: None,
        }
    }
    #[must_use]
    pub const fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
    #[must_use]
    pub const fn error(mut self, error: bool) -> Self {
        self.error = error;
        self
    }
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        self
    }
}

impl Component for CheckOption {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let s = MarkState {
            hovered: *state.hovered.read(),
            pressed: *state.pressed.read(),
            focused: state.keyboard_focused(),
            enabled: self.enabled,
            error: self.error,
        };
        let mark = self.mark;
        let el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(10.)
            .width(Size::fill())
            .a11y_alt(self.label.clone())
            .a11y_builder(move |node| {
                node.set_toggled(match mark {
                    Mark::On => accesskit::Toggled::True,
                    Mark::Off => accesskit::Toggled::False,
                    Mark::Mixed => accesskit::Toggled::Mixed,
                });
            })
            .child(super::at_least(
                look.form.target(),
                checkbox_box(mark, s, p),
            ))
            .child(
                text(self.label.clone(), look.form.body(), 400, p.ink)
                    .width(Size::flex(1.))
                    .opacity(if self.enabled { 1. } else { 0.6 }),
            );
        interactive(
            el,
            state,
            self.enabled,
            AccessibilityRole::CheckBox,
            self.on_press.clone(),
        )
    }
}

/// A labelled radio button on its own.
#[derive(Clone, PartialEq)]
pub struct RadioOption {
    on: bool,
    label: String,
    enabled: bool,
    error: bool,
    on_press: Option<Action>,
}

impl RadioOption {
    pub fn new(on: bool, label: impl Into<String>) -> Self {
        Self {
            on,
            label: label.into(),
            enabled: true,
            error: false,
            on_press: None,
        }
    }
    #[must_use]
    pub const fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
    #[must_use]
    pub const fn error(mut self, error: bool) -> Self {
        self.error = error;
        self
    }
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        self
    }
}

impl Component for RadioOption {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let s = MarkState {
            hovered: *state.hovered.read(),
            pressed: *state.pressed.read(),
            focused: state.keyboard_focused(),
            enabled: self.enabled,
            error: self.error,
        };
        let on = self.on;
        super::use_arrow_member(state.a11y, self.enabled, self.on_press.clone());
        let el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(10.)
            .width(Size::fill())
            .a11y_alt(self.label.clone())
            .a11y_builder(move |node| {
                node.set_toggled(if on {
                    accesskit::Toggled::True
                } else {
                    accesskit::Toggled::False
                });
            })
            .child(super::at_least(look.form.target(), radio_circle(on, s, p)))
            .child(
                text(self.label.clone(), look.form.body(), 400, p.ink)
                    .width(Size::flex(1.))
                    .opacity(if self.enabled { 1. } else { 0.6 }),
            );
        interactive(
            el,
            state,
            self.enabled,
            AccessibilityRole::RadioButton,
            self.on_press.clone(),
        )
    }
}

/// What a picker row names: the badge tile on its left.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PickKind {
    Group,
    Person,
    /// A placeholder or guest account.
    Guest,
    Device,
    Org,
    /// An admin role a token acts as.
    Role,
    /// A `resource:action` scope, titled in mono.
    Scope,
    /// A webhook event type.
    Event,
}

impl PickKind {
    const fn tile(self, p: Palette) -> (IconName, Color, Color) {
        match self {
            Self::Group => (IconName::Users, p.accent_subtle, p.accent_ink),
            Self::Person => (IconName::User, p.info_subtle, p.info),
            Self::Guest => (IconName::Ticket, p.warning_subtle, p.warning),
            Self::Device => (IconName::Laptop, p.sunken, p.ink_muted),
            Self::Org => (IconName::Building, p.accent_subtle, p.accent_ink),
            Self::Role => (IconName::Shield, p.accent_subtle, p.accent_ink),
            Self::Scope => (IconName::Key, p.sunken, p.ink_muted),
            Self::Event => (IconName::Activity, p.sunken, p.ink_muted),
        }
    }
}

/// How a picker row chooses.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PickMode {
    /// Checkbox: any number of rows.
    Multi(Mark),
    /// Radio: one row.
    Single(bool),
}

/// `PickerRow`: multi (checkbox) or single (radio) by default, hover, focus,
/// pressed, selected, indeterminate and disabled with the reason as
/// subtitle and a lock.
#[derive(Clone, PartialEq)]
pub struct PickerRow {
    mode: PickMode,
    kind: PickKind,
    title: String,
    subtitle: String,
    /// Why the row cannot be picked; replaces the subtitle.
    locked: Option<String>,
    on_press: Option<Action>,
}

impl PickerRow {
    pub fn new(mode: PickMode, kind: PickKind, title: impl Into<String>) -> Self {
        Self {
            mode,
            kind,
            title: title.into(),
            subtitle: String::new(),
            locked: None,
            on_press: None,
        }
    }
    #[must_use]
    pub fn subtitle(mut self, subtitle: impl Into<String>) -> Self {
        self.subtitle = subtitle.into();
        self
    }
    #[must_use]
    pub fn locked(mut self, reason: impl Into<String>) -> Self {
        self.locked = Some(reason.into());
        self
    }
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        self
    }
}

impl Component for PickerRow {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let enabled = self.locked.is_none();
        let hovered = *state.hovered.read() && enabled;
        let pressed = *state.pressed.read() && enabled;
        let focused = state.keyboard_focused();
        let chosen = match self.mode {
            PickMode::Multi(mark) => mark != Mark::Off,
            PickMode::Single(on) => on,
        };
        let s = MarkState {
            hovered,
            pressed,
            focused: false,
            enabled,
            error: false,
        };
        let bg = if pressed {
            p.sunken
        } else if chosen && enabled {
            p.selection
        } else if hovered {
            p.ground
        } else {
            p.surface
        };
        let mark = match self.mode {
            PickMode::Multi(m) => checkbox_box(m, s, p),
            PickMode::Single(on) => radio_circle(on, s, p),
        };
        let (icon, tile_bg, tile_ink) = self.kind.tile(p);
        let subtitle = self.locked.clone().unwrap_or_else(|| self.subtitle.clone());
        let role = match self.mode {
            PickMode::Multi(_) => AccessibilityRole::CheckBox,
            PickMode::Single(_) => AccessibilityRole::RadioButton,
        };
        let mode = self.mode;
        // Single rows of one list move with the arrow keys like radios.
        super::use_arrow_member(
            state.a11y,
            enabled && matches!(mode, PickMode::Single(_)),
            self.on_press.clone(),
        );
        let name = if subtitle.is_empty() {
            self.title.clone()
        } else {
            format!("{}, {subtitle}", self.title)
        };
        let mut el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(12.)
            .width(Size::fill())
            .padding((8., 12.))
            .background(bg)
            .a11y_alt(name)
            .a11y_builder(move |node| {
                node.set_toggled(match mode {
                    PickMode::Multi(Mark::On) | PickMode::Single(true) => accesskit::Toggled::True,
                    PickMode::Multi(Mark::Mixed) => accesskit::Toggled::Mixed,
                    PickMode::Multi(Mark::Off) | PickMode::Single(false) => {
                        accesskit::Toggled::False
                    }
                });
            })
            // 60 high on phones and 56 on the tray, with the padding.
            .child(super::at_least(
                if look.form.is_phone() { 44. } else { 40. }
                    + crate::ui::kit::grow(look.form.body())
                    + crate::ui::kit::grow(12.),
                mark,
            ))
            .child(
                rect()
                    .width(Size::px(32.))
                    .height(Size::px(32.))
                    .corner_radius(8.)
                    .background(tile_bg)
                    .center()
                    .opacity(if enabled { 1. } else { 0.6 })
                    .child(Icon::new(icon, 16., tile_ink)),
            )
            .child(
                rect()
                    .width(Size::flex(1.))
                    .spacing(1.)
                    .opacity(if enabled { 1. } else { 0.6 })
                    .child(if self.kind == PickKind::Scope {
                        super::mono(self.title.clone(), 13., p.ink)
                            .font_weight(500)
                            .into_element()
                    } else {
                        line(self.title.clone(), look.form.body(), 600, p.ink).into_element()
                    })
                    .maybe(!subtitle.is_empty(), |r| {
                        r.child(text(subtitle.clone(), 12., 400, p.ink_subtle).width(Size::fill()))
                    }),
            )
            .maybe(!enabled, |r| {
                r.child(Icon::new(IconName::Lock, 16., p.ink_subtle))
            });
        if focused {
            el = el.border(outline(2., p.focus));
        }
        interactive(el, state, enabled, role, self.on_press.clone())
    }
}

/// How a picker field looks besides its value.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub enum FieldMode {
    #[default]
    Editable,
    Disabled,
    /// Fixed by someone else; the helper says who.
    ReadOnly,
    /// The choices are still loading ("Cargando grupos").
    Loading(String),
}

/// `PickerField`: a field that opens a picker and shows what is chosen as
/// removable chips, with the count in the label row (empty, filled, hover,
/// focus, error, disabled, read-only, loading).
#[derive(Clone, PartialEq)]
pub struct PickerField {
    label: String,
    count: String,
    placeholder: String,
    chosen: Vec<(String, Option<Action>)>,
    helper: Option<String>,
    error: Option<String>,
    mode: FieldMode,
    on_press: Option<Action>,
}

impl PickerField {
    pub fn new(label: impl Into<String>, placeholder: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            count: String::new(),
            placeholder: placeholder.into(),
            chosen: Vec::new(),
            helper: None,
            error: None,
            mode: FieldMode::Editable,
            on_press: None,
        }
    }
    /// Text at the right of the label ("2 elegidos", "Opcional").
    #[must_use]
    pub fn count(mut self, count: impl Into<String>) -> Self {
        self.count = count.into();
        self
    }
    /// A chosen value; `remove` takes it out (none: not removable).
    #[must_use]
    pub fn chosen(mut self, label: impl Into<String>, remove: Option<Action>) -> Self {
        self.chosen.push((label.into(), remove));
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
    pub fn mode(mut self, mode: FieldMode) -> Self {
        self.mode = mode;
        self
    }
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        self
    }
}

impl Component for PickerField {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let editable = matches!(self.mode, FieldMode::Editable);
        let read_only = matches!(self.mode, FieldMode::ReadOnly);
        let disabled = matches!(self.mode, FieldMode::Disabled);
        let hovered = *state.hovered.read() && editable;
        let error = self.error.is_some();
        let border = if error {
            Some(outline(2., p.danger))
        } else if state.keyboard_focused() {
            Some(outline(2., p.focus))
        } else if read_only {
            None
        } else if hovered {
            Some(outline(1., p.ink_muted))
        } else {
            Some(outline(1., p.border_strong))
        };
        let mut field = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(6.)
            .width(Size::fill())
            .padding((6., 8., 6., 8.))
            .corner_radius(8.)
            .background(if editable || matches!(self.mode, FieldMode::Loading(_)) {
                p.surface
            } else {
                p.sunken
            })
            .map(border, Rect::border);
        if let FieldMode::Loading(what) = &self.mode {
            field = field.child(
                line(what.clone(), look.form.body(), 400, p.ink_subtle).width(Size::flex(1.)),
            );
        } else if self.chosen.is_empty() {
            field = field.child(
                line(
                    self.placeholder.clone(),
                    look.form.body(),
                    400,
                    p.ink_subtle,
                )
                .width(Size::flex(1.)),
            );
        } else {
            let mut chips = rect()
                .horizontal()
                .width(Size::flex(1.))
                .spacing(6.)
                .cross_align(Alignment::center());
            for (label, remove) in &self.chosen {
                let mut chip = ChipItem::new(label.clone());
                chip = if editable {
                    match remove.clone() {
                        Some(action) => chip.tone(ChipTone::Input).on_press(move || action.call()),
                        None => chip.tone(ChipTone::Selected).icon_none(),
                    }
                } else if read_only {
                    chip.tone(ChipTone::Filled)
                } else {
                    chip.tone(ChipTone::Selected).icon_none()
                };
                chips = chips.child(chip);
            }
            field = field.child(chips);
        }
        let trailing = match &self.mode {
            FieldMode::Loading(_) => Spinner::new(16., p.focus).into_element(),
            FieldMode::ReadOnly => Icon::new(IconName::Lock, 16., p.ink_subtle).into_element(),
            FieldMode::Editable | FieldMode::Disabled => {
                Icon::new(IconName::ChevronRight, 16., p.ink_subtle).into_element()
            }
        };
        // 48 on phones and 29 on the tray, with the padding.
        let inner = if look.form.is_phone() { 36. } else { 17. };
        field = field.child(super::at_least(inner, trailing));
        let field = interactive(
            field,
            state,
            editable,
            AccessibilityRole::Button,
            self.on_press.clone(),
        )
        .a11y_alt(if self.count.is_empty() {
            self.label.clone()
        } else {
            format!("{}, {}", self.label, self.count)
        });
        let count_color = if error { p.danger } else { p.ink_subtle };
        let below = self
            .error
            .clone()
            .map(|e| text(e, 12., 400, p.danger).width(Size::fill()))
            .or_else(|| {
                self.helper
                    .clone()
                    .map(|h| text(h, 12., 400, p.ink_subtle).width(Size::fill()))
            });
        rect()
            .width(Size::fill())
            .spacing(6.)
            .opacity(if disabled { 0.5 } else { 1. })
            .child(
                rect()
                    .horizontal()
                    .content(Content::flex())
                    .cross_align(Alignment::center())
                    .spacing(8.)
                    .width(Size::fill())
                    .child(line(self.label.clone(), 13., 500, p.ink_muted).width(Size::flex(1.)))
                    .maybe(!self.count.is_empty(), |r| {
                        r.child(line(self.count.clone(), 12., 400, count_color))
                    }),
            )
            .child(field)
            .maybe_child(below)
    }
}

/// `SelectCard`: a radio choice with a title and a description (off and on
/// by default, hover, focus, pressed and disabled).
#[derive(Clone, PartialEq)]
pub struct SelectCard {
    on: bool,
    title: String,
    description: String,
    enabled: bool,
    on_press: Option<Action>,
}

impl SelectCard {
    pub fn new(on: bool, title: impl Into<String>, description: impl Into<String>) -> Self {
        Self {
            on,
            title: title.into(),
            description: description.into(),
            enabled: true,
            on_press: None,
        }
    }
    #[must_use]
    pub const fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        self
    }
}

impl Component for SelectCard {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let enabled = self.enabled;
        let hovered = *state.hovered.read() && enabled;
        let pressed = *state.pressed.read() && enabled;
        let on = self.on;
        let (bg, border) = match (on, pressed, hovered) {
            (_, true, _) => (
                p.sunken,
                if on {
                    outline(2., p.accent)
                } else {
                    outline(1., p.border)
                },
            ),
            (true, false, _) => (p.selection, outline(2., p.accent)),
            (false, false, true) => (p.ground, outline(1., p.border_strong)),
            (false, false, false) => (p.surface, outline(1., p.border)),
        };
        let s = MarkState {
            hovered: false,
            pressed: false,
            focused: false,
            enabled,
            error: false,
        };
        super::use_arrow_member(state.a11y, enabled, self.on_press.clone());
        let el = rect()
            .horizontal()
            .content(Content::flex())
            .spacing(12.)
            .width(Size::fill())
            .padding((12., 14., 12., 12.))
            .corner_radius(12.)
            .background(bg)
            .border(border)
            .opacity(if enabled { 1. } else { 0.45 })
            .maybe(state.keyboard_focused(), |r| {
                r.shadow(p.focus_ring()).shadow(p.focus_gap())
            })
            .a11y_alt(format!("{}. {}", self.title, self.description))
            .a11y_builder(move |node| {
                node.set_toggled(if on {
                    accesskit::Toggled::True
                } else {
                    accesskit::Toggled::False
                });
            })
            .child(radio_circle(on, s, p))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .spacing(2.)
                    .child(
                        text(self.title.clone(), look.form.body(), 600, p.ink).width(Size::fill()),
                    )
                    .child(
                        text(self.description.clone(), 12., 400, p.ink_muted).width(Size::fill()),
                    ),
            );
        interactive(
            el,
            state,
            enabled,
            AccessibilityRole::RadioButton,
            self.on_press.clone(),
        )
    }
}

/// Radio options (`RadioOption`, `SelectCard`, single `PickerRow`s) that
/// form one choice: assistive technology hears them as a group named
/// `label`, and the arrow keys move between them, choosing as they go.
#[derive(Clone, PartialEq)]
pub struct RadioGroup {
    label: String,
    spacing: f32,
    selects: bool,
    children: Vec<Element>,
}

impl std::fmt::Debug for RadioGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RadioGroup")
            .field("label", &self.label)
            .field("options", &self.children.len())
            .finish_non_exhaustive()
    }
}

impl RadioGroup {
    pub fn new(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            spacing: 0.,
            selects: true,
            children: Vec::new(),
        }
    }
    /// The arrows only move the focus: pressing an option does more than
    /// choose it (the picker closes), so Space or Enter chooses.
    #[must_use]
    pub const fn focus_only(mut self) -> Self {
        self.selects = false;
        self
    }
    #[must_use]
    pub const fn spacing(mut self, spacing: f32) -> Self {
        self.spacing = spacing;
        self
    }
}

impl ChildrenExt for RadioGroup {
    fn children_mut(&mut self) -> &mut Vec<Element> {
        &mut self.children
    }
}

impl Component for RadioGroup {
    fn render(&self) -> impl IntoElement {
        let group = super::use_arrow_group(self.selects);
        rect()
            .width(Size::fill())
            .spacing(self.spacing)
            .a11y_role(AccessibilityRole::RadioGroup)
            .a11y_alt(self.label.clone())
            .on_key_down(move |e: Event<KeyboardEventData>| group.on_key(&e))
            .children(self.children.clone())
    }
}
