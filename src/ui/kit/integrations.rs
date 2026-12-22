//! Pieces of page 10 (design/integrations.md section 7): secrets shown
//! once (`SecretField`), the status-code column of activity and delivery
//! rows, and the list row of tokens, webhooks and deliveries.

use acequia_i18n::t;
use std::time::Duration;

use freya::prelude::*;

use super::{
    Action, ChipItem, ChipTone, Toggle, fade, interactive, line, mono, text, use_interaction,
};
use crate::ui::icons::{Icon, IconName};
use crate::ui::theme::{MONO_FAMILY, Palette, use_look};

/// How long "Copiado" stays before the button reads "Copiar" again.
const COPIED_FOR: Duration = Duration::from_secs(2);

/// Dots that stand for the hidden part of a secret.
const MASK_DOTS: usize = 10;

/// What a [`SecretField`] shows.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SecretShow {
    /// The whole value, cut by a fade, with "Copiar" (`revealed`).
    Revealed(String),
    /// Only the prefix and a mask, with "Mostrar": the one view left
    /// (`reveal`).
    Reveal(String),
    /// Only the prefix and a mask: it was already shown (`masked`).
    Masked(String),
}

/// `SecretField`: an API token or signing secret, shown once, copied as
/// sensitive. Leads with the `key` icon; URLs use `InviteLink` instead.
#[derive(Clone, PartialEq)]
pub struct SecretField {
    show: SecretShow,
    busy: bool,
    on_press: Option<Action>,
}

impl SecretField {
    #[must_use]
    pub const fn new(show: SecretShow) -> Self {
        Self {
            show,
            busy: false,
            on_press: None,
        }
    }
    /// Copies (revealed) or asks for the value (reveal).
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        self
    }
    /// The value is being fetched ("Mostrar" waits).
    #[must_use]
    pub const fn busy(mut self, busy: bool) -> Self {
        self.busy = busy;
        self
    }
}

/// Ten 5 px dots in the text colour: the mask is drawn, never typed.
fn mask(color: Color) -> Rect {
    let mut dots = rect()
        .horizontal()
        .cross_align(Alignment::center())
        .spacing(3.);
    for _ in 0..MASK_DOTS {
        dots = dots.child(
            rect()
                .width(Size::px(5.))
                .height(Size::px(5.))
                .corner_radius(2.5)
                .background(color),
        );
    }
    dots
}

impl Component for SecretField {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let mut copied = use_state(|| false);
        let pressable =
            matches!(self.show, SecretShow::Revealed(_) | SecretShow::Reveal(_)) && !self.busy;
        let hovered = *state.hovered.read() && pressable;
        let pressed = *state.pressed.read() && pressable;
        let is_copied = *copied.read() && matches!(self.show, SecretShow::Revealed(_));
        let bg = if pressed { p.sunken } else { p.surface };
        let border = if is_copied {
            Border::new()
                .width(1.5)
                .alignment(BorderAlignment::Inner)
                .fill(p.accent)
        } else {
            Border::new()
                .width(1.)
                .alignment(BorderAlignment::Inner)
                .fill(if hovered { p.border_strong } else { p.border })
        };
        let value: Element = match &self.show {
            SecretShow::Revealed(value) => {
                let width = crate::ui::measure::mono_width(value, 12.);
                rect()
                    .width(Size::flex(1.))
                    .overflow(Overflow::Clip)
                    .child(mono(value.clone(), 12., p.ink).width(Size::px(width)))
                    .child(fade(bg))
                    .into_element()
            }
            SecretShow::Reveal(prefix) | SecretShow::Masked(prefix) => rect()
                .width(Size::flex(1.))
                .horizontal()
                .cross_align(Alignment::center())
                .spacing(4.)
                .overflow(Overflow::Clip)
                .child(mono(prefix.clone(), 12., p.ink))
                .child(mask(p.ink_muted))
                .into_element(),
        };
        let button = |icon: Option<IconName>, label: &str, ink: Color, fill: Option<Color>| {
            rect()
                .horizontal()
                .cross_align(Alignment::center())
                .spacing(6.)
                .height(Size::px(
                    if look.form.is_phone() { 40. } else { 36. } + crate::ui::kit::grow(13.),
                ))
                .padding((0., 10., 0., 10.))
                .corner_radius(8.)
                .map(fill, Rect::background)
                .map(icon, |r, i| r.child(Icon::new(i, 16., ink)))
                .child(line(label.to_owned(), 13., 600, ink))
                .into_element()
        };
        let hover_fill = hovered.then_some(p.sunken);
        let trailing = match &self.show {
            SecretShow::Revealed(_) if is_copied => button(
                Some(IconName::Check),
                t!("kit-copied"),
                p.accent_ink,
                Some(p.accent_subtle),
            ),
            SecretShow::Revealed(_) => button(
                Some(IconName::Copy),
                t!("kit-copy"),
                p.ink_muted,
                hover_fill,
            ),
            SecretShow::Reveal(_) if self.busy => {
                button(Some(IconName::Loader), t!("kit-show"), p.ink_subtle, None)
            }
            SecretShow::Reveal(_) => {
                button(Some(IconName::Eye), t!("kit-show"), p.accent, hover_fill)
            }
            SecretShow::Masked(_) => button(None, t!("kit-already-shown"), p.ink_subtle, None),
        };
        let alt = match &self.show {
            SecretShow::Revealed(_) if is_copied => t!("kit-secret-copied"),
            SecretShow::Revealed(_) => t!("kit-copy-secret"),
            SecretShow::Reveal(_) => t!("kit-show-secret-once"),
            SecretShow::Masked(_) => t!("kit-secret-was-already-shown"),
        };
        let on_press = self.on_press.clone();
        let revealed = matches!(self.show, SecretShow::Revealed(_));
        let press = move || {
            if let Some(action) = &on_press {
                action.call();
            }
            if revealed {
                copied.set(true);
                spawn(async move {
                    crate::backend::sleep(COPIED_FOR).await;
                    copied.set(false);
                });
            }
        };
        let el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(8.)
            .width(Size::fill())
            .height(Size::px(
                if look.form.is_phone() { 48. } else { 44. } + crate::ui::kit::grow(13.),
            ))
            .padding((0., 4., 0., 12.))
            .corner_radius(10.)
            .background(bg)
            .border(border)
            .maybe(state.keyboard_focused(), |r| {
                r.shadow(p.focus_ring()).shadow(p.focus_gap())
            })
            .a11y_alt(alt.to_owned())
            .child(Icon::new(IconName::Key, 16., p.accent))
            .child(value)
            .child(trailing);
        interactive(
            el,
            state,
            pressable,
            AccessibilityRole::Button,
            pressable.then(|| Action::new(press)),
        )
    }
}

/// `StatusCode` tile: 44 by 24, the HTTP status (or `ERR` when no answer
/// came) in mono on success or danger subtle, leading activity and
/// delivery rows so a column of failures reads at a glance.
#[must_use]
pub fn status_tile(status: Option<u16>, p: Palette) -> Rect {
    let ok = status.is_some_and(|s| (200..300).contains(&s));
    let (fill, ink) = if ok {
        (p.success_subtle, p.success)
    } else {
        (p.danger_subtle, p.danger)
    };
    rect()
        .width(Size::px(44.))
        .height(Size::px(24.))
        .corner_radius(6.)
        .background(fill)
        .center()
        .child(
            label()
                .text(status.map_or_else(|| "ERR".to_owned(), |s| s.to_string()))
                .font_family(MONO_FAMILY)
                .font_size(super::scaled(12.))
                .font_weight(600)
                .color(ink)
                .max_lines(1),
        )
}

/// What leads a [`ListRow`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ListLead {
    /// A 36 px tile with an icon; `accent` for live items.
    Icon { icon: IconName, accent: bool },
    /// The [`status_tile`] of a call or delivery.
    Status(Option<u16>),
}

/// What ends a [`ListRow`].
#[derive(Clone, PartialEq, Debug)]
pub enum ListEnd {
    Chevron,
    /// An on/off switch of its own (W02), beside the row's press.
    Switch {
        on: bool,
        action: Action,
    },
    Nothing,
}

/// `ListRow`: lead tile, title (mono for names and routes), one or two
/// lines and state chips, ending in a chevron or a switch.
#[derive(Clone, PartialEq)]
pub struct ListRow {
    lead: ListLead,
    title: String,
    mono: bool,
    lines: Vec<String>,
    chips: Vec<(String, ChipTone)>,
    end: ListEnd,
    on_press: Option<Action>,
}

impl ListRow {
    #[must_use]
    pub fn new(lead: ListLead, title: impl Into<String>) -> Self {
        Self {
            lead,
            title: title.into(),
            mono: false,
            lines: Vec::new(),
            chips: Vec::new(),
            end: ListEnd::Nothing,
            on_press: None,
        }
    }
    /// The title in 13/500 mono (token names, routes).
    #[must_use]
    pub const fn mono(mut self) -> Self {
        self.mono = true;
        self
    }
    #[must_use]
    pub fn line(mut self, line: impl Into<String>) -> Self {
        let line = line.into();
        if !line.is_empty() {
            self.lines.push(line);
        }
        self
    }
    #[must_use]
    pub fn chip(mut self, label: impl Into<String>, tone: ChipTone) -> Self {
        self.chips.push((label.into(), tone));
        self
    }
    #[must_use]
    pub fn end(mut self, end: ListEnd) -> Self {
        self.end = end;
        self
    }
    /// Opens the item; the row ends in a chevron unless it has a switch.
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        if self.end == ListEnd::Nothing {
            self.end = ListEnd::Chevron;
        }
        self
    }
}

impl Component for ListRow {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let pressable = self.on_press.is_some();
        let bg = if *state.hovered.read() && pressable {
            p.ground
        } else {
            p.surface
        };
        let lead: Element = match self.lead {
            ListLead::Icon { icon, accent } => rect()
                .width(Size::px(36.))
                .height(Size::px(36.))
                .corner_radius(10.)
                .background(if accent { p.accent_subtle } else { p.sunken })
                .center()
                .child(Icon::new(
                    icon,
                    18.,
                    if accent { p.accent_ink } else { p.ink_muted },
                ))
                .into_element(),
            ListLead::Status(code) => status_tile(code, p).into_element(),
        };
        let title: Element = if self.mono {
            mono(self.title.clone(), 13., p.ink)
                .font_weight(500)
                .into_element()
        } else {
            // Wraps: a long name may differ from the next only at its end.
            text(self.title.clone(), look.form.body(), 600, p.ink)
                .width(Size::fill())
                .into_element()
        };
        let mut middle = rect().width(Size::flex(1.)).spacing(2.).child(title);
        for l in &self.lines {
            middle = middle.child(text(l.clone(), 12., 400, p.ink_subtle).width(Size::fill()));
        }
        if !self.chips.is_empty() {
            let mut chips = rect().horizontal().spacing(6.).padding((2., 0., 0., 0.));
            for (label, tone) in &self.chips {
                chips = chips.child(ChipItem::new(label.clone()).tone(*tone));
            }
            middle = middle.child(chips);
        }
        let end: Option<Element> = match &self.end {
            ListEnd::Chevron => {
                Some(Icon::new(IconName::ChevronRight, 16., p.ink_subtle).into_element())
            }
            ListEnd::Switch { on, action } => {
                let action = action.clone();
                Some(
                    Toggle::new(*on, self.title.clone())
                        .on_change(move || action.call())
                        .into_element(),
                )
            }
            ListEnd::Nothing => None,
        };
        let el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(10.)
            .width(Size::fill())
            .padding((10., 12., 10., 12.))
            .background(bg)
            .a11y_alt(self.title.clone())
            .child(lead)
            .child(middle)
            .maybe_child(end);
        interactive(
            el,
            state,
            pressable,
            AccessibilityRole::Link,
            self.on_press.clone(),
        )
    }
}
