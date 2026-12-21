//! Secrets shown once (`SecretField`) and the status-code column of
//! activity and delivery rows (design/integrations.md section 7).

use std::time::Duration;

use freya::prelude::*;

use super::{Action, fade, interactive, line, mono, use_interaction};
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
        let pressable = matches!(self.show, SecretShow::Revealed(_) | SecretShow::Reveal(_))
            && !self.busy;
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
                .height(Size::px(if look.form.is_phone() { 40. } else { 36. }))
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
                "Copiado",
                p.accent_ink,
                Some(p.accent_subtle),
            ),
            SecretShow::Revealed(_) => {
                button(Some(IconName::Copy), "Copiar", p.ink_muted, hover_fill)
            }
            SecretShow::Reveal(_) if self.busy => {
                button(Some(IconName::Loader), "Mostrar", p.ink_subtle, None)
            }
            SecretShow::Reveal(_) => button(Some(IconName::Eye), "Mostrar", p.accent, hover_fill),
            SecretShow::Masked(_) => button(None, "Ya se mostró", p.ink_subtle, None),
        };
        let alt = match &self.show {
            SecretShow::Revealed(_) if is_copied => "Secreto copiado",
            SecretShow::Revealed(_) => "Copiar el secreto",
            SecretShow::Reveal(_) => "Mostrar el secreto una vez",
            SecretShow::Masked(_) => "El secreto ya se mostró",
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
            .height(Size::px(if look.form.is_phone() { 48. } else { 44. }))
            .padding((0., 4., 0., 12.))
            .corner_radius(10.)
            .background(bg)
            .border(border)
            .maybe(state.keyboard_focused(), |r| r.shadow(p.focus_ring()))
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
                .font_size(12.)
                .font_weight(600)
                .color(ink)
                .max_lines(1),
        )
}
