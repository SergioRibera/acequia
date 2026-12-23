//! Values that are read, compared and copied: `InviteLink`, `QRCode`,
//! `DetailRow` and `Keycap`, plus the fade that cuts long values.

use acequia_i18n::t;
use std::time::Duration;

use freya::prelude::*;

use super::{Action, Spinner, interactive, line, text, use_interaction};
use crate::ui::icons::{Icon, IconName};
use crate::ui::theme::{MONO_FAMILY, Palette, use_look};

/// How long "Copiado" stays before the button reads "Copiar" again.
const COPIED_FOR: Duration = Duration::from_secs(2);

/// Monospaced value (keys, fingerprints, codes, links, addresses).
pub fn mono(content: impl Into<String>, size: f32, color: Color) -> Label {
    label()
        .text(content.into())
        .font_family(MONO_FAMILY)
        .font_size(super::scaled(size))
        .font_weight(400)
        .color(color)
        .line_height(1.35)
        .max_lines(1)
}

/// The right edge of a cut value: transparent to `bg` over 32 px, laid over
/// the value's end (long links and fingerprints fade out instead of ending
/// in an ellipsis character).
#[must_use]
pub fn fade(bg: Color) -> Rect {
    rect()
        .position(Position::new_absolute().top(0.).right(0.))
        .width(Size::px(32.))
        .height(Size::fill())
        .background(
            LinearGradient::new()
                .angle(90.)
                .stop((bg.with_a(0), 0.))
                .stop((bg, 100.)),
        )
}

/// A single-line monospaced value that may be longer than its box: laid
/// out at its natural width and clipped by the box, with a fade over the
/// cut.
#[must_use]
pub fn faded_mono(value: &str, size: f32, color: Color, bg: Color) -> Rect {
    let width = crate::ui::measure::mono_width(value, size);
    rect()
        .width(Size::flex(1.))
        .overflow(Overflow::Clip)
        .child(mono(value.to_owned(), size, color).width(Size::px(width)))
        .child(fade(bg))
}

/// State of an `InviteLink` field besides pointer and focus.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum LinkState {
    #[default]
    Live,
    /// The invite can no longer be used: struck through, "Vencida" badge.
    Expired,
}

/// `InviteLink`: the link cut with a fade and a copy button that confirms
/// with "Copiado" (default, hover, focus, pressed, copied, expired).
#[derive(Clone, PartialEq)]
pub struct InviteLink {
    link: String,
    state: LinkState,
    on_copy: Option<Action>,
}

impl InviteLink {
    pub fn new(link: impl Into<String>) -> Self {
        Self {
            link: link.into(),
            state: LinkState::Live,
            on_copy: None,
        }
    }
    #[must_use]
    pub const fn state(mut self, state: LinkState) -> Self {
        self.state = state;
        self
    }
    /// Copies the link; the field shows "Copiado" for two seconds.
    #[must_use]
    pub fn on_copy(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_copy = Some(Action::new(action));
        self
    }
}

/// The link as the boards print it: without the scheme.
fn shown(link: &str) -> &str {
    link.split_once("://").map_or(link, |(_, rest)| rest)
}

impl Component for InviteLink {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let mut copied = use_state(|| false);
        let expired = self.state == LinkState::Expired;
        let hovered = *state.hovered.read() && !expired;
        let pressed = *state.pressed.read() && !expired;
        let is_copied = *copied.read() && !expired;
        let bg = if expired || pressed {
            p.sunken
        } else {
            p.surface
        };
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
        let value_color = if expired { p.ink_subtle } else { p.ink };
        let value = shown(&self.link).to_owned();
        let width = crate::ui::measure::mono_width(&value, 12.);
        let value_el = rect()
            .width(Size::flex(1.))
            .overflow(Overflow::Clip)
            .child(
                mono(value, 12., value_color)
                    .width(Size::px(width))
                    .maybe(expired, |l| l.text_decoration(TextDecoration::LineThrough)),
            )
            .child(fade(bg));
        let on_copy = self.on_copy.clone();
        let copy = move || {
            if let Some(action) = &on_copy {
                action.call();
            }
            copied.set(true);
            spawn(async move {
                crate::backend::sleep(COPIED_FOR).await;
                copied.set(false);
            });
        };
        let trailing: Element = if expired {
            rect()
                .padding((2., 8., 2., 8.))
                .corner_radius(6.)
                .background(p.danger_subtle)
                .child(line(t!("kit-expired"), 11., 600, p.danger))
                .into_element()
        } else {
            let (icon, label, ink, fill) = if is_copied {
                (
                    IconName::Check,
                    t!("kit-copied"),
                    p.accent_ink,
                    Some(p.accent_subtle),
                )
            } else {
                (
                    IconName::Copy,
                    t!("kit-copy"),
                    p.ink_muted,
                    hovered.then_some(p.sunken),
                )
            };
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
                .child(Icon::new(icon, 16., ink))
                .child(line(label, 13., 600, ink))
                .into_element()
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
            .a11y_alt(if expired {
                t!("kit-expired-invitation-link").to_owned()
            } else if is_copied {
                t!("kit-link-copied").to_owned()
            } else {
                t!("kit-copy-invitation-link").to_owned()
            })
            .child(Icon::new(
                IconName::Link,
                16.,
                if expired { p.ink_subtle } else { p.accent },
            ))
            .child(value_el)
            .child(trailing);
        interactive(
            el,
            state,
            !expired,
            AccessibilityRole::Button,
            (!expired).then(|| Action::new(copy)),
        )
    }
}

/// What a QR card shows.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum QrState {
    /// The live code of `link`.
    Live(String),
    Loading,
    /// The invite expired, its uses ran out or it was revoked: the code is
    /// faded under a label, so a screenshot cannot pass for a live invite.
    Gone {
        icon: IconName,
        tone: GoneTone,
        title: String,
        caption: String,
    },
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GoneTone {
    Danger,
    Success,
}

/// Side of the QR card and of the code inside it (design/invites.md 3).
const QR_CARD: f32 = 232.;
const QR_CODE: f32 = 195.;
/// Smallest side of a module a phone's camera reads well off a screen.
const QR_MODULE: f32 = 3.;
/// White modules around the code.
const QR_QUIET: f32 = 4.;

/// `QRCode`: dark modules on white in both themes, quiet zone included in
/// the card (default, loading, expired, used, revoked).
#[derive(Clone, PartialEq)]
pub struct QrCard {
    state: QrState,
    size: f32,
}

impl QrCard {
    #[must_use]
    pub const fn new(state: QrState) -> Self {
        Self {
            state,
            size: QR_CARD,
        }
    }
    /// Card side on phones, where the code takes the card width.
    #[must_use]
    pub const fn size(mut self, size: f32) -> Self {
        self.size = size;
        self
    }
}

impl Component for QrCard {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        // The card is always light: a code is read off a white surface.
        let light = Palette::LIGHT;
        // A long link has more modules: the card grows to keep them legible.
        let needed = match &self.state {
            QrState::Live(link) => QR_MODULE * qr_modules(link),
            QrState::Loading | QrState::Gone { .. } => 0.,
        };
        let code = (self.size * QR_CODE / QR_CARD).max(needed);
        let side = self.size.max((2. * QR_QUIET).mul_add(QR_MODULE, needed));
        let card = rect()
            .width(Size::px(side))
            .height(Size::px(side))
            .corner_radius(12.)
            .background(light.surface)
            .border(
                Border::new()
                    .width(1.)
                    .alignment(BorderAlignment::Inner)
                    .fill(look.palette.border),
            )
            .center();
        match &self.state {
            QrState::Live(link) => card.child(qr(link, code, light.ink)),
            QrState::Loading => card.child(
                rect()
                    .width(Size::px(code))
                    .height(Size::px(code))
                    .corner_radius(4.)
                    .background(light.sunken)
                    .center()
                    .child(Spinner::new(20., light.focus)),
            ),
            QrState::Gone {
                icon,
                tone,
                title,
                caption,
            } => {
                let tint = match tone {
                    GoneTone::Danger => light.danger,
                    GoneTone::Success => light.success,
                };
                card.child(
                    rect()
                        .width(Size::px(code))
                        .height(Size::px(code))
                        .child(
                            rect()
                                .position(Position::new_absolute())
                                .opacity(0.1)
                                .child(qr("acequia://join?v=1&expired", code, light.ink)),
                        )
                        .child(
                            rect()
                                .width(Size::fill())
                                .height(Size::fill())
                                .center()
                                .spacing(6.)
                                .child(Icon::new(*icon, 20., tint))
                                .child(line(title.clone(), 14., 600, light.ink))
                                .child(
                                    text(caption.clone(), 12., 400, light.ink_muted)
                                        .text_align(TextAlign::Center)
                                        .width(Size::fill()),
                                ),
                        ),
                )
            }
        }
    }
}

/// Modules at each side of the QR code of `data`.
fn qr_modules(data: &str) -> f32 {
    qrcode::QrCode::with_error_correction_level(data.as_bytes(), qrcode::EcLevel::M)
        .ok()
        .and_then(|code| u16::try_from(code.width()).ok())
        .map_or(0., f32::from)
}

/// QR code of `data` at error correction level M, drawn with one rectangle
/// per run of dark modules.
#[must_use]
pub fn qr(data: &str, size: f32, color: Color) -> Rect {
    let Ok(code) = qrcode::QrCode::with_error_correction_level(data.as_bytes(), qrcode::EcLevel::M)
    else {
        return rect();
    };
    let width = code.width();
    let colors = code.to_colors();
    // Whole-pixel modules, so neighbouring modules never show seams.
    let count = u16::try_from(width).unwrap_or(u16::MAX);
    let module = (size / f32::from(count)).floor().max(1.);
    let edge = module * f32::from(count);
    let mut grid = rect()
        .width(Size::px(edge))
        .height(Size::px(edge))
        .a11y_alt(t!("kit-invitation-qr-code").to_owned());
    for (y, row) in colors.chunks(width).enumerate() {
        let mut line_el = rect().horizontal().height(Size::px(module));
        let mut x = 0;
        while x < row.len() {
            let dark = row.get(x) == Some(&qrcode::Color::Dark);
            let run = row
                .iter()
                .skip(x)
                .take_while(|c| (**c == qrcode::Color::Dark) == dark)
                .count();
            let span = u16::try_from(run).unwrap_or(u16::MAX);
            line_el = line_el.child(
                rect()
                    .width(Size::px(module * f32::from(span)))
                    .height(Size::px(module))
                    .maybe(dark, |r| r.background(color)),
            );
            x += run;
        }
        grid = grid.child(line_el.key(y));
    }
    grid
}

/// What a detail row shows at its right.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum DetailValue {
    Text(String),
    /// Monospaced (keys, fingerprints, selectors, addresses).
    Mono(String),
    /// Monospaced with a copy button.
    Copy(String),
    /// A status word in a coloured badge.
    Badge {
        label: String,
        icon: Option<IconName>,
        tone: BadgeTone,
    },
    /// A value that opens more (chevron).
    Link(String),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BadgeTone {
    Success,
    Danger,
    Warning,
    Neutral,
}

/// `DetailRow`: a label at the left and its value at the right (text,
/// copy, badge, link). An empty value reads "Sin asignar".
#[derive(Clone, PartialEq)]
pub struct DetailRow {
    label: String,
    value: DetailValue,
    height: f32,
    on_press: Option<Action>,
}

impl DetailRow {
    pub fn new(label: impl Into<String>, value: DetailValue) -> Self {
        Self {
            label: label.into(),
            value,
            height: 48.,
            on_press: None,
        }
    }
    pub fn text(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self::new(label, DetailValue::Text(value.into()))
    }
    pub fn mono(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self::new(label, DetailValue::Mono(value.into()))
    }
    /// Row height of the board it sits on (40 to 52).
    #[must_use]
    pub const fn height(mut self, height: f32) -> Self {
        self.height = height;
        self
    }
    /// Copies (copy rows) or opens (link rows).
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        self
    }
}

impl Component for DetailRow {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let pressable = self.on_press.is_some();
        let hovered = *state.hovered.read() && pressable;
        let bg = if hovered { p.ground } else { p.surface };
        let value: Element = match &self.value {
            DetailValue::Text(v) | DetailValue::Link(v) => {
                let (shown, color) = if v.is_empty() {
                    (t!("kit-unassigned").to_owned(), p.ink_subtle)
                } else {
                    (v.clone(), p.ink)
                };
                let width = crate::ui::measure::text_width(&shown, 13., 500);
                rect()
                    .width(Size::px(width))
                    .max_width(Size::percent(65.))
                    .overflow(Overflow::Clip)
                    .child(line(shown, 13., 500, color).width(Size::px(width)))
                    .into_element()
            }
            DetailValue::Mono(v) | DetailValue::Copy(v) => {
                mono(v.clone(), 12., p.ink).into_element()
            }
            DetailValue::Badge { label, icon, tone } => {
                let (fill, ink) = match tone {
                    BadgeTone::Success => (p.success_subtle, p.success),
                    BadgeTone::Danger => (p.danger_subtle, p.danger),
                    BadgeTone::Warning => (p.warning_subtle, p.warning),
                    BadgeTone::Neutral => (p.sunken, p.ink_muted),
                };
                rect()
                    .horizontal()
                    .cross_align(Alignment::center())
                    .spacing(4.)
                    .padding((2., 8., 2., 8.))
                    .corner_radius(6.)
                    .background(fill)
                    .map(*icon, |r, i| r.child(Icon::new(i, 12., ink)))
                    .child(line(label.clone(), 11., 600, ink))
                    .into_element()
            }
        };
        let trailing = match &self.value {
            DetailValue::Copy(_) => Some(Icon::new(IconName::Copy, 16., p.ink_subtle)),
            DetailValue::Link(_) => Some(Icon::new(IconName::ChevronRight, 16., p.ink_subtle)),
            _ => None,
        };
        let el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(12.)
            .width(Size::fill())
            .height(Size::px(self.height + crate::ui::kit::grow(13.)))
            .padding((0., 12., 0., 12.))
            .background(bg)
            .maybe(state.keyboard_focused(), |r| {
                r.shadow(Shadow::new().inset().spread(2.).color(p.focus))
            })
            .child(line(self.label.clone(), 13., 400, p.ink_muted).width(Size::flex(1.)))
            .child(value)
            .maybe_child(trailing);
        if pressable {
            interactive(
                el.a11y_alt(self.label.clone()),
                state,
                true,
                AccessibilityRole::Button,
                self.on_press.clone(),
            )
        } else {
            el
        }
    }
}

/// `Keycap`: a keyboard key drawn as text ("Ctrl", "D"), never a symbol.
#[must_use]
pub fn keycap(key: &str, p: Palette) -> Rect {
    rect()
        .height(Size::px(16.))
        .padding((1., 5., 1., 5.))
        .corner_radius(4.)
        .background(p.sunken)
        .border(
            Border::new()
                .width(1.)
                .alignment(BorderAlignment::Inner)
                .fill(p.border),
        )
        .center()
        .child(line(key.to_owned(), 11., 500, p.ink_muted))
}
