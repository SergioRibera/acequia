//! Component library, mirroring page "01 · Componentes" of the Penpot file
//! plus the additions of page 07 (rule cards, pickers, review blocks).

mod a11y;
mod chart;
mod choice;
mod chrome;
mod controls;
mod feedback;
mod integrations;
mod invite;
mod keyboard;
mod networks;
mod rows;
mod rules;
mod sheet;
mod state;

pub use a11y::*;
pub use chart::*;
pub use choice::*;
pub use chrome::*;
pub use controls::*;
pub use feedback::*;
pub use integrations::*;
pub use invite::*;
pub use keyboard::*;
pub use networks::*;
pub use rows::*;
pub use rules::*;
pub use sheet::*;
pub use state::*;

use std::cell::RefCell;

use acequia_i18n::t;
use std::rc::Rc;

use freya::prelude::*;

use crate::ui::theme::Palette;

/// Text with the line height of the type scale (1.35).
pub fn text(content: impl Into<String>, size: f32, weight: i32, color: Color) -> Label {
    label()
        .text(content.into())
        .font_size(scaled(size))
        .font_weight(weight)
        .color(color)
        .line_height(1.35)
}

/// Single-line text, cut by its box (never an ellipsis character).
pub fn line(content: impl Into<String>, size: f32, weight: i32, color: Color) -> Label {
    text(content, size, weight, color)
        .max_lines(1)
        .text_overflow(TextOverflow::Clip)
}

/// Pieces of metadata as one phrase joined by commas ("De sergio, en
/// devs"); the boards never separate metadata with dots.
#[must_use]
pub fn meta(parts: &[String], size: f32, color: Color) -> Element {
    line(sentence(parts), size, 400, color).into_element()
}

/// Wrapping variant of [`meta`] for long descriptions: words joined by commas.
#[must_use]
pub fn sentence(parts: &[String]) -> String {
    parts
        .iter()
        .filter(|p| !p.is_empty())
        .cloned()
        .collect::<Vec<_>>()
        .join(", ")
}

/// Names joined as a list in the current language: "devs y hogar",
/// "a, b and c".
#[must_use]
pub fn and_list(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [rest @ .., last] => t!("list-and", rest = rest.join(", "), last = last),
    }
}

/// Section label above a card ("Direcciones", "BLOQUEOS, SIEMPRE GANAN").
pub fn section(title: impl Into<String>, palette: Palette) -> Label {
    line(title, 12., 600, palette.ink_subtle)
}

/// Upper-case section label of page 07.
#[must_use]
pub fn caps(title: &str, palette: Palette) -> Label {
    line(title.to_uppercase(), 11., 700, palette.ink_subtle).letter_spacing(0.2)
}

/// Body paragraph in muted ink.
pub fn lead(content: impl Into<String>, palette: Palette) -> Label {
    text(content, 13., 400, palette.ink_muted).width(Size::fill())
}

/// Small helper text under a control.
pub fn hint(content: impl Into<String>, palette: Palette) -> Label {
    text(content, 12., 400, palette.ink_subtle).width(Size::fill())
}

/// A callback that can live in props and state.
#[derive(Clone)]
pub struct Action(pub Rc<RefCell<dyn FnMut()>>);

impl Action {
    pub fn new(f: impl FnMut() + 'static) -> Self {
        Self(Rc::new(RefCell::new(f)))
    }
    /// Runs the callback; a re-entrant call from inside it is ignored.
    pub fn call(&self) {
        if let Ok(mut f) = self.0.try_borrow_mut() {
            f();
        }
    }
}

impl PartialEq for Action {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

impl std::fmt::Debug for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Action")
    }
}

/// Corner radius and border width of a card.
const CARD_RADIUS: f32 = 12.;
const CARD_BORDER: f32 = 1.;

/// White card with border and radius 12. Children that fill their own
/// background up to its edge go in [`rows`] or [`card_inside`], which keep
/// them off the border's corners.
#[must_use]
pub fn card(palette: Palette) -> Rect {
    rect()
        .width(Size::fill())
        .background(palette.surface)
        .border(
            Border::new()
                .width(CARD_BORDER)
                .alignment(BorderAlignment::Inner)
                .fill(palette.border),
        )
        .corner_radius(CARD_RADIUS)
        // Keeps the straight sides of the border visible.
        .padding(CARD_BORDER)
        .overflow(Overflow::Clip)
}

/// Divider inset 12 px from the left, between rows of a card.
#[must_use]
pub fn divider(palette: Palette) -> Rect {
    rect().width(Size::fill()).padding((0., 0., 0., 12.)).child(
        rect()
            .width(Size::fill())
            .height(Size::px(1.))
            .background(palette.border),
    )
}

/// Clips `items` to the inner edge of a card's border. A card clips at the
/// outer one: the square corners of its rows would paint over the curve.
#[must_use]
pub fn card_inside(items: Vec<Element>) -> Rect {
    rect()
        .width(Size::fill())
        .corner_radius(CARD_RADIUS - CARD_BORDER)
        .overflow(Overflow::Clip)
        .children(items)
}

/// A card of rows joined with dividers.
#[must_use]
pub fn rows(palette: Palette, items: Vec<Element>) -> Rect {
    let count = items.len();
    let mut out = Vec::with_capacity(count * 2);
    for (i, item) in items.into_iter().enumerate() {
        out.push(item);
        if i + 1 < count {
            out.push(divider(palette).into_element());
        }
    }
    card(palette).child(card_inside(out))
}

/// Square tile with an icon, as in list rows of admin screens.
#[must_use]
pub fn icon_tile(
    icon: crate::ui::icons::IconName,
    size: f32,
    background: Color,
    color: Color,
) -> Rect {
    rect()
        .width(Size::px(size))
        .height(Size::px(size))
        .corner_radius(8.)
        .background(background)
        .center()
        .child(crate::ui::icons::Icon::new(icon, 18., color))
}

/// Gives a list item a stable identity across reorders.
pub fn keyed(key: impl std::hash::Hash, element: impl IntoElement) -> Element {
    rect()
        .width(Size::fill())
        .key(key)
        .child(element)
        .into_element()
}
