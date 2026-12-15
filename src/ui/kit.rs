//! Component library, mirroring page "01 · Componentes" of the Penpot file
//! plus the additions of page 07 (rule cards, pickers, review blocks).

mod chrome;
mod controls;
mod feedback;
mod rows;
mod rules;

pub use chrome::*;
pub use controls::*;
pub use feedback::*;
pub use rows::*;
pub use rules::*;

use std::cell::RefCell;
use std::rc::Rc;

use freya::prelude::*;

use crate::ui::theme::Palette;

/// Text with the line height of the type scale (1.35).
pub fn text(content: impl Into<String>, size: f32, weight: i32, color: Color) -> Label {
    label()
        .text(content.into())
        .font_size(size)
        .font_weight(weight)
        .color(color)
        .line_height(1.35)
}

/// Single-line text truncated at the end.
pub fn line(content: impl Into<String>, size: f32, weight: i32, color: Color) -> Label {
    text(content, size, weight, color)
        .max_lines(1)
        .text_overflow(TextOverflow::Ellipsis)
}

/// Pieces of metadata separated by a small dot drawn as a shape.
#[must_use]
pub fn meta(parts: &[String], size: f32, color: Color) -> Element {
    let mut row = rect()
        .horizontal()
        .cross_align(Alignment::center())
        .spacing(3.5);
    let mut first = true;
    for part in parts.iter().filter(|p| !p.is_empty()) {
        if !first {
            row = row.child(
                rect()
                    .width(Size::px(2.))
                    .height(Size::px(2.))
                    .corner_radius(1.)
                    .background(color),
            );
        }
        first = false;
        row = row.child(line(part.clone(), size, 400, color));
    }
    row.into_element()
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

/// White card with border and radius 12 that groups rows.
#[must_use]
pub fn card(palette: Palette) -> Rect {
    rect()
        .width(Size::fill())
        .background(palette.surface)
        .border(
            Border::new()
                .width(1.)
                .alignment(BorderAlignment::Inner)
                .fill(palette.border),
        )
        .corner_radius(12.)
        // Rows fill their own background; the 1 px keeps the border visible.
        .padding(1.)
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

/// Joins rows with dividers.
#[must_use]
pub fn rows(palette: Palette, items: Vec<Element>) -> Rect {
    let mut out = card(palette);
    let count = items.len();
    for (i, item) in items.into_iter().enumerate() {
        out = out.child(item);
        if i + 1 < count {
            out = out.child(divider(palette));
        }
    }
    out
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
