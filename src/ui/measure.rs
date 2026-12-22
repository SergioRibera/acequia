//! Text measurement with the bundled typeface.
//!
//! Wrapping rows (chips that flow onto the next line) need each chip's
//! natural width up front: the layout engine measures children against the
//! space left on the line, so a chip would shrink and truncate instead of
//! moving to the next line.

use std::cell::RefCell;
use std::collections::HashMap;

use freya::engine::prelude::{
    FontCollection, FontMgr, FontStyle, ParagraphBuilder, ParagraphStyle, Slant, TextStyle,
    TypefaceFontProvider, Weight, Width,
};

use crate::ui::theme::{FONT_FAMILY, FONTS, MONO_FAMILY};

thread_local! {
    static COLLECTION: FontCollection = collection();
    static CACHE: RefCell<HashMap<(String, u32, i32), f32>> = RefCell::new(HashMap::new());
}

fn collection() -> FontCollection {
    let mut provider = TypefaceFontProvider::new();
    let manager = FontMgr::default();
    for (name, bytes) in FONTS {
        if let Some(typeface) =
            manager.new_from_data(freya::engine::prelude::SkData::new_copy(bytes), None)
        {
            provider.register_typeface(typeface, Some(name));
        }
    }
    let mut collection = FontCollection::new();
    collection.set_default_font_manager(Some(provider.into()), None);
    collection
}

/// Width in logical pixels of `text` set at `size` and `weight`.
#[must_use]
pub fn text_width(text: &str, size: f32, weight: i32) -> f32 {
    width_in(FONT_FAMILY, text, size, weight)
}

/// Width of `text` in the monospaced face (links and keys laid out at
/// their natural width and cut by their box).
#[must_use]
pub fn mono_width(text: &str, size: f32) -> f32 {
    width_in(MONO_FAMILY, text, size, 400)
}

fn width_in(family: &str, text: &str, size: f32, weight: i32) -> f32 {
    // Measured as drawn: at the system's text scale.
    let size = crate::ui::kit::scaled(size);
    let key = (format!("{family}\u{0}{text}"), size.to_bits(), weight);
    if let Some(width) = CACHE.with(|c| c.borrow().get(&key).copied()) {
        return width;
    }
    let width = COLLECTION.with(|collection| {
        let mut style = TextStyle::new();
        style.set_font_size(size);
        style.set_font_families(&[family]);
        style.set_font_style(FontStyle::new(
            Weight::from(weight),
            Width::NORMAL,
            Slant::Upright,
        ));
        let mut builder = ParagraphBuilder::new(&ParagraphStyle::new(), collection.clone());
        builder.push_style(&style);
        builder.add_text(text);
        let mut paragraph = builder.build();
        paragraph.layout(f32::MAX);
        paragraph.max_intrinsic_width().ceil()
    });
    CACHE.with(|c| c.borrow_mut().insert(key, width));
    width
}
