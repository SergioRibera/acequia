//! Keeping the field being typed in above the on-screen keyboard.
//!
//! Text fields report where they are while they hold the focus
//! ([`use_field_tracker`]); scrolling bodies ([`KeyboardScroll`]) scroll
//! that field back into view whenever the keyboard, the focused field or
//! the room left for the body changes, the way Android's `adjustResize`
//! and iOS scroll views keep the caret visible.

use freya::prelude::*;

use crate::ui::theme::use_look;

/// Room kept between the field and the keyboard (or the body's edges).
const MARGIN: f32 = 16.;

/// Vertical extent of the focused field, in window coordinates.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct FieldArea {
    id: AccessibilityId,
    top: f32,
    bottom: f32,
}

/// The field holding the focus, shared by the window (provided at the root).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ActiveField(pub State<Option<FieldArea>>);

impl ActiveField {
    /// Provides the window's slot; call once at the root.
    #[must_use]
    pub fn provide() -> Self {
        use_provide_context(|| Self(State::create(None)))
    }
}

/// A text field's link to [`ActiveField`]: give its input [`a11y`](Self::a11y)
/// and report its area with [`sized`](Self::sized). Does nothing outside a
/// window that provides the slot.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FieldTracker {
    /// Accessibility id the field's input must carry.
    pub a11y: AccessibilityId,
    area: State<Option<(f32, f32)>>,
    active: Option<ActiveField>,
}

impl FieldTracker {
    /// The field's layout changed (it moved or the body scrolled).
    pub fn sized(mut self, area: &Area) {
        let extent = (area.min_y(), area.max_y());
        self.area.set_if_modified(Some(extent));
        if let Some(ActiveField(mut active)) = self.active
            && active.peek().is_some_and(|a| a.id == self.a11y)
        {
            active.set_if_modified(Some(FieldArea {
                id: self.a11y,
                top: extent.0,
                bottom: extent.1,
            }));
        }
    }

    fn take(self) {
        let (Some(ActiveField(mut active)), Some((top, bottom))) = (self.active, *self.area.peek())
        else {
            return;
        };
        active.set(Some(FieldArea {
            id: self.a11y,
            top,
            bottom,
        }));
    }
}

/// Hook of a text field: its input's accessibility id, followed so the
/// window knows which field the keyboard types into.
#[must_use]
pub fn use_field_tracker() -> FieldTracker {
    let a11y = use_a11y();
    let focus = use_focus(a11y);
    // A field inside a dialog or sheet keeps the focus there.
    super::use_scope_member(a11y);
    let area = use_state(|| None);
    let active = use_try_consume::<ActiveField>();
    let tracker = FieldTracker { a11y, area, active };
    let focused = focus.read().is_focused();
    use_side_effect_with_deps(&focused, move |&focused| {
        if focused {
            tracker.take();
        }
    });
    // The keyboard closed while this field kept the focus (the back gesture
    // hides it without leaving the field): give the focus up, as native
    // fields do, or Freya shows the keyboard again on the next update.
    let look = use_look();
    let keyboard_up = look.insets.keyboard_up();
    let mut was_up = use_state(|| keyboard_up);
    use_side_effect_with_deps(&keyboard_up, move |&up| {
        let before = *was_up.peek();
        was_up.set_if_modified(up);
        if before && !up && a11y.is_focused() {
            a11y.request_unfocus();
        }
    });
    tracker
}

/// How far a body must scroll (positive: content moves up) so that a
/// field spanning `field` stays inside `viewport`, `MARGIN` from its edges.
fn correction(field: (f32, f32), viewport: (f32, f32)) -> f32 {
    let (top, bottom) = field;
    let (view_top, view_bottom) = viewport;
    let below = bottom + MARGIN - view_bottom;
    if below > 0. {
        // Never push the field's top out above the body.
        return below.min((top - MARGIN - view_top).max(0.));
    }
    let above = view_top - (top - MARGIN);
    if above > 0. { -above } else { 0. }
}

/// The room of the [`KeyboardScroll`] around a node, for content that
/// fills what is left of it ([`StateScreen`](super::StateScreen)).
#[derive(Clone, Copy, PartialEq)]
pub struct ScrollRoom {
    viewport: State<Option<(f32, f32)>>,
    controller: ScrollController,
}

impl ScrollRoom {
    /// Height of the visible body.
    #[must_use]
    pub fn height(self) -> Option<f32> {
        (*self.viewport.read()).map(|(top, bottom)| bottom - top)
    }

    /// Where `area` starts in the scrolled content, whatever the scroll
    /// position (so it does not move as the body scrolls).
    #[must_use]
    pub fn offset_of(self, area: &Area) -> Option<f32> {
        (*self.viewport.peek()).map(|(top, _)| area.min_y() - top - self.controller.position().y)
    }
}

/// A vertical scroll view that keeps the field being typed in visible
/// while the on-screen keyboard is up.
#[derive(Clone, PartialEq)]
pub struct KeyboardScroll {
    width: Size,
    height: Size,
    scrollbar: bool,
    children: Vec<Element>,
}

impl KeyboardScroll {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            width: Size::fill(),
            height: Size::fill(),
            scrollbar: true,
            children: Vec::new(),
        }
    }

    #[must_use]
    pub fn height(mut self, height: Size) -> Self {
        self.height = height;
        self
    }

    #[must_use]
    pub const fn show_scrollbar(mut self, show: bool) -> Self {
        self.scrollbar = show;
        self
    }
}

impl Default for KeyboardScroll {
    fn default() -> Self {
        Self::new()
    }
}

impl ChildrenExt for KeyboardScroll {
    fn children_mut(&mut self) -> &mut Vec<Element> {
        &mut self.children
    }
}

impl Component for KeyboardScroll {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let controller = use_scroll_controller(ScrollConfig::default);
        let mut viewport = use_state(|| None::<(f32, f32)>);
        use_provide_context(|| ScrollRoom {
            viewport,
            controller,
        });
        let active = use_try_consume::<ActiveField>();
        let field = active.and_then(|ActiveField(a)| *a.read());
        // Act when the keyboard, the field or the room change, never when
        // only the field moved: the person may scroll it away on purpose.
        #[expect(
            clippy::cast_possible_truncation,
            reason = "pixel heights compared at whole pixels"
        )]
        let deps = (
            look.insets.keyboard as i32,
            field.map(|f| f.id),
            (*viewport.read()).map(|(_, bottom)| bottom as i32),
        );
        use_side_effect_with_deps(&deps, move |&(keyboard, id, _)| {
            if keyboard <= 0 || id.is_none() {
                return;
            }
            let (Some(field), Some(view)) = (
                active.and_then(|ActiveField(a)| *a.peek()),
                *viewport.peek(),
            ) else {
                return;
            };
            let delta = correction((field.top, field.bottom), view);
            if delta.abs() >= 1. {
                let mut controller = controller;
                #[expect(
                    clippy::cast_possible_truncation,
                    reason = "scroll offsets are whole pixels"
                )]
                let to = (controller.position().y - delta) as i32;
                controller.scroll_to_y(to);
            }
        });
        ScrollView::new_controlled(controller)
            .width(self.width.clone())
            .height(self.height.clone())
            .show_scrollbar(self.scrollbar)
            .on_sized(move |e: Event<SizedEventData>| {
                viewport.set_if_modified(Some((e.area.min_y(), e.area.max_y())));
            })
            .children(self.children.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::correction;

    #[test]
    fn a_field_under_the_keyboard_scrolls_up_to_it() {
        assert!((correction((500., 544.), (100., 400.)) - 160.).abs() < f32::EPSILON);
    }

    #[test]
    fn a_visible_field_stays() {
        assert!(correction((200., 244.), (100., 400.)).abs() < f32::EPSILON);
    }

    #[test]
    fn a_field_above_the_body_scrolls_down_to_it() {
        assert!((correction((40., 84.), (100., 400.)) + 76.).abs() < f32::EPSILON);
    }

    #[test]
    fn a_field_taller_than_the_room_keeps_its_top() {
        assert!((correction((150., 600.), (100., 400.)) - 34.).abs() < f32::EPSILON);
    }
}
