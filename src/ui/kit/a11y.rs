//! What assistive technology and the keyboard need beyond what each
//! control draws: states on the accessibility node, live regions, arrow
//! keys inside a group of options, focus kept inside a modal layer and
//! the system's text size.
//!
//! Freya hands the tree to AccessKit (AT-SPI on Linux, UI Automation on
//! Windows, `NSAccessibility` on macOS, Android's accessibility services
//! through the adapter the app enables), moves the focus with Tab and
//! Shift+Tab and presses the focused node with Enter or Space. The kit
//! adds what Freya leaves to each application:
//!
//! - [`ArrowGroup`]: tabs, segments and radio options answer the arrow
//!   keys the way platform controls do (the next option is chosen and
//!   focused).
//! - [`FocusScope`]: a dialog or sheet keeps Tab inside itself, takes the
//!   focus when it opens and gives it back when it closes.
//! - [`text_scale`]: text follows the system's text size (Android's font
//!   scale, GNOME's text scaling, Windows' text size), through istmo.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use freya::prelude::*;

use super::Action;

/// Per-thread state: each window renders on its own thread (tests run
/// several at once).
mod tls {
    #![allow(
        clippy::missing_const_for_thread_local,
        reason = "the initializers are const; clippy for Android targets still flags the expansion"
    )]

    use std::cell::Cell;

    thread_local! {
        pub(super) static OPEN_LAYERS: Cell<u32> = const { Cell::new(0) };
        pub(super) static TEXT_SCALE: Cell<f32> = const { Cell::new(1.) };
    }
}

use tls::{OPEN_LAYERS, TEXT_SCALE};

/// Politeness of a live region.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Announce {
    /// Read when the screen reader is idle (snackbars, connection state).
    Polite,
    /// Read at once, interrupting (errors).
    Assertive,
}

impl Announce {
    const fn live(self) -> accesskit::Live {
        match self {
            Self::Polite => accesskit::Live::Polite,
            Self::Assertive => accesskit::Live::Assertive,
        }
    }
}

/// Marks a node as a live region: assistive technology reads its name
/// whenever it changes.
pub fn live(announce: Announce) -> impl FnOnce(&mut accesskit::Node) {
    move |node| node.set_live(announce.live())
}

/// Hides a node and everything in it from assistive technology
/// (decorative icons, drawings that repeat a label next to them).
pub fn hidden(node: &mut accesskit::Node) {
    node.set_hidden();
}

/// The checked state of a switch, checkbox or toggle button.
pub fn toggled(on: bool) -> impl FnOnce(&mut accesskit::Node) {
    move |node| {
        node.set_toggled(if on {
            accesskit::Toggled::True
        } else {
            accesskit::Toggled::False
        });
    }
}

/// The selected state of a tab, segment or option.
pub fn selected(on: bool) -> impl FnOnce(&mut accesskit::Node) {
    move |node| node.set_selected(on)
}

/// Whether what a control opens (a picker, a menu) is open.
pub fn expanded(open: bool) -> impl FnOnce(&mut accesskit::Node) {
    move |node| node.set_expanded(open)
}

/// A control whose work is under way (a button showing its spinner).
pub fn busy(on: bool) -> impl FnOnce(&mut accesskit::Node) {
    move |node| {
        if on {
            node.set_busy();
        } else {
            node.clear_busy();
        }
    }
}

// ---------------------------------------------------------------------
// Arrow keys inside a group of options.
// ---------------------------------------------------------------------

struct Member {
    id: AccessibilityId,
    enabled: bool,
    select: Option<Action>,
}

/// Tabs, segments or radio options that move with the arrow keys.
///
/// The container provides the group with [`use_arrow_group`] and handles the
/// keys with [`ArrowGroup::on_key`]; each option joins it with
/// [`use_arrow_member`]. An arrow moves the focus to the next (or
/// previous) enabled option, wrapping at the ends, and chooses it unless
/// choosing does more than mark it (a picker that closes when a row is
/// pressed); Home and End go to the first and last.
#[derive(Clone)]
pub struct ArrowGroup(Rc<RefCell<Vec<Member>>>, bool);

impl PartialEq for ArrowGroup {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.0, &other.0)
    }
}

impl std::fmt::Debug for ArrowGroup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArrowGroup")
            .field("options", &self.0.borrow().len())
            .field("selects", &self.1)
            .finish()
    }
}

impl ArrowGroup {
    /// Handles an arrow key pressed on one of the group's options; other
    /// keys and keys pressed elsewhere are left alone.
    pub fn on_key(&self, e: &Event<KeyboardEventData>) {
        if !e.modifiers.is_empty() {
            return;
        }
        let step = match e.key {
            Key::Named(NamedKey::ArrowRight | NamedKey::ArrowDown) => Step::Next,
            Key::Named(NamedKey::ArrowLeft | NamedKey::ArrowUp) => Step::Previous,
            Key::Named(NamedKey::Home) => Step::First,
            Key::Named(NamedKey::End) => Step::Last,
            _ => return,
        };
        let target = {
            let members = self.0.borrow();
            let Some(current) = members.iter().position(|m| m.id.is_focused()) else {
                return;
            };
            let enabled: Vec<usize> = (0..members.len()).filter(|&i| members[i].enabled).collect();
            let Some(at) = enabled.iter().position(|&i| i == current) else {
                return;
            };
            let next = match step {
                Step::Next => enabled[(at + 1) % enabled.len()],
                Step::Previous => enabled[(at + enabled.len() - 1) % enabled.len()],
                Step::First => enabled[0],
                Step::Last => enabled[enabled.len() - 1],
            };
            (next != current).then(|| {
                let select = members[next].select.clone().filter(|_| self.1);
                (members[next].id, select)
            })
        };
        e.stop_propagation();
        if let Some((id, select)) = target {
            if let Some(select) = select {
                select.call();
            }
            id.request_focus();
        }
    }
}

#[derive(Clone, Copy)]
enum Step {
    Next,
    Previous,
    First,
    Last,
}

/// Provides an [`ArrowGroup`] to the options rendered inside; `selects`:
/// moving also chooses.
#[must_use]
pub fn use_arrow_group(selects: bool) -> ArrowGroup {
    use_provide_context(|| ArrowGroup(Rc::new(RefCell::new(Vec::new())), selects))
}

/// Joins the nearest [`ArrowGroup`], if any, as the option focused by
/// `id`; `select` chooses it. Options join in the order they first
/// render, which is their order on screen.
pub fn use_arrow_member(id: AccessibilityId, enabled: bool, select: Option<Action>) {
    let group = use_try_consume::<ArrowGroup>();
    let joined = use_hook({
        let group = group.clone();
        move || {
            if let Some(group) = &group {
                group.0.borrow_mut().push(Member {
                    id,
                    enabled,
                    select: None,
                });
            }
            Rc::new(Cell::new(group.is_some()))
        }
    });
    if let Some(group) = &group
        && joined.get()
        && let Some(member) = group.0.borrow_mut().iter_mut().find(|m| m.id == id)
    {
        member.enabled = enabled;
        member.select = select;
    }
    use_drop(move || {
        if let Some(group) = group {
            group.0.borrow_mut().retain(|m| m.id != id);
        }
    });
}

// ---------------------------------------------------------------------
// Focus kept inside modal layers.
// ---------------------------------------------------------------------

/// The focusable controls of a dialog or sheet.
///
/// It keeps the focus among them while it is open: Tab past the last control comes back to
/// the first (Shift+Tab the other way), the layer takes the focus when it
/// opens and gives it back to what held it when it closes.
#[derive(Clone)]
pub struct FocusScope {
    members: Rc<RefCell<Vec<AccessibilityId>>>,
    /// The id of the layer itself, focused when it opens.
    pub id: AccessibilityId,
    backwards: Rc<Cell<bool>>,
}

impl PartialEq for FocusScope {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.members, &other.members)
    }
}

impl std::fmt::Debug for FocusScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FocusScope")
            .field("id", &self.id)
            .field("controls", &self.members.borrow().len())
            .finish_non_exhaustive()
    }
}

impl FocusScope {
    /// Remembers which way Tab moved last, so a focus that left the layer
    /// comes back at the right end. Call from the layer's global key
    /// handler.
    pub fn on_key(&self, e: &Event<KeyboardEventData>) {
        if e.key == Key::Named(NamedKey::Tab) {
            self.backwards.set(e.modifiers.contains(Modifiers::SHIFT));
        }
    }
}

/// Whether a dialog or sheet is open in this window's thread: the keys it
/// handles (Escape closes it) must not also act on the screen below.
#[must_use]
pub fn modal_open() -> bool {
    OPEN_LAYERS.with(|n| n.get() > 0)
}

/// Opens a focus scope for a modal layer rendered by the calling
/// component: every control rendered inside joins it (through
/// [`use_scope_member`]), and the layer's node must carry
/// [`FocusScope::id`].
#[must_use]
pub fn use_focus_scope() -> FocusScope {
    let scope = use_provide_context(|| FocusScope {
        members: Rc::new(RefCell::new(Vec::new())),
        id: AccessibilityId::new_unique(),
        backwards: Rc::new(Cell::new(false)),
    });
    // What held the focus before the layer opened gets it back.
    let (window, previous) = use_hook(|| {
        let platform = Platform::get().current_window();
        let previous = *platform.focused_accessibility_id.peek();
        scope.id.request_focus();
        (platform.id, previous)
    });
    use_hook(|| OPEN_LAYERS.with(|n| n.set(n.get() + 1)));
    use_drop(move || {
        OPEN_LAYERS.with(|n| n.set(n.get().saturating_sub(1)));
        // The window may be closing with the layer in it: nothing to give
        // the focus back to then.
        if let Some(window) = Platform::get().try_window(window) {
            window.send(UserEvent::FocusAccessibilityNode(
                AccessibilityFocusStrategy::Node(previous),
            ));
        }
    });
    let platform = Platform::get().current_window();
    let watched = scope.clone();
    use_side_effect(move || {
        let focused = *platform.focused_accessibility_id.read();
        let members = watched.members.borrow();
        if focused == watched.id || members.contains(&focused) || members.is_empty() {
            return;
        }
        let back = if watched.backwards.get() {
            members.last()
        } else {
            members.first()
        };
        if let Some(id) = back {
            id.request_focus();
        }
    });
    scope
}

/// Joins the nearest [`FocusScope`], if any, as a control focused by `id`.
pub fn use_scope_member(id: AccessibilityId) {
    let scope = use_try_consume::<FocusScope>();
    use_hook({
        let scope = scope.clone();
        move || {
            if let Some(scope) = scope {
                scope.members.borrow_mut().push(id);
            }
        }
    });
    use_drop(move || {
        if let Some(scope) = scope {
            scope.members.borrow_mut().retain(|m| *m != id);
        }
    });
}

// ---------------------------------------------------------------------
// The system's text size.
// ---------------------------------------------------------------------

/// Largest text scale honoured: Android's largest font size and twice
/// the default elsewhere; layouts are checked at it.
pub const MAX_TEXT_SCALE: f32 = 2.;

/// Sizes text for the system's text scale `scale` from now on, on this
/// thread (each window renders on its own; tests run several at once).
pub fn set_text_scale(scale: f32) {
    TEXT_SCALE.with(|s| s.set(clamp_scale(scale)));
}

/// The text scale in effect on this thread.
#[must_use]
pub fn text_scale() -> f32 {
    TEXT_SCALE.with(Cell::get)
}

/// A usable text scale: the system's, between 1 and [`MAX_TEXT_SCALE`]
/// (smaller text than the boards' would fall below legible sizes).
#[must_use]
pub const fn clamp_scale(scale: f32) -> f32 {
    if scale.is_finite() {
        scale.clamp(1., MAX_TEXT_SCALE)
    } else {
        1.
    }
}

/// The size to draw text of `size` at the current text scale.
///
/// Large text grows less than body text, the way Android 14 scales fonts
/// non-linearly, so titles keep fitting their lines: up to 16 px the full
/// scale applies, above it the extra size shrinks with the size (never
/// below half of it).
#[must_use]
pub fn scaled(size: f32) -> f32 {
    scaled_by(size, text_scale())
}

/// How much taller a line of `size` px text is at the current text
/// scale: what a box of fixed height around it must add.
#[must_use]
pub fn grow(size: f32) -> f32 {
    (scaled(size) - size) * 1.35
}

/// [`scaled`] at an explicit scale.
#[must_use]
pub fn scaled_by(size: f32, scale: f32) -> f32 {
    let weight = (16. / size).clamp(0.5, 1.);
    size * (scale - 1.).mul_add(weight, 1.)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_text_follows_the_scale_and_titles_grow_less() {
        assert!((scaled_by(14., 1.) - 14.).abs() < f32::EPSILON);
        assert!((scaled_by(14., 2.) - 28.).abs() < f32::EPSILON);
        assert!((scaled_by(32., 2.) - 48.).abs() < f32::EPSILON);
        let expected = 24. * 0.3_f32.mul_add(16. / 24., 1.);
        assert!((scaled_by(24., 1.3) - expected).abs() < 1e-4);
    }

    #[test]
    fn scales_are_kept_between_one_and_the_maximum() {
        assert!((clamp_scale(0.85) - 1.).abs() < f32::EPSILON);
        assert!((clamp_scale(3.) - MAX_TEXT_SCALE).abs() < f32::EPSILON);
        assert!((clamp_scale(f32::NAN) - 1.).abs() < f32::EPSILON);
        assert!((clamp_scale(1.3) - 1.3).abs() < f32::EPSILON);
    }
}
