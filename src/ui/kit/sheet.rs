//! Bottom sheet with the drag behaviour of Android's Material sheets.
//!
//! The sheet opens at its collapsed height: the whole content when it
//! fits in [`PEEK`] of the window, else that much. Dragging moves it;
//! dragging up past the collapsed height expands it to the content's
//! height (at most the window below the status bar) only when the content
//! is taller; releasing snaps it to the nearest height, or closes it when
//! it was dragged below half its collapsed height or flung down. Inside,
//! the content scrolls with the same gesture: a drag down first scrolls
//! the content back to its top and then moves the sheet, a drag up first
//! expands the sheet and then scrolls. The scrim fades with the sheet.

use std::time::{Duration, Instant};

use freya::animation::{
    AnimNum, Ease, Function, OnChange, OnCreation, use_animation_with_dependencies,
};
use freya::prelude::*;
use freya::torin::geometry::Vector2D;

use crate::ui::kit::Action;
use crate::ui::theme::use_look;

/// Share of the window a collapsed sheet may take.
const PEEK: f32 = 0.6;

/// Content taller than the collapsed sheet by less than this opens whole.
const MIN_EXPANSION: f32 = 48.;

/// Movement before a press becomes a drag (taps still reach buttons).
const SLOP: f32 = 6.;

/// Release speed (logical pixels per second) that counts as a fling.
const FLING: f32 = 900.;

/// A drag that stopped longer ago than this released at rest.
const STILL: Duration = Duration::from_millis(100);

/// Snap animation length.
const SNAP_MS: u64 = 240;

/// Grabber: top padding and bar height.
const GRABBER: f32 = 8. + 5.;

/// Where the sheet rests.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Detent {
    Collapsed,
    Expanded,
    Hidden,
}

/// Heights the sheet can rest at, from what it measured.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Heights {
    collapsed: f32,
    expanded: f32,
}

impl Heights {
    /// `natural`: the sheet's height with all its content; `room`: the
    /// window below the status bar; `window`: the whole window.
    fn new(natural: f32, room: f32, window: f32) -> Self {
        let expanded = natural.min(room);
        let peek = window * PEEK;
        let collapsed = if expanded - peek < MIN_EXPANSION {
            expanded
        } else {
            peek
        };
        Self {
            collapsed,
            expanded,
        }
    }

    const fn of(self, detent: Detent) -> f32 {
        match detent {
            Detent::Collapsed => self.collapsed,
            Detent::Expanded => self.expanded,
            Detent::Hidden => 0.,
        }
    }

    fn expandable(self) -> bool {
        self.expanded > self.collapsed
    }

    /// Where a drag released at `height`, moving at `speed` (positive
    /// downwards), comes to rest.
    fn settle(self, height: f32, speed: f32) -> Detent {
        if speed > FLING {
            return if self.expandable() && height > self.collapsed + 1. {
                Detent::Collapsed
            } else {
                Detent::Hidden
            };
        }
        if speed < -FLING {
            return if self.expandable() {
                Detent::Expanded
            } else {
                Detent::Collapsed
            };
        }
        if height < self.collapsed / 2. {
            Detent::Hidden
        } else if self.expandable() && height > self.collapsed.midpoint(self.expanded) {
            Detent::Expanded
        } else {
            Detent::Collapsed
        }
    }
}

/// A press on the sheet that may become a drag.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Gesture {
    start: f32,
    last: f32,
    at: Instant,
    /// Logical pixels per second, positive downwards.
    speed: f32,
    dragging: bool,
}

/// An animated move of the sheet between two heights.
#[derive(Clone, Copy, PartialEq, Debug)]
struct Snap {
    from: f32,
    to: f32,
    turn: u32,
}

/// Moves the sheet to a detent, animated from where it is.
#[derive(Clone, Copy)]
struct Motion {
    detent: State<Detent>,
    drag: State<Option<f32>>,
    snap: State<Snap>,
    heights: Option<Heights>,
}

impl Motion {
    fn to(mut self, to: Detent, from: f32) {
        let Some(heights) = self.heights else {
            return;
        };
        self.detent.set(to);
        self.drag.set(None);
        let turn = self.snap.peek().turn + 1;
        self.snap.set(Snap {
            from,
            to: heights.of(to),
            turn,
        });
    }
}

/// Bottom sheet over a scrim, for phones.
#[derive(Clone, PartialEq)]
pub struct BottomSheet {
    content: Element,
    on_dismiss: Action,
    label: Option<String>,
    inset: f32,
    gap: f32,
    max_width: f32,
}

impl BottomSheet {
    #[must_use]
    pub const fn new(content: Element, on_dismiss: Action) -> Self {
        Self {
            content,
            on_dismiss,
            label: None,
            inset: 20.,
            gap: 16.,
            max_width: 600.,
        }
    }

    /// Side padding of the content.
    #[must_use]
    pub const fn inset(mut self, inset: f32) -> Self {
        self.inset = inset;
        self
    }

    /// What assistive technology calls the sheet (its title).
    #[must_use]
    pub fn label(mut self, label: Option<String>) -> Self {
        self.label = label;
        self
    }

    /// Space between the grabber and the content.
    #[must_use]
    pub const fn gap(mut self, gap: f32) -> Self {
        self.gap = gap;
        self
    }
}

impl Component for BottomSheet {
    #[expect(
        clippy::too_many_lines,
        reason = "one gesture: measuring, dragging, snapping and scrolling together"
    )]
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        // The sheet holds the focus while open and gives it back after.
        let scope = crate::ui::kit::use_focus_scope();
        let mut window = use_state(|| 0_f32);
        let mut content = use_state(|| None::<f32>);
        let detent = use_state(|| Detent::Collapsed);
        let mut drag = use_state(|| None::<f32>);
        let mut gesture = use_state(|| None::<Gesture>);
        let snap = use_state(|| Snap {
            from: 0.,
            to: 0.,
            turn: 0,
        });
        let controller = use_scroll_controller(ScrollConfig::default);
        let mut viewport = use_state(|| 0_f32);
        let animation = use_animation_with_dependencies(&*snap.read(), |conf, s| {
            conf.on_creation(OnCreation::Finish);
            conf.on_change(OnChange::Rerun);
            AnimNum::new(s.from, s.to)
                .time(SNAP_MS)
                .function(Function::Cubic)
                .ease(Ease::Out)
        });

        let bottom = (look.insets.bottom_clear() + 8.).max(16.);
        let chrome = GRABBER + self.gap + bottom;
        let room = (*window.read() - look.insets.top).max(0.);
        let measured = *content.read();
        let heights = measured.map(|c| Heights::new(chrome + c, room, *window.read()));
        let animating = *animation.is_running().read();
        let resting = heights.map_or(0., |h| h.of(*detent.read()));
        let height = match *drag.read() {
            Some(h) => h,
            None if animating => animation.get().value(),
            None => resting,
        };
        let shown = heights.map_or(0., |h| (height / h.collapsed.max(1.)).clamp(0., 1.));

        // Closes once the closing snap has run.
        let on_dismiss = self.on_dismiss.clone();
        use_side_effect(move || {
            if !*animation.is_running().read() && *detent.read() == Detent::Hidden {
                on_dismiss.call();
            }
        });

        let motion = Motion {
            detent,
            drag,
            snap,
            heights,
        };
        let close = move || motion.to(Detent::Hidden, height);

        let on_pointer_down = move |e: Event<PointerEventData>| {
            #[expect(clippy::cast_possible_truncation, reason = "window coordinates")]
            let y = e.global_location().y as f32;
            gesture.set(Some(Gesture {
                start: y,
                last: y,
                at: Instant::now(),
                speed: 0.,
                dragging: false,
            }));
        };
        let on_move = move |e: Event<PointerEventData>| {
            let Some(mut press) = *gesture.peek() else {
                return;
            };
            let Some(heights) = heights else {
                return;
            };
            #[expect(clippy::cast_possible_truncation, reason = "window coordinates")]
            let pointer = e.global_location().y as f32;
            if !press.dragging {
                if (pointer - press.start).abs() < SLOP {
                    return;
                }
                press.dragging = true;
                press.last = pointer;
                let mut scroll = controller;
                scroll.begin_drag();
            }
            let dy = pointer - press.last;
            let now = Instant::now();
            let dt = now.duration_since(press.at).as_secs_f32().max(1. / 240.);
            press.speed = 0.2f32.mul_add(press.speed, 0.8 * (dy / dt));
            press.last = pointer;
            press.at = now;
            gesture.set(Some(press));
            e.prevent_default();

            let mut scroll = controller;
            let scrolled = -scroll.position().y;
            let mut sheet = drag.peek().unwrap_or(height);
            if dy < 0. {
                // Up: expand first, then scroll the content.
                let grow = (heights.expanded - sheet).max(0.).min(-dy);
                sheet += grow;
                let rest = -dy - grow;
                if rest > 0. {
                    scroll.drag(Vector2D::new(0., rest));
                    #[expect(clippy::cast_possible_truncation, reason = "whole pixels")]
                    scroll.scroll_to_y((scroll.position().y - rest) as i32);
                }
            } else {
                // Down: scroll the content to its top first, then the sheet.
                let back = scrolled.min(dy).max(0.);
                if back > 0. {
                    scroll.drag(Vector2D::new(0., -back));
                    #[expect(clippy::cast_possible_truncation, reason = "whole pixels")]
                    scroll.scroll_to_y((scroll.position().y + back) as i32);
                }
                sheet = (sheet - (dy - back)).max(0.);
            }
            drag.set(Some(sheet));
        };
        let on_up = move |e: Event<PointerEventData>| {
            let Some(g) = *gesture.peek() else {
                return;
            };
            gesture.set(None);
            if !g.dragging {
                return;
            }
            e.prevent_default();
            let Some(heights) = heights else {
                return;
            };
            let h = drag.peek().unwrap_or(height);
            let speed = if g.at.elapsed() > STILL { 0. } else { g.speed };
            let to = heights.settle(h, speed);
            if to != Detent::Hidden {
                let mut c = controller;
                let natural = content.peek().unwrap_or_default();
                let width = 0.;
                c.release_drag(
                    c.position(),
                    Size2D::new(width, natural),
                    Size2D::new(width, *viewport.peek()),
                );
            }
            motion.to(to, h);
        };

        let side = self.inset;
        let gap = self.gap;
        rect()
            .position(Position::new_global().top(0.).left(0.))
            .layer(Layer::Overlay)
            .width(Size::window_percent(100.))
            .height(Size::window_percent(100.))
            .background(p.scrim.with_af32(shown))
            .main_align(Alignment::end())
            .cross_align(Alignment::center())
            .on_sized(move |e: Event<SizedEventData>| window.set_if_modified(e.area.height()))
            .on_press(move |_| close())
            .on_global_key_down({
                let scope = scope.clone();
                move |e: Event<KeyboardEventData>| {
                    scope.on_key(&e);
                    if e.key == Key::Named(NamedKey::Escape) {
                        close();
                    }
                }
            })
            .on_capture_global_pointer_move(on_move)
            .on_capture_global_pointer_up(on_up)
            .child(
                rect()
                    .width(Size::fill())
                    .max_width(Size::px(self.max_width))
                    .height(Size::px(height))
                    .content(Content::flex())
                    .overflow(Overflow::Clip)
                    .on_press(|e: Event<PressEventData>| e.stop_propagation())
                    .on_pointer_down(on_pointer_down)
                    .background(p.surface)
                    .corner_radius(CornerRadius::new(16., 16., 0., 0.))
                    .border(
                        Border::new()
                            .width(1.)
                            .alignment(BorderAlignment::Inner)
                            .fill(p.border),
                    )
                    .shadow(p.elevation(-4., 24., 0.2))
                    .a11y_id(scope.id)
                    .a11y_focusable(true)
                    .a11y_role(AccessibilityRole::Dialog)
                    .a11y_alt(
                        self.label
                            .clone()
                            .unwrap_or_else(|| acequia_i18n::t!("kit-dialog").to_owned()),
                    )
                    .a11y_builder(accesskit::Node::set_modal)
                    .child(Grabber {
                        gap,
                        close: Action::new(close),
                    })
                    .child(
                        ScrollView::new_controlled(controller)
                            .width(Size::fill())
                            .height(Size::flex(1.))
                            .show_scrollbar(false)
                            .drag_scrolling(false)
                            .on_sized(move |e: Event<SizedEventData>| {
                                viewport.set_if_modified(e.area.height());
                            })
                            .child(
                                rect()
                                    .width(Size::fill())
                                    .padding((0., side))
                                    .on_sized(move |e: Event<SizedEventData>| {
                                        content.set_if_modified(Some(e.area.height()));
                                    })
                                    .child(self.content.clone()),
                            ),
                    )
                    .child(rect().width(Size::fill()).height(Size::px(bottom))),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{Detent, Heights};

    #[test]
    fn short_content_opens_whole_and_does_not_expand() {
        let h = Heights::new(300., 800., 844.);
        assert!((h.collapsed - 300.).abs() < f32::EPSILON);
        assert!(!h.expandable());
    }

    #[test]
    fn tall_content_peeks_and_expands_to_the_room() {
        let h = Heights::new(1200., 800., 844.);
        assert!((h.collapsed - 506.4).abs() < 0.01);
        assert!((h.expanded - 800.).abs() < f32::EPSILON);
    }

    #[test]
    fn releases_snap_or_close() {
        let h = Heights::new(1200., 800., 844.);
        assert_eq!(h.settle(200., 0.), Detent::Hidden);
        assert_eq!(h.settle(520., 0.), Detent::Collapsed);
        assert_eq!(h.settle(700., 0.), Detent::Expanded);
        assert_eq!(h.settle(700., 2000.), Detent::Collapsed);
        assert_eq!(h.settle(500., 2000.), Detent::Hidden);
        assert_eq!(h.settle(520., -2000.), Detent::Expanded);
        let short = Heights::new(300., 800., 844.);
        assert_eq!(short.settle(290., -2000.), Detent::Collapsed);
    }
}

/// The sheet's grabber, also a "Close" button for the keyboard and
/// assistive technology (dragging is not available to them).
#[derive(Clone, PartialEq)]
struct Grabber {
    gap: f32,
    close: Action,
}

impl Component for Grabber {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let state = crate::ui::kit::use_interaction();
        let handle = rect()
            .width(Size::px(36.))
            .height(Size::px(5.))
            .corner_radius(3.)
            .background(p.border)
            .maybe(state.keyboard_focused(), |r| {
                r.shadow(p.focus_ring()).shadow(p.focus_gap())
            });
        // Not pressed by pointers: a drag that starts on the grabber must
        // not close the sheet when it ends there.
        let key_close = self.close.clone();
        let at_close = self.close.clone();
        crate::ui::kit::interactive(
            rect()
                .width(Size::fill())
                .padding((8., 0., self.gap, 0.))
                .center()
                .a11y_alt(acequia_i18n::t!("kit-close").to_owned())
                .a11y_builder(|n| n.add_action(AccessibilityAction::Click))
                .on_key_down(move |e: Event<KeyboardEventData>| {
                    if e.is_press_event() {
                        key_close.call();
                    }
                })
                .on_accessibility_action(move |e: Event<AccessibilityActionEventData>| {
                    if e.action == AccessibilityAction::Click {
                        at_close.call();
                    }
                })
                .child(handle),
            state,
            true,
            AccessibilityRole::Button,
            None,
        )
    }
}
