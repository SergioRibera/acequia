//! `NetworkSwitcher` and `NetworkRow` (page 01, used on page 09): the
//! header that shows the active network and the rows of saved networks.

use acequia_i18n::t;
use freya::prelude::*;

use super::{Action, IconButton, Spinner, badge, interactive, line, use_interaction};
use crate::backend::{NetworkHue, NetworkState, SavedNetwork};
use crate::ui::icons::{Icon, IconName};
use crate::ui::theme::{Palette, use_look};

/// Fill and letter colour of a tile of `hue`.
#[must_use]
pub const fn tile_colors(hue: NetworkHue, p: Palette) -> (Color, Color) {
    p.tiles[match hue {
        NetworkHue::Green => 0,
        NetworkHue::Blue => 1,
        NetworkHue::Orange => 2,
        NetworkHue::Red => 3,
        NetworkHue::Teal => 4,
    }]
}

/// How a tile is drawn: the active row's tile is solid accent, a removed
/// network's is grey, the rest take their hue.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TileLook {
    Hue(NetworkHue),
    Solid,
    Muted,
}

/// The initial tile of a network (30 in the header, 32 in rows, 44 on
/// detail screens).
#[must_use]
pub fn network_tile(initial: &str, look: TileLook, size: f32, p: Palette) -> Rect {
    let (bg, ink) = match look {
        TileLook::Hue(hue) => tile_colors(hue, p),
        TileLook::Solid => (p.accent, p.on_accent),
        TileLook::Muted => (p.sunken, p.ink_subtle),
    };
    let font = if size >= 40. {
        16.
    } else if size >= 32. {
        14.
    } else {
        13.
    };
    rect()
        .width(Size::px(size))
        .height(Size::px(size))
        .corner_radius(if size >= 40. { 12. } else { 8. })
        .background(bg)
        .center()
        // A drawing like an icon: its letter keeps the tile's size whatever
        // the system's text size, and the row around it carries the name.
        .a11y_builder(super::hidden)
        .child(
            label()
                .text(initial.to_owned())
                .font_size(font)
                .font_weight(600)
                .color(ink)
                .max_lines(1),
        )
}

/// The tile look of `network` in a row.
#[must_use]
pub const fn row_tile(network: &SavedNetwork) -> TileLook {
    match network.state {
        NetworkState::Active => TileLook::Solid,
        NetworkState::Revoked => TileLook::Muted,
        _ => TileLook::Hue(network.hue),
    }
}

/// The state word of a row, with its icon and colour (never colour alone).
#[must_use]
pub fn state_label(state: NetworkState, p: Palette) -> (Option<IconName>, &'static str, Color) {
    match state {
        NetworkState::Active => (Some(IconName::Check), t!("kit-active"), p.accent_ink),
        NetworkState::Dormant => (None, t!("kit-disconnected"), p.ink_subtle),
        NetworkState::Pending => (Some(IconName::Clock), t!("kit-pending-2"), p.warning),
        NetworkState::Approved => (None, t!("kit-approved"), p.success),
        NetworkState::NeedsLogin => (Some(IconName::Login), t!("kit-sign-in"), p.accent),
        NetworkState::Revoked => (Some(IconName::Ban), t!("kit-removed"), p.danger),
    }
}

/// What the right column of a row says instead of the state: switching
/// to it, no contact, or when it was used (N20).
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum RowNote {
    State,
    Switching,
    Unreachable,
    Used(String),
}

/// One saved network: tile, name (with the approval badge), "domain,
/// account", its state and a more button.
#[derive(Clone, PartialEq)]
pub struct NetworkRow {
    pub network: SavedNetwork,
    pub note: RowNote,
    /// The row sits in a card (N19, N20) rather than the switcher panel.
    pub in_card: bool,
    pub on_press: Option<Action>,
    pub on_more: Option<Action>,
}

impl Component for NetworkRow {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let n = &self.network;
        let active = n.state == NetworkState::Active;
        let revoked = n.state == NetworkState::Revoked;
        let hovered = *state.hovered.read();
        let bg = if active {
            p.selection
        } else if hovered {
            p.sunken
        } else {
            p.surface
        };
        let (icon, word, color): (Option<IconName>, String, Color) = match &self.note {
            RowNote::State => {
                let (icon, word, color) = state_label(n.state, p);
                (icon, word.to_owned(), color)
            }
            RowNote::Switching => (None, t!("kit-switching").to_owned(), p.warning),
            RowNote::Unreachable => (
                Some(IconName::Alert),
                t!("kit-no-contact").to_owned(),
                p.danger,
            ),
            RowNote::Used(when) => (None, when.clone(), p.ink_subtle),
        };
        let status: Element = rect()
            .horizontal()
            .cross_align(Alignment::center())
            .spacing(4.)
            .width(Size::px(100.))
            .maybe(self.note == RowNote::Switching, |r| {
                r.child(Spinner::new(14., color))
            })
            .map(icon, |r, icon| r.child(Icon::new(icon, 14., color)))
            .child(line(word, 12., 600, color))
            .into_element();
        let more = self.on_more.clone();
        let label = n.label.clone();
        let el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(12.)
            .width(Size::fill())
            .padding((10., 4., 10., 12.))
            .background(bg)
            .maybe(state.keyboard_focused(), |r| {
                r.shadow(p.focus_ring()).shadow(p.focus_gap())
            })
            .a11y_alt(format!("{}, {}", n.label, state_label(n.state, p).1))
            .child(network_tile(&n.initial(), row_tile(n), 32., p))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .spacing(2.)
                    .child(
                        rect()
                            .horizontal()
                            .content(Content::flex())
                            .cross_align(Alignment::center())
                            .spacing(6.)
                            .width(Size::fill())
                            .child(
                                rect()
                                    .width(Size::flex(1.))
                                    .horizontal()
                                    .cross_align(Alignment::center())
                                    .spacing(6.)
                                    .child(line(
                                        n.label.clone(),
                                        14.,
                                        600,
                                        if revoked { p.ink_muted } else { p.ink },
                                    ))
                                    .maybe(n.attention, |r| r.child(badge(1, true, p))),
                            )
                            .child(status),
                    )
                    .child(line(n.detail(), 12., 400, p.ink_subtle)),
            )
            .maybe_child(more.map(move |action| {
                IconButton::new(IconName::More, t!("kit-options-for", label = label))
                    .on_press(move || action.call())
            }));
        interactive(
            el,
            state,
            true,
            AccessibilityRole::Button,
            self.on_press.clone(),
        )
    }
}

/// What the header switcher shows.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum SwitcherShows {
    /// No network is active.
    Nothing,
    /// The active network.
    Network(SavedNetwork),
    /// Switching to this network (N03).
    Switching(SavedNetwork),
}

/// `NetworkSwitcher`: the root header's network pill (closed, open,
/// attention, switching).
#[derive(Clone, PartialEq)]
pub struct NetworkSwitcher {
    pub shows: SwitcherShows,
    pub open: bool,
    pub attention: bool,
    pub on_press: Option<Action>,
}

impl Component for NetworkSwitcher {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        let (tile, name, detail, detail_color, switching) = match &self.shows {
            SwitcherShows::Nothing => (
                network_tile("", TileLook::Muted, 30., p),
                t!("kit-no-active-network").to_owned(),
                t!("kit-choose-network").to_owned(),
                p.ink_subtle,
                false,
            ),
            SwitcherShows::Network(n) => (
                network_tile(&n.initial(), TileLook::Hue(n.hue), 30., p),
                n.label.clone(),
                n.detail(),
                p.ink_subtle,
                false,
            ),
            SwitcherShows::Switching(n) => (
                network_tile(&n.initial(), TileLook::Hue(n.hue), 30., p),
                n.label.clone(),
                t!("kit-switching-networks").to_owned(),
                p.warning,
                true,
            ),
        };
        let trailing: Element = if switching {
            Spinner::new(16., p.status_connecting).into_element()
        } else {
            Icon::new(
                if self.open {
                    IconName::ChevronUp
                } else {
                    IconName::ChevronDown
                },
                16.,
                p.ink_muted,
            )
            .into_element()
        };
        let el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(10.)
            .width(Size::fill())
            .height(Size::px(
                use_look().form.target().max(44.)
                    + crate::ui::kit::grow(15.)
                    + crate::ui::kit::grow(12.),
            ))
            .padding((4., 8., 4., 4.))
            .corner_radius(10.)
            .background(if self.open || hovered {
                p.sunken
            } else {
                p.ground
            })
            .maybe(state.keyboard_focused(), |r| {
                r.shadow(p.focus_ring()).shadow(p.focus_gap())
            })
            .a11y_alt(t!("kit-network-2", name = name))
            .a11y_builder({
                let open = self.open;
                move |node| node.set_expanded(open)
            })
            .child(tile)
            .child(
                rect()
                    .width(Size::flex(1.))
                    .child(
                        rect()
                            .horizontal()
                            .cross_align(Alignment::center())
                            .spacing(6.)
                            .child(line(name, 15., 600, p.ink))
                            .maybe(self.attention, |r| r.child(badge(1, true, p))),
                    )
                    .child(line(detail, 12., 400, detail_color)),
            )
            .child(trailing);
        interactive(
            el,
            state,
            true,
            AccessibilityRole::Button,
            self.on_press.clone(),
        )
    }
}
