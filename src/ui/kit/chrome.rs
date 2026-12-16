//! Header (root, stack, stack with action), `TabBar` and `ActionBar`.

use freya::prelude::*;

use super::{Action, IconButton, avatar, badge, interactive, line, text, use_interaction};
use crate::ui::icons::{Icon, IconName};
use crate::ui::nav::Tab;
use crate::ui::theme::use_look;

const LOGO: &[u8] = include_bytes!("../../../assets/logo/symbol.svg");
const LOGO_DARK: &[u8] = include_bytes!("../../../assets/logo/symbol-dark.svg");

/// The acequia symbol at `size`.
#[derive(Clone, Copy, PartialEq)]
pub struct Logo {
    pub size: f32,
}

impl Component for Logo {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        SvgViewer::new(if p.dark { LOGO_DARK } else { LOGO })
            .width(Size::px(self.size))
            .height(Size::px(self.size))
    }
}

/// Root header: logo, network switcher and avatar.
#[derive(Clone, PartialEq)]
pub struct RootHeader {
    pub org: String,
    pub initials: String,
    pub on_network: Option<Action>,
    pub on_avatar: Option<Action>,
}

impl Component for RootHeader {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let network = NetworkSwitch {
            org: self.org.clone(),
            on_press: self.on_network.clone(),
        };
        let avatar_state = use_interaction();
        let avatar_el = rect()
            .corner_radius(16.)
            .maybe(avatar_state.keyboard_focused(), |r| {
                r.shadow(p.focus_ring())
            })
            .a11y_alt("Cuenta".to_owned())
            .child(avatar(&self.initials, 32., p));
        rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(8.)
            .width(Size::fill())
            .height(Size::px(56.))
            .padding((0., 12., 0., 16.))
            .background(p.ground)
            .child(Logo { size: 24. })
            .child(rect().width(Size::flex(1.)).child(network))
            .child(interactive(
                avatar_el,
                avatar_state,
                true,
                AccessibilityRole::Button,
                self.on_avatar.clone(),
            ))
    }
}

#[derive(Clone, PartialEq)]
struct NetworkSwitch {
    org: String,
    on_press: Option<Action>,
}

impl Component for NetworkSwitch {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        let el = rect()
            .horizontal()
            .cross_align(Alignment::center())
            .spacing(4.)
            .height(Size::px(36.))
            .padding((0., 6., 0., 0.))
            .corner_radius(8.)
            .background(if hovered { p.sunken } else { p.ground })
            .maybe(state.keyboard_focused(), |r| r.shadow(p.focus_ring()))
            .a11y_alt(format!("Red {}", self.org))
            .child(line(self.org.clone(), 15., 600, p.ink))
            .child(Icon::new(IconName::ChevronDown, 16., p.ink_subtle));
        interactive(
            el,
            state,
            true,
            AccessibilityRole::Button,
            self.on_press.clone(),
        )
    }
}

/// Stack header: back, title and an optional trailing action.
#[derive(Clone, PartialEq)]
pub struct StackHeader {
    pub title: String,
    pub on_back: Option<Action>,
    pub action: Option<(IconName, String, Action)>,
}

impl StackHeader {
    pub fn new(title: impl Into<String>, on_back: Action) -> Self {
        Self {
            title: title.into(),
            on_back: Some(on_back),
            action: None,
        }
    }
    /// Header of a flow that starts here: the title and a close button at
    /// the right instead of back (J01, J03, E01 to E08).
    pub fn closing(title: impl Into<String>, on_close: Action) -> Self {
        Self {
            title: title.into(),
            on_back: None,
            action: Some((IconName::X, "Cerrar".into(), on_close)),
        }
    }
    #[must_use]
    pub fn action(
        mut self,
        icon: IconName,
        label: impl Into<String>,
        action: impl FnMut() + 'static,
    ) -> Self {
        self.action = Some((icon, label.into(), Action::new(action)));
        self
    }
}

impl Component for StackHeader {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let back = self.on_back.clone();
        rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(8.)
            .width(Size::fill())
            .height(Size::px(56.))
            .padding(if back.is_some() {
                (0., 12., 0., 8.)
            } else {
                (0., 8., 0., 16.)
            })
            .background(p.ground)
            .maybe_child(back.map(|b| {
                IconButton::new(IconName::ChevronLeft, "Volver").on_press(move || b.call())
            }))
            .child(
                line(self.title.clone(), 16., 600, p.ink)
                    .width(Size::flex(1.))
                    .a11y_role(AccessibilityRole::Heading),
            )
            .maybe_child(self.action.clone().map(|(icon, label, action)| {
                IconButton::new(icon, label).on_press(move || action.call())
            }))
    }
}

/// Bottom tab bar: member (3) or admin (4) with the approvals badge.
#[derive(Clone, PartialEq)]
pub struct TabBar {
    pub selected: Tab,
    pub admin: bool,
    pub badge: u32,
    pub on_select: super::OnSelect,
}

impl Component for TabBar {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let mut tabs = vec![
            (Tab::Network, IconName::Network, "Red"),
            (Tab::Dns, IconName::Filter, "DNS"),
        ];
        if self.admin {
            tabs.push((Tab::Admin, IconName::Shield, "Admin"));
        }
        tabs.push((Tab::Settings, IconName::Sliders, "Ajustes"));
        let mut row = rect()
            .horizontal()
            .content(Content::flex())
            .width(Size::fill())
            .height(Size::px(56.))
            .padding((6., 8.))
            .background(p.surface)
            .a11y_role(AccessibilityRole::TabList);
        for (i, (tab, icon, label)) in tabs.into_iter().enumerate() {
            let select = self.on_select.clone();
            row = row.child(TabItem {
                icon,
                label,
                selected: tab == self.selected,
                badge: if tab == Tab::Admin { self.badge } else { 0 },
                on_press: Action::new(move || select.call(i)),
            });
        }
        // Only the top edge carries the divider.
        rect()
            .width(Size::fill())
            .child(
                rect()
                    .width(Size::fill())
                    .height(Size::px(1.))
                    .background(p.border),
            )
            .child(row)
    }
}

#[derive(Clone, PartialEq)]
struct TabItem {
    icon: IconName,
    label: &'static str,
    selected: bool,
    badge: u32,
    on_press: Action,
}

impl Component for TabItem {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        let color = if self.selected {
            p.accent_ink
        } else {
            p.ink_subtle
        };
        let icon = rect()
            .width(Size::px(20.))
            .height(Size::px(20.))
            .child(Icon::new(self.icon, 20., color))
            .maybe(self.badge > 0, |r| {
                r.child(
                    rect()
                        .position(Position::new_absolute().top(-6.).left(12.))
                        .child(badge(self.badge, true, p)),
                )
            });
        let el = rect()
            .width(Size::flex(1.))
            .height(Size::fill())
            .center()
            .spacing(2.)
            .corner_radius(8.)
            .background(if hovered && !self.selected {
                p.sunken
            } else {
                Color::TRANSPARENT
            })
            .maybe(state.keyboard_focused(), |r| r.shadow(p.focus_ring()))
            .a11y_alt(if self.badge > 0 {
                format!("{}, {} pendientes", self.label, self.badge)
            } else {
                self.label.to_owned()
            })
            .a11y_builder({
                let selected = self.selected;
                move |n| n.set_selected(selected)
            })
            .child(icon)
            .child(text(
                self.label,
                11.,
                if self.selected { 600 } else { 500 },
                color,
            ));
        interactive(
            el,
            state,
            true,
            AccessibilityRole::Tab,
            Some(self.on_press.clone()),
        )
    }
}

/// Sticky bar of full-width buttons stacked top to bottom (flows and
/// their error screens: primary, then secondary, then ghost).
#[must_use]
pub fn stack_bar(buttons: Vec<Element>, p: crate::ui::theme::Palette) -> Rect {
    let mut column = rect()
        .width(Size::fill())
        .padding((12., 16.))
        .spacing(8.)
        .background(p.ground);
    for b in buttons {
        column = column.child(b);
    }
    rect()
        .width(Size::fill())
        .child(
            rect()
                .width(Size::fill())
                .height(Size::px(1.))
                .background(p.border),
        )
        .child(column)
}

/// Sticky action bar of editors, pickers and reviews.
#[must_use]
pub fn action_bar(
    info: Option<Element>,
    buttons: Vec<Element>,
    p: crate::ui::theme::Palette,
) -> Rect {
    let mut row = rect()
        .horizontal()
        .content(Content::flex())
        .width(Size::fill())
        .spacing(8.);
    for b in buttons {
        row = row.child(rect().width(Size::flex(1.)).child(b));
    }
    rect()
        .width(Size::fill())
        .child(
            rect()
                .width(Size::fill())
                .height(Size::px(1.))
                .background(p.border),
        )
        .child(
            rect()
                .width(Size::fill())
                .padding((12., 16.))
                .spacing(8.)
                .background(p.surface)
                .maybe_child(info)
                .child(row),
        )
}
