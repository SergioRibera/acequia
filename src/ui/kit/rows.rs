//! Rows inside cards: `NavRow`, `PeerRow`, field rows, result rows and the
//! Connection card.

use acequia_i18n::t;
use freya::prelude::*;

use super::{
    Action, PillTone, Spinner, Toggle, avatar, badge, interactive, line, meta, pill, status_mark,
    text, use_interaction,
};
use crate::backend::{Connection, DeviceKind, Peer, PeerPath};
use crate::ui::icons::{Icon, IconName};
use crate::ui::theme::{Palette, use_look};

/// What sits at the right end of a [`NavRow`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Trailing {
    Chevron,
    Value(String),
    /// Value made of parts separated by a dot.
    Meta(Vec<String>),
    Badge(u32),
    Count(u32),
    Toggle {
        on: bool,
        locked: bool,
    },
    /// A state word in a pill ("Optimizada"), with the row's fix named
    /// next to it ("Corregir") when there is one.
    Pill {
        label: String,
        tone: PillTone,
        action: Option<String>,
    },
    Nothing,
}

/// `NavRow`: link, value, badge, toggle, destructive and disabled variants.
#[derive(Clone, PartialEq)]
pub struct NavRow {
    icon: Option<IconName>,
    label: String,
    trailing: Trailing,
    destructive: bool,
    enabled: bool,
    on_press: Option<Action>,
}

impl NavRow {
    pub fn new(icon: IconName, label: impl Into<String>) -> Self {
        Self {
            icon: Some(icon),
            label: label.into(),
            trailing: Trailing::Chevron,
            destructive: false,
            enabled: true,
            on_press: None,
        }
    }
    #[must_use]
    pub fn value(mut self, value: impl Into<String>) -> Self {
        self.trailing = Trailing::Value(value.into());
        self
    }
    #[must_use]
    pub fn trailing(mut self, trailing: Trailing) -> Self {
        self.trailing = trailing;
        self
    }
    #[must_use]
    pub fn destructive(mut self) -> Self {
        self.destructive = true;
        self.trailing = Trailing::Nothing;
        self
    }
    #[must_use]
    pub const fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        self
    }
}

impl Component for NavRow {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let hovered = *state.hovered.read() && self.enabled;
        let ink = if self.destructive { p.danger } else { p.ink };
        let icon_ink = if self.destructive {
            p.danger
        } else {
            p.ink_muted
        };
        let is_toggle = matches!(self.trailing, Trailing::Toggle { .. });
        // The row is read as its label and the value it shows.
        let shown = match &self.trailing {
            Trailing::Value(v) => Some(v.clone()),
            Trailing::Meta(parts) => Some(super::sentence(parts)),
            Trailing::Badge(n) | Trailing::Count(n) => Some(n.to_string()),
            Trailing::Pill { label, .. } => Some(label.clone()),
            Trailing::Chevron | Trailing::Toggle { .. } | Trailing::Nothing => None,
        };
        let name = shown.map_or_else(|| self.label.clone(), |v| format!("{}, {v}", self.label));
        let trailing: Element = match &self.trailing {
            Trailing::Chevron => {
                Icon::new(IconName::ChevronRight, 16., p.ink_subtle).into_element()
            }
            Trailing::Value(v) => rect()
                .horizontal()
                .cross_align(Alignment::center())
                .spacing(12.)
                .child(line(v.clone(), 13., 400, p.ink_subtle).max_width(Size::px(170.)))
                .child(Icon::new(IconName::ChevronRight, 16., p.ink_subtle))
                .into_element(),
            Trailing::Meta(parts) => rect()
                .horizontal()
                .cross_align(Alignment::center())
                .spacing(12.)
                .child(meta(parts, 13., p.ink_subtle))
                .child(Icon::new(IconName::ChevronRight, 16., p.ink_subtle))
                .into_element(),
            Trailing::Badge(n) => rect()
                .horizontal()
                .cross_align(Alignment::center())
                .spacing(12.)
                .child(badge(*n, true, p))
                .child(Icon::new(IconName::ChevronRight, 16., p.ink_subtle))
                .into_element(),
            Trailing::Count(n) => rect()
                .horizontal()
                .cross_align(Alignment::center())
                .spacing(12.)
                .child(line(n.to_string(), 13., 400, p.ink_subtle))
                .child(Icon::new(IconName::ChevronRight, 16., p.ink_subtle))
                .into_element(),
            Trailing::Toggle { on, locked } => {
                let action = self.on_press.clone();
                Toggle::new(*on, self.label.clone())
                    .locked(*locked)
                    .enabled(self.enabled)
                    .on_change(move || {
                        if let Some(a) = &action {
                            a.call();
                        }
                    })
                    .into_element()
            }
            Trailing::Pill {
                label,
                tone,
                action,
            } => rect()
                .horizontal()
                .cross_align(Alignment::center())
                .spacing(12.)
                .child(pill(label, *tone, p))
                .maybe_child(
                    action
                        .clone()
                        .map(|action| line(action, 13., 600, p.accent_ink)),
                )
                .child(Icon::new(IconName::ChevronRight, 16., p.ink_subtle))
                .into_element(),
            Trailing::Nothing => rect().into_element(),
        };
        let mut el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(12.)
            .width(Size::fill())
            .height(Size::px(48. + crate::ui::kit::grow(look.form.body())))
            .padding((0., 12.))
            .background(if hovered && !is_toggle {
                p.sunken
            } else {
                p.surface
            })
            .opacity(if self.enabled { 1. } else { 0.4 })
            .maybe(!is_toggle, |r| r.a11y_alt(name))
            .map(self.icon, |r, i| r.child(Icon::new(i, 18., icon_ink)))
            .child(
                rect().width(Size::flex(1.)).child(
                    // Next to a long value it takes a second line.
                    text(
                        self.label.clone(),
                        look.form.body(),
                        if self.destructive { 600 } else { 400 },
                        ink,
                    )
                    .max_lines(2)
                    .width(Size::fill()),
                ),
            )
            .child(trailing);
        if state.keyboard_focused() && !is_toggle {
            el = el.shadow(Shadow::new().inset().spread(2.).color(p.focus));
        }
        if is_toggle {
            el
        } else {
            interactive(
                el,
                state,
                self.enabled,
                AccessibilityRole::Link,
                self.on_press.clone(),
            )
        }
    }
}

/// Icon of a device kind.
#[must_use]
pub const fn device_icon(kind: DeviceKind) -> IconName {
    match kind {
        DeviceKind::Laptop => IconName::Laptop,
        DeviceKind::Server => IconName::Server,
        DeviceKind::Phone => IconName::Phone,
    }
}

/// Path word of a peer row ("Directo", "Relay", "Visto hace 2 h") and its
/// latency, which goes in its own right-aligned column.
#[must_use]
pub fn path_label(path: &PeerPath) -> (String, Option<String>) {
    let ms = |latency: &Option<u32>| latency.map(|ms| format!("{ms} ms"));
    match path {
        PeerPath::Direct { latency_ms } => (t!("kit-direct").into(), ms(latency_ms)),
        PeerPath::Relay { latency_ms, .. } => (t!("kit-relay").into(), ms(latency_ms)),
        PeerPath::Online => (t!("kit-online").into(), None),
        PeerPath::Connecting => (t!("kit-connecting").into(), None),
        PeerPath::Offline { since: Some(since) } => (t!("kit-seen", since = since), None),
        PeerPath::Offline { since: None } => (t!("kit-offline").into(), None),
        PeerPath::Blocked => (t!("kit-blocked").into(), None),
        PeerPath::Unknown => (String::new(), None),
    }
}

/// The path as one phrase ("Directo, 3 ms"), where there is no column.
#[must_use]
pub fn path_parts(path: &PeerPath) -> Vec<String> {
    let (word, latency) = path_label(path);
    std::iter::once(word)
        .chain(latency)
        .filter(|part| !part.is_empty())
        .collect()
}

/// Who owns a peer and where it sits, as the boards phrase it: "De sergio,
/// en devs", "Este dispositivo, en devs", "En oficina".
#[must_use]
pub fn owner_phrase(peer: &Peer) -> String {
    let groups = peer.groups.join(", ");
    let who = if peer.this_device {
        Some(t!("kit-this-device").to_owned())
    } else if peer.owner.is_empty() {
        None
    } else {
        Some(t!("kit-s", owner = peer.owner))
    };
    match (who, groups.is_empty()) {
        (Some(who), true) => who,
        (Some(who), false) => t!("kit-in", who = who, groups = groups),
        (None, false) => t!("kit-in-2", groups = groups),
        (None, true) => String::new(),
    }
}

/// `PeerRow`: 5 states by selected.
#[derive(Clone, PartialEq)]
pub struct PeerRow {
    peer: Peer,
    subtitle: Option<Vec<String>>,
    path_override: Option<Vec<String>>,
    selected: bool,
    on_press: Option<Action>,
}

impl PeerRow {
    #[must_use]
    pub const fn new(peer: Peer) -> Self {
        Self {
            peer,
            subtitle: None,
            path_override: None,
            selected: false,
            on_press: None,
        }
    }
    #[must_use]
    pub fn subtitle(mut self, parts: Vec<String>) -> Self {
        self.subtitle = Some(parts);
        self
    }
    #[must_use]
    pub fn path_text(mut self, parts: Vec<String>) -> Self {
        self.path_override = Some(parts);
        self
    }
    #[must_use]
    pub const fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        self
    }
}

impl Component for PeerRow {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        let peer = &self.peer;
        let subtitle = self
            .subtitle
            .as_deref()
            .map_or_else(|| owner_phrase(peer), super::sentence);
        let (path, latency) = self
            .path_override
            .as_deref()
            .map_or_else(|| path_label(&peer.path), |o| (super::sentence(o), None));
        let path_color = if peer.path == PeerPath::Blocked {
            p.danger
        } else {
            p.ink_subtle
        };
        let bg = if self.selected {
            p.selection
        } else if hovered {
            p.sunken
        } else {
            p.surface
        };
        let mut el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(10.)
            .width(Size::fill())
            .padding((6., 8., 6., 12.))
            .background(bg)
            .a11y_alt(format!(
                "{}, {path}{}",
                peer.name,
                latency
                    .as_deref()
                    .map(|l| format!(", {l}"))
                    .unwrap_or_default()
            ))
            // 52 high with the padding, and more when the detail wraps.
            .child(at_least(
                40. + crate::ui::kit::grow(look.form.body()) + crate::ui::kit::grow(12.),
                status_mark(&peer.path, p),
            ))
            .child(Icon::new(device_icon(peer.kind), 18., p.ink_muted))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .child(line(peer.name.clone(), look.form.body(), 600, p.ink))
                    .maybe(!subtitle.is_empty(), |r| {
                        r.child(
                            text(subtitle.clone(), 12., 400, p.ink_subtle)
                                .max_lines(if self.subtitle.is_some() { 2 } else { 1 })
                                .text_overflow(TextOverflow::Clip)
                                .width(Size::fill()),
                        )
                    }),
            )
            .child(rect().child(line(path, 12., 400, path_color)))
            .map(latency, |r, l| {
                r.child(
                    rect().child(
                        line(l, 12., 500, p.ink_muted)
                            .width(Size::px(36.))
                            .text_align(TextAlign::End),
                    ),
                )
            })
            .child(Icon::new(IconName::ChevronRight, 16., p.ink_subtle));
        if state.keyboard_focused() {
            el = el.shadow(Shadow::new().inset().spread(2.).color(p.focus));
        }
        interactive(
            el,
            state,
            true,
            AccessibilityRole::Link,
            self.on_press.clone(),
        )
    }
}

/// Label above a value, with an optional copy button (device addresses).
#[derive(Clone, PartialEq)]
pub struct FieldRow {
    label: String,
    value: String,
    value_color: Option<Color>,
    on_copy: Option<Action>,
}

impl FieldRow {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            value: value.into(),
            value_color: None,
            on_copy: None,
        }
    }
    #[must_use]
    pub const fn color(mut self, color: Color) -> Self {
        self.value_color = Some(color);
        self
    }
    #[must_use]
    pub fn on_copy(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_copy = Some(Action::new(action));
        self
    }
}

impl Component for FieldRow {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let copy = self.on_copy.clone();
        rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .width(Size::fill())
            .padding((8., 4., 8., 12.))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .spacing(2.)
                    .child(line(self.label.clone(), 12., 400, p.ink_subtle))
                    .child(
                        text(
                            self.value.clone(),
                            look.form.body(),
                            400,
                            self.value_color.unwrap_or(p.ink),
                        )
                        .width(Size::fill()),
                    ),
            )
            .maybe_child(copy.map(|action| {
                super::IconButton::new(
                    IconName::Copy,
                    t!("kit-copy-2", to_lowercase = self.label.to_lowercase()),
                )
                .icon_size(16.)
                .on_press(move || action.call())
            }))
    }
}

/// Small row with a label at the left and a bold value at the right.
pub fn stat_row(
    label: impl Into<String>,
    value: impl Into<String>,
    value_color: Color,
    palette: Palette,
) -> Rect {
    rect()
        .horizontal()
        .content(Content::flex())
        .width(Size::fill())
        .cross_align(Alignment::center())
        .child(line(label, 13., 400, palette.ink_muted).width(Size::flex(1.)))
        .child(line(value, 13., 600, value_color))
}

/// What a [`ResultRow`] shows at its right end.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum ResultEnd {
    Chevron,
    Check(bool),
    Toggle(bool),
    Pill(String, super::PillTone),
    Count(u32),
    Remove,
    Nothing,
}

/// Picker and list row: tile icon, title, detail, trailing mark.
#[derive(Clone, PartialEq)]
pub struct ResultRow {
    icon: IconName,
    tone: super::TileTone,
    title: String,
    detail: String,
    end: ResultEnd,
    selected: bool,
    dimmed: bool,
    extra: Option<Element>,
    avatar: Option<String>,
    on_press: Option<Action>,
}

impl ResultRow {
    pub fn new(icon: IconName, title: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            icon,
            tone: super::TileTone::Neutral,
            title: title.into(),
            detail: detail.into(),
            end: ResultEnd::Chevron,
            selected: false,
            dimmed: false,
            extra: None,
            avatar: None,
            on_press: None,
        }
    }
    #[must_use]
    pub const fn tone(mut self, tone: super::TileTone) -> Self {
        self.tone = tone;
        self
    }
    #[must_use]
    pub fn end(mut self, end: ResultEnd) -> Self {
        self.end = end;
        self
    }
    #[must_use]
    pub const fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }
    #[must_use]
    pub const fn dimmed(mut self, dimmed: bool) -> Self {
        self.dimmed = dimmed;
        self
    }
    #[must_use]
    pub fn extra(mut self, extra: impl IntoElement) -> Self {
        self.extra = Some(extra.into_element());
        self
    }
    #[must_use]
    pub fn avatar(mut self, initials: impl Into<String>) -> Self {
        self.avatar = Some(initials.into());
        self
    }
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        self
    }
}

impl Component for ResultRow {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let hovered = *state.hovered.read() && self.on_press.is_some();
        let action = self.on_press.clone();
        let end: Element = match &self.end {
            ResultEnd::Chevron => {
                Icon::new(IconName::ChevronRight, 16., p.ink_subtle).into_element()
            }
            ResultEnd::Check(true) => Icon::new(IconName::Check, 18., p.accent_ink).into_element(),
            ResultEnd::Check(false) | ResultEnd::Nothing => rect().into_element(),
            ResultEnd::Toggle(on) => Toggle::new(*on, self.title.clone())
                .on_change(move || {
                    if let Some(a) = &action {
                        a.call();
                    }
                })
                .into_element(),
            ResultEnd::Pill(label, tone) => super::pill(label, *tone, p).into_element(),
            ResultEnd::Count(n) => line(n.to_string(), 13., 600, p.ink_muted).into_element(),
            ResultEnd::Remove => Icon::new(IconName::X, 16., p.ink_muted).into_element(),
        };
        let lead: Element = match &self.avatar {
            Some(initials) => avatar(initials, 32., p).into_element(),
            None => super::tile(self.icon, self.tone, p).into_element(),
        };
        let toggle = matches!(self.end, ResultEnd::Toggle(_));
        let mut el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(10.)
            .width(Size::fill())
            // The 32 px tile and the padding make it 52 high at least.
            .padding((10., 12.))
            .background(if self.selected {
                p.selection
            } else if hovered {
                p.sunken
            } else {
                p.surface
            })
            .opacity(if self.dimmed { 0.6 } else { 1. })
            .child(lead)
            .child(
                rect()
                    .width(Size::flex(1.))
                    .spacing(2.)
                    .child(line(self.title.clone(), look.form.body(), 600, p.ink))
                    .maybe(!self.detail.is_empty(), |r| {
                        r.child(
                            text(self.detail.clone(), 12., 400, p.ink_subtle).width(Size::fill()),
                        )
                    })
                    .maybe_child(self.extra.clone()),
            )
            .child(end);
        if state.keyboard_focused() && !toggle {
            el = el.shadow(Shadow::new().inset().spread(2.).color(p.focus));
        }
        if toggle {
            el
        } else {
            interactive(
                el,
                state,
                self.on_press.is_some(),
                AccessibilityRole::Button,
                self.on_press.clone(),
            )
        }
    }
}

/// `child` centered in a box at least `height` high: what gives a row its
/// minimum height. A row with `min_height` centers its children in their
/// natural height, and they stick to its top.
#[must_use]
pub fn at_least(height: f32, child: impl IntoElement) -> Rect {
    rect()
        .horizontal()
        .cross_align(Alignment::center())
        .child(rect().height(Size::px(height)))
        .child(child)
}

/// Connection card: status first, with its switch (Connection component).
#[derive(Clone, PartialEq)]
pub struct ConnectionCard {
    pub connection: Connection,
    pub subtitle: Vec<String>,
    /// The device's address on its own line, with a copy button.
    pub address: Option<String>,
    pub on_copy: Option<Action>,
    pub on_toggle: Option<Action>,
    /// The organization keeps the connection on: a lock instead of the
    /// switch.
    pub locked: bool,
}

impl Component for ConnectionCard {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let reach = if look.form.is_phone() { -15. } else { 0. };
        let (title, icon, tint, bg, on, enabled) = match &self.connection {
            Connection::Connected => (
                t!("kit-connected"),
                IconName::Power,
                p.status_connected,
                p.accent_subtle,
                true,
                true,
            ),
            Connection::Connecting { .. } => (
                t!("kit-connecting"),
                IconName::Loader,
                p.status_connecting,
                p.warning_subtle,
                true,
                true,
            ),
            Connection::Degraded => (
                t!("kit-connected-with-warnings"),
                IconName::Alert,
                p.status_connecting,
                p.warning_subtle,
                true,
                true,
            ),
            Connection::Disconnected | Connection::SessionEnded(_) => (
                t!("kit-disconnected-2"),
                IconName::Power,
                p.ink_subtle,
                p.sunken,
                false,
                true,
            ),
            Connection::ServiceDown { .. } => (
                t!("kit-service-unavailable"),
                IconName::Alert,
                p.danger,
                p.danger_subtle,
                false,
                false,
            ),
        };
        let indicator: Element = if matches!(self.connection, Connection::Connecting { .. }) {
            Spinner::new(22., tint).into_element()
        } else {
            Icon::new(icon, 22., tint).into_element()
        };
        let action = self.on_toggle.clone();
        let subtitle = self.subtitle.clone();
        card(p)
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(12.)
            .padding((12., 16., 12., 12.))
            .a11y_role(AccessibilityRole::Group)
            .a11y_alt(format!("{title}. {}", subtitle.join(", ")))
            // Connecting, connected or dropped is read out as it changes.
            .a11y_builder(super::live(super::Announce::Polite))
            .child(
                rect()
                    .width(Size::px(44.))
                    .height(Size::px(44.))
                    .corner_radius(22.)
                    .background(bg)
                    .center()
                    .child(indicator),
            )
            .child(
                rect()
                    .width(Size::flex(1.))
                    .spacing(2.)
                    .child(line(title, 16., 600, p.ink))
                    .child(
                        text(super::sentence(&subtitle), 13., 400, p.ink_muted).width(Size::fill()),
                    )
                    .map(self.address.clone(), |r, address| {
                        let copy = self.on_copy.clone();
                        // Between the indicator and the switch: a full IPv6
                        // address takes two lines and leaves the button in.
                        let button = if look.form.is_phone() { 48. } else { 16. };
                        let room = look.form.content() - 144. - 4. - button;
                        let whole = crate::ui::measure::text_width(&address, 12., 400) <= room;
                        r.child(
                            rect()
                                .horizontal()
                                .cross_align(Alignment::center())
                                .spacing(4.)
                                .child(if whole {
                                    line(address, 12., 400, p.ink_subtle)
                                } else {
                                    text(address, 12., 400, p.ink_subtle).width(Size::px(room))
                                })
                                .maybe_child(copy.map(|action| {
                                    // The 48 px target of phones reaches
                                    // over the lines around the address.
                                    rect().margin((reach, 0.)).child(
                                        super::IconButton::new(
                                            IconName::Copy,
                                            t!("kit-copy-address"),
                                        )
                                        .icon_size(12.)
                                        .compact()
                                        .on_press(move || action.call()),
                                    )
                                })),
                        )
                    })
                    .maybe_child(self.locked.then(|| {
                        text(
                            t!("kit-organization-keeps-connection-on"),
                            12.,
                            400,
                            p.ink_muted,
                        )
                        .width(Size::fill())
                    })),
            )
            .child(if self.locked {
                rect()
                    .a11y_role(AccessibilityRole::Image)
                    .a11y_alt(t!("kit-connection-locked-by-organization"))
                    .child(Icon::new(IconName::Lock, 20., p.ink_muted))
                    .into_element()
            } else {
                Toggle::new(on, t!("kit-network-connection"))
                    .enabled(enabled && action.is_some())
                    .on_change(move || {
                        if let Some(a) = &action {
                            a.call();
                        }
                    })
                    .into_element()
            })
    }
}

use super::card;
