//! Access-rule pieces of page 07: `RuleCard`, `EffectTag`, `TargetChip`,
//! `ValueField`, chip fields, Diff and condition lines.

use acequia_i18n::t;
use freya::prelude::*;

use super::{
    Action, ChipItem, ChipTone, PillTone, Toggle, interactive, line, pill, text, use_interaction,
};
use acequia_core::ClientVersion;

use crate::backend::clock::describe_schedule;
use crate::backend::mock::describe_ports;
use crate::backend::{Effect, PostureCheck, Rule, RuleKind, Target};
use crate::ui::icons::{Icon, IconName};
use crate::ui::theme::{Palette, use_look};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tag {
    Allow,
    Block,
}

/// `EffectTag`: icon plus word, never colour alone.
#[must_use]
pub fn effect_tag(tag: Tag, p: Palette) -> Rect {
    let (bg, ink, icon, word) = match tag {
        Tag::Allow => (
            p.accent_subtle,
            p.accent_ink,
            IconName::Check,
            t!("kit-allows"),
        ),
        Tag::Block => (p.danger, p.on_danger, IconName::Ban, t!("kit-blocks")),
    };
    rect()
        .horizontal()
        .cross_align(Alignment::center())
        .spacing(4.)
        .padding((2., 8., 2., 6.))
        .corner_radius(6.)
        .background(bg)
        .child(Icon::new(icon, 12., ink))
        .child(line(word, 11., 700, ink))
}

/// `ChipItem` of a rule target with its type icon and tone.
#[must_use]
pub fn target_chip(target: &Target, except: bool) -> ChipItem {
    let label = target.label();
    match target {
        Target::OwnDevices => ChipItem::new(label)
            .tone(ChipTone::Filled)
            .icon(IconName::User),
        Target::Internet { .. } => ChipItem::new(label)
            .tone(ChipTone::Exit)
            .icon(IconName::Globe),
        Target::Shared { partner, .. } => {
            ChipItem::new(t!("kit-from", label = label, partner = partner))
                .tone(ChipTone::Partner)
                .icon(IconName::Building)
        }
        Target::Missing { .. } => ChipItem::new(label)
            .tone(ChipTone::Danger)
            .icon(IconName::Ban),
        Target::Org { .. } => ChipItem::new(label)
            .tone(ChipTone::Filled)
            .icon(IconName::Network),
        _ if except => ChipItem::new(label)
            .tone(ChipTone::Except)
            .icon(IconName::X),
        _ => ChipItem::new(label).tone(ChipTone::Filled),
    }
}

/// Subject chips, the direction chevron and target chips.
#[must_use]
pub fn subject_line(rule: &Rule, p: Palette) -> Rect {
    let mut row = rect()
        .horizontal()
        .cross_align(Alignment::center())
        .spacing(6.)
        .content(Content::wrap_spacing(6.))
        .width(Size::fill());
    for who in &rule.who.any_of {
        row = row.child(target_chip(who, false));
    }
    for except in &rule.who.except {
        row = row.child(target_chip(except, true));
    }
    row = row.child(rect().height(Size::px(26.)).center().child(Icon::new(
        IconName::ChevronRight,
        14.,
        p.ink_subtle,
    )));
    for target in &rule.reaches.any_of {
        row = row.child(target_chip(target, false));
    }
    row
}

/// How the card is shown.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum CardMode {
    /// With its switch.
    #[default]
    Editable,
    /// State as text, for auditors (P29).
    ReadOnly,
    /// Inside a review or a request: no switch.
    Plain,
    /// Overridden by a block (dimmed).
    Overridden,
}

/// `RuleCard` (extended): tag, count, switch, chips, ports, condition lines.
#[derive(Clone, PartialEq)]
pub struct RuleCard {
    pub rule: Rule,
    pub mode: CardMode,
    pub note: Option<String>,
    pub selected: bool,
    pub on_toggle: Option<Action>,
    pub on_press: Option<Action>,
}

impl RuleCard {
    #[must_use]
    pub const fn new(rule: Rule) -> Self {
        Self {
            rule,
            mode: CardMode::Editable,
            note: None,
            selected: false,
            on_toggle: None,
            on_press: None,
        }
    }
    #[must_use]
    pub const fn mode(mut self, mode: CardMode) -> Self {
        self.mode = mode;
        self
    }
    #[must_use]
    pub fn note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }
    #[must_use]
    pub const fn selected(mut self, selected: bool) -> Self {
        self.selected = selected;
        self
    }
    #[must_use]
    pub fn on_toggle(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_toggle = Some(Action::new(action));
        self
    }
    #[must_use]
    pub fn on_press(mut self, action: impl FnMut() + 'static) -> Self {
        self.on_press = Some(Action::new(action));
        self
    }
}

impl Component for RuleCard {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let state = use_interaction();
        let hovered = *state.hovered.read() && self.on_press.is_some();
        let rule = &self.rule;
        let block = rule.effect == Effect::Block;
        let tag = if block { Tag::Block } else { Tag::Allow };
        let pending = rule.pending.map(|(_, a)| a);
        let (bg, border, width) = if self.selected {
            (p.surface, p.focus, 1.5)
        } else if pending.is_some() {
            (p.surface, p.status_connecting, 1.5)
        } else if rule.error.is_some() {
            (p.surface, p.danger, 1.5)
        } else if block {
            (p.danger_subtle, p.danger, 1.5)
        } else {
            (p.surface, p.border, 1.)
        };
        let off = !rule.enabled;
        let count = match (self.mode, rule.kind) {
            (CardMode::ReadOnly, _) => {
                let state = if rule.enabled {
                    t!("kit-enabled")
                } else {
                    t!("kit-disabled")
                };
                if rule.devices > 0 && !block {
                    format!("{state}, {}", t!("count-devices", count = rule.devices))
                } else {
                    state.to_owned()
                }
            }
            (_, RuleKind::Advanced) => t!("kit-advanced-since-v", version = rule.version),
            _ if rule.devices > 0 && !block => {
                t!("count-devices", count = rule.devices)
            }
            _ => String::new(),
        };
        let toggle = self.on_toggle.clone();
        let top = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(8.)
            .width(Size::fill())
            .child(effect_tag(tag, p))
            .child(line(count, 12., 400, p.ink_subtle).width(Size::flex(1.)))
            .maybe(self.mode == CardMode::Editable, |r| {
                r.child(
                    Toggle::new(rule.enabled, t!("kit-turn-on-rule", rule = rule.name))
                        .enabled(pending.is_none() && toggle.is_some())
                        .on_change(move || {
                            if let Some(t) = &toggle {
                                t.call();
                            }
                        }),
                )
            });
        let ink = if off { p.ink_subtle } else { p.ink };
        let ports = describe_ports(&rule.ports);
        let mut body = rect()
            .width(Size::fill())
            .padding(12.)
            .spacing(8.)
            .corner_radius(10.)
            .background(if hovered {
                if block {
                    p.danger_subtle
                } else {
                    p.sunken.with_af32(0.6)
                }
            } else {
                bg
            })
            .border(
                Border::new()
                    .width(width)
                    .alignment(BorderAlignment::Inner)
                    .fill(border),
            )
            .opacity(if self.mode == CardMode::Overridden {
                0.6
            } else {
                1.
            })
            .a11y_alt(card_name(rule))
            .child(top)
            .child(subject_line(rule, p))
            // Wrapped so the card keeps the name `card_name` gives it.
            .child(
                rect()
                    .width(Size::fill())
                    .child(text(ports, 13., 500, ink).width(Size::fill())),
            );
        if let Some(schedule) = &rule.schedule {
            body = body.child(condition(
                IconName::Clock,
                &describe_schedule(schedule),
                p.ink_muted,
            ));
        }
        if !rule.requires.is_empty() {
            body = body.child(condition(
                IconName::ShieldCheck,
                &requirements(&rule.requires, Some(rule.client_version)),
                p.ink_muted,
            ));
        }
        if let Some(action) = pending {
            body = body.child(pill(action.label(), PillTone::Wait, p));
        }
        if let Some(err) = &rule.error {
            body = body.child(super::FieldMessage::error(err.clone()));
        }
        if let Some(note) = &self.note {
            body = body.child(rect().child(line(note.clone(), 12., 400, p.ink_subtle)));
        } else if !rule.description.is_empty()
            && rule.error.is_none()
            && self.mode != CardMode::ReadOnly
        {
            body =
                body.child(rect().width(Size::fill()).child(
                    text(rule.description.clone(), 12., 400, p.ink_subtle).width(Size::fill()),
                ));
        }
        if state.keyboard_focused() {
            body = body.shadow(p.focus_ring()).shadow(p.focus_gap());
        }
        let enabled = self.on_press.is_some();
        interactive(
            body,
            state,
            enabled,
            AccessibilityRole::Button,
            self.on_press.clone(),
        )
    }
}

/// "Disco cifrado y sistema al día"; the version check names `oldest` when
/// it is known.
#[must_use]
pub fn requirements(checks: &[PostureCheck], oldest: Option<ClientVersion>) -> String {
    let words: Vec<String> = checks
        .iter()
        .map(|check| match (check, oldest) {
            (PostureCheck::ClientVersion, Some(oldest)) => {
                t!("backend-acequia-or-newer", min = oldest)
            }
            _ => check.phrase().to_owned(),
        })
        .collect();
    let mut out = match words.len() {
        0 => String::new(),
        1 => words[0].clone(),
        n => t!(
            "list-and",
            rest = words[..n - 1].join(", "),
            last = words[n - 1].clone()
        ),
    };
    if let Some(first) = out.get_mut(0..1) {
        first.make_ascii_uppercase();
    }
    out
}

/// The icon of a requirement.
#[must_use]
pub const fn check_icon(check: PostureCheck) -> IconName {
    match check {
        PostureCheck::OsCurrent => IconName::Download,
        PostureCheck::DiskEncrypted => IconName::Disk,
        PostureCheck::ScreenLock => IconName::Lock,
        PostureCheck::Firewall => IconName::Shield,
        PostureCheck::ClientVersion => IconName::Refresh,
    }
}

/// A requirement and whether a device meets it, with lines under its name.
#[must_use]
pub fn check_row(
    check: PostureCheck,
    lines: &[String],
    state: Option<(&str, PillTone)>,
    p: Palette,
) -> Rect {
    rect()
        .horizontal()
        .content(Content::flex())
        .cross_align(Alignment::center())
        .spacing(10.)
        .width(Size::fill())
        .padding((8., 12.))
        .child(Icon::new(check_icon(check), 18., p.ink_muted))
        .child(
            rect()
                .width(Size::flex(1.))
                .spacing(2.)
                .child(line(check.label(), 14., 600, p.ink))
                .children(lines.iter().map(|detail| {
                    text(detail.clone(), 12., 400, p.ink_subtle)
                        .width(Size::fill())
                        .into_element()
                })),
        )
        .map(state, |r, (label, tone)| r.child(pill(label, tone, p)))
}

/// Accessible name of a card.
#[must_use]
pub fn card_name(rule: &Rule) -> String {
    let effect = if rule.effect == Effect::Block {
        t!("kit-blocks")
    } else {
        t!("kit-allows")
    };
    let state = if rule.enabled {
        t!("kit-enabled")
    } else {
        t!("kit-disabled")
    };
    let when = rule
        .schedule
        .as_ref()
        .map(|s| format!(", {}", describe_schedule(s)))
        .unwrap_or_default();
    format!(
        "{effect}: {}, {}{when}. {state}",
        crate::backend::mock::describe_rule(rule),
        describe_ports(&rule.ports)
    )
}

/// Condition line: 14 px icon plus 12/400 text.
#[must_use]
pub fn condition(icon: IconName, content: &str, color: Color) -> Rect {
    rect()
        .horizontal()
        .content(Content::flex())
        .width(Size::fill())
        .spacing(6.)
        .child(
            rect()
                .padding((1., 0., 0., 0.))
                .child(Icon::new(icon, 14., color)),
        )
        .child(text(content.to_owned(), 12., 400, color).width(Size::flex(1.)))
}

/// `ValueField`: label, field with leading icon, value and chevron.
#[derive(Clone, PartialEq)]
pub struct ValueField {
    pub label: String,
    pub icon: IconName,
    pub value: String,
    pub helper: Option<String>,
    pub helper_color: Option<Color>,
    pub on_press: Action,
}

impl Component for ValueField {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        let field = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(8.)
            .width(Size::fill())
            .height(Size::px(
                if look.form.is_phone() { 48. } else { 36. } + crate::ui::kit::grow(14.),
            ))
            .padding((0., 12., 0., 10.))
            .corner_radius(8.)
            .background(if hovered { p.sunken } else { p.surface })
            .border(
                Border::new()
                    .width(1.)
                    .alignment(BorderAlignment::Inner)
                    .fill(p.border_strong),
            )
            .maybe(state.keyboard_focused(), |r| {
                r.shadow(p.focus_ring()).shadow(p.focus_gap())
            })
            .a11y_alt(format!("{}: {}", self.label, self.value))
            .child(Icon::new(self.icon, 16., p.ink_muted))
            // Wrapped so the field keeps its "label: value" name.
            .child(
                rect()
                    .width(Size::flex(1.))
                    .child(line(self.value.clone(), 14., 400, p.ink).width(Size::fill())),
            )
            .child(Icon::new(IconName::ChevronRight, 16., p.ink_subtle));
        rect()
            .width(Size::fill())
            .spacing(6.)
            .child(line(self.label.clone(), 13., 500, p.ink_muted))
            .child(interactive(
                field,
                state,
                true,
                AccessibilityRole::Button,
                Some(self.on_press.clone()),
            ))
            .map(self.helper.clone(), |r, h| {
                r.child(
                    text(h, 12., 400, self.helper_color.unwrap_or(p.ink_subtle))
                        .width(Size::fill()),
                )
            })
    }
}

/// Field made of chips plus "Agregar" (Quién, Puede acceder a).
#[derive(Clone, PartialEq)]
pub struct ChipField {
    pub chips: Vec<(Target, bool)>,
    pub error: bool,
    pub on_add: Action,
    pub on_remove: Option<super::OnSelect>,
}

impl Component for ChipField {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let mut wrap = rect()
            .horizontal()
            .content(Content::wrap_spacing(6.))
            .cross_align(Alignment::center())
            .spacing(6.)
            .width(Size::fill())
            // 38 high with one line of chips or of the 26 px link.
            .padding((6., 8.))
            .corner_radius(8.)
            .background(p.surface)
            .border(
                Border::new()
                    .width(if self.error { 1.5 } else { 1. })
                    .alignment(BorderAlignment::Inner)
                    .fill(if self.error {
                        p.danger
                    } else {
                        p.border_strong
                    }),
            );
        for (i, (target, except)) in self.chips.iter().enumerate() {
            let remove = self.on_remove.clone();
            let mut chip = target_chip(target, *except);
            if let Some(remove) = remove {
                chip = chip.on_press(move || remove.call(i));
            }
            wrap = wrap.child(chip);
        }
        wrap.child(AddLink {
            label: t!("kit-add").into(),
            on_press: self.on_add.clone(),
        })
    }
}

/// Accent "+ Agregar" / "+ Excepto" link.
#[derive(Clone, PartialEq)]
pub struct AddLink {
    pub label: String,
    pub on_press: Action,
}

impl Component for AddLink {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        let width = crate::ui::measure::text_width(&self.label, 13., 600) + 30.;
        let el = rect()
            .horizontal()
            .cross_align(Alignment::center())
            .spacing(4.)
            .width(Size::px(width))
            .height(Size::px(26. + crate::ui::kit::grow(13.)))
            .padding((0., 6.))
            .corner_radius(6.)
            .background(if hovered {
                p.accent_subtle
            } else {
                Color::TRANSPARENT
            })
            .maybe(state.keyboard_focused(), |r| {
                r.shadow(p.focus_ring()).shadow(p.focus_gap())
            })
            .child(Icon::new(IconName::Plus, 14., p.accent_ink))
            .child(text(self.label.clone(), 13., 600, p.accent_ink).max_lines(1));
        // A 48 px target on phones; the drawing keeps its 26 px.
        let look = use_look();
        let target = if look.form.is_phone() {
            look.form.target()
        } else {
            0.
        };
        let el = if target > 0. {
            rect()
                .height(Size::px(target + crate::ui::kit::grow(13.)))
                .width(Size::px(width.max(target)))
                .center()
                .child(el)
        } else {
            el
        };
        interactive(
            el,
            state,
            true,
            AccessibilityRole::Button,
            Some(self.on_press.clone()),
        )
    }
}

/// Diff: "ANTES" on sunken and "AHORA" on accent subtle.
#[must_use]
pub fn diff(field: &str, before: &str, after: &str, p: Palette) -> Rect {
    let column = |label: &str, value: &str, bg: Color, ink: Color| {
        rect()
            .width(Size::flex(1.))
            .padding((8., 8.))
            .spacing(4.)
            .corner_radius(8.)
            .background(bg)
            .child(line(label.to_owned(), 10., 700, ink))
            .child(text(value.to_owned(), 13., 500, p.ink).width(Size::fill()))
    };
    rect()
        .width(Size::fill())
        .spacing(6.)
        .maybe(!field.is_empty(), |r| {
            r.child(line(field.to_owned(), 12., 600, p.ink_muted))
        })
        .child(
            rect()
                .horizontal()
                .content(Content::flex())
                .width(Size::fill())
                .spacing(8.)
                .child(column(t!("kit-before"), before, p.sunken, p.ink_muted))
                .child(column(t!("kit-now"), after, p.accent_subtle, p.accent_ink)),
        )
}
