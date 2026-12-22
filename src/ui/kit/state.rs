//! `StateScreen`: a state that takes the whole body of a screen (the
//! connection is off, the service does not answer, nothing to show yet),
//! with a drawing of its own, a title, one sentence and its actions.
//!
//! The drawings vary the partidor of the logo (four plots around a
//! source): plots outlined when nothing flows, filled when the mesh works,
//! dashed where something is missing, and a badge naming the cause.

use freya::prelude::*;

use super::{Action, Announce, Btn, ScrollRoom, TextLink, live, text};
use crate::ui::icons::IconName;
use crate::ui::theme::{Palette, use_look};

/// Plots of the partidor on its 256-unit canvas (`design/logo`).
const PLOTS: [&str; 4] = [
    "M36 24 H128 A12 12 0 0 1 140 36 V66 A30 30 0 0 1 110 96 H36 A12 12 0 0 1 24 84 V36 A12 12 0 0 1 36 24 Z",
    "M172 24 H220 A12 12 0 0 1 232 36 V128 A12 12 0 0 1 220 140 H190 A30 30 0 0 1 160 110 V36 A12 12 0 0 1 172 24 Z",
    "M146 160 H220 A12 12 0 0 1 232 172 V220 A12 12 0 0 1 220 232 H128 A12 12 0 0 1 116 220 V190 A30 30 0 0 1 146 160 Z",
    "M36 116 H66 A30 30 0 0 1 96 146 V220 A12 12 0 0 1 84 232 H36 A12 12 0 0 1 24 220 V128 A12 12 0 0 1 36 116 Z",
];

/// Bottom padding of a page body (`screens::page`), kept under a state.
const PAGE_BOTTOM: f32 = 16.;

/// Room above and below the content of a state.
const STATE_PADDING: f32 = 24.;

/// The drawing of a state.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Art {
    /// The connection is off: plots outlined, the source dry, a power badge.
    ConnectionOff,
    /// Connected, the coordinator does not answer: plots full, the source
    /// dashed, a refresh badge.
    Reconnecting,
    /// The local service does not answer: plots dashed, a plug badge.
    ServiceDown,
    /// No answer in time: a clock badge.
    TimedOut,
    /// Not offered by this version: one plot missing.
    Unavailable,
    /// No network joined: plots dashed, a plus badge.
    NotJoined,
    /// Anything else went wrong: plots in danger, an alert badge.
    Failed,
    /// Nothing to list yet: plots dashed around a live source.
    Empty,
    /// Nothing waiting: plots outlined in accent, a check badge.
    Done,
}

#[derive(Clone, Copy)]
enum Plot {
    Fill(Color),
    Line(Color),
    Dash(Color),
}

#[derive(Clone, Copy)]
enum Source {
    Dot(Color),
    Ring(Color),
    DashRing(Color),
    Dry,
}

struct Drawing {
    backdrop: Color,
    plots: [Plot; 4],
    source: Source,
    badge: Option<(IconName, Color, Color)>,
}

fn css(c: Color) -> String {
    format!("#{:02X}{:02X}{:02X}", c.r(), c.g(), c.b())
}

impl Art {
    fn drawing(self, p: Palette) -> Drawing {
        let all = |plot| [plot; 4];
        match self {
            Self::ConnectionOff => Drawing {
                backdrop: p.sunken,
                plots: all(Plot::Line(p.border_strong)),
                source: Source::Ring(p.border_strong),
                badge: Some((IconName::Power, p.accent, p.on_accent)),
            },
            Self::Reconnecting => Drawing {
                backdrop: p.warning_subtle,
                plots: all(Plot::Fill(p.accent)),
                source: Source::DashRing(p.warning),
                badge: Some((IconName::Refresh, p.warning, p.surface)),
            },
            Self::ServiceDown => Drawing {
                backdrop: p.warning_subtle,
                plots: all(Plot::Dash(p.border_strong)),
                source: Source::Dry,
                badge: Some((IconName::Plug, p.warning, p.surface)),
            },
            Self::TimedOut => Drawing {
                backdrop: p.warning_subtle,
                plots: all(Plot::Line(p.border_strong)),
                source: Source::Dot(p.warning),
                badge: Some((IconName::Clock, p.warning, p.surface)),
            },
            Self::Unavailable => Drawing {
                backdrop: p.sunken,
                plots: [
                    Plot::Fill(p.border),
                    Plot::Fill(p.border),
                    Plot::Dash(p.border_strong),
                    Plot::Fill(p.border),
                ],
                source: Source::Dot(p.ink_subtle),
                badge: None,
            },
            Self::NotJoined => Drawing {
                backdrop: p.accent_subtle,
                plots: all(Plot::Dash(p.accent)),
                source: Source::Dot(p.accent),
                badge: Some((IconName::Plus, p.accent, p.on_accent)),
            },
            Self::Failed => Drawing {
                backdrop: p.danger_subtle,
                plots: [
                    Plot::Line(p.danger),
                    Plot::Line(p.danger),
                    Plot::Dash(p.danger),
                    Plot::Line(p.danger),
                ],
                source: Source::Ring(p.danger),
                badge: Some((IconName::Alert, p.danger, p.on_danger)),
            },
            Self::Empty => Drawing {
                backdrop: p.sunken,
                plots: all(Plot::Dash(p.border_strong)),
                source: Source::Dot(p.accent),
                badge: None,
            },
            Self::Done => Drawing {
                backdrop: p.success_subtle,
                plots: all(Plot::Line(p.accent)),
                source: Source::Dot(p.accent),
                badge: Some((IconName::Check, p.success, p.surface)),
            },
        }
    }

    /// The drawing as SVG on a 120-unit square, in the palette's colours.
    #[must_use]
    pub fn svg(self, p: Palette) -> String {
        let d = self.drawing(p);
        let mut parts = vec![
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 120 120" width="120" height="120">"#
                .to_owned(),
            format!(
                r#"<circle cx="60" cy="60" r="58" fill="{}"/>"#,
                css(d.backdrop)
            ),
        ];
        // The partidor spans 24..232 of its canvas: 59 units here, centred,
        // or moved towards the top left to leave the badge its corner.
        let at = if d.badge.is_some() { 19.5 } else { 23.5 };
        parts.push(format!(
            r#"<g transform="translate({at} {at}) scale(0.285)">"#
        ));
        for (path, plot) in PLOTS.iter().zip(d.plots) {
            let style = match plot {
                Plot::Fill(c) => format!(r#"fill="{}""#, css(c)),
                Plot::Line(c) => format!(
                    r#"fill="none" stroke="{}" stroke-width="10" stroke-linejoin="round""#,
                    css(c)
                ),
                Plot::Dash(c) => format!(
                    r#"fill="none" stroke="{}" stroke-width="10" stroke-dasharray="30 18" stroke-linecap="round" stroke-linejoin="round""#,
                    css(c)
                ),
            };
            parts.push(format!(r#"<path d="{path}" {style}/>"#));
        }
        parts.push(match d.source {
            Source::Dot(c) => format!(r#"<circle cx="128" cy="128" r="18" fill="{}"/>"#, css(c)),
            Source::Ring(c) => format!(
                r#"<circle cx="128" cy="128" r="15" fill="none" stroke="{}" stroke-width="8"/>"#,
                css(c)
            ),
            Source::DashRing(c) => format!(
                r#"<circle cx="128" cy="128" r="15" fill="none" stroke="{}" stroke-width="8" stroke-dasharray="10 8"/>"#,
                css(c)
            ),
            Source::Dry => String::new(),
        });
        parts.push("</g>".to_owned());
        if let Some((icon, fill, ink)) = d.badge {
            // A ring of the page's ground cuts the badge out of the drawing.
            parts.push(format!(
                r#"<circle cx="91" cy="91" r="21" fill="{}" stroke="{}" stroke-width="4"/>"#,
                css(fill),
                css(p.ground)
            ));
            parts.push(
                String::from_utf8_lossy(icon.svg())
                    .replace(
                        r#"width="24" height="24""#,
                        r#"x="80" y="80" width="22" height="22""#,
                    )
                    .replace(r#"stroke-width="2""#, r#"stroke-width="2.4""#)
                    .replace("currentColor", &css(ink)),
            );
        }
        parts.push("</svg>".to_owned());
        parts.concat()
    }
}

/// Drawing of an [`Art`] at `size` pixels, hidden from assistive
/// technology (the title says what it shows).
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Illustration {
    pub art: Art,
    pub size: f32,
}

impl Component for Illustration {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let source = bytes::Bytes::from(self.art.svg(p).into_bytes());
        rect().a11y_builder(super::hidden).child(
            SvgViewer::new((("state-art", self.art, p.dark), source))
                .width(Size::px(self.size))
                .height(Size::px(self.size)),
        )
    }
}

/// Text revealed under a link ("Detalles", "Cómo iniciarlo").
#[derive(Clone, PartialEq, Debug)]
struct Disclosure {
    show: String,
    hide: String,
    /// A sentence in the body font before the code.
    lead: Option<String>,
    /// Monospaced text (an error, a command); may be empty.
    code: String,
}

/// A state that fills the body: drawing, title, one sentence, a primary
/// action and optionally a secondary one and a disclosure.
#[derive(Clone, PartialEq)]
pub struct StateScreen {
    art: Art,
    title: String,
    body: String,
    note: Option<String>,
    primary: Option<(String, Action, bool)>,
    secondary: Option<(String, Action)>,
    disclosure: Option<Disclosure>,
    fill: bool,
}

impl StateScreen {
    pub fn new(art: Art, title: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            art,
            title: title.into(),
            body: body.into(),
            note: None,
            primary: None,
            secondary: None,
            disclosure: None,
            fill: true,
        }
    }

    /// A short line under the sentence ("Reintentando en 5 s").
    #[must_use]
    pub fn note(mut self, note: impl Into<String>) -> Self {
        self.note = Some(note.into());
        self
    }

    /// The main action; `busy` shows it working.
    #[must_use]
    pub fn primary(
        mut self,
        label: impl Into<String>,
        busy: bool,
        action: impl FnMut() + 'static,
    ) -> Self {
        self.primary = Some((label.into(), Action::new(action), busy));
        self
    }

    /// A quieter second action under the first.
    #[must_use]
    pub fn secondary(mut self, label: impl Into<String>, action: impl FnMut() + 'static) -> Self {
        self.secondary = Some((label.into(), Action::new(action)));
        self
    }

    /// Monospaced text shown under a link that toggles it (error
    /// details, a command), after an optional `lead` sentence.
    #[must_use]
    pub fn disclosure(
        mut self,
        show: impl Into<String>,
        hide: impl Into<String>,
        lead: Option<String>,
        code: impl Into<String>,
    ) -> Self {
        self.disclosure = Some(Disclosure {
            show: show.into(),
            hide: hide.into(),
            lead,
            code: code.into(),
        });
        self
    }

    /// Takes only the room it needs, for a state followed by more content.
    #[must_use]
    pub const fn inline(mut self) -> Self {
        self.fill = false;
        self
    }
}

/// How long a filling state waits for its room before it is drawn anyway.
const MEASURE_PATIENCE: std::time::Duration = std::time::Duration::from_millis(250);

impl Component for StateScreen {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let phone = look.form.is_phone();
        let mut open = use_state(|| false);
        // Filling: as tall as the room the body has left under it, or as
        // its content when that is taller (then the body scrolls).
        let room = use_try_consume::<ScrollRoom>().filter(|_| self.fill);
        let mut offset = use_state(|| None::<f32>);
        let mut natural = use_state(|| None::<f32>);
        // Not drawn until measured, so it never shows at its natural height
        // and then grows; a room that never reports gives up after a moment.
        let mut gave_up = use_state(|| false);
        use_hook(move || {
            spawn(async move {
                crate::backend::sleep(MEASURE_PATIENCE).await;
                gave_up.set(true);
            });
        });
        let height = room
            .and_then(ScrollRoom::height)
            .zip(*offset.read())
            .zip(*natural.read())
            .map(|((room, offset), natural)| {
                (room - offset - PAGE_BOTTOM).max(2.0f32.mul_add(STATE_PADDING, natural))
            });
        let name = if self.body.is_empty() {
            self.title.clone()
        } else {
            format!("{}. {}", self.title, self.body)
        };
        let mut actions = rect()
            .width(Size::fill())
            .max_width(Size::px(296.))
            .spacing(8.)
            .cross_align(Alignment::center());
        if let Some((label, action, busy)) = self.primary.clone() {
            actions = actions.child(
                Btn::new(label)
                    .fill()
                    .loading(busy)
                    .enabled(!busy)
                    .on_press(move || action.call()),
            );
        }
        if let Some((label, action)) = self.secondary.clone() {
            actions = actions.child(
                Btn::new(label)
                    .ghost()
                    .fill()
                    .on_press(move || action.call()),
            );
        }
        let disclosure =
            self.disclosure.clone().map(|d| {
                let shown = *open.read();
                rect()
                    .width(Size::fill())
                    .spacing(8.)
                    .cross_align(Alignment::center())
                    .child(TextLink::new(
                        if shown { d.hide } else { d.show },
                        p.accent_ink,
                        Action::new(move || {
                            let now = !*open.peek();
                            open.set(now);
                        }),
                    ))
                    .maybe(shown, |r| {
                        r.child(
                            rect()
                                .width(Size::fill())
                                .padding((10., 12.))
                                .spacing(6.)
                                .corner_radius(8.)
                                .background(p.sunken)
                                .maybe_child(d.lead.map(|lead| {
                                    text(lead, 13., 400, p.ink_muted).width(Size::fill())
                                }))
                                .maybe(!d.code.is_empty(), |r| {
                                    r.child(
                                        text(d.code, 12., 400, p.ink)
                                            .font_family(crate::ui::theme::MONO_FAMILY)
                                            .width(Size::fill()),
                                    )
                                }),
                        )
                    })
            });
        let column = rect()
            .width(Size::fill())
            .max_width(Size::px(340.))
            .cross_align(Alignment::center())
            .on_sized(move |e: Event<SizedEventData>| {
                natural.set_if_modified(Some(e.area.height().ceil()));
            })
            .child(Illustration {
                art: self.art,
                size: if phone { 128. } else { 112. },
            })
            .child(rect().height(Size::px(20.)))
            .child(
                text(
                    self.title.clone(),
                    if phone { 20. } else { 18. },
                    600,
                    p.ink,
                )
                .text_align(TextAlign::Center)
                .width(Size::fill()),
            )
            .child(rect().height(Size::px(8.)))
            .child(
                text(self.body.clone(), 14., 400, p.ink_muted)
                    .text_align(TextAlign::Center)
                    .width(Size::fill()),
            )
            .maybe_child(self.note.clone().map(|note| {
                rect().padding((8., 0., 0., 0.)).width(Size::fill()).child(
                    text(note, 13., 500, p.ink_subtle)
                        .text_align(TextAlign::Center)
                        .width(Size::fill()),
                )
            }))
            .maybe(self.primary.is_some() || self.secondary.is_some(), |r| {
                r.child(rect().height(Size::px(24.))).child(actions)
            })
            .maybe_child(disclosure.map(|d| {
                rect()
                    .width(Size::fill())
                    .padding((12., 0., 0., 0.))
                    .child(d)
            }));
        let measuring = room.is_some() && height.is_none() && !*gave_up.read();
        rect()
            .width(Size::fill())
            .opacity(if measuring { 0. } else { 1. })
            .maybe(measuring, |r| r.a11y_builder(super::hidden))
            .map(height, |r, height| r.height(Size::px(height)))
            .on_sized(move |e: Event<SizedEventData>| {
                if let Some(at) = room.and_then(|room| room.offset_of(&e.area)) {
                    offset.set_if_modified(Some(at.round()));
                }
            })
            .main_align(Alignment::center())
            .cross_align(Alignment::center())
            .padding((STATE_PADDING, 8.))
            .a11y_role(AccessibilityRole::Status)
            .a11y_alt(name)
            .a11y_builder(live(Announce::Polite))
            .child(column)
    }
}
