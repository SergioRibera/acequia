//! Charts of the Analítica area (docs/analytics.md §8.1), drawn with boxes
//! only so they render the same in every window and screenshot: stat
//! tiles with a mini column trend, columns (stacked) over time, ranked
//! horizontal bars, a weekday by hour heatmap, interval timelines, a
//! legend and the table every chart can switch to.
//!
//! Series take the categorical order validated against both surfaces
//! (surco, ámbar, cielo, arcilla, then tierra for "Otros"); text stays in
//! the theme's ink, never in series colours.

use freya::prelude::*;

use super::{card, line, text};
use crate::ui::theme::{Palette, use_look};

/// Categorical series colours, in order (light and dark alike).
pub const SERIES: [Color; 4] = [
    Color::from_rgb(0x24, 0x9B, 0x80),
    Color::from_rgb(0xB7, 0x76, 0x14),
    Color::from_rgb(0x51, 0x88, 0xCD),
    Color::from_rgb(0xD9, 0x55, 0x44),
];
/// "Otros": cells folded or series past the fourth.
pub const OTHER: Color = Color::from_rgb(0x7E, 0x89, 0x85);

/// Gap between bars, pixels.
const GAP: f32 = 2.;

/// The colour of series `index` (the fifth and later are "Otros").
#[must_use]
pub fn series_color(index: usize) -> Color {
    SERIES.get(index).copied().unwrap_or(OTHER)
}

/// Height of `value` in a column `max` fills, as a share of 100.
fn share(value: i64, max: i64) -> f32 {
    if max <= 0 {
        return 0.;
    }
    #[expect(
        clippy::cast_precision_loss,
        reason = "a bar's height needs no more precision than a pixel"
    )]
    let ratio = (value.max(0) as f32) / (max as f32);
    (ratio * 100.).clamp(0., 100.)
}

/// A headline number with its label and, when given, a 30-point trend.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Stat {
    value: String,
    label: String,
    trend: Vec<i64>,
}

impl Stat {
    #[must_use]
    pub fn new(value: String, label: &str, trend: &[i64]) -> Self {
        Self {
            value,
            label: label.to_owned(),
            trend: trend.to_vec(),
        }
    }
}

/// Up to three [`Stat`]s side by side, all as tall as the tallest.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct StatTiles(pub Vec<Stat>);

impl Component for StatTiles {
    fn render(&self) -> impl IntoElement {
        const GAP: f32 = 8.;
        const SIDE: f32 = 14.;
        const TREND: f32 = 24.;
        let look = use_look();
        let p = look.palette;
        #[expect(clippy::cast_precision_loss, reason = "a handful of tiles")]
        let count = self.0.len().max(1) as f32;
        let tile = GAP.mul_add(1. - count, look.form.content()) / count;
        let room = tile - SIDE - SIDE;
        let wraps = self
            .0
            .iter()
            .any(|s| crate::ui::measure::text_width(&s.label, 12., 400) > room);
        let trends = self.0.iter().any(|s| !s.trend.is_empty());
        rect()
            .horizontal()
            .content(Content::flex())
            .width(Size::fill())
            .spacing(GAP)
            .children(self.0.iter().map(|stat| {
                let label = text(stat.label.clone(), 12., 400, p.ink_muted)
                    .max_lines(2)
                    .width(Size::fill());
                card(p)
                    .width(Size::flex(1.))
                    .padding((12., SIDE))
                    .spacing(6.)
                    .child(line(stat.value.clone(), 20., 600, p.ink))
                    .child(if wraps {
                        rect()
                            .width(Size::fill())
                            .height(Size::px(2. * 1.35 * crate::ui::kit::scaled(12.)))
                            .child(label)
                            .into_element()
                    } else {
                        label.into_element()
                    })
                    .maybe(trends, |r| {
                        r.child(if stat.trend.is_empty() {
                            rect().height(Size::px(TREND)).into_element()
                        } else {
                            columns(&stat.trend, SERIES[0], TREND)
                        })
                    })
                    .into_element()
            }))
    }
}

/// Thin columns of `values` in one colour, `height` pixels tall, no axis.
#[must_use]
pub fn columns(values: &[i64], color: Color, height: f32) -> Element {
    let max = values.iter().copied().max().unwrap_or(0);
    rect()
        .horizontal()
        .content(Content::flex())
        .width(Size::fill())
        .height(Size::px(height))
        .cross_align(Alignment::end())
        .spacing(1.)
        .children(values.iter().map(|value| {
            rect()
                .width(Size::flex(1.))
                .height(Size::percent(share(*value, max).max(2.)))
                .background(color)
                .corner_radius(1.)
                .into_element()
        }))
        .into_element()
}

/// Columns over time, one stack per bucket of `series` (values per
/// bucket, bottom first), with the largest total and the first and last
/// bucket labels as the axis.
#[must_use]
pub fn stacked_columns(
    p: Palette,
    series: &[Vec<i64>],
    first: &str,
    last: &str,
    max_label: impl Fn(i64) -> String,
    height: f32,
) -> Element {
    let buckets = series.iter().map(Vec::len).max().unwrap_or(0);
    let totals: Vec<i64> = (0..buckets)
        .map(|at| series.iter().filter_map(|s| s.get(at)).sum())
        .collect();
    let max = totals.iter().copied().max().unwrap_or(0);
    let gap = if buckets > 60 { 0. } else { GAP };
    let bars = rect()
        .horizontal()
        .content(Content::flex())
        .width(Size::fill())
        .height(Size::px(height))
        .cross_align(Alignment::end())
        .spacing(gap)
        .children((0..buckets).map(|at| {
            let total = totals.get(at).copied().unwrap_or(0);
            rect()
                .width(Size::flex(1.))
                .height(Size::percent(share(total, max)))
                .corner_radius(if gap > 0. { 2. } else { 0. })
                .overflow(Overflow::Clip)
                .children(series.iter().enumerate().rev().map(|(index, values)| {
                    let value = values.get(at).copied().unwrap_or(0);
                    rect()
                        .width(Size::fill())
                        .height(Size::percent(share(value, total)))
                        .background(series_color(index))
                        .into_element()
                }))
                .into_element()
        }));
    rect()
        .width(Size::fill())
        .spacing(4.)
        .child(line(max_label(max), 11., 400, p.ink_subtle))
        .child(
            rect()
                .width(Size::fill())
                .border(
                    Border::new()
                        .width(1.)
                        .alignment(BorderAlignment::Inner)
                        .fill(p.border),
                )
                .padding((0., 0., 1., 0.))
                .child(bars),
        )
        .child(
            rect()
                .horizontal()
                .width(Size::fill())
                .content(Content::flex())
                .child(rect().width(Size::flex(1.)).child(line(
                    first.to_owned(),
                    11.,
                    400,
                    p.ink_subtle,
                )))
                .child(line(last.to_owned(), 11., 400, p.ink_subtle)),
        )
        .into_element()
}

/// One ranked bar: its label, value, value as text and colour.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ranked {
    pub label: String,
    pub value: i64,
    pub text: String,
    pub color: Color,
}

/// Horizontal bars from the baseline, largest first, label above each.
#[must_use]
pub fn ranked_bars(p: Palette, items: &[Ranked]) -> Element {
    let max = items.iter().map(|item| item.value).max().unwrap_or(0);
    rect()
        .width(Size::fill())
        .spacing(10.)
        .children(items.iter().map(|item| {
            rect()
                .width(Size::fill())
                .spacing(4.)
                .child(
                    rect()
                        .horizontal()
                        .width(Size::fill())
                        .content(Content::flex())
                        .spacing(8.)
                        .child(rect().width(Size::flex(1.)).child(line(
                            item.label.clone(),
                            13.,
                            500,
                            p.ink,
                        )))
                        .child(line(item.text.clone(), 13., 600, p.ink)),
                )
                .child(
                    rect()
                        .width(Size::fill())
                        .height(Size::px(8.))
                        .corner_radius(4.)
                        .background(p.sunken)
                        .child(
                            rect()
                                .width(Size::percent(share(item.value, max).max(1.)))
                                .height(Size::fill())
                                .corner_radius(4.)
                                .background(item.color),
                        ),
                )
                .into_element()
        }))
        .into_element()
}

/// Seven rows (weekdays) of 24 cells (hours) on the surco ramp, light to
/// dark, with the row labels at the left.
#[must_use]
pub fn heatmap(p: Palette, rows: &[(String, [i64; 24])]) -> Element {
    let max = rows
        .iter()
        .flat_map(|(_, cells)| cells.iter().copied())
        .max()
        .unwrap_or(0);
    let ramp = |value: i64| {
        let level = share(value, max) / 100.;
        let base = if p.dark {
            (0x1E_u8, 0x2B_u8, 0x28_u8)
        } else {
            (0xE6, 0xF4, 0xF0)
        };
        let target = (0x24_u8, 0x9B_u8, 0x80_u8);
        let mix = |from: u8, to: u8| {
            let value = (f32::from(to) - f32::from(from)).mul_add(level, f32::from(from));
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a channel between two channels stays in 0..=255"
            )]
            let channel = value.round().clamp(0., 255.) as u8;
            channel
        };
        Color::from_rgb(
            mix(base.0, target.0),
            mix(base.1, target.1),
            mix(base.2, target.2),
        )
    };
    rect()
        .width(Size::fill())
        .spacing(2.)
        .children(rows.iter().map(|(name, cells)| {
            rect()
                .horizontal()
                .content(Content::flex())
                .width(Size::fill())
                .cross_align(Alignment::center())
                .spacing(2.)
                .child(rect().width(Size::px(36.)).child(line(
                    name.clone(),
                    11.,
                    400,
                    p.ink_subtle,
                )))
                .children(cells.iter().map(|value| {
                    rect()
                        .width(Size::flex(1.))
                        .height(Size::px(12.))
                        .corner_radius(2.)
                        .background(ramp(*value))
                        .into_element()
                }))
                .into_element()
        }))
        .into_element()
}

/// One band of a timeline: where it starts and ends as shares of the
/// range (0 to 1), and its colour.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Band {
    pub start: f32,
    pub end: f32,
    pub color: Color,
}

/// Rows of interval bands across the range, each named at its left.
#[must_use]
pub fn timeline(p: Palette, rows: &[(String, Vec<Band>)]) -> Element {
    rect()
        .width(Size::fill())
        .spacing(8.)
        .children(rows.iter().map(|(name, bands)| {
            rect()
                .width(Size::fill())
                .spacing(3.)
                .child(line(name.clone(), 12., 500, p.ink))
                .child(
                    rect()
                        .width(Size::fill())
                        .height(Size::px(14.))
                        .corner_radius(3.)
                        .background(p.sunken)
                        .children(bands.iter().map(|band| {
                            let start = band.start.clamp(0., 1.);
                            let end = band.end.clamp(start, 1.);
                            rect()
                                .position(Position::new_absolute().left(0.))
                                .width(Size::fill())
                                .height(Size::fill())
                                .padding((0., 0., 0., 0.))
                                .child(
                                    rect()
                                        .horizontal()
                                        .width(Size::fill())
                                        .height(Size::fill())
                                        .child(
                                            rect()
                                                .width(Size::percent(start * 100.))
                                                .height(Size::fill()),
                                        )
                                        .child(
                                            rect()
                                                .width(Size::percent((end - start) * 100.))
                                                .height(Size::fill())
                                                .corner_radius(3.)
                                                .background(band.color),
                                        ),
                                )
                                .into_element()
                        })),
                )
                .into_element()
        }))
        .into_element()
}

/// Swatches and names of the series shown.
#[must_use]
pub fn legend(p: Palette, items: &[(String, Color)]) -> Element {
    rect()
        .width(Size::fill())
        .spacing(4.)
        .children(items.iter().map(|(name, color)| {
            rect()
                .horizontal()
                .cross_align(Alignment::center())
                .spacing(6.)
                .child(
                    rect()
                        .width(Size::px(10.))
                        .height(Size::px(10.))
                        .corner_radius(2.)
                        .background(*color),
                )
                .child(line(name.clone(), 12., 400, p.ink_muted))
                .into_element()
        }))
        .into_element()
}

/// A plain table: the accessible form of a chart and the source of its
/// CSV. Columns past the first are right-aligned numbers.
#[must_use]
pub fn data_table(p: Palette, header: &[String], rows: &[Vec<String>]) -> Element {
    let row = |cells: &[String], strong: bool| {
        rect()
            .horizontal()
            .content(Content::flex())
            .width(Size::fill())
            .padding((6., 12.))
            .spacing(8.)
            .children(cells.iter().enumerate().map(|(at, cell)| {
                let cell = text(
                    cell.clone(),
                    12.,
                    if strong { 600 } else { 400 },
                    if strong { p.ink_muted } else { p.ink },
                )
                .max_lines(1)
                .text_overflow(TextOverflow::Clip);
                if at == 0 {
                    rect().width(Size::flex(2.)).child(cell).into_element()
                } else {
                    rect()
                        .width(Size::flex(1.))
                        .main_align(Alignment::end())
                        .horizontal()
                        .child(cell)
                        .into_element()
                }
            }))
            .into_element()
    };
    card(p)
        .child(row(header, true))
        .children(rows.iter().map(|cells| row(cells, false)))
        .into_element()
}
