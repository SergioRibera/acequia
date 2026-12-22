//! Analítica beyond DNS: Q05 Conectividad, Q06 Tráfico, Q07 Reglas, Q15
//! Alertas (and its form), the schedule bands of Q04, and the owners'
//! levels of connectivity, traffic and policy.
//!
//! Every chart reads the coordinator's aggregates with the same `k` rule
//! as DNS: cells behind fewer people come folded into "Otros", and group
//! pairs only exist at the content level owners chose.

use acequia_i18n::t;
use freya::prelude::*;

use super::{chart_card, coverage, name_of, number, owner, page_loaded, range_filter, span};
use crate::backend::{
    AlertId, AlertSpec, AlertView, AnalyticsDomainsSpec, AnalyticsMoreDomainsSpec, AnalyticsRange,
    AnalyticsResult, Comparison, Dataset, Dimension, Submitted, TrafficLevel, day_text,
    metric_index, result_label, series,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Band, Banner, Btn, EmptyState, NavRow, RadioGroup, RadioOption, Ranked, Segmented, Snack,
    StackHeader, TextField, Tone, Trailing, action_bar, data_table, hint, legend, line,
    ranked_bars, rows, section, series_color, stacked_columns, stat_tile, timeline,
};
use crate::ui::nav::Route;
use crate::ui::screens::page;
use crate::ui::store::{run, use_backend, use_load, use_store};
use crate::ui::theme::{Palette, use_look};

/// Bars a ranked chart shows at most.
const RANKED: usize = 8;

/// The sum of `metric` per value of dimension column `key`, largest first.
pub(super) fn totals(result: &AnalyticsResult, metric: &str, key: usize) -> Vec<(String, i64)> {
    let Some(at) = metric_index(result, metric) else {
        return Vec::new();
    };
    let mut out: Vec<(String, i64)> = Vec::new();
    for row in &result.rows {
        let name = row.keys.get(key).cloned().unwrap_or_default();
        let value = row.values.get(at).copied().unwrap_or(0);
        match out.iter_mut().find(|(n, _)| *n == name) {
            Some((_, total)) => *total += value,
            None => out.push((name, value)),
        }
    }
    out.sort_by_key(|(_, value)| std::cmp::Reverse(*value));
    out
}

/// Values of `metric` per time bucket, in time order.
pub(super) fn over_time(result: &AnalyticsResult, metric: &str) -> Vec<i64> {
    let mut by_time: Vec<(i64, i64)> = Vec::new();
    for (time, value) in series(result, metric) {
        match by_time.last_mut() {
            Some((last, total)) if *last == time => *total += value,
            _ => by_time.push((time, value)),
        }
    }
    by_time.into_iter().map(|(_, value)| value).collect()
}

/// Ranked bars of `items`, named by `name`, valued by `text`.
pub(super) fn ranked(
    items: &[(String, i64)],
    name: impl Fn(&str) -> String,
    text: impl Fn(i64) -> String,
) -> Vec<Ranked> {
    items
        .iter()
        .take(RANKED)
        .enumerate()
        .map(|(index, (key, value))| Ranked {
            label: name(key),
            value: *value,
            text: text(*value),
            color: series_color(index.min(3)),
        })
        .collect()
}

/// Bytes in the largest fitting unit.
pub(super) fn bytes(n: i64) -> String {
    let units = [
        ("TB", 1_000_000_000_000),
        ("GB", 1_000_000_000),
        ("MB", 1_000_000),
    ];
    for (unit, size) in units {
        if n >= size {
            return format!("{} {unit}", number(n / size));
        }
    }
    format!("{} kB", number(n / 1_000))
}

/// "12 %" of `part` in `whole`.
pub(super) fn percent(part: i64, whole: i64) -> String {
    if whole <= 0 {
        return "0 %".to_owned();
    }
    format!("{} %", part.saturating_mul(100) / whole)
}

/// The round trip under which a share `q` (per mille) of the samples fall,
/// in milliseconds as text, from a latency result split by kind.
fn rtt_quantile(result: &AnalyticsResult, q: i64) -> String {
    let buckets: Vec<(usize, i64)> = totals(result, "samples", 0)
        .into_iter()
        .filter_map(|(kind, samples)| {
            let index = kind.strip_prefix("rtt/")?.parse::<usize>().ok()?;
            Some((index, samples))
        })
        .collect();
    let total: i64 = buckets.iter().map(|(_, n)| n).sum();
    if total == 0 {
        return "-".to_owned();
    }
    let mut sorted = buckets;
    sorted.sort_unstable();
    let wanted = (total * q + 999) / 1_000;
    let mut seen = 0;
    for (index, samples) in &sorted {
        seen += samples;
        if seen >= wanted {
            // Bucket `i` holds samples under 0.1 ms × 2^i.
            let tenths = 1u64 << index.min(&20);
            return if tenths >= 10 {
                format!("{} ms", tenths / 10)
            } else {
                format!("0,{tenths} ms")
            };
        }
    }
    "-".to_owned()
}

/// A dimension key in words: a kind, a port or a reason.
pub(super) fn kind_name(key: &str) -> String {
    match key {
        "connect_delivered" => t!("analytics-net-connect-delivered").to_owned(),
        "connect_offline" => t!("analytics-net-connect-offline").to_owned(),
        "connect_denied" => t!("analytics-net-connect-denied").to_owned(),
        "connect_limited" => t!("analytics-net-connect-limited").to_owned(),
        "lookup_found" => t!("analytics-net-lookup-found").to_owned(),
        "lookup_not_found" => t!("analytics-net-lookup-not-found").to_owned(),
        "lookup_limited" => t!("analytics-net-lookup-limited").to_owned(),
        "admitted_rule" => t!("analytics-net-admitted-rule").to_owned(),
        "admitted_reply" => t!("analytics-net-admitted-reply").to_owned(),
        "admitted_exit" => t!("analytics-net-admitted-exit").to_owned(),
        "dropped_no_rule" | "no_rule" => t!("analytics-net-no-rule").to_owned(),
        "dropped_rejected" => t!("analytics-net-dropped-rejected").to_owned(),
        "dropped_malformed" => t!("analytics-net-dropped-malformed").to_owned(),
        "dropped_unroutable" => t!("analytics-net-dropped-unroutable").to_owned(),
        "dropped_exit_refused" => t!("analytics-net-dropped-exit-refused").to_owned(),
        "dropped_gate" => t!("analytics-net-dropped-gate").to_owned(),
        "blocked" => t!("analytics-net-blocked-by-rule").to_owned(),
        "not_now" => t!("analytics-net-not-now").to_owned(),
        "other_port" => t!("analytics-net-other-port").to_owned(),
        "allowed" => t!("analytics-net-allowed").to_owned(),
        "unknown" => t!("analytics-net-unknown").to_owned(),
        other => other.replace('/', " "),
    }
}

/// Q05 Conectividad.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsConnectivityScreen;

impl Component for AnalyticsConnectivityScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let now = backend.analytics_now();
        let range = use_state(|| AnalyticsRange::Month);
        let chosen = *range.read();
        let activity = use_load(move |b| {
            b.analytics_query(chosen.query(
                Dataset::ConnectivityActivity,
                vec![Dimension::Time],
                now,
            ))
        });
        let paths = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::ConnectivityPaths, vec![Dimension::Time], now))
        });
        let latency = use_load(move |b| {
            b.analytics_query(chosen.query(
                Dataset::ConnectivityLatency,
                vec![Dimension::Kind],
                now,
            ))
        });
        let sessions = use_load(move |b| {
            b.analytics_query(chosen.query(
                Dataset::ConnectivitySessions,
                vec![Dimension::Time],
                now,
            ))
        });
        let outcomes = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::ConnectOutcomes, vec![Dimension::Kind], now))
        });
        let mut body = vec![range_filter(range)];
        body.extend(page_loaded(&activity, p, |a| {
            if a.rows.is_empty() {
                return vec![no_data(IconName::Activity)];
            }
            let devices = over_time(a, "active_devices");
            let (first, last) = span(a);
            vec![
                coverage(a, p),
                chart_card(
                    p,
                    t!("analytics-net-active-devices"),
                    vec![
                        stacked_columns(
                            p,
                            &[devices],
                            &first,
                            &last,
                            |max| t!("analytics-axis-max", max = number(max)),
                            100.,
                        ),
                        hint(t!("analytics-net-active-hint"), p).into_element(),
                    ],
                ),
            ]
        }));
        body.extend(page_loaded(&paths, p, |r| {
            if r.rows.is_empty() {
                return Vec::new();
            }
            let direct = over_time(r, "peer_minutes_direct");
            let relayed = over_time(r, "peer_minutes_relayed");
            let total_direct: i64 = direct.iter().sum();
            let total_relayed: i64 = relayed.iter().sum();
            let (first, last) = span(r);
            vec![chart_card(
                p,
                t!("analytics-net-paths"),
                vec![
                    stat_tile(
                        p,
                        percent(total_relayed, total_direct + total_relayed),
                        t!("analytics-net-relay-share"),
                        &relayed,
                    ),
                    stacked_columns(
                        p,
                        &[relayed, direct],
                        &first,
                        &last,
                        |max| t!("analytics-axis-max", max = number(max)),
                        100.,
                    ),
                    legend(
                        p,
                        &[
                            (t!("analytics-net-relayed").to_owned(), series_color(0)),
                            (t!("analytics-net-direct").to_owned(), series_color(1)),
                        ],
                    ),
                ],
            )]
        }));
        body.extend(page_loaded(&latency, p, |r| {
            if r.rows.is_empty() {
                return Vec::new();
            }
            vec![chart_card(
                p,
                t!("analytics-net-latency"),
                vec![
                    rect()
                        .horizontal()
                        .content(Content::flex())
                        .width(Size::fill())
                        .spacing(8.)
                        .child(stat_tile(
                            p,
                            rtt_quantile(r, 500),
                            t!("analytics-net-rtt-p50"),
                            &[],
                        ))
                        .child(stat_tile(
                            p,
                            rtt_quantile(r, 950),
                            t!("analytics-net-rtt-p95"),
                            &[],
                        ))
                        .into_element(),
                    hint(t!("analytics-net-latency-hint"), p).into_element(),
                ],
            )]
        }));
        body.extend(page_loaded(&sessions, p, |r| {
            if r.rows.is_empty() {
                return Vec::new();
            }
            let reconnects = over_time(r, "reconnects");
            let changes = over_time(r, "replica_changes");
            let (first, last) = span(r);
            vec![chart_card(
                p,
                t!("analytics-net-reconnects"),
                vec![
                    stacked_columns(
                        p,
                        &[reconnects, changes],
                        &first,
                        &last,
                        |max| t!("analytics-axis-max", max = number(max)),
                        80.,
                    ),
                    legend(
                        p,
                        &[
                            (t!("analytics-net-reconnect").to_owned(), series_color(0)),
                            (
                                t!("analytics-net-replica-change").to_owned(),
                                series_color(1),
                            ),
                        ],
                    ),
                ],
            )]
        }));
        body.extend(page_loaded(&outcomes, p, |r| {
            let items = totals(r, "count", 0);
            if items.is_empty() {
                return Vec::new();
            }
            vec![chart_card(
                p,
                t!("analytics-net-outcomes"),
                vec![ranked_bars(p, &ranked(&items, kind_name, number))],
            )]
        }));
        page(
            StackHeader::new(t!("analytics-net-connectivity"), store.back_action()),
            body,
            None,
        )
    }
}

pub(super) fn no_data(icon: IconName) -> Element {
    EmptyState::new(
        icon,
        t!("analytics-no-devices-title"),
        t!("analytics-no-devices-body"),
    )
    .into_element()
}

/// Q06 Tráfico.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsTrafficScreen;

impl Component for AnalyticsTrafficScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let now = backend.analytics_now();
        let range = use_state(|| AnalyticsRange::Week);
        let chosen = *range.read();
        let domains = use_load(|b| b.analytics_domains());
        let volume = use_load(move |b| {
            b.analytics_query(chosen.query(
                Dataset::TrafficVolume,
                vec![Dimension::Time, Dimension::Kind],
                now,
            ))
        });
        let ports = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::TrafficServedPorts, vec![Dimension::Port], now))
        });
        let verdicts = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::FilterVerdicts, vec![Dimension::Kind], now))
        });
        let pairs_on = domains
            .state
            .read()
            .ready()
            .is_some_and(|view| view.spec.traffic.group_pairs());
        let pairs = use_load(move |b| {
            b.analytics_query(chosen.query(
                Dataset::TrafficGroupPairs,
                vec![Dimension::Group, Dimension::PeerGroup],
                now,
            ))
        });
        let mut body = vec![range_filter(range)];
        body.extend(page_loaded(&volume, p, |r| {
            if r.rows.is_empty() {
                return vec![no_data(IconName::Network)];
            }
            let Some(bytes_at) = metric_index(r, "bytes") else {
                return Vec::new();
            };
            let mut times: Vec<i64> = r
                .rows
                .iter()
                .filter_map(|row| row.keys.first().and_then(|k| crate::backend::parse_time(k)))
                .collect();
            times.sort_unstable();
            times.dedup();
            let of_scope = |scope: &str| -> Vec<i64> {
                times
                    .iter()
                    .map(|time| {
                        r.rows
                            .iter()
                            .filter(|row| {
                                row.keys.first().and_then(|k| crate::backend::parse_time(k))
                                    == Some(*time)
                                    && row.keys.get(1).is_some_and(|k| k.starts_with(scope))
                            })
                            .map(|row| row.values.get(bytes_at).copied().unwrap_or(0))
                            .sum()
                    })
                    .collect()
            };
            let mesh = of_scope("mesh/");
            let exit: Vec<i64> = of_scope("exit_use/")
                .iter()
                .zip(of_scope("exit_serve/"))
                .map(|(a, b)| a + b)
                .collect();
            let (first, last) = span(r);
            vec![
                coverage(r, p),
                chart_card(
                    p,
                    t!("analytics-net-bytes-by-scope"),
                    vec![
                        stacked_columns(
                            p,
                            &[mesh, exit],
                            &first,
                            &last,
                            |max| t!("analytics-axis-max", max = bytes(max)),
                            110.,
                        ),
                        legend(
                            p,
                            &[
                                (t!("analytics-net-mesh").to_owned(), series_color(0)),
                                (t!("analytics-net-exit").to_owned(), series_color(1)),
                            ],
                        ),
                    ],
                ),
            ]
        }));
        body.extend(page_loaded(&ports, p, |r| {
            let items = totals(r, "flows", 0);
            if items.is_empty() {
                return Vec::new();
            }
            vec![chart_card(
                p,
                t!("analytics-net-served-ports"),
                vec![
                    ranked_bars(
                        p,
                        &ranked(
                            &items,
                            |key| {
                                if key == super::OTHER_KEY {
                                    t!("analytics-other").to_owned()
                                } else if let Some(protocol) = key.strip_suffix("/other") {
                                    t!("analytics-net-other-ports", protocol = protocol)
                                } else {
                                    key.replace('/', " ")
                                }
                            },
                            number,
                        ),
                    ),
                    hint(t!("analytics-net-served-ports-hint"), p).into_element(),
                ],
            )]
        }));
        body.extend(page_loaded(&verdicts, p, |r| {
            let items: Vec<(String, i64)> = totals(r, "packets", 0)
                .into_iter()
                .filter(|(kind, _)| kind.starts_with("dropped_"))
                .collect();
            if items.is_empty() {
                return Vec::new();
            }
            vec![chart_card(
                p,
                t!("analytics-net-dropped"),
                vec![ranked_bars(p, &ranked(&items, kind_name, number))],
            )]
        }));
        if pairs_on {
            body.extend(page_loaded(&pairs, p, |r| {
                let Some(at) = metric_index(r, "bytes") else {
                    return Vec::new();
                };
                let mut items: Vec<(String, i64)> = r
                    .rows
                    .iter()
                    .map(|row| {
                        let from = row.keys.first().map_or_else(String::new, |k| name_of(r, k));
                        let to = row.keys.get(1).map_or_else(String::new, |k| name_of(r, k));
                        (
                            t!("analytics-net-pair", from = from, to = to),
                            row.values.get(at).copied().unwrap_or(0),
                        )
                    })
                    .collect();
                items.sort_by_key(|(_, value)| std::cmp::Reverse(*value));
                if items.is_empty() {
                    return Vec::new();
                }
                vec![chart_card(
                    p,
                    t!("analytics-net-group-pairs"),
                    vec![
                        ranked_bars(p, &ranked(&items, str::to_owned, bytes)),
                        hint(t!("analytics-net-group-pairs-hint"), p).into_element(),
                    ],
                )]
            }));
        }
        page(
            StackHeader::new(t!("analytics-net-traffic"), store.back_action()),
            body,
            None,
        )
    }
}

/// Q07 Reglas.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsRulesScreen;

impl Component for AnalyticsRulesScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let now = backend.analytics_now();
        let range = use_state(|| AnalyticsRange::Month);
        let chosen = *range.read();
        let hits = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::RuleHits, vec![Dimension::Rule], now))
        });
        let denials = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::RuleDenials, vec![Dimension::Kind], now))
        });
        let coverage_rows = use_load(move |b| {
            b.analytics_query(AnalyticsRange::Day.query(
                Dataset::RuleCoverage,
                vec![Dimension::Rule],
                now,
            ))
        });
        let mut body = vec![range_filter(range)];
        let used: Vec<String> = hits
            .state
            .read()
            .ready()
            .map(|r| {
                totals(r, "flows", 0)
                    .into_iter()
                    .filter(|(_, flows)| *flows > 0)
                    .map(|(key, _)| key)
                    .collect()
            })
            .unwrap_or_default();
        body.extend(page_loaded(&hits, p, |r| {
            let items: Vec<(String, i64)> = totals(r, "flows", 0)
                .into_iter()
                .filter(|(key, flows)| *flows > 0 && key != "untagged")
                .collect();
            if items.is_empty() {
                return vec![no_data(IconName::Rules)];
            }
            vec![chart_card(
                p,
                t!("analytics-net-rule-hits"),
                vec![
                    ranked_bars(p, &ranked(&items, |key| name_of(r, key), number)),
                    hint(t!("analytics-net-rule-hits-hint"), p).into_element(),
                ],
            )]
        }));
        body.extend(page_loaded(&denials, p, |r| {
            let items = totals(r, "packets", 0);
            if items.is_empty() {
                return Vec::new();
            }
            vec![chart_card(
                p,
                t!("analytics-net-denials"),
                vec![
                    ranked_bars(p, &ranked(&items, kind_name, number)),
                    hint(t!("analytics-net-denials-hint"), p).into_element(),
                ],
            )]
        }));
        body.extend(page_loaded(&coverage_rows, p, |r| {
            if r.rows.is_empty() {
                return Vec::new();
            }
            let at = |metric: &str| metric_index(r, metric);
            let header = vec![
                t!("analytics-net-col-rule").to_owned(),
                t!("analytics-net-col-senders").to_owned(),
                t!("analytics-net-col-receivers").to_owned(),
            ];
            let mut unused = Vec::new();
            let table: Vec<Vec<String>> = r
                .rows
                .iter()
                .map(|row| {
                    let key = row.keys.first().cloned().unwrap_or_default();
                    if !used.contains(&key) {
                        unused.push(result_label(r, &key));
                    }
                    let value = |metric: &str| {
                        at(metric)
                            .and_then(|i| row.values.get(i))
                            .copied()
                            .unwrap_or(0)
                    };
                    vec![
                        result_label(r, &key),
                        number(value("senders")),
                        number(value("receivers")),
                    ]
                })
                .collect();
            let mut out = vec![chart_card(
                p,
                t!("analytics-net-coverage"),
                vec![data_table(p, &header, &table)],
            )];
            if !unused.is_empty() {
                out.push(
                    Banner::new(
                        Tone::Info,
                        t!("analytics-net-unused-title"),
                        unused.join(", "),
                    )
                    .into_element(),
                );
            }
            out
        }));
        page(
            StackHeader::new(t!("analytics-net-rules"), store.back_action()),
            body,
            None,
        )
    }
}

/// The schedule windows card of Q04: when each scheduled rule was open.
pub(super) fn schedule_card(
    p: Palette,
    r: &AnalyticsResult,
    from: i64,
    to: i64,
) -> Option<Element> {
    #[expect(
        clippy::cast_precision_loss,
        reason = "a band's position needs no more than a pixel"
    )]
    let at = |secs: i64| ((secs - from) as f32) / ((to - from).max(1) as f32);
    let mut rows: Vec<(String, Vec<Band>)> = Vec::new();
    for row in &r.rows {
        let Some(rule) = row.keys.get(1) else {
            continue;
        };
        let name = result_label(r, rule);
        let opened = row.values.first().copied().unwrap_or(from).max(from);
        let closed = match row.values.get(1).copied().unwrap_or(0) {
            0 => to,
            end => end.min(to),
        };
        let band = Band {
            start: at(opened),
            end: at(closed),
            color: series_color(1),
        };
        match rows.iter_mut().find(|(n, _)| *n == name) {
            Some((_, bands)) => bands.push(band),
            None => rows.push((name, vec![band])),
        }
    }
    if rows.is_empty() {
        return None;
    }
    Some(chart_card(
        p,
        t!("analytics-net-schedules"),
        vec![
            timeline(p, &rows),
            hint(
                t!(
                    "analytics-net-schedules-hint",
                    from = day_text(from),
                    to = day_text(to)
                ),
                p,
            )
            .into_element(),
        ],
    ))
}

/// The owners' levels of connectivity, traffic and policy (part of Q13).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsCollectScreen;

impl Component for AnalyticsCollectScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let domains = use_load(|b| b.analytics_domains());
        let more = use_load(|b| b.analytics_more_domains());
        let chosen = use_state(|| None::<AnalyticsDomainsSpec>);
        let chosen_more = use_state(|| None::<AnalyticsMoreDomainsSpec>);
        let busy = use_state(|| false);
        let error = use_state(|| None::<String>);
        let is_owner = owner(store);
        let current = domains.state.read().ready().copied();
        let current_more = more.state.read().ready().map(|view| view.spec);
        let body = super::loaded(
            &domains.state.read(),
            p,
            move || domains.reload(),
            |view| {
                let mut chosen = chosen;
                if chosen.read().is_none() {
                    chosen.set(Some(view.spec));
                }
                let spec = chosen.read().unwrap_or(view.spec);
                let toggle = |label: &str, on: bool, flip: fn(&mut AnalyticsDomainsSpec)| {
                    NavRow::new(IconName::Activity, label)
                        .trailing(Trailing::Toggle {
                            on,
                            locked: !is_owner,
                        })
                        .enabled(is_owner)
                        .on_press(move || {
                            let mut next = spec;
                            flip(&mut next);
                            chosen.set(Some(next));
                        })
                        .into_element()
                };
                let traffic_levels = [
                    TrafficLevel::Off,
                    TrafficLevel::Counts,
                    TrafficLevel::CountsAndGroupPairs,
                ];
                let mut out = vec![
                    section(t!("analytics-net-connectivity"), p).into_element(),
                    rows(
                        p,
                        vec![toggle(
                            t!("analytics-net-collect-connectivity"),
                            spec.connectivity,
                            |s| s.connectivity = !s.connectivity,
                        )],
                    )
                    .into_element(),
                    hint(t!("analytics-net-connectivity-hint"), p).into_element(),
                    section(t!("analytics-net-traffic"), p).into_element(),
                    if is_owner {
                        Segmented::new(
                            &[
                                t!("analytics-level-off-short"),
                                t!("analytics-level-counts-short"),
                                t!("analytics-net-level-pairs-short"),
                            ],
                            traffic_levels
                                .iter()
                                .position(|level| *level == spec.traffic)
                                .unwrap_or(0),
                        )
                        .on_select(move |at| {
                            if let Some(level) = traffic_levels.get(at) {
                                let mut next = spec;
                                next.traffic = *level;
                                chosen.set(Some(next));
                            }
                        })
                        .into_element()
                    } else {
                        line(traffic_text(spec.traffic), 14., 500, p.ink).into_element()
                    },
                    hint(t!("analytics-net-traffic-hint"), p).into_element(),
                    section(t!("analytics-net-rules"), p).into_element(),
                    rows(
                        p,
                        vec![toggle(
                            t!("analytics-net-collect-policy"),
                            spec.policy,
                            |s| s.policy = !s.policy,
                        )],
                    )
                    .into_element(),
                    hint(t!("analytics-net-policy-hint"), p).into_element(),
                ];
                if let Some(held) = current_more {
                    let mut chosen_more = chosen_more;
                    if chosen_more.read().is_none() {
                        chosen_more.set(Some(held));
                    }
                    let spec_more = chosen_more.read().unwrap_or(held);
                    let more_toggle =
                        |label: &str, on: bool, flip: fn(&mut AnalyticsMoreDomainsSpec)| {
                            NavRow::new(IconName::Activity, label)
                                .trailing(Trailing::Toggle {
                                    on,
                                    locked: !is_owner,
                                })
                                .enabled(is_owner)
                                .on_press(move || {
                                    let mut next = spec_more;
                                    flip(&mut next);
                                    chosen_more.set(Some(next));
                                })
                                .into_element()
                        };
                    out.extend([
                        section(t!("analytics-fleet-exits"), p).into_element(),
                        rows(
                            p,
                            vec![more_toggle(
                                t!("analytics-fleet-collect-exit"),
                                spec_more.exit,
                                |s| s.exit = !s.exit,
                            )],
                        )
                        .into_element(),
                        hint(t!("analytics-fleet-exit-hint"), p).into_element(),
                        section(t!("analytics-fleet-inventory"), p).into_element(),
                        rows(
                            p,
                            vec![more_toggle(
                                t!("analytics-fleet-collect-inventory"),
                                spec_more.inventory,
                                |s| s.inventory = !s.inventory,
                            )],
                        )
                        .into_element(),
                        hint(t!("analytics-fleet-inventory-hint"), p).into_element(),
                    ]);
                }
                if spec.traffic.group_pairs() {
                    out.push(
                        Banner::new(
                            Tone::Warning,
                            t!("analytics-monitoring-title"),
                            t!("analytics-net-pairs-warning"),
                        )
                        .into_element(),
                    );
                }
                if let Some(message) = error.read().clone() {
                    out.push(
                        Banner::new(Tone::Danger, t!("analytics-net-not-saved"), &message)
                            .into_element(),
                    );
                }
                if !is_owner {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            t!("admin-read-only"),
                            t!("analytics-only-owners"),
                        )
                        .into_element(),
                    );
                }
                out
            },
        );
        let bar = current.filter(|_| is_owner).map(|view| {
            let backend = backend.clone();
            action_bar(
                None,
                vec![
                    Btn::new(t!("analytics-save"))
                        .fill()
                        .loading(*busy.read())
                        .on_press(move || {
                            let mut error = error;
                            let spec = chosen.read().unwrap_or(view.spec);
                            let spec_more = chosen_more.read().or(current_more);
                            error.set(None);
                            let more_changed = spec_more.is_some() && spec_more != current_more;
                            let domains_changed = spec != view.spec || !more_changed;
                            let first =
                                domains_changed.then(|| backend.set_analytics_domains(spec));
                            let second = spec_more
                                .filter(|_| more_changed)
                                .map(|spec| backend.set_analytics_more_domains(spec));
                            let both: crate::backend::Pending<Submitted> = Box::pin(async move {
                                let done = match first {
                                    Some(first) => Some(first.await?),
                                    None => None,
                                };
                                let done = match second {
                                    Some(second) => Some(second.await?),
                                    None => done,
                                };
                                done.ok_or(crate::backend::BackendError::Unavailable)
                            });
                            run(busy, both, move |r| match r {
                                Ok(Submitted::Applied { .. } | Submitted::Updated { .. }) => {
                                    domains.reload();
                                    more.reload();
                                    store.snack(Snack::success("analytics", t!("analytics-saved")));
                                }
                                Ok(Submitted::Requested { approver, .. }) => {
                                    store.snack(Snack::success(
                                        "analytics",
                                        t!("analytics-requested", approver = approver),
                                    ));
                                }
                                Err(e) => error.set(Some(e.to_string())),
                            });
                        })
                        .into_element(),
                ],
                p,
            )
            .into_element()
        });
        page(
            StackHeader::new(t!("analytics-net-collect"), store.back_action()),
            body,
            bar,
        )
    }
}

/// A traffic level in words.
pub(super) fn traffic_text(level: TrafficLevel) -> &'static str {
    match level {
        TrafficLevel::Off => t!("analytics-level-off-short"),
        TrafficLevel::Counts => t!("analytics-level-counts-short"),
        TrafficLevel::CountsAndGroupPairs => t!("analytics-net-level-pairs-short"),
    }
}

/// What an alert watches, in words.
fn alert_line(alert: &AlertView) -> String {
    let comparison = match alert.spec.comparison {
        Comparison::Above => t!("analytics-net-above"),
        Comparison::Below => t!("analytics-net-below"),
    };
    t!(
        "analytics-net-alert-line",
        metric = metric_text(&alert.spec.metric),
        comparison = comparison,
        threshold = number(alert.spec.threshold),
        hours = alert.spec.window_hours
    )
}

/// A metric in words; ratios read as shares.
fn metric_text(metric: &str) -> String {
    match metric {
        "peer_minutes_relayed/peer_minutes_direct" => t!("analytics-net-relay-share").to_owned(),
        "blocked" => t!("analytics-col-blocked").to_owned(),
        "active_devices" => t!("analytics-net-active-devices").to_owned(),
        "reconnects" => t!("analytics-net-reconnect").to_owned(),
        "packets" => t!("analytics-net-packets").to_owned(),
        other => other.replace('_', " "),
    }
}

/// Q15 Alertas.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsAlertsScreen;

impl Component for AnalyticsAlertsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let alerts = use_load(|b| b.analytics_alerts());
        let is_owner = owner(store);
        let body = super::loaded(
            &alerts.state.read(),
            p,
            move || alerts.reload(),
            |list| {
                if list.is_empty() {
                    return vec![
                        EmptyState::new(
                            IconName::Bell,
                            t!("analytics-net-no-alerts-title"),
                            t!("analytics-net-no-alerts-body"),
                        )
                        .into_element(),
                    ];
                }
                let mut out = Vec::new();
                for alert in list {
                    let id = alert.id;
                    let state = if !alert.spec.enabled {
                        t!("analytics-net-alert-off").to_owned()
                    } else if let Some(at) = alert.fired_at {
                        t!("analytics-net-alert-fired", when = day_text(at))
                    } else {
                        t!("analytics-net-alert-quiet").to_owned()
                    };
                    let row = NavRow::new(IconName::Bell, alert.spec.name.clone()).value(state);
                    let row = if is_owner {
                        row.on_press(move || store.go(Route::AnalyticsAlert { id: Some(id) }))
                            .into_element()
                    } else {
                        row.trailing(Trailing::Nothing).into_element()
                    };
                    out.push(rows(p, vec![row]).into_element());
                    out.push(hint(alert_line(alert), p).into_element());
                }
                out.push(hint(t!("analytics-net-alerts-hint"), p).into_element());
                out
            },
        );
        let bar = is_owner.then(|| {
            action_bar(
                None,
                vec![
                    Btn::new(t!("analytics-net-new-alert"))
                        .fill()
                        .icon(IconName::Plus)
                        .on_press(move || store.go(Route::AnalyticsAlert { id: None }))
                        .into_element(),
                ],
                p,
            )
            .into_element()
        });
        page(
            StackHeader::new(t!("analytics-net-alerts"), store.back_action()),
            body,
            bar,
        )
    }
}

/// What an alert form offers: dataset, metric and its words.
const WATCHED: [(Dataset, &str); 5] = [
    (
        Dataset::ConnectivityPaths,
        "peer_minutes_relayed/peer_minutes_direct",
    ),
    (Dataset::DnsQueries, "blocked"),
    (Dataset::ConnectivityActivity, "active_devices"),
    (Dataset::ConnectivitySessions, "reconnects"),
    (Dataset::RuleDenials, "packets"),
];

/// Windows and cooldowns offered, hours.
const HOURS: [u16; 3] = [1, 24, 168];

/// Q15's form: a new alert or an owner's edit.
#[derive(Clone, PartialEq, Eq)]
pub struct AnalyticsAlertScreen {
    pub id: Option<AlertId>,
}

impl Component for AnalyticsAlertScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let id = self.id;
        let alerts = use_load(|b| b.analytics_alerts());
        let name = use_state(String::new);
        let threshold = use_state(String::new);
        let watched = use_state(|| 0usize);
        let above = use_state(|| true);
        let window = use_state(|| 1usize);
        let enabled = use_state(|| true);
        let filled = use_state(|| false);
        let busy = use_state(|| false);
        let error = use_state(|| None::<String>);
        if let (Some(id), Some(list), false) = (id, alerts.state.read().ready(), *filled.read()) {
            if let Some(alert) = list.iter().find(|alert| alert.id == id) {
                let (mut name, mut threshold, mut watched, mut above, mut window, mut enabled) =
                    (name, threshold, watched, above, window, enabled);
                name.set(alert.spec.name.clone());
                threshold.set(alert.spec.threshold.to_string());
                watched.set(
                    WATCHED
                        .iter()
                        .position(|(dataset, metric)| {
                            *dataset == alert.spec.dataset && *metric == alert.spec.metric
                        })
                        .unwrap_or(0),
                );
                above.set(alert.spec.comparison == Comparison::Above);
                window.set(
                    HOURS
                        .iter()
                        .position(|h| *h == alert.spec.window_hours)
                        .unwrap_or(1),
                );
                enabled.set(alert.spec.enabled);
            }
            let mut filled = filled;
            filled.set(true);
        }
        let mut body = vec![
            TextField::new(name)
                .label(t!("analytics-net-alert-name"))
                .placeholder(t!("analytics-net-alert-name-placeholder"))
                .into_element(),
            section(t!("analytics-net-alert-watch"), p).into_element(),
            {
                let current = *watched.read();
                let labels = [
                    t!("analytics-net-relay-share"),
                    t!("analytics-col-blocked"),
                    t!("analytics-net-active-devices"),
                    t!("analytics-net-reconnect"),
                    t!("analytics-net-denied-short"),
                ];
                let items = labels
                    .iter()
                    .enumerate()
                    .map(|(at, label)| {
                        let mut watched = watched;
                        rect()
                            .width(Size::fill())
                            .padding((0., 12.))
                            .child(
                                RadioOption::new(at == current, *label)
                                    .on_press(move || watched.set(at)),
                            )
                            .into_element()
                    })
                    .collect();
                RadioGroup::new(t!("analytics-net-alert-watch"))
                    .child(rows(p, items))
                    .into_element()
            },
            {
                let mut above = above;
                Segmented::new(
                    &[t!("analytics-net-above"), t!("analytics-net-below")],
                    usize::from(!*above.read()),
                )
                .on_select(move |at| above.set(at == 0))
                .into_element()
            },
            TextField::new(threshold)
                .label(t!("analytics-net-alert-threshold"))
                .placeholder(t!("analytics-net-alert-threshold-placeholder"))
                .helper(if watched.read().eq(&0) {
                    t!("analytics-net-alert-threshold-percent")
                } else {
                    t!("analytics-net-alert-threshold-count")
                })
                .error(error.read().clone())
                .into_element(),
            section(t!("analytics-net-alert-window"), p).into_element(),
            {
                let mut window = window;
                Segmented::new(
                    &[
                        t!("analytics-range-hour"),
                        t!("analytics-range-day"),
                        t!("analytics-range-week"),
                    ],
                    *window.read(),
                )
                .on_select(move |at| window.set(at))
                .into_element()
            },
            rows(
                p,
                vec![{
                    let mut enabled = enabled;
                    let on = *enabled.read();
                    NavRow::new(IconName::Bell, t!("analytics-net-alert-enabled"))
                        .trailing(Trailing::Toggle { on, locked: false })
                        .on_press(move || enabled.set(!on))
                        .into_element()
                }],
            )
            .into_element(),
            hint(t!("analytics-net-alert-webhook-hint"), p).into_element(),
        ];
        if !owner(store) {
            body.push(
                Banner::new(
                    Tone::Info,
                    t!("admin-read-only"),
                    t!("analytics-only-owners"),
                )
                .into_element(),
            );
        }
        let save = {
            let backend = backend.clone();
            Btn::new(t!("analytics-save"))
                .fill()
                .loading(*busy.read())
                .on_press(move || {
                    let mut error = error;
                    let Ok(value) = threshold.read().trim().parse::<i64>() else {
                        error.set(Some(t!("admin-type-whole-numbers").into()));
                        return;
                    };
                    let (dataset, metric) =
                        WATCHED.get(*watched.read()).copied().unwrap_or(WATCHED[0]);
                    let hours = HOURS.get(*window.read()).copied().unwrap_or(24);
                    let spec = AlertSpec {
                        name: name.read().trim().to_owned(),
                        dataset,
                        metric: metric.to_owned(),
                        group: None,
                        comparison: if *above.read() {
                            Comparison::Above
                        } else {
                            Comparison::Below
                        },
                        threshold: value,
                        window_hours: hours,
                        cooldown_hours: hours,
                        enabled: *enabled.read(),
                    };
                    if spec.validate().is_err() {
                        error.set(Some(t!("analytics-alert-invalid").into()));
                        return;
                    }
                    error.set(None);
                    run(
                        busy,
                        backend.save_analytics_alert(id, spec),
                        move |r| match r {
                            Ok(_) => {
                                store.snack(Snack::success(
                                    "analytics",
                                    t!("analytics-net-alert-saved"),
                                ));
                                store.back();
                            }
                            Err(e) => error.set(Some(e.to_string())),
                        },
                    );
                })
                .into_element()
        };
        let mut buttons = vec![save];
        if let Some(id) = id {
            buttons.insert(
                0,
                Btn::new(t!("analytics-net-alert-delete"))
                    .danger()
                    .on_press(move || {
                        let mut error = error;
                        run(busy, backend.delete_analytics_alert(id), move |r| match r {
                            Ok(()) => {
                                store.snack(Snack::success(
                                    "analytics",
                                    t!("analytics-net-alert-deleted"),
                                ));
                                store.back();
                            }
                            Err(e) => error.set(Some(e.to_string())),
                        });
                    })
                    .into_element(),
            );
        }
        page(
            StackHeader::new(
                if id.is_some() {
                    t!("analytics-net-edit-alert")
                } else {
                    t!("analytics-net-new-alert")
                },
                store.back_action(),
            ),
            body,
            owner(store).then(|| action_bar(None, buttons, p).into_element()),
        )
    }
}
