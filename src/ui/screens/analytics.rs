//! Admin, Analítica (docs/analytics.md §8), and what members see of it.
//!
//! Q01 Resumen, Q02 DNS, Q03 Dominios bloqueados, Q04 Filtros y listas,
//! Q13 Ajustes and Q14 Exportar (Q08 to Q12 in `fleet`); Q21 (the DNS tab's card), Q22 Lo que se
//! envía, Q23 (the notice, from the backend) and Q24 Privacidad de la red.
//!
//! Every chart reads the coordinator's aggregates: cells with fewer than
//! the organization's `k` people come folded into "Otros", and the
//! coverage line says how many devices reported so gaps never read as
//! quiet. Reading here is an audited read on the coordinator.

mod fleet;
mod net;
mod sent;

use acequia_i18n::t;
use freya::prelude::*;

pub use self::fleet::{
    AnalyticsAdministrationScreen, AnalyticsEnrollmentScreen, AnalyticsExitsScreen,
    AnalyticsIntegrationsScreen, AnalyticsPostureScreen,
};
pub use self::net::{
    AnalyticsAlertScreen, AnalyticsAlertsScreen, AnalyticsCollectScreen,
    AnalyticsConnectivityScreen, AnalyticsRulesScreen, AnalyticsTrafficScreen,
};
use self::sent::hour_table;
use super::{loaded, page};
use crate::backend::{
    AnalyticsPreview, AnalyticsRange, AnalyticsResult, AnalyticsSettingsSpec, Collected,
    CollectedDomain, Dataset, Dimension, DnsLevel, Feature, Submitted, collected, date_hour,
    day_text, level_text, metric_index, parse_time, policy_level, result_label,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Band, Banner, Btn, EmptyState, NavRow, OTHER, Ranked, Segmented, Snack, StackHeader, TextField,
    Tone, Trailing, action_bar, card, data_table, heatmap, hint, legend, line, rows, section,
    series_color, stacked_columns, stat_tile, text, timeline,
};
use crate::ui::nav::Route;
use crate::ui::shell::Exported;
use crate::ui::shell::use_platform;
use crate::ui::store::Loader;
use crate::ui::store::{Store, run, use_backend, use_load, use_store};
use crate::ui::theme::{Palette, use_look};
use acequia_core::control::admin::{K_FEW, K_RANGE};

/// Series a chart shows apart; the rest fold into "Otros".
const SHOWN: usize = 4;
/// Names Q03 lists at most.
const TOP_DOMAINS: usize = 25;

/// Whether the viewer is a people admin: they read Altas e identidad
/// (enrollment, identity and inventory) and nothing else of Analítica.
fn people_reader(store: Store) -> bool {
    store
        .status
        .read()
        .as_ref()
        .and_then(|s| s.admin)
        .is_some_and(|roles| roles.people)
}

/// Whether the viewer reads analytics: owners, network admins, auditors.
#[must_use]
pub fn reads(store: Store) -> bool {
    store
        .status
        .read()
        .as_ref()
        .and_then(|s| s.admin)
        .is_some_and(|roles| roles.owner || roles.network || roles.auditor)
}

fn owner(store: Store) -> bool {
    store
        .status
        .read()
        .as_ref()
        .and_then(|s| s.admin)
        .is_some_and(|roles| roles.owner)
}

/// Thousands separated by a space.
fn number(n: i64) -> String {
    super::dns::thousands(u32::try_from(n.max(0)).unwrap_or(u32::MAX))
}

/// "1 146 de 1 200 dispositivos informaron; faltan 2 horas".
fn coverage(result: &AnalyticsResult, p: Palette) -> Element {
    let c = result.coverage;
    hint(
        t!(
            "analytics-coverage",
            reporting = number(i64::from(c.devices_reporting)),
            expected = number(i64::from(c.devices_expected)),
            dropped = c.hours_dropped
        ),
        p,
    )
    .into_element()
}

/// The range filter (24 h, 7 d, 30 d, 90 d).
fn range_filter(mut range: State<AnalyticsRange>) -> Element {
    let selected = AnalyticsRange::ALL
        .iter()
        .position(|r| *r == *range.read())
        .unwrap_or(1);
    Segmented::new(
        &[
            t!("analytics-range-day"),
            t!("analytics-range-week"),
            t!("analytics-range-month"),
            t!("analytics-range-quarter"),
        ],
        selected,
    )
    .on_select(move |at| {
        if let Some(choice) = AnalyticsRange::ALL.get(at) {
            range.set(*choice);
        }
    })
    .into_element()
}

/// What a loader holds, through `ready` once loaded.
fn page_loaded<T: Clone + PartialEq + 'static>(
    load: &Loader<T>,
    p: Palette,
    ready: impl FnOnce(&T) -> Vec<Element>,
) -> Vec<Element> {
    let load = *load;
    loaded(&load.state.read(), p, move || load.reload(), ready)
}

/// A titled chart card.
fn chart_card(p: Palette, title: &str, body: Vec<Element>) -> Element {
    card(p)
        .padding((12., 14.))
        .spacing(10.)
        .child(line(title.to_owned(), 14., 600, p.ink))
        .children(body)
        .into_element()
}

/// Values of `metric` per time bucket, in time order, for every key of
/// dimension column `key` (None: one series).
fn per_key(result: &AnalyticsResult, metric: &str, key: Option<usize>) -> Vec<(String, Vec<i64>)> {
    let Some(at) = metric_index(result, metric) else {
        return Vec::new();
    };
    let mut times: Vec<i64> = result
        .rows
        .iter()
        .filter_map(|row| row.keys.first().and_then(|k| parse_time(k)))
        .collect();
    times.sort_unstable();
    times.dedup();
    let mut keys: Vec<(String, i64)> = Vec::new();
    for row in &result.rows {
        let name = key
            .and_then(|k| row.keys.get(k).cloned())
            .unwrap_or_default();
        let value = row.values.get(at).copied().unwrap_or(0);
        match keys.iter_mut().find(|(n, _)| *n == name) {
            Some((_, total)) => *total += value,
            None => keys.push((name, value)),
        }
    }
    keys.sort_by_key(|key| std::cmp::Reverse(key.1));
    keys.into_iter()
        .map(|(name, _)| {
            let values = times
                .iter()
                .map(|time| {
                    result
                        .rows
                        .iter()
                        .filter(|row| {
                            row.keys.first().and_then(|k| parse_time(k)) == Some(*time)
                                && key.and_then(|k| row.keys.get(k)).is_none_or(|k| *k == name)
                        })
                        .map(|row| row.values.get(at).copied().unwrap_or(0))
                        .sum()
                })
                .collect();
            (name, values)
        })
        .collect()
}

/// The first `SHOWN` series and the rest summed as "Otros".
fn fold(series: &[(String, Vec<i64>)]) -> Vec<(String, Vec<i64>)> {
    let mut shown: Vec<(String, Vec<i64>)> = series.iter().take(SHOWN).cloned().collect();
    let rest: Vec<&(String, Vec<i64>)> = series.iter().skip(SHOWN).collect();
    if let Some(first) = rest.first() {
        let mut other = vec![0; first.1.len()];
        for (_, values) in &rest {
            for (total, value) in other.iter_mut().zip(values) {
                *total += value;
            }
        }
        shown.push((OTHER_KEY.to_owned(), other));
    }
    shown
}

/// The key results use for folded cells.
pub const OTHER_KEY: &str = "other";

/// A key's name: the result's label, "Otros", or the key.
fn name_of(result: &AnalyticsResult, key: &str) -> String {
    if key == OTHER_KEY {
        t!("analytics-other").to_owned()
    } else if key.is_empty() {
        t!("analytics-organization").to_owned()
    } else {
        result_label(result, key)
    }
}

/// The first and last bucket of a result in words.
fn span(result: &AnalyticsResult) -> (String, String) {
    let times: Vec<i64> = result
        .rows
        .iter()
        .filter_map(|row| row.keys.first().and_then(|k| parse_time(k)))
        .collect();
    let first = times.iter().copied().min().unwrap_or(0);
    let last = times.iter().copied().max().unwrap_or(0);
    (day_text(first), day_text(last))
}

/// Q01 Resumen.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsScreen;

impl Component for AnalyticsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let now = backend.analytics_now();
        let settings = use_load(|b| b.analytics_settings());
        let domains = use_load(|b| b.analytics_domains());
        let month = use_load(move |b| {
            b.analytics_query(AnalyticsRange::Month.query(
                Dataset::DnsQueries,
                vec![Dimension::Time],
                now,
            ))
        });
        let active = use_load(move |b| {
            b.analytics_query(AnalyticsRange::Day.query(
                Dataset::ConnectivityActivity,
                Vec::new(),
                now,
            ))
        });
        let paths = use_load(move |b| {
            b.analytics_query(AnalyticsRange::Month.query(
                Dataset::ConnectivityPaths,
                vec![Dimension::Time],
                now,
            ))
        });
        let is_owner = owner(store);
        if !reads(store) {
            // People admins: Altas e identidad only.
            return page(
                StackHeader::new(t!("analytics-title"), store.back_action()),
                vec![fleet::fleet_rows(store, p)],
                None,
            );
        }
        let body = loaded(
            &settings.state.read(),
            p,
            move || settings.reload(),
            |view| {
                let others = domains
                    .state
                    .read()
                    .ready()
                    .is_some_and(|domains| domains.spec.collects());
                if !view.spec.dns.counts() && !others {
                    return vec![off_state(store, is_owner), fleet::fleet_rows(store, p)];
                }
                let mut out = Vec::new();
                let mut tiles = Vec::new();
                if let Some(result) = active.state.read().ready()
                    && let Some(at) = metric_index(result, "active_devices")
                    && let Some(row) = result.rows.first()
                {
                    tiles.push(stat_tile(
                        p,
                        number(row.values.get(at).copied().unwrap_or(0)),
                        t!("analytics-net-active-today"),
                        &[],
                    ));
                }
                if let Some(result) = paths.state.read().ready()
                    && !result.rows.is_empty()
                {
                    let relayed: Vec<i64> = crate::backend::series(result, "peer_minutes_relayed")
                        .into_iter()
                        .map(|(_, v)| v)
                        .collect();
                    let direct: i64 = crate::backend::series(result, "peer_minutes_direct")
                        .into_iter()
                        .map(|(_, v)| v)
                        .sum();
                    let total_relayed: i64 = relayed.iter().sum();
                    let whole = direct + total_relayed;
                    let share = if whole == 0 {
                        0
                    } else {
                        total_relayed * 100 / whole
                    };
                    tiles.push(stat_tile(
                        p,
                        format!("{share} %"),
                        t!("analytics-net-relay-share"),
                        &relayed,
                    ));
                }
                if !tiles.is_empty() {
                    out.push(
                        rect()
                            .horizontal()
                            .content(Content::flex())
                            .width(Size::fill())
                            .spacing(8.)
                            .children(tiles)
                            .into_element(),
                    );
                }
                match month.state.read().ready() {
                    Some(result) if result.rows.is_empty() => out.push(nothing(
                        result,
                        view.spec.dns.counts().then_some(view.dns_from),
                        now,
                        IconName::Activity,
                    )),
                    Some(result) => {
                        let blocked = crate::backend::series(result, "blocked");
                        let queries = crate::backend::series(result, "queries");
                        let last_blocked = blocked.last().map_or(0, |(_, v)| *v);
                        let last_queries = queries.last().map_or(0, |(_, v)| *v);
                        let pct = if last_queries == 0 {
                            0
                        } else {
                            last_blocked * 100 / last_queries
                        };
                        out.push(coverage(result, p));
                        out.push(
                            rect()
                                .horizontal()
                                .content(Content::flex())
                                .width(Size::fill())
                                .spacing(8.)
                                .child(stat_tile(
                                    p,
                                    number(last_blocked),
                                    t!("analytics-blocked-today"),
                                    &blocked.iter().map(|(_, v)| *v).collect::<Vec<_>>(),
                                ))
                                .child(stat_tile(
                                    p,
                                    format!("{pct} %"),
                                    t!("analytics-share-blocked"),
                                    &[],
                                ))
                                .into_element(),
                        );
                    }
                    None => {}
                }
                let go = move |route: Route| move || store.go(route.clone());
                let mut links = vec![
                    NavRow::new(IconName::Filter, t!("analytics-dns"))
                        .value(level_text(view.spec.dns))
                        .on_press(go(Route::AnalyticsDns))
                        .into_element(),
                ];
                if let Some(domains) = domains.state.read().ready() {
                    let spec = domains.spec;
                    let on = |on: bool| {
                        if on {
                            t!("analytics-net-on")
                        } else {
                            t!("analytics-level-off-short")
                        }
                    };
                    links.push(
                        NavRow::new(IconName::Network, t!("analytics-net-connectivity"))
                            .value(on(spec.connectivity))
                            .on_press(go(Route::AnalyticsConnectivity))
                            .into_element(),
                    );
                    links.push(
                        NavRow::new(IconName::Route, t!("analytics-net-traffic"))
                            .value(net::traffic_text(spec.traffic))
                            .on_press(go(Route::AnalyticsTraffic))
                            .into_element(),
                    );
                    links.push(
                        NavRow::new(IconName::Rules, t!("analytics-net-rules"))
                            .value(on(spec.policy))
                            .on_press(go(Route::AnalyticsRules))
                            .into_element(),
                    );
                    links.push(
                        NavRow::new(IconName::Bell, t!("analytics-net-alerts"))
                            .on_press(go(Route::AnalyticsAlerts))
                            .into_element(),
                    );
                }
                if view.spec.dns.domains() {
                    links.push(
                        NavRow::new(IconName::Globe, t!("analytics-blocked-domains"))
                            .on_press(go(Route::AnalyticsDomains))
                            .into_element(),
                    );
                }
                links.push(
                    NavRow::new(IconName::Clock, t!("analytics-filters"))
                        .on_press(go(Route::AnalyticsFilters))
                        .into_element(),
                );
                links.push(
                    NavRow::new(IconName::Download, t!("analytics-export"))
                        .on_press(go(Route::AnalyticsExport))
                        .into_element(),
                );
                out.push(rows(p, links).into_element());
                out.push(fleet::fleet_rows(store, p));
                out.push(
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Sliders, t!("analytics-net-collect"))
                                .on_press(go(Route::AnalyticsCollect))
                                .into_element(),
                            NavRow::new(IconName::Sliders, t!("analytics-settings"))
                                .value(if is_owner {
                                    String::new()
                                } else {
                                    t!("admin-read-only").to_owned()
                                })
                                .on_press(go(Route::AnalyticsSettings))
                                .into_element(),
                        ],
                    )
                    .into_element(),
                );
                out.push(
                    hint(t!("analytics-reads-audited", reads = view.reads_30d), p).into_element(),
                );
                out
            },
        );
        page(
            StackHeader::new(t!("analytics-title"), store.back_action()),
            body,
            None,
        )
    }
}

/// Why `result` has nothing to show: collection starts later (`from`, Unix
/// seconds), too few people are behind it, or nobody reported.
fn nothing(result: &AnalyticsResult, from: Option<i64>, now: i64, icon: IconName) -> Element {
    let state = if let Some(from) = from.filter(|from| *from > now) {
        EmptyState::new(
            icon,
            t!(
                "moment-starts",
                moment = crate::backend::clock::Clock::device().moment(from)
            ),
            t!("analytics-starts-body"),
        )
    } else if result.suppressed > 0 {
        EmptyState::new(
            icon,
            t!("analytics-few-title"),
            t!("analytics-few-body", k = result.k),
        )
    } else {
        EmptyState::new(
            icon,
            t!("analytics-no-data-title"),
            t!("analytics-no-data-body"),
        )
    };
    state.into_element()
}

/// "La analítica está desactivada", with "Activar" for owners.
fn off_state(store: Store, is_owner: bool) -> Element {
    let state = EmptyState::new(
        IconName::Activity,
        t!("analytics-off-title"),
        if is_owner {
            t!("analytics-off-body-owner")
        } else {
            t!("analytics-off-body-other")
        },
    );
    if is_owner {
        state
            .button(t!("analytics-turn-on"), IconName::Sliders, move || {
                store.go(Route::AnalyticsSettings);
            })
            .into_element()
    } else {
        state.into_element()
    }
}

/// Q02 DNS: the range filter and the charts of the range.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsDnsScreen;

impl Component for AnalyticsDnsScreen {
    fn render(&self) -> impl IntoElement {
        let store = use_store();
        let range = use_state(AnalyticsRange::default);
        let current = *range.read();
        page(
            StackHeader::new(t!("analytics-dns"), store.back_action()),
            vec![
                range_filter(range),
                crate::ui::kit::keyed(format!("{current:?}"), DnsCharts { range: current }),
            ],
            None,
        )
    }
}

/// The charts of Q02 for one range (remounted when it changes).
#[derive(Clone, Copy, PartialEq, Eq)]
struct DnsCharts {
    range: AnalyticsRange,
}

impl Component for DnsCharts {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let backend = use_backend();
        let now = backend.analytics_now();
        let range = self.range;
        let settings = use_load(|b| b.analytics_settings());
        let totals = use_load(move |b| {
            b.analytics_query(range.query(Dataset::DnsQueries, vec![Dimension::Time], now))
        });
        let lists = use_load(move |b| {
            b.analytics_query(range.query(
                Dataset::DnsBlocksByList,
                vec![Dimension::Time, Dimension::List],
                now,
            ))
        });
        let groups = use_load(move |b| {
            b.analytics_query(range.query(Dataset::DnsBlocksByList, vec![Dimension::Group], now))
        });
        let overrides = use_load(move |b| {
            b.analytics_query(range.query(Dataset::DnsAllowOverrides, vec![Dimension::Entry], now))
        });
        let mut as_table = use_state(|| false);
        let mut out: Vec<Element> = loaded(
            &totals.state.read(),
            p,
            move || totals.reload(),
            |t| {
                let from = settings
                    .state
                    .read()
                    .ready()
                    .filter(|view| view.spec.dns.counts())
                    .map(|view| view.dns_from);
                if t.rows.is_empty() && (t.suppressed > 0 || from.is_some_and(|from| from > now)) {
                    return vec![nothing(t, from, now, IconName::Activity)];
                }
                if t.rows.is_empty() {
                    return vec![
                        EmptyState::new(
                            IconName::Activity,
                            t!("analytics-no-devices-title"),
                            t!("analytics-no-devices-body"),
                        )
                        .into_element(),
                    ];
                }
                let blocked: Vec<i64> = crate::backend::series(t, "blocked")
                    .into_iter()
                    .map(|(_, v)| v)
                    .collect();
                let queries: Vec<i64> = crate::backend::series(t, "queries")
                    .into_iter()
                    .map(|(_, v)| v)
                    .collect();
                let allowed: Vec<i64> = queries
                    .iter()
                    .zip(&blocked)
                    .map(|(q, b)| (q - b).max(0))
                    .collect();
                let (first, last) = span(t);
                let chart = if *as_table.read() {
                    let header = vec![
                        t!("analytics-col-time").to_owned(),
                        t!("analytics-col-queries").to_owned(),
                        t!("analytics-col-blocked").to_owned(),
                    ];
                    let body: Vec<Vec<String>> = crate::backend::series(t, "queries")
                        .into_iter()
                        .zip(&blocked)
                        .map(|((time, q), b)| vec![date_hour(time), number(q), number(*b)])
                        .collect();
                    data_table(p, &header, &body)
                } else {
                    stacked_columns(
                        p,
                        &[blocked, allowed],
                        &first,
                        &last,
                        |max| t!("analytics-axis-max", max = number(max)),
                        120.,
                    )
                };
                vec![
                    coverage(t, p),
                    chart_card(
                        p,
                        t!("analytics-queries-and-blocked"),
                        vec![
                            chart,
                            legend(
                                p,
                                &[
                                    (t!("analytics-col-blocked").to_owned(), series_color(0)),
                                    (t!("analytics-allowed").to_owned(), series_color(1)),
                                ],
                            ),
                            Btn::new(if *as_table.read() {
                                t!("analytics-see-chart")
                            } else {
                                t!("analytics-see-table")
                            })
                            .secondary()
                            .small()
                            .on_press(move || {
                                let shown = *as_table.read();
                                as_table.set(!shown);
                            })
                            .into_element(),
                        ],
                    ),
                    heatmap_card(t, p),
                ]
            },
        );
        if let Some(l) = lists.state.read().ready()
            && l.rows.is_empty()
            && l.suppressed > 0
        {
            out.push(chart_card(
                p,
                t!("analytics-blocked-by-list"),
                vec![hint(t!("analytics-few-body", k = l.k), p).into_element()],
            ));
        }
        if let Some(l) = lists.state.read().ready() {
            let series = fold(&per_key(l, "blocked", Some(1)));
            if !series.is_empty() {
                let (first, last) = span(l);
                let names: Vec<(String, Color)> = series
                    .iter()
                    .enumerate()
                    .map(|(i, (key, _))| {
                        (
                            name_of(l, key),
                            if key == OTHER_KEY {
                                OTHER
                            } else {
                                series_color(i)
                            },
                        )
                    })
                    .collect();
                let values: Vec<Vec<i64>> = series.iter().map(|(_, v)| v.clone()).collect();
                out.push(chart_card(
                    p,
                    t!("analytics-blocked-by-list"),
                    vec![
                        stacked_columns(
                            p,
                            &values,
                            &first,
                            &last,
                            |max| t!("analytics-axis-max", max = number(max)),
                            120.,
                        ),
                        legend(p, &names),
                    ],
                ));
                let ranked: Vec<Ranked> = series
                    .iter()
                    .enumerate()
                    .map(|(i, (key, values))| {
                        let total: i64 = values.iter().sum();
                        Ranked {
                            label: name_of(l, key),
                            value: total,
                            text: number(total),
                            color: if key == OTHER_KEY {
                                OTHER
                            } else {
                                series_color(i)
                            },
                        }
                    })
                    .collect();
                out.push(chart_card(
                    p,
                    t!("analytics-lists-by-blocks"),
                    vec![crate::ui::kit::ranked_bars(p, &ranked)],
                ));
            }
        }
        if let Some(g) = groups.state.read().ready() {
            let mut ranked: Vec<Ranked> = g
                .rows
                .iter()
                .map(|row| {
                    let key = row.keys.first().cloned().unwrap_or_default();
                    let value = row.values.first().copied().unwrap_or(0);
                    Ranked {
                        label: name_of(g, &key),
                        value,
                        text: number(value),
                        color: if key == OTHER_KEY {
                            OTHER
                        } else {
                            series_color(0)
                        },
                    }
                })
                .collect();
            ranked.sort_by_key(|item| std::cmp::Reverse(item.value));
            let mut body = Vec::new();
            if ranked.is_empty() {
                body.push(hint(t!("analytics-groups-too-small", k = g.k), p).into_element());
            } else {
                body.push(crate::ui::kit::ranked_bars(p, &ranked));
            }
            if g.suppressed > 0 {
                body.push(
                    hint(t!("analytics-suppressed", cells = g.suppressed, k = g.k), p)
                        .into_element(),
                );
            }
            out.push(chart_card(p, t!("analytics-blocked-by-group"), body));
        }
        if let Some(o) = overrides.state.read().ready()
            && !o.rows.is_empty()
        {
            let header = vec![
                t!("analytics-col-allowed-domain").to_owned(),
                t!("analytics-col-hits").to_owned(),
            ];
            let body: Vec<Vec<String>> = o
                .rows
                .iter()
                .map(|row| {
                    vec![
                        row.keys.first().cloned().unwrap_or_default(),
                        number(row.values.first().copied().unwrap_or(0)),
                    ]
                })
                .collect();
            out.push(section(t!("analytics-overrides"), p).into_element());
            out.push(data_table(p, &header, &body));
        }
        rect().width(Size::fill()).spacing(12.).children(out)
    }
}

/// Blocks by weekday and hour, from an hourly result; nothing for days.
fn heatmap_card(result: &AnalyticsResult, p: Palette) -> Element {
    if result.granularity != crate::backend::Granularity::Hour {
        return rect().into_element();
    }
    let mut cells = [[0_i64; 24]; 7];
    for (time, value) in crate::backend::series(result, "blocked") {
        let day = usize::try_from((time.div_euclid(86_400) + 3).rem_euclid(7)).unwrap_or(0);
        let hour = usize::try_from(time.rem_euclid(86_400) / 3_600).unwrap_or(0);
        if let Some(row) = cells.get_mut(day)
            && let Some(cell) = row.get_mut(hour)
        {
            *cell += value;
        }
    }
    let days = [
        t!("analytics-mon"),
        t!("analytics-tue"),
        t!("analytics-wed"),
        t!("analytics-thu"),
        t!("analytics-fri"),
        t!("analytics-sat"),
        t!("analytics-sun"),
    ];
    let rows: Vec<(String, [i64; 24])> = days
        .iter()
        .zip(cells)
        .map(|(name, cells)| ((*name).to_owned(), cells))
        .collect();
    chart_card(
        p,
        t!("analytics-heatmap"),
        vec![
            heatmap(p, &rows),
            hint(t!("analytics-heatmap-hint"), p).into_element(),
        ],
    )
}

/// Q03 Dominios bloqueados (content).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsDomainsScreen;

impl Component for AnalyticsDomainsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let now = backend.analytics_now();
        let settings = use_load(|b| b.analytics_settings());
        let domains = use_load(move |b| {
            b.analytics_query(AnalyticsRange::Month.query(
                Dataset::DnsBlockedDomains,
                vec![Dimension::Domain],
                now,
            ))
        });
        let body = loaded(
            &domains.state.read(),
            p,
            move || domains.reload(),
            |d| {
                let mut out = vec![
                    Banner::new(
                        Tone::Info,
                        t!("analytics-domains-banner-title", k = d.k),
                        t!("analytics-domains-banner-body"),
                    )
                    .into_element(),
                ];
                let people = metric_index(d, "people").unwrap_or(1);
                let mut ranked: Vec<(String, i64, i64)> = d
                    .rows
                    .iter()
                    .map(|row| {
                        (
                            row.keys.first().cloned().unwrap_or_default(),
                            row.values.first().copied().unwrap_or(0),
                            row.values.get(people).copied().unwrap_or(0),
                        )
                    })
                    .collect();
                ranked.sort_by_key(|item| std::cmp::Reverse(item.1));
                ranked.truncate(TOP_DOMAINS);
                let from = settings
                    .state
                    .read()
                    .ready()
                    .filter(|view| view.spec.dns.domains())
                    .map(|view| view.dns_from);
                if ranked.is_empty() && from.is_some_and(|from| from > now) {
                    out.push(nothing(d, from, now, IconName::Globe));
                    return out;
                }
                if ranked.is_empty() {
                    out.push(
                        EmptyState::new(
                            IconName::Globe,
                            t!("analytics-no-domains-title"),
                            t!("analytics-no-domains-body", k = d.k),
                        )
                        .into_element(),
                    );
                    return out;
                }
                let bars: Vec<Ranked> = ranked
                    .iter()
                    .map(|(name, hits, _)| Ranked {
                        label: if name == OTHER_KEY {
                            t!("analytics-other").to_owned()
                        } else {
                            name.clone()
                        },
                        value: *hits,
                        text: number(*hits),
                        color: if name == OTHER_KEY {
                            OTHER
                        } else {
                            series_color(3)
                        },
                    })
                    .collect();
                out.push(chart_card(
                    p,
                    t!("analytics-top-domains"),
                    vec![crate::ui::kit::ranked_bars(p, &bars)],
                ));
                let header = vec![
                    t!("analytics-col-domain").to_owned(),
                    t!("analytics-col-blocked").to_owned(),
                    t!("analytics-col-people").to_owned(),
                ];
                let table: Vec<Vec<String>> = ranked
                    .iter()
                    .map(|(name, hits, people)| {
                        vec![
                            if name == OTHER_KEY {
                                t!("analytics-other").to_owned()
                            } else {
                                name.clone()
                            },
                            number(*hits),
                            number(*people),
                        ]
                    })
                    .collect();
                out.push(data_table(p, &header, &table));
                out
            },
        );
        page(
            StackHeader::new(t!("analytics-blocked-domains"), store.back_action()),
            body,
            None,
        )
    }
}

/// Q04 Filtros y listas: which list versions applied to each group.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsFiltersScreen;

impl Component for AnalyticsFiltersScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let now = backend.analytics_now();
        let query = AnalyticsRange::Month.query(
            Dataset::DnsFilterTimeline,
            vec![Dimension::Time, Dimension::Group, Dimension::List],
            now,
        );
        let (from, to) = (query.from, query.to);
        let pins = use_load(move |b| b.analytics_query(query.clone()));
        let windows = use_load(move |b| {
            b.analytics_query(AnalyticsRange::Month.query(
                Dataset::ScheduleWindows,
                vec![Dimension::Time, Dimension::Rule],
                now,
            ))
        });
        let body = loaded(
            &pins.state.read(),
            p,
            move || pins.reload(),
            |r| {
                #[expect(
                    clippy::cast_precision_loss,
                    reason = "a band's position needs no more than a pixel"
                )]
                let at = |secs: i64| ((secs - from) as f32) / ((to - from).max(1) as f32);
                let mut rows: Vec<(String, Vec<Band>)> = Vec::new();
                let mut lists: Vec<String> = Vec::new();
                for row in &r.rows {
                    let (Some(group), Some(list)) = (row.keys.get(1), row.keys.get(2)) else {
                        continue;
                    };
                    if !lists.contains(list) {
                        lists.push(list.clone());
                    }
                    let color = series_color(lists.iter().position(|l| l == list).unwrap_or(0));
                    let name = format!(
                        "{}, {}",
                        result_label(r, group),
                        list_host(&result_label(r, list))
                    );
                    let start = row.values.first().copied().unwrap_or(from);
                    let end = match row.values.get(1).copied().unwrap_or(0) {
                        0 => to,
                        end => end,
                    };
                    let band = Band {
                        start: at(start),
                        end: at(end) - 0.004,
                        color,
                    };
                    match rows.iter_mut().find(|(n, _)| *n == name) {
                        Some((_, bands)) => bands.push(band),
                        None => rows.push((name, vec![band])),
                    }
                }
                if rows.is_empty() {
                    return vec![
                        EmptyState::new(
                            IconName::Clock,
                            t!("analytics-no-pins-title"),
                            t!("analytics-no-pins-body"),
                        )
                        .into_element(),
                    ];
                }
                let names: Vec<(String, Color)> = lists
                    .iter()
                    .enumerate()
                    .map(|(i, l)| (result_label(r, l), series_color(i)))
                    .collect();
                vec![chart_card(
                    p,
                    t!("analytics-list-versions"),
                    vec![
                        timeline(p, &rows),
                        legend(p, &names),
                        hint(
                            t!(
                                "analytics-list-versions-hint",
                                from = day_text(from),
                                to = day_text(to)
                            ),
                            p,
                        )
                        .into_element(),
                    ],
                )]
            },
        );
        let mut body = body;
        if let Some(result) = windows.state.read().ready()
            && let Some(card) = net::schedule_card(p, result, from, to)
        {
            body.push(card);
        }
        page(
            StackHeader::new(t!("analytics-filters"), store.back_action()),
            body,
            None,
        )
    }
}

/// The host of a list label (`https://big.oisd.nl (domains)`).
fn list_host(label: &str) -> String {
    label
        .split_once("://")
        .map_or(label, |(_, rest)| rest)
        .split([' ', '/'])
        .next()
        .unwrap_or(label)
        .to_owned()
}

/// Q13 Ajustes de analítica: owners change them, others read them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsSettingsScreen;

impl Component for AnalyticsSettingsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let settings = use_load(|b| b.analytics_settings());
        let level = use_state(|| None::<DnsLevel>);
        let per_device = use_state(|| None::<bool>);
        let retention = use_state(String::new);
        let k = use_state(String::new);
        let purpose = use_state(String::new);
        let busy = use_state(|| false);
        let error = use_state(|| None::<String>);
        let is_owner = owner(store);
        let current = settings.state.read().ready().cloned();
        let body = loaded(
            &settings.state.read(),
            p,
            move || settings.reload(),
            |view| {
                let (mut level, mut per_device, mut retention, mut k, mut purpose) =
                    (level, per_device, retention, k, purpose);
                if level.read().is_none() {
                    level.set(Some(view.spec.dns));
                    per_device.set(Some(view.spec.per_device));
                    retention.set(view.spec.retention_days.to_string());
                    k.set(view.spec.k.to_string());
                    purpose.set(view.spec.purpose.clone());
                }
                let chosen = level.read().unwrap_or(view.spec.dns);
                let device = per_device.read().unwrap_or(view.spec.per_device);
                let levels = [DnsLevel::Off, DnsLevel::Counts, DnsLevel::CountsAndDomains];
                let mut out = vec![
                    section(t!("analytics-dns"), p).into_element(),
                    if is_owner {
                        Segmented::new(
                            &[
                                t!("analytics-level-off-short"),
                                t!("analytics-level-counts-short"),
                                t!("analytics-level-domains-short"),
                            ],
                            levels.iter().position(|l| *l == chosen).unwrap_or(0),
                        )
                        .on_select(move |at| {
                            if let Some(choice) = levels.get(at) {
                                level.set(Some(*choice));
                            }
                        })
                        .into_element()
                    } else {
                        line(level_text(chosen), 14., 500, p.ink).into_element()
                    },
                    hint(
                        match chosen {
                            DnsLevel::Off => t!("analytics-level-off-hint"),
                            DnsLevel::Counts => t!("analytics-level-counts-hint"),
                            DnsLevel::CountsAndDomains => t!("analytics-level-domains-hint"),
                        },
                        p,
                    )
                    .into_element(),
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Laptop, t!("analytics-per-device"))
                                .trailing(Trailing::Toggle {
                                    on: device,
                                    locked: !is_owner,
                                })
                                .enabled(is_owner)
                                .on_press(move || per_device.set(Some(!device)))
                                .into_element(),
                        ],
                    )
                    .into_element(),
                    {
                        let field = |value: State<String>, label: &str, helper: &str| {
                            let field = TextField::new(value).label(label).helper(helper);
                            if is_owner { field } else { field.read_only() }
                        };
                        rect()
                            .width(Size::fill())
                            .spacing(12.)
                            .child(field(
                                retention,
                                t!("analytics-retention"),
                                t!("analytics-retention-hint"),
                            ))
                            .child(field(k, t!("analytics-k"), t!("analytics-k-hint")))
                            .child(
                                field(
                                    purpose,
                                    t!("analytics-purpose"),
                                    t!("analytics-purpose-hint"),
                                )
                                .error(error.read().clone()),
                            )
                            .into_element()
                    },
                ];
                if chosen == DnsLevel::CountsAndDomains || device {
                    out.push(
                        Banner::new(
                            Tone::Warning,
                            t!("analytics-monitoring-title"),
                            t!("analytics-monitoring-body"),
                        )
                        .into_element(),
                    );
                }
                let few = k
                    .read()
                    .trim()
                    .parse::<u8>()
                    .is_ok_and(|k| K_RANGE.contains(&k) && k < K_FEW);
                if few {
                    out.push(
                        Banner::new(
                            Tone::Warning,
                            t!("analytics-few-warning-title"),
                            t!("analytics-few-warning-body"),
                        )
                        .into_element(),
                    );
                }
                out.push(section(t!("analytics-members-see"), p).into_element());
                out.push(
                    card(p)
                        .padding((12., 14.))
                        .spacing(4.)
                        .child(line(t!("analytics-notice-title"), 13., 600, p.ink))
                        .child(text(
                            t!(
                                "analytics-notice-preview",
                                what = if chosen.counts() {
                                    CollectedDomain::Dns(chosen).name()
                                } else {
                                    level_text(chosen)
                                },
                                purpose = purpose.read().clone()
                            ),
                            12.,
                            400,
                            p.ink_muted,
                        ))
                        .maybe(few, |card| {
                            card.child(text(t!("collected-shows-few"), 12., 400, p.ink_muted))
                        })
                        .into_element(),
                );
                if chosen > view.spec.dns && chosen.domains() {
                    out.push(hint(t!("analytics-domains-delay"), p).into_element());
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
                            let (Ok(retention_days), Ok(k)) = (
                                retention.read().trim().parse::<u16>(),
                                k.read().trim().parse::<u8>(),
                            ) else {
                                error.set(Some(t!("admin-type-whole-numbers").into()));
                                return;
                            };
                            let spec = AnalyticsSettingsSpec {
                                dns: level.read().unwrap_or(view.spec.dns),
                                per_device: per_device.read().unwrap_or(view.spec.per_device),
                                retention_days,
                                k,
                                purpose: purpose.read().trim().to_owned(),
                            };
                            error.set(None);
                            run(busy, backend.set_analytics(spec), move |r| match r {
                                Ok(Submitted::Applied { .. }) => {
                                    settings.reload();
                                    store.snack(Snack::success("analytics", t!("analytics-saved")));
                                }
                                Ok(Submitted::Requested { approver, .. }) => {
                                    store.snack(Snack::success(
                                        "analytics",
                                        t!("analytics-requested", approver = approver),
                                    ));
                                }
                                Ok(Submitted::Updated { .. }) => settings.reload(),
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
            StackHeader::new(t!("analytics-settings"), store.back_action()),
            body,
            bar,
        )
    }
}

/// Q14 Exportar: a dataset's closed days as CSV, and the API recipe.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsExportScreen;

impl Component for AnalyticsExportScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let platform = use_platform();
        let now = backend.analytics_now();
        let mut dataset = use_state(|| Dataset::DnsBlocksByList);
        let chosen = *dataset.read();
        let today = u32::try_from(now / 86_400).unwrap_or(0);
        let days = use_load(move |b| {
            b.analytics_exports(Dataset::DnsBlocksByList, today.saturating_sub(30), today)
        });
        let sets = [
            Dataset::DnsQueries,
            Dataset::DnsBlocksByList,
            Dataset::DnsBlockedDomains,
        ];
        let mut out = vec![
            Segmented::new(
                &[
                    t!("analytics-dataset-queries"),
                    t!("analytics-dataset-lists"),
                    t!("analytics-dataset-domains"),
                ],
                sets.iter().position(|d| *d == chosen).unwrap_or(1),
            )
            .on_select(move |at| {
                if let Some(choice) = sets.get(at) {
                    dataset.set(*choice);
                }
            })
            .into_element(),
        ];
        out.extend(loaded(
            &days.state.read(),
            p,
            move || days.reload(),
            |list| {
                if list.is_empty() {
                    return vec![
                        EmptyState::new(
                            IconName::Download,
                            t!("analytics-no-exports-title"),
                            t!("analytics-no-exports-body"),
                        )
                        .into_element(),
                    ];
                }
                let items: Vec<Element> = list
                    .iter()
                    .take(10)
                    .map(|file| {
                        let backend = backend.clone();
                        let platform = platform.clone();
                        let day = file.day;
                        NavRow::new(IconName::Download, day_text(i64::from(day) * 86_400))
                            .value(t!("analytics-download-csv"))
                            .on_press(move || {
                                let csv = backend.analytics_export(chosen, day);
                                let platform = platform.clone();
                                crate::ui::store::detach(async move {
                                    let exported = match csv.await {
                                        Ok(text) => {
                                            platform
                                                .export_text(
                                                    &format!(
                                                        "acequia-{}-{day}.csv",
                                                        chosen.as_str()
                                                    ),
                                                    text,
                                                )
                                                .await
                                        }
                                        Err(e) => Err(e.to_string()),
                                    };
                                    match exported {
                                        Ok(Exported::Shared | Exported::Copied) => store.snack(
                                            Snack::success("analytics", t!("analytics-exported")),
                                        ),
                                        Ok(Exported::Dismissed) => {}
                                        Err(e) => store.snack(Snack::error(
                                            "analytics",
                                            t!("analytics-export-failed", e = e),
                                        )),
                                    }
                                });
                            })
                            .into_element()
                    })
                    .collect();
                vec![rows(p, items).into_element()]
            },
        ));
        out.push(section(t!("analytics-api"), p).into_element());
        out.push(
            card(p)
                .padding((12., 14.))
                .spacing(6.)
                .child(text(t!("analytics-api-body"), 12., 400, p.ink_muted))
                .child(text(
                    format!(
                        "GET /api/v1/analytics/exports?dataset={}&from=2026-12-01&to=2026-12-21",
                        chosen.as_str()
                    ),
                    12.,
                    400,
                    p.ink,
                ).font_family(crate::ui::theme::MONO_FAMILY))
                .into_element(),
        );
        out.push(hint(t!("analytics-export-audited"), p).into_element());
        page(
            StackHeader::new(t!("analytics-export"), store.back_action()),
            out,
            None,
        )
    }
}

// --------------------------------------------------------------- members

/// Q21: the DNS tab's card of what the organization receives, when it
/// collects; nothing otherwise.
#[must_use]
pub fn dns_card(preview: &AnalyticsPreview, store: Store, p: Palette) -> Option<Element> {
    let policy = preview.policy.as_ref()?;
    let level = policy_level(policy);
    if !level.counts() {
        return None;
    }
    Some(
        rows(
            p,
            vec![
                card(p)
                    .padding((12., 14.))
                    .spacing(4.)
                    .child(line(t!("analytics-card-title"), 14., 600, p.ink))
                    .child(text(
                        if level.domains() {
                            t!("analytics-card-body-domains")
                        } else {
                            t!("analytics-card-body-counts")
                        },
                        12.,
                        400,
                        p.ink_muted,
                    ))
                    .child(text(
                        t!("analytics-card-retention", days = policy.retention_days),
                        12.,
                        400,
                        p.ink_subtle,
                    ))
                    .into_element(),
                NavRow::new(IconName::Eye, t!("analytics-see-sent"))
                    .on_press(move || store.go(Route::AnalyticsSent))
                    .into_element(),
            ],
        )
        .into_element(),
    )
}

/// Q22 Lo que se envía: the open hour and the buffered ones, as sent.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsSentScreen;

impl Component for AnalyticsSentScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let preview = use_load(|b| b.analytics_preview());
        let body = loaded(
            &preview.state.read(),
            p,
            move || preview.reload(),
            |v| {
                let mut out = vec![hint(t!("analytics-sent-lead"), p).into_element()];
                if v.open.is_none() && v.buffered.is_empty() {
                    out.push(
                        EmptyState::new(
                            IconName::Eye,
                            t!("analytics-nothing-sent-title"),
                            t!("analytics-nothing-sent-body"),
                        )
                        .into_element(),
                    );
                    return out;
                }
                if let Some(open) = &v.open {
                    out.push(section(t!("analytics-open-hour"), p).into_element());
                    out.push(hour_table(open, p));
                }
                if !v.buffered.is_empty() {
                    out.push(section(t!("analytics-buffered"), p).into_element());
                    out.extend(
                        v.buffered
                            .iter()
                            .rev()
                            .take(6)
                            .map(|hour| hour_table(hour, p)),
                    );
                }
                out
            },
        );
        page(
            StackHeader::new(t!("analytics-see-sent"), store.back_action()),
            body,
            None,
        )
    }
}

/// One collected domain of Q24: its name, what it holds and since when.
fn collected_row(entry: &Collected, now: i64, p: Palette) -> Element {
    rect()
        .width(Size::fill())
        .padding((12., 14.))
        .spacing(4.)
        .child(line(entry.domain.title(), 14., 600, p.ink))
        .child(text(entry.domain.detail(), 12., 400, p.ink_muted))
        .child(text(entry.since(now), 12., 400, p.ink_subtle))
        .into_element()
}

/// Q24 Privacidad de la red: what the active network collects.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsPrivacyScreen;

impl Component for AnalyticsPrivacyScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let now = use_backend().analytics_now();
        let preview = use_load(|b| b.analytics_preview());
        let body = loaded(
            &preview.state.read(),
            p,
            move || preview.reload(),
            |v| {
                let Some(policy) = v.policy.as_ref().filter(|policy| policy.collects()) else {
                    return vec![
                        EmptyState::new(
                            IconName::ShieldCheck,
                            t!("analytics-nothing-collected-title"),
                            t!("analytics-nothing-collected-body"),
                        )
                        .into_element(),
                    ];
                };
                let mut out = vec![
                    section(t!("analytics-what-is-collected"), p).into_element(),
                    rows(
                        p,
                        collected(policy)
                            .iter()
                            .map(|entry| collected_row(entry, now, p))
                            .collect(),
                    )
                    .into_element(),
                ];
                out.push(
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Eye, t!("analytics-see-sent"))
                                .on_press(move || store.go(Route::AnalyticsSent))
                                .into_element(),
                        ],
                    )
                    .into_element(),
                );
                out.extend([
                    section(t!("analytics-purpose"), p).into_element(),
                    card(p)
                        .padding((12., 14.))
                        .child(text(policy.purpose.clone(), 13., 400, p.ink))
                        .into_element(),
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Laptop, t!("analytics-per-device"))
                                .value(if policy.per_device {
                                    t!("analytics-yes")
                                } else {
                                    t!("analytics-no")
                                })
                                .into_element(),
                            NavRow::new(IconName::Users, t!("analytics-shows-few"))
                                .value(if policy.shows_few() {
                                    t!("analytics-yes")
                                } else {
                                    t!("analytics-no")
                                })
                                .into_element(),
                            NavRow::new(IconName::Clock, t!("analytics-retention"))
                                .value(t!("analytics-days", days = policy.retention_days))
                                .into_element(),
                            NavRow::new(IconName::Users, t!("analytics-readers"))
                                .value(t!("analytics-readers-value"))
                                .into_element(),
                        ],
                    )
                    .into_element(),
                    hint(t!("analytics-never"), p).into_element(),
                ]);
                out
            },
        );
        page(
            StackHeader::new(t!("analytics-privacy"), store.back_action()),
            body,
            None,
        )
    }
}

/// Whether the admin home lists Analítica for this viewer.
#[must_use]
pub fn offered(backend: &crate::backend::BackendHandle, store: Store) -> bool {
    backend.offers(Feature::Analytics) && (reads(store) || people_reader(store))
}

/// Opens `acequia://analytics/...` links.
pub fn open_link(store: Store, rest: &str) {
    match rest {
        "privacy" => store.go(Route::AnalyticsPrivacy),
        "sent" => store.go(Route::AnalyticsSent),
        _ => store.go(Route::Analytics),
    }
}
