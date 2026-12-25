//! Analítica of what the coordinator holds and the fleet reports: Q08
//! Exit nodes, Q09 Postura, Q10 Altas e identidad, Q11 Administración and
//! Q12 Integraciones, and the owners' exit-node and inventory levels.
//!
//! Postura, altas, administración and integraciones are the coordinator's
//! own facts (always on); what exit nodes forward and are used for, and
//! what devices are, come from the devices only while owners collect them.
//! Cells about people keep the organization's `k` rule.

use acequia_i18n::t;
use freya::prelude::*;

use super::net::{bytes, no_data, over_time, percent, ranked, totals};
use super::{chart_card, coverage, name_of, number, owner, page_loaded, range_filter, reads, span};
use crate::backend::{AnalyticsRange, AnalyticsResult, Dataset, Dimension, metric_index};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Banner, Btn, NavRow, Stat, StatTiles, Tone, data_table, hint, legend, ranked_bars, rows,
    series_color, stacked_columns,
};
use crate::ui::nav::Route;
use crate::ui::screens::page;
use crate::ui::store::{Store, use_backend, use_load, use_store};
use crate::ui::theme::{Palette, use_look};

/// The sum of `metric` over every row.
fn sum(result: &AnalyticsResult, metric: &str) -> i64 {
    metric_index(result, metric).map_or(0, |at| {
        result
            .rows
            .iter()
            .filter_map(|row| row.values.get(at))
            .sum()
    })
}

/// The values of `metric` in the latest time bucket, per value of
/// dimension column `key` (results grouped by time first).
fn latest(result: &AnalyticsResult, metric: &str, key: usize) -> Vec<(String, i64)> {
    let Some(at) = metric_index(result, metric) else {
        return Vec::new();
    };
    let last = result.rows.iter().filter_map(|row| row.keys.first()).max();
    let mut out: Vec<(String, i64)> = Vec::new();
    for row in &result.rows {
        if row.keys.first() != last {
            continue;
        }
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

/// A duration in seconds as hours or minutes.
fn duration(secs: i64) -> String {
    if secs >= 3_600 {
        t!("analytics-fleet-hours", hours = number(secs / 3_600))
    } else {
        t!("analytics-fleet-minutes", minutes = number(secs / 60))
    }
}

/// A key of the coordinator's facts in words.
fn fact_name(key: &str) -> String {
    match key {
        "person" => t!("analytics-fleet-invite-person").to_owned(),
        "placeholder" => t!("analytics-fleet-invite-placeholder").to_owned(),
        "guest" => t!("analytics-fleet-invite-guest").to_owned(),
        "invite" => t!("analytics-fleet-via-invite").to_owned(),
        "approval_invite" => t!("analytics-fleet-via-approval").to_owned(),
        "open" => t!("analytics-fleet-via-open").to_owned(),
        "provider" => t!("analytics-fleet-via-provider").to_owned(),
        "created" => t!("analytics-fleet-created").to_owned(),
        "applied" => t!("analytics-fleet-applied").to_owned(),
        "rejected" => t!("analytics-fleet-rejected").to_owned(),
        "withdrawn" => t!("analytics-fleet-withdrawn").to_owned(),
        "expired" => t!("analytics-fleet-expired").to_owned(),
        "claimed" => t!("analytics-fleet-claimed").to_owned(),
        "revoked" => t!("analytics-fleet-revoked").to_owned(),
        "never_expiring" => t!("analytics-fleet-never-expiring").to_owned(),
        "disk-encrypted" => t!("analytics-fleet-check-disk").to_owned(),
        "screen-lock" => t!("analytics-fleet-check-lock").to_owned(),
        "os-current" => t!("analytics-fleet-check-os").to_owned(),
        "firewall" => t!("analytics-fleet-check-firewall").to_owned(),
        "service" => t!("analytics-fleet-component-service").to_owned(),
        "tunnel" => t!("analytics-fleet-component-tunnel").to_owned(),
        "app" => t!("analytics-fleet-component-app").to_owned(),
        "rule" => t!("analytics-fleet-version-rule").to_owned(),
        "member" => t!("analytics-fleet-version-member").to_owned(),
        "dns" => t!("analytics-fleet-version-dns").to_owned(),
        "exit" => t!("analytics-fleet-version-exit").to_owned(),
        "locked" => t!("analytics-fleet-locked").to_owned(),
        "exempt_role" => t!("analytics-fleet-exempt-role").to_owned(),
        "exempt_name" => t!("analytics-fleet-exempt-name").to_owned(),
        other if other.starts_with("client-version") => {
            t!("analytics-fleet-check-version").to_owned()
        }
        other => other.to_owned(),
    }
}

/// An inventory facet (`os/linux`) without its prefix, in words.
fn facet_name(key: &str) -> String {
    let value = key.split_once('/').map_or(key, |(_, value)| value);
    match value {
        "linux" => "Linux".to_owned(),
        "macos" => "macOS".to_owned(),
        "windows" => "Windows".to_owned(),
        "android" => "Android".to_owned(),
        "ios" => "iOS".to_owned(),
        "desktop" => t!("analytics-fleet-form-desktop").to_owned(),
        "phone" => t!("analytics-fleet-form-phone").to_owned(),
        "server" => t!("analytics-fleet-form-server").to_owned(),
        "other" | "unknown" => t!("analytics-other").to_owned(),
        other => other.to_owned(),
    }
}

/// A ranked chart of `items`, or the same as a table.
fn ranked_card(
    p: Palette,
    title: &str,
    items: &[(String, i64)],
    as_table: bool,
    name: impl Fn(&str) -> String,
    text: impl Fn(i64) -> String,
    note: Option<&str>,
) -> Option<Element> {
    if items.is_empty() {
        return None;
    }
    let chart = if as_table {
        let body: Vec<Vec<String>> = items
            .iter()
            .map(|(key, value)| vec![name(key), text(*value)])
            .collect();
        data_table(
            p,
            &[
                t!("analytics-fleet-col-name").to_owned(),
                t!("analytics-fleet-col-value").to_owned(),
            ],
            &body,
        )
    } else {
        ranked_bars(p, &ranked(items, name, text))
    };
    let mut body = vec![chart];
    if let Some(note) = note {
        body.push(hint(note.to_owned(), p).into_element());
    }
    Some(chart_card(p, title, body))
}

/// "Ver como tabla" / "Ver como gráfico" for a whole screen.
fn table_toggle(mut as_table: State<bool>) -> Element {
    let shown = *as_table.read();
    Btn::new(if shown {
        t!("analytics-see-chart")
    } else {
        t!("analytics-see-table")
    })
    .secondary()
    .small()
    .on_press(move || as_table.set(!shown))
    .into_element()
}

/// A domain owners have not turned on: what it would show, and where to
/// turn it on.
fn domain_off(store: Store, title: &str, body: &str) -> Element {
    let mut out = vec![Banner::new(Tone::Info, title, body).into_element()];
    if owner(store) {
        out.push(
            Btn::new(t!("analytics-net-collect"))
                .secondary()
                .small()
                .on_press(move || store.go(Route::AnalyticsCollect))
                .into_element(),
        );
    }
    rect()
        .width(Size::fill())
        .spacing(8.)
        .children(out)
        .into_element()
}

/// Q08 Exit nodes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsExitsScreen;

impl Component for AnalyticsExitsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let now = backend.analytics_now();
        let range = use_state(|| AnalyticsRange::Week);
        let as_table = use_state(|| false);
        let chosen = *range.read();
        let table = *as_table.read();
        let more = use_load(|b| b.analytics_more_domains());
        let availability = use_load(move |b| {
            b.analytics_query(chosen.query(
                Dataset::ExitAvailability,
                vec![Dimension::ExitNode],
                now,
            ))
        });
        let serving = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::ExitServing, vec![Dimension::ExitNode], now))
        });
        let used = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::ExitUse, vec![Dimension::Group], now))
        });
        let exit_on = more.state.read().ready().is_some_and(|view| view.spec.exit);
        let mut body = vec![range_filter(range), table_toggle(as_table)];
        body.extend(page_loaded(&availability, p, |r| {
            let up = totals(r, "up_seconds", 0);
            if up.is_empty() {
                return vec![no_data(IconName::Exit)];
            }
            let whole = chosen.secs();
            let ups = sum(r, "ups");
            ranked_card(
                p,
                t!("analytics-fleet-availability"),
                &up,
                table,
                |key| name_of(r, key),
                |secs| percent(secs, whole),
                Some(&t!("analytics-fleet-availability-hint", ups = number(ups))),
            )
            .into_iter()
            .collect()
        }));
        if exit_on {
            body.extend(page_loaded(&serving, p, |r| {
                let mut out = vec![coverage(r, p)];
                let served: Vec<(String, i64)> = totals(r, "bytes_in", 0)
                    .into_iter()
                    .map(|(key, bytes_in)| {
                        let out_bytes = totals(r, "bytes_out", 0)
                            .into_iter()
                            .find(|(k, _)| *k == key)
                            .map_or(0, |(_, v)| v);
                        (key, bytes_in + out_bytes)
                    })
                    .collect();
                out.push(
                    StatTiles(vec![
                        Stat::new(
                            number(
                                totals(r, "users_peak", 0)
                                    .iter()
                                    .map(|(_, v)| *v)
                                    .max()
                                    .unwrap_or(0),
                            ),
                            t!("analytics-fleet-users-peak"),
                            &[],
                        ),
                        Stat::new(
                            number(sum(r, "refused")),
                            t!("analytics-fleet-refused"),
                            &[],
                        ),
                    ])
                    .into_element(),
                );
                out.extend(ranked_card(
                    p,
                    t!("analytics-fleet-served"),
                    &served,
                    table,
                    |key| name_of(r, key),
                    bytes,
                    Some(t!("analytics-fleet-served-hint")),
                ));
                if r.suppressed > 0 {
                    out.push(hint(t!("analytics-fleet-served-k", k = r.k), p).into_element());
                }
                out
            }));
            body.extend(page_loaded(&used, p, |r| {
                let seconds = totals(r, "seconds", 0);
                let mut out = vec![
                    StatTiles(vec![
                        Stat::new(
                            duration(sum(r, "held_seconds")),
                            t!("analytics-fleet-held"),
                            &[],
                        ),
                        Stat::new(
                            number(sum(r, "fallbacks")),
                            t!("analytics-fleet-fallbacks"),
                            &[],
                        ),
                    ])
                    .into_element(),
                ];
                out.extend(ranked_card(
                    p,
                    t!("analytics-fleet-use-by-group"),
                    &seconds,
                    table,
                    |key| name_of(r, key),
                    duration,
                    Some(&t!("analytics-fleet-k-note", k = r.k)),
                ));
                out
            }));
        } else if more.state.read().ready().is_some() {
            body.push(domain_off(
                store,
                t!("analytics-fleet-exit-off-title"),
                t!("analytics-fleet-exit-off-body"),
            ));
        }
        page(
            crate::ui::kit::StackHeader::new(t!("analytics-fleet-exits"), store.back_action()),
            body,
            None,
        )
    }
}

/// Q09 Postura.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsPostureScreen;

impl Component for AnalyticsPostureScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let now = backend.analytics_now();
        let range = use_state(|| AnalyticsRange::Month);
        let as_table = use_state(|| false);
        let chosen = *range.read();
        let table = *as_table.read();
        let compliance = use_load(move |b| {
            b.analytics_query(chosen.query(
                Dataset::PostureCompliance,
                vec![Dimension::Time, Dimension::Check],
                now,
            ))
        });
        let mut body = vec![range_filter(range), table_toggle(as_table)];
        body.extend(page_loaded(&compliance, p, |r| {
            let required = latest(r, "required", 1);
            if required.is_empty() {
                return vec![no_data(IconName::ShieldCheck)];
            }
            let meeting = latest(r, "meeting", 1);
            let value = |items: &[(String, i64)], key: &str| {
                items.iter().find(|(k, _)| k == key).map_or(0, |(_, v)| *v)
            };
            let mut out = vec![coverage(r, p)];
            let shares: Vec<Stat> = required
                .iter()
                .take(3)
                .map(|(check, whole)| {
                    let met = value(&meeting, check);
                    let trend: Vec<i64> = {
                        let mut by_time: Vec<(String, i64, i64)> = Vec::new();
                        let (Some(met_at), Some(required_at)) =
                            (metric_index(r, "meeting"), metric_index(r, "required"))
                        else {
                            return Stat::new(percent(met, *whole), &fact_name(check), &[]);
                        };
                        for row in r.rows.iter().filter(|row| row.keys.get(1) == Some(check)) {
                            let time = row.keys.first().cloned().unwrap_or_default();
                            let met_now = row.values.get(met_at).copied().unwrap_or(0);
                            let asked = row.values.get(required_at).copied().unwrap_or(0);
                            match by_time.iter_mut().find(|(at, _, _)| *at == time) {
                                Some(entry) => {
                                    entry.1 += met_now;
                                    entry.2 += asked;
                                }
                                None => by_time.push((time, met_now, asked)),
                            }
                        }
                        by_time.sort();
                        by_time
                            .into_iter()
                            .map(
                                |(_, met_now, asked)| {
                                    if asked > 0 { met_now * 100 / asked } else { 0 }
                                },
                            )
                            .collect()
                    };
                    Stat::new(percent(met, *whole), &fact_name(check), &trend)
                })
                .collect();
            out.push(StatTiles(shares).into_element());
            let failing: Vec<(String, i64)> = latest(r, "failing", 1);
            out.extend(ranked_card(
                p,
                t!("analytics-fleet-failing"),
                &failing,
                table,
                fact_name,
                number,
                Some(&t!("analytics-fleet-k-note", k = r.k)),
            ));
            let silent: Vec<(String, i64)> = latest(r, "not_reporting", 1)
                .into_iter()
                .map(|(key, missing)| {
                    let stale = value(&latest(r, "stale", 1), &key);
                    (key, missing + stale)
                })
                .filter(|(_, v)| *v > 0)
                .collect();
            out.extend(ranked_card(
                p,
                t!("analytics-fleet-not-reporting"),
                &silent,
                table,
                fact_name,
                number,
                Some(t!("analytics-fleet-not-reporting-hint")),
            ));
            out.push(hint(t!("analytics-fleet-posture-hint"), p).into_element());
            out
        }));
        page(
            crate::ui::kit::StackHeader::new(t!("analytics-fleet-posture"), store.back_action()),
            body,
            None,
        )
    }
}

/// Q10 Altas e identidad.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsEnrollmentScreen;

impl Component for AnalyticsEnrollmentScreen {
    #[expect(
        clippy::too_many_lines,
        reason = "one card per dataset of the screen, in reading order"
    )]
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let now = backend.analytics_now();
        let range = use_state(|| AnalyticsRange::Month);
        let as_table = use_state(|| false);
        let chosen = *range.read();
        let table = *as_table.read();
        let more = use_load(|b| b.analytics_more_domains());
        let invites = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::EnrollmentInvites, vec![Dimension::Kind], now))
        });
        let registrations = use_load(move |b| {
            b.analytics_query(chosen.query(
                Dataset::EnrollmentRegistrations,
                vec![Dimension::Kind],
                now,
            ))
        });
        let sign_ins = use_load(move |b| {
            b.analytics_query(chosen.query(
                Dataset::IdentitySignIns,
                vec![Dimension::Provider],
                now,
            ))
        });
        let directory = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::DirectoryCounts, vec![Dimension::Time], now))
        });
        let inventory = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::Inventory, vec![Dimension::Kind], now))
        });
        let stability = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::Stability, vec![Dimension::Kind], now))
        });
        let inventory_off = more
            .state
            .read()
            .ready()
            .is_some_and(|view| !view.spec.inventory);
        let mut body = vec![range_filter(range), table_toggle(as_table)];
        body.extend(page_loaded(&directory, p, |r| {
            let last = |metric: &str| over_time(r, metric).last().copied().unwrap_or(0);
            if r.rows.is_empty() {
                return Vec::new();
            }
            vec![
                StatTiles(vec![
                    Stat::new(
                        number(last("devices")),
                        t!("analytics-fleet-devices"),
                        &over_time(r, "devices"),
                    ),
                    Stat::new(
                        number(last("people")),
                        t!("analytics-fleet-people"),
                        &over_time(r, "people"),
                    ),
                    Stat::new(number(last("pending")), t!("analytics-fleet-pending"), &[]),
                ])
                .into_element(),
            ]
        }));
        let funnel = {
            let read = |load: &crate::ui::store::Loader<AnalyticsResult>, metric: &str| {
                load.state.read().ready().map_or(0, |r| sum(r, metric))
            };
            vec![
                (
                    t!("analytics-fleet-funnel-created").to_owned(),
                    read(&invites, "created"),
                ),
                (
                    t!("analytics-fleet-funnel-used").to_owned(),
                    read(&invites, "used"),
                ),
                (
                    t!("analytics-fleet-funnel-registered").to_owned(),
                    read(&registrations, "registered"),
                ),
                (
                    t!("analytics-fleet-funnel-approved").to_owned(),
                    read(&registrations, "approved"),
                ),
            ]
        };
        if funnel.iter().any(|(_, value)| *value > 0) {
            body.extend(ranked_card(
                p,
                t!("analytics-fleet-funnel"),
                &funnel,
                table,
                str::to_owned,
                number,
                None,
            ));
        }
        body.extend(page_loaded(&registrations, p, |r| {
            let approved = sum(r, "approved");
            let mut out = Vec::new();
            if approved > 0 {
                out.push(
                    StatTiles(vec![Stat::new(
                        duration(sum(r, "decision_seconds") / approved),
                        t!("analytics-fleet-time-to-approve"),
                        &[],
                    )])
                    .into_element(),
                );
            }
            out.extend(ranked_card(
                p,
                t!("analytics-fleet-registrations"),
                &totals(r, "registered", 0),
                table,
                fact_name,
                number,
                None,
            ));
            out
        }));
        body.extend(page_loaded(&sign_ins, p, |r| {
            let failed = sum(r, "failed");
            ranked_card(
                p,
                t!("analytics-fleet-sign-ins"),
                &totals(r, "started", 0),
                table,
                str::to_owned,
                number,
                Some(&t!(
                    "analytics-fleet-sign-ins-hint",
                    failed = number(failed)
                )),
            )
            .into_iter()
            .collect()
        }));
        if inventory_off {
            body.push(domain_off(
                store,
                t!("analytics-fleet-inventory-off-title"),
                t!("analytics-fleet-inventory-off-body"),
            ));
        } else {
            body.extend(page_loaded(&inventory, p, |r| {
                let facets = totals(r, "devices", 0);
                let of = |prefix: &str| -> Vec<(String, i64)> {
                    facets
                        .iter()
                        .filter(|(key, _)| key.starts_with(prefix) || key == "other")
                        .cloned()
                        .collect()
                };
                let mut out = Vec::new();
                out.extend(ranked_card(
                    p,
                    t!("analytics-fleet-os"),
                    &of("os/"),
                    table,
                    facet_name,
                    number,
                    Some(&t!("analytics-fleet-k-note", k = r.k)),
                ));
                out.extend(ranked_card(
                    p,
                    t!("analytics-fleet-versions"),
                    &of("version/"),
                    table,
                    facet_name,
                    number,
                    None,
                ));
                out
            }));
            body.extend(page_loaded(&stability, p, |r| {
                let crashes = totals(r, "crashes", 0);
                if crashes.iter().all(|(_, v)| *v == 0) {
                    return Vec::new();
                }
                vec![chart_card(
                    p,
                    t!("analytics-fleet-crashes"),
                    vec![
                        ranked_bars(p, &ranked(&crashes, fact_name, number)),
                        hint(
                            t!(
                                "analytics-fleet-starts-total",
                                starts = number(sum(r, "starts"))
                            ),
                            p,
                        )
                        .into_element(),
                    ],
                )]
            }));
        }
        page(
            crate::ui::kit::StackHeader::new(t!("analytics-fleet-enrollment"), store.back_action()),
            body,
            None,
        )
    }
}

/// Q11 Administración.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsAdministrationScreen;

impl Component for AnalyticsAdministrationScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let now = backend.analytics_now();
        let range = use_state(|| AnalyticsRange::Month);
        let as_table = use_state(|| false);
        let chosen = *range.read();
        let table = *as_table.read();
        let requests = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::AdminRequests, vec![Dimension::Kind], now))
        });
        let versions = use_load(move |b| {
            b.analytics_query(chosen.query(
                Dataset::PolicyVersions,
                vec![Dimension::Time, Dimension::Kind],
                now,
            ))
        });
        let audit = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::AdminAudit, vec![Dimension::Kind], now))
        });
        let notices = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::AdminNotices, Vec::new(), now))
        });
        let mut body = vec![range_filter(range), table_toggle(as_table)];
        body.extend(page_loaded(&requests, p, |r| {
            let of = |key: &str| {
                totals(r, "count", 0)
                    .into_iter()
                    .find(|(k, _)| k == key)
                    .map_or(0, |(_, v)| v)
            };
            let decided = sum(r, "decided");
            let mut out = vec![
                StatTiles(vec![
                    Stat::new(number(of("created")), t!("analytics-fleet-requests"), &[]),
                    Stat::new(number(of("applied")), t!("analytics-fleet-applied"), &[]),
                    Stat::new(
                        if decided > 0 {
                            duration(sum(r, "decision_seconds") / decided)
                        } else {
                            "-".to_owned()
                        },
                        t!("analytics-fleet-time-to-decide"),
                        &[],
                    ),
                ])
                .into_element(),
            ];
            out.extend(ranked_card(
                p,
                t!("analytics-fleet-outcomes"),
                &totals(r, "count", 0)
                    .into_iter()
                    .filter(|(k, _)| k != "created")
                    .collect::<Vec<_>>(),
                table,
                fact_name,
                number,
                None,
            ));
            out
        }));
        body.extend(page_loaded(&versions, p, |r| {
            let kinds = totals(r, "versions", 1);
            if kinds.is_empty() {
                return Vec::new();
            }
            let (first, last) = span(r);
            let series: Vec<Vec<i64>> = kinds
                .iter()
                .take(4)
                .map(|(kind, _)| {
                    let mut by_time: Vec<(String, i64)> = Vec::new();
                    let at = metric_index(r, "versions").unwrap_or(0);
                    for row in &r.rows {
                        let time = row.keys.first().cloned().unwrap_or_default();
                        let value = if row.keys.get(1) == Some(kind) {
                            row.values.get(at).copied().unwrap_or(0)
                        } else {
                            0
                        };
                        match by_time.iter_mut().find(|(t, _)| *t == time) {
                            Some(entry) => entry.1 += value,
                            None => by_time.push((time, value)),
                        }
                    }
                    by_time.sort();
                    by_time.into_iter().map(|(_, v)| v).collect()
                })
                .collect();
            let names: Vec<(String, Color)> = kinds
                .iter()
                .take(4)
                .enumerate()
                .map(|(i, (kind, _))| (fact_name(kind), series_color(i)))
                .collect();
            vec![chart_card(
                p,
                t!("analytics-fleet-versions-by-kind"),
                vec![
                    stacked_columns(
                        p,
                        &series,
                        &first,
                        &last,
                        |max| t!("analytics-axis-max", max = number(max)),
                        100.,
                    ),
                    legend(p, &names),
                ],
            )]
        }));
        body.extend(page_loaded(&audit, p, |r| {
            ranked_card(
                p,
                t!("analytics-fleet-audit"),
                &totals(r, "count", 0),
                table,
                str::to_owned,
                number,
                Some(t!("analytics-fleet-audit-hint")),
            )
            .into_iter()
            .collect()
        }));
        body.extend(page_loaded(&notices, p, |r| {
            let delivered = sum(r, "delivered");
            let missed = sum(r, "missed");
            if delivered + missed == 0 {
                return Vec::new();
            }
            vec![
                StatTiles(vec![
                    Stat::new(
                        percent(delivered, delivered + missed),
                        t!("analytics-fleet-notices-delivered"),
                        &[],
                    ),
                    Stat::new(number(missed), t!("analytics-fleet-notices-missed"), &[]),
                ])
                .into_element(),
            ]
        }));
        page(
            crate::ui::kit::StackHeader::new(
                t!("analytics-fleet-administration"),
                store.back_action(),
            ),
            body,
            None,
        )
    }
}

/// Q12 Integraciones.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AnalyticsIntegrationsScreen;

impl Component for AnalyticsIntegrationsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let now = backend.analytics_now();
        let range = use_state(|| AnalyticsRange::Month);
        let as_table = use_state(|| false);
        let chosen = *range.read();
        let table = *as_table.read();
        let calls = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::ApiUsage, vec![Dimension::Time], now))
        });
        let tokens = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::ApiUsage, vec![Dimension::Token], now))
        });
        let deliveries = use_load(move |b| {
            b.analytics_query(chosen.query(
                Dataset::WebhookDeliveries,
                vec![Dimension::Webhook],
                now,
            ))
        });
        let token_events = use_load(move |b| {
            b.analytics_query(chosen.query(Dataset::ApiTokens, vec![Dimension::Kind], now))
        });
        let mut body = vec![range_filter(range), table_toggle(as_table)];
        body.extend(page_loaded(&calls, p, |r| {
            if r.rows.is_empty() {
                return vec![no_data(IconName::Plug)];
            }
            let ok = over_time(r, "ok");
            let client = over_time(r, "client_errors");
            let server = over_time(r, "server_errors");
            let (first, last) = span(r);
            vec![chart_card(
                p,
                t!("analytics-fleet-api-calls"),
                vec![
                    stacked_columns(
                        p,
                        &[ok, client, server],
                        &first,
                        &last,
                        |max| t!("analytics-axis-max", max = number(max)),
                        100.,
                    ),
                    legend(
                        p,
                        &[
                            (t!("analytics-fleet-status-ok").to_owned(), series_color(0)),
                            (
                                t!("analytics-fleet-status-client").to_owned(),
                                series_color(1),
                            ),
                            (
                                t!("analytics-fleet-status-server").to_owned(),
                                series_color(2),
                            ),
                        ],
                    ),
                ],
            )]
        }));
        body.extend(page_loaded(&tokens, p, |r| {
            ranked_card(
                p,
                t!("analytics-fleet-calls-by-token"),
                &totals(r, "calls", 0),
                table,
                |key| name_of(r, key),
                number,
                None,
            )
            .into_iter()
            .collect()
        }));
        body.extend(page_loaded(&deliveries, p, |r| {
            let delivered = sum(r, "delivered");
            let failed = sum(r, "failed");
            let attempts = delivered + failed + sum(r, "dropped");
            if attempts == 0 {
                return Vec::new();
            }
            let success: Vec<(String, i64)> = totals(r, "delivered", 0);
            let mut out = vec![
                StatTiles(vec![
                    Stat::new(
                        percent(delivered, attempts),
                        t!("analytics-fleet-webhooks-success"),
                        &[],
                    ),
                    Stat::new(
                        number(sum(r, "retried")),
                        t!("analytics-fleet-webhooks-retried"),
                        &[],
                    ),
                ])
                .into_element(),
            ];
            out.extend(ranked_card(
                p,
                t!("analytics-fleet-webhooks-by-hook"),
                &success,
                table,
                |key| name_of(r, key),
                number,
                None,
            ));
            out
        }));
        body.extend(page_loaded(&token_events, p, |r| {
            ranked_card(
                p,
                t!("analytics-fleet-tokens"),
                &totals(r, "count", 0),
                table,
                fact_name,
                number,
                None,
            )
            .into_iter()
            .collect()
        }));
        page(
            crate::ui::kit::StackHeader::new(
                t!("analytics-fleet-integrations"),
                store.back_action(),
            ),
            body,
            None,
        )
    }
}

/// The Q01 rows to these screens: every one for readers, Altas e
/// identidad alone for people admins.
pub(super) fn fleet_rows(store: Store, p: Palette) -> Element {
    let go = move |route: Route| move || store.go(route.clone());
    let enrollment = NavRow::new(IconName::Users, t!("analytics-fleet-enrollment"))
        .on_press(go(Route::AnalyticsEnrollment))
        .into_element();
    let items = if reads(store) {
        vec![
            NavRow::new(IconName::Exit, t!("analytics-fleet-exits"))
                .on_press(go(Route::AnalyticsExits))
                .into_element(),
            NavRow::new(IconName::ShieldCheck, t!("analytics-fleet-posture"))
                .on_press(go(Route::AnalyticsPosture))
                .into_element(),
            enrollment,
            NavRow::new(IconName::Rules, t!("analytics-fleet-administration"))
                .on_press(go(Route::AnalyticsAdministration))
                .into_element(),
            NavRow::new(IconName::Plug, t!("analytics-fleet-integrations"))
                .on_press(go(Route::AnalyticsIntegrations))
                .into_element(),
        ]
    } else {
        vec![enrollment]
    };
    rows(p, items).into_element()
}
