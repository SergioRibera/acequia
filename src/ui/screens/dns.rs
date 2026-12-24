//! DNS tab: M14, M15, M16 (and the M23 snackbar), plus what the filter
//! blocked on this device and its "Ver todo" screen.

use acequia_i18n::t;
use freya::prelude::*;

use super::asks::{AskSheet, use_my_asks, waiting};
use super::network::root_header;
use super::{loaded, page};
use crate::backend::clock::{Clock, capitalized};
use crate::backend::{
    AllowedName, Ask, AskSubject, BlockedBy, BlockedDomain, DnsHistory, DnsInfo, Feature,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Action, Banner, Btn, ConfirmDialog, EmptyState, NavRow, ResultEnd, ResultRow, SearchField,
    Snack, StackHeader, TileTone, Toggle, Tone, Trailing, card, hint, interactive, line, meta,
    rows, section, sentence, use_interaction,
};
use crate::ui::nav::Route;
use crate::ui::store::{Store, detach, run, use_backend, use_live_load, use_store};
use crate::ui::theme::{Palette, use_look};

/// Names of the "Ver todo" screen shown at once; more on request.
const PAGE: usize = 50;

/// Thousands separated by a thin space, as the boards show ("3 112").
#[must_use]
pub fn thousands(n: u32) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// Whether `text` is written like a name the filter could have blocked.
#[must_use]
pub fn is_name(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 253
        && text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsScreen;

impl Component for DnsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let dns = use_live_load(|b| b.dns());
        let preview = use_live_load(|b| b.analytics_preview());
        let backend = use_backend();
        let platform = crate::ui::shell::use_platform();
        let confirm = use_state(|| false);
        let clearing = use_state(|| false);
        let mut asking = use_state(|| None::<AskSubject>);
        use_side_effect(move || {
            let mut unblock = store.unblock;
            let name = unblock.read().clone();
            if let Some(name) = name {
                unblock.set(None);
                asking.set(Some(AskSubject::Domain(name)));
            }
        });
        let mine = use_my_asks();
        let body = loaded(
            &dns.state.read(),
            p,
            move || dns.reload(),
            |info| {
                dns_body(
                    info,
                    &Ctx {
                        p,
                        store,
                        backend: &backend,
                        platform: &platform,
                        loader: dns,
                        confirm,
                        unblock: Unblock::of(&backend, asking, &mine),
                    },
                )
            },
        );
        let mut body = body;
        if let Some(card) = preview
            .state
            .read()
            .ready()
            .and_then(|preview| super::analytics::dns_card(preview, store, p))
        {
            body.push(card);
        }
        page(root_header(store), body, None)
            .maybe(asking.read().is_some(), |r| r.child(AskSheet { asking }))
            .maybe(*confirm.read(), |r| {
                r.child(clear_dialog(
                    confirm,
                    clearing,
                    &backend,
                    store,
                    move || {
                        dns.reload();
                    },
                ))
            })
    }
}

/// What the DNS tab's pieces share.
struct Ctx<'a> {
    p: Palette,
    store: Store,
    backend: &'a crate::backend::BackendHandle,
    platform: &'a crate::ui::shell::PlatformHandle,
    loader: crate::ui::store::Loader<DnsInfo>,
    confirm: State<bool>,
    unblock: Unblock<'a>,
}

/// What a blocked name's row offers.
#[derive(Clone, Copy)]
struct Unblock<'a> {
    /// Opens the confirmation; `None` when nobody can be asked.
    asking: Option<State<Option<AskSubject>>>,
    /// What the person asked for already.
    mine: &'a [Ask],
}

impl<'a> Unblock<'a> {
    fn of(
        backend: &crate::backend::BackendHandle,
        asking: State<Option<AskSubject>>,
        mine: &'a [Ask],
    ) -> Self {
        Self {
            asking: backend.offers(Feature::RequestUnblock).then_some(asking),
            mine,
        }
    }
}

fn dns_body(info: &DnsInfo, ctx: &Ctx<'_>) -> Vec<Element> {
    let Ctx {
        p,
        store,
        backend,
        platform,
        loader,
        ..
    } = *ctx;
    let enabled = info.enabled;
    let enforced = info.enforced;
    let backend_toggle = backend.clone();
    let subtitle = if enforced {
        vec![t!(
            "dns-required-by-policy",
            policy_group = info.policy_group
        )]
    } else if enabled {
        vec![
            t!("dns-policy", policy_group = info.policy_group),
            t!("dns-1-list-lists", lists = info.lists),
        ]
    } else {
        vec![t!("dns-paused-your-lookups-aren-t-filtered").into()]
    };
    let header = card(p)
        .horizontal()
        .content(Content::flex())
        .cross_align(Alignment::center())
        .spacing(8.)
        .padding((12., 12., 12., 16.))
        .child(
            rect()
                .width(Size::flex(1.))
                .spacing(2.)
                .child(line(t!("dns-dns-filter"), 16., 600, p.ink))
                .child(meta(&subtitle, 12., p.ink_subtle)),
        )
        .maybe(enforced, |r| {
            r.child(crate::ui::icons::Icon::new(
                IconName::Lock,
                16.,
                p.ink_muted,
            ))
        })
        .child(
            Toggle::new(enabled, t!("dns-dns-filter"))
                .locked(enforced)
                .on_change(move || {
                    let future = backend_toggle.set_dns_enabled(!enabled);
                    detach(async move {
                        match future.await {
                            Ok(()) => {
                                loader.reload();
                                store.snack(Snack::success(
                                    "dns",
                                    if enabled {
                                        t!("dns-dns-filter-paused")
                                    } else {
                                        t!("dns-dns-filter-on")
                                    },
                                ));
                            }
                            Err(e) => store.snack(Snack::error(
                                "dns",
                                t!("dns-couldn-t-change-filter", e = e),
                            )),
                        }
                    });
                }),
        );
    let pct = if info.queries == 0 {
        0
    } else {
        u64::from(info.blocked) * 100 / u64::from(info.queries)
    };
    let stat = |value: String, label: &str| {
        rect()
            .width(Size::flex(1.))
            .spacing(2.)
            .child(line(value, 18., 600, p.ink))
            .child(line(label.to_owned(), 12., 400, p.ink_muted))
    };
    let stats = card(p)
        .horizontal()
        .content(Content::flex())
        .padding((12., 16.))
        .child(stat(thousands(info.blocked_day), t!("dns-blocked-24-h")))
        .child(stat(thousands(info.queries), t!("dns-lookups")))
        .child(stat(format!("{pct} %"), t!("dns-filtered")));
    let since_start = hint(t!("dns-lookups-and-filtering-since-filter-started"), p);
    let mut out = vec![header.into_element()];
    if enforced {
        let platform = platform.clone();
        out.push(
            Banner::new(
                Tone::Info,
                t!("dns-can-t-pause-it"),
                t!(
                    "dns-your-organization-requires-filter-on-devices",
                    policy_group = info.policy_group
                ),
            )
            .action(t!("dns-see-policy"), move || {
                platform.open("https://acme.example/politica-dns");
            })
            .into_element(),
        );
    }
    out.push(stats.into_element());
    out.push(since_start.into_element());
    let Some(history) = &info.history else {
        // Another account's device: the counters only.
        out.push(if info.blocked_day == 0 {
            EmptyState::new(
                IconName::Filter,
                t!("dns-nothing-blocked-in-24-h"),
                t!("dns-domains-your-dns-policy-filters-show"),
            )
            .into_element()
        } else {
            hint(t!("dns-history-hidden"), p).into_element()
        });
        return out;
    };
    out.extend(recent(history, ctx));
    out.extend(allowed(&info.allowed, &ctx.backend.clock(), p));
    out.extend(history_settings(history, ctx));
    out
}

/// The latest blocked names and "Ver todo", or why there are none.
fn recent(history: &DnsHistory, ctx: &Ctx<'_>) -> Vec<Element> {
    let p = ctx.p;
    if !history.recording {
        return vec![hint(t!("dns-history-off-hint"), p).into_element()];
    }
    if history.names.is_empty() {
        return vec![
            EmptyState::new(
                IconName::Filter,
                t!("dns-history-empty-title"),
                t!("dns-history-empty-body"),
            )
            .into_element(),
        ];
    }
    let unblock = ctx.unblock;
    let mut items: Vec<Element> = history
        .names
        .iter()
        .map(|name| blocked_row(name, unblock, &ctx.backend.clock()))
        .collect();
    let store = ctx.store;
    items.push(
        NavRow::new(IconName::Search, t!("dns-history-see-all"))
            .trailing(Trailing::Count(history.total))
            .on_press(move || store.go(Route::DnsHistory))
            .into_element(),
    );
    vec![
        section(t!("dns-recently-blocked"), p).into_element(),
        rows(p, items).into_element(),
        hint(
            if unblock.asking.is_some() {
                t!("dns-something-stopped-working-tap-domain-to")
            } else {
                t!("dns-something-stopped-working-ask-whoever-runs")
            },
            p,
        )
        .into_element(),
    ]
}

/// What the organization's rules let this person through to.
fn allowed(names: &[AllowedName], clock: &Clock, p: Palette) -> Option<Element> {
    if names.is_empty() {
        return None;
    }
    let items = names
        .iter()
        .map(|allowed| {
            let until = allowed.until.map_or_else(
                || t!("dns-rules-no-end").to_owned(),
                |until| capitalized(&clock.until(until)),
            );
            ResultRow::new(
                if allowed.is_list {
                    IconName::Filter
                } else {
                    IconName::Globe
                },
                allowed.name.clone(),
                until,
            )
            .tone(TileTone::Success)
            .end(ResultEnd::Nothing)
            .into_element()
        })
        .collect();
    Some(
        rect()
            .width(Size::fill())
            .spacing(8.)
            .child(section(t!("dns-allowed-for-you"), p))
            .child(rows(p, items))
            .into_element(),
    )
}

/// "Guardar lo bloqueado", "Borrar historial" and the privacy note.
fn history_settings(history: &DnsHistory, ctx: &Ctx<'_>) -> Vec<Element> {
    let (p, store, loader, mut confirm) = (ctx.p, ctx.store, ctx.loader, ctx.confirm);
    let recording = history.recording;
    let backend = ctx.backend.clone();
    let mut items = vec![
        NavRow::new(IconName::Disk, t!("dns-history-save"))
            .trailing(Trailing::Toggle {
                on: recording,
                locked: false,
            })
            .on_press(move || {
                let future = backend.set_dns_history_recording(!recording);
                detach(async move {
                    match future.await {
                        Ok(()) => {
                            loader.reload();
                            store.snack(Snack::success(
                                "dns-history",
                                if recording {
                                    t!("dns-history-saving-off")
                                } else {
                                    t!("dns-history-saving-on")
                                },
                            ));
                        }
                        Err(e) => store.snack(Snack::error(
                            "dns-history",
                            t!("dns-history-couldn-t-change", e = e),
                        )),
                    }
                });
            })
            .into_element(),
    ];
    if recording && history.total > 0 {
        items.push(
            NavRow::new(IconName::Trash, t!("dns-history-clear"))
                .destructive()
                .on_press(move || confirm.set(true))
                .into_element(),
        );
    }
    vec![
        rows(p, items).into_element(),
        hint(t!("dns-history-only-here"), p).into_element(),
    ]
}

/// Asks before forgetting every blocked name.
fn clear_dialog(
    mut confirm: State<bool>,
    clearing: State<bool>,
    backend: &crate::backend::BackendHandle,
    store: Store,
    reload: impl Fn() + Clone + 'static,
) -> ConfirmDialog {
    let backend = backend.clone();
    ConfirmDialog {
        title: t!("dns-history-clear-title").into(),
        body: t!("dns-history-clear-body").into(),
        confirm: t!("dns-history-clear-confirm").into(),
        danger: true,
        busy: *clearing.read(),
        on_confirm: Action::new(move || {
            let reload = reload.clone();
            run(clearing, backend.clear_dns_history(), move |result| {
                confirm.set(false);
                match result {
                    Ok(()) => {
                        reload();
                        store.snack(Snack::success("dns-history", t!("dns-history-cleared")));
                    }
                    Err(e) => store.snack(Snack::error(
                        "dns-history",
                        t!("dns-history-couldn-t-clear", e = e),
                    )),
                }
            });
        }),
        on_cancel: Action::new(move || confirm.set(false)),
    }
}

/// One blocked name; offers to ask for it where someone can be asked.
fn blocked_row(name: &BlockedDomain, unblock: Unblock<'_>, clock: &Clock) -> Element {
    let subject = AskSubject::Domain(name.domain.clone());
    let asked = waiting(unblock.mine, &subject);
    BlockedRow {
        domain: name.domain.clone(),
        detail: sentence(&[
            if asked {
                t!("asks-already").to_owned()
            } else {
                t!("dns-history-times", n = name.count)
            },
            blocked_by(&name.blocked_by),
            name.until
                .map_or_else(String::new, |until| clock.until(until)),
        ]),
        when: name.when.to_string(),
        reason: name.reason.clone(),
        action: unblock
            .asking
            .filter(|_| !asked && name.asks)
            .map(|mut asking| Action::new(move || asking.set(Some(subject.clone())))),
    }
    .into_element()
}

/// What blocked a name, as the row says it.
fn blocked_by(by: &BlockedBy) -> String {
    match by {
        BlockedBy::List(host) => host.clone(),
        BlockedBy::Local => t!("dns-history-local-rule").to_owned(),
    }
}

/// "Ver todo": every recorded name, searchable, 50 at a time.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsHistoryScreen;

impl Component for DnsHistoryScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let history = use_live_load(|b| b.dns_history());
        let query = use_state(String::new);
        let mut shown = use_state(|| PAGE);
        let confirm = use_state(|| false);
        let clearing = use_state(|| false);
        let q = query.read().trim().to_lowercase();
        let asking = use_state(|| None::<AskSubject>);
        let mine = use_my_asks();
        let unblock = Unblock::of(&backend, asking, &mine);
        let body = loaded(
            &history.state.read(),
            p,
            move || history.reload(),
            |history| {
                if !history.recording {
                    return vec![hint(t!("dns-history-off-hint"), p).into_element()];
                }
                if history.names.is_empty() {
                    return vec![
                        EmptyState::new(
                            IconName::Filter,
                            t!("dns-history-empty-title"),
                            t!("dns-history-empty-body"),
                        )
                        .into_element(),
                    ];
                }
                let matches: Vec<&BlockedDomain> = history
                    .names
                    .iter()
                    .filter(|name| q.is_empty() || name.domain.contains(&q))
                    .collect();
                let mut out =
                    vec![SearchField::new(query, t!("dns-history-search")).into_element()];
                if matches.is_empty() {
                    out.push(
                        EmptyState::new(
                            IconName::Search,
                            t!("dns-history-no-match", q = query.read()),
                            t!("dns-history-try-another"),
                        )
                        .into_element(),
                    );
                    return out;
                }
                let total = matches.len();
                let limit = *shown.read();
                let items = matches
                    .into_iter()
                    .take(limit)
                    .map(|name| blocked_row(name, unblock, &backend.clock()))
                    .collect();
                out.push(rows(p, items).into_element());
                out.push(
                    hint(
                        t!("dns-history-count", shown = limit.min(total), total = total),
                        p,
                    )
                    .into_element(),
                );
                if total > limit {
                    out.push(
                        Btn::new(t!("dns-history-show-more"))
                            .secondary()
                            .fill()
                            .on_press(move || shown.set(limit + PAGE))
                            .into_element(),
                    );
                }
                out.push(hint(t!("dns-history-only-here"), p).into_element());
                out
            },
        );
        let can_clear = history
            .state
            .read()
            .ready()
            .is_some_and(|h| h.recording && !h.names.is_empty());
        let mut confirm_open = confirm;
        let header = StackHeader::new(t!("dns-history-title"), store.back_action());
        let header = if can_clear {
            header.action(IconName::Trash, t!("dns-history-clear"), move || {
                confirm_open.set(true);
            })
        } else {
            header
        };
        page(header, body, None)
            .maybe(asking.read().is_some(), |r| r.child(AskSheet { asking }))
            .maybe(*confirm.read(), |r| {
                r.child(clear_dialog(
                    confirm,
                    clearing,
                    &backend,
                    store,
                    move || {
                        history.reload();
                    },
                ))
            })
    }
}

#[derive(Clone, PartialEq)]
struct BlockedRow {
    domain: String,
    /// "12 veces, lists.acme.example".
    detail: String,
    when: String,
    /// Why the organization blocks it; may be empty.
    reason: String,
    /// Asks for the domain to be unblocked; `None` when nobody can be asked
    /// from the app.
    action: Option<Action>,
}

impl Component for BlockedRow {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        let el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(10.)
            .width(Size::fill())
            .height(Size::px(
                if look.form.is_phone() { 52. } else { 48. }
                    + crate::ui::kit::grow(13.)
                    + crate::ui::kit::grow(12.)
                    + if self.reason.is_empty() {
                        0.
                    } else {
                        16. + crate::ui::kit::grow(12.)
                    },
            ))
            .padding((0., 12.))
            .background(if hovered { p.sunken } else { p.surface })
            .a11y_alt(if self.action.is_some() {
                t!(
                    "dns-ask-for-it-to-be-allowed",
                    domain = self.domain,
                    detail = sentence(&[self.when.clone(), self.detail.clone()])
                )
            } else {
                sentence(&[self.domain.clone(), self.when.clone(), self.detail.clone()])
            })
            .maybe(state.keyboard_focused(), |r| {
                r.shadow(Shadow::new().inset().spread(2.).color(p.focus))
            })
            .child(crate::ui::icons::Icon::new(IconName::Ban, 14., p.status_blocked).stroke(2.5))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .child(line(self.domain.clone(), 14., 400, p.ink))
                    .child(line(self.detail.clone(), 12., 400, p.ink_subtle))
                    .maybe(!self.reason.is_empty(), |r| {
                        r.child(line(self.reason.clone(), 12., 400, p.ink_muted))
                    }),
            )
            .child(line(self.when.clone(), 12., 400, p.ink_subtle));
        interactive(
            el,
            state,
            self.action.is_some(),
            AccessibilityRole::Button,
            self.action.clone(),
        )
    }
}
