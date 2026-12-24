//! What the rule editor opens: lists, names and the end.

use acequia_i18n::t;
use freya::prelude::*;

use super::super::dns_lists::{PHONE_RULES, list_icon, state_text};
use super::super::rules::parse_time;
use super::super::{loaded, page};
use crate::backend::{DNS_RULE_LISTS_MAX, DNS_RULE_NAMES_MAX, DnsList, Effect, domain_of};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Btn, EmptyState, FieldMessage, NavRow, RadioGroup, RadioOption, ResultEnd, ResultRow, Snack,
    StackHeader, TextField, Trailing, action_bar, card, hint, keyed, rows, section,
};
use crate::ui::nav::Route;
use crate::ui::store::{Store, use_backend, use_load, use_store};
use crate::ui::theme::{Palette, use_look};

fn done(store: Store, p: Palette) -> Element {
    action_bar(
        None,
        vec![
            Btn::new(t!("pickers-done"))
                .fill()
                .on_press(move || store.back())
                .into_element(),
        ],
        p,
    )
    .into_element()
}

/// The lists a rule names, and public encrypted DNS.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsRuleListsScreen;

impl Component for DnsRuleListsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let lists = use_load(|b| b.dns_lists());
        let mut draft = store.dns.rule;
        let rule = draft.read().rule.clone();
        let mut body = loaded(
            &lists.state.read(),
            p,
            move || lists.reload(),
            |found| {
                if found.is_empty() {
                    return vec![
                        EmptyState::new(
                            IconName::Filter,
                            t!("dns-lists-none"),
                            t!("dns-lists-none-body"),
                        )
                        .button(t!("dns-lists-add"), IconName::Plus, move || {
                            store.go(Route::AddDnsList);
                        })
                        .into_element(),
                    ];
                }
                let chosen = |list: &&DnsList| rule.lists.contains(&list.id);
                let items = found
                    .iter()
                    .map(|list| {
                        let id = list.id;
                        let on = chosen(&list);
                        let (icon, tone) = list_icon(list);
                        keyed(
                            id.to_string(),
                            ResultRow::new(icon, list.spec.name.clone(), state_text(list))
                                .tone(tone)
                                .end(ResultEnd::Toggle(on))
                                .on_press(move || {
                                    let mut draft = draft.write();
                                    let lists = &mut draft.rule.lists;
                                    if on {
                                        lists.retain(|other| *other != id);
                                    } else if lists.len() >= DNS_RULE_LISTS_MAX {
                                        store.snack(Snack::error(
                                            "dns-lists",
                                            t!(
                                                "dns-rules-too-many-lists",
                                                max = DNS_RULE_LISTS_MAX
                                            ),
                                        ));
                                    } else {
                                        lists.push(id);
                                    }
                                }),
                        )
                    })
                    .collect();
                let mut out = vec![rows(p, items).into_element()];
                let total: u64 = found.iter().filter(chosen).filter_map(|l| l.rules).sum();
                if total > PHONE_RULES {
                    out.push(hint(t!("dns-lists-too-big-for-phones"), p).into_element());
                }
                out
            },
        );
        if rule.effect == Effect::Block {
            let on = rule.block_doh;
            body.push(
                rows(
                    p,
                    vec![
                        NavRow::new(IconName::Lock, t!("dns-lists-block-doh"))
                            .trailing(Trailing::Toggle { on, locked: false })
                            .on_press(move || draft.write().rule.block_doh = !on)
                            .into_element(),
                    ],
                )
                .into_element(),
            );
            body.push(hint(t!("dns-lists-block-doh-hint"), p).into_element());
        } else {
            body.push(hint(t!("dns-rules-allows-lists"), p).into_element());
        }
        page(
            StackHeader::new(t!("dns-rules-lists"), store.back_action()),
            body,
            Some(done(store, p)),
        )
    }
}

/// The names a rule holds itself.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsRuleNamesScreen;

impl Component for DnsRuleNamesScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut draft = store.dns.rule;
        let mut typed = use_state(String::new);
        let mut error = use_state(|| None::<String>);
        let names = draft.read().rule.names.clone();
        // Several can be pasted at once.
        let mut add = move || {
            let written = typed.peek().clone();
            let mut found = Vec::new();
            for word in written
                .split([',', ';', ' ', '\n', '\t'])
                .filter(|w| !w.is_empty())
            {
                let Some(name) = domain_of(word) else {
                    error.set(Some(t!("dns-rules-not-a-domain", name = word)));
                    return false;
                };
                found.push(name);
            }
            let mut names = draft.peek().rule.names.clone();
            names.extend(found);
            names.sort();
            names.dedup();
            if names.len() > DNS_RULE_NAMES_MAX {
                error.set(Some(t!(
                    "dns-rules-too-many-names",
                    max = DNS_RULE_NAMES_MAX
                )));
                return false;
            }
            draft.write().rule.names = names;
            typed.set(String::new());
            error.set(None);
            true
        };
        let mut body = vec![
            rect()
                .horizontal()
                .content(Content::flex())
                .cross_align(Alignment::start())
                .width(Size::fill())
                .spacing(8.)
                .child(
                    rect().width(Size::flex(1.)).child(
                        TextField::new(typed)
                            .placeholder("youtube.com")
                            .auto_focus()
                            .on_submit(move || {
                                add();
                            }),
                    ),
                )
                .child(Btn::new(t!("pickers-add")).secondary().on_press(move || {
                    add();
                }))
                .into_element(),
            match error.read().clone() {
                Some(error) => FieldMessage::error(error).into_element(),
                None => hint(t!("dns-rules-with-subdomains"), p).into_element(),
            },
        ];
        if !names.is_empty() {
            let items = names
                .iter()
                .map(|name| {
                    let removed = name.clone();
                    keyed(
                        name.clone(),
                        ResultRow::new(IconName::Globe, name.clone(), "")
                            .end(ResultEnd::Remove)
                            .on_press(move || {
                                draft.write().rule.names.retain(|other| *other != removed);
                            }),
                    )
                })
                .collect();
            body.push(rows(p, items).into_element());
        }
        page(
            StackHeader::new(t!("dns-rules-domains"), store.back_action()),
            body,
            Some(
                action_bar(
                    None,
                    vec![
                        Btn::new(t!("pickers-done"))
                            .fill()
                            // What was typed and not added counts too.
                            .on_press(move || {
                                if add() {
                                    store.back();
                                }
                            })
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// How long something is allowed or blocked for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum For {
    Hour,
    Today,
    Week,
}

impl For {
    pub const ALL: [Self; 3] = [Self::Hour, Self::Today, Self::Week];

    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Hour => t!("dns-rules-one-hour"),
            Self::Today => t!("dns-rules-today"),
            Self::Week => t!("dns-rules-seven-days"),
        }
    }

    /// When it is over, in Unix seconds.
    #[must_use]
    pub fn end(self, clock: &crate::backend::clock::Clock) -> i64 {
        match self {
            Self::Hour => clock.now() + 3_600,
            Self::Today => clock.end_of_today(),
            Self::Week => clock.now() + 7 * 86_400,
        }
    }
}

/// What the end picker has chosen.
#[derive(Clone, Copy, PartialEq, Eq)]
enum End {
    Never,
    In(For),
    Date,
}

/// "Hasta": never, in a while, or a date.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsRuleUntilScreen;

impl Component for DnsRuleUntilScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let clock = backend.clock();
        let mut draft = store.dns.rule;
        let saved = draft.peek().rule.until;
        let mut chosen = use_state(move || {
            if saved.is_some() {
                End::Date
            } else {
                End::Never
            }
        });
        let start = clock.written(saved.unwrap_or_else(|| For::Week.end(&clock)));
        let date = {
            let start = start.0.clone();
            use_state(move || start)
        };
        let time = use_state(move || start.1);
        let current = *chosen.read();
        let there = clock.clone();
        let written = parse_time(&time.read()).and_then(|time| there.parse(&date.read(), time));
        let choose = {
            let clock = clock.clone();
            move |end: End| {
                chosen.set(end);
                if let End::In(length) = end {
                    draft.write().rule.until = Some(length.end(&clock));
                } else if end == End::Never {
                    draft.write().rule.until = None;
                }
            }
        };
        let mut options = RadioGroup::new(t!("dns-rules-until"));
        for (end, label) in std::iter::once((End::Never, t!("dns-rules-no-end")))
            .chain(For::ALL.map(|length| (End::In(length), length.label())))
            .chain([(End::Date, t!("dns-rules-a-date"))])
        {
            let mut choose = choose.clone();
            options = options
                .child(RadioOption::new(current == end, label).on_press(move || choose(end)));
        }
        let mut body = vec![
            card(p)
                .padding((14., 12., 0., 12.))
                .child(options)
                .into_element(),
        ];
        let past = written.is_some_and(|at| at <= clock.now());
        if current == End::Date {
            body.push(section(t!("dns-rules-a-date"), p).into_element());
            body.push(
                rect()
                    .horizontal()
                    .content(Content::flex())
                    .spacing(8.)
                    .width(Size::fill())
                    .child(
                        rect().width(Size::flex(1.)).child(
                            TextField::new(date)
                                .label(t!("dns-rules-day"))
                                .placeholder("2026-12-30"),
                        ),
                    )
                    .child(
                        rect().width(Size::flex(1.)).child(
                            TextField::new(time)
                                .label(t!("dns-rules-hour"))
                                .placeholder("18:00"),
                        ),
                    )
                    .into_element(),
            );
            if written.is_none() {
                body.push(FieldMessage::error(t!("dns-rules-write-date")).into_element());
            } else if past {
                body.push(FieldMessage::error(t!("dns-rules-already-over")).into_element());
            }
        }
        let until = match current {
            End::Never => None,
            End::In(_) => draft.read().rule.until,
            End::Date => written.filter(|_| !past),
        };
        if let Some(until) = until {
            body.push(hint(t!("dns-rules-ends", moment = clock.moment(until)), p).into_element());
        }
        let ready = current != End::Date || until.is_some();
        let bar = action_bar(
            None,
            vec![
                Btn::new(t!("pickers-done"))
                    .fill()
                    .enabled(ready)
                    .on_press(move || {
                        if current == End::Date {
                            draft.write().rule.until = until;
                        }
                        store.back();
                    })
                    .into_element(),
            ],
            p,
        );
        page(
            StackHeader::new(t!("dns-rules-until"), store.back_action()),
            body,
            Some(bar.into_element()),
        )
    }
}
