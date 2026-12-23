//! Asking administrators to reach a device or for a blocked name (M12,
//! M14): the confirmation, what the person asked for, and the inbox of
//! whoever runs the network.

use acequia_i18n::t;
use freya::prelude::*;

use super::{loaded, page, pair, show_more};
use crate::backend::{Ask, AskBox, AskState, AskSubject, BackendError, Submitted, Target};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Action, Art, Banner, Btn, ChipItem, ChipTone, DetailRow, ListEnd, ListLead, ListRow, NavRow,
    Snack, StackHeader, StateScreen, TextField, Tone, action_bar, avatar, card, hint, line,
    modal_labelled, rows, section, sentence, text,
};
use crate::ui::nav::Route;
use crate::ui::screens::rules::Draft;
use crate::ui::store::{Store, run, use_backend, use_load, use_pages, use_store};
use crate::ui::theme::{Palette, use_look};

/// Whether `subject` waits for an answer among what the person asked for.
#[must_use]
pub fn waiting(mine: &[Ask], subject: &AskSubject) -> bool {
    mine.iter().any(|ask| {
        ask.state == AskState::Pending
            && match (&ask.subject, subject) {
                (AskSubject::Domain(a), AskSubject::Domain(b)) => a == b,
                (
                    AskSubject::Device(Target::Device { id: a, .. }),
                    AskSubject::Device(Target::Device { id: b, .. }),
                ) => a == b,
                _ => false,
            }
    })
}

/// The confirmation before asking: what is sent and who sees it, with an
/// optional reason. A sheet on phones, a dialog elsewhere.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AskSheet {
    /// What is asked for; emptied when it closes.
    pub asking: State<Option<AskSubject>>,
}

impl Component for AskSheet {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let backend = use_backend();
        let note = use_state(String::new);
        let busy = use_state(|| false);
        let mut asking = self.asking;
        let Some(subject) = asking.read().clone() else {
            return rect();
        };
        let (title, body) = match &subject {
            AskSubject::Device(device) => (
                t!("asks-ask-for-device", name = device.label()),
                t!("asks-device-goes-to-admins"),
            ),
            AskSubject::Domain(domain) => (
                t!("asks-ask-for-domain", domain = domain),
                t!("asks-domain-goes-to-admins"),
            ),
        };
        let content = rect()
            .width(Size::fill())
            .spacing(16.)
            .child(text(title.clone(), 16., 600, p.ink).width(Size::fill()))
            .child(text(body, 14., 400, p.ink_muted).width(Size::fill()))
            .child(
                TextField::new(note)
                    .label(t!("asks-why"))
                    .placeholder(t!("asks-why-example"))
                    .helper(t!("asks-why-helper")),
            )
            .child(pair(
                Btn::new(t!("kit-cancel"))
                    .secondary()
                    .on_press(move || asking.set(None)),
                Btn::new(t!("asks-send"))
                    .loading(*busy.read())
                    .on_press(move || {
                        let note = note.read().trim().to_owned();
                        let future = match &subject {
                            AskSubject::Device(Target::Device { id, .. }) => {
                                backend.request_access(*id, note)
                            }
                            // Only devices are asked for by target.
                            AskSubject::Device(_) => return,
                            AskSubject::Domain(domain) => {
                                backend.request_unblock(domain.clone(), note)
                            }
                        };
                        run(busy, future, move |result| {
                            asking.set(None);
                            store.snack(match result {
                                Ok(()) => {
                                    store.bump();
                                    Snack::success("ask", t!("asks-sent"))
                                        .action(t!("asks-see"), move || store.go(Route::MyAsks))
                                }
                                Err(e) => Snack::error("ask", t!("asks-couldn-t-send", e = e)),
                            });
                        });
                    }),
            ));
        rect().child(modal_labelled(
            p,
            look.form.is_phone(),
            title,
            Action::new(move || asking.set(None)),
            content.into_element(),
        ))
    }
}

fn state_chip(state: AskState) -> (&'static str, ChipTone) {
    match state {
        AskState::Pending => (t!("asks-pending"), ChipTone::Warning),
        AskState::Granted => (t!("asks-granted"), ChipTone::Info),
        AskState::Refused => (t!("asks-refused"), ChipTone::Danger),
    }
}

const fn subject_icon(subject: &AskSubject) -> IconName {
    match subject {
        AskSubject::Device(_) => IconName::Laptop,
        AskSubject::Domain(_) => IconName::Globe,
    }
}

/// What it is about, in words.
fn wanted(subject: &AskSubject) -> &'static str {
    match subject {
        AskSubject::Device(_) => t!("asks-reach-device"),
        AskSubject::Domain(_) => t!("asks-allow-domain"),
    }
}

/// Mis pedidos: what this person asked for and what came of it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MyAsksScreen;

impl Component for MyAsksScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let asks = use_pages(|b, shown: &[Ask]| b.asks(AskBox::Mine, shown.len()));
        let mut body = loaded(
            &asks.state.read(),
            p,
            move || asks.reload(),
            |page| {
                if page.items.is_empty() {
                    return vec![
                        StateScreen::new(
                            Art::Empty,
                            t!("asks-nothing-asked"),
                            t!("asks-nothing-asked-body"),
                        )
                        .into_element(),
                    ];
                }
                let items = page
                    .items
                    .iter()
                    .map(|ask| {
                        let (label, tone) = state_chip(ask.state);
                        let row = ListRow::new(
                            ListLead::Icon {
                                icon: subject_icon(&ask.subject),
                                accent: ask.state == AskState::Pending,
                            },
                            ask.subject.name(),
                        )
                        .line(sentence(&[
                            wanted(&ask.subject).to_owned(),
                            ask.when.to_string(),
                        ]))
                        .chip(label, tone);
                        if ask.reason.is_empty() {
                            row
                        } else {
                            row.line(t!("asks-they-said", reason = ask.reason))
                        }
                        .into_element()
                    })
                    .collect();
                vec![
                    rows(p, items).into_element(),
                    hint(t!("asks-who-answers"), p).into_element(),
                ]
            },
        );
        body.extend(show_more(asks));
        page(
            StackHeader::new(t!("asks-mine"), store.back_action()),
            body,
            None,
        )
    }
}

/// Pedidos de miembros: the inbox of whoever runs the network.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AsksScreen;

impl Component for AsksScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut mailbox = use_state(|| AskBox::Pending);
        let current = *mailbox.read();
        let asks = use_pages(move |b, shown: &[Ask]| b.asks(*mailbox.read(), shown.len()));
        let mut chips = rect()
            .horizontal()
            .content(Content::wrap_spacing(6.))
            .spacing(6.)
            .width(Size::fill());
        for (which, label) in [
            (AskBox::Pending, t!("asks-unanswered")),
            (AskBox::Answered, t!("asks-answered")),
        ] {
            chips = chips.child(
                ChipItem::new(label)
                    .tone(if current == which {
                        ChipTone::Selected
                    } else {
                        ChipTone::Outline
                    })
                    .on_press(move || mailbox.set(which)),
            );
        }
        let mut body = vec![chips.into_element()];
        body.extend(loaded(
            &asks.state.read(),
            p,
            move || asks.reload(),
            |page| {
                if page.items.is_empty() {
                    return vec![
                        StateScreen::new(
                            Art::Done,
                            t!("asks-none-here"),
                            t!("asks-none-here-body"),
                        )
                        .inline()
                        .into_element(),
                    ];
                }
                let items = page
                    .items
                    .iter()
                    .map(|ask| {
                        let opened = ask.clone();
                        let row = ListRow::new(
                            ListLead::Icon {
                                icon: subject_icon(&ask.subject),
                                accent: ask.state == AskState::Pending,
                            },
                            ask.subject.name(),
                        )
                        .line(sentence(&[ask.author.label(), ask.when.to_string()]))
                        .line(ask.note.clone())
                        .end(ListEnd::Chevron)
                        .on_press(move || store.go(Route::Ask(Box::new(opened.clone()))));
                        if ask.state == AskState::Pending {
                            row
                        } else {
                            let (label, tone) = state_chip(ask.state);
                            row.chip(label, tone)
                        }
                        .into_element()
                    })
                    .collect();
                vec![rows(p, items).into_element()]
            },
        ));
        body.extend(show_more(asks));
        body.push(hint(t!("asks-change-nothing"), p).into_element());
        page(
            StackHeader::new(t!("asks-members"), store.back_action()),
            body,
            None,
        )
    }
}

/// One ask: who, what and why, with the ways to give it.
#[derive(Clone, PartialEq, Eq)]
pub struct AskScreen {
    pub ask: Ask,
}

impl Component for AskScreen {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let backend = use_backend();
        let busy = use_state(|| false);
        let mut refusing = use_state(|| false);
        let reason = use_state(String::new);
        let ask = &self.ask;
        let decides = store
            .status
            .read()
            .as_ref()
            .and_then(|s| s.admin)
            .is_some_and(crate::backend::AdminRoles::can_change_rules);
        let pending = ask.state == AskState::Pending;
        let mut body = summary(ask, p);
        if pending && decides {
            body.extend(ways(ask, store, &backend, busy, p));
        } else if pending {
            body.push(hint(t!("asks-network-admins-answer"), p).into_element());
        }
        let id = ask.id;
        let answer = backend.clone();
        let bar = (pending && decides).then(|| {
            action_bar(
                None,
                vec![
                    Btn::new(t!("requests-reject"))
                        .secondary()
                        .fill()
                        .on_press(move || refusing.set(true))
                        .into_element(),
                    Btn::new(t!("asks-mark-done"))
                        .fill()
                        .loading(*busy.read())
                        .on_press(move || {
                            let future = answer.answer_ask(id, true, String::new());
                            run(busy, future, move |r| answered(store, r, true));
                        })
                        .into_element(),
                ],
                p,
            )
            .into_element()
        });
        let title = t!("asks-of", name = ask.author.label());
        page(StackHeader::new(title, store.back_action()), body, bar).maybe(*refusing.read(), |r| {
            let content = rect()
                .width(Size::fill())
                .spacing(16.)
                .child(line(t!("asks-refuse"), 16., 600, p.ink))
                .child(
                    text(t!("asks-they-read-the-reason"), 14., 400, p.ink_muted)
                        .width(Size::fill()),
                )
                .child(TextField::new(reason).label(t!("requests-reason-optional")))
                .child(pair(
                    Btn::new(t!("kit-cancel"))
                        .secondary()
                        .on_press(move || refusing.set(false)),
                    Btn::new(t!("requests-reject"))
                        .danger()
                        .loading(*busy.read())
                        .on_press(move || {
                            let future =
                                backend.answer_ask(id, false, reason.read().trim().to_owned());
                            run(busy, future, move |r| {
                                refusing.set(false);
                                answered(store, r, false);
                            });
                        }),
                ));
            r.child(modal_labelled(
                p,
                look.form.is_phone(),
                t!("asks-refuse").to_owned(),
                Action::new(move || refusing.set(false)),
                content.into_element(),
            ))
        })
    }
}

/// Who asks, what for and, once answered, what they were told.
fn summary(ask: &Ask, p: Palette) -> Vec<Element> {
    let mut facts = vec![
        DetailRow::text(wanted(&ask.subject), ask.subject.name()).into_element(),
        DetailRow::text(t!("asks-from-device"), ask.from.clone()).into_element(),
    ];
    if ask.state != AskState::Pending {
        facts.push(DetailRow::text(t!("asks-answer"), state_chip(ask.state).0).into_element());
        if let Some(by) = &ask.decided_by {
            facts.push(DetailRow::text(t!("asks-answered-by"), by.clone()).into_element());
        }
    }
    let mut out = vec![
        card(p)
            .padding(12.)
            .spacing(10.)
            .child(
                rect()
                    .horizontal()
                    .content(Content::flex())
                    .cross_align(Alignment::center())
                    .spacing(10.)
                    .child(avatar(&ask.author_initials, 32., p))
                    .child(
                        rect()
                            .width(Size::flex(1.))
                            .child(line(ask.author.label(), 14., 600, p.ink))
                            .child(line(ask.when.to_string(), 12., 400, p.ink_subtle)),
                    ),
            )
            .child(
                text(
                    if ask.note.is_empty() {
                        t!("asks-no-reason").to_owned()
                    } else {
                        ask.note.clone()
                    },
                    14.,
                    400,
                    if ask.note.is_empty() {
                        p.ink_subtle
                    } else {
                        p.ink
                    },
                )
                .width(Size::fill()),
            )
            .into_element(),
        rows(p, facts).into_element(),
    ];
    if !ask.reason.is_empty() {
        out.push(hint(t!("asks-they-said", reason = ask.reason), p).into_element());
    }
    out
}

/// How to give it: a rule for a device, a group's allowed names for a
/// domain.
fn ways(
    ask: &Ask,
    store: Store,
    backend: &crate::backend::BackendHandle,
    busy: State<bool>,
    p: Palette,
) -> Vec<Element> {
    let mut out = vec![section(t!("asks-to-give-it"), p).into_element()];
    match &ask.subject {
        AskSubject::Device(device) => {
            let (who, reaches) = (ask.author.clone(), device.clone());
            out.push(
                rows(
                    p,
                    vec![
                        NavRow::new(IconName::Rules, t!("asks-create-rule"))
                            .on_press(move || {
                                let mut next = Draft::new_rule();
                                next.rule.who.any_of = vec![who.clone()];
                                next.rule.reaches.any_of = vec![reaches.clone()];
                                let mut draft = store.draft;
                                draft.set(next);
                                store.go(Route::RuleEditor);
                            })
                            .into_element(),
                    ],
                )
                .into_element(),
            );
            out.push(hint(t!("asks-then-mark-done"), p).into_element());
        }
        AskSubject::Domain(_) if ask.filtered_by.is_empty() => out.push(
            Banner::new(
                Tone::Info,
                t!("asks-no-group-filters"),
                t!("asks-no-group-filters-body"),
            )
            .into_element(),
        ),
        AskSubject::Domain(domain) => {
            let items = ask
                .filtered_by
                .iter()
                .map(|(group, name)| {
                    let (group, id) = (*group, ask.id);
                    let (domain, backend) = (domain.clone(), backend.clone());
                    let note = t!("asks-asked-by", name = ask.author.label());
                    NavRow::new(IconName::Users, t!("asks-allow-in", group = name))
                        .enabled(!*busy.read())
                        .on_press(move || {
                            let answer = backend.clone();
                            let future = backend.allow_domain(group, domain.clone(), note.clone());
                            // One step for the administrator: what applied
                            // at once is answered too.
                            let both: crate::backend::Pending<Submitted> = Box::pin(async move {
                                let submitted = future.await?;
                                if matches!(submitted, Submitted::Applied { .. }) {
                                    answer.answer_ask(id, true, String::new()).await?;
                                }
                                Ok(submitted)
                            });
                            run(busy, both, move |r| match r {
                                Ok(Submitted::Applied { .. }) => answered(store, Ok(()), true),
                                Ok(_) => {
                                    store.bump();
                                    store.snack(
                                        Snack::success("ask", t!("asks-waits-for-approval"))
                                            .action(t!("asks-see"), move || {
                                                store.go(Route::Requests);
                                            }),
                                    );
                                }
                                Err(e) => answered(store, Err(e), true),
                            });
                        })
                        .into_element()
                })
                .collect();
            out.push(rows(p, items).into_element());
            out.push(hint(t!("asks-allow-in-hint"), p).into_element());
        }
    }
    out
}

fn answered(store: Store, result: Result<(), BackendError>, granted: bool) {
    match result {
        Ok(()) => {
            store.bump();
            store.back();
            store.snack(Snack::success(
                "ask",
                if granted {
                    t!("asks-marked-done")
                } else {
                    t!("asks-marked-refused")
                },
            ));
        }
        Err(e) => {
            // Somebody else may have answered: the list says so.
            store.bump();
            store.snack(Snack::error("ask", t!("asks-couldn-t-answer", e = e)));
        }
    }
}

/// What this person asked for, read once for a screen that offers asking;
/// empty while the coordinator does not answer.
#[must_use]
pub fn use_my_asks() -> Vec<Ask> {
    let mine = use_load(|b| b.asks(AskBox::Mine, 0));
    mine.state
        .read()
        .ready()
        .map_or_else(Vec::new, |page| page.items.clone())
}
