//! Change requests: P13 inbox, P14 review, P15 stale, P16 rejected / MP14.

use acequia_i18n::t;
use freya::prelude::*;

use super::super::{loaded, page, pair};
use super::Draft;
use crate::backend::{
    BackendError, Change, ChangeRequest, Feature, Mailbox, RequestDetail, RequestId, RequestStatus,
    RuleKind,
};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, Banner, Btn, CardMode, ChipItem, ChipTone, PillTone, RuleCard, Snack, StackHeader,
    TextField, Tone, action_bar, avatar, caps, card, diff, hint, interactive, line, modal, note,
    pill, stat_row, text, use_interaction,
};
use crate::ui::nav::Route;
use crate::ui::store::{Store, run, use_backend, use_load, use_store};
use crate::ui::theme::{Palette, use_look};

/// P13 Solicitudes de cambio.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RequestsScreen;

impl Component for RequestsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut mailbox = use_state(|| Mailbox::ToApprove);
        let current = *mailbox.read();
        let list = use_load(move |b| b.requests_list(*mailbox.read()));
        let to_approve = use_load(|b| b.requests_list(Mailbox::ToApprove));
        let mine = use_load(|b| b.requests_list(Mailbox::Mine));
        let n_approve = to_approve.state.read().ready().map_or(0, Vec::len);
        let n_mine = mine.state.read().ready().map_or(0, Vec::len);
        let mut chips = rect()
            .horizontal()
            .content(Content::wrap_spacing(6.))
            .spacing(6.)
            .width(Size::fill());
        for (m, label) in [
            (
                Mailbox::ToApprove,
                t!("requests-to-approve", n_approve = n_approve),
            ),
            (Mailbox::Mine, t!("requests-mine", n_mine = n_mine)),
            (Mailbox::Closed, t!("requests-closed").to_owned()),
        ] {
            chips = chips.child(
                ChipItem::new(label)
                    .tone(if current == m {
                        ChipTone::Selected
                    } else {
                        ChipTone::Outline
                    })
                    .on_press(move || mailbox.set(m)),
            );
        }
        let mut body = vec![chips.into_element()];
        body.extend(loaded(
            &list.state.read(),
            p,
            move || list.reload(),
            |items| {
                if items.is_empty() {
                    return vec![
                        crate::ui::kit::StateScreen::new(
                            crate::ui::kit::Art::Done,
                            t!("requests-no-requests-here"),
                            t!("requests-change-requests-you-need-to-review"),
                        )
                        .inline()
                        .into_element(),
                    ];
                }
                items
                    .iter()
                    .map(|r| {
                        RequestCard {
                            request: r.clone(),
                            action: Action::new({
                                let id = r.id;
                                move || store.go(Route::Request(id))
                            }),
                        }
                        .into_element()
                    })
                    .collect()
            },
        ));
        body.push(hint(t!("requests-each-request-is-single-change-it"), p).into_element());
        page(
            StackHeader::new(t!("requests-change-requests"), store.back_action()),
            body,
            None,
        )
    }
}

/// `RequestCard`: avatar, name, time, summary and pills; stale in amber.
#[derive(Clone, PartialEq)]
pub struct RequestCard {
    pub request: ChangeRequest,
    pub action: Action,
}

impl Component for RequestCard {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        let item = &self.request;
        let outdated = item.status == RequestStatus::Stale;
        let mut pills = rect().horizontal().spacing(6.);
        if item.gain > 0 {
            pills = pills.child(pill(
                &t!("requests-1-gains-access-gain-access", gain = item.gain),
                PillTone::Gain,
                p,
            ));
        }
        if item.lose > 0 {
            pills = pills.child(pill(
                &t!("requests-1-loses-access-lose-access", lose = item.lose),
                PillTone::Loss,
                p,
            ));
        } else {
            pills = pills.child(pill(t!("requests-nobody-loses"), PillTone::Neutral, p));
        }
        match item.status {
            RequestStatus::Stale => {
                pills = pills.child(pill(t!("requests-outdated"), PillTone::Wait, p));
            }
            RequestStatus::Rejected => {
                pills = pills.child(pill(t!("requests-rejected"), PillTone::Loss, p));
            }
            RequestStatus::Approved => {
                pills = pills.child(pill(t!("requests-approved"), PillTone::Gain, p));
            }
            RequestStatus::Expired => {
                pills = pills.child(pill(t!("requests-expired"), PillTone::Neutral, p));
            }
            RequestStatus::Withdrawn => {
                pills = pills.child(pill(t!("requests-withdrawn"), PillTone::Neutral, p));
            }
            RequestStatus::Pending => {}
        }
        let el = card(p)
            .padding(12.)
            .spacing(8.)
            .background(if hovered { p.sunken } else { p.surface })
            .maybe(outdated, |c| {
                c.border(
                    Border::new()
                        .width(1.)
                        .alignment(BorderAlignment::Inner)
                        .fill(p.status_connecting),
                )
            })
            .maybe(state.keyboard_focused(), |c| {
                c.shadow(p.focus_ring()).shadow(p.focus_gap())
            })
            .child(
                rect()
                    .horizontal()
                    .content(Content::flex())
                    .cross_align(Alignment::center())
                    .spacing(8.)
                    .child(avatar(&item.author_initials, 32., p))
                    .child(
                        rect()
                            .width(Size::flex(1.))
                            .child(line(item.author.clone(), 13., 600, p.ink))
                            .child(line(
                                capitalize(&item.when.to_string()),
                                12.,
                                400,
                                p.ink_subtle,
                            )),
                    )
                    .child(Icon::new(IconName::ChevronRight, 16., p.ink_subtle)),
            )
            .child(text(item.summary.clone(), 13., 400, p.ink).width(Size::fill()))
            .child(pills);
        interactive(
            el,
            state,
            true,
            AccessibilityRole::Link,
            Some(self.action.clone()),
        )
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    c.next().map_or_else(String::new, |f| {
        f.to_uppercase().collect::<String>() + c.as_str()
    })
}

/// P14 / P15 / P16 / MP14: one request.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RequestScreen {
    pub id: RequestId,
}

impl Component for RequestScreen {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let backend = use_backend();
        let id = self.id;
        let detail = use_load(move |b| b.request(id));
        let busy = use_state(|| false);
        // The author updated the request after it was opened: the decision
        // was refused and the screen shows the request as it is now.
        let changed = use_state(|| false);
        let mut rejecting = use_state(|| false);
        let reason = use_state(String::new);
        let ready = detail.state.read().ready().cloned();
        let title = ready.as_ref().map_or_else(String::new, |d| {
            if d.request.mine {
                t!("requests-my-request").to_owned()
            } else {
                t!(
                    "requests-request-from",
                    value = d.request.author.split_whitespace().next().unwrap_or("")
                )
            }
        });
        let body = loaded(
            &detail.state.read(),
            p,
            move || detail.reload(),
            |d| request_body(d, *changed.read(), p, store),
        );
        let revision = ready.as_ref().map_or(0, |d| d.revision);
        let bar = ready.as_ref().and_then(|d| {
            let backend = backend.clone();
            match (d.request.mine, d.request.status) {
                (false, RequestStatus::Pending) => Some(
                    action_bar(
                        None,
                        vec![
                            Btn::new(t!("requests-reject"))
                                .secondary()
                                .fill()
                                .on_press(move || rejecting.set(true))
                                .into_element(),
                            Btn::new(t!("requests-approve-and-apply"))
                                .fill()
                                .loading(*busy.read())
                                .on_press(move || {
                                    let future = backend.approve_request(id, revision);
                                    run(busy, future, move |r| {
                                        decided(
                                            store,
                                            changed,
                                            r.map(|v| {
                                                t!("requests-approved-and-applied-as-v", v = v)
                                            }),
                                        );
                                    });
                                })
                                .into_element(),
                        ],
                        p,
                    )
                    .into_element(),
                ),
                (false, RequestStatus::Stale) => {
                    let mut actions = vec![
                        Btn::new(t!("requests-reject"))
                            .secondary()
                            .fill()
                            .on_press(move || rejecting.set(true))
                            .into_element(),
                    ];
                    // Without a call to ask for it, the author learns the
                    // request went stale from the coordinator's notice.
                    if backend.offers(Feature::AskUpdate) {
                        actions.push(
                            Btn::new(t!("requests-ask-for-update"))
                                .fill()
                                .loading(*busy.read())
                                .on_press(move || {
                                    let future = backend.ask_update(id);
                                    run(busy, future, move |r| {
                                        decided(
                                            store,
                                            changed,
                                            r.map(|()| {
                                                t!("requests-you-asked-for-update").to_owned()
                                            }),
                                        );
                                    });
                                })
                                .into_element(),
                        );
                    }
                    Some(action_bar(None, actions, p).into_element())
                }
                (true, RequestStatus::Pending | RequestStatus::Stale) => {
                    let withdraw = backend;
                    let edit = match &d.change {
                        Change::RuleUpdate { before, after } if after.kind == RuleKind::Visual => {
                            Some(((**before).clone(), (**after).clone()))
                        }
                        _ => None,
                    };
                    let mut actions = vec![
                        Btn::new(t!("requests-withdraw"))
                            .secondary()
                            .fill()
                            .loading(*busy.read())
                            .on_press(move || {
                                let future = withdraw.withdraw_request(id);
                                run(busy, future, move |r| {
                                    decided(
                                        store,
                                        changed,
                                        r.map(|()| t!("requests-request-withdrawn").to_owned()),
                                    );
                                });
                            })
                            .into_element(),
                    ];
                    if let Some((before, after)) = edit {
                        actions.push(
                            Btn::new(t!("requests-edit"))
                                .fill()
                                .on_press(move || {
                                    let mut draft = store.draft;
                                    let mut next = Draft::edit(before.clone());
                                    next.rule = after.clone();
                                    next.request = Some(id);
                                    draft.set(next);
                                    store.go(Route::RuleEditor);
                                })
                                .into_element(),
                        );
                    }
                    Some(action_bar(None, actions, p).into_element())
                }
                _ => None,
            }
        });
        let reject_backend = backend;
        page(StackHeader::new(title, store.back_action()), body, bar).maybe(
            *rejecting.read(),
            |r| {
                let content = rect()
                    .width(Size::fill())
                    .spacing(16.)
                    .child(line(t!("requests-reject-this-request"), 16., 600, p.ink))
                    .child(
                        text(
                            t!("requests-requester-gets-reason-and-can-edit"),
                            14.,
                            400,
                            p.ink_muted,
                        )
                        .width(Size::fill()),
                    )
                    .child(
                        TextField::new(reason)
                            .label(t!("requests-reason-optional"))
                            .placeholder(t!("requests-for-example-i-d-rather-open")),
                    )
                    .child(pair(
                        Btn::new(t!("requests-cancel"))
                            .secondary()
                            .on_press(move || rejecting.set(false)),
                        Btn::new(t!("requests-reject"))
                            .danger()
                            .loading(*busy.read())
                            .on_press(move || {
                                let future = reject_backend.reject_request(
                                    id,
                                    revision,
                                    reason.read().clone(),
                                );
                                run(busy, future, move |r| {
                                    rejecting.set(false);
                                    decided(
                                        store,
                                        changed,
                                        r.map(|()| t!("requests-request-rejected").to_owned()),
                                    );
                                });
                            }),
                    ));
                r.child(modal(
                    p,
                    look.form.is_phone(),
                    Action::new(move || rejecting.set(false)),
                    content.into_element(),
                ))
            },
        )
    }
}

fn decided(store: Store, mut changed: State<bool>, result: Result<String, BackendError>) {
    match result {
        Ok(message) => {
            store.bump();
            store.back();
            store.snack(Snack::success("request", message));
        }
        Err(BackendError::RequestChanged { .. }) => {
            changed.set(true);
            store.bump();
        }
        Err(BackendError::StaleBase { current }) => {
            store.bump();
            store.snack(Snack::error(
                "request",
                t!("requests-rule-changed-in-v-it-can", current = current),
            ));
        }
        Err(e) => store.snack(Snack::error(
            "request",
            t!("requests-couldn-t-decide", e = e),
        )),
    }
}

fn request_body(d: &RequestDetail, changed: bool, p: Palette, store: Store) -> Vec<Element> {
    let mut out = Vec::new();
    if changed
        && matches!(
            d.request.status,
            RequestStatus::Pending | RequestStatus::Stale
        )
    {
        let first = d.request.author.split_whitespace().next().unwrap_or("");
        out.push(
            Banner::new(
                Tone::Warning,
                t!("requests-request-changed-while-you-were-reviewing"),
                t!("requests-updated-it-and-nothing-was-decided", first = first),
            )
            .into_element(),
        );
    }
    let rule = d.change.rule().cloned();
    if d.request.status == RequestStatus::Rejected {
        out.push(
            rect()
                .width(Size::fill())
                .padding(12.)
                .spacing(6.)
                .corner_radius(10.)
                .background(p.warning_subtle)
                .border(
                    Border::new()
                        .width(1.)
                        .alignment(BorderAlignment::Inner)
                        .fill(p.warning),
                )
                .child(
                    rect()
                        .horizontal()
                        .spacing(8.)
                        .cross_align(Alignment::center())
                        .child(Icon::new(IconName::X, 18., p.warning))
                        .child(line(t!("requests-rejected"), 15., 700, p.warning)),
                )
                .child(line(
                    d.decided_by.clone().unwrap_or_default(),
                    13.,
                    400,
                    p.ink,
                ))
                .into_element(),
        );
        if let Some(reason) = &d.reason {
            out.push(
                rect()
                    .width(Size::fill())
                    .padding(12.)
                    .spacing(4.)
                    .corner_radius(10.)
                    .background(p.sunken)
                    .child(line(t!("requests-reason"), 12., 600, p.ink_muted))
                    .child(text(reason.clone(), 13., 400, p.ink).width(Size::fill()))
                    .into_element(),
            );
        }
        if let Some(rule) = rule {
            out.push(
                RuleCard::new(rule.clone())
                    .mode(CardMode::Plain)
                    .note(t!("requests-what-you-asked-for"))
                    .into_element(),
            );
            let resend = rule;
            out.push(
                pair(
                    Btn::new(t!("requests-discard"))
                        .secondary()
                        .on_press(move || store.back()),
                    Btn::new(t!("requests-edit-and-resend")).on_press(move || {
                        let mut draft = store.draft;
                        draft.set(Draft::edit(resend.clone()));
                        store.go(Route::RuleEditor);
                    }),
                )
                .into_element(),
            );
        }
        return out;
    }
    if let Some(stale) = &d.stale {
        out.push(
            Banner::new(
                Tone::Warning,
                t!("requests-rule-changed-since-it-was-requested"),
                t!(
                    "requests-applied-v-which-also-edited-this",
                    by = stale.by,
                    version = stale.version
                ),
            )
            .action(t!("requests-see-v", version = stale.version), {
                let v = stale.version;
                move || store.go(Route::Version(v))
            })
            .into_element(),
        );
        for row in &d.diff {
            out.push(diff(&row.field, &row.before, &row.after, p).into_element());
        }
        out.push(
            diff(
                &stale.today.field,
                &stale.today.before,
                &stale.today.after,
                p,
            )
            .into_element(),
        );
        out.push(
            hint(
                t!(
                    "requests-if-v-had-changed-other-rules",
                    version = stale.version
                ),
                p,
            )
            .into_element(),
        );
        return out;
    }
    if !d.note.is_empty() {
        let first = d
            .request
            .author
            .split_whitespace()
            .next()
            .unwrap_or("")
            .to_owned();
        out.push(
            rect()
                .width(Size::fill())
                .padding(12.)
                .spacing(4.)
                .corner_radius(10.)
                .background(p.sunken)
                .child(line(
                    t!("requests-note-from", first = first),
                    12.,
                    600,
                    p.ink_muted,
                ))
                .child(text(d.note.clone(), 13., 400, p.ink).width(Size::fill()))
                .into_element(),
        );
    }
    if let Some(rule) = rule {
        out.push(RuleCard::new(rule).mode(CardMode::Editable).into_element());
    }
    for row in &d.diff {
        out.push(diff(&row.field, &row.before, &row.after, p).into_element());
    }
    out.push(caps(t!("requests-what-changes-if-you-approve-it"), p).into_element());
    let count = |n: u32| {
        if n == 0 {
            t!("requests-nobody").to_owned()
        } else {
            t!("count-devices", count = n)
        }
    };
    out.push(
        card(p)
            .padding(12.)
            .spacing(8.)
            .child(stat_row(
                t!("requests-gain-access"),
                count(d.impact.gain),
                if d.impact.gain > 0 { p.success } else { p.ink },
                p,
            ))
            .child(stat_row(
                t!("requests-lose-access"),
                count(d.impact.lose),
                if d.impact.lose > 0 { p.danger } else { p.ink },
                p,
            ))
            .child(stat_row(
                t!("requests-get-update"),
                count(d.impact.updated),
                p.ink,
                p,
            ))
            .into_element(),
    );
    out.push(
        note(
            &t!(
                "requests-calculated-on-current-version-v",
                current_version = d.current_version
            ),
            p,
        )
        .into_element(),
    );
    out
}
