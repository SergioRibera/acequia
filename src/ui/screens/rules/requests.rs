//! Change requests: P13 inbox, P14 review, P15 stale, P16 rejected / MP14.

use freya::prelude::*;

use super::super::{loaded, page, pair};
use super::Draft;
use crate::backend::{
    BackendError, Change, ChangeRequest, Feature, Mailbox, RequestDetail, RequestId, RequestStatus,
    RuleKind,
};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, Banner, Btn, CardMode, ChipItem, ChipTone, EmptyState, PillTone, RuleCard, Snack,
    StackHeader, TextField, Tone, action_bar, avatar, caps, card, diff, hint, interactive, line,
    modal, note, pill, stat_row, text, use_interaction,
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
            (Mailbox::ToApprove, format!("Para aprobar ({n_approve})")),
            (Mailbox::Mine, format!("Mías ({n_mine})")),
            (Mailbox::Closed, "Cerradas".to_owned()),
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
        body.extend(loaded(&list.state.read(), p, move || list.reload(), |items| {
            if items.is_empty() {
                return vec![EmptyState::new(IconName::Check, "No hay solicitudes acá", "Las solicitudes de cambio que te toque revisar aparecen en esta lista.").into_element()];
            }
            items.iter().map(|r| RequestCard { request: r.clone(), action: Action::new({ let id = r.id; move || store.go(Route::Request(id)) }) }.into_element()).collect()
        }));
        body.push(hint("Cada solicitud es un solo cambio. Se aprueba o rechaza entera, y vence a los 7 días.", p).into_element());
        page(
            StackHeader::new("Solicitudes de cambio", store.back_action()),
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
                &format!("{} ganan acceso", item.gain),
                PillTone::Gain,
                p,
            ));
        }
        if item.lose > 0 {
            pills = pills.child(pill(
                &format!("{} pierden acceso", item.lose),
                PillTone::Loss,
                p,
            ));
        } else {
            pills = pills.child(pill("Nadie pierde", PillTone::Neutral, p));
        }
        match item.status {
            RequestStatus::Stale => pills = pills.child(pill("Desactualizada", PillTone::Wait, p)),
            RequestStatus::Rejected => pills = pills.child(pill("Rechazada", PillTone::Loss, p)),
            RequestStatus::Approved => pills = pills.child(pill("Aprobada", PillTone::Gain, p)),
            RequestStatus::Expired => pills = pills.child(pill("Vencida", PillTone::Neutral, p)),
            RequestStatus::Withdrawn => pills = pills.child(pill("Retirada", PillTone::Neutral, p)),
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
            .maybe(state.keyboard_focused(), |c| c.shadow(p.focus_ring()))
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
                "Mi solicitud".to_owned()
            } else {
                format!(
                    "Solicitud de {}",
                    d.request.author.split_whitespace().next().unwrap_or("")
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
                            Btn::new("Rechazar")
                                .secondary()
                                .fill()
                                .on_press(move || rejecting.set(true))
                                .into_element(),
                            Btn::new("Aprobar y aplicar")
                                .fill()
                                .loading(*busy.read())
                                .on_press(move || {
                                    let future = backend.approve_request(id, revision);
                                    run(busy, future, move |r| {
                                        decided(
                                            store,
                                            changed,
                                            r.map(|v| format!("Aprobada y aplicada como v{v}")),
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
                        Btn::new("Rechazar")
                            .secondary()
                            .fill()
                            .on_press(move || rejecting.set(true))
                            .into_element(),
                    ];
                    // Without a call to ask for it, the author learns the
                    // request went stale from the coordinator's notice.
                    if backend.offers(Feature::AskUpdate) {
                        actions.push(
                            Btn::new("Pedir que la actualice")
                                .fill()
                                .loading(*busy.read())
                                .on_press(move || {
                                    let future = backend.ask_update(id);
                                    run(busy, future, move |r| {
                                        decided(
                                            store,
                                            changed,
                                            r.map(|()| "Le pediste que la actualice".to_owned()),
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
                        Btn::new("Retirar")
                            .secondary()
                            .fill()
                            .loading(*busy.read())
                            .on_press(move || {
                                let future = withdraw.withdraw_request(id);
                                run(busy, future, move |r| {
                                    decided(
                                        store,
                                        changed,
                                        r.map(|()| "Solicitud retirada".to_owned()),
                                    );
                                });
                            })
                            .into_element(),
                    ];
                    if let Some((before, after)) = edit {
                        actions.push(
                            Btn::new("Editar")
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
                    .child(line("¿Rechazar esta solicitud?", 16., 600, p.ink))
                    .child(
                        text(
                            "Quien la pidió recibe el motivo y puede editarla y reenviarla.",
                            14.,
                            400,
                            p.ink_muted,
                        )
                        .width(Size::fill()),
                    )
                    .child(
                        TextField::new(reason)
                            .label("Motivo (opcional)")
                            .placeholder("Por ejemplo, prefiero abrir solo 8080"),
                    )
                    .child(pair(
                        Btn::new("Cancelar")
                            .secondary()
                            .on_press(move || rejecting.set(false)),
                        Btn::new("Rechazar")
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
                                        r.map(|()| "Solicitud rechazada".to_owned()),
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
                format!("La regla cambió en v{current}; ya no se puede aprobar tal como está"),
            ));
        }
        Err(e) => store.snack(Snack::error("request", format!("No se pudo decidir: {e}"))),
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
                "La solicitud cambió mientras la revisabas",
                format!("{first} la actualizó y no se decidió nada. Esto es lo que pide ahora: revisalo antes de aprobar o rechazar."),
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
                        .child(line("Rechazada", 15., 700, p.warning)),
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
                    .child(line("Motivo", 12., 600, p.ink_muted))
                    .child(text(reason.clone(), 13., 400, p.ink).width(Size::fill()))
                    .into_element(),
            );
        }
        if let Some(rule) = rule {
            out.push(
                RuleCard::new(rule.clone())
                    .mode(CardMode::Plain)
                    .note("Lo que pediste")
                    .into_element(),
            );
            let resend = rule;
            out.push(
                pair(
                    Btn::new("Descartar")
                        .secondary()
                        .on_press(move || store.back()),
                    Btn::new("Editar y reenviar").on_press(move || {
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
            Banner::new(Tone::Warning, "La regla cambió desde que se pidió", format!("{} aplicó v{}, que también editó esta regla. No se puede aprobar tal como está.", stale.by, stale.version))
                .action(format!("Ver v{}", stale.version), {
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
        out.push(hint(format!("Si v{} hubiera cambiado otras reglas, la solicitud se recalcula sola y se puede aprobar.", stale.version), p).into_element());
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
                .child(line(format!("Nota de {first}"), 12., 600, p.ink_muted))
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
    out.push(caps("Qué cambia si la aprobás", p).into_element());
    let count = |n: u32| {
        if n == 0 {
            "Nadie".to_owned()
        } else {
            crate::ui::kit::count(n, "dispositivo", "dispositivos")
        }
    };
    out.push(
        card(p)
            .padding(12.)
            .spacing(8.)
            .child(stat_row(
                "Ganan acceso",
                count(d.impact.gain),
                if d.impact.gain > 0 { p.success } else { p.ink },
                p,
            ))
            .child(stat_row(
                "Pierden acceso",
                count(d.impact.lose),
                if d.impact.lose > 0 { p.danger } else { p.ink },
                p,
            ))
            .child(stat_row(
                "Reciben una actualización",
                count(d.impact.updated),
                p.ink,
                p,
            ))
            .into_element(),
    );
    out.push(
        note(
            &format!("Calculado sobre la versión actual, v{}.", d.current_version),
            p,
        )
        .into_element(),
    );
    out
}
