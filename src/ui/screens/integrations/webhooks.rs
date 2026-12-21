//! Webhooks: W01 to W14.

use freya::prelude::*;

use super::{SecretOf, Shown, Waiting, WebhookDraft, access, test_snack};
use crate::backend::{
    BackendError, Created, Delivery, DeliveryState, EventSelection, EventType, Field, NewWebhook,
    Paused, Submitted, Webhook, WebhookContent, WebhookId, delivery_error_text,
    delivery_state_text, event_sentence, subscribable_events, within,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Action, BadgeTone, Banner, Btn, ChipItem, ChipTone, ConfirmDialog, DetailRow, DetailValue,
    EmptyState, InviteLink, ListEnd, ListLead, ListRow, Mark, NavRow, PickKind, PickMode,
    PickerField, PickerRow, SecretField, SecretShow, Segmented, Snack, StackHeader, TextField,
    Tone, Trailing, caps, card, hint, keyed, line, mono, rows, stack_bar,
};
use crate::ui::nav::Route;
use crate::ui::screens::{loaded, page};
use crate::ui::shell::use_platform;
use crate::ui::store::{Store, detach, run, use_backend, use_load, use_store};
use crate::ui::theme::use_look;

fn events_phrase(events: &EventSelection) -> String {
    match events {
        EventSelection::All => "Todos los eventos".to_owned(),
        EventSelection::Only(kinds) if kinds.len() == 1 => "1 evento".to_owned(),
        EventSelection::Only(kinds) => format!("{} eventos", kinds.len()),
    }
}

const fn content_label(content: WebhookContent) -> &'static str {
    match content {
        WebhookContent::Identifiers => "Solo identificadores",
        WebhookContent::Full => "Detalles completos",
    }
}

/// The state chip of a webhook in lists (W02).
fn state_chip(w: &Webhook) -> Option<(String, ChipTone)> {
    match (w.paused, w.failing_since) {
        (Some(Paused::Failing | Paused::Gone), _) => {
            Some(("Pausado por fallos".into(), ChipTone::Danger))
        }
        (Some(Paused::Manual), _) => Some(("Pausado".into(), ChipTone::Filled)),
        (None, Some(since)) => Some((format!("Fallando {since}"), ChipTone::Danger)),
        (None, None) => None,
    }
}

/// Starts W03, empty or with `webhook`'s values to change them.
fn start_form(store: Store, webhook: Option<&Webhook>) {
    let draft = webhook.map_or_else(WebhookDraft::default, |w| WebhookDraft {
        editing: Some(w.id),
        all: w.events == EventSelection::All,
        events: match &w.events {
            EventSelection::All => Vec::new(),
            EventSelection::Only(kinds) => kinds.iter().copied().collect(),
        },
        content: w.content,
        enabled: w.paused.is_none(),
    });
    store.integrations.webhook_form(
        draft,
        webhook.map(|w| w.name.clone()).unwrap_or_default(),
        webhook.map(|w| w.url.clone()).unwrap_or_default(),
    );
    store.go(Route::WebhookForm);
}

/// Switches a webhook on or off from a list or its detail.
fn toggle(store: Store, backend: &crate::backend::BackendHandle, w: &Webhook) {
    let on = w.paused.is_some();
    let name = w.name.clone();
    let future = backend.set_webhook_enabled(w.id, on);
    detach(async move {
        match future.await {
            Ok(()) => {
                store.bump();
                store.snack(Snack::success(
                    "webhook",
                    if on {
                        format!("{name} activo")
                    } else {
                        format!("{name} pausado: los eventos no se guardan")
                    },
                ));
            }
            Err(e) => store.snack(Snack::error("webhook", format!("No se pudo cambiar: {e}"))),
        }
    });
}

/// W01 vacío, W02 lista.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WebhooksScreen;

impl Component for WebhooksScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let list = use_load(|b| b.webhooks());
        let a = access(store, false);
        let body = loaded(
            &list.state.read(),
            p,
            move || list.reload(),
            |list| {
                let mut out = Vec::new();
                if !a.owner {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            "Solo lectura",
                            "Ves los webhooks y sus entregas. Los propietarios los crean, pausan y borran.",
                        )
                        .into_element(),
                    );
                }
                if list.is_empty() {
                    let mut empty = EmptyState::new(
                        IconName::Webhook,
                        "Todavía no hay webhooks",
                        "Un webhook le avisa a otro sistema lo que pasa en la red: ingresos, aprobaciones, exit nodes. Cada aviso va firmado y nunca lleva direcciones ni secretos.",
                    );
                    if a.owner {
                        empty = empty.button("Nuevo webhook", IconName::Plus, move || {
                            start_form(store, None);
                        });
                    }
                    out.push(card(p).child(empty).into_element());
                    return out;
                }
                let items = list
                    .iter()
                    .map(|w| {
                        let id = w.id;
                        let mut row = ListRow::new(
                            ListLead::Icon {
                                icon: IconName::Webhook,
                                accent: w.paused.is_none() && w.failing_since.is_none(),
                            },
                            w.name.clone(),
                        )
                        .mono()
                        .line(format!("{}, {}", events_phrase(&w.events), w.host()))
                        .line(w.last_success.map_or_else(
                            || "Sin entregas todavía".to_owned(),
                            |at| format!("Última entrega {at}"),
                        ))
                        .on_press(move || store.go(Route::Webhook(id)));
                        if let Some((label, tone)) = state_chip(w) {
                            row = row.chip(label, tone);
                        }
                        if a.owner {
                            let backend = backend.clone();
                            let w = w.clone();
                            row = row.end(ListEnd::Switch {
                                on: w.paused.is_none(),
                                action: Action::new(move || toggle(store, &backend, &w)),
                            });
                        }
                        keyed(id.0, row)
                    })
                    .collect();
                out.push(rows(p, items).into_element());
                out
            },
        );
        let mut header = StackHeader::new("Webhooks", store.back_action());
        if a.owner {
            header = header.action(IconName::Plus, "Nuevo webhook", move || {
                start_form(store, None);
            });
        }
        page(header, body, None)
    }
}

/// What a webhook detail asks to confirm.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Confirm {
    Rotate,
    Delete,
}

/// W06 detalle, W10 prueba fallida, W11 pausado por fallos, W14 solo
/// lectura.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WebhookScreen {
    pub id: WebhookId,
}

impl Component for WebhookScreen {
    #[expect(
        clippy::too_many_lines,
        reason = "one board with its states and actions, read top to bottom"
    )]
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let platform = use_platform();
        let id = self.id;
        let data = use_load(move |b| b.webhook(id));
        let mut confirm = use_state(|| None::<Confirm>);
        let working = use_state(|| false);
        let testing = use_state(|| false);
        let claiming = use_state(|| false);
        let mut failed_test = use_state(|| None::<Delivery>);
        let a = access(store, false);
        let current = data.state.read().ready().cloned();
        let body = loaded(
            &data.state.read(),
            p,
            move || data.reload(),
            |w| {
                let mut out = Vec::new();
                match (w.paused, w.failing_since) {
                    (Some(Paused::Failing), _) => {
                        let banner = Banner::new(
                            Tone::Danger,
                            "Pausado por fallos",
                            format!(
                                "Falló durante 3 días. Los eventos se guardan: hay {} esperando{}.",
                                w.queued,
                                if w.dropped > 0 {
                                    format!(" y se descartaron {} por antiguos", w.dropped)
                                } else {
                                    String::new()
                                }
                            ),
                        );
                        out.push(if a.owner {
                            let backend = backend.clone();
                            let queued = w.queued;
                            banner
                                .action(format!("Reactivar y reenviar {queued}"), move || {
                                    let future = backend.resume_webhook(id);
                                    detach(async move {
                                        match future.await {
                                            Ok(n) => {
                                                store.bump();
                                                store.snack(Snack::success(
                                                    "webhook",
                                                    format!("Reactivado: se reenvían {n} eventos"),
                                                ));
                                            }
                                            Err(e) => store.snack(Snack::error(
                                                "webhook",
                                                format!("No se pudo reactivar: {e}"),
                                            )),
                                        }
                                    });
                                })
                                .into_element()
                        } else {
                            banner.into_element()
                        });
                    }
                    (Some(Paused::Gone), _) => out.push(
                        Banner::new(
                            Tone::Danger,
                            "El receptor respondió 410",
                            "Dijo que ya no existe, así que el webhook se pausó y no guarda eventos. Revisá la URL antes de reactivarlo.",
                        )
                        .into_element(),
                    ),
                    (_, Some(since)) => out.push(
                        Banner::new(
                            Tone::Warning,
                            format!("Falla desde {since}"),
                            "Los eventos se guardan y se reintentan. El acceso de nadie cambia.",
                        )
                        .action("Ver entregas", move || store.go(Route::Deliveries(id)))
                        .into_element(),
                    ),
                    _ => {}
                }
                if let Some(test) = failed_test.read().as_ref() {
                    let cause = match (test.status, test.error) {
                        (Some(status), _) => format!("Respondió {status}."),
                        (None, Some(error)) => format!("{}.", delivery_error_text(error)),
                        (None, None) => String::new(),
                    };
                    out.push(
                        Banner::new(
                            Tone::Danger,
                            "La prueba no se entregó",
                            format!(
                                "{cause} Las redirecciones no se siguen y el certificado tiene que ser válido."
                            ),
                        )
                        .into_element(),
                    );
                }
                if !a.owner {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            "Solo lectura",
                            "Ves su estado, eventos y entregas. Los propietarios lo pausan, prueban, rotan y borran.",
                        )
                        .into_element(),
                    );
                }
                if let Some(left) = w.secret_claim_left.filter(|_| w.mine) {
                    out.push(
                        Banner::new(
                            Tone::Success,
                            "Webhook aprobado",
                            format!(
                                "Podés ver su secreto de firma una vez en las próximas {} horas.",
                                (left / 3_600).max(1)
                            ),
                        )
                        .into_element(),
                    );
                    let backend = backend.clone();
                    let name = w.name.clone();
                    out.push(
                        SecretField::new(SecretShow::Reveal(
                            crate::backend::WEBHOOK_SECRET_PREFIX.to_owned(),
                        ))
                        .busy(*claiming.read())
                        .on_press(move || {
                            let name = name.clone();
                            run(
                                claiming,
                                backend.claim_webhook_secret(id),
                                move |r| match r {
                                    Ok(secret) => {
                                        store.bump();
                                        store.go(Route::SecretShown(Shown {
                                            of: SecretOf::Webhook(id),
                                            name,
                                            secret,
                                            details: Vec::new(),
                                        }));
                                    }
                                    Err(e) => store.snack(Snack::error(
                                        "webhook",
                                        format!("No se pudo mostrar: {e}"),
                                    )),
                                },
                            );
                        })
                        .into_element(),
                    );
                }
                let url = w.url.clone();
                let copier = platform.clone();
                out.push(
                    InviteLink::new(w.url.clone())
                        .on_copy(move || copier.copy(&url))
                        .into_element(),
                );
                let state_row = if a.owner {
                    let backend = backend.clone();
                    let w2 = w.clone();
                    NavRow::new(IconName::Power, "Activo")
                        .trailing(Trailing::Toggle {
                            on: w.paused.is_none(),
                            locked: false,
                        })
                        .on_press(move || toggle(store, &backend, &w2))
                        .into_element()
                } else {
                    let (label, tone) = match (w.paused, w.failing_since) {
                        (Some(_), _) => ("Pausado", BadgeTone::Warning),
                        (None, Some(_)) => ("Fallando", BadgeTone::Danger),
                        (None, None) => ("Activo", BadgeTone::Success),
                    };
                    DetailRow::new(
                        "Estado",
                        DetailValue::Badge {
                            label: label.into(),
                            icon: (tone == BadgeTone::Success).then_some(IconName::Check),
                            tone,
                        },
                    )
                    .into_element()
                };
                out.push(
                    rows(
                        p,
                        vec![
                            state_row,
                            DetailRow::text("Eventos", events_phrase(&w.events)).into_element(),
                            DetailRow::text("Contenido", content_label(w.content)).into_element(),
                            DetailRow::text("Secreto", format!("Creado {}", w.secret_age))
                                .into_element(),
                            DetailRow::new(
                                "Entregas en 24 h",
                                DetailValue::Link(format!(
                                    "{} entregadas, {} fallidas",
                                    w.succeeded_24h, w.failed_24h
                                )),
                            )
                            .on_press(move || store.go(Route::Deliveries(id)))
                            .into_element(),
                        ],
                    )
                    .into_element(),
                );
                if a.owner {
                    let w2 = w.clone();
                    out.push(
                        rows(
                            p,
                            vec![
                                NavRow::new(IconName::Pencil, "Cambiar URL, eventos o contenido")
                                    .on_press(move || start_form(store, Some(&w2)))
                                    .into_element(),
                                NavRow::new(IconName::Refresh, "Rotar el secreto")
                                    .on_press(move || confirm.set(Some(Confirm::Rotate)))
                                    .into_element(),
                                NavRow::new(IconName::Trash, "Borrar webhook")
                                    .destructive()
                                    .on_press(move || confirm.set(Some(Confirm::Delete)))
                                    .into_element(),
                            ],
                        )
                        .into_element(),
                    );
                } else {
                    out.push(
                        rows(
                            p,
                            vec![
                                NavRow::new(IconName::Activity, "Ver entregas")
                                    .on_press(move || store.go(Route::Deliveries(id)))
                                    .into_element(),
                            ],
                        )
                        .into_element(),
                    );
                }
                if let EventSelection::Only(kinds) = &w.events {
                    out.push(caps("Eventos", p).into_element());
                    out.push(
                        rows(p, kinds.iter().map(|k| event_row(*k, p)).collect()).into_element(),
                    );
                }
                out
            },
        );
        let test_bar = (a.owner && current.is_some()).then(|| {
            let backend = backend.clone();
            stack_bar(
                vec![
                    Btn::new("Enviar una prueba")
                        .secondary()
                        .icon(IconName::Send)
                        .fill()
                        .loading(*testing.read())
                        .on_press(move || {
                            failed_test.set(None);
                            run(testing, backend.test_webhook(id), move |r| {
                                if let Ok(d) = &r
                                    && !d.status.is_some_and(|s| (200..300).contains(&s))
                                {
                                    failed_test.set(Some(d.clone()));
                                }
                                store.snack(test_snack(r));
                            });
                        })
                        .into_element(),
                ],
                p,
            )
            .into_element()
        });
        let title = current
            .as_ref()
            .map_or_else(|| "Webhook".to_owned(), |w| w.name.clone());
        let ask = *confirm.read();
        let name = current.map(|w| w.name).unwrap_or_default();
        let backend = backend;
        page(StackHeader::new(title, store.back_action()), body, test_bar).map(ask, move |r, ask| {
            let backend = backend.clone();
            let name = name.clone();
            let (title, body, label) = match ask {
                Confirm::Rotate => (
                    format!("Rotar el secreto de {name}"),
                    "Se crea un secreto nuevo y se muestra una vez. Durante 24 horas las entregas llevan las dos firmas, para que el receptor cambie sin perder eventos.".to_owned(),
                    "Rotar",
                ),
                Confirm::Delete => (
                    format!("Borrar {name}"),
                    "Deja de recibir eventos y se borran sus entregas. Los eventos que esperaban no se envían. No se puede deshacer.".to_owned(),
                    "Borrar",
                ),
            };
            r.child(ConfirmDialog {
                title,
                body,
                confirm: label.into(),
                danger: ask == Confirm::Delete,
                busy: *working.read(),
                on_confirm: Action::new(move || {
                    let name = name.clone();
                    match ask {
                        Confirm::Rotate => {
                            run(working, backend.rotate_webhook_secret(id), move |r| {
                                confirm.set(None);
                                match r {
                                    Ok(secret) => {
                                        store.bump();
                                        store.go(Route::SecretShown(Shown {
                                            of: SecretOf::Webhook(id),
                                            name,
                                            secret,
                                            details: vec![(
                                                "El anterior".into(),
                                                "Firma 24 horas más".into(),
                                            )],
                                        }));
                                    }
                                    Err(e) => store.snack(Snack::error(
                                        "webhook",
                                        format!("No se pudo rotar: {e}"),
                                    )),
                                }
                            });
                        }
                        Confirm::Delete => {
                            run(working, backend.delete_webhook(id), move |r| {
                                confirm.set(None);
                                match r {
                                    Ok(()) => {
                                        store.bump();
                                        store.back();
                                        store.snack(Snack::success(
                                            "webhook",
                                            format!("{name} borrado"),
                                        ));
                                    }
                                    Err(e) => store.snack(Snack::error(
                                        "webhook",
                                        format!("No se pudo borrar: {e}"),
                                    )),
                                }
                            });
                        }
                    }
                }),
                on_cancel: Action::new(move || confirm.set(None)),
            })
        })
    }
}

fn event_row(kind: EventType, p: crate::ui::theme::Palette) -> Element {
    rect()
        .width(Size::fill())
        .padding((10., 12.))
        .spacing(2.)
        .child(mono(kind.as_str(), 13., p.ink).font_weight(500))
        .child(line(event_sentence(kind), 12., 400, p.ink_subtle))
        .into_element()
}

/// W03 Nuevo webhook (and changing one), W13 errores.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WebhookFormScreen;

impl Component for WebhookFormScreen {
    #[expect(
        clippy::too_many_lines,
        reason = "one form: name, URL, events, content, active"
    )]
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let drafts = store.integrations;
        let mut draft = drafts.webhook;
        let d = draft.read().clone();
        let busy = use_state(|| false);
        let mut errors = use_state(Vec::<crate::backend::FieldError>::new);
        let error_of = |field: Field| {
            errors
                .read()
                .iter()
                .find(|e| e.field == field)
                .map(|e| e.message.clone())
        };
        let editing = d.editing;
        let mut resend = use_state(|| 0_u32);
        let submit = Action::new(move || {
            let d = draft.peek().clone();
            let name = drafts.webhook_name.peek().trim().to_owned();
            let webhook = NewWebhook {
                name: name.clone(),
                url: drafts.webhook_url.peek().trim().to_owned(),
                events: if d.all {
                    EventSelection::All
                } else {
                    EventSelection::Only(d.events.iter().copied().collect())
                },
                content: d.content,
                enabled: d.enabled,
            };
            if !d.all && d.events.is_empty() {
                errors.set(vec![crate::backend::FieldError {
                    field: Field::Events,
                    message: "Elegí al menos un evento.".into(),
                }]);
                return;
            }
            errors.set(Vec::new());
            let mut fail = move |e: BackendError| match e {
                BackendError::Invalid(found) => errors.set(found),
                e => store.snack(
                    Snack::error("webhook", format!("No se pudo guardar: {e}"))
                        .action("Reintentar", move || *resend.write() += 1),
                ),
            };
            if let Some(id) = d.editing {
                run(
                    busy,
                    backend.update_webhook(id, webhook, String::new()),
                    move |r| match r {
                        Ok(Submitted::Applied { .. } | Submitted::Updated { .. }) => {
                            store.bump();
                            store.back();
                            store.snack(Snack::success("webhook", "Cambios guardados"));
                        }
                        Ok(Submitted::Requested { .. }) => {
                            store.bump();
                            store.back();
                            store.go(Route::Waiting(Waiting {
                                webhook: true,
                                name,
                            }));
                        }
                        Err(e) => fail(e),
                    },
                );
            } else {
                run(
                    busy,
                    backend.create_webhook(webhook, String::new()),
                    move |r| match r {
                        Ok(Created::Shown { item, secret }) => {
                            store.bump();
                            let mut nav = store.nav;
                            nav.write().back_to(|r| matches!(r, Route::Webhooks));
                            nav.write().push(Route::SecretShown(Shown {
                                of: SecretOf::Webhook(item.id),
                                name: item.name.clone(),
                                secret,
                                details: vec![
                                    ("Eventos".into(), events_phrase(&item.events)),
                                    ("Contenido".into(), content_label(item.content).into()),
                                ],
                            }));
                        }
                        Ok(Created::Requested { .. }) => {
                            store.bump();
                            let mut nav = store.nav;
                            nav.write().back_to(|r| matches!(r, Route::Webhooks));
                            nav.write().push(Route::Waiting(Waiting {
                                webhook: true,
                                name,
                            }));
                        }
                        Err(e) => fail(e),
                    },
                );
            }
        });
        let mut events_field = PickerField::new("Eventos", "Elegir eventos")
            .count(if d.all {
                "Todos".to_owned()
            } else {
                match d.events.len() {
                    0 => String::new(),
                    1 => "1 elegido".to_owned(),
                    n => format!("{n} elegidos"),
                }
            })
            .helper("Solo se envía lo que elijas.")
            .error(error_of(Field::Events))
            .on_press(move || store.go(Route::PickWebhookEvents));
        if d.all {
            events_field = events_field.chosen("Todos los eventos", None);
        } else {
            for kind in &d.events {
                let kind = *kind;
                events_field = events_field.chosen(
                    kind.as_str(),
                    Some(Action::new(move || {
                        draft.write().events.retain(|k| *k != kind);
                    })),
                );
            }
        }
        let content_hint = match d.content {
            WebhookContent::Identifiers => {
                "Recomendado. Envía el tipo, la hora y los ids, sin nombres ni correos; el receptor lee los detalles con un token de API."
            }
            WebhookContent::Full => {
                "Incluye nombres de personas, dispositivos y grupos. Nunca direcciones, secretos ni enlaces de invitación."
            }
        };
        let mut body = vec![
            TextField::new(drafts.webhook_name)
                .label("Nombre")
                .placeholder("alertas-ops")
                .mono()
                .helper("Letras minúsculas, números y guiones.")
                .error(error_of(Field::Name))
                .into_element(),
            TextField::new(drafts.webhook_url)
                .label("URL")
                .placeholder("https://ops.acme.example/hooks/acequia")
                .mono()
                .helper(
                    "https:// a un servidor público, o la dirección de un dispositivo de la red.",
                )
                .error(error_of(Field::Url))
                .into_element(),
            events_field.into_element(),
            line("Contenido", 13., 500, p.ink_muted).into_element(),
            Segmented::new(
                &[
                    content_label(WebhookContent::Identifiers),
                    content_label(WebhookContent::Full),
                ],
                usize::from(d.content == WebhookContent::Full),
            )
            .on_select(move |i| {
                draft.write().content = if i == 0 {
                    WebhookContent::Identifiers
                } else {
                    WebhookContent::Full
                };
            })
            .into_element(),
            hint(content_hint, p).into_element(),
        ];
        if editing.is_none() {
            body.push(
                rows(
                    p,
                    vec![
                        NavRow::new(IconName::Power, "Activo desde ya")
                            .trailing(Trailing::Toggle {
                                on: d.enabled,
                                locked: false,
                            })
                            .on_press(move || {
                                let next = !draft.peek().enabled;
                                draft.write().enabled = next;
                            })
                            .into_element(),
                    ],
                )
                .into_element(),
            );
        }
        // "Reintentar" of W13 sends the form again: it kept its values.
        let again = submit.clone();
        use_side_effect(move || {
            if *resend.read() > 0 {
                again.call();
            }
        });
        let submit_bar = submit;
        page(
            StackHeader::new(
                if editing.is_some() {
                    "Cambiar webhook"
                } else {
                    "Nuevo webhook"
                },
                store.back_action(),
            ),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(if editing.is_some() {
                            "Guardar cambios"
                        } else {
                            "Crear webhook"
                        })
                        .fill()
                        .loading(*busy.read())
                        .on_press(move || submit_bar.call())
                        .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
    }
}

/// W04 Eventos del webhook.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PickEventsScreen;

impl Component for PickEventsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut draft = store.integrations.webhook;
        let initial = draft.read().clone();
        let mut all = use_state(move || initial.all);
        let initial = draft.read().events.clone();
        let mut chosen = use_state(move || initial);
        let every = subscribable_events();
        let picked = chosen.read().clone();
        let is_all = *all.read();
        let mut items = vec![
            PickerRow::new(
                PickMode::Multi(if is_all { Mark::On } else { Mark::Off }),
                PickKind::Event,
                "Todos los eventos",
            )
            .subtitle("También los que se agreguen más adelante")
            .on_press(move || {
                let next = !*all.peek();
                all.set(next);
            })
            .into_element(),
        ];
        for kind in every {
            let on = is_all || picked.contains(&kind);
            let mut row = PickerRow::new(
                PickMode::Multi(if on { Mark::On } else { Mark::Off }),
                PickKind::Event,
                kind.as_str(),
            )
            .subtitle(event_sentence(kind));
            if is_all {
                row = row.locked("Incluido en todos los eventos");
            } else {
                row = row.on_press(move || {
                    let mut c = chosen.write();
                    if let Some(i) = c.iter().position(|k| *k == kind) {
                        c.remove(i);
                    } else {
                        c.push(kind);
                    }
                });
            }
            items.push(keyed(kind.as_str(), row));
        }
        let label = if is_all {
            "Listo, todos".to_owned()
        } else {
            match picked.len() {
                0 => "Listo".to_owned(),
                1 => "Listo, 1 elegido".to_owned(),
                n => format!("Listo, {n} elegidos"),
            }
        };
        page(
            StackHeader::new("Eventos del webhook", store.back_action()),
            vec![rows(p, items).into_element()],
            Some(
                stack_bar(
                    vec![
                        Btn::new(label)
                            .fill()
                            .on_press(move || {
                                let mut events = chosen.peek().clone();
                                events.sort_unstable();
                                let mut d = draft.write();
                                d.all = *all.peek();
                                d.events = events;
                                drop(d);
                                store.back();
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

/// Filters of W07, in order.
const FILTERS: [(&str, Option<DeliveryState>); 4] = [
    ("Todas", None),
    ("Reintentando", Some(DeliveryState::Retrying)),
    ("Fallidas", Some(DeliveryState::Failed)),
    ("Entregadas", Some(DeliveryState::Succeeded)),
];

/// W07 Entregas.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeliveriesScreen {
    pub id: WebhookId,
}

impl Component for DeliveriesScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let id = self.id;
        let filter = use_state(|| None::<DeliveryState>);
        let list = use_load(move |b| b.webhook_deliveries(id, *filter.read()));
        let current = *filter.read();
        let mut chips = rect().horizontal().spacing(6.).width(Size::fill());
        for (label, state) in FILTERS {
            let mut filter = filter;
            chips = chips.child(
                ChipItem::new(label)
                    .tone(if current == state {
                        ChipTone::Selected
                    } else {
                        ChipTone::Outline
                    })
                    .on_press(move || filter.set(state)),
            );
        }
        let mut body = vec![chips.into_element()];
        body.extend(loaded(
            &list.state.read(),
            p,
            move || list.reload(),
            |list| {
                if list.is_empty() {
                    return vec![hint("No hay entregas con este filtro en los últimos 30 días.", p)
                        .into_element()];
                }
                vec![
                    rows(
                        p,
                        list.iter()
                            .map(|d| {
                                let delivery = d.id.clone();
                                let mut row = ListRow::new(ListLead::Status(d.status), d.event_type.as_str())
                                    .mono()
                                    .line(format!("Intento {} de 8, {}", d.attempt, d.at))
                                    .line(match (d.state, d.next_in) {
                                        (DeliveryState::Retrying, Some(s)) => {
                                            format!("Próximo intento {}", within(s))
                                        }
                                        _ => String::new(),
                                    })
                                    .on_press(move || {
                                        store.go(Route::Delivery {
                                            webhook: id,
                                            id: delivery.clone(),
                                        });
                                    });
                                if d.state != DeliveryState::Succeeded {
                                    row = row.chip(
                                        delivery_state_text(d.state),
                                        if d.state == DeliveryState::Retrying {
                                            ChipTone::Warning
                                        } else {
                                            ChipTone::Danger
                                        },
                                    );
                                }
                                keyed(d.id.clone(), row)
                            })
                            .collect(),
                    )
                    .into_element(),
                    hint("Las entregas se guardan 30 días. Cada una se intenta hasta 8 veces en unas 27 horas.", p)
                        .into_element(),
                ]
            },
        ));
        page(
            StackHeader::new("Entregas", store.back_action()),
            body,
            None,
        )
    }
}

/// W08 Entrega, detalle.
#[derive(Clone, PartialEq, Eq)]
pub struct DeliveryScreen {
    pub webhook: WebhookId,
    pub id: String,
}

impl Component for DeliveryScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let platform = use_platform();
        let webhook = self.webhook;
        let id = self.id.clone();
        let fetch_id = id.clone();
        let data = use_load(move |b| b.webhook_delivery(webhook, fetch_id.clone()));
        let busy = use_state(|| false);
        let a = access(store, false);
        let body = loaded(
            &data.state.read(),
            p,
            move || data.reload(),
            |d| {
                let (badge, tone) = match d.state {
                    DeliveryState::Succeeded => ("Entregada", BadgeTone::Success),
                    DeliveryState::Retrying => ("Reintentando", BadgeTone::Warning),
                    DeliveryState::Pending => ("Pendiente", BadgeTone::Neutral),
                    DeliveryState::Failed => ("Fallida", BadgeTone::Danger),
                    DeliveryState::Dropped => ("Descartada", BadgeTone::Danger),
                };
                let answer = match (d.status, d.error) {
                    (Some(status), _) => format!(
                        "{status}{}",
                        d.duration_ms
                            .map(|ms| format!(" en {ms} ms"))
                            .unwrap_or_default()
                    ),
                    (None, Some(error)) => delivery_error_text(error).to_owned(),
                    (None, None) => "Sin intentos todavía".to_owned(),
                };
                let copy_id = d.id.clone();
                let copier = platform.clone();
                let mut details = vec![
                    DetailRow::new(
                        "Estado",
                        DetailValue::Badge {
                            label: badge.into(),
                            icon: (tone == BadgeTone::Success).then_some(IconName::Check),
                            tone,
                        },
                    )
                    .into_element(),
                    DetailRow::new("Entrega", DetailValue::Copy(d.id.clone()))
                        .on_press(move || copier.copy(&copy_id))
                        .into_element(),
                    DetailRow::mono("Evento", d.event_type.as_str()).into_element(),
                    DetailRow::text("Intento", format!("{} de 8", d.attempt)).into_element(),
                    DetailRow::text("Respuesta", answer).into_element(),
                ];
                if let (DeliveryState::Retrying, Some(s)) = (d.state, d.next_in) {
                    details.push(DetailRow::text("Próximo intento", within(s)).into_element());
                }
                let mut out = vec![rows(p, details).into_element()];
                if !d.excerpt.is_empty() {
                    out.push(caps("Primer KB de la respuesta", p).into_element());
                    out.push(
                        card(p)
                            .child(
                                rect().width(Size::fill()).padding(12.).child(
                                    crate::ui::kit::text(d.excerpt.clone(), 12., 400, p.ink)
                                        .font_family(crate::ui::theme::MONO_FAMILY)
                                        .width(Size::fill()),
                                ),
                            )
                            .into_element(),
                    );
                }
                out.push(
                    hint(
                        "Cada intento lleva el mismo webhook-id: el receptor descarta duplicados con él.",
                        p,
                    )
                    .into_element(),
                );
                out
            },
        );
        let retryable =
            data.state.read().ready().is_some_and(|d| {
                matches!(d.state, DeliveryState::Retrying | DeliveryState::Failed)
            });
        let bar = (a.owner && retryable).then(|| {
            let id = id.clone();
            stack_bar(
                vec![
                    Btn::new("Reintentar ahora")
                        .fill()
                        .loading(*busy.read())
                        .on_press(move || {
                            run(
                                busy,
                                backend.retry_delivery(webhook, id.clone()),
                                move |r| match r {
                                    Ok(d) => {
                                        data.reload();
                                        store.snack(match d.status {
                                            Some(s) if (200..300).contains(&s) => Snack::success(
                                                "delivery",
                                                format!("Entregada: {s}"),
                                            ),
                                            _ => Snack::error("delivery", "Volvió a fallar"),
                                        });
                                    }
                                    Err(e) => store.snack(Snack::error(
                                        "delivery",
                                        format!("No se pudo reintentar: {e}"),
                                    )),
                                },
                            );
                        })
                        .into_element(),
                ],
                p,
            )
            .into_element()
        });
        page(StackHeader::new("Entrega", store.back_action()), body, bar)
    }
}
