//! Access rules (page 07): list, editor, review and approval. Pickers,
//! requests and the governance screens live in the submodules.

mod governance;
mod pickers;
mod requests;

pub use governance::*;
pub use pickers::*;
pub use requests::*;

use freya::prelude::*;

use super::{loaded, page, pair};
use crate::backend::mock::{describe_ports, describe_rule, describe_schedule};
use crate::backend::{
    Change, Effect, Field, FieldError, Preview, RequestId, Rule, RuleId, RuleKind, Selector,
    Submitted, Target, Warning,
};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, AddLink, Banner, Btn, ButtonKind, CardMode, ChipField, ConfirmDialog, EmptyState,
    FieldMessage, NavRow, OnSelect, PillTone, ResultEnd, ResultRow, RuleCard, SearchField,
    Segmented, Snack, StackHeader, Tag, TextField, TileTone, Tone, ValueField, action_bar, avatar,
    caps, card, diff, effect_tag, hint, keyed, lead, line, modal_sized, note, requirements, rows,
    stat_row, text,
};
use crate::ui::nav::Route;
use crate::ui::store::{Store, run, use_backend, use_load, use_store};
use crate::ui::theme::{Palette, use_look};

/// The rule being edited and the change on its way to review.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Draft {
    pub original: Option<Rule>,
    pub rule: Rule,
    pub show_errors: bool,
    /// A change that is not an edit (switch, undo, restore, delete).
    pub change: Option<Change>,
    /// Invite code kept while the phone asks for the VPN permission.
    pub pending_invite: Option<String>,
    /// The author's pending request this edit replaces, keeping it.
    pub request: Option<RequestId>,
}

impl Default for Draft {
    fn default() -> Self {
        Self::new_rule()
    }
}

impl Draft {
    #[must_use]
    pub fn new_rule() -> Self {
        Self {
            original: None,
            rule: Rule {
                id: RuleId(0),
                name: String::new(),
                description: String::new(),
                effect: Effect::Allow,
                enabled: true,
                who: Selector::default(),
                reaches: Selector::default(),
                ports: vec![],
                schedule: None,
                requires: vec![],
                kind: RuleKind::Visual,
                source: None,
                version: 0,
                devices: 0,
                pending: None,
                error: None,
                dns_profile: None,
            },
            show_errors: false,
            change: None,
            pending_invite: None,
            request: None,
        }
    }

    #[must_use]
    pub fn edit(rule: Rule) -> Self {
        Self {
            original: Some(rule.clone()),
            rule,
            ..Self::new_rule()
        }
    }

    /// The change Review shows and submits.
    #[must_use]
    pub fn change(&self) -> Change {
        if let Some(change) = &self.change {
            return change.clone();
        }
        let mut rule = self.rule.clone();
        if rule.name.is_empty() {
            rule.name = describe_rule(&rule);
        }
        match &self.original {
            Some(before) => Change::RuleUpdate {
                before: Box::new(before.clone()),
                after: Box::new(rule),
            },
            None => Change::RuleCreate(Box::new(rule)),
        }
    }

    /// Client-side mirror of the coordinator validation (contract 9.4).
    #[must_use]
    pub fn errors(&self) -> Vec<FieldError> {
        let rule = &self.rule;
        let mut errors = Vec::new();
        if rule.who.any_of.is_empty() {
            errors.push(FieldError {
                field: Field::Who,
                message: "Elegí al menos un grupo, persona o dispositivo.".into(),
            });
        }
        if rule.reaches.any_of.is_empty() && rule.dns_profile.is_none() {
            errors.push(FieldError {
                field: Field::Reaches,
                message: "Elegí al menos un destino.".into(),
            });
        }
        for target in &rule.reaches.any_of {
            if let Target::Missing { name } = target {
                errors.push(FieldError {
                    field: Field::Reaches,
                    message: format!("El grupo {name} ya no existe. Quitalo o elegí otro."),
                });
            }
        }
        for port in &rule.ports {
            if port.from == 0 || port.to > 65_535 {
                errors.push(FieldError {
                    field: Field::Ports,
                    message: format!(
                        "{} no es un puerto: van de 1 a 65535.",
                        port.to.max(port.from)
                    ),
                });
            } else if port.from > port.to {
                errors.push(FieldError {
                    field: Field::Ports,
                    message: "El rango va de menor a mayor, por ejemplo 8000-8100.".into(),
                });
            }
        }
        if rule
            .schedule
            .as_ref()
            .is_some_and(|s| !s.days.iter().any(|d| *d))
        {
            errors.push(FieldError {
                field: Field::Schedule,
                message: "Elegí al menos un día.".into(),
            });
        }
        errors
    }
}

fn error_for(errors: &[FieldError], field: Field) -> Option<String> {
    errors
        .iter()
        .find(|e| e.field == field)
        .map(|e| e.message.clone())
}

/// P01 / P02 / P29 / MP01: the rules list.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RulesScreen;

impl Component for RulesScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let query = use_state(String::new);
        let list = use_load(|b| b.rules_list(crate::backend::RuleFilter::All, String::new()));
        let mut approval = use_state(|| None::<(Change, Preview)>);
        let new_rule = move || {
            let mut draft = store.draft;
            draft.set(Draft::new_rule());
            store.go(Route::RuleEditor);
        };
        let q = query.read().to_lowercase();
        let read_only = list.state.read().ready().is_some_and(|l| l.read_only);
        let body = loaded(
            &list.state.read(),
            p,
            move || list.reload(),
            |l| {
                let mut out = Vec::new();
                if l.read_only {
                    out.push(
                    Banner::new(Tone::Info, "Solo lectura", "Con el rol Auditor podés ver, probar acceso y leer el historial. Para cambiar reglas hace falta el rol Admin de red.")
                        .action("Pedir el rol", move || store.go(Route::Roles))
                        .into_element(),
                );
                    out.push(
                        Btn::new("Probar acceso")
                            .secondary()
                            .fill()
                            .on_press(move || {
                                store.go(Route::CheckAccess {
                                    from: None,
                                    to: None,
                                });
                            })
                            .into_element(),
                    );
                } else {
                    let requests = l.requests_to_approve;
                    out.push(
                        pair(
                            Btn::new("Probar acceso").secondary().on_press(move || {
                                store.go(Route::CheckAccess {
                                    from: None,
                                    to: None,
                                });
                            }),
                            Btn::new(format!("Solicitudes ({requests})"))
                                .secondary()
                                .on_press(move || store.go(Route::Requests)),
                        )
                        .into_element(),
                    );
                }
                if l.rules.is_empty() {
                    out.push(EmptyState::new(IconName::Filter, "Todavía no hay reglas", "Todo está cerrado: ningún dispositivo llega a otro hasta que una regla lo permita.").into_element());
                    out.push(caps("Empezá con una plantilla", p).into_element());
                    out.push(templates(store, p).into_element());
                    out.push(
                        Btn::new("Crear regla desde cero")
                            .fill()
                            .on_press(new_rule)
                            .into_element(),
                    );
                    return out;
                }
                out.push(
                    SearchField::new(query, "Buscar reglas, grupos o personas").into_element(),
                );
                let matches: Vec<&Rule> = l
                    .rules
                    .iter()
                    .filter(|r| {
                        q.is_empty()
                            || describe_rule(r).to_lowercase().contains(&q)
                            || r.description.to_lowercase().contains(&q)
                    })
                    .collect();
                if matches.is_empty() {
                    out.push(
                        EmptyState::new(
                            IconName::Search,
                            format!("Nada coincide con {}", query.read()),
                            "Probá con un grupo, una persona o un dispositivo.",
                        )
                        .into_element(),
                    );
                    return out;
                }
                let blocks: Vec<&Rule> = matches
                    .iter()
                    .copied()
                    .filter(|r| r.effect == Effect::Block)
                    .collect();
                let allows: Vec<&Rule> = matches
                    .iter()
                    .copied()
                    .filter(|r| r.effect == Effect::Allow)
                    .collect();
                let card_for = |rule: &Rule| -> Element {
                    let key = rule.id.0;
                    let r = rule.clone();
                    let toggle_rule = rule.clone();
                    let backend = backend.clone();
                    let single = l.single_admin;
                    let mode = if l.read_only {
                        CardMode::ReadOnly
                    } else {
                        CardMode::Editable
                    };
                    let card = RuleCard::new(rule.clone())
                        .mode(mode)
                        .on_press(move || {
                            let mut draft = store.draft;
                            if r.kind == RuleKind::Advanced {
                                store.go(Route::AdvancedRule(r.id));
                            } else if r.dns_profile.is_some() {
                                store.go(Route::DnsGroup(crate::backend::GroupId(10)));
                            } else {
                                draft.set(Draft::edit(r.clone()));
                                store.go(Route::RuleEditor);
                            }
                        })
                        .on_toggle(move || {
                            let change = Change::RuleEnable {
                                rule: Box::new(toggle_rule.clone()),
                                enabled: !toggle_rule.enabled,
                            };
                            if single {
                                let mut draft = store.draft;
                                draft.write().change = Some(change);
                                store.go(Route::Review);
                            } else {
                                let future = backend.changes_preview(change.clone());
                                crate::ui::store::detach(async move {
                                    match future.await {
                                        Ok(preview) => approval.set(Some((change, preview))),
                                        Err(e) => store.snack(Snack::error(
                                            "preview",
                                            format!("No se pudo calcular el impacto: {e}"),
                                        )),
                                    }
                                });
                            }
                        });
                    keyed(key, card)
                };
                if !blocks.is_empty() {
                    out.push(caps("Bloqueos, siempre ganan", p).into_element());
                    out.extend(blocks.into_iter().map(card_for));
                }
                if !allows.is_empty() {
                    out.push(caps("Permisos, el orden no importa", p).into_element());
                    out.extend(allows.into_iter().take(80).map(card_for));
                }
                out.push(
                    Btn::new("Historial de reglas")
                        .ghost()
                        .fill()
                        .icon(IconName::Clock)
                        .on_press(move || store.go(Route::History))
                        .into_element(),
                );
                out
            },
        );
        let mut header = StackHeader::new("Reglas de acceso", store.back_action());
        if !read_only {
            header = header.action(IconName::Plus, "Nueva regla", new_rule);
        }
        page(header, body, None).maybe_child(approval.read().clone().map(|(change, preview)| {
            ApprovalModal {
                change,
                preview,
                on_done: Action::new(move || {
                    approval.set(None);
                    list.reload();
                }),
                on_cancel: Action::new(move || approval.set(None)),
            }
        }))
    }
}

fn templates(store: Store, p: Palette) -> Rect {
    let pick = move |rule: Rule| {
        move || {
            let mut draft = store.draft;
            let mut d = Draft::new_rule();
            d.rule = rule.clone();
            draft.set(d);
            store.go(Route::RuleEditor);
        }
    };
    let base = Draft::new_rule().rule;
    let own = Rule {
        who: Selector {
            any_of: vec![Target::Org {
                name: "acme.example".into(),
                devices: 312,
            }],
            except: vec![],
        },
        reaches: Selector {
            any_of: vec![Target::OwnDevices],
            except: vec![],
        },
        ..base.clone()
    };
    let admins = Rule {
        who: Selector {
            any_of: vec![Target::Group {
                id: crate::backend::GroupId(22),
                name: "admins".into(),
                people: 2,
                devices: 4,
            }],
            except: vec![],
        },
        reaches: Selector {
            any_of: vec![Target::Org {
                name: "acme.example".into(),
                devices: 312,
            }],
            except: vec![],
        },
        ..base.clone()
    };
    let team = Rule {
        ports: vec![
            crate::backend::PortRange {
                protocol: crate::backend::Protocol::Tcp,
                from: 22,
                to: 22,
            },
            crate::backend::PortRange {
                protocol: crate::backend::Protocol::Tcp,
                from: 443,
                to: 443,
            },
        ],
        ..base
    };
    rows(
        p,
        vec![
            ResultRow::new(
                IconName::User,
                "Cada persona a sus propios dispositivos",
                "Toda la organización puede acceder a sus propios dispositivos",
            )
            .tone(TileTone::Info)
            .on_press(pick(own))
            .into_element(),
            ResultRow::new(
                IconName::Shield,
                "Admins a toda la red",
                "admins puede acceder a toda la organización",
            )
            .tone(TileTone::Accent)
            .on_press(pick(admins))
            .into_element(),
            ResultRow::new(
                IconName::Server,
                "Un equipo a sus servidores",
                "Elegís el grupo y los servidores; SSH y HTTPS",
            )
            .on_press(pick(team))
            .into_element(),
        ],
    )
}

/// P03 / P09 / MP03 / A14: the one-column rule editor.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct EditorScreen;

impl Component for EditorScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut draft = store.draft;
        let d = draft.read().clone();
        let rule = &d.rule;
        let errors = if d.show_errors { d.errors() } else { vec![] };
        let blocked = !errors.is_empty();
        let mut confirm_delete = use_state(|| false);
        let editing = d.original.is_some();
        let unchanged = d.original.as_ref() == Some(&d.rule);
        let effect = usize::from(rule.effect == Effect::Block);
        let devices: u32 = rule.who.any_of.iter().map(target_devices).sum();
        let people: u32 = rule.who.any_of.iter().map(target_people).sum();
        let reach_devices: u32 = rule.reaches.any_of.iter().map(target_devices).sum();
        let chips_who: Vec<(Target, bool)> = rule
            .who
            .any_of
            .iter()
            .map(|t| (t.clone(), false))
            .chain(rule.who.except.iter().map(|t| (t.clone(), true)))
            .collect();
        let chips_reach: Vec<(Target, bool)> = rule
            .reaches
            .any_of
            .iter()
            .map(|t| (t.clone(), false))
            .collect();
        let who_count = rule.who.any_of.len();
        let mut body = vec![
            Segmented::new(&["Permitir", "Bloquear"], effect)
                .on_select(move |i| {
                    let mut d = draft.write();
                    d.rule.effect = if i == 1 { Effect::Block } else { Effect::Allow };
                    if i == 1 {
                        d.rule.ports.clear();
                        d.rule.requires.clear();
                    }
                })
                .into_element(),
        ];
        body.push(
            rect()
                .width(Size::fill())
                .spacing(6.)
                .child(
                    rect()
                        .horizontal()
                        .content(Content::flex())
                        .width(Size::fill())
                        .cross_align(Alignment::center())
                        .child(line("Quién", 13., 500, p.ink_muted).width(Size::flex(1.)))
                        .child(AddLink {
                            label: "Excepto".into(),
                            on_press: Action::new(move || {
                                store.go(Route::PickWho { except: true });
                            }),
                        }),
                )
                .child(ChipField {
                    chips: chips_who,
                    error: error_for(&errors, Field::Who).is_some(),
                    on_add: Action::new(move || store.go(Route::PickWho { except: false })),
                    on_remove: Some(OnSelect::new(move |i| {
                        let mut d = draft.write();
                        if i < who_count {
                            d.rule.who.any_of.remove(i);
                        } else {
                            d.rule.who.except.remove(i - who_count);
                        }
                    })),
                })
                .map(error_for(&errors, Field::Who), |r, e| {
                    r.child(FieldMessage::error(e))
                })
                .maybe(
                    error_for(&errors, Field::Who).is_none() && devices > 0,
                    |r| {
                        r.child(hint(
                            format!(
                                "{} de {}",
                                crate::ui::kit::count(devices, "dispositivo", "dispositivos"),
                                crate::ui::kit::count(people, "persona", "personas")
                            ),
                            p,
                        ))
                    },
                )
                .into_element(),
        );
        if rule.effect == Effect::Allow {
            body.push(
                ValueField {
                    label: "Requisitos del dispositivo".into(),
                    icon: IconName::ShieldCheck,
                    value: if rule.requires.is_empty() {
                        "Ninguno".into()
                    } else {
                        requirements(&rule.requires)
                    },
                    helper: (!rule.requires.is_empty())
                        .then(|| format!("3 de los {} no cumplen hoy", devices.max(3))),
                    helper_color: None,
                    on_press: Action::new(move || store.go(Route::PickPosture)),
                }
                .into_element(),
            );
        }
        body.push(
            rect()
                .width(Size::fill())
                .spacing(6.)
                .child(line("Puede acceder a", 13., 500, p.ink_muted))
                .child(ChipField {
                    chips: chips_reach,
                    error: error_for(&errors, Field::Reaches).is_some(),
                    on_add: Action::new(move || store.go(Route::PickReaches)),
                    on_remove: Some(OnSelect::new(move |i| {
                        draft.write().rule.reaches.any_of.remove(i);
                    })),
                })
                .map(error_for(&errors, Field::Reaches), |r, e| {
                    r.child(FieldMessage::error(e))
                })
                .maybe(
                    error_for(&errors, Field::Reaches).is_none() && reach_devices > 0,
                    |r| {
                        r.child(hint(
                            if reach_devices == 1 {
                                "1 dispositivo".to_owned()
                            } else {
                                format!("{reach_devices} dispositivos")
                            },
                            p,
                        ))
                    },
                )
                .into_element(),
        );
        if rule.effect == Effect::Allow {
            let port_error = error_for(&errors, Field::Ports);
            body.push(
                ValueField {
                    label: "Puertos".into(),
                    icon: IconName::Network,
                    value: describe_ports(&rule.ports),
                    helper: port_error.clone().or_else(|| {
                        rule.ports
                            .is_empty()
                            .then(|| "Si lo dejás vacío, todo el tráfico".to_owned())
                    }),
                    helper_color: port_error.map(|_| p.danger),
                    on_press: Action::new(move || store.go(Route::PickPorts)),
                }
                .into_element(),
            );
        }
        body.push(
            ValueField {
                label: "Cuándo".into(),
                icon: IconName::Clock,
                value: rule
                    .schedule
                    .as_ref()
                    .map_or_else(|| "Siempre".into(), describe_schedule),
                helper: rule
                    .schedule
                    .as_ref()
                    .map(|s| format!("Activa ahora, hasta las {}:{:02}", s.to.0, s.to.1)),
                helper_color: rule.schedule.as_ref().map(|_| p.success),
                on_press: Action::new(move || store.go(Route::PickSchedule)),
            }
            .into_element(),
        );
        let description = use_state(|| d.rule.description.clone());
        use_side_effect(move || {
            let text = description.read().clone();
            if draft.peek().rule.description != text {
                draft.write().rule.description = text;
            }
        });
        body.push(
            TextField::new(description)
                .label("Descripción")
                .helper("Para que otros admins entiendan para qué está")
                .into_element(),
        );
        if !errors.is_empty() {
            body.push(
                Banner::new(
                    Tone::Warning,
                    "Revisá los campos marcados",
                    "No se aplicó nada; tu borrador queda guardado mientras lo corregís.",
                )
                .into_element(),
            );
        } else if !rule.who.any_of.is_empty() && !rule.reaches.any_of.is_empty() {
            body.push(
                card(p)
                    .padding(12.)
                    .spacing(4.)
                    .child(line("En palabras", 12., 600, p.ink_subtle))
                    .child(text(sentence_of(rule), 13., 400, p.ink).width(Size::fill()))
                    .into_element(),
            );
        }
        if editing {
            body.push(
                NavRow::new(IconName::Trash, "Borrar regla")
                    .destructive()
                    .on_press(move || confirm_delete.set(true))
                    .into_element(),
            );
        }
        let review = move || {
            let mut d = draft.write();
            d.change = None;
            if d.errors().is_empty() {
                d.show_errors = false;
                drop(d);
                store.go(Route::Review);
            } else {
                d.show_errors = true;
            }
        };
        let bar = action_bar(
            None,
            vec![
                Btn::new("Probar")
                    .secondary()
                    .fill()
                    .enabled(!blocked)
                    .on_press(move || {
                        store.go(Route::CheckAccess {
                            from: None,
                            to: None,
                        });
                    })
                    .into_element(),
                Btn::new("Revisar cambios")
                    .fill()
                    .enabled(!blocked && !unchanged)
                    .on_press(review)
                    .into_element(),
            ],
            p,
        );
        page(
            StackHeader::new(
                if editing {
                    "Editar regla"
                } else {
                    "Nueva regla"
                },
                store.back_action(),
            ),
            body,
            Some(bar.into_element()),
        )
        .maybe(*confirm_delete.read(), |r| {
            let original = d.original.clone();
            r.child(ConfirmDialog {
                title: "¿Borrar esta regla?".into(),
                body: "Primero vas a ver quién pierde acceso; nada se aplica hasta que confirmes."
                    .into(),
                confirm: "Revisar borrado".into(),
                danger: true,
                busy: false,
                on_confirm: Action::new(move || {
                    confirm_delete.set(false);
                    if let Some(rule) = original.clone() {
                        draft.write().change = Some(Change::RuleDelete(Box::new(rule)));
                        store.go(Route::Review);
                    }
                }),
                on_cancel: Action::new(move || confirm_delete.set(false)),
            })
        })
    }
}

const fn target_devices(target: &Target) -> u32 {
    match target {
        Target::Org { devices, .. }
        | Target::Group { devices, .. }
        | Target::User { devices, .. } => *devices,
        Target::Device { .. } => 1,
        _ => 0,
    }
}

fn target_people(target: &Target) -> u32 {
    match target {
        Target::Group { people, .. } => *people,
        Target::User { .. } => 1,
        Target::Org { devices, .. } => devices * 13 / 100,
        _ => 0,
    }
}

/// "En palabras": the whole rule as one sentence.
#[must_use]
pub fn sentence_of(rule: &Rule) -> String {
    let mut parts = vec![describe_rule(rule)];
    if !rule.who.except.is_empty() {
        parts.push(format!(
            "excepto {}",
            rule.who
                .except
                .iter()
                .map(Target::label)
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    if rule.effect == Effect::Allow {
        parts.push(describe_ports(&rule.ports).to_lowercase());
    }
    if let Some(schedule) = &rule.schedule {
        parts.push(describe_schedule(schedule).to_lowercase());
    }
    if !rule.requires.is_empty() {
        parts.push(format!(
            "solo con {}",
            requirements(&rule.requires).to_lowercase()
        ));
    }
    let mut s = parts.join(", ");
    s.push('.');
    s
}

/// P10 / P11 / MP10: review before every change of access.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReviewScreen;

impl Component for ReviewScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let change = store.draft.read().change();
        let preview_change = change.clone();
        let preview = use_load(move |b| b.changes_preview(preview_change.clone()));
        let mut approval = use_state(|| false);
        let busy = use_state(|| false);
        let submit_change = change.clone();
        let updating = store.draft.read().request;
        let apply = {
            let backend = backend;
            move || {
                let future = match updating {
                    Some(id) => backend.update_request(id, submit_change.clone()),
                    None => backend.changes_submit(submit_change.clone(), String::new()),
                };
                run(busy, future, move |r| finish(store, r));
            }
        };
        let ready = preview.state.read().ready().cloned();
        let body = loaded(
            &preview.state.read(),
            p,
            move || preview.reload(),
            |pv| review_body(&change, pv, p, store),
        );
        let bar = ready.map(|pv| {
            let losing = pv.impact.lose > 0 && pv.impact.gain == 0;
            let info = (!pv.needs_approval).then(|| {
                note(
                    &format!(
                        "Sos la única persona con el rol {}: el cambio se aplica al confirmar.",
                        pv.role
                    ),
                    p,
                )
                .into_element()
            });
            let primary = if updating.is_some() {
                Btn::new("Actualizar solicitud")
                    .fill()
                    .loading(*busy.read())
                    .on_press(apply.clone())
            } else if pv.needs_approval {
                Btn::new("Enviar para aprobación")
                    .kind(if losing {
                        ButtonKind::Danger
                    } else {
                        ButtonKind::Primary
                    })
                    .fill()
                    .on_press(move || approval.set(true))
            } else {
                Btn::new("Aplicar")
                    .kind(if losing {
                        ButtonKind::Danger
                    } else {
                        ButtonKind::Primary
                    })
                    .fill()
                    .loading(*busy.read())
                    .on_press(apply.clone())
            };
            action_bar(
                info,
                vec![
                    Btn::new("Volver")
                        .secondary()
                        .fill()
                        .on_press(move || store.back())
                        .into_element(),
                    primary.into_element(),
                ],
                p,
            )
            .into_element()
        });
        let modal_preview = preview.state.read().ready().cloned();
        let change = store.draft.read().change();
        page(
            StackHeader::new("Revisar cambios", store.back_action()),
            body,
            bar,
        )
        .maybe_child(
            modal_preview
                .filter(|_| *approval.read())
                .map(|pv| ApprovalModal {
                    change: change.clone(),
                    preview: pv,
                    on_done: Action::new(move || approval.set(false)),
                    on_cancel: Action::new(move || approval.set(false)),
                }),
        )
    }
}

/// What happens after a submit: snackbar, history and back to the list.
fn finish(store: Store, result: Result<Submitted, crate::backend::BackendError>) {
    match result {
        Ok(Submitted::Applied { version }) => {
            store.bump();
            let mut nav = store.nav;
            nav.write().back_to(|r| *r == Route::Rules);
            store.snack(
                Snack::success("rule", format!("Regla aplicada como v{version}"))
                    .action("Ver", move || store.go(Route::History)),
            );
        }
        Ok(Submitted::Updated { .. }) => {
            store.bump();
            let mut draft = store.draft;
            draft.write().request = None;
            let mut nav = store.nav;
            nav.write().back_to(|r| *r == Route::Requests);
            store.snack(
                Snack::success(
                    "rule",
                    "Solicitud actualizada; quien aprueba la revisa de nuevo",
                )
                .action("Ver", move || store.go(Route::Requests)),
            );
        }
        Ok(Submitted::Requested { approver, .. }) => {
            store.bump();
            let mut nav = store.nav;
            nav.write().back_to(|r| *r == Route::Rules);
            store.snack(
                Snack::success("rule", format!("Solicitud enviada a {approver}"))
                    .action("Ver", move || store.go(Route::Requests)),
            );
        }
        Err(crate::backend::BackendError::Invalid(errors)) => {
            let mut draft = store.draft;
            draft.write().show_errors = true;
            store.snack(Snack::error(
                "rule",
                errors
                    .first()
                    .map_or_else(|| "La regla tiene errores".into(), |e| e.message.clone()),
            ));
        }
        Err(crate::backend::BackendError::CoordinatorUnreachable) => {
            store.snack(Snack::error("rule", "No hay conexión con el coordinador. No se aplicó nada; tu borrador queda guardado."));
        }
        Err(e) => store.snack(Snack::error(
            "rule",
            format!("No se pudo aplicar la regla: {e}"),
        )),
    }
}

fn review_body(change: &Change, pv: &Preview, p: Palette, store: Store) -> Vec<Element> {
    let mut out = Vec::new();
    let impact = &pv.impact;
    if let Some(rule) = change.rule() {
        let is_new = matches!(change, Change::RuleCreate(_));
        if rule.effect == Effect::Block || is_new {
            out.push(
                RuleCard::new(rule.clone())
                    .mode(CardMode::Plain)
                    .note(if is_new { "Regla nueva" } else { "Editada" })
                    .into_element(),
            );
        } else {
            out.push(
                lead(
                    "Todavía no se aplicó nada. Así queda la red si confirmás.",
                    p,
                )
                .into_element(),
            );
            let summary = rect()
                .horizontal()
                .content(Content::flex())
                .spacing(8.)
                .width(Size::fill())
                .child(effect_tag(
                    if rule.effect == Effect::Block {
                        Tag::Block
                    } else {
                        Tag::Allow
                    },
                    p,
                ))
                .child(
                    text(
                        format!(
                            "{}, {}",
                            describe_rule(rule),
                            match change {
                                Change::RuleDelete(_) => "borrada",
                                Change::RuleEnable { enabled: true, .. } => "activada",
                                Change::RuleEnable { enabled: false, .. } => "desactivada",
                                _ => "editada",
                            }
                        ),
                        12.,
                        400,
                        p.ink_muted,
                    )
                    .width(Size::flex(1.)),
                );
            let mut c = card(p).padding(12.).spacing(10.).child(summary);
            for row in &pv.diff {
                c = c.child(diff(&row.field, &row.before, &row.after, p));
            }
            out.push(c.into_element());
        }
    }
    if impact.lose > 0 {
        out.push(
            Banner::new(
                Tone::Danger,
                format!("{} dispositivos pierden acceso", impact.lose),
                format!(
                    "Se cortan sus conexiones en cuanto se aplique. {} están conectados ahora.",
                    impact.connected_losing
                ),
            )
            .action(format!("Ver los {}", impact.lose), move || {
                store.go(Route::CheckAccess {
                    from: None,
                    to: None,
                });
            })
            .into_element(),
        );
    }
    for warning in &impact.warnings {
        let (title, body) = match warning {
            Warning::NoEffect { covered_by } => (
                "Esta regla no cambiaría nada".to_owned(),
                format!(
                    "La regla {covered_by} ya permite todo esto. Podés guardarla igual o editar la otra."
                ),
            ),
            Warning::Overridden { by } => ("Un bloqueo ya cubre esto".to_owned(), format!("{by}.")),
            Warning::NoDeviceMeetsRequirements => (
                "Ningún dispositivo cumple hoy estos requisitos".to_owned(),
                String::new(),
            ),
            Warning::PeerBudget { device, peers, cap } => (
                format!("{device} tendría {peers} peers"),
                format!("Un teléfono recibe hasta unos {cap}."),
            ),
            Warning::TooManyExceptions => (
                "Demasiadas excepciones".to_owned(),
                "Usá un grupo para las excepciones.".to_owned(),
            ),
        };
        out.push(Banner::new(Tone::Warning, title, body).into_element());
    }
    out.push(caps("Qué cambia", p).into_element());
    let mut stats = card(p).padding(12.).spacing(8.);
    let count = |n: u32| {
        if n == 0 {
            "Nadie".to_owned()
        } else {
            format!("{n} dispositivos")
        }
    };
    stats = stats.child(stat_row(
        "Ganan acceso",
        count(impact.gain),
        if impact.gain > 0 { p.success } else { p.ink },
        p,
    ));
    stats = stats.child(stat_row(
        "Pierden acceso",
        count(impact.lose),
        if impact.lose > 0 { p.danger } else { p.ink },
        p,
    ));
    stats = stats.child(stat_row(
        "Reciben una actualización",
        count(impact.updated),
        p.ink,
        p,
    ));
    if let Some((device, peers, delta)) = &impact.max_outbound {
        stats = stats.child(stat_row(
            "Más peers en un equipo",
            format!(
                "{device}, {peers} ({})",
                if *delta == 0 {
                    "igual".to_owned()
                } else {
                    format!("{delta:+}")
                }
            ),
            p.ink,
            p,
        ));
    }
    out.push(stats.into_element());
    if !impact.wins_over.is_empty() {
        out.push(caps("Gana sobre", p).into_element());
        for rule in &impact.wins_over {
            out.push(
                RuleCard::new(rule.clone())
                    .mode(CardMode::Overridden)
                    .into_element(),
            );
        }
    }
    if !impact.examples.is_empty() {
        out.push(caps("Ejemplos", p).into_element());
        let items = impact
            .examples
            .iter()
            .map(|(pair, detail, tag)| {
                ResultRow::new(IconName::Laptop, pair.clone(), detail.clone())
                    .end(ResultEnd::Pill(tag.clone(), PillTone::Gain))
                    .into_element()
            })
            .collect();
        out.push(rows(p, items).into_element());
    }
    out
}

/// P12 / MP12: send for approval, modal on desktop and sheet on phones.
#[derive(Clone, PartialEq)]
pub struct ApprovalModal {
    pub change: Change,
    pub preview: Preview,
    pub on_done: Action,
    pub on_cancel: Action,
}

impl Component for ApprovalModal {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let backend = use_backend();
        let note_text = use_state(String::new);
        let busy = use_state(|| false);
        let pv = &self.preview;
        let approver = pv.approvers.first().cloned().unwrap_or_default();
        let others = pv.role_members.saturating_sub(1);
        let lead_text = match &self.change {
            Change::RuleEnable {
                rule,
                enabled: true,
            } => format!(
                "Activar {}: {} dispositivos ganan acceso. Hay {} personas con el rol {}, así que se aplica cuando {} lo apruebe.",
                describe_rule(rule),
                pv.impact.gain,
                pv.role_members,
                pv.role,
                if others == 1 { "la otra" } else { "otra" }
            ),
            _ => format!(
                "Hay {} personas con el rol {}. Tu cambio se aplica cuando {} lo apruebe; hasta entonces la regla sigue como está.",
                pv.role_members,
                pv.role,
                if others == 1 { "la otra" } else { "otra" }
            ),
        };
        let change = self.change.clone();
        let done = self.on_done.clone();
        let cancel = self.on_cancel.clone();
        let send = move || {
            let future = backend.changes_submit(change.clone(), note_text.read().clone());
            let done = done.clone();
            run(busy, future, move |r| {
                done.call();
                finish(store, r);
            });
        };
        let body = rect()
            .width(Size::fill())
            .spacing(16.)
            .child(
                rect()
                    .horizontal()
                    .cross_align(Alignment::center())
                    .spacing(10.)
                    .child(
                        rect()
                            .width(Size::px(32.))
                            .height(Size::px(32.))
                            .corner_radius(8.)
                            .background(p.accent_subtle)
                            .center()
                            .child(Icon::new(IconName::Send, 16., p.accent_ink)),
                    )
                    .child(line("Enviar para aprobación", 16., 600, p.ink)),
            )
            .child(text(lead_text, 14., 400, p.ink).width(Size::fill()))
            .child(
                rect()
                    .horizontal()
                    .cross_align(Alignment::center())
                    .spacing(8.)
                    .child(avatar(&approver.1, 32., p))
                    .child(line(
                        format!("Puede aprobar: {}", approver.0),
                        13.,
                        400,
                        p.ink_muted,
                    )),
            )
            .child(
                TextField::new(note_text)
                    .label("Nota para quien aprueba (opcional)")
                    .placeholder("Por ejemplo, para qué es el cambio")
                    .helper("La ven quien aprueba y el historial"),
            )
            .child(pair(
                Btn::new("Cancelar")
                    .secondary()
                    .on_press(move || cancel.call()),
                Btn::new("Enviar solicitud")
                    .loading(*busy.read())
                    .on_press(send),
            ));
        modal_sized(
            p,
            look.form.is_phone(),
            328.,
            self.on_cancel.clone(),
            body.into_element(),
        )
    }
}
