//! Check access (P17 to P19, MP19), history (P20, P21), roles (P22, P23),
//! exit nodes (P24), shares (P25), DNS per group (P26), posture (P27) and
//! advanced rules (P30).

use freya::prelude::*;

use super::super::{loaded, page, pair};
use super::Draft;
use crate::backend::{
    Change, Condition, DeviceId, ExitApproval, GroupId, HistoryFilter, ListTone, Moment, Peer,
    Role, RuleId, Verdict,
};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, Banner, Btn, CardMode, ChipItem, ChipTone, EmptyState, OnSelect, PeerRow, PillTone,
    ResultEnd, ResultRow, RuleCard, Segmented, Snack, StackHeader, Tag, TextLink, TileTone, Toggle,
    Tone, ValueField, action_bar, caps, card, condition, device_icon, effect_tag, hint,
    interactive, lead, line, note, pill, rows, stat_row, text, tile, use_interaction, verdict,
};
use crate::ui::nav::Route;
use crate::ui::store::{use_backend, use_load, use_store};
use crate::ui::theme::use_look;

/// Device chooser of Probar acceso: shows the pick, expands into a list.
#[derive(Clone, PartialEq)]
struct DevicePicker {
    label: String,
    selected: Option<Peer>,
    options: Vec<Peer>,
    on_pick: OnSelect,
}

impl Component for DevicePicker {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let state = use_interaction();
        let mut open = use_state(|| false);
        let hovered = *state.hovered.read();
        let (title, detail) = self.selected.as_ref().map_or_else(
            || ("Elegí un dispositivo".to_owned(), String::new()),
            |peer| {
                (
                    peer.name.clone(),
                    format!(
                        "De {}, en {}",
                        peer.owner,
                        if peer.groups.is_empty() {
                            "ningún grupo".into()
                        } else {
                            peer.groups.join(" y ")
                        }
                    ),
                )
            },
        );
        let kind = self
            .selected
            .as_ref()
            .map_or(crate::backend::DeviceKind::Laptop, |p| p.kind);
        let field = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(10.)
            .width(Size::fill())
            .padding((8., 12., 8., 8.))
            .corner_radius(8.)
            .background(if hovered { p.sunken } else { p.surface })
            .border(
                Border::new()
                    .width(1.)
                    .alignment(BorderAlignment::Inner)
                    .fill(p.border_strong),
            )
            .maybe(state.keyboard_focused(), |r| r.shadow(p.focus_ring()))
            .child(tile(device_icon(kind), TileTone::Neutral, p))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .child(line(title, 14., 600, p.ink))
                    .maybe(!detail.is_empty(), |r| {
                        r.child(line(detail, 12., 400, p.ink_subtle))
                    }),
            )
            .child(Icon::new(IconName::ChevronDown, 16., p.ink_subtle));
        let pick = self.on_pick.clone();
        let list = (*open.read()).then(|| {
            rows(
                p,
                self.options
                    .iter()
                    .enumerate()
                    .map(|(i, peer)| {
                        let pick = pick.clone();
                        PeerRow::new(peer.clone())
                            .on_press(move || {
                                pick.call(i);
                                open.set(false);
                            })
                            .into_element()
                    })
                    .collect(),
            )
        });
        rect()
            .width(Size::fill())
            .spacing(6.)
            .child(line(self.label.clone(), 13., 500, p.ink_muted))
            .child(interactive(
                field,
                state,
                true,
                AccessibilityRole::ComboBox,
                Some(Action::new(move || {
                    let next = !*open.read();
                    open.set(next);
                })),
            ))
            .maybe_child(list)
    }
}

/// P17 / P18 / P19 / MP19 / A16 Probar acceso.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct CheckAccessScreen {
    pub from: Option<DeviceId>,
    pub to: Option<DeviceId>,
}

impl Component for CheckAccessScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let devices = use_load(|b| b.access_devices());
        let peers = devices.state.read().ready().cloned().unwrap_or_default();
        let candidates: Vec<Peer> = peers.clone();
        let (from, to) = (self.from, self.to);
        let from = use_state(|| from);
        let to = use_state(|| to);
        let mut moment = use_state(|| Moment::Now);
        let explanation = use_load(move |b| match (*from.read(), *to.read()) {
            (Some(f), Some(t)) => b.explain(f, t, None, moment.read().clone()),
            _ => Box::pin(async { Err(crate::backend::BackendError::Unavailable) }),
        });
        let pick = |state: State<Option<DeviceId>>, options: Vec<Peer>| {
            let mut state = state;
            OnSelect::new(move |i| {
                if let Some(peer) = options.get(i) {
                    state.set(Some(peer.id));
                }
            })
        };
        let selected = |id: Option<DeviceId>| peers.iter().find(|p| Some(p.id) == id).cloned();
        let now = matches!(*moment.read(), Moment::Now);
        let mut body = vec![
            DevicePicker {
                label: "Desde".into(),
                selected: selected(*from.read()),
                options: candidates.clone(),
                on_pick: pick(from, candidates.clone()),
            }
            .into_element(),
            DevicePicker {
                label: "Hacia".into(),
                selected: selected(*to.read()),
                options: candidates.clone(),
                on_pick: pick(to, candidates),
            }
            .into_element(),
            ValueField {
                label: "Momento".into(),
                icon: IconName::Clock,
                value: if now {
                    "Ahora".into()
                } else {
                    "Sábado 10:15".into()
                },
                helper: None,
                helper_color: None,
                on_press: Action::new(move || {
                    moment.set(if now {
                        Moment::At("Sábado 10:15".into())
                    } else {
                        Moment::Now
                    });
                }),
            }
            .into_element(),
        ];
        if from.read().is_some() && to.read().is_some() {
            body.extend(loaded(
                &explanation.state.read(),
                p,
                move || explanation.reload(),
                |e| {
                    let mut out = Vec::new();
                    let (tone, icon, title) = match e.verdict {
                        Verdict::Allowed => (Tone::Success, IconName::Check, "Permitido"),
                        Verdict::BlockedByRule => {
                            (Tone::Danger, IconName::Ban, "Bloqueado por una regla")
                        }
                        Verdict::NoRule => {
                            (Tone::Danger, IconName::Alert, "Sin regla que lo permita")
                        }
                        Verdict::NotNow => (Tone::Warning, IconName::Clock, "No permitido ahora"),
                    };
                    out.push(verdict(tone, icon, title, &e.summary, p).into_element());
                    match e.verdict {
                        Verdict::Allowed => {
                            out.push(caps("Por qué", p).into_element());
                            for rule in &e.deciding {
                                out.push(
                                    RuleCard::new(rule.clone())
                                        .mode(CardMode::Plain)
                                        .selected(true)
                                        .into_element(),
                                );
                            }
                            if !e.path.is_empty() {
                                let mut c = card(p).padding(12.).spacing(6.);
                                for (i, step) in e.path.iter().enumerate() {
                                    c = c.child(condition(
                                        if i == 0 {
                                            IconName::User
                                        } else {
                                            IconName::Server
                                        },
                                        step,
                                        p.ink_muted,
                                    ));
                                }
                                out.push(c.into_element());
                            }
                        }
                        Verdict::BlockedByRule => {
                            for rule in &e.deciding {
                                out.push(
                                    RuleCard::new(rule.clone())
                                        .mode(CardMode::Plain)
                                        .into_element(),
                                );
                            }
                            if !e.overridden.is_empty() {
                                out.push(caps("Superada por el bloqueo", p).into_element());
                                for rule in &e.overridden {
                                    out.push(
                                        RuleCard::new(rule.clone())
                                            .mode(CardMode::Overridden)
                                            .into_element(),
                                    );
                                }
                            }
                        }
                        Verdict::NotNow => {
                            let mut c = card(p).padding(12.).spacing(8.);
                            if let Some(rule) = e.deciding.first() {
                                c = c.child(line(
                                    crate::backend::mock::describe_rule(rule),
                                    13.,
                                    600,
                                    p.ink,
                                ));
                            }
                            for cond in &e.conditions {
                                c = c.child(match cond {
                                    Condition::Met(t) => condition(IconName::Check, t, p.success),
                                    Condition::OutsideSchedule(t) => {
                                        condition(IconName::Clock, t, p.warning)
                                    }
                                    Condition::Unmet(t) => condition(IconName::Disk, t, p.danger),
                                });
                            }
                            out.push(c.into_element());
                        }
                        Verdict::NoRule => {
                            out.push(
                                Btn::new("Crear regla")
                                    .fill()
                                    .on_press(move || {
                                        let mut draft = store.draft;
                                        draft.set(Draft::new_rule());
                                        store.go(Route::RuleEditor);
                                    })
                                    .into_element(),
                            );
                        }
                    }
                    out
                },
            ));
        }
        page(
            StackHeader::new("Probar acceso", store.back_action()),
            body,
            None,
        )
    }
}

/// P20 Historial de reglas.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct HistoryScreen;

impl Component for HistoryScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut filter = use_state(|| 0_usize);
        let history = use_load(move |b| {
            b.history(match *filter.read() {
                1 => HistoryFilter::Mine,
                2 => HistoryFilter::Rule(RuleId(2)),
                _ => HistoryFilter::All,
            })
        });
        let current = *filter.read();
        let mut chips = rect()
            .horizontal()
            .spacing(6.)
            .content(Content::wrap_spacing(6.))
            .width(Size::fill());
        for (i, label) in ["Todo", "Hechos por mí", "De una regla"]
            .into_iter()
            .enumerate()
        {
            chips = chips.child(
                ChipItem::new(label)
                    .tone(if current == i {
                        ChipTone::Selected
                    } else {
                        ChipTone::Outline
                    })
                    .on_press(move || filter.set(i)),
            );
        }
        let mut body = vec![chips.into_element()];
        body.extend(loaded(&history.state.read(), p, move || history.reload(), |list| {
            if list.is_empty() {
                return vec![EmptyState::new(IconName::Clock, "Sin versiones", "No hay cambios con este filtro.").into_element()];
            }
            let items = list
                .iter()
                .map(|v| {
                    let version = v.version;
                    let mut pills = rect().horizontal().spacing(6.);
                    if v.lose > 0 {
                        pills = pills.child(pill(&format!("{} pierden acceso", v.lose), PillTone::Loss, p));
                    }
                    if let Some(a) = &v.approver {
                        pills = pills.child(pill(&format!("Aprobó {a}"), PillTone::Info, p));
                    }
                    HistoryRow { version, author: format!("{}, {}", v.author, v.when), summary: v.summary.clone(), current: v.current, pills: pills.into_element(), action: Action::new(move || store.go(Route::Version(version))) }.into_element()
                })
                .collect();
            vec![rows(p, items).into_element(), hint("Una versión por cambio. Se guardan todas; volver atrás crea una versión nueva.", p).into_element()]
        }));
        page(
            StackHeader::new("Historial de reglas", store.back_action()),
            body,
            None,
        )
    }
}

#[derive(Clone, PartialEq)]
struct HistoryRow {
    version: u64,
    author: String,
    summary: String,
    current: bool,
    pills: Element,
    action: Action,
}

impl Component for HistoryRow {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let state = use_interaction();
        let hovered = *state.hovered.read();
        let el = rect()
            .width(Size::fill())
            .padding(12.)
            .spacing(6.)
            .background(if hovered { p.sunken } else { p.surface })
            .maybe(state.keyboard_focused(), |r| {
                r.shadow(Shadow::new().inset().spread(2.).color(p.focus))
            })
            .child(
                rect()
                    .horizontal()
                    .content(Content::flex())
                    .cross_align(Alignment::center())
                    .spacing(8.)
                    .child(line(format!("v{}", self.version), 14., 700, p.ink))
                    .child(line(self.author.clone(), 12., 400, p.ink_subtle).width(Size::flex(1.)))
                    .maybe(self.current, |r| {
                        r.child(
                            ChipItem::new("Actual")
                                .tone(ChipTone::Selected)
                                .icon(IconName::Shield),
                        )
                    }),
            )
            .child(text(self.summary.clone(), 13., 400, p.ink).width(Size::fill()))
            .child(self.pills.clone());
        interactive(
            el,
            state,
            true,
            AccessibilityRole::Link,
            Some(self.action.clone()),
        )
    }
}

/// P21 Historial: one version, with undo and restore through review.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VersionScreen {
    pub version: u64,
}

impl Component for VersionScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let v = self.version;
        let version = use_load(move |b| b.version(v));
        let body = loaded(
            &version.state.read(),
            p,
            move || version.reload(),
            |pv| {
                let mut info = card(p).padding(12.).spacing(8.).child(stat_row(
                    "Pidió",
                    pv.requested_at.clone(),
                    p.ink,
                    p,
                ));
                if let Some(a) = &pv.approved_at {
                    info = info.child(stat_row("Aprobó", a.clone(), p.ink, p));
                }
                if let Some(n) = &pv.note {
                    info = info.child(stat_row("Nota", n.clone(), p.ink, p));
                }
                let mut out = vec![info.into_element()];
                if let Some(rule) = &pv.rule {
                    out.push(
                        RuleCard::new(rule.clone())
                            .mode(CardMode::Plain)
                            .note("Nueva en esta versión")
                            .into_element(),
                    );
                }
                let count = |n: u32| {
                    if n == 0 {
                        "Nadie".to_owned()
                    } else {
                        crate::ui::kit::count(n, "dispositivo", "dispositivos")
                    }
                };
                out.push(caps("Al aplicarla", p).into_element());
                out.push(
                    card(p)
                        .padding(12.)
                        .spacing(8.)
                        .child(stat_row(
                            "Ganaron acceso",
                            count(pv.gain),
                            if pv.gain > 0 { p.success } else { p.ink },
                            p,
                        ))
                        .child(stat_row(
                            "Perdieron acceso",
                            count(pv.lose),
                            if pv.lose > 0 { p.danger } else { p.ink },
                            p,
                        ))
                        .into_element(),
                );
                out.push(note("Deshacer muestra primero el impacto de hoy y, si hay más de un admin de red, se envía para aprobación.", p).into_element());
                out
            },
        );
        let review = move |change: Change| {
            move || {
                let mut draft = store.draft;
                draft.write().change = Some(change.clone());
                store.go(Route::Review);
            }
        };
        let bar = action_bar(
            None,
            vec![
                Btn::new("Deshacer este cambio")
                    .secondary()
                    .fill()
                    .on_press(review(Change::Undo { version: v }))
                    .into_element(),
                Btn::new(format!("Volver a v{v}"))
                    .fill()
                    .on_press(review(Change::Restore { version: v }))
                    .into_element(),
            ],
            p,
        );
        page(
            StackHeader::new(format!("v{v}"), store.back_action()),
            body,
            Some(bar.into_element()),
        )
    }
}

/// P22 Roles.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RolesScreen;

impl Component for RolesScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let roles = use_load(|b| b.roles());
        let body = loaded(
            &roles.state.read(),
            p,
            move || roles.reload(),
            |list| {
                let items = list
                    .iter()
                    .map(|r| {
                        let (icon, tone) = match r.role {
                            Role::Owner => (IconName::Key, TileTone::Danger),
                            Role::NetworkAdmin => (IconName::Rules, TileTone::Accent),
                            Role::PeopleAdmin => (IconName::Users, TileTone::Info),
                            Role::Auditor => (IconName::Search, TileTone::Neutral),
                        };
                        let role = r.role;
                        let mut row = ResultRow::new(icon, role.label(), r.description.clone())
                            .tone(tone)
                            .end(ResultEnd::Count(r.members))
                            .on_press(move || store.go(Route::Role(role)));
                        if r.role == Role::NetworkAdmin && r.members > 1 {
                            row = row.extra(rect().padding((4., 0., 0., 0.)).child(pill(
                                "Cambios con aprobación",
                                PillTone::Wait,
                                p,
                            )));
                        }
                        row.into_element()
                    })
                    .collect();
                vec![
                lead("Cada rol decide qué puede ver y cambiar una persona. Una persona puede tener varios.", p).into_element(),
                rows(p, items).into_element(),
                note("Solo un propietario asigna roles. Siempre queda al menos un propietario.", p).into_element(),
            ]
            },
        );
        page(StackHeader::new("Roles", store.back_action()), body, None)
    }
}

/// P23 Rol.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct RoleScreen {
    pub role: Role,
}

impl Component for RoleScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let role = self.role;
        let detail = use_load(move |b| b.role(role));
        let body = loaded(
            &detail.state.read(),
            p,
            move || detail.reload(),
            |d| {
                let mut items: Vec<Element> = d
                    .members
                    .iter()
                    .map(|m| {
                        let backend = backend.clone();
                        let user = m.user;
                        let removable = d.can_assign && d.members.len() > 1;
                        let mut row =
                            ResultRow::new(IconName::User, m.name.clone(), m.detail.clone())
                                .avatar(m.initials.clone())
                                .end(if removable {
                                    ResultEnd::Remove
                                } else {
                                    ResultEnd::Nothing
                                });
                        if removable {
                            row = row.on_press(move || {
                                let future = backend.set_role_member(role, user, false);
                                crate::ui::store::detach(async move {
                                    match future.await {
                                        Ok(()) => {
                                            detail.reload();
                                            store.snack(Snack::success(
                                                "role",
                                                "Persona quitada del rol",
                                            ));
                                        }
                                        Err(e) => store.snack(Snack::error(
                                            "role",
                                            format!("No se pudo quitar: {e}"),
                                        )),
                                    }
                                });
                            });
                        }
                        row.into_element()
                    })
                    .collect();
                if d.can_assign {
                    let backend = backend.clone();
                    items.push(
                        ResultRow::new(IconName::Plus, "Agregar persona", "")
                            .tone(TileTone::Accent)
                            .end(ResultEnd::Nothing)
                            .on_press(move || {
                                let future =
                                    backend.set_role_member(role, crate::backend::UserId(2), true);
                                crate::ui::store::detach(async move {
                                    if future.await.is_ok() {
                                        detail.reload();
                                        store.snack(Snack::success(
                                            "role",
                                            "Lucía Gómez agregada al rol",
                                        ));
                                    }
                                });
                            })
                            .into_element(),
                    );
                }
                let active = d.members.len() > 1;
                let mut perms = card(p).padding(12.).spacing(8.);
                for perm in &d.permissions {
                    perms = perms.child(condition(IconName::Check, perm, p.ink));
                }
                vec![
                caps(&format!("Personas ({})", d.members.len()), p).into_element(),
                rows(p, items).into_element(),
                card(p)
                    .padding(12.)
                    .spacing(6.)
                    .child(
                        rect()
                            .horizontal()
                            .cross_align(Alignment::center())
                            .spacing(6.)
                            .child(rect().width(Size::px(8.)).height(Size::px(8.)).corner_radius(4.).background(if active { p.status_connected } else { p.border_strong }))
                            .child(line(if active { "Aprobación activa" } else { "Aprobación inactiva" }, 12., 600, if active { p.success } else { p.ink_muted })),
                    )
                    .child(hint("Con 2 o más personas, cada cambio lo aprueba otra persona de este rol o un propietario. Nadie aprueba sus propios cambios. Con una sola persona, los cambios se aplican al confirmar.", p))
                    .into_element(),
                caps("Puede", p).into_element(),
                perms.into_element(),
            ]
            },
        );
        page(
            StackHeader::new(role.label(), store.back_action()),
            body,
            None,
        )
    }
}

/// P24 Exit nodes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExitNodesScreen;

impl Component for ExitNodesScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let nodes = use_load(|b| b.exit_node_admin());
        let backend = use_backend();
        let body = loaded(
            &nodes.state.read(),
            p,
            move || nodes.reload(),
            |list| {
                let with = |approval| list.iter().filter(move |n| n.approval == approval);
                let pending: Vec<_> = with(ExitApproval::Pending).collect();
                let active: Vec<_> = with(ExitApproval::Approved).collect();
                let rejected: Vec<_> = with(ExitApproval::Rejected).collect();
                let mut out = vec![lead("Dispositivos que ofrecen salir a internet. Quién los usa se decide con reglas.", p).into_element()];
                if !pending.is_empty() {
                    out.push(caps(&format!("Por aprobar ({})", pending.len()), p).into_element());
                    for n in pending {
                        let decide = |approve: bool| {
                            let backend = backend.clone();
                            let name = n.name.clone();
                            let device = n.device;
                            move || {
                                let future = backend.decide_exit_node(device, approve);
                                let name = name.clone();
                                crate::ui::store::detach(async move {
                                    match future.await {
                                        Ok(crate::backend::Submitted::Applied { .. }) => {
                                            nodes.reload();
                                            store.snack(Snack::success(
                                                "exit",
                                                if approve {
                                                    format!("{name} aprobado como exit node")
                                                } else {
                                                    format!("{name} rechazado")
                                                },
                                            ));
                                        }
                                        Ok(_) => store.snack(Snack::info(
                                            "exit",
                                            "Solicitud enviada para aprobación",
                                        )),
                                        Err(e) => store.snack(Snack::error(
                                            "exit",
                                            format!("No se pudo decidir: {e}"),
                                        )),
                                    }
                                });
                            }
                        };
                        out.push(
                            card(p)
                                .child(
                                    ResultRow::new(
                                        IconName::Server,
                                        n.name.clone(),
                                        n.detail.clone(),
                                    )
                                    .tone(TileTone::Warning)
                                    .end(ResultEnd::Pill("Por aprobar".into(), PillTone::Wait)),
                                )
                                .child(
                                    rect()
                                        .horizontal()
                                        .spacing(8.)
                                        .padding((0., 12., 12., 12.))
                                        .child(
                                            Btn::new("Rechazar")
                                                .secondary()
                                                .small()
                                                .on_press(decide(false)),
                                        )
                                        .child(Btn::new("Aprobar").small().on_press(decide(true))),
                                )
                                .into_element(),
                        );
                    }
                }
                if list.is_empty() {
                    out.push(
                        EmptyState::new(
                            IconName::Globe,
                            "Ningún dispositivo ofrece salida",
                            "Un equipo de la red se ofrece con acequia exit advertise; después lo aprobás acá.",
                        )
                        .into_element(),
                    );
                    return out;
                }
                out.push(caps(&format!("Activos ({})", active.len()), p).into_element());
                for n in active {
                    let status = rect()
                        .horizontal()
                        .cross_align(Alignment::center())
                        .spacing(6.)
                        .child(
                            rect()
                                .width(Size::px(8.))
                                .height(Size::px(8.))
                                .corner_radius(4.)
                                .background(if n.online {
                                    p.status_connected
                                } else {
                                    p.status_disconnected
                                }),
                        )
                        .child(line(
                            if n.online {
                                "En línea"
                            } else {
                                "Sin conexión"
                            },
                            12.,
                            600,
                            if n.online { p.success } else { p.ink_muted },
                        ));
                    let mut c = card(p).padding(12.).spacing(8.).child(
                        rect()
                            .horizontal()
                            .content(Content::flex())
                            .cross_align(Alignment::center())
                            .spacing(10.)
                            .child(tile(IconName::Globe, TileTone::Info, p))
                            .child(
                                rect()
                                    .width(Size::flex(1.))
                                    .child(line(n.name.clone(), 14., 600, p.ink))
                                    .child(
                                        text(n.detail.clone(), 12., 400, p.ink_subtle)
                                            .width(Size::fill()),
                                    ),
                            )
                            .child(status),
                    );
                    if n.online {
                        c = c
                            .child(stat_row(
                                "Latencia desde acá",
                                n.latency_ms
                                    .map_or_else(|| "Sin dato".into(), |l| format!("{l} ms")),
                                p.ink,
                                p,
                            ))
                            .child(stat_row(
                                "Usándolo ahora",
                                crate::ui::kit::count(n.users_now, "dispositivo", "dispositivos"),
                                p.ink,
                                p,
                            ))
                            .child(stat_row(
                                "Reglas que lo usan",
                                n.rules.to_string(),
                                p.ink,
                                p,
                            ))
                            .child(TextLink::new(
                                format!("Ver las {} reglas", n.rules),
                                p.accent_ink,
                                Action::new(move || store.back_to_rules()),
                            ));
                    }
                    out.push(c.into_element());
                }
                if !rejected.is_empty() {
                    out.push(caps(&format!("Rechazados ({})", rejected.len()), p).into_element());
                    for n in rejected {
                        out.push(
                            card(p)
                                .child(
                                    ResultRow::new(
                                        IconName::Server,
                                        n.name.clone(),
                                        n.detail.clone(),
                                    )
                                    .end(ResultEnd::Pill("Rechazado".into(), PillTone::Neutral)),
                                )
                                .into_element(),
                        );
                    }
                    out.push(hint("Siguen rechazados aunque se vuelvan a ofrecer; si lo ofrecen en otra región, vuelve a pedir aprobación.", p).into_element());
                }
                out
            },
        );
        page(
            StackHeader::new("Exit nodes", store.back_action()),
            body,
            None,
        )
    }
}

impl crate::ui::store::Store {
    /// Opens the rules list on the admin tab.
    pub fn back_to_rules(&self) {
        self.open(crate::ui::nav::Tab::Admin, Route::Rules);
    }
}

/// P25 Compartidos.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SharesScreen;

impl Component for SharesScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let shares = use_load(|b| b.shares());
        let mut offered = use_state(|| 0_usize);
        let tab = *offered.read();
        let body = loaded(
            &shares.state.read(),
            p,
            move || shares.reload(),
            |list| {
                let mut out = vec![
                Segmented::new(&["Ofrecemos", "Recibimos"], tab).on_select(move |i| offered.set(i)).into_element(),
                lead(if tab == 0 { "Grupos que otras organizaciones pueden usar en sus reglas. Ellos deciden quién de su lado accede; vos decidís qué se ofrece." } else { "Grupos que otras organizaciones nos ofrecen. Los usás como destino en tus reglas." }, p).into_element(),
            ];
                for s in list.iter().filter(|s| s.offered == (tab == 0)) {
                    let head = rect()
                        .horizontal()
                        .content(Content::flex())
                        .cross_align(Alignment::center())
                        .spacing(6.)
                        .child(ChipItem::new(s.group.clone()).tone(ChipTone::Filled))
                        .child(Icon::new(IconName::ChevronRight, 14., p.ink_subtle))
                        .child(
                            rect().width(Size::flex(1.)).child(
                                ChipItem::new(s.partner.clone())
                                    .tone(ChipTone::Partner)
                                    .icon(IconName::Building),
                            ),
                        )
                        .child(
                            Toggle::new(s.enabled, format!("Compartir {}", s.group))
                                .locked(s.pending)
                                .on_change(move || {
                                    store.snack(Snack::info(
                                        "share",
                                        "El cambio se envía para aprobación",
                                    ));
                                }),
                        );
                    let mut c = card(p).padding(12.).spacing(8.).child(head).child(line(
                        s.ports.clone(),
                        13.,
                        500,
                        p.ink,
                    ));
                    if s.pending {
                        c = c.child(pill("Pendiente: nuevo compartido", PillTone::Wait, p));
                    } else {
                        c = c
                            .child(condition(
                                IconName::Server,
                                &format!(
                                    "{} dispositivos, con los nombres que elegiste",
                                    s.devices
                                ),
                                p.ink_muted,
                            ))
                            .child(condition(IconName::Users, &s.used_by, p.ink_muted));
                    }
                    out.push(c.into_element());
                }
                out
            },
        );
        page(
            StackHeader::new("Compartidos", store.back_action()).action(
                IconName::Plus,
                "Nuevo compartido",
                move || store.go(Route::NewFederation),
            ),
            body,
            None,
        )
    }
}

/// P26 Filtro DNS de un grupo.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsGroupScreen {
    pub id: GroupId,
}

impl Component for DnsGroupScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let id = self.id;
        let group = use_load(move |b| b.dns_group(id));
        let title = group.state.read().ready().map_or_else(
            || "Filtro DNS".to_owned(),
            |g| format!("Filtro DNS de {}", g.group),
        );
        let body = loaded(
            &group.state.read(),
            p,
            move || group.reload(),
            |g| {
                let head = card(p)
                    .padding(12.)
                    .spacing(8.)
                    .child(
                        rect()
                            .horizontal()
                            .content(Content::flex())
                            .cross_align(Alignment::center())
                            .spacing(8.)
                            .child(effect_tag(Tag::Dns, p))
                            .child(
                                line(
                                    crate::ui::kit::count(g.devices, "dispositivo", "dispositivos"),
                                    12.,
                                    400,
                                    p.ink_subtle,
                                )
                                .width(Size::flex(1.)),
                            )
                            .child(
                                ChipItem::new(if g.enabled { "Filtra" } else { "Sin filtro" })
                                    .tone(if g.enabled {
                                        ChipTone::Selected
                                    } else {
                                        ChipTone::Outline
                                    }),
                            ),
                    )
                    .child(
                        rect()
                            .horizontal()
                            .spacing(6.)
                            .cross_align(Alignment::center())
                            .child(ChipItem::new(g.group.clone()).tone(ChipTone::Filled))
                            .child(Icon::new(IconName::ChevronRight, 14., p.ink_subtle))
                            .child(
                                ChipItem::new(if g.from_profile {
                                    format!("Perfil {}", g.profile)
                                } else {
                                    g.profile.clone()
                                })
                                .tone(ChipTone::Info)
                                .icon(IconName::Filter),
                            ),
                    )
                    .child(text(g.summary.clone(), 13., 400, p.ink).width(Size::fill()));
                let lists = g
                    .lists
                    .iter()
                    .map(|l| {
                        let (icon, tone) = match l.tone {
                            ListTone::Ads => (IconName::Filter, TileTone::Info),
                            ListTone::Malware => (IconName::Alert, TileTone::Danger),
                            ListTone::Doh => (IconName::Lock, TileTone::Neutral),
                        };
                        ResultRow::new(icon, l.name.clone(), l.detail.clone())
                            .tone(tone)
                            .end(ResultEnd::Nothing)
                            .into_element()
                    })
                    .collect();
                let allowed = format!(
                    "{} para {}",
                    crate::ui::kit::count(g.allowed, "dominio", "dominios"),
                    g.group
                );
                vec![
                head.into_element(),
                caps(if g.from_profile { "Listas del perfil" } else { "Listas" }, p).into_element(),
                rows(p, lists).into_element(),
                card(p).child(ResultRow::new(IconName::Check, "Dominios siempre permitidos", allowed).tone(TileTone::Success).end(ResultEnd::Nothing)).into_element(),
                Banner::new(Tone::Info, "Si un dispositivo está en varios grupos", "Recibe la suma de sus filtros. Un dominio permitido en cualquiera de sus grupos gana.")
                    .into_element(),
            ]
            },
        );
        page(StackHeader::new(title, store.back_action()), body, None)
    }
}

/// P27 Dispositivo: requisitos (admin view).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DevicePostureScreen {
    pub id: DeviceId,
}

impl Component for DevicePostureScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let id = self.id;
        let posture = use_load(move |b| b.posture(id));
        let title = posture
            .state
            .read()
            .ready()
            .map_or_else(String::new, |d| d.device.clone());
        let body = loaded(
            &posture.state.read(),
            p,
            move || posture.reload(),
            |d| {
                let failing = d.items.iter().filter(|i| !i.meets).count();
                let mut out = Vec::new();
                if failing > 0 {
                    out.push(
                        verdict(
                            Tone::Warning,
                            IconName::Shield,
                            &format!(
                                "No cumple {failing} requisito{}",
                                if failing == 1 { "" } else { "s" }
                            ),
                            &format!(
                                "{} regla no aplica a este dispositivo mientras tanto.",
                                d.rules_affected
                            ),
                            p,
                        )
                        .into_element(),
                    );
                } else {
                    out.push(
                        verdict(
                            Tone::Success,
                            IconName::ShieldCheck,
                            "Cumple todos los requisitos",
                            "",
                            p,
                        )
                        .into_element(),
                    );
                }
                let items: Vec<Element> = d
                    .items
                    .iter()
                    .map(|i| {
                        let icon = match i.check {
                            crate::backend::PostureCheck::OsCurrent => IconName::Download,
                            crate::backend::PostureCheck::DiskEncrypted => IconName::Disk,
                            crate::backend::PostureCheck::ScreenLock => IconName::Lock,
                            crate::backend::PostureCheck::Firewall => IconName::Shield,
                            crate::backend::PostureCheck::ClientVersion => IconName::Refresh,
                        };
                        rect()
                            .horizontal()
                            .content(Content::flex())
                            .cross_align(Alignment::center())
                            .spacing(10.)
                            .width(Size::fill())
                            .padding((8., 12.))
                            .child(Icon::new(icon, 18., p.ink_muted))
                            .child(
                                rect()
                                    .width(Size::flex(1.))
                                    .child(line(
                                        i.check.label().replace(" activo", ""),
                                        14.,
                                        600,
                                        p.ink,
                                    ))
                                    .child(line(i.detail.clone(), 12., 400, p.ink_subtle)),
                            )
                            .child(pill(
                                if i.meets { "Cumple" } else { "No cumple" },
                                if i.meets {
                                    PillTone::Gain
                                } else {
                                    PillTone::Loss
                                },
                                p,
                            ))
                            .into_element()
                    })
                    .collect();
                out.push(card(p).padding((4., 0.)).children(items).into_element());
                out.push(note(&format!("Lo informó el dispositivo {}. Es lo que el dispositivo dice de sí mismo; todavía no hay verificación del sistema operativo.", d.reported), p).into_element());
                out
            },
        );
        page(StackHeader::new(title, store.back_action()), body, None)
    }
}

/// P30 Regla avanzada.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AdvancedRuleScreen {
    pub id: RuleId,
}

impl Component for AdvancedRuleScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let id = self.id;
        let rule = use_load(move |b| b.rule(id));
        let body = loaded(
            &rule.state.read(),
            p,
            move || rule.reload(),
            |r| {
                let toggle = r.clone();
                let delete = r.clone();
                let head = rect()
                    .horizontal()
                    .content(Content::flex())
                    .cross_align(Alignment::center())
                    .spacing(8.)
                    .child(effect_tag(Tag::Allow, p))
                    .child(
                        line(
                            format!("Avanzada, desde v{}", r.version),
                            12.,
                            400,
                            p.ink_subtle,
                        )
                        .width(Size::flex(1.)),
                    )
                    .child(
                        Toggle::new(r.enabled, "Activar regla avanzada").on_change(move || {
                            let mut draft = store.draft;
                            draft.write().change = Some(Change::RuleEnable {
                                rule: Box::new(toggle.clone()),
                                enabled: !toggle.enabled,
                            });
                            store.go(Route::Review);
                        }),
                    );
                let code = rect()
                    .width(Size::fill())
                    .padding(10.)
                    .corner_radius(8.)
                    .background(p.sunken)
                    .child(
                        text(r.source.clone().unwrap_or_default(), 12., 400, p.ink)
                            .font_family(crate::ui::theme::MONO_FAMILY)
                            .width(Size::fill()),
                    );
                vec![
                Banner::new(Tone::Info, "Escrita como texto", "Usa condiciones que el editor visual no muestra. Podés probarla, activarla, desactivarla o borrarla; para editarla hace falta el texto.").into_element(),
                card(p).padding(12.).spacing(10.).child(head).child(code).into_element(),
                pair(
                    Btn::new("Probar").secondary().on_press(move || store.go(Route::CheckAccess { from: None, to: None })),
                    Btn::new("Borrar regla").danger().on_press(move || {
                        let mut draft = store.draft;
                        draft.write().change = Some(Change::RuleDelete(Box::new(delete.clone())));
                        store.go(Route::Review);
                    }),
                )
                .into_element(),
            ]
            },
        );
        page(
            StackHeader::new("Regla avanzada", store.back_action()),
            body,
            None,
        )
    }
}
