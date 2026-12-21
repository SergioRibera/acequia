//! Admin tab: A02 to A12, A17 to A23.

use freya::prelude::*;

use super::network::root_header;
use super::{loaded, page, pair};
use crate::backend::{
    DeviceId, Feature, GroupId, MyDevice, NewProvider, OrgSettings, UserId, UserState,
};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, AddLink, Banner, Btn, CardMode, ChipItem, ChipTone, ConfirmDialog, EmptyState, NavRow,
    ResultRow, RuleCard, SearchField, Snack, StackHeader, TextField, TileTone, Tone, Trailing,
    action_bar, avatar, card, device_icon, hint, keyed, lead, line, meta, modal, rows, section,
    sentence, status_mark, text, tile,
};
use crate::ui::nav::Route;
use crate::ui::store::{Store, run, use_backend, use_load, use_store};
use crate::ui::theme::use_look;

/// A02 Admin inicio.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AdminHome;

impl Component for AdminHome {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let overview = use_load(|b| b.admin_overview());
        let backend = use_backend();
        let identity = backend.offers(Feature::IdentityProviders);
        let federation = backend.offers(Feature::Federation);
        let integrations = use_load(|b| b.integrations());
        let integrations_row = backend
            .offers(Feature::Integrations)
            .then(|| integrations.state.read().ready().cloned())
            .flatten()
            .and_then(|summary| {
                let roles = store.status.read().as_ref().and_then(|s| s.admin);
                let access =
                    super::integrations::Access::of(roles, summary.people_admins_create_tokens);
                access
                    .sees()
                    .then(|| super::integrations::row_value(&summary, access))
            });
        let owner = store
            .status
            .read()
            .as_ref()
            .and_then(|s| s.admin)
            .is_some_and(|roles| roles.owner);
        let body = loaded(
            &overview.state.read(),
            p,
            move || overview.reload(),
            |o| {
                let go = move |route: Route| move || store.go(route.clone());
                vec![
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Check, "Aprobaciones")
                                .trailing(if o.approvals > 0 {
                                    Trailing::Badge(o.approvals)
                                } else {
                                    Trailing::Chevron
                                })
                                .on_press(go(Route::Approvals))
                                .into_element(),
                            NavRow::new(IconName::Ticket, "Invitaciones")
                                .value(crate::ui::kit::count(o.active_invites, "activa", "activas"))
                                .on_press(go(Route::Invites))
                                .into_element(),
                            NavRow::new(IconName::User, "Usuarios")
                                .trailing(Trailing::Count(o.users))
                                .on_press(go(Route::Users))
                                .into_element(),
                            NavRow::new(IconName::Users, "Grupos")
                                .trailing(Trailing::Count(o.groups))
                                .on_press(go(Route::Groups))
                                .into_element(),
                            NavRow::new(IconName::Rules, "Reglas de acceso")
                                .trailing(if o.requests > 0 {
                                    Trailing::Badge(o.requests)
                                } else {
                                    Trailing::Count(o.rules)
                                })
                                .on_press(go(Route::Rules))
                                .into_element(),
                        ],
                    )
                    .into_element(),
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Filter, "Filtro DNS")
                                .value(crate::ui::kit::count(o.dns_lists, "lista", "listas"))
                                .on_press(go(Route::DnsAdmin))
                                .into_element(),
                            NavRow::new(IconName::Globe, "Exit nodes")
                                .value(crate::ui::kit::count(o.exit_nodes, "activo", "activos"))
                                .on_press(go(Route::ExitNodes))
                                .into_element(),
                            counted(
                                NavRow::new(IconName::Server, "Infraestructura"),
                                o.infra_warnings,
                                "con avisos",
                            )
                            .on_press(go(Route::Infrastructure))
                            .into_element(),
                        ]
                        .into_iter()
                        .chain(identity.then(|| {
                            counted(
                                NavRow::new(IconName::Key, "Identidad"),
                                o.providers,
                                "proveedores",
                            )
                            .on_press(go(Route::Identity))
                            .into_element()
                        }))
                        .chain(integrations_row.clone().map(|value| {
                            NavRow::new(IconName::Plug, "Integraciones")
                                .value(value)
                                .on_press(go(Route::Integrations))
                                .into_element()
                        }))
                        .chain(federation.then(|| {
                            counted(
                                NavRow::new(IconName::Share, "Federación"),
                                o.federations,
                                "organización",
                            )
                            .on_press(go(Route::Federations))
                            .into_element()
                        }))
                        // Shares reach another organization only through
                        // federation; without it there is nothing to see.
                        .chain((federation || o.shares > 0).then(|| {
                            NavRow::new(IconName::Building, "Compartidos")
                                .trailing(Trailing::Count(o.shares))
                                .on_press(go(Route::Shares))
                                .into_element()
                        }))
                        .chain([
                            NavRow::new(IconName::Shield, "Roles")
                                .on_press(go(Route::Roles))
                                .into_element(),
                            if owner {
                                NavRow::new(IconName::Sliders, "Ajustes de la organización")
                            } else {
                                NavRow::new(IconName::Sliders, "Ajustes de la organización")
                                    .value("Solo lectura")
                            }
                            .on_press(go(Route::OrgSettings))
                            .into_element(),
                        ])
                        .collect(),
                    )
                    .into_element(),
                ]
            },
        );
        page(root_header(store), body, None)
    }
}

/// `row` with `count` and its noun as value, or a plain link when the
/// backend has no count.
fn counted(row: NavRow, count: Option<u32>, noun: &str) -> NavRow {
    match count {
        Some(n) => row.value(format!("{n} {noun}")),
        None => row,
    }
}

/// A03 / A04 Aprobaciones.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ApprovalsScreen;

impl Component for ApprovalsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let approvals = use_load(|b| b.approvals());
        let mut members = use_state(|| true);
        let busy = use_state(|| None::<(u32, bool)>);
        let body = loaded(
            &approvals.state.read(),
            p,
            move || approvals.reload(),
            |list| {
                if list.is_empty() {
                    let backend = backend.clone();
                    let mut empty = vec![
                        EmptyState::new(
                            IconName::Check,
                            "No hay dispositivos esperando",
                            "Los nuevos ingresos que necesiten aprobación aparecen acá.",
                        )
                        .into_element(),
                    ];
                    if backend.offers(Feature::ApproveMembers) {
                        empty.push(
                            card(p)
                                .child(
                                    NavRow::new(IconName::Shield, "Aprobar a miembros con cuenta")
                                        .trailing(Trailing::Toggle {
                                            on: *members.read(),
                                            locked: false,
                                        })
                                        .on_press(move || {
                                            let next = !*members.read();
                                            members.set(next);
                                            let future = backend.set_approve_members(next);
                                            crate::ui::store::detach(async move {
                                                if let Err(e) = future.await {
                                                    members.set(!next);
                                                    store.snack(Snack::error(
                                                        "approve-members",
                                                        format!("No se pudo cambiar: {e}"),
                                                    ));
                                                }
                                            });
                                        }),
                                )
                                .into_element(),
                        );
                        empty.push(hint("Con esto activo, solo los dispositivos que entran por invitación esperan aprobación.", p).into_element());
                    }
                    return empty;
                }
                let mut items = Vec::new();
                for a in list {
                    let decide = |approve: bool| {
                        let backend = backend.clone();
                        let name = a.name.clone();
                        let device = a.device;
                        let mut busy = busy;
                        move || {
                            busy.set(Some((device.0, approve)));
                            let future = backend.decide_approval(device, approve);
                            let name = name.clone();
                            crate::ui::store::detach(async move {
                                let r = future.await;
                                busy.set(None);
                                match r {
                                    Ok(()) => {
                                        approvals.reload();
                                        store.snack(Snack::success(
                                            format!("approval:{}", device.0),
                                            if approve {
                                                format!("{name} aprobado")
                                            } else {
                                                format!("{name} rechazado")
                                            },
                                        ));
                                    }
                                    Err(e) => store.snack(Snack::error(
                                        "approval",
                                        format!("No se pudo decidir: {e}"),
                                    )),
                                }
                            });
                        }
                    };
                    let working = *busy.read();
                    items.push(
                        rect()
                            .width(Size::fill())
                            .padding(12.)
                            .spacing(10.)
                            .child(
                                rect()
                                    .horizontal()
                                    .content(Content::flex())
                                    .spacing(10.)
                                    .cross_align(Alignment::center())
                                    .child(tile(device_icon(a.kind), TileTone::Neutral, p))
                                    .child(
                                        rect()
                                            .width(Size::flex(1.))
                                            .spacing(2.)
                                            .child(line(a.name.clone(), 14., 600, p.ink))
                                            .child(line(
                                                format!("{} {}, código {}", a.via, a.when, a.code),
                                                12.,
                                                400,
                                                p.ink_subtle,
                                            )),
                                    ),
                            )
                            .child(pair(
                                Btn::new("Rechazar")
                                    .secondary()
                                    .loading(working == Some((a.device.0, false)))
                                    .on_press(decide(false)),
                                Btn::new("Aprobar")
                                    .loading(working == Some((a.device.0, true)))
                                    .on_press(decide(true)),
                            ))
                            .into_element(),
                    );
                }
                vec![lead("Compará el código con el que ve la persona en su pantalla antes de aprobar.", p).into_element(), rows(p, items).into_element()]
            },
        );
        page(
            StackHeader::new("Aprobaciones", store.back_action()),
            body,
            None,
        )
    }
}

/// A08 Usuarios.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UsersScreen;

impl Component for UsersScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let query = use_state(String::new);
        let users = use_load(|b| b.users(String::new()));
        let q = query.read().to_lowercase();
        let body = loaded(
            &users.state.read(),
            p,
            move || users.reload(),
            |list| {
                let matches: Vec<_> = list
                    .iter()
                    .filter(|u| {
                        q.is_empty()
                            || u.name.to_lowercase().contains(&q)
                            || u.email.as_deref().is_some_and(|e| e.contains(&q))
                    })
                    .collect();
                let mut out = vec![SearchField::new(query, "Buscar usuarios").into_element()];
                if matches.is_empty() {
                    out.push(
                        EmptyState::new(
                            IconName::Search,
                            format!("Nada coincide con {}", query.read()),
                            "Probá con otro nombre o correo.",
                        )
                        .into_element(),
                    );
                    return out;
                }
                let total = matches.len();
                let items = matches
                    .into_iter()
                    .take(60)
                    .map(|u| {
                        let id = u.id;
                        let detail = match u.state {
                            UserState::Guest => sentence(&[
                                "Sin cuenta".into(),
                                crate::ui::kit::count(u.devices, "dispositivo", "dispositivos"),
                            ]),
                            UserState::Suspended => sentence(&[
                                u.email.clone().unwrap_or_default(),
                                "suspendido".into(),
                            ]),
                            UserState::Active => sentence(&[
                                u.email.clone().unwrap_or_default(),
                                crate::ui::kit::count(u.devices, "dispositivo", "dispositivos"),
                            ]),
                        };
                        let mut chips = rect().horizontal().spacing(6.).padding((4., 0., 0., 0.));
                        if u.admin {
                            chips = chips.child(
                                ChipItem::new("Admin")
                                    .tone(ChipTone::Selected)
                                    .icon(IconName::Shield),
                            );
                        }
                        match u.state {
                            UserState::Guest => {
                                chips = chips.child(ChipItem::new("Invitado").tone(ChipTone::Info));
                            }
                            UserState::Suspended => {
                                chips = chips.child(
                                    ChipItem::new("Suspendido")
                                        .tone(ChipTone::Danger)
                                        .icon(IconName::Ban),
                                );
                            }
                            UserState::Active => {}
                        }
                        for g in u.groups.iter().take(2) {
                            chips = chips.child(ChipItem::new(g.clone()).tone(ChipTone::Filled));
                        }
                        keyed(
                            id.0,
                            ResultRow::new(IconName::User, u.name.clone(), detail)
                                .avatar(u.initials.clone())
                                .extra(chips)
                                .on_press(move || store.go(Route::User(id))),
                        )
                    })
                    .collect();
                out.push(rows(p, items).into_element());
                if total > 60 {
                    out.push(
                        hint(format!("Se muestran 60 de {total}. Buscá para acotar."), p)
                            .into_element(),
                    );
                }
                out
            },
        );
        page(
            StackHeader::new("Usuarios", store.back_action()).action(
                IconName::Plus,
                "Invitar usuario",
                move || store.go(Route::NewInvite),
            ),
            body,
            None,
        )
    }
}

/// A09 Usuario, A10 invitado, A23 eliminar.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct UserScreen {
    pub id: UserId,
}

impl Component for UserScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let id = self.id;
        let user = use_load(move |b| b.user(id));
        let mut confirm = use_state(|| false);
        let busy = use_state(|| false);
        let name_edit = use_state(String::new);
        let title = user
            .state
            .read()
            .ready()
            .map_or_else(String::new, |u| u.summary.name.clone());
        let body = loaded(
            &user.state.read(),
            p,
            move || user.reload(),
            |u| {
                let s = &u.summary;
                let guest = s.state == UserState::Guest;
                let detail = if guest {
                    vec![format!(
                        "Entró con la invitación {} {}",
                        u.invite.clone().unwrap_or_default(),
                        u.joined
                    )]
                } else {
                    vec![
                        s.email.clone().unwrap_or_default(),
                        u.provider.clone().unwrap_or_default(),
                        u.since.clone(),
                    ]
                };
                let mut out = vec![
                    rect()
                        .horizontal()
                        .content(Content::flex())
                        .cross_align(Alignment::center())
                        .spacing(12.)
                        .padding(12.)
                        .width(Size::fill())
                        .background(p.surface)
                        .child(avatar(&s.initials, 32., p))
                        .child(
                            rect()
                                .width(Size::flex(1.))
                                .spacing(2.)
                                .child(line(s.name.clone(), 14., 600, p.ink))
                                .maybe(!sentence(&detail).is_empty(), |r| {
                                    r.child(meta(&detail, 12., p.ink_subtle))
                                }),
                        )
                        .into_element(),
                ];
                let backend_admin = backend.clone();
                let backend_suspend = backend.clone();
                if guest {
                    out.push(Banner::new(Tone::Info, "Todavía no vinculó una cuenta", "Cuando lo haga, este usuario pasa a su identidad real y conserva sus dispositivos y grupos.").into_element());
                    let backend_rename = backend.clone();
                    let mut name_edit = name_edit;
                    if name_edit.read().is_empty() {
                        name_edit.set(s.name.clone());
                    }
                    out.push(
                        TextField::new(name_edit)
                            .label("Nombre visible")
                            .helper("Lo ves vos y los demás miembros de sus grupos")
                            .on_submit(move || {
                                let future =
                                    backend_rename.rename_user(id, name_edit.read().clone());
                                crate::ui::store::detach(async move {
                                    store.snack(match future.await {
                                        Ok(()) => Snack::success("rename", "Nombre guardado"),
                                        Err(e) => Snack::error(
                                            "rename",
                                            format!("No se pudo guardar: {e}"),
                                        ),
                                    });
                                });
                            })
                            .into_element(),
                    );
                    out.push(
                        rows(
                            p,
                            vec![
                                NavRow::new(IconName::Users, "Grupos")
                                    .value(s.groups.join(", "))
                                    .on_press(move || store.go(Route::Groups))
                                    .into_element(),
                                NavRow::new(IconName::Phone, "Dispositivos")
                                    .trailing(Trailing::Count(s.devices))
                                    .on_press(move || store.go(Route::Users))
                                    .into_element(),
                                NavRow::new(IconName::Trash, "Eliminar usuario")
                                    .destructive()
                                    .on_press(move || confirm.set(true))
                                    .into_element(),
                            ],
                        )
                        .into_element(),
                    );
                    return out;
                }
                out.push(section("Grupos", p).into_element());
                let mut chips = rect()
                    .horizontal()
                    .content(Content::wrap_spacing(6.))
                    .spacing(6.)
                    .width(Size::fill());
                for g in &s.groups {
                    chips = chips.child(ChipItem::new(g.clone()).tone(ChipTone::Filled));
                }
                chips = chips.child(AddLink {
                    label: "Agregar".into(),
                    on_press: Action::new(move || store.go(Route::Groups)),
                });
                out.push(chips.into_element());
                out.push(section("Dispositivos", p).into_element());
                if u.devices.is_empty() {
                    out.push(hint("No tiene dispositivos en la red.", p).into_element());
                } else {
                    out.push(
                        rows(
                            p,
                            u.devices
                                .iter()
                                .map(|d| person_device_row(id, d, store))
                                .collect(),
                        )
                        .into_element(),
                    );
                }
                let admin = s.admin;
                let suspended = s.state == UserState::Suspended;
                let can_suspend = backend_suspend.offers(Feature::SuspendUser);
                out.push(
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Shield, "Es admin")
                                .trailing(Trailing::Toggle {
                                    on: admin,
                                    locked: false,
                                })
                                .on_press(move || {
                                    let future = backend_admin.set_user_admin(id, !admin);
                                    crate::ui::store::detach(async move {
                                        match future.await {
                                            Ok(()) => {
                                                user.reload();
                                                store.snack(Snack::success(
                                                    "admin",
                                                    if admin {
                                                        "Ya no es admin"
                                                    } else {
                                                        "Ahora es admin"
                                                    },
                                                ));
                                            }
                                            Err(e) => store.snack(Snack::error(
                                                "admin",
                                                format!("No se pudo cambiar: {e}"),
                                            )),
                                        }
                                    });
                                })
                                .into_element(),
                        ]
                        .into_iter()
                        .chain(can_suspend.then(|| {
                            NavRow::new(
                                IconName::Ban,
                                if suspended {
                                    "Reactivar acceso"
                                } else {
                                    "Suspender acceso"
                                },
                            )
                            .on_press(move || {
                                let future = backend_suspend.suspend_user(id, !suspended);
                                crate::ui::store::detach(async move {
                                    match future.await {
                                        Ok(()) => {
                                            user.reload();
                                            store.snack(Snack::success(
                                                "suspend",
                                                if suspended {
                                                    "Acceso reactivado"
                                                } else {
                                                    "Acceso suspendido"
                                                },
                                            ));
                                        }
                                        Err(e) => store.snack(Snack::error(
                                            "suspend",
                                            format!("No se pudo cambiar: {e}"),
                                        )),
                                    }
                                });
                            })
                            .into_element()
                        }))
                        .chain([NavRow::new(IconName::Trash, "Eliminar usuario")
                            .destructive()
                            .on_press(move || confirm.set(true))
                            .into_element()])
                        .collect(),
                    )
                    .into_element(),
                );
                out
            },
        );
        let who = user.state.read().ready().map(|u| {
            (
                u.summary
                    .email
                    .clone()
                    .unwrap_or_else(|| u.summary.name.clone()),
                u.summary.devices,
            )
        });
        page(StackHeader::new(title, store.back_action()), body, None).maybe_child((*confirm.read()).then_some(()).zip(who).map(|((), (who, devices))| {
            let backend = backend.clone();
            ConfirmDialog {
                title: format!("¿Eliminar a {who}?"),
                body: format!("Sus {devices} dispositivos se desconectan y pierden acceso a la red. No se puede deshacer."),
                confirm: "Eliminar".into(),
                danger: true,
                busy: *busy.read(),
                on_confirm: Action::new(move || {
                    let future = backend.delete_user(id);
                    run(busy, future, move |r| {
                        confirm.set(false);
                        match r {
                            Ok(()) => {
                                store.back();
                                store.bump();
                                store.snack(Snack::success("delete", "Usuario eliminado"));
                            }
                            Err(e) => store.snack(Snack::error("delete", format!("No se pudo eliminar: {e}"))),
                        }
                    });
                }),
                on_cancel: Action::new(move || confirm.set(false)),
            }
        }))
    }
}

/// A11 Grupos.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GroupsScreen;

impl Component for GroupsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let groups = use_load(|b| b.groups());
        let body = loaded(
            &groups.state.read(),
            p,
            move || groups.reload(),
            |list| {
                let items = list
                    .iter()
                    .map(|g| {
                        let id = g.id;
                        let mut parts = vec![if g.people > 0 {
                            crate::ui::kit::count(g.people, "persona", "personas")
                        } else {
                            crate::ui::kit::count(g.devices, "dispositivo", "dispositivos")
                        }];
                        parts.push(match g.rules {
                            0 => "sin reglas".into(),
                            1 => "1 regla".into(),
                            n => format!("{n} reglas"),
                        });
                        if let Some(dns) = &g.dns_profile {
                            parts.push(format!("DNS {}", dns.to_lowercase()));
                        }
                        keyed(
                            id.0,
                            ResultRow::new(IconName::Users, g.name.clone(), sentence(&parts))
                                .on_press(move || store.go(Route::Group(id))),
                        )
                    })
                    .collect();
                vec![rows(p, items).into_element(), hint("Un grupo junta personas o dispositivos. Las reglas dicen a qué llega cada grupo; sin regla, no hay acceso.", p).into_element()]
            },
        );
        let backend = use_backend();
        let look = use_look();
        let mut creating = use_state(|| false);
        let name = use_state(String::new);
        let busy = use_state(|| false);
        let error = use_state(|| None::<String>);
        page(
            StackHeader::new("Grupos", store.back_action()).action(
                IconName::Plus,
                "Nuevo grupo",
                move || {
                    let (mut name, mut error) = (name, error);
                    name.set(String::new());
                    error.set(None);
                    creating.set(true);
                },
            ),
            body,
            None,
        )
        .maybe(*creating.read(), |r| {
            let create = move || {
                let mut error = error;
                let wanted = name.read().trim().to_owned();
                if wanted.is_empty() {
                    error.set(Some("Poné un nombre para el grupo.".into()));
                    return;
                }
                let future = backend.create_group(wanted);
                run(busy, future, move |r| match r {
                    Ok(id) => {
                        creating.set(false);
                        groups.reload();
                        store.bump();
                        store.snack(Snack::success("group", "Grupo creado"));
                        store.go(Route::Group(id));
                    }
                    Err(e) => error.set(Some(e.to_string())),
                });
            };
            let submit = create.clone();
            let content = rect()
                .width(Size::fill())
                .spacing(16.)
                .child(line("Nuevo grupo", 16., 600, p.ink))
                .child(
                    TextField::new(name)
                        .label("Nombre")
                        .placeholder("Por ejemplo, devs")
                        .helper("Después sumás personas y lo usás en las reglas")
                        .error(error.read().clone())
                        .auto_focus()
                        .on_submit(submit),
                )
                .child(pair(
                    Btn::new("Cancelar")
                        .secondary()
                        .on_press(move || creating.set(false)),
                    Btn::new("Crear grupo")
                        .loading(*busy.read())
                        .on_press(create),
                ));
            r.child(modal(
                p,
                look.form.is_phone(),
                Action::new(move || creating.set(false)),
                content.into_element(),
            ))
        })
    }
}

/// A12 Grupo.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GroupScreen {
    pub id: GroupId,
}

impl Component for GroupScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let id = self.id;
        let group = use_load(move |b| b.group(id));
        let name = use_state(String::new);
        let mut confirm = use_state(|| false);
        let busy = use_state(|| false);
        let title = group
            .state
            .read()
            .ready()
            .map_or_else(String::new, |g| g.summary.name.clone());
        let body = loaded(
            &group.state.read(),
            p,
            move || group.reload(),
            |g| {
                let mut name = name;
                if name.read().is_empty() {
                    name.set(g.summary.name.clone());
                }
                let mut members = rect()
                    .horizontal()
                    .content(Content::wrap_spacing(6.))
                    .spacing(6.)
                    .width(Size::fill());
                for m in &g.members {
                    members = members.child(ChipItem::new(m.clone()).tone(ChipTone::Filled));
                }
                let extra = g
                    .summary
                    .people
                    .saturating_sub(u32::try_from(g.members.len()).unwrap_or(0));
                if extra > 0 {
                    members =
                        members.child(ChipItem::new(format!("{extra} más")).tone(ChipTone::Filled));
                }
                members = members.child(AddLink {
                    label: "Agregar".into(),
                    on_press: Action::new(move || store.go(Route::Users)),
                });
                let rename = {
                    let backend = backend.clone();
                    let current = g.summary.name.clone();
                    move || {
                        let wanted = name.read().trim().to_owned();
                        if wanted.is_empty() || wanted == current {
                            return;
                        }
                        let future = backend.rename_group(id, wanted);
                        crate::ui::store::detach(async move {
                            match future.await {
                                Ok(()) => {
                                    group.reload();
                                    store.bump();
                                    store.snack(Snack::success("group", "Nombre guardado"));
                                }
                                Err(e) => store.snack(Snack::error(
                                    "group",
                                    format!("No se pudo renombrar: {e}"),
                                )),
                            }
                        });
                    }
                };
                let field = TextField::new(name).label("Nombre").on_submit(rename);
                let field = if g.zone.is_empty() {
                    field.helper("Enter para guardar el nombre")
                } else {
                    field.helper(format!("También es su zona DNS: {}", g.zone))
                };
                let mut out = vec![
                    field.into_element(),
                    section(
                        format!(
                            "Miembros, {}",
                            g.summary
                                .people
                                .max(u32::try_from(g.members.len()).unwrap_or(0))
                        ),
                        p,
                    )
                    .into_element(),
                    members.into_element(),
                    section("Reglas que lo usan", p).into_element(),
                ];
                if g.rules.is_empty() {
                    out.push(
                        hint(
                            "Ninguna regla usa este grupo: sus miembros no llegan a nada.",
                            p,
                        )
                        .into_element(),
                    );
                }
                for rule in &g.rules {
                    out.push(
                        RuleCard::new(rule.clone())
                            .mode(CardMode::Plain)
                            .into_element(),
                    );
                }
                out.push(
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Filter, "Perfil DNS")
                                .value(
                                    g.summary
                                        .dns_profile
                                        .clone()
                                        .unwrap_or_else(|| "Ninguno".into()),
                                )
                                .on_press(move || store.go(Route::DnsGroup(id)))
                                .into_element(),
                            NavRow::new(IconName::Trash, "Eliminar grupo")
                                .destructive()
                                .on_press(move || confirm.set(true))
                                .into_element(),
                        ],
                    )
                    .into_element(),
                );
                out
            },
        );
        let group_name = title.clone();
        page(StackHeader::new(title, store.back_action()), body, None).maybe(*confirm.read(), |r| {
            r.child(ConfirmDialog {
                title: format!("¿Eliminar el grupo {group_name}?"),
                body:
                    "Las reglas que lo usan dejan de aplicar a sus miembros. No se puede deshacer."
                        .into(),
                confirm: "Eliminar".into(),
                danger: true,
                busy: *busy.read(),
                on_confirm: Action::new(move || {
                    let future = backend.delete_group(id);
                    run(busy, future, move |r| {
                        confirm.set(false);
                        match r {
                            Ok(()) => {
                                store.back();
                                store.bump();
                                store.snack(Snack::success("group", "Grupo eliminado"));
                            }
                            Err(e) => store
                                .snack(Snack::error("group", format!("No se pudo eliminar: {e}"))),
                        }
                    });
                }),
                on_cancel: Action::new(move || confirm.set(false)),
            })
        })
    }
}

/// One device of a person on A09: opens it to rename or revoke it.
fn person_device_row(user: UserId, device: &MyDevice, store: Store) -> Element {
    let id = device.id;
    let mut detail = Vec::new();
    if device.this_device {
        detail.push("Este dispositivo".to_owned());
    }
    if !device.os.is_empty() {
        detail.push(device.os.clone());
    }
    keyed(
        id.0,
        ResultRow::new(
            device_icon(device.kind),
            device.name.clone(),
            sentence(&detail),
        )
        .on_press(move || store.go(Route::PersonDevice { user, device: id })),
    )
}

/// Dispositivo de una persona (from A09): rename or revoke it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PersonDeviceScreen {
    pub user: UserId,
    pub device: DeviceId,
}

impl Component for PersonDeviceScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let (user_id, device_id) = (self.user, self.device);
        let user = use_load(move |b| b.user(user_id));
        let name = use_state(String::new);
        let mut confirm = use_state(|| false);
        let busy = use_state(|| false);
        let found = user.state.read().ready().map(|u| {
            (
                u.summary.name.clone(),
                u.devices.iter().find(|d| d.id == device_id).cloned(),
            )
        });
        let title = found
            .as_ref()
            .and_then(|(_, d)| d.as_ref().map(|d| d.name.clone()))
            .unwrap_or_default();
        let rename_backend = backend.clone();
        let body = loaded(
            &user.state.read(),
            p,
            move || user.reload(),
            |u| {
                let Some(device) = u.devices.iter().find(|d| d.id == device_id) else {
                    return vec![
                        EmptyState::new(
                            IconName::Laptop,
                            "Ya no está en la red",
                            "Este dispositivo fue revocado o eliminado.",
                        )
                        .into_element(),
                    ];
                };
                let mut name = name;
                if name.read().is_empty() {
                    name.set(device.name.clone());
                }
                let current = device.name.clone();
                let backend = rename_backend.clone();
                let rename = move || {
                    let wanted = name.read().trim().to_owned();
                    if wanted.is_empty() || wanted == current {
                        return;
                    }
                    let future = backend.rename_device(device_id, wanted);
                    crate::ui::store::detach(async move {
                        match future.await {
                            Ok(()) => {
                                user.reload();
                                store.bump();
                                store.snack(Snack::success("device", "Nombre guardado"));
                            }
                            Err(e) => store.snack(Snack::error(
                                "device",
                                format!("No se pudo renombrar: {e}"),
                            )),
                        }
                    });
                };
                let mut detail = vec![format!("De {}", u.summary.name)];
                if !device.os.is_empty() {
                    detail.push(device.os.clone());
                }
                vec![
                    rect()
                        .horizontal()
                        .content(Content::flex())
                        .cross_align(Alignment::center())
                        .spacing(12.)
                        .padding(12.)
                        .width(Size::fill())
                        .background(p.surface)
                        .child(tile(device_icon(device.kind), TileTone::Neutral, p))
                        .child(
                            rect()
                                .width(Size::flex(1.))
                                .spacing(2.)
                                .child(line(device.name.clone(), 14., 600, p.ink))
                                .child(meta(&detail, 12., p.ink_subtle)),
                        )
                        .into_element(),
                    TextField::new(name)
                        .label("Nombre del dispositivo")
                        .helper("Letras minúsculas, números y guiones. Enter para guardar")
                        .on_submit(rename)
                        .into_element(),
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Trash, "Revocar dispositivo")
                                .destructive()
                                .on_press(move || confirm.set(true))
                                .into_element(),
                        ],
                    )
                    .into_element(),
                    hint(
                        "Al revocarlo se desconecta enseguida y pierde acceso a la red. Para volver tiene que entrar de nuevo con una invitación.",
                        p,
                    )
                    .into_element(),
                ]
            },
        );
        let owner = found.map(|(owner, _)| owner).unwrap_or_default();
        let device_name = title.clone();
        page(StackHeader::new(title, store.back_action()), body, None).maybe(
            *confirm.read(),
            |r| {
                r.child(ConfirmDialog {
                    title: format!("¿Revocar {device_name}?"),
                    body: format!(
                        "El dispositivo de {owner} se desconecta y pierde acceso a la red. No se puede deshacer."
                    ),
                    confirm: "Revocar".into(),
                    danger: true,
                    busy: *busy.read(),
                    on_confirm: Action::new(move || {
                        let future = backend.revoke_device(device_id);
                        run(busy, future, move |r| {
                            confirm.set(false);
                            match r {
                                Ok(()) => {
                                    store.back();
                                    store.bump();
                                    store.snack(Snack::success("device", "Dispositivo revocado"));
                                }
                                Err(e) => store.snack(Snack::error(
                                    "device",
                                    format!("No se pudo revocar: {e}"),
                                )),
                            }
                        });
                    }),
                    on_cancel: Action::new(move || confirm.set(false)),
                })
            },
        )
    }
}

/// Ajustes de la organización: owners change them, other roles read them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct OrgSettingsScreen;

impl Component for OrgSettingsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let settings = use_load(|b| b.org_settings());
        let stale = use_state(String::new);
        let expiry = use_state(String::new);
        let busy = use_state(|| false);
        let error = use_state(|| None::<String>);
        let mut confirm_lock = use_state(|| false);
        let owner = store
            .status
            .read()
            .as_ref()
            .and_then(|s| s.admin)
            .is_some_and(|roles| roles.owner);
        let current = settings.state.read().ready().copied();
        // Saves one toggle of the settings and reloads them.
        let save = {
            let backend = backend.clone();
            move |next: OrgSettings| {
                let future = backend.set_org_settings(next);
                crate::ui::store::detach(async move {
                    match future.await {
                        Ok(_) => settings.reload(),
                        Err(e) => store
                            .snack(Snack::error("settings", format!("No se pudo cambiar: {e}"))),
                    }
                });
            }
        };
        let body = loaded(
            &settings.state.read(),
            p,
            move || settings.reload(),
            |s| {
                let (mut stale, mut expiry) = (stale, expiry);
                if stale.read().is_empty() {
                    stale.set(s.posture_stale_hours.to_string());
                }
                if expiry.read().is_empty() {
                    expiry.set(s.request_expiry_days.to_string());
                }
                let base = *s;
                let tokens = base.people_admins_create_tokens;
                let backend = backend.clone();
                let field = |value: State<String>, label: &str, helper: &str| {
                    let field = TextField::new(value).label(label).helper(helper);
                    if owner { field } else { field.read_only() }
                };
                let mut out = vec![
                    field(
                        stale,
                        "Postura vencida después de (horas)",
                        "Un informe de postura más viejo cuenta como no cumplido. De 1 a 720.",
                    )
                    .error(error.read().clone())
                    .into_element(),
                    field(
                        expiry,
                        "Las solicitudes vencen a los (días)",
                        "De 1 a 90. Una solicitud vencida ya no se puede aprobar.",
                    )
                    .into_element(),
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Key, "Admin de personas crea tokens")
                                .trailing(Trailing::Toggle {
                                    on: tokens,
                                    locked: !owner,
                                })
                                .enabled(owner)
                                .on_press(move || {
                                    let future = backend.set_org_settings(OrgSettings {
                                        people_admins_create_tokens: !tokens,
                                        ..base
                                    });
                                    crate::ui::store::detach(async move {
                                        match future.await {
                                            Ok(_) => settings.reload(),
                                            Err(e) => store.snack(Snack::error(
                                                "settings",
                                                format!("No se pudo cambiar: {e}"),
                                            )),
                                        }
                                    });
                                })
                                .into_element(),
                        ],
                    )
                    .into_element(),
                    hint(
                        "Con esto activo, quien tenga el rol Admin de personas puede crear tokens de API de su propio rol.",
                        p,
                    )
                    .into_element(),
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Lock, "Conexión bloqueada")
                                .trailing(Trailing::Toggle {
                                    on: base.lock_connection,
                                    locked: !owner,
                                })
                                .enabled(owner)
                                .on_press({
                                    let save = save.clone();
                                    move || {
                                        if base.lock_connection {
                                            save(OrgSettings {
                                                lock_connection: false,
                                                ..base
                                            });
                                        } else {
                                            confirm_lock.set(true);
                                        }
                                    }
                                })
                                .into_element(),
                            NavRow::new(IconName::ShieldCheck, "Excluir a quienes administran")
                                .trailing(Trailing::Toggle {
                                    on: base.lock_exempts_admins,
                                    locked: !owner || !base.lock_connection,
                                })
                                .enabled(owner && base.lock_connection)
                                .on_press({
                                    let save = save.clone();
                                    move || {
                                        save(OrgSettings {
                                            lock_exempts_admins: !base.lock_exempts_admins,
                                            ..base
                                        });
                                    }
                                })
                                .into_element(),
                        ],
                    )
                    .into_element(),
                    hint(
                        "Con esto activo, los miembros no pueden desconectarse, cerrar sesión ni cambiar de red. En computadoras solo quien administra el equipo puede detener el servicio. En teléfonos, la protección completa requiere la VPN siempre activa del sistema o la gestión del dispositivo.",
                        p,
                    )
                    .into_element(),
                ];
                if !owner {
                    out.push(
                        Banner::new(
                            Tone::Info,
                            "Solo lectura",
                            "Solo un propietario cambia los ajustes de la organización.",
                        )
                        .into_element(),
                    );
                }
                out
            },
        );
        let bar = current.filter(|_| owner).map(|base| {
            action_bar(
                None,
                vec![
                    Btn::new("Guardar")
                        .fill()
                        .loading(*busy.read())
                        .on_press(move || {
                            let mut error = error;
                            let (Ok(hours), Ok(days)) = (
                                stale.read().trim().parse::<u32>(),
                                expiry.read().trim().parse::<u32>(),
                            ) else {
                                error.set(Some("Escribí números enteros.".into()));
                                return;
                            };
                            error.set(None);
                            let future = backend.set_org_settings(OrgSettings {
                                posture_stale_hours: hours,
                                request_expiry_days: days,
                                ..base
                            });
                            run(busy, future, move |r| match r {
                                Ok(_) => {
                                    settings.reload();
                                    store.snack(Snack::success("settings", "Ajustes guardados"));
                                }
                                Err(e) => error.set(Some(e.to_string())),
                            });
                        })
                        .into_element(),
                ],
                p,
            )
            .into_element()
        });
        let lock_now = current.filter(|_| *confirm_lock.read()).map(|base| {
            let save = save.clone();
            Action::new(move || {
                confirm_lock.set(false);
                save(OrgSettings {
                    lock_connection: true,
                    ..base
                });
            })
        });
        page(
            StackHeader::new("Ajustes de la organización", store.back_action()),
            body,
            bar,
        )
        .maybe_child(lock_now.map(|on_confirm| ConfirmDialog {
            title: "¿Bloquear la conexión de los miembros?".into(),
            body: "Nadie salvo quien administra cada equipo podrá desconectarse, cerrar sesión ni cambiar de red. Se aplica en cuanto cada dispositivo recibe el cambio.".into(),
            confirm: "Bloquear".into(),
            danger: false,
            busy: false,
            on_confirm,
            on_cancel: Action::new(move || confirm_lock.set(false)),
        }))
    }
}

/// A18 Infraestructura.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InfrastructureScreen;

impl Component for InfrastructureScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let infra = use_load(|b| b.infrastructure());
        let body = loaded(
            &infra.state.read(),
            p,
            move || infra.reload(),
            |i| {
                let node_row = |n: &crate::backend::InfraNode, icon: IconName| {
                    InfraRow {
                        name: n.name.clone(),
                        detail: n.detail.clone(),
                        path: n.path.clone(),
                        icon,
                    }
                    .into_element()
                };
                let mut out = vec![
                    section("Coordinadores", p).into_element(),
                    rows(
                        p,
                        i.coordinators
                            .iter()
                            .map(|n| node_row(n, IconName::Server))
                            .collect(),
                    )
                    .into_element(),
                ];
                if !i.relays.is_empty() {
                    out.push(section("Relays y exit nodes", p).into_element());
                    out.push(
                        rows(
                            p,
                            i.relays
                                .iter()
                                .map(|n| {
                                    node_row(
                                        n,
                                        if n.exit {
                                            IconName::Exit
                                        } else {
                                            IconName::Route
                                        },
                                    )
                                })
                                .collect(),
                        )
                        .into_element(),
                    );
                }
                if let Some(down) = &i.warning {
                    out.push(
                        Banner::new(
                            Tone::Warning,
                            format!("{down} no responde"),
                            "Los dispositivos que lo usaban como exit node salen por su conexión.",
                        )
                        .action("Ver detalles", move || store.go(Route::ExitNodes))
                        .into_element(),
                    );
                }
                out
            },
        );
        page(
            StackHeader::new("Infraestructura", store.back_action()),
            body,
            None,
        )
    }
}

#[derive(Clone, PartialEq)]
struct InfraRow {
    name: String,
    detail: String,
    path: crate::backend::PeerPath,
    icon: IconName,
}

impl Component for InfraRow {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let parts: Vec<String> = self.detail.split(", ").map(str::to_owned).collect();
        rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(10.)
            .width(Size::fill())
            .height(Size::px(60.))
            .padding((0., 12.))
            .child(status_mark(&self.path, p))
            .child(tile(self.icon, TileTone::Neutral, p))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .spacing(2.)
                    .child(meta(
                        &self.name.split(", ").map(str::to_owned).collect::<Vec<_>>(),
                        14.,
                        p.ink,
                    ))
                    .child(meta(&parts, 12., p.ink_subtle)),
            )
            .child(Icon::new(IconName::ChevronRight, 16., p.ink_subtle))
    }
}

/// A19 Identidad.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct IdentityScreen;

impl Component for IdentityScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let identity = use_load(|b| b.identity());
        let mut invites = use_state(|| true);
        let body = loaded(
            &identity.state.read(),
            p,
            move || identity.reload(),
            |i| {
                let mut items: Vec<Element> = i
                    .providers
                    .iter()
                    .map(|pr| {
                        ResultRow::new(IconName::Key, pr.name.clone(), pr.detail.clone())
                            .on_press(move || store.go(Route::NewProvider))
                            .into_element()
                    })
                    .collect();
                items.push(
                    NavRow::new(IconName::Ticket, "Permitir invitaciones sin cuenta")
                        .trailing(Trailing::Toggle {
                            on: *invites.read(),
                            locked: false,
                        })
                        .on_press(move || {
                            let next = !*invites.read();
                            invites.set(next);
                        })
                        .into_element(),
                );
                vec![rows(p, items).into_element(), hint("Ningún proveedor es obligatorio. Las cuentas no se unen solas por email: cada vinculación la confirma la persona.", p).into_element()]
            },
        );
        page(
            StackHeader::new("Identidad", store.back_action()).action(
                IconName::Plus,
                "Agregar proveedor",
                move || store.go(Route::NewProvider),
            ),
            body,
            None,
        )
    }
}

/// A20 Agregar proveedor OIDC.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NewProviderScreen;

impl Component for NewProviderScreen {
    fn render(&self) -> impl IntoElement {
        let store = use_store();
        let backend = use_backend();
        let name = use_state(|| "Acme SSO".to_owned());
        let issuer = use_state(|| "https://sso.acme.example".to_owned());
        let client = use_state(|| "acequia-prod".to_owned());
        let secret = use_state(String::new);
        let busy = use_state(|| false);
        let mut error = use_state(|| None::<String>);
        let save = move || {
            let future = backend.save_provider(NewProvider {
                name: name.read().clone(),
                issuer: issuer.read().clone(),
                client_id: client.read().clone(),
                client_secret: secret.read().clone(),
            });
            run(busy, future, move |r| match r {
                Ok(()) => {
                    error.set(None);
                    store.back();
                    store.snack(Snack::success("provider", "Proveedor guardado"));
                }
                Err(e) => error.set(Some(e.to_string())),
            });
        };
        let body = vec![
            TextField::new(name)
                .label("Nombre visible")
                .helper("Así aparece en el botón de inicio de sesión")
                .into_element(),
            TextField::new(issuer)
                .label("Issuer")
                .helper("acequia lee la configuración desde /.well-known")
                .error(error.read().clone())
                .into_element(),
            TextField::new(client).label("Client ID").into_element(),
            TextField::new(secret)
                .label("Client secret")
                .password()
                .helper("Se guarda cifrado en el coordinador")
                .into_element(),
            pair(
                Btn::new("Probar")
                    .secondary()
                    .on_press(move || store.snack(Snack::success("probe", "El issuer respondió"))),
                Btn::new("Guardar").loading(*busy.read()).on_press(save),
            )
            .into_element(),
        ];
        page(
            StackHeader::new("Proveedor OIDC", store.back_action()),
            body,
            None,
        )
    }
}

/// A21 Federación.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FederationsScreen;

impl Component for FederationsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let list = use_load(|b| b.federations());
        let body = loaded(
            &list.state.read(),
            p,
            move || list.reload(),
            |feds| {
                let mut out = vec![lead("Conectá partes de tu red con otra organización. Cada lado decide qué comparte y lo puede cortar cuando quiera.", p).into_element()];
                for f in feds {
                    let chip = if f.active {
                        ChipItem::new("activa").tone(ChipTone::Filled)
                    } else {
                        ChipItem::new("Pendiente").tone(ChipTone::Warning)
                    };
                    out.push(
                        card(p)
                            .child(
                                ResultRow::new(IconName::Share, f.domain.clone(), f.detail.clone())
                                    .extra(rect().padding((4., 0., 0., 0.)).child(chip))
                                    .on_press(move || store.go(Route::Shares)),
                            )
                            .into_element(),
                    );
                }
                out
            },
        );
        page(
            StackHeader::new("Federación", store.back_action()).action(
                IconName::Plus,
                "Nueva federación",
                move || store.go(Route::NewFederation),
            ),
            body,
            None,
        )
    }
}

/// A22 Nueva federación.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NewFederationScreen;

impl Component for NewFederationScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let code = use_state(|| "ACQF-cliente.example-8D2F".to_owned());
        let preview = use_state(|| None::<crate::backend::FederationPreview>);
        let mut shared = use_state(|| vec![GroupId(11)]);
        let mut error = use_state(|| None::<String>);
        let busy = use_state(|| false);
        let backend_preview = backend.clone();
        use_side_effect(move || {
            let value = code.read().clone();
            let future = backend_preview.preview_federation(value);
            let mut preview = preview;
            crate::ui::store::detach(async move {
                match future.await {
                    Ok(p) => {
                        preview.set(Some(p));
                        error.set(None);
                    }
                    Err(e) => {
                        preview.set(None);
                        error.set(Some(e.to_string()));
                    }
                }
            });
        });
        let mut body = vec![
            TextField::new(code)
                .label("Código de la otra organización")
                .helper("Te lo pasa su admin por un canal privado")
                .error(error.read().clone())
                .into_element(),
        ];
        if let Some(pv) = preview.read().clone() {
            body.push(section("Verificá la huella con su admin", p).into_element());
            body.push(
                card(p)
                    .padding(14.)
                    .spacing(4.)
                    .cross_align(Alignment::center())
                    .child(text(pv.fingerprint.clone(), 18., 700, p.ink).letter_spacing(1.))
                    .child(meta(
                        &[format!("Clave de organización de {}", pv.domain)],
                        12.,
                        p.ink_subtle,
                    ))
                    .into_element(),
            );
            body.push(section("Qué compartís", p).into_element());
            let mut chips = rect()
                .horizontal()
                .content(Content::wrap_spacing(6.))
                .spacing(6.)
                .width(Size::fill());
            for (gid, name) in &pv.shareable {
                let on = shared.read().contains(gid);
                let gid = *gid;
                chips = chips.child(
                    ChipItem::new(name.clone())
                        .tone(if on {
                            ChipTone::Selected
                        } else {
                            ChipTone::Outline
                        })
                        .on_press(move || {
                            let mut list = shared.write();
                            if on {
                                list.retain(|g| *g != gid);
                            } else {
                                list.push(gid);
                            }
                        }),
                );
            }
            body.push(chips.into_element());
            let backend = backend;
            body.push(
                pair(
                    Btn::new("Cancelar")
                        .secondary()
                        .on_press(move || store.back()),
                    Btn::new("La huella coincide")
                        .loading(*busy.read())
                        .on_press(move || {
                            let future = backend
                                .confirm_federation(code.read().clone(), shared.read().clone());
                            run(busy, future, move |r| {
                                if r.is_ok() {
                                    store.back();
                                    store.snack(Snack::success(
                                        "federation",
                                        "Federación pedida; falta que confirmen del otro lado",
                                    ));
                                }
                            });
                        }),
                )
                .into_element(),
            );
        }
        page(
            StackHeader::new("Nueva federación", store.back_action()),
            body,
            None,
        )
    }
}

/// A17 Filtro DNS (admin): profiles, allowed domains, enforcement.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DnsAdminScreen;

impl Component for DnsAdminScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let dns = use_load(|b| b.dns_profiles());
        let mut enforced = use_state(|| None::<bool>);
        let body = loaded(
            &dns.state.read(),
            p,
            move || dns.reload(),
            |d| {
                let profiles: Vec<Element> = d
                    .profiles
                    .iter()
                    .map(|pr| {
                        let mut chips = rect().horizontal().spacing(6.).padding((4., 0., 0., 0.));
                        for (_, g) in &pr.groups {
                            chips = chips.child(ChipItem::new(g.clone()).tone(ChipTone::Filled));
                        }
                        let first = pr.groups.first().map(|(id, _)| *id);
                        ResultRow::new(IconName::Filter, pr.name.clone(), pr.summary.clone())
                            .extra(chips)
                            .on_press(move || {
                                if let Some(id) = first {
                                    store.go(Route::DnsGroup(id));
                                }
                            })
                            .into_element()
                    })
                    .collect();
                let groups: Vec<Element> = d
                    .groups
                    .iter()
                    .map(|g| {
                        let id = g.id;
                        let detail = if g.allowed > 0 {
                            format!(
                                "{}, {} permitidos",
                                g.filter,
                                crate::ui::kit::count(g.allowed, "dominio", "dominios")
                            )
                        } else {
                            g.filter.clone()
                        };
                        ResultRow::new(IconName::Users, g.name.clone(), detail)
                            .on_press(move || store.go(Route::DnsGroup(id)))
                            .into_element()
                    })
                    .collect();
                let mut settings = Vec::new();
                if let Some(waiting) = d.unblock_requests {
                    settings.push(
                        NavRow::new(IconName::Bell, "Pedidos de desbloqueo")
                            .trailing(Trailing::Badge(waiting))
                            .into_element(),
                    );
                }
                if let Some(saved) = d.enforced {
                    let on = enforced.read().unwrap_or(saved);
                    settings.push(
                        NavRow::new(IconName::Lock, "Exigir el filtro (no se puede pausar)")
                            .trailing(Trailing::Toggle { on, locked: false })
                            .on_press(move || enforced.set(Some(!on)))
                            .into_element(),
                    );
                }
                let mut out = Vec::new();
                if !profiles.is_empty() {
                    out.push(section("Perfiles", p).into_element());
                    out.push(rows(p, profiles).into_element());
                }
                out.push(section("Por grupo", p).into_element());
                if groups.is_empty() {
                    out.push(
                        hint(
                            "Todavía no hay grupos. El filtro DNS se asigna a un grupo.",
                            p,
                        )
                        .into_element(),
                    );
                } else {
                    out.push(rows(p, groups).into_element());
                }
                if !settings.is_empty() {
                    out.push(rows(p, settings).into_element());
                }
                out
            },
        );
        page(
            StackHeader::new("Filtro DNS", store.back_action()),
            body,
            None,
        )
    }
}
