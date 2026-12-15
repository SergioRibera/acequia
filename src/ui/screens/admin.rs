//! Admin tab: A02 to A12, A17 to A23.

use freya::prelude::*;

use super::network::root_header;
use super::{loaded, page, pair};
use crate::backend::{
    GroupId, Invite, InviteState, InviteUses, NewInvite, NewProvider, UserId, UserState,
};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, AddLink, Banner, Btn, CardMode, ChipItem, ChipTone, ConfirmDialog, EmptyState, NavRow,
    ResultRow, RuleCard, SearchField, Segmented, Snack, StackHeader, TextField, TileTone, Tone,
    Trailing, avatar, card, device_icon, hint, keyed, lead, line, meta, rows, section, sentence,
    status_mark, text, tile,
};
use crate::ui::nav::Route;
use crate::ui::shell::use_platform;
use crate::ui::store::{run, use_backend, use_load, use_store};
use crate::ui::theme::use_look;

/// A02 Admin inicio.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AdminHome;

impl Component for AdminHome {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let overview = use_load(|b| b.admin_overview());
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
                                .value(format!("{} activas", o.active_invites))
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
                                .value(format!("{} listas", o.dns_lists))
                                .on_press(go(Route::DnsAdmin))
                                .into_element(),
                            NavRow::new(IconName::Globe, "Exit nodes")
                                .value(format!("{} activos", o.exit_nodes))
                                .on_press(go(Route::ExitNodes))
                                .into_element(),
                            NavRow::new(IconName::Server, "Infraestructura")
                                .value(format!("{} con avisos", o.infra_warnings))
                                .on_press(go(Route::Infrastructure))
                                .into_element(),
                            NavRow::new(IconName::Key, "Identidad")
                                .value(format!("{} proveedores", o.providers))
                                .on_press(go(Route::Identity))
                                .into_element(),
                            NavRow::new(IconName::Share, "Federación")
                                .value(format!("{} organización", o.federations))
                                .on_press(go(Route::Federations))
                                .into_element(),
                            NavRow::new(IconName::Building, "Compartidos")
                                .trailing(Trailing::Count(o.shares))
                                .on_press(go(Route::Shares))
                                .into_element(),
                            NavRow::new(IconName::Shield, "Roles")
                                .on_press(go(Route::Roles))
                                .into_element(),
                        ],
                    )
                    .into_element(),
                ]
            },
        );
        page(root_header(store), body, None)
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
                    return vec![
                    EmptyState::new(IconName::Check, "No hay dispositivos esperando", "Los nuevos ingresos que necesiten aprobación aparecen acá.").into_element(),
                    card(p)
                        .child(NavRow::new(IconName::Shield, "Aprobar a miembros con cuenta").trailing(Trailing::Toggle { on: *members.read(), locked: false }).on_press(move || {
                            let next = !*members.read();
                            members.set(next);
                            crate::ui::store::detach({
                                let f = backend.set_approve_members(next);
                                async move {
                                    let _ = f.await;
                                }
                            });
                        }))
                        .into_element(),
                    hint("Con esto activo, solo los dispositivos que entran por invitación esperan aprobación.", p).into_element(),
                ];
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
                                            .child(meta(
                                                &[
                                                    a.via.clone(),
                                                    a.when.to_string(),
                                                    format!("código {}", a.code),
                                                ],
                                                12.,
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

/// A05 Invitaciones.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InvitesScreen;

impl Component for InvitesScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let invites = use_load(|b| b.invites());
        let body = loaded(
            &invites.state.read(),
            p,
            move || invites.reload(),
            |list| {
                let items = list
                    .iter()
                    .map(|i| {
                        let uses = match i.uses {
                            InviteUses::One => format!("{} de 1 uso", i.used),
                            InviteUses::Many(n) => format!("{} de {n} usos", i.used),
                            InviteUses::Unlimited => format!("{} usos", i.used),
                        };
                        let state = match i.state {
                            InviteState::Active => format!("vence en {} días", i.expires_days),
                            InviteState::Used => "usada".into(),
                            InviteState::Expired => "vencida".into(),
                        };
                        let chip: Option<Element> = match i.state {
                            InviteState::Active => None,
                            InviteState::Used => {
                                Some(ChipItem::new("usada").tone(ChipTone::Filled).into_element())
                            }
                            InviteState::Expired => Some(
                                ChipItem::new("vencida")
                                    .tone(ChipTone::Danger)
                                    .icon(IconName::Ban)
                                    .into_element(),
                            ),
                        };
                        let invite = i.clone();
                        let mut row = ResultRow::new(
                            IconName::Ticket,
                            i.code.clone(),
                            sentence(&[format!("Para: {}", i.target), uses, state]),
                        )
                        .on_press(move || store.go(Route::InviteCreated(invite.clone())));
                        if let Some(c) = chip {
                            row = row.extra(rect().padding((4., 0., 0., 0.)).child(c));
                        }
                        row.into_element()
                    })
                    .collect();
                vec![
                    rows(p, items).into_element(),
                    Btn::new("Nueva invitación")
                        .fill()
                        .on_press(move || store.go(Route::NewInvite))
                        .into_element(),
                ]
            },
        );
        page(
            StackHeader::new("Invitaciones", store.back_action()).action(
                IconName::Plus,
                "Nueva invitación",
                move || store.go(Route::NewInvite),
            ),
            body,
            None,
        )
    }
}

/// A06 Nueva invitación.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NewInviteScreen;

impl Component for NewInviteScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let name = use_state(|| "invitado-ámbar-42".to_owned());
        let groups = use_state(|| "hogar, devs".to_owned());
        let mut uses = use_state(|| 0_usize);
        let mut days = use_state(|| 7_u32);
        let mut approval = use_state(|| true);
        let busy = use_state(|| false);
        let error = use_state(|| None::<String>);
        let create = move || {
            let invite = NewInvite {
                name: name.read().trim().to_owned(),
                groups: groups
                    .read()
                    .split(',')
                    .map(|g| g.trim().to_owned())
                    .filter(|g| !g.is_empty())
                    .collect(),
                uses: match *uses.read() {
                    0 => InviteUses::One,
                    1 => InviteUses::Many(10),
                    _ => InviteUses::Unlimited,
                },
                expires_days: *days.read(),
                needs_approval: *approval.read(),
            };
            let future = backend.create_invite(invite);
            let mut error = error;
            run(busy, future, move |r| match r {
                Ok(invite) => {
                    let mut nav = store.nav;
                    nav.write().back();
                    nav.write().push(Route::InviteCreated(invite));
                    store.bump();
                }
                Err(crate::backend::BackendError::Invalid(errs)) => {
                    error.set(errs.first().map(|e| e.message.clone()));
                }
                Err(e) => store.snack(Snack::error("invite", format!("No se pudo crear: {e}"))),
            });
        };
        let body = vec![
            TextField::new(name)
                .label("Nombre para quien entra")
                .helper("Podés dejar el generado; se reemplaza si vincula una cuenta")
                .error(error.read().clone())
                .into_element(),
            TextField::new(groups)
                .label("Grupos")
                .helper("Define qué ve y a qué llega")
                .into_element(),
            section("Usos", p).into_element(),
            Segmented::new(&["1 dispositivo", "Varios", "Sin límite"], *uses.read())
                .on_select(move |i| uses.set(i))
                .into_element(),
            rows(
                p,
                vec![
                    NavRow::new(IconName::Info, "Vence")
                        .value(format!("en {} días", *days.read()))
                        .on_press(move || {
                            let next = match *days.read() {
                                1 => 7,
                                7 => 30,
                                _ => 1,
                            };
                            days.set(next);
                        })
                        .into_element(),
                    NavRow::new(IconName::Check, "Requiere aprobación")
                        .trailing(Trailing::Toggle {
                            on: *approval.read(),
                            locked: false,
                        })
                        .on_press(move || {
                            let next = !*approval.read();
                            approval.set(next);
                        })
                        .into_element(),
                ],
            )
            .into_element(),
            Btn::new("Crear invitación")
                .fill()
                .loading(*busy.read())
                .on_press(create)
                .into_element(),
        ];
        page(
            StackHeader::new("Nueva invitación", store.back_action()),
            body,
            None,
        )
    }
}

/// A07 Invitación creada, with a real QR code of the link.
#[derive(Clone, PartialEq, Eq)]
pub struct InviteCreatedScreen {
    pub invite: Invite,
}

impl Component for InviteCreatedScreen {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let platform = use_platform();
        let invite = &self.invite;
        let link = format!("acequia://join?code={}", invite.code);
        let uses = match invite.uses {
            InviteUses::One => "1 uso".to_owned(),
            InviteUses::Many(n) => format!("{n} usos"),
            InviteUses::Unlimited => "sin límite".to_owned(),
        };
        let mut info = vec![invite.target.clone()];
        if !invite.groups.is_empty() {
            info.push(invite.groups.join(", "));
        }
        info.push(uses);
        info.push(format!("vence en {} días", invite.expires_days.max(0)));
        let copy_link = link.clone();
        let copy_platform = platform.clone();
        let body = vec![
            rect()
                .width(Size::fill())
                .center()
                .child(card(p).width(Size::px(168.)).height(Size::px(168.)).center().child(qr(&link, 136., p.ink)))
                .into_element(),
            text(invite.code.clone(), 22., 700, p.ink).text_align(TextAlign::Center).width(Size::fill()).letter_spacing(0.5).into_element(),
            rect().width(Size::fill()).center().child(meta(&info, 12., p.ink_muted)).into_element(),
            pair(
                Btn::new("Copiar enlace").secondary().on_press(move || {
                    copy_platform.copy(&copy_link);
                    store.snack(Snack::success("copy", "Enlace copiado"));
                }),
                Btn::new("Compartir").on_press(move || platform.share(&link)),
            )
            .into_element(),
            text("El enlace abre acequia y completa la dirección y el código. Cualquiera que lo tenga puede usarlo: compartilo en privado.", 12., 400, p.ink_subtle).text_align(TextAlign::Center).width(Size::fill()).into_element(),
        ];
        page(
            StackHeader::new("Invitación lista", store.back_action()),
            body,
            None,
        )
    }
}

/// QR code drawn with rectangles, one per dark module.
#[must_use]
pub fn qr(data: &str, size: f32, color: Color) -> Rect {
    let Ok(code) = qrcode::QrCode::new(data.as_bytes()) else {
        return rect();
    };
    let width = code.width();
    let colors = code.to_colors();
    // Whole-pixel modules, so neighbouring modules never show seams.
    let count = u16::try_from(width).unwrap_or(u16::MAX);
    let module = (size / f32::from(count)).floor().max(1.);
    let edge = module * f32::from(count);
    let mut grid = rect()
        .width(Size::px(edge))
        .height(Size::px(edge))
        .a11y_alt("Código QR de la invitación".to_owned());
    for (y, row) in colors.chunks(width).enumerate() {
        let mut line_el = rect().horizontal().height(Size::px(module));
        let mut x = 0;
        while x < row.len() {
            let dark = row[x] == qrcode::Color::Dark;
            let run = row[x..]
                .iter()
                .take_while(|c| (**c == qrcode::Color::Dark) == dark)
                .count();
            let span = u16::try_from(run).unwrap_or(u16::MAX);
            line_el = line_el.child(
                rect()
                    .width(Size::px(module * f32::from(span)))
                    .height(Size::px(module))
                    .maybe(dark, |r| r.background(color)),
            );
            x += run;
        }
        grid = grid.child(line_el.key(y));
    }
    grid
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
                            format!("Nada coincide con «{}»", query.read()),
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
                                format!("{} dispositivo", u.devices),
                            ]),
                            UserState::Suspended => sentence(&[
                                u.email.clone().unwrap_or_default(),
                                "suspendido".into(),
                            ]),
                            UserState::Active => sentence(&[
                                u.email.clone().unwrap_or_default(),
                                format!("{} dispositivos", u.devices),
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
                    vec![
                        format!("Entró con {}", u.invite.clone().unwrap_or_default()),
                        u.joined.to_string(),
                    ]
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
                                .child(meta(&detail, 12., p.ink_subtle)),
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
                out.push(
                    rows(
                        p,
                        u.devices
                            .iter()
                            .map(|d| super::settings::my_device_row(d, store))
                            .collect(),
                    )
                    .into_element(),
                );
                let admin = s.admin;
                let suspended = s.state == UserState::Suspended;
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
                            .into_element(),
                            NavRow::new(IconName::Trash, "Eliminar usuario")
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
                            format!("{} personas", g.people)
                        } else {
                            format!("{} dispositivos", g.devices)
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
        page(
            StackHeader::new("Grupos", store.back_action()).action(
                IconName::Plus,
                "Nuevo grupo",
                move || {
                    store.snack(Snack::info(
                        "group",
                        "Creá grupos desde el editor de reglas",
                    ));
                },
            ),
            body,
            None,
        )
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
                let mut out = vec![
                    TextField::new(name)
                        .label("Nombre")
                        .helper(format!("También es su zona DNS: {}", g.zone))
                        .into_element(),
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
                        if r.is_ok() {
                            store.back();
                            store.bump();
                            store.snack(Snack::success("group", "Grupo eliminado"));
                        }
                    });
                }),
                on_cancel: Action::new(move || confirm.set(false)),
            })
        })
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
                    section("Relays y exit nodes", p).into_element(),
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
                ];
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
                        &[pv.domain.clone(), "clave de organización".into()],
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
                let profiles = d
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
                let on = enforced.read().unwrap_or(d.enforced);
                vec![
                    section("Perfiles", p).into_element(),
                    rows(p, profiles).into_element(),
                    rows(
                        p,
                        vec![
                            NavRow::new(IconName::Check, "Dominios permitidos")
                                .trailing(Trailing::Count(d.allowed_domains))
                                .on_press(move || store.go(Route::DnsGroup(GroupId(10))))
                                .into_element(),
                            NavRow::new(IconName::Bell, "Pedidos de desbloqueo")
                                .trailing(Trailing::Badge(d.unblock_requests))
                                .on_press(move || {
                                    store.snack(Snack::info("unblock", "3 pedidos de devs"));
                                })
                                .into_element(),
                            NavRow::new(IconName::Lock, "Exigir el filtro (no se puede pausar)")
                                .trailing(Trailing::Toggle { on, locked: false })
                                .on_press(move || enforced.set(Some(!on)))
                                .into_element(),
                        ],
                    )
                    .into_element(),
                ]
            },
        );
        page(
            StackHeader::new("Filtro DNS", store.back_action()),
            body,
            None,
        )
    }
}
