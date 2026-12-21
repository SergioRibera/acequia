//! Red tab: M01 to M13, M22, A01, A24 and P28.

use freya::prelude::*;

use super::{loaded, page, pair};
use crate::backend::{
    BackendHandle, Connection, DeviceId, ExitChoice, Feature, Peer, PeerDetail, PeerPath, Status,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Action, Banner, Btn, ChipItem, ChipTone, ConfirmDialog, ConnectionCard, EmptyState, FieldRow,
    NavRow, PeerRow, ResultEnd, ResultRow, RootHeader, SearchField, Snack, StackHeader, Tone,
    Trailing, card, device_icon, hint, icon_tile, interactive, keyed, lead, line, loading, meta,
    radio_mark, rows, section, status_mark, text, use_interaction, verdict,
};
use crate::ui::nav::{Route, Tab};
use crate::ui::shell::use_platform;
use crate::ui::store::{run, use_backend, use_live_load, use_load, use_store};
use crate::ui::theme::{Palette, use_look};

/// Most rows drawn at once; the rest load on demand.
const PAGE: usize = 100;

/// Subtitle of the Connection card for a status.
fn connection_subtitle(status: &Status, peers: usize) -> Vec<String> {
    match &status.connection {
        Connection::Connected => match &status.exit_node {
            Some(exit) => vec![format!("Todo el tráfico sale por {}", exit.name)],
            None => vec![status.device.clone()],
        },
        Connection::Connecting { peers: n } => vec![format!(
            "Negociando rutas con {} dispositivos",
            if *n == 0 {
                u32::try_from(peers).unwrap_or(u32::MAX)
            } else {
                *n
            }
        )],
        Connection::Degraded => vec!["Coordinador inaccesible; los peers siguen".into()],
        Connection::Disconnected => vec!["Tu tráfico no pasa por acequia".into()],
        Connection::SessionExpired => vec!["La sesión de este dispositivo expiró".into()],
        Connection::ServiceDown { retry_in } => vec![format!("Reintentando en {retry_in} s")],
    }
}

/// How long a toggle keeps reading the status after the service took
/// it, until the connection settles.
const FOLLOW_FOR: std::time::Duration = std::time::Duration::from_secs(20);

/// Between two reads while a toggle follows the connection.
const FOLLOW_EVERY: std::time::Duration = std::time::Duration::from_secs(1);

/// Asks the service to connect (`up`) or disconnect and follows it.
///
/// The card shows the change at once ([`Store::asked_up`]), the status is
/// read as soon as the service answered and then every second until the
/// connection settles, whatever the events do; a refusal goes back to
/// what the service reports and says why.
///
/// [`Store::asked_up`]: crate::ui::store::Store::asked_up
pub fn follow_toggle(store: crate::ui::store::Store, backend: &BackendHandle, up: bool) {
    let mut asked = store.asked_up;
    asked.set(Some(up));
    let change = backend.set_connected(up);
    let backend = backend.clone();
    crate::ui::store::detach(async move {
        let result = change.await;
        let mut status = store.status;
        if let Ok(now) = backend.status().await {
            status.set(Some(now));
        }
        asked.set(None);
        if let Err(err) = result {
            store.snack(Snack::error(
                "connection",
                format!(
                    "No se pudo {}: {err}",
                    if up { "conectar" } else { "desconectar" }
                ),
            ));
            return;
        }
        let start = std::time::Instant::now();
        while start.elapsed() < FOLLOW_FOR
            && status
                .peek()
                .as_ref()
                .is_some_and(|s| matches!(s.connection, Connection::Connecting { .. }))
        {
            crate::backend::sleep(FOLLOW_EVERY).await;
            if store.asked_up.peek().is_some() {
                return;
            }
            if let Ok(now) = backend.status().await {
                status.set_if_modified(Some(now));
            }
        }
    });
}

/// The root header shared by tab roots.
pub fn root_header(store: crate::ui::store::Store) -> RootHeader {
    let status = store.status.read().clone();
    RootHeader {
        switcher: super::networks::switcher(store),
        initials: status
            .as_ref()
            .map_or_else(String::new, |s| s.initials.clone()),
        on_avatar: Some(Action::new(move || {
            store.open(Tab::Settings, Route::Account);
        })),
    }
}

/// M01 Red: connection, quick rows, search, group filter and peers.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NetworkScreen;

/// Seconds since the Unix epoch.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

impl Component for NetworkScreen {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let backend = use_backend();
        let platform = use_platform();
        let query = use_state(String::new);
        let mut group = use_state(|| None::<String>);
        let mut shown = use_state(|| PAGE);
        let is_admin = store
            .status
            .read()
            .as_ref()
            .is_some_and(|s| s.admin.is_some());
        let approvals = use_load(move |b| {
            if is_admin {
                b.approvals()
            } else {
                Box::pin(async { Ok(vec![]) })
            }
        });
        let background_platform = platform.clone();
        use_hook(move || {
            if background_platform.background_controls() {
                super::background::refresh(store, &background_platform);
            }
        });

        let Some(status) = store.status.read().clone() else {
            return page(root_header(store), vec![loading(p).into_element()], None);
        };
        if let Some((body, bar)) = super::networks::switching_body(store, &backend, p) {
            return page(root_header(store), body, Some(bar));
        }
        let peers = store.peers.read().clone().unwrap_or_default();
        let others: Vec<&Peer> = peers.iter().filter(|peer| !peer.this_device).collect();
        // What the person just asked for shows at once; the service's
        // answer and its events take over from there.
        let asked = *store.asked_up.read();
        let connection = match asked {
            Some(true) => Connection::Connecting { peers: 0 },
            Some(false) => Connection::Disconnected,
            None => status.connection.clone(),
        };
        let on = connection.wants_up();

        let toggle = {
            let backend = backend.clone();
            Action::new(move || {
                if store.asked_up.peek().is_some() {
                    return;
                }
                follow_toggle(store, &backend, !on);
            })
        };

        let mut body = Vec::new();
        match &status.connection {
            Connection::Degraded => body.push(
                Banner::new(
                    Tone::Warning,
                    "Coordinador inaccesible",
                    "Los peers conocidos siguen conectados; los cambios de policy esperan.",
                )
                .action("Ver detalles", move || {
                    store.open(Tab::Settings, Route::Diagnostics);
                })
                .into_element(),
            ),
            Connection::ServiceDown { .. } => {
                let backend = backend;
                body.push(
                    Banner::new(
                        Tone::Danger,
                        "El servicio de acequia no responde",
                        "La app no puede hablar con acequia-service en este equipo.",
                    )
                    .action("Reintentar ahora", move || {
                        let future = backend.status();
                        let mut status_state = store.status;
                        crate::ui::store::detach(async move {
                            if let Ok(s) = future.await {
                                status_state.set(Some(s));
                            }
                        });
                    })
                    .into_element(),
                );
            }
            Connection::SessionExpired => body.push(
                Banner::new(
                    Tone::Danger,
                    "La sesión expiró",
                    "Volvé a iniciar sesión para seguir conectado.",
                )
                .action("Iniciar sesión", move || {
                    store.open(Tab::Settings, Route::Account);
                })
                .into_element(),
            ),
            _ => {}
        }
        if let Some(list) = approvals.state.read().ready().filter(|l| !l.is_empty()) {
            let names: Vec<String> = list.iter().map(|a| a.name.clone()).collect();
            body.push(
                Banner::new(
                    Tone::Info,
                    format!("{} dispositivos esperan aprobación", list.len()),
                    format!("{}.", crate::ui::kit::and_list(&names)),
                )
                .action("Revisar", move || store.open(Tab::Admin, Route::Approvals))
                .into_element(),
            );
        }
        let locked = status.locked && status.connection.wants_up();
        let subtitle = connection_subtitle(
            &Status {
                connection: connection.clone(),
                ..status.clone()
            },
            others.len(),
        );
        body.push(
            ConnectionCard {
                subtitle,
                connection,
                address: (status.connection == Connection::Connected
                    && asked.is_none()
                    && status.exit_node.is_none())
                .then(|| status.ipv6.clone()),
                on_copy: Some(Action::new({
                    let platform = platform;
                    let address = status.ipv6.clone();
                    move || {
                        platform.copy(&address);
                        store.snack(Snack::success("copy", "Dirección copiada"));
                    }
                })),
                on_toggle: (!locked).then_some(toggle),
                locked,
            }
            .into_element(),
        );
        if let Some(banner) = super::background::home_banner(store, unix_now()) {
            body.push(banner);
        }
        let reachable = matches!(
            status.connection,
            Connection::Connected | Connection::Connecting { .. } | Connection::Degraded
        );
        let exit_value = match &status.exit_node {
            Some(exit) => {
                let region = exit_region(exit);
                Trailing::Meta(if region.is_empty() {
                    vec![exit.name.clone()]
                } else {
                    vec![exit.name.clone(), region]
                })
            }
            None => Trailing::Value("Ninguno".into()),
        };
        let dns_value = match (reachable && status.dns_active, status.dns_blocked_day) {
            (true, Some(blocked)) => format!("{blocked} bloqueados en 24 h"),
            (true, None) => "Activo".into(),
            (false, _) => "En pausa".into(),
        };
        body.push(
            rows(
                p,
                vec![
                    NavRow::new(IconName::Exit, "Exit node")
                        .trailing(exit_value)
                        .on_press(move || store.go(Route::ExitNode))
                        .into_element(),
                    NavRow::new(IconName::Filter, "Filtro DNS")
                        .value(dns_value)
                        .on_press(move || store.open(Tab::Dns, Route::Dns))
                        .into_element(),
                ],
            )
            .into_element(),
        );

        let invite = move || {
            if is_admin {
                store.open(Tab::Admin, Route::NewInvite);
            } else {
                store.snack(Snack::info(
                    "invite",
                    "Pedile una invitación a quien administra la red",
                ));
            }
        };
        match &status.connection {
            Connection::Disconnected
            | Connection::SessionExpired
            | Connection::ServiceDown { .. } => {
                let (title, text) = match &status.connection {
                    Connection::SessionExpired => (
                        "Volvé a entrar para reconectar",
                        "Tus dispositivos y grupos se mantienen.",
                    ),
                    Connection::ServiceDown { .. } => (
                        "Sin servicio, sin red",
                        "Si el problema sigue, abrí Diagnóstico en Ajustes.",
                    ),
                    _ => (
                        "Estás fuera de la red",
                        "Activá la conexión para ver y alcanzar los dispositivos de tus grupos.",
                    ),
                };
                body.push(
                    EmptyState::new(IconName::Network, title, text)
                        .button("Invitar a alguien", IconName::Ticket, invite)
                        .into_element(),
                );
            }
            _ if others.is_empty() => {
                body.push(
                    EmptyState::new(
                        IconName::Network,
                        "Todavía no ves otros dispositivos",
                        "Cuando alguien de tus grupos se conecte, aparece acá.",
                    )
                    .button("Invitar a alguien", IconName::Ticket, invite)
                    .into_element(),
                );
            }
            _ => {
                let mut groups: Vec<String> = Vec::new();
                for g in peers
                    .iter()
                    .filter(|peer| peer.path != PeerPath::Blocked)
                    .flat_map(|peer| peer.groups.iter())
                {
                    if !groups.contains(g) {
                        groups.push(g.clone());
                    }
                }
                groups.truncate(5);
                let q = query.read().to_lowercase();
                let selected = group.read().clone();
                let matches: Vec<&Peer> = peers
                    .iter()
                    .filter(|peer| selected.as_ref().is_none_or(|g| peer.groups.contains(g)))
                    .filter(|peer| {
                        q.is_empty()
                            || peer.name.to_lowercase().contains(&q)
                            || peer.owner.to_lowercase().contains(&q)
                    })
                    .collect();
                body.push(SearchField::new(query, "Buscar dispositivos").into_element());
                let mut chips = rect()
                    .horizontal()
                    .content(Content::wrap_spacing(6.))
                    .spacing(6.)
                    .width(Size::fill());
                chips = chips.child(
                    ChipItem::new("Todos")
                        .tone(if selected.is_none() {
                            ChipTone::Selected
                        } else {
                            ChipTone::Outline
                        })
                        .on_press(move || group.set(None)),
                );
                for g in groups {
                    let active = selected.as_deref() == Some(g.as_str());
                    let value = g.clone();
                    chips = chips.child(
                        ChipItem::new(g)
                            .tone(if active {
                                ChipTone::Selected
                            } else {
                                ChipTone::Outline
                            })
                            .on_press(move || {
                                group.set(if active { None } else { Some(value.clone()) });
                            }),
                    );
                }
                body.push(chips.into_element());
                let filtering = !q.is_empty() || selected.is_some();
                body.push(
                    section(
                        if filtering {
                            format!("{} de {}", matches.len(), peers.len())
                        } else {
                            crate::ui::kit::count(
                                u64::try_from(peers.len()).unwrap_or(u64::MAX),
                                "dispositivo",
                                "dispositivos",
                            )
                        },
                        p,
                    )
                    .into_element(),
                );
                if matches.is_empty() {
                    let what = if q.is_empty() {
                        selected.unwrap_or_default()
                    } else {
                        query.read().clone()
                    };
                    body.push(
                        EmptyState::new(
                            IconName::Search,
                            format!("Nada coincide con {what}"),
                            "Probá con otro nombre o quitá el filtro de grupo.",
                        )
                        .into_element(),
                    );
                } else {
                    let limit = *shown.read();
                    let total = matches.len();
                    let items: Vec<Element> = matches
                        .into_iter()
                        .take(limit)
                        .map(|peer| {
                            let id = peer.id;
                            let row = PeerRow::new(peer.clone());
                            keyed(id.0, row.on_press(move || store.go(Route::Peer(id))))
                        })
                        .collect();
                    body.push(rows(p, items).into_element());
                    if total > limit {
                        body.push(
                            Btn::new(format!("Mostrar {} más", (total - limit).min(PAGE)))
                                .secondary()
                                .fill()
                                .on_press(move || *shown.write() += PAGE)
                                .into_element(),
                        );
                    }
                }
            }
        }
        page(root_header(store), body, None)
    }
}

fn exit_region(exit: &ExitChoice) -> String {
    match &exit.path {
        PeerPath::Relay {
            region: Some(region),
            ..
        } => region.clone(),
        _ => exit.region.clone(),
    }
}

/// M10, M11, M12, A24: one device.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PeerScreen {
    pub id: DeviceId,
}

impl Component for PeerScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let platform = use_platform();
        let backend = use_backend();
        let id = self.id;
        let detail = use_live_load(move |b| b.peer(id));
        let busy = use_state(|| false);
        let admin = store.status.read().as_ref().and_then(|s| s.admin).is_some();
        let title = detail
            .state
            .read()
            .ready()
            .map_or_else(String::new, |d| d.peer.name.clone());
        let body = loaded(
            &detail.state.read(),
            p,
            move || detail.reload(),
            |d| peer_body(d, p, store, &platform, &backend, busy, admin),
        );
        page(StackHeader::new(title, store.back_action()), body, None)
    }
}

fn peer_body(
    d: &PeerDetail,
    p: Palette,
    store: crate::ui::store::Store,
    platform: &crate::ui::shell::PlatformHandle,
    backend: &crate::backend::BackendHandle,
    busy: State<bool>,
    admin: bool,
) -> Vec<Element> {
    let peer = &d.peer;
    let seen = d.seen.map(|seen| format!("visto {seen}"));
    let ms = |latency: &Option<u32>| latency.map(|ms| format!("{ms} ms"));
    let (state_line, detail): (Vec<String>, Vec<String>) = match &peer.path {
        PeerPath::Direct { latency_ms } => (
            vec!["Conectado por ruta directa".into()],
            [Some(d.os.clone()), ms(latency_ms), seen]
                .into_iter()
                .flatten()
                .collect(),
        ),
        PeerPath::Relay { region, latency_ms } => (
            vec![match region {
                Some(region) => format!("Conectado por relay {region}"),
                None => "Conectado por relay".into(),
            }],
            vec![match ms(latency_ms) {
                Some(ms) => format!("{ms}; la ruta directa no está disponible"),
                None => "La ruta directa no está disponible".into(),
            }],
        ),
        PeerPath::Online => (
            vec!["En línea".into()],
            vec![d.os.clone(), "se conecta con el primer paquete".into()],
        ),
        PeerPath::Connecting => (vec!["Conectando".into()], vec![d.os.clone()]),
        PeerPath::Offline { since } => (
            vec!["Fuera de línea".into()],
            [
                since.map(|since| format!("visto {since}")),
                Some(d.os.clone()),
            ]
            .into_iter()
            .flatten()
            .collect(),
        ),
        PeerPath::Unknown => (vec![peer.name.clone()], vec![d.os.clone()]),
        PeerPath::Blocked => (
            vec!["Bloqueado por la policy".into()],
            vec![if admin {
                "Ningún grupo tuyo llega a oficina".into()
            } else {
                "Existe en la red, pero no tenés acceso".into()
            }],
        ),
    };
    let detail: Vec<String> = detail.into_iter().filter(|part| !part.is_empty()).collect();
    let mut out = Vec::new();
    out.push(
        card(p)
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(12.)
            .padding(12.)
            .child(icon_tile(
                device_icon(peer.kind),
                44.,
                p.sunken,
                p.ink_muted,
            ))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .spacing(2.)
                    .child(
                        rect()
                            .horizontal()
                            .cross_align(Alignment::center())
                            .spacing(6.)
                            .child(status_mark(&peer.path, p))
                            .child(meta_strong(&state_line, p)),
                    )
                    .child(meta(&detail, 12., p.ink_subtle)),
            )
            .into_element(),
    );
    if let Some(block) = &d.posture_block {
        let id = peer.id;
        out.push(
            Banner::new(
                Tone::Warning,
                "No podés acceder por ahora",
                format!(
                    "Tu equipo no cumple un requisito de la regla que te da acceso: {}.",
                    crate::ui::kit::requirements(&block.unmet).to_lowercase()
                ),
            )
            .icon(IconName::Shield)
            .action("Cómo resolverlo", move || {
                store.go(Route::PostureBlocked(id));
            })
            .into_element(),
        );
    }
    match &peer.path {
        PeerPath::Relay { .. } => out.push(
            Banner::new(Tone::Info, "Va por un relay", "Hay un NAT estricto en el camino. acequia vuelve a la ruta directa apenas se pueda.")
                .action("Qué significa", {
                    let platform = platform.clone();
                    move || platform.open("https://github.com/SergioRibera/acequia/blob/main/docs/design.md")
                })
                .into_element(),
        ),
        PeerPath::Blocked if admin => out.push(
            Banner::new(Tone::Danger, "Ninguna regla te da acceso", "Como admin podés abrir el acceso o probar quién llega.")
                .action("Crear regla", move || {
                    let mut draft = store.draft;
                    draft.set(crate::ui::screens::rules::Draft::new_rule());
                    store.go(Route::RuleEditor);
                })
                .into_element(),
        ),
        PeerPath::Blocked => {
            let backend = backend.clone();
            let id = peer.id;
            let groups = crate::ui::kit::and_list(&d.my_groups);
            let banner = Banner::new(Tone::Danger, "Ninguna regla te da acceso", format!("Tus grupos ({groups}) no tienen reglas hacia {}.", peer.groups.first().unwrap_or(&peer.owner)));
            // Without a call to ask for access, only the explanation shows.
            let banner = if backend.offers(Feature::RequestAccess) {
                banner.action("Pedir acceso", move || {
                    let future = backend.request_access(id);
                    run(busy, future, move |r| {
                        store.snack(match r {
                            Ok(()) => Snack::success("access", "Pedido enviado a quien administra la red"),
                            Err(e) => Snack::error("access", format!("No se pudo pedir acceso: {e}")),
                        });
                    });
                })
            } else {
                banner
            };
            out.push(banner.into_element());
        }
        _ => {}
    }
    let copy = |label: &'static str, value: String| {
        let platform = platform.clone();
        move || {
            platform.copy(&value);
            store.snack(Snack::success("copy", format!("{label} copiada")));
        }
    };
    out.push(section("Direcciones", p).into_element());
    out.push(
        rows(
            p,
            vec![
                FieldRow::new("Nombre", d.fqdn.clone())
                    .on_copy(copy("Dirección", d.fqdn.clone()))
                    .into_element(),
                FieldRow::new("IPv6", d.ipv6.clone())
                    .on_copy(copy("Dirección", d.ipv6.clone()))
                    .into_element(),
                match &d.ipv4 {
                    Some(v4) => FieldRow::new("IPv4 en este equipo", v4.clone())
                        .on_copy(copy("Dirección", v4.clone()))
                        .into_element(),
                    None => FieldRow::new("IPv4 en este equipo", "Sin asignar")
                        .color(p.ink_subtle)
                        .into_element(),
                },
            ],
        )
        .into_element(),
    );
    out.push(section("Acceso", p).into_element());
    let access: Option<Element> = match (&d.access, d.allowed) {
        (Some(a), _) => Some(
            rect()
                .width(Size::fill())
                .padding((8., 12.))
                .spacing(2.)
                .child(line("Podés usar", 12., 400, p.ink_subtle))
                .child(
                    text(
                        format!(
                            "{}, por la regla de {} a {}",
                            and_ports(&a.ports),
                            a.rule_from,
                            a.rule_to
                        ),
                        14.,
                        400,
                        p.ink,
                    )
                    .width(Size::fill()),
                )
                .into_element(),
        ),
        (None, Some(true)) => {
            Some(FieldRow::new("Desde tus grupos", "Tenés acceso").into_element())
        }
        (None, Some(false)) => Some(
            FieldRow::new("Desde tus grupos", "Sin acceso")
                .color(p.danger)
                .into_element(),
        ),
        (None, None) => None,
    };
    out.push(
        rows(
            p,
            access
                .into_iter()
                .chain([FieldRow::new(
                    "Grupos",
                    if peer.groups.is_empty() {
                        "Ninguno".into()
                    } else {
                        peer.groups.join(", ")
                    },
                )
                .into_element()])
                .collect(),
        )
        .into_element(),
    );
    if peer.path.reachable() {
        let fqdn = d.fqdn.clone();
        let platform = platform.clone();
        let name = peer.name.clone();
        let backend = backend.clone();
        let id = peer.id;
        out.push(
            pair(
                Btn::new("Probar conexión").secondary().on_press(move || {
                    if *busy.read() {
                        return;
                    }
                    let name = name.clone();
                    let future = backend.ping(id);
                    run(busy, future, move |answer| {
                        store.snack(match answer {
                            Ok(Some(ms)) => {
                                Snack::success("ping", format!("{name} respondió en {ms} ms"))
                            }
                            Ok(None) => Snack::error(
                                "ping",
                                format!(
                                    "{name} no respondió en {} s",
                                    crate::backend::PING_WAIT_SECS
                                ),
                            ),
                            Err(e) => Snack::error("ping", format!("No se pudo probar: {e}")),
                        });
                    });
                }),
                Btn::new("Copiar dirección").ghost().on_press(move || {
                    platform.copy(&fqdn);
                    store.snack(Snack::success("copy", "Dirección copiada"));
                }),
            )
            .into_element(),
        );
    }
    out
}

/// "Conectado · directo" with the first part in bold.
fn meta_strong(parts: &[String], p: Palette) -> Rect {
    let mut row = rect()
        .horizontal()
        .cross_align(Alignment::center())
        .spacing(5.);
    for (i, part) in parts.iter().enumerate() {
        if i > 0 {
            row = row.child(
                rect()
                    .width(Size::px(3.))
                    .height(Size::px(3.))
                    .corner_radius(2.)
                    .background(p.ink),
            );
        }
        row = row.child(line(part.clone(), 14., 600, p.ink));
    }
    row
}

/// M13 Exit node picker, with M22 confirmation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExitNodeScreen;

impl Component for ExitNodeScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let choices = use_live_load(|b| b.exit_nodes_available());
        let mut confirm = use_state(|| None::<ExitChoice>);
        let mut local = use_state(|| true);
        let busy = use_state(|| false);
        let current = store
            .status
            .read()
            .as_ref()
            .and_then(|s| s.exit_node.as_ref().map(|e| e.id));
        let apply = {
            let backend = backend.clone();
            move |exit: Option<ExitChoice>| {
                let future = backend.set_exit_node(exit.as_ref().map(|e| e.id));
                let mut confirm = confirm;
                run(busy, future, move |r| {
                    confirm.set(None);
                    store.snack(match (r, exit) {
                        (Ok(()), Some(e)) => {
                            Snack::success("exit", format!("Tu tráfico sale por {}", e.name))
                        }
                        (Ok(()), None) => Snack::success("exit", "Salís por tu conexión"),
                        (Err(e), _) => {
                            Snack::error("exit", format!("No se pudo cambiar el exit node: {e}"))
                        }
                    });
                });
            }
        };
        let body = loaded(
            &choices.state.read(),
            p,
            move || choices.reload(),
            |list| {
                let none_apply = apply.clone();
                let mut items = vec![
                    exit_row(
                        "Ninguno".into(),
                        vec!["Salís por tu conexión".into()],
                        None,
                        current.is_none(),
                        true,
                        Action::new(move || none_apply(None)),
                    )
                    .into_element(),
                ];
                for choice in list {
                    let online = choice.path.reachable();
                    let mut detail = vec![choice.region.clone()];
                    match &choice.path {
                        PeerPath::Direct {
                            latency_ms: Some(ms),
                        } => detail.push(format!("{ms} ms")),
                        PeerPath::Relay {
                            latency_ms: Some(ms),
                            ..
                        } => detail.push(format!("{ms} ms por relay")),
                        PeerPath::Direct { .. } | PeerPath::Online => {
                            detail.push("en línea".into());
                        }
                        PeerPath::Relay { .. } => detail.push("por relay".into()),
                        _ => detail.push("fuera de línea".into()),
                    }
                    detail.retain(|part| !part.is_empty());
                    let c = choice.clone();
                    items.push(
                        exit_row(
                            choice.name.clone(),
                            detail,
                            Some(choice.path.clone()),
                            current == Some(choice.id),
                            online,
                            Action::new(move || confirm.set(Some(c.clone()))),
                        )
                        .into_element(),
                    );
                }
                let backend = backend.clone();
                let mut out = vec![
                    lead("Elegí por dónde sale tu tráfico a internet. Lo de la red acequia siempre va directo.", p).into_element(),
                    rows(p, items).into_element(),
                ];
                if backend.offers(Feature::LocalNetwork) {
                    out.push(
                        card(p)
                            .child(
                                NavRow::new(IconName::Home, "Acceso a mi red local")
                                    .trailing(Trailing::Toggle {
                                        on: *local.read(),
                                        locked: false,
                                    })
                                    .on_press(move || {
                                        let next = !*local.read();
                                        local.set(next);
                                        let future = backend.set_local_network(next);
                                        crate::ui::store::detach(async move {
                                            if let Err(e) = future.await {
                                                local.set(!next);
                                                store.snack(Snack::error(
                                                    "lan",
                                                    format!("No se pudo cambiar: {e}"),
                                                ));
                                            }
                                        });
                                    }),
                            )
                            .into_element(),
                    );
                }
                out
            },
        );
        let pending = confirm.read().clone();
        page(
            StackHeader::new("Exit node", store.back_action()),
            body,
            None,
        )
        .maybe_child(pending.map(|exit| {
            let apply = apply.clone();
            let e = exit.clone();
            ConfirmDialog {
                title: format!("¿Usar {} como exit node?", exit.name),
                body: format!(
                    "Todo tu tráfico a internet va a salir por {} ({}).",
                    exit.name,
                    exit_region(&exit)
                ),
                confirm: "Usar exit node".into(),
                danger: false,
                busy: *busy.read(),
                on_confirm: Action::new(move || apply(Some(e.clone()))),
                on_cancel: Action::new(move || confirm.set(None)),
            }
        }))
    }
}

const fn exit_row(
    name: String,
    detail: Vec<String>,
    path: Option<PeerPath>,
    selected: bool,
    enabled: bool,
    action: Action,
) -> ExitRow {
    ExitRow {
        name,
        detail,
        path,
        selected,
        enabled,
        action,
    }
}

#[derive(Clone, PartialEq)]
struct ExitRow {
    name: String,
    detail: Vec<String>,
    path: Option<PeerPath>,
    selected: bool,
    enabled: bool,
    action: Action,
}

impl Component for ExitRow {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let state = use_interaction();
        let hovered = *state.hovered.read() && self.enabled;
        let el = rect()
            .horizontal()
            .content(Content::flex())
            .cross_align(Alignment::center())
            .spacing(12.)
            .width(Size::fill())
            .height(Size::px(56.))
            .padding((0., 12., 0., 10.))
            .background(if hovered { p.sunken } else { p.surface })
            .opacity(if self.enabled { 1. } else { 0.45 })
            .a11y_builder({
                let selected = self.selected;
                move |n| n.set_selected(selected)
            })
            .child(radio_mark(self.selected, self.enabled, p))
            .child(
                rect()
                    .width(Size::flex(1.))
                    .spacing(2.)
                    .child(line(self.name.clone(), 14., 500, p.ink))
                    .child(meta(&self.detail, 12., p.ink_subtle)),
            )
            .maybe_child(self.path.as_ref().map(|path| status_mark(path, p)))
            .maybe(state.keyboard_focused(), |r| {
                r.shadow(Shadow::new().inset().spread(2.).color(p.focus))
            });
        interactive(
            el,
            state,
            self.enabled && !self.selected,
            AccessibilityRole::RadioButton,
            Some(self.action.clone()),
        )
    }
}

/// P28: the member is blocked by a device requirement.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PostureBlockedScreen {
    pub id: DeviceId,
}

impl Component for PostureBlockedScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let platform = use_platform();
        let backend = use_backend();
        let id = self.id;
        let detail = use_live_load(move |b| b.peer(id));
        let busy = use_state(|| false);
        let title = detail
            .state
            .read()
            .ready()
            .map_or_else(String::new, |d| d.peer.name.clone());
        let body = loaded(
            &detail.state.read(),
            p,
            move || detail.reload(),
            |d| {
                let Some(block) = d.posture_block.clone() else {
                    return vec![
                        Banner::new(
                            Tone::Success,
                            "Ya cumplís los requisitos",
                            "Podés acceder a este dispositivo.",
                        )
                        .into_element(),
                    ];
                };
                let platform = platform.clone();
                let backend = backend.clone();
                vec![
                verdict(Tone::Warning, IconName::Shield, "No podés acceder por ahora", &format!("Tu equipo no cumple un requisito de la regla que te da acceso: {}.", describe_unmet(&block.unmet)), p).into_element(),
                card(p)
                    .padding(12.)
                    .spacing(8.)
                    .child(line("Cómo resolverlo", 14., 600, p.ink))
                    .child(text(block.how_to.clone(), 14., 400, p.ink).width(Size::fill()))
                    .child(hint("acequia vuelve a comprobar cada hora, o cuando toques Comprobar ahora.", p))
                    .into_element(),
                Btn::new(block.settings_label.clone()).fill().on_press(move || platform.open("ms-settings:deviceencryption")).into_element(),
                Btn::new("Comprobar ahora")
                    .secondary()
                    .fill()
                    .loading(*busy.read())
                    .on_press(move || {
                        let future = backend.check_posture();
                        run(busy, future, move |r| {
                            store.snack(match r {
                                Ok(e) if e.unmet.is_empty() => Snack::success("posture", "Ya cumplís los requisitos"),
                                Ok(_) => Snack::info("posture", "Todavía falta un requisito"),
                                Err(e) => Snack::error("posture", format!("No se pudo comprobar: {e}")),
                            });
                        });
                    })
                    .into_element(),
                ResultRow::new(IconName::Clock, "Además, solo en horario", block.schedule.unwrap_or_default()).end(ResultEnd::Nothing).into_element(),
            ]
            },
        );
        page(StackHeader::new(title, store.back_action()), body, None)
    }
}

fn describe_unmet(unmet: &[crate::backend::PostureCheck]) -> String {
    unmet
        .iter()
        .map(|c| match c {
            crate::backend::PostureCheck::DiskEncrypted => "el disco no está cifrado",
            crate::backend::PostureCheck::OsCurrent => "el sistema no está al día",
            crate::backend::PostureCheck::ScreenLock => "no hay bloqueo de pantalla",
            crate::backend::PostureCheck::Firewall => "el firewall está apagado",
            crate::backend::PostureCheck::ClientVersion => "acequia está desactualizado",
        })
        .collect::<Vec<_>>()
        .join(" y ")
}

/// "TCP 22, 443, 8080" as the boards write it: "TCP 22, 443 y 8080".
fn and_ports(ports: &str) -> String {
    match ports.rsplit_once(", ") {
        Some((head, last)) => format!("{head} y {last}"),
        None => ports.to_owned(),
    }
}
