//! Pickers of the rule editor: P04, P05 / MP05, P06, P07, P08.

use freya::prelude::*;

use super::super::page;
use crate::backend::mock::describe_ports;
use crate::backend::{
    PickScope, PortRange, PostureCheck, Protocol, Schedule, SearchHit, Target, TargetKind,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Action, Btn, ChipItem, ChipTone, DayToggle, EmptyState, FieldMessage, ResultEnd, ResultRow,
    SearchField, Segmented, StackHeader, TextField, TileTone, ValueField, action_bar, caps, card,
    hint, lead, line, loading, rows, stat_row, text,
};
use crate::ui::store::{use_backend, use_store};
use crate::ui::theme::{Palette, use_look};

/// Which selector a picker fills.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PickFor {
    Who { except: bool },
    Reaches,
}

const fn hit_icon(target: &Target) -> (IconName, TileTone) {
    match target {
        Target::Group { .. } => (IconName::Users, TileTone::Accent),
        Target::User { .. } | Target::OwnDevices => (IconName::User, TileTone::Info),
        Target::Device { .. } => (IconName::Laptop, TileTone::Neutral),
        Target::Org { .. } => (IconName::Network, TileTone::Warning),
        Target::Internet { .. } => (IconName::Globe, TileTone::Info),
        Target::Shared { .. } => (IconName::Building, TileTone::Warning),
        Target::Missing { .. } => (IconName::Ban, TileTone::Danger),
    }
}

fn same(a: &Target, b: &Target) -> bool {
    a.label() == b.label() && std::mem::discriminant(a) == std::mem::discriminant(b)
}

/// P04 Quién / P05 Puede acceder a: search first, at most 20 results.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PickTargetScreen {
    pub scope: PickFor,
}

impl Component for PickTargetScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let mut draft = store.draft;
        let query = use_state(String::new);
        let mut kind = use_state(|| TargetKind::All);
        let results = use_state(|| None::<crate::backend::SearchResults>);
        let scope = self.scope;
        let api_scope = if scope == PickFor::Reaches {
            PickScope::Reaches
        } else {
            PickScope::Who
        };
        use_side_effect(move || {
            let future = backend.directory_search(query.read().clone(), *kind.read(), api_scope);
            let mut results = results;
            crate::ui::store::detach(async move {
                if let Ok(r) = future.await {
                    results.set(Some(r));
                }
            });
        });
        let chosen: Vec<Target> = {
            let d = draft.read();
            match scope {
                PickFor::Who { except: false } => d.rule.who.any_of.clone(),
                PickFor::Who { except: true } => d.rule.who.except.clone(),
                PickFor::Reaches => d.rule.reaches.any_of.clone(),
            }
        };
        let toggle = move |target: Target| {
            move || {
                let mut d = draft.write();
                let list = match scope {
                    PickFor::Who { except: false } => &mut d.rule.who.any_of,
                    PickFor::Who { except: true } => &mut d.rule.who.except,
                    PickFor::Reaches => &mut d.rule.reaches.any_of,
                };
                if let Some(pos) = list.iter().position(|t| same(t, &target)) {
                    list.remove(pos);
                } else {
                    list.push(target.clone());
                }
                if matches!(target, Target::Internet { .. }) {
                    d.rule.ports.clear();
                }
            }
        };
        let row = |hit: &SearchHit, dimmed: bool| -> Element {
            let (icon, tone) = hit_icon(&hit.target);
            let selected = chosen.iter().any(|t| same(t, &hit.target));
            let title = match &hit.target {
                Target::Internet { name, .. } => name.clone(),
                other => other.label(),
            };
            let mut r = ResultRow::new(icon, title, hit.detail.clone())
                .tone(tone)
                .selected(selected)
                .dimmed(dimmed)
                .end(ResultEnd::Check(selected))
                .on_press(toggle(hit.target.clone()));
            if let Target::Shared { partner, .. } = &hit.target {
                r = r.extra(
                    rect().padding((4., 0., 0., 0.)).child(
                        ChipItem::new(partner.clone())
                            .tone(ChipTone::Partner)
                            .icon(IconName::Building),
                    ),
                );
            }
            r.into_element()
        };
        let mut body = vec![
            SearchField::new(query, "Buscar grupos, personas o dispositivos")
                .auto_focus()
                .into_element(),
        ];
        if scope != PickFor::Reaches {
            let current = *kind.read();
            let mut chips = rect()
                .horizontal()
                .content(Content::wrap_spacing(6.))
                .spacing(6.)
                .width(Size::fill());
            for (k, label) in [
                (TargetKind::All, "Todo"),
                (TargetKind::Groups, "Grupos"),
                (TargetKind::People, "Personas"),
                (TargetKind::Devices, "Dispositivos"),
            ] {
                chips = chips.child(
                    ChipItem::new(label)
                        .tone(if current == k {
                            ChipTone::Selected
                        } else {
                            ChipTone::Outline
                        })
                        .on_press(move || kind.set(k)),
                );
            }
            body.push(chips.into_element());
        }
        match results.read().clone() {
            None => body.push(loading(p).into_element()),
            Some(r) => {
                if scope == PickFor::Reaches && query.read().is_empty() {
                    body.push(caps("Atajos", p).into_element());
                    body.push(
                        rows(p, r.shortcuts.iter().map(|h| row(h, false)).collect()).into_element(),
                    );
                    if !r.exits.is_empty() {
                        body.push(caps("Internet por un exit node", p).into_element());
                        body.push(
                            rows(
                                p,
                                r.exits
                                    .iter()
                                    .map(|h| {
                                        row(
                                            h,
                                            matches!(
                                                h.target,
                                                Target::Internet { online: false, .. }
                                            ),
                                        )
                                    })
                                    .collect(),
                            )
                            .into_element(),
                        );
                    }
                    if !r.partners.is_empty() {
                        body.push(caps("Otras organizaciones", p).into_element());
                        body.push(
                            rows(p, r.partners.iter().map(|h| row(h, false)).collect())
                                .into_element(),
                        );
                    }
                } else if r.hits.is_empty() {
                    body.push(
                        EmptyState::new(
                            IconName::Search,
                            format!("Nada coincide con «{}»", query.read()),
                            "Probá con otro nombre o cambiá el filtro.",
                        )
                        .into_element(),
                    );
                } else {
                    body.push(
                        rows(p, r.hits.iter().map(|h| row(h, false)).collect()).into_element(),
                    );
                    body.push(
                        hint(
                            format!(
                                "{} de {} resultados. Seguí escribiendo para acotar.",
                                r.hits.len(),
                                r.total
                            ),
                            p,
                        )
                        .into_element(),
                    );
                    if scope != PickFor::Reaches {
                        body.push(caps("Atajos", p).into_element());
                        body.push(
                            rows(p, r.shortcuts.iter().map(|h| row(h, false)).collect())
                                .into_element(),
                        );
                    }
                }
            }
        }
        let title = match scope {
            PickFor::Who { except: false } => "Quién",
            PickFor::Who { except: true } => "Excepto",
            PickFor::Reaches => "Puede acceder a",
        };
        let n = chosen.len();
        let bar = action_bar(
            None,
            vec![
                Btn::new(format!(
                    "Listo, {n} {}",
                    if n == 1 { "elegido" } else { "elegidos" }
                ))
                .fill()
                .on_press(move || store.back())
                .into_element(),
            ],
            p,
        );
        page(
            StackHeader::new(title, store.back_action()),
            body,
            Some(bar.into_element()),
        )
    }
}

const PRESETS: [(&str, Protocol, u32); 10] = [
    ("SSH 22", Protocol::Tcp, 22),
    ("HTTPS 443", Protocol::Tcp, 443),
    ("HTTP 80", Protocol::Tcp, 80),
    ("RDP 3389", Protocol::Tcp, 3389),
    ("VNC 5900", Protocol::Tcp, 5900),
    ("SMB 445", Protocol::Tcp, 445),
    ("PostgreSQL 5432", Protocol::Tcp, 5432),
    ("MySQL 3306", Protocol::Tcp, 3306),
    ("DNS 53", Protocol::Udp, 53),
    ("Ping (ICMP)", Protocol::Icmp, 0),
];

/// Parses "8080", "8000-8100" or "22, 443".
fn parse_ports(input: &str, protocol: Protocol) -> Result<Vec<PortRange>, String> {
    let mut out = Vec::new();
    for part in input.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (from, to) = match part.split_once('-') {
            Some((a, b)) => (a.trim(), b.trim()),
            None => (part, part),
        };
        let from: u32 = from
            .parse()
            .map_err(|_| format!("{part} no es un puerto ni un rango."))?;
        let to: u32 = to
            .parse()
            .map_err(|_| format!("{part} no es un puerto ni un rango."))?;
        if from == 0 || to > 65_535 || from > 65_535 {
            return Err(format!(
                "{} no es un puerto: van de 1 a 65535.",
                from.max(to)
            ));
        }
        if from > to {
            return Err("El rango va de menor a mayor, por ejemplo 8000-8100.".into());
        }
        out.push(PortRange { protocol, from, to });
    }
    if out.is_empty() {
        return Err("Escribí un puerto o un rango.".into());
    }
    Ok(out)
}

/// P06 Puertos.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PortsScreen;

impl Component for PortsScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut draft = store.draft;
        let mut choose = use_state(|| !draft.peek().rule.ports.is_empty());
        let mut proto = use_state(|| 0_usize);
        let custom = use_state(|| "8000-8100".to_owned());
        let mut error = use_state(|| None::<String>);
        let ports = draft.read().rule.ports.clone();
        let mut body = vec![
            Segmented::new(
                &["Todo el tráfico", "Elegir puertos"],
                usize::from(*choose.read()),
            )
            .on_select(move |i| {
                choose.set(i == 1);
                if i == 0 {
                    draft.write().rule.ports.clear();
                }
            })
            .into_element(),
        ];
        if *choose.read() {
            body.push(caps("Comunes", p).into_element());
            let mut chips = rect()
                .horizontal()
                .content(Content::wrap_spacing(8.))
                .spacing(6.)
                .width(Size::fill());
            for (label, protocol, port) in PRESETS {
                let on = ports
                    .iter()
                    .any(|r| r.protocol == protocol && r.from == port && r.to == port);
                chips = chips.child(
                    ChipItem::new(label)
                        .tone(if on {
                            ChipTone::Selected
                        } else {
                            ChipTone::Outline
                        })
                        .on_press(move || {
                            let mut d = draft.write();
                            if let Some(pos) = d.rule.ports.iter().position(|r| {
                                r.protocol == protocol && r.from == port && r.to == port
                            }) {
                                d.rule.ports.remove(pos);
                            } else {
                                d.rule.ports.push(PortRange {
                                    protocol,
                                    from: port,
                                    to: port,
                                });
                            }
                        }),
                );
            }
            body.push(chips.into_element());
            body.push(caps("Otro puerto o rango", p).into_element());
            let add = move || {
                let protocol = if *proto.read() == 0 {
                    Protocol::Tcp
                } else {
                    Protocol::Udp
                };
                match parse_ports(&custom.read(), protocol) {
                    Ok(list) => {
                        error.set(None);
                        draft.write().rule.ports.extend(list);
                    }
                    Err(e) => error.set(Some(e)),
                }
            };
            let add2 = add;
            body.push(
                rect()
                    .horizontal()
                    .content(Content::flex())
                    .cross_align(Alignment::start())
                    .width(Size::fill())
                    .spacing(8.)
                    .child(
                        rect().width(Size::px(110.)).child(
                            Segmented::new(&["TCP", "UDP"], *proto.read())
                                .on_select(move |i| proto.set(i)),
                        ),
                    )
                    .child(
                        rect().width(Size::flex(1.)).child(
                            TextField::new(custom)
                                .placeholder("8000-8100")
                                .on_submit(add),
                        ),
                    )
                    .child(Btn::new("Agregar").secondary().on_press(add2))
                    .into_element(),
            );
            match error.read().clone() {
                Some(e) => body.push(FieldMessage::error(e).into_element()),
                None => body.push(
                    hint(
                        "Un puerto (8080), un rango (8000-8100) o varios separados por coma.",
                        p,
                    )
                    .into_element(),
                ),
            }
            if !ports.is_empty() {
                body.push(
                    rect()
                        .width(Size::fill())
                        .padding(12.)
                        .spacing(4.)
                        .corner_radius(10.)
                        .background(p.accent_subtle)
                        .child(line("Elegidos", 12., 700, p.accent_ink))
                        .child(text(format!("{}. Las respuestas siempre vuelven; no hace falta abrir nada del otro lado.", describe_ports(&ports)), 13., 400, p.ink).width(Size::fill()))
                        .into_element(),
                );
            }
        } else {
            body.push(
                hint(
                    "Todo el tráfico entre quién y el destino. Las respuestas siempre vuelven.",
                    p,
                )
                .into_element(),
            );
        }
        let bar = action_bar(
            None,
            vec![
                Btn::new("Listo")
                    .fill()
                    .on_press(move || store.back())
                    .into_element(),
            ],
            p,
        );
        page(
            StackHeader::new("Puertos", store.back_action()),
            body,
            Some(bar.into_element()),
        )
    }
}

const DAYS: [(&str, &str); 7] = [
    ("Lu", "Lunes"),
    ("Ma", "Martes"),
    ("Mi", "Miércoles"),
    ("Ju", "Jueves"),
    ("Vi", "Viernes"),
    ("Sá", "Sábado"),
    ("Do", "Domingo"),
];
const ZONES: [&str; 4] = [
    "Buenos Aires (UTC-3)",
    "Madrid (UTC+1)",
    "Nueva York (UTC-5)",
    "UTC",
];

fn parse_time(s: &str) -> Option<(u8, u8)> {
    let (h, m) = s.trim().split_once(':')?;
    let h: u8 = h.parse().ok()?;
    let m: u8 = m.parse().ok()?;
    (h < 24 && m < 60).then_some((h, m))
}

/// P07 Cuándo.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ScheduleScreen;

impl Component for ScheduleScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut draft = store.draft;
        let schedule = draft.read().rule.schedule.clone();
        let from = use_state(|| {
            schedule.as_ref().map_or_else(
                || "08:00".into(),
                |s| format!("{:02}:{:02}", s.from.0, s.from.1),
            )
        });
        let to = use_state(|| {
            schedule.as_ref().map_or_else(
                || "20:00".into(),
                |s| format!("{:02}:{:02}", s.to.0, s.to.1),
            )
        });
        use_side_effect(move || {
            let (f, t) = (parse_time(&from.read()), parse_time(&to.read()));
            if let (Some(f), Some(t)) = (f, t)
                && let Some(s) = draft.write().rule.schedule.as_mut()
            {
                s.from = f;
                s.to = t;
            }
        });
        let mut body = vec![
            Segmented::new(
                &["Siempre", "Solo en horario"],
                usize::from(schedule.is_some()),
            )
            .on_select(move |i| {
                draft.write().rule.schedule = (i == 1).then(|| Schedule {
                    days: [true, true, true, true, true, false, false],
                    from: (8, 0),
                    to: (20, 0),
                    zone: ZONES[0].into(),
                });
            })
            .into_element(),
        ];
        if let Some(s) = schedule {
            body.push(caps("Días", p).into_element());
            let mut days = rect()
                .horizontal()
                .content(Content::flex())
                .spacing(6.)
                .width(Size::fill())
                .a11y_role(AccessibilityRole::Group);
            for (i, (short, full)) in DAYS.iter().enumerate() {
                days = days.child(DayToggle::new(short, full, s.days[i], move || {
                    if let Some(s) = draft.write().rule.schedule.as_mut() {
                        s.days[i] = !s.days[i];
                    }
                }));
            }
            body.push(days.into_element());
            if !s.days.iter().any(|d| *d) {
                body.push(FieldMessage::error("Elegí al menos un día.").into_element());
            }
            body.push(caps("Horas", p).into_element());
            body.push(
                rect()
                    .horizontal()
                    .content(Content::flex())
                    .spacing(8.)
                    .width(Size::fill())
                    .child(
                        rect().width(Size::flex(1.)).child(
                            TextField::new(from).label("Desde").error(
                                parse_time(&from.read())
                                    .is_none()
                                    .then(|| "Usá HH:MM".to_owned()),
                            ),
                        ),
                    )
                    .child(
                        rect().width(Size::flex(1.)).child(
                            TextField::new(to).label("Hasta").error(
                                parse_time(&to.read())
                                    .is_none()
                                    .then(|| "Usá HH:MM".to_owned()),
                            ),
                        ),
                    )
                    .into_element(),
            );
            if s.to < s.from {
                body.push(hint("Termina al día siguiente.", p).into_element());
            }
            let zone = s.zone.clone();
            body.push(
                ValueField {
                    label: "Zona horaria".into(),
                    icon: IconName::Globe,
                    value: zone.clone(),
                    helper: Some("Por defecto la de la organización. El horario no depende de la zona del dispositivo.".into()),
                    helper_color: None,
                    on_press: Action::new(move || {
                        let next = ZONES.iter().position(|z| *z == zone).map_or(0, |i| (i + 1) % ZONES.len());
                        if let Some(s) = draft.write().rule.schedule.as_mut() {
                            s.zone = ZONES[next].into();
                        }
                    }),
                }
                .into_element(),
            );
            body.push(active_now(&s, p).into_element());
        }
        let bar = action_bar(
            None,
            vec![
                Btn::new("Listo")
                    .fill()
                    .on_press(move || store.back())
                    .into_element(),
            ],
            p,
        );
        page(
            StackHeader::new("Cuándo", store.back_action()),
            body,
            Some(bar.into_element()),
        )
    }
}

fn active_now(s: &Schedule, p: Palette) -> Rect {
    card(p)
        .padding(12.)
        .spacing(6.)
        .child(
            rect()
                .horizontal()
                .cross_align(Alignment::center())
                .spacing(6.)
                .child(rect().width(Size::px(8.)).height(Size::px(8.)).corner_radius(4.).background(p.status_connected))
                .child(line("Activa ahora", 12., 600, p.success)),
        )
        .child(text(format!("Termina hoy a las {}:{:02} y vuelve el lunes a las {}:{:02}. Al terminar, las conexiones abiertas se cortan.", s.to.0, s.to.1, s.from.0, s.from.1), 13., 400, p.ink).width(Size::fill()))
}

/// P08 Requisitos del dispositivo.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PostureScreen;

impl Component for PostureScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut draft = store.draft;
        let required = draft.read().rule.requires.clone();
        let details = [
            (
                PostureCheck::OsCurrent,
                IconName::Download,
                "Actualizaciones de seguridad de los últimos 30 días",
            ),
            (
                PostureCheck::DiskEncrypted,
                IconName::Disk,
                "FileVault, BitLocker, LUKS o el cifrado del teléfono",
            ),
            (
                PostureCheck::ScreenLock,
                IconName::Lock,
                "Con contraseña, PIN o biometría",
            ),
            (
                PostureCheck::Firewall,
                IconName::Shield,
                "Solo en computadoras",
            ),
            (
                PostureCheck::ClientVersion,
                IconName::Refresh,
                "1.4 o más nueva",
            ),
        ];
        let items = details
            .iter()
            .map(|(check, icon, detail)| {
                let on = required.contains(check);
                let check = *check;
                ResultRow::new(*icon, check.label(), *detail)
                    .tone(if on {
                        TileTone::Success
                    } else {
                        TileTone::Neutral
                    })
                    .end(ResultEnd::Toggle(on))
                    .on_press(move || {
                        let mut d = draft.write();
                        if let Some(pos) = d.rule.requires.iter().position(|c| *c == check) {
                            d.rule.requires.remove(pos);
                        } else {
                            d.rule.requires.push(check);
                            d.rule.requires.sort();
                        }
                    })
                    .into_element()
            })
            .collect();
        let meets = 48 - 3 * u32::try_from(required.len()).unwrap_or(0).min(16);
        let body = vec![
            lead("Solo los dispositivos que cumplen todos los requisitos marcados usan esta regla.", p).into_element(),
            rows(p, items).into_element(),
            card(p)
                .padding(12.)
                .spacing(6.)
                .child(stat_row("Cumplen hoy", format!("{meets} de 48"), p.success, p))
                .child(hint("Cada dispositivo lo informa al conectarse y cada hora. Un informe de más de 24 horas cuenta como que no cumple.", p))
                .into_element(),
        ];
        let bar = action_bar(
            None,
            vec![
                Btn::new("Listo")
                    .fill()
                    .on_press(move || store.back())
                    .into_element(),
            ],
            p,
        );
        page(
            StackHeader::new("Requisitos del dispositivo", store.back_action()),
            body,
            Some(bar.into_element()),
        )
    }
}
