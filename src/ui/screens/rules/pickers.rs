//! Pickers of the rule editor: P04, P05 / MP05, P06, P07, P08.

use acequia_core::ClientVersion;
use acequia_i18n::t;
use freya::prelude::*;

use super::super::page;
use crate::backend::clock::{Clock, zones};
use crate::backend::mock::describe_ports;
use crate::backend::{
    PickScope, PortRange, PostureCheck, Protocol, Schedule, SearchHit, Target, TargetKind,
};
use crate::ui::icons::IconName;
use crate::ui::kit::{
    Action, Btn, ChipItem, ChipTone, DayToggle, EmptyState, FieldMessage, ResultEnd, ResultRow,
    SearchField, Segmented, StackHeader, TextField, TileTone, ValueField, action_bar, caps, card,
    hint, keyed, lead, line, loading, rows, text,
};
use crate::ui::nav::Route;
use crate::ui::store::{Store, use_backend, use_store};
use crate::ui::theme::{Palette, use_look};

/// Which selector a picker fills.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PickFor {
    Who {
        except: bool,
    },
    Reaches,
    /// Whom a DNS rule is for.
    Dns {
        except: bool,
    },
    /// Whose DNS filter stays on.
    DnsLock {
        except: bool,
    },
    /// One person or device, for "¿Por qué se bloquea?".
    DnsPerson,
}

impl PickFor {
    fn chosen(self, store: Store) -> Vec<Target> {
        match self {
            Self::Who { except: false } => store.draft.read().rule.who.any_of.clone(),
            Self::Who { except: true } => store.draft.read().rule.who.except.clone(),
            Self::Reaches => store.draft.read().rule.reaches.any_of.clone(),
            Self::Dns { except: false } => store.dns.rule.read().rule.who.any_of.clone(),
            Self::Dns { except: true } => store.dns.rule.read().rule.who.except.clone(),
            Self::DnsLock { except } => {
                store
                    .dns
                    .lock
                    .read()
                    .as_ref()
                    .map_or_else(Vec::new, |lock| {
                        if except {
                            lock.who.except.clone()
                        } else {
                            lock.who.any_of.clone()
                        }
                    })
            }
            Self::DnsPerson => store.dns.about.read().iter().cloned().collect(),
        }
    }

    fn choose(self, store: Store, target: &Target) {
        let flip = |list: &mut Vec<Target>| {
            if let Some(pos) = list.iter().position(|t| same(t, target)) {
                list.remove(pos);
            } else {
                list.push(target.clone());
            }
        };
        let (mut access, mut dns, mut about) = (store.draft, store.dns.rule, store.dns.about);
        match self {
            Self::Who { except: false } => flip(&mut access.write().rule.who.any_of),
            Self::Who { except: true } => flip(&mut access.write().rule.who.except),
            Self::Reaches => {
                let mut access = access.write();
                flip(&mut access.rule.reaches.any_of);
                if matches!(target, Target::Internet { .. }) {
                    access.rule.ports.clear();
                }
            }
            Self::Dns { except: false } => flip(&mut dns.write().rule.who.any_of),
            Self::Dns { except: true } => flip(&mut dns.write().rule.who.except),
            Self::DnsLock { except } => {
                let mut lock = store.dns.lock;
                let mut lock = lock.write();
                let who = &mut lock.get_or_insert_default().who;
                flip(if except {
                    &mut who.except
                } else {
                    &mut who.any_of
                });
            }
            Self::DnsPerson => {
                about.set(Some(target.clone()));
                store.back();
            }
        }
    }

    /// What it can choose among.
    const fn offers(self, target: &Target) -> bool {
        match self {
            Self::Who { .. } | Self::Reaches => true,
            Self::Dns { except: false } | Self::DnsLock { except: false } => {
                !matches!(target, Target::OwnDevices)
            }
            // Leaving everyone out would leave a rule for nobody.
            Self::Dns { except: true } | Self::DnsLock { except: true } => {
                !matches!(target, Target::OwnDevices | Target::Org { .. })
            }
            Self::DnsPerson => matches!(target, Target::User { .. } | Target::Device { .. }),
        }
    }
}

/// Which rule's schedule a screen edits.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ScheduleOf {
    Access,
    Dns,
}

impl ScheduleOf {
    fn read(self, store: Store) -> Option<Schedule> {
        match self {
            Self::Access => store.draft.read().rule.schedule.clone(),
            Self::Dns => store.dns.rule.read().rule.schedule.clone(),
        }
    }

    fn change(self, store: Store, change: impl FnOnce(&mut Option<Schedule>)) {
        match self {
            Self::Access => {
                let mut draft = store.draft;
                change(&mut draft.write().rule.schedule);
            }
            Self::Dns => {
                let mut draft = store.dns.rule;
                change(&mut draft.write().rule.schedule);
            }
        }
    }
}

/// Whether `schedule` is open now, and until when, on its own clock;
/// `None` while it is incomplete.
#[must_use]
pub fn opening_text(schedule: &Schedule, clock: &Clock) -> Option<(bool, String)> {
    let opening = clock.opening(schedule)?;
    let there = clock.in_zone(&schedule.zone);
    Some((
        opening.open,
        if opening.open {
            t!("moment-active", until = there.until(opening.changes_at))
        } else {
            t!("moment-starts", moment = there.moment(opening.changes_at))
        },
    ))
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
                if let Ok(mut r) = future.await {
                    r.hits.retain(|hit| scope.offers(&hit.target));
                    r.shortcuts.retain(|hit| scope.offers(&hit.target));
                    results.set(Some(r));
                }
            });
        });
        let chosen = scope.chosen(store);
        let toggle = move |target: Target| move || scope.choose(store, &target);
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
            SearchField::new(query, t!("pickers-search-groups-people-or-devices"))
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
                (TargetKind::All, t!("pickers-all")),
                (TargetKind::Groups, t!("pickers-groups")),
                (TargetKind::People, t!("pickers-people")),
                (TargetKind::Devices, t!("pickers-devices")),
            ]
            .into_iter()
            .filter(|(k, _)| scope != PickFor::DnsPerson || *k != TargetKind::Groups)
            {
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
                    body.push(caps(t!("pickers-shortcuts"), p).into_element());
                    body.push(
                        rows(p, r.shortcuts.iter().map(|h| row(h, false)).collect()).into_element(),
                    );
                    if !r.exits.is_empty() {
                        body.push(caps(t!("pickers-internet-through-exit-node"), p).into_element());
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
                        body.push(caps(t!("pickers-other-organizations"), p).into_element());
                        body.push(
                            rows(p, r.partners.iter().map(|h| row(h, false)).collect())
                                .into_element(),
                        );
                    }
                } else if r.hits.is_empty() {
                    body.push(
                        EmptyState::new(
                            IconName::Search,
                            t!("pickers-nothing-matches", read = query.read()),
                            t!("pickers-try-another-name-or-change-filter"),
                        )
                        .into_element(),
                    );
                } else {
                    body.push(
                        rows(p, r.hits.iter().map(|h| row(h, false)).collect()).into_element(),
                    );
                    body.push(
                        hint(
                            t!(
                                "pickers-of-results-keep-typing-to-narrow",
                                count = r.hits.len(),
                                total = r.total
                            ),
                            p,
                        )
                        .into_element(),
                    );
                    if scope != PickFor::Reaches && !r.shortcuts.is_empty() {
                        body.push(caps(t!("pickers-shortcuts"), p).into_element());
                        body.push(
                            rows(p, r.shortcuts.iter().map(|h| row(h, false)).collect())
                                .into_element(),
                        );
                    }
                }
            }
        }
        let title = match scope {
            PickFor::Who { except: false } => t!("pickers-who"),
            PickFor::Dns { except: false } | PickFor::DnsLock { except: false } => {
                t!("dns-rules-who")
            }
            PickFor::DnsPerson => t!("dns-rules-person-or-device"),
            PickFor::Who { except: true }
            | PickFor::Dns { except: true }
            | PickFor::DnsLock { except: true } => t!("pickers-except"),
            PickFor::Reaches => t!("pickers-can-reach"),
        };
        let n = chosen.len();
        let bar = action_bar(
            None,
            vec![
                Btn::new(t!("pickers-done-chosen", n = n))
                    .fill()
                    .on_press(move || store.back())
                    .into_element(),
            ],
            p,
        );
        page(
            StackHeader::new(title, store.back_action()),
            body,
            // Choosing the person already goes back.
            (scope != PickFor::DnsPerson).then(|| bar.into_element()),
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
            .map_err(|_| t!("pickers-isn-t-port-or-range", part = part))?;
        let to: u32 = to
            .parse()
            .map_err(|_| t!("pickers-isn-t-port-or-range", part = part))?;
        if from == 0 || to > 65_535 || from > 65_535 {
            return Err(t!("pickers-isn-t-port-they-go-from", value = from.max(to)));
        }
        if from > to {
            return Err(t!("pickers-range-goes-from-low-to-high").into());
        }
        out.push(PortRange { protocol, from, to });
    }
    if out.is_empty() {
        return Err(t!("pickers-type-port-or-range").into());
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
                &[t!("pickers-all-traffic"), t!("pickers-choose-ports")],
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
            body.push(caps(t!("pickers-common"), p).into_element());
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
            body.push(caps(t!("pickers-another-port-or-range"), p).into_element());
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
                            Segmented::new(&[t!("pickers-tcp"), t!("pickers-udp")], *proto.read())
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
                    .child(Btn::new(t!("pickers-add")).secondary().on_press(add2))
                    .into_element(),
            );
            match error.read().clone() {
                Some(e) => body.push(FieldMessage::error(e).into_element()),
                None => {
                    body.push(hint(t!("pickers-one-port-8080-range-8000-8100"), p).into_element());
                }
            }
            if !ports.is_empty() {
                body.push(
                    rect()
                        .width(Size::fill())
                        .padding(12.)
                        .spacing(4.)
                        .corner_radius(10.)
                        .background(p.accent_subtle)
                        .child(line(t!("pickers-chosen"), 12., 700, p.accent_ink))
                        .child(
                            text(
                                t!(
                                    "pickers-replies-always-come-back-nothing-needs",
                                    value = describe_ports(&ports)
                                ),
                                13.,
                                400,
                                p.ink,
                            )
                            .width(Size::fill()),
                        )
                        .into_element(),
                );
            }
        } else {
            body.push(
                hint(t!("pickers-all-traffic-between-who-and-destination"), p).into_element(),
            );
        }
        let bar = action_bar(
            None,
            vec![
                Btn::new(t!("pickers-done"))
                    .fill()
                    .on_press(move || store.back())
                    .into_element(),
            ],
            p,
        );
        page(
            StackHeader::new(t!("pickers-ports"), store.back_action()),
            body,
            Some(bar.into_element()),
        )
    }
}

/// Short and full names of the week's days, Monday first.
fn week_days() -> [(&'static str, &'static str); 7] {
    [
        (t!("pickers-mo"), t!("pickers-monday")),
        (t!("pickers-tu"), t!("pickers-tuesday")),
        (t!("pickers-we"), t!("pickers-wednesday")),
        (t!("pickers-th"), t!("pickers-thursday")),
        (t!("pickers-fr"), t!("pickers-friday")),
        (t!("pickers-sa"), t!("pickers-saturday")),
        (t!("pickers-su"), t!("pickers-sunday")),
    ]
}

/// "HH:MM".
pub(in crate::ui::screens) fn parse_time(s: &str) -> Option<(u8, u8)> {
    let (h, m) = s.trim().split_once(':')?;
    let h: u8 = h.parse().ok()?;
    let m: u8 = m.parse().ok()?;
    (h < 24 && m < 60).then_some((h, m))
}

/// P07 Cuándo.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ScheduleScreen {
    pub of: ScheduleOf,
}

impl Component for ScheduleScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let clock = use_backend().clock();
        let of = self.of;
        let schedule = of.read(store);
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
            if let (Some(f), Some(t)) = (f, t) {
                of.change(store, |schedule| {
                    if let Some(s) = schedule {
                        s.from = f;
                        s.to = t;
                    }
                });
            }
        });
        let zone = clock.zone().to_owned();
        let mut body = vec![
            Segmented::new(
                &[t!("pickers-always"), t!("pickers-only-on-schedule")],
                usize::from(schedule.is_some()),
            )
            .on_select(move |i| {
                let started = (i == 1).then(|| Schedule {
                    days: [true, true, true, true, true, false, false],
                    from: parse_time(&from.peek()).unwrap_or((8, 0)),
                    to: parse_time(&to.peek()).unwrap_or((20, 0)),
                    zone: zone.clone(),
                });
                of.change(store, |schedule| *schedule = started);
            })
            .into_element(),
        ];
        if let Some(s) = schedule {
            body.push(caps(t!("pickers-days"), p).into_element());
            let mut days = rect()
                .horizontal()
                .content(Content::flex())
                .spacing(6.)
                .width(Size::fill())
                .a11y_role(AccessibilityRole::Group);
            for (i, (short, full)) in week_days().iter().enumerate() {
                days = days.child(DayToggle::new(short, full, s.days[i], move || {
                    of.change(store, |schedule| {
                        if let Some(s) = schedule {
                            s.days[i] = !s.days[i];
                        }
                    });
                }));
            }
            body.push(days.into_element());
            if !s.days.iter().any(|d| *d) {
                body.push(
                    FieldMessage::error(t!("pickers-choose-at-least-one-day")).into_element(),
                );
            }
            body.push(caps(t!("pickers-hours"), p).into_element());
            body.push(
                rect()
                    .horizontal()
                    .content(Content::flex())
                    .spacing(8.)
                    .width(Size::fill())
                    .child(
                        rect().width(Size::flex(1.)).child(
                            TextField::new(from).label(t!("pickers-from")).error(
                                parse_time(&from.read())
                                    .is_none()
                                    .then(|| t!("pickers-use-hh-mm").to_owned()),
                            ),
                        ),
                    )
                    .child(
                        rect().width(Size::flex(1.)).child(
                            TextField::new(to).label(t!("pickers-to")).error(
                                parse_time(&to.read())
                                    .is_none()
                                    .then(|| t!("pickers-use-hh-mm").to_owned()),
                            ),
                        ),
                    )
                    .into_element(),
            );
            if s.to < s.from {
                body.push(hint(t!("pickers-ends-next-day"), p).into_element());
            }
            body.push(
                ValueField {
                    label: t!("pickers-time-zone").into(),
                    icon: IconName::Globe,
                    value: zone_name(&s.zone),
                    helper: Some(t!("pickers-zone-of-the-schedule").into()),
                    helper_color: None,
                    on_press: Action::new(move || store.go(Route::PickZone(of))),
                }
                .into_element(),
            );
            body.extend(active_now(&s, of, &clock, p));
        }
        let bar = action_bar(
            None,
            vec![
                Btn::new(t!("pickers-done"))
                    .fill()
                    .on_press(move || store.back())
                    .into_element(),
            ],
            p,
        );
        page(
            StackHeader::new(t!("pickers-when"), store.back_action()),
            body,
            Some(bar.into_element()),
        )
    }
}

/// A zone as people read it.
fn zone_name(zone: &str) -> String {
    zone.replace('_', " ")
}

/// Whether the schedule is open now, when that changes and what happens to
/// what is open then.
fn active_now(s: &Schedule, of: ScheduleOf, clock: &Clock, p: Palette) -> Option<Element> {
    let (open, words) = opening_text(s, clock)?;
    let color = if open { p.success } else { p.ink_muted };
    Some(
        card(p)
            .padding(12.)
            .spacing(6.)
            .child(
                rect()
                    .horizontal()
                    .content(Content::flex())
                    .cross_align(Alignment::center())
                    .spacing(6.)
                    .width(Size::fill())
                    .child(
                        rect()
                            .width(Size::px(8.))
                            .height(Size::px(8.))
                            .corner_radius(4.)
                            .background(if open {
                                p.status_connected
                            } else {
                                p.ink_subtle
                            }),
                    )
                    .child(text(words, 12., 600, color).width(Size::flex(1.))),
            )
            .child(
                text(
                    match of {
                        ScheduleOf::Access => t!("pickers-open-connections-are-cut"),
                        ScheduleOf::Dns => t!("dns-rules-open-pages-go-on"),
                    },
                    13.,
                    400,
                    p.ink,
                )
                .width(Size::fill()),
            )
            .into_element(),
    )
}

/// The zone of a schedule, searched by name.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ZoneScreen {
    pub of: ScheduleOf,
}

impl Component for ZoneScreen {
    fn render(&self) -> impl IntoElement {
        const SHOWN: usize = 30;
        let p = use_look().palette;
        let store = use_store();
        let clock = use_backend().clock();
        let of = self.of;
        let query = use_state(String::new);
        let all = use_state(zones);
        let current = of.read(store).map(|s| s.zone);
        let wanted = query.read().trim().to_lowercase().replace(' ', "_");
        let all = all.read();
        let mut found: Vec<&String> = all
            .iter()
            .filter(|zone| zone.to_lowercase().contains(&wanted))
            .collect();
        // The likely ones first: the chosen, this device's and UTC.
        found.sort_by_key(|zone| {
            (
                current.as_ref() != Some(*zone),
                zone.as_str() != clock.zone(),
                zone.as_str() != "UTC",
            )
        });
        let total = found.len();
        let mut body = vec![
            SearchField::new(query, t!("pickers-search-zone"))
                .auto_focus()
                .into_element(),
        ];
        if found.is_empty() {
            body.push(
                EmptyState::new(
                    IconName::Search,
                    t!("pickers-nothing-matches", read = query.read()),
                    t!("pickers-try-a-city"),
                )
                .into_element(),
            );
        } else {
            let items = found
                .into_iter()
                .take(SHOWN)
                .map(|zone| {
                    let chosen = zone.clone();
                    let (_, time) = clock.in_zone(zone).written(clock.now());
                    keyed(
                        zone.clone(),
                        ResultRow::new(
                            IconName::Globe,
                            zone_name(zone),
                            t!("pickers-time-there", time = time),
                        )
                        .selected(current.as_ref() == Some(zone))
                        .end(ResultEnd::Check(current.as_ref() == Some(zone)))
                        .on_press(move || {
                            of.change(store, |schedule| {
                                if let Some(s) = schedule {
                                    s.zone.clone_from(&chosen);
                                }
                            });
                            store.back();
                        }),
                    )
                })
                .collect();
            body.push(rows(p, items).into_element());
            if total > SHOWN {
                body.push(
                    hint(
                        t!(
                            "pickers-of-results-keep-typing-to-narrow",
                            count = SHOWN,
                            total = total
                        ),
                        p,
                    )
                    .into_element(),
                );
            }
        }
        page(
            StackHeader::new(t!("pickers-time-zone"), store.back_action()),
            body,
            None,
        )
    }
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
        let version = use_state(|| draft.peek().rule.client_version.to_string());
        let details = [
            (
                PostureCheck::OsCurrent,
                IconName::Download,
                t!("pickers-recent-security-updates"),
            ),
            (
                PostureCheck::DiskEncrypted,
                IconName::Disk,
                t!("pickers-filevault-bitlocker-luks-or-phone-s"),
            ),
            (
                PostureCheck::ScreenLock,
                IconName::Lock,
                t!("pickers-with-password-pin-or-biometrics"),
            ),
            (
                PostureCheck::Firewall,
                IconName::Shield,
                t!("pickers-computers-firewall"),
            ),
            (
                PostureCheck::ClientVersion,
                IconName::Refresh,
                t!("pickers-chosen-version-or-newer"),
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
        let wants_version = required.contains(&PostureCheck::ClientVersion);
        let typed = version.read().trim().parse::<ClientVersion>().ok();
        let invalid = wants_version && typed.is_none();
        let mut body = vec![
            lead(t!("pickers-only-devices-that-meet-every-checked"), p).into_element(),
            rows(p, items).into_element(),
        ];
        if wants_version {
            body.push(
                TextField::new(version)
                    .label(t!("pickers-oldest-version"))
                    .helper(t!("pickers-oldest-version-hint"))
                    .error(invalid.then(|| t!("pickers-not-a-version").to_owned()))
                    .into_element(),
            );
        }
        body.push(hint(t!("pickers-each-device-reports-it-when-it"), p).into_element());
        let bar = action_bar(
            None,
            vec![
                Btn::new(t!("pickers-done"))
                    .fill()
                    .enabled(!invalid)
                    .on_press(move || {
                        if let Some(oldest) = typed {
                            draft.write().rule.client_version = oldest;
                        }
                        store.back();
                    })
                    .into_element(),
            ],
            p,
        );
        page(
            StackHeader::new(t!("pickers-device-requirements"), store.back_action()),
            body,
            Some(bar.into_element()),
        )
    }
}
