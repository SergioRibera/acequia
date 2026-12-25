//! Red tab: M01 to M13, M22, A01, A24 and P28.

use acequia_i18n::t;
use freya::prelude::*;

use super::asks::{AskSheet, use_my_asks, waiting};
use super::{loaded, page, pair};
use crate::backend::{
    Ask, AskSubject, BackendHandle, Connection, DeviceCheck, DeviceId, ExitChoice, Feature, Peer,
    PeerDetail, PeerPath, Status, Target,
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
            Some(exit) => vec![t!("network-all-traffic-goes-out-through", exit = exit.name)],
            None => vec![status.device.clone()],
        },
        Connection::Connecting { peers: n } => vec![t!(
            "network-negotiating-routes-with-1-device-negotiating",
            value = if *n == 0 {
                u32::try_from(peers).unwrap_or(u32::MAX)
            } else {
                *n
            }
        )],
        Connection::Degraded => {
            vec![t!("network-coordinator-unreachable-peers-keep-working").into()]
        }
        Connection::Disconnected => vec![t!("network-your-traffic-doesn-t-go-through").into()],
        Connection::SessionEnded(end) => vec![super::ended::short(*end).into()],
        Connection::ServiceDown { retry_in } => {
            vec![t!("network-retrying-in-s", retry_in = retry_in)]
        }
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
                if up {
                    t!("network-couldn-t-connect", err = err)
                } else {
                    t!("network-couldn-t-disconnect", err = err)
                },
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
pub(super) fn unix_now() -> u64 {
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

        let backend_now = backend.analytics_now();
        let mut body = Vec::new();
        match &status.connection {
            Connection::Degraded => body.push(
                Banner::new(
                    Tone::Warning,
                    t!("network-coordinator-unreachable"),
                    t!("network-known-peers-stay-connected-policy-changes"),
                )
                .action(t!("network-see-details"), move || {
                    store.open(Tab::Settings, Route::Diagnostics);
                })
                .into_element(),
            ),
            Connection::ServiceDown { .. } => {
                let backend = backend;
                body.push(
                    Banner::new(
                        Tone::Danger,
                        t!("network-acequia-s-service-isn-t-responding"),
                        t!("network-app-can-t-talk-to-acequia"),
                    )
                    .action(t!("network-retry-now"), move || {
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
            Connection::SessionEnded(end) => {
                let (label, act) = super::ended::action(store, *end);
                body.push(
                    Banner::new(
                        Tone::Danger,
                        super::ended::title(*end, &super::ended::network(store, &status)),
                        super::ended::body(*end),
                    )
                    .action(label, act)
                    .into_element(),
                );
            }
            _ => {}
        }
        if status.suspended {
            body.push(
                Banner::new(
                    Tone::Danger,
                    t!("suspended-access-suspended"),
                    t!("suspended-ask-an-administrator"),
                )
                .into_element(),
            );
        }
        if let Some(banner) = super::reauth::banner(store, status.reauthentication, backend_now) {
            body.push(banner);
        }
        if let Some(list) = approvals.state.read().ready().filter(|l| !l.is_empty()) {
            let names: Vec<String> = list.iter().map(|a| a.name.clone()).collect();
            body.push(
                Banner::new(
                    Tone::Info,
                    t!(
                        "network-1-device-is-waiting-for-approval",
                        count = list.len()
                    ),
                    format!("{}.", crate::ui::kit::and_list(&names)),
                )
                .action(t!("network-review"), move || {
                    store.open(Tab::Admin, Route::Approvals);
                })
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
                        store.snack(Snack::success("copy", t!("network-address-copied")));
                    }
                })),
                on_toggle: (!locked).then_some(toggle),
                locked,
            }
            .into_element(),
        );
        if let Some(banner) = super::updates::home_banner(store) {
            body.push(banner);
        }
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
            None => Trailing::Value(t!("network-none").into()),
        };
        let dns_value = match (reachable && status.dns_active, status.dns_blocked_day) {
            (true, Some(blocked)) => t!("network-blocked-in-24-h", blocked = blocked),
            (true, None) => t!("network-on").into(),
            (false, _) => t!("network-paused").into(),
        };
        body.push(
            rows(
                p,
                vec![
                    NavRow::new(IconName::Exit, t!("network-exit-node"))
                        .trailing(exit_value)
                        .on_press(move || store.go(Route::ExitNode))
                        .into_element(),
                    NavRow::new(IconName::Filter, t!("network-dns-filter"))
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
                    t!("network-ask-whoever-runs-network-for-invitation"),
                ));
            }
        };
        match &status.connection {
            Connection::SessionEnded(_) => body.push(
                EmptyState::new(
                    IconName::Network,
                    t!("network-you-re-off-network"),
                    t!("ended-no-devices"),
                )
                .into_element(),
            ),
            Connection::Disconnected | Connection::ServiceDown { .. } => {
                let (title, text) = match &status.connection {
                    Connection::ServiceDown { .. } => (
                        t!("network-no-service-no-network"),
                        t!("network-if-problem-continues-open-diagnostics-in"),
                    ),
                    _ => (
                        t!("network-you-re-off-network"),
                        t!("network-turn-on-connection-to-see-and"),
                    ),
                };
                body.push(
                    EmptyState::new(IconName::Network, title, text)
                        .button(t!("network-invite-someone"), IconName::Ticket, invite)
                        .into_element(),
                );
            }
            _ if others.is_empty() => {
                body.push(
                    EmptyState::new(
                        IconName::Network,
                        t!("network-you-don-t-see-other-devices"),
                        t!("network-when-someone-in-your-groups-connects"),
                    )
                    .button(t!("network-invite-someone"), IconName::Ticket, invite)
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
                body.push(SearchField::new(query, t!("network-search-devices")).into_element());
                let mut chips = rect()
                    .horizontal()
                    .content(Content::wrap_spacing(6.))
                    .spacing(6.)
                    .width(Size::fill());
                chips = chips.child(
                    ChipItem::new(t!("network-all"))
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
                            t!("network-of", count = matches.len(), count2 = peers.len())
                        } else {
                            t!(
                                "count-devices",
                                count = u64::try_from(peers.len()).unwrap_or(u64::MAX)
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
                            t!("network-nothing-matches", what = what),
                            t!("network-try-another-name-or-remove-group"),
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
                            Btn::new(t!("network-show-more", value = (total - limit).min(PAGE)))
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
        let asking = use_state(|| None::<AskSubject>);
        let mine = use_my_asks();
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
            |d| {
                let ask = AskFor {
                    admin,
                    asking,
                    mine: &mine,
                };
                peer_body(d, p, store, &platform, &backend, busy, ask)
            },
        );
        page(StackHeader::new(title, store.back_action()), body, None)
            .maybe(asking.read().is_some(), |r| r.child(AskSheet { asking }))
    }
}

fn peer_body(
    d: &PeerDetail,
    p: Palette,
    store: crate::ui::store::Store,
    platform: &crate::ui::shell::PlatformHandle,
    backend: &crate::backend::BackendHandle,
    busy: State<bool>,
    ask: AskFor<'_>,
) -> Vec<Element> {
    let peer = &d.peer;
    let admin = ask.admin;
    let seen = d.seen.map(|seen| t!("network-seen", seen = seen));
    let ms = |latency: &Option<u32>| latency.map(|ms| format!("{ms} ms"));
    let (state_line, detail): (Vec<String>, Vec<String>) = match &peer.path {
        PeerPath::Direct { latency_ms } => (
            vec![t!("network-connected-over-direct-route").into()],
            [Some(d.os.clone()), ms(latency_ms), seen]
                .into_iter()
                .flatten()
                .collect(),
        ),
        PeerPath::Relay { region, latency_ms } => (
            vec![match region {
                Some(region) => t!("network-connected-through-relay", region = region),
                None => t!("network-connected-through-relay-2").into(),
            }],
            vec![match ms(latency_ms) {
                Some(ms) => t!("network-direct-route-isn-t-available", ms = ms),
                None => t!("network-direct-route-isn-t-available-2").into(),
            }],
        ),
        PeerPath::Online => (
            vec![t!("network-online").into()],
            vec![
                d.os.clone(),
                t!("network-connects-with-first-packet").into(),
            ],
        ),
        PeerPath::Connecting => (vec![t!("network-connecting").into()], vec![d.os.clone()]),
        PeerPath::Offline { since } => (
            vec![t!("network-offline").into()],
            [
                since.map(|since| t!("network-seen-2", since = since)),
                Some(d.os.clone()),
            ]
            .into_iter()
            .flatten()
            .collect(),
        ),
        PeerPath::Unknown => (vec![peer.name.clone()], vec![d.os.clone()]),
        PeerPath::Blocked => (
            vec![t!("network-blocked-by-policy").into()],
            vec![if admin {
                t!("network-none-of-your-groups-reaches-oficina").into()
            } else {
                t!("network-it-exists-on-network-but-you").into()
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
                t!("network-you-can-t-access-it-for"),
                t!(
                    "network-your-device-doesn-t-meet-requirement",
                    value = crate::ui::kit::requirements(&block.unmet, None).to_lowercase()
                ),
            )
            .icon(IconName::Shield)
            .action(t!("network-how-to-fix-it"), move || {
                store.go(Route::PostureBlocked(id));
            })
            .into_element(),
        );
    }
    if matches!(peer.path, PeerPath::Relay { .. }) {
        out.push(
            Banner::new(
                Tone::Info,
                t!("network-it-goes-through-relay"),
                t!("network-there-s-strict-nat-on-way"),
            )
            .action(t!("network-what-it-means"), {
                let platform = platform.clone();
                move || {
                    platform
                        .open("https://github.com/SergioRibera/acequia/blob/main/docs/design.md");
                }
            })
            .into_element(),
        );
    }
    // Listed because it may reach this device, though not the other way.
    let refused = d.allowed == Some(false) && d.posture_block.is_none();
    if peer.path == PeerPath::Blocked || refused {
        out.push(no_access(d, store, backend, ask));
    }
    let copy = |label: &'static str, value: String| {
        let platform = platform.clone();
        move || {
            platform.copy(&value);
            store.snack(Snack::success("copy", t!("network-copied", label = label)));
        }
    };
    out.push(section(t!("network-addresses"), p).into_element());
    out.push(
        rows(
            p,
            vec![
                FieldRow::new(t!("network-name"), d.fqdn.clone())
                    .on_copy(copy(t!("network-address"), d.fqdn.clone()))
                    .into_element(),
                FieldRow::new(t!("network-ipv6"), d.ipv6.clone())
                    .on_copy(copy(t!("network-address"), d.ipv6.clone()))
                    .into_element(),
                match &d.ipv4 {
                    Some(v4) => FieldRow::new(t!("network-ipv4-on-this-device"), v4.clone())
                        .on_copy(copy(t!("network-address"), v4.clone()))
                        .into_element(),
                    None => {
                        FieldRow::new(t!("network-ipv4-on-this-device"), t!("network-unassigned"))
                            .color(p.ink_subtle)
                            .into_element()
                    }
                },
            ],
        )
        .into_element(),
    );
    out.push(section(t!("network-access"), p).into_element());
    let access: Option<Element> = match (&d.access, d.allowed) {
        (Some(a), _) => Some(
            rect()
                .width(Size::fill())
                .padding((8., 12.))
                .spacing(2.)
                .child(line(t!("network-you-can-use"), 12., 400, p.ink_subtle))
                .child(
                    text(
                        t!(
                            "network-through-rule-from-to",
                            value = and_ports(&a.ports),
                            rule_from = a.rule_from,
                            rule_to = a.rule_to
                        ),
                        14.,
                        400,
                        p.ink,
                    )
                    .width(Size::fill()),
                )
                .into_element(),
        ),
        (None, Some(true)) => Some(
            FieldRow::new(
                t!("network-from-your-groups"),
                t!("network-you-have-access"),
            )
            .into_element(),
        ),
        (None, Some(false)) => Some(
            FieldRow::new(t!("network-from-your-groups"), t!("network-no-access"))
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
                    t!("network-groups"),
                    if peer.groups.is_empty() {
                        t!("network-none").into()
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
                Btn::new(t!("network-test-connection"))
                    .secondary()
                    .on_press(move || {
                        if *busy.read() {
                            return;
                        }
                        let name = name.clone();
                        let future = backend.ping(id);
                        run(busy, future, move |answer| {
                            store.snack(match answer {
                                Ok(Some(ms)) => Snack::success(
                                    "ping",
                                    t!("network-answered-in-ms", name = name, ms = ms),
                                ),
                                Ok(None) => Snack::error(
                                    "ping",
                                    t!(
                                        "network-didn-t-answer-in-s",
                                        name = name,
                                        value = crate::backend::PING_WAIT_SECS
                                    ),
                                ),
                                Err(e) => {
                                    Snack::error("ping", t!("network-couldn-t-test-it", e = e))
                                }
                            });
                        });
                    }),
                Btn::new(t!("network-copy-address"))
                    .ghost()
                    .on_press(move || {
                        platform.copy(&fqdn);
                        store.snack(Snack::success("copy", t!("network-address-copied")));
                    }),
            )
            .into_element(),
        );
    }
    out
}

/// Asking for a device from its screen.
#[derive(Clone, Copy)]
struct AskFor<'a> {
    /// The viewer administers the network and writes the rule instead.
    admin: bool,
    asking: State<Option<AskSubject>>,
    mine: &'a [Ask],
}

/// No rule reaches the device: administrators write one, members ask.
fn no_access(
    d: &PeerDetail,
    store: crate::ui::store::Store,
    backend: &BackendHandle,
    ask: AskFor<'_>,
) -> Element {
    let peer = &d.peer;
    let target = Target::Device {
        id: peer.id,
        name: peer.name.clone(),
        owner: peer.owner.clone(),
    };
    if ask.admin {
        return Banner::new(
            Tone::Danger,
            t!("network-no-rule-gives-you-access"),
            t!("network-as-admin-you-can-open-access"),
        )
        .action(t!("network-create-rule"), move || {
            let mut next = crate::ui::screens::rules::Draft::new_rule();
            next.rule.reaches.any_of = vec![target.clone()];
            let mut draft = store.draft;
            draft.set(next);
            store.go(Route::RuleEditor);
        })
        .into_element();
    }
    let subject = AskSubject::Device(target);
    if waiting(ask.mine, &subject) {
        return Banner::new(Tone::Info, t!("asks-already"), t!("asks-already-body"))
            .action(t!("asks-see"), move || store.go(Route::MyAsks))
            .into_element();
    }
    let banner = Banner::new(
        Tone::Danger,
        t!("network-no-rule-gives-you-access"),
        if d.my_groups.is_empty() {
            t!("network-no-rule-reaches", name = peer.name)
        } else {
            t!(
                "network-your-groups-have-no-rules-to",
                groups = crate::ui::kit::and_list(&d.my_groups),
                value = peer.groups.first().unwrap_or(&peer.owner)
            )
        },
    );
    // Without a call to ask for access, only the explanation shows.
    if !backend.offers(Feature::RequestAccess) {
        return banner.into_element();
    }
    let mut asking = ask.asking;
    banner
        .action(t!("network-ask-for-access"), move || {
            asking.set(Some(subject.clone()));
        })
        .into_element()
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
        let chosen = use_live_load(|b| b.local_network());
        // What was just pressed, until the service has it.
        let mut pressed = use_state(|| None::<bool>);
        let local = pressed
            .read()
            .or_else(|| chosen.state.read().ready().copied().flatten());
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
                        (Ok(()), Some(e)) => Snack::success(
                            "exit",
                            t!("network-your-traffic-goes-out-through", e = e.name),
                        ),
                        (Ok(()), None) => {
                            Snack::success("exit", t!("network-you-go-out-through-your-own"))
                        }
                        (Err(e), _) => {
                            Snack::error("exit", t!("network-couldn-t-change-exit-node", e = e))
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
                        t!("network-none").into(),
                        vec![t!("network-you-go-out-through-your-own").into()],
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
                        } => detail.push(t!("network-ms-through-relay", ms = ms)),
                        PeerPath::Direct { .. } | PeerPath::Online => {
                            detail.push(t!("network-online-2").into());
                        }
                        PeerPath::Relay { .. } => detail.push(t!("network-through-relay").into()),
                        _ => detail.push(t!("network-offline-2").into()),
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
                    lead(t!("network-choose-where-your-internet-traffic-goes"), p).into_element(),
                    rows(p, items).into_element(),
                ];
                if let Some(on) = local
                    && backend.offers(Feature::LocalNetwork)
                {
                    out.push(
                        rows(
                            p,
                            vec![
                                NavRow::new(
                                    IconName::Home,
                                    t!("network-access-to-my-local-network"),
                                )
                                .trailing(Trailing::Toggle { on, locked: false })
                                .on_press(move || {
                                    let next = !on;
                                    pressed.set(Some(next));
                                    let future = backend.set_local_network(next);
                                    crate::ui::store::detach(async move {
                                        if let Err(e) = future.await {
                                            pressed.set(Some(on));
                                            store.snack(Snack::error(
                                                "lan",
                                                t!("network-couldn-t-change-it", e = e),
                                            ));
                                        }
                                    });
                                })
                                .into_element(),
                            ],
                        )
                        .into_element(),
                    );
                }
                out
            },
        );
        let pending = confirm.read().clone();
        page(
            StackHeader::new(t!("network-exit-node"), store.back_action()),
            body,
            None,
        )
        .maybe_child(pending.map(|exit| {
            let apply = apply.clone();
            let e = exit.clone();
            ConfirmDialog {
                title: t!("network-use-as-exit-node", exit = exit.name),
                body: t!(
                    "network-all-your-internet-traffic-will-go",
                    exit = exit.name,
                    value = exit_region(&exit)
                ),
                confirm: t!("network-use-exit-node").into(),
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
            .height(Size::px(
                56. + crate::ui::kit::grow(14.) + crate::ui::kit::grow(12.),
            ))
            .padding((0., 12., 0., 10.))
            .background(if hovered { p.sunken } else { p.surface })
            .opacity(if self.enabled { 1. } else { 0.45 })
            .a11y_alt(crate::ui::kit::sentence(
                &std::iter::once(self.name.clone())
                    .chain(self.detail.iter().cloned())
                    .collect::<Vec<_>>(),
            ))
            .a11y_builder(crate::ui::kit::toggled(self.selected))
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
                            t!("network-you-meet-requirements-now"),
                            t!("network-you-can-access-this-device"),
                        )
                        .into_element(),
                    ];
                };
                let backend = backend.clone();
                let mut out = vec![
                    verdict(
                        Tone::Warning,
                        IconName::Shield,
                        t!("network-you-can-t-access-it-for"),
                        &t!(
                            "network-your-device-doesn-t-meet-requirement",
                            value = describe_unmet(&block.unmet)
                        ),
                        p,
                    )
                    .into_element(),
                    card(p)
                        .padding(12.)
                        .spacing(8.)
                        .child(line(t!("network-how-to-fix-it"), 14., 600, p.ink))
                        .child(text(block.how_to.clone(), 14., 400, p.ink).width(Size::fill()))
                        .child(hint(t!("network-acequia-checks-again-every-hour-or"), p))
                        .into_element(),
                    Btn::new(t!("network-see-requirements"))
                        .fill()
                        .on_press(move || store.open(Tab::Settings, Route::DeviceChecks))
                        .into_element(),
                    Btn::new(t!("network-check-now"))
                        .secondary()
                        .fill()
                        .loading(*busy.read())
                        .on_press(move || {
                            let future = backend.device_checks();
                            run(busy, future, move |r| {
                                store.snack(match r {
                                    Ok(checks) if !checks.iter().any(DeviceCheck::fails) => {
                                        Snack::success(
                                            "posture",
                                            t!("network-you-meet-requirements-now"),
                                        )
                                    }
                                    Ok(_) => Snack::info(
                                        "posture",
                                        t!("network-requirement-is-still-missing"),
                                    ),
                                    Err(e) => {
                                        Snack::error("posture", t!("network-couldn-t-check", e = e))
                                    }
                                });
                            });
                        })
                        .into_element(),
                ];
                out.extend(block.schedule.map(|schedule| {
                    rows(
                        p,
                        vec![
                            ResultRow::new(
                                IconName::Clock,
                                t!("network-also-only-on-schedule"),
                                schedule,
                            )
                            .end(ResultEnd::Nothing)
                            .into_element(),
                        ],
                    )
                    .into_element()
                }));
                out
            },
        );
        page(StackHeader::new(title, store.back_action()), body, None)
    }
}

fn describe_unmet(unmet: &[crate::backend::PostureCheck]) -> String {
    unmet
        .iter()
        .map(|c| match c {
            crate::backend::PostureCheck::DiskEncrypted => t!("network-disk-isn-t-encrypted"),
            crate::backend::PostureCheck::OsCurrent => t!("network-system-isn-t-up-to-date"),
            crate::backend::PostureCheck::ScreenLock => t!("network-there-s-no-screen-lock"),
            crate::backend::PostureCheck::Firewall => t!("network-firewall-is-off"),
            crate::backend::PostureCheck::ClientVersion => t!("network-acequia-is-out-of-date"),
        })
        .collect::<Vec<_>>()
        .join(t!("governance-groups-joiner"))
}

/// "TCP 22, 443, 8080" as the boards write it: "TCP 22, 443 y 8080".
fn and_ports(ports: &str) -> String {
    match ports.rsplit_once(", ") {
        Some((head, last)) => t!("list-and", rest = head, last = last),
        None => ports.to_owned(),
    }
}
