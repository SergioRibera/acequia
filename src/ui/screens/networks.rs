//! Several networks, one active (page 09, design/networks.md).
//!
//! The header switcher and its panel (N01, N02, N07, N18, MN02), switching
//! (N03 to N06), the saved networks' screens (N08 to N14, N19), adding one
//! (N11) and the limit (N20).

use acequia_i18n::t;
use freya::prelude::*;

use super::{hero, page};
use crate::backend::{
    Ago, BackendHandle, NetworkId, NetworkState, Networks, SavedNetwork, SwitchOutcome, SwitchStep,
};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, Banner, Btn, CheckOption, DetailRow, Mark, NavRow, NetworkRow, NetworkSwitcher,
    RowNote, Snack, Spinner, StackHeader, SwitcherShows, TextField, TextLink, TileLook, Toggle,
    Tone, card, card_inside, hint, line, modal, network_tile, rows, section, stack_bar, text,
};
use crate::ui::nav::{Route, Tab};
use crate::ui::shell::use_platform;
use crate::ui::store::{PageGate, Store, detach, use_backend, use_store};
use crate::ui::theme::{Palette, use_look};

/// The saved networks the app knows now.
fn saved(store: Store) -> Networks {
    store.networks.read().clone().unwrap_or_default()
}

fn find(store: Store, id: &NetworkId) -> Option<SavedNetwork> {
    saved(store).get(id).cloned()
}

/// "Hace 3 semanas": how long ago, in the words of the boards.
#[must_use]
pub fn ago(when: Ago) -> String {
    let s = when.0;
    let days = s / 86_400;
    match s {
        0..=59 => t!("ago-now").into(),
        60..=3_599 => t!("ago-minutes", n = s / 60),
        3_600..=86_399 => t!("ago-hours", n = s / 3_600),
        86_400..=172_799 => t!("ago-yesterday").into(),
        _ if days < 14 => t!("ago-days", n = days),
        _ if days < 60 => t!("ago-weeks", n = days / 7),
        _ if days < 365 => t!("ago-months", n = days / 30),
        _ => t!("ago-over-a-year").into(),
    }
}

/// The same words starting with a capital letter.
#[must_use]
pub fn capital(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().chain(chars).collect()
    })
}

/// The header's switcher for the current state.
#[must_use]
pub fn switcher(store: Store) -> NetworkSwitcher {
    let networks = saved(store);
    let switch = store.switch.read().clone();
    let shows = match &switch {
        Some(progress) if !matches!(progress.step, SwitchStep::Unreachable { .. }) => networks
            .get(&progress.to)
            .cloned()
            .map_or(SwitcherShows::Nothing, SwitcherShows::Switching),
        _ => networks
            .active()
            .cloned()
            .map_or(SwitcherShows::Nothing, SwitcherShows::Network),
    };
    let mut open = store.switcher;
    let is_open = *open.read();
    NetworkSwitcher {
        shows,
        open: is_open,
        attention: networks.attention(),
        on_press: Some(Action::new(move || {
            let next = !*open.peek();
            open.set(next);
        })),
    }
}

/// Asks for a switch: N05 first when the backend says something the
/// person relies on changes, else the steps follow as events.
pub fn request_switch(store: Store, backend: &BackendHandle, id: NetworkId, confirmed: bool) {
    let mut open = store.switcher;
    open.set(false);
    let mut confirm = store.confirm_switch;
    confirm.set(None);
    let future = backend.switch_network(id.clone(), confirmed);
    detach(async move {
        match future.await {
            Ok(SwitchOutcome::Started) => {}
            Ok(SwitchOutcome::Confirm(why)) => confirm.set(Some((id, why))),
            Err(e) => {
                let mut after = store.sign_in_after;
                after.set(None);
                store.snack(Snack::error(
                    "switch",
                    t!("networks-couldn-t-switch-networks", e = e),
                ));
            }
        }
    });
}

/// Another network is active: the Red tab shows it, with an undo toast
/// (N04); with none active, the switcher opens.
pub fn switched(
    store: Store,
    backend: &BackendHandle,
    from: Option<NetworkId>,
    to: Option<NetworkId>,
) {
    let mut switch = store.switch;
    switch.set(None);
    store.bump();
    let mut nav = store.nav;
    let networks = saved(store);
    let Some(to) = to else {
        nav.write().open(Tab::Network, Route::Network);
        let mut open = store.switcher;
        open.set(true);
        return;
    };
    // Admin tools follow the active network (N17): every stack restarts.
    *nav.write() = crate::ui::nav::Nav::default();
    let mut after = store.sign_in_after;
    let wanted = after.write().take();
    if wanted.as_ref() == Some(&to) {
        store.open(Tab::Settings, Route::SignInAgain);
    }
    let label = |id: &NetworkId| {
        networks
            .get(id)
            .map_or_else(|| id.0.clone(), |n| n.label.clone())
    };
    let mut snack = Snack::success("switch", t!("networks-you-re-now-in", value = label(&to)));
    if let Some(from) = from.filter(|from| *from != to && networks.get(from).is_some()) {
        let backend = backend.clone();
        let back = t!("networks-back-to", value = label(&from));
        snack = snack.action(back, move || {
            request_switch(store, &backend, from.clone(), true);
        });
    }
    store.snack(snack);
}

/// What tapping a saved network does: switch, or its screen when it
/// cannot be switched to (N12, N13, N14).
fn choose(store: Store, backend: &BackendHandle, network: &SavedNetwork) {
    let mut open = store.switcher;
    match network.state {
        NetworkState::Active => open.set(false),
        NetworkState::Dormant | NetworkState::Approved => {
            request_switch(store, backend, network.id.clone(), false);
        }
        NetworkState::Pending => {
            open.set(false);
            store.open(Tab::Settings, Route::NetworkPending(network.id.clone()));
        }
        NetworkState::NeedsLogin => {
            open.set(false);
            store.open(Tab::Settings, Route::NetworkLogin(network.id.clone()));
        }
        NetworkState::Revoked => {
            open.set(false);
            store.open(Tab::Settings, Route::NetworkRevoked(network.id.clone()));
        }
    }
}

/// "Agregar red": N11, or N20 when the device keeps as many as it may.
fn add(store: Store) {
    let mut open = store.switcher;
    open.set(false);
    if saved(store).has_room() {
        store.open(Tab::Settings, Route::AddNetwork);
    } else {
        store.open(Tab::Settings, Route::NetworkLimit);
    }
}

/// The row of `network` in a list, its taps wired.
fn network_row(
    store: Store,
    backend: &BackendHandle,
    network: &SavedNetwork,
    in_card: bool,
) -> NetworkRow {
    let switching = store
        .switch
        .read()
        .as_ref()
        .filter(|s| s.to == network.id)
        .map(|s| s.step);
    let note = match switching {
        Some(SwitchStep::Unreachable { .. }) => RowNote::Unreachable,
        Some(_) => RowNote::Switching,
        None => RowNote::State,
    };
    let tapped = network.clone();
    let backend = backend.clone();
    let id = network.id.clone();
    NetworkRow {
        network: network.clone(),
        note,
        in_card,
        on_press: Some(Action::new(move || choose(store, &backend, &tapped))),
        on_more: Some(Action::new(move || {
            let mut open = store.switcher;
            open.set(false);
            store.open(Tab::Settings, Route::NetworkDetail(id.clone()));
        })),
    }
}

/// Rows with dividers inset past the tiles, as in the switcher.
fn network_rows(p: Palette, items: Vec<Element>) -> Vec<Element> {
    let count = items.len();
    let mut out = Vec::new();
    for (i, item) in items.into_iter().enumerate() {
        out.push(item);
        if i + 1 < count {
            out.push(
                rect()
                    .width(Size::fill())
                    .padding((0., 0., 0., 56.))
                    .child(
                        rect()
                            .width(Size::fill())
                            .height(Size::px(1.))
                            .background(p.border),
                    )
                    .into_element(),
            );
        }
    }
    out
}

fn full_divider(p: Palette) -> Element {
    rect()
        .width(Size::fill())
        .height(Size::px(1.))
        .background(p.border)
        .into_element()
}

/// N02 / N07 / N18 (dropdown under the header) and MN02 (bottom sheet).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SwitcherPanel;

impl Component for SwitcherPanel {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let phone = look.form.is_phone();
        // The dropdown holds the focus while open (phones: the sheet does).
        // The form factor never changes in a window, so the hook order
        // holds.
        let scope = (!phone).then(crate::ui::kit::use_focus_scope);
        let store = use_store();
        let backend = use_backend();
        let mut highlight = use_state(|| None::<usize>);
        let networks = saved(store);
        // Waiting networks are asked whether they were approved when the
        // switcher opens (the service limits it to once a minute).
        let checker = backend.clone();
        let pending: Vec<NetworkId> = networks
            .list
            .iter()
            .filter(|n| n.state == NetworkState::Pending)
            .map(|n| n.id.clone())
            .collect();
        use_hook(move || {
            for id in pending {
                let future = checker.check_network(id);
                detach(async move {
                    let _ = future.await;
                });
            }
        });
        let list = networks.list;
        let single = list.len() <= 1;
        let mut items = Vec::new();
        for (i, network) in list.iter().enumerate() {
            let row = network_row(store, &backend, network, false);
            items.push(
                rect()
                    .width(Size::fill())
                    .key(network.id.0.clone())
                    .maybe(*highlight.read() == Some(i), |r| {
                        r.shadow(p.focus_ring()).shadow(p.focus_gap())
                    })
                    .child(row)
                    .into_element(),
            );
        }
        let keys = {
            move |e: Event<KeyboardEventData>| {
                let len = list.len();
                if len == 0 {
                    return;
                }
                let current = *highlight.peek();
                match e.key {
                    Key::Named(NamedKey::ArrowDown) => {
                        highlight.set(Some(current.map_or(0, |i| (i + 1) % len)));
                    }
                    Key::Named(NamedKey::ArrowUp) => {
                        highlight.set(Some(current.map_or(len - 1, |i| (i + len - 1) % len)));
                    }
                    Key::Named(NamedKey::Enter) => {
                        if let Some(network) = current.and_then(|i| list.get(i)) {
                            choose(store, &backend, network);
                        }
                    }
                    _ => {}
                }
            }
        };
        let foot = t!("networks-one-active-network-at-time-switching");
        let invite_other = t!("networks-save-another-network-like-client-s");
        let mut content = rect().width(Size::fill()).padding((4., 0.)).child(
            rect()
                .width(Size::fill())
                .padding(if phone {
                    Gaps::new(4., 16., 10., 16.)
                } else {
                    Gaps::new(10., 12., 6., 12.)
                })
                .child(if phone {
                    line(t!("networks-networks-on-this-device"), 18., 600, p.ink)
                } else {
                    section(t!("networks-networks-on-this-device"), p)
                }),
        );
        for item in network_rows(p, items) {
            content = content.child(item);
        }
        if single {
            content = content
                .child(
                    rect()
                        .width(Size::fill())
                        .padding((8., 12.))
                        .child(hint(invite_other, p)),
                )
                .child(full_divider(p))
                .child(
                    NavRow::new(IconName::Plus, t!("networks-add-network"))
                        .on_press(move || add(store)),
                );
        } else {
            content = content
                .child(full_divider(p))
                .child(
                    NavRow::new(IconName::Plus, t!("networks-add-network"))
                        .on_press(move || add(store)),
                )
                .child(
                    NavRow::new(IconName::Sliders, t!("networks-manage-networks")).on_press(
                        move || {
                            let mut open = store.switcher;
                            open.set(false);
                            store.open(Tab::Settings, Route::Networks);
                        },
                    ),
                )
                .child(full_divider(p))
                .child(
                    rect()
                        .width(Size::fill())
                        .padding((8., 12.))
                        .child(hint(foot, p)),
                );
        }
        let mut open = store.switcher;
        let close = move |_| open.set(false);
        if phone {
            let mut open = store.switcher;
            return rect()
                .on_key_down(keys)
                .child(
                    crate::ui::kit::BottomSheet::new(
                        content.into_element(),
                        Action::new(move || open.set(false)),
                    )
                    .inset(0.)
                    .gap(0.),
                )
                .into_element();
        }
        rect()
            .position(Position::new_global().top(56. + look.insets.top).left(0.))
            .layer(Layer::Overlay)
            .width(Size::window_percent(100.))
            .height(Size::window_percent(100.))
            .background(p.scrim)
            .on_press(close)
            .on_key_down(keys)
            .map(scope.clone(), |r, scope| {
                let mut open = store.switcher;
                r.on_global_key_down(move |e: Event<KeyboardEventData>| {
                    scope.on_key(&e);
                    if e.key == Key::Named(NamedKey::Escape) {
                        open.set(false);
                    }
                })
            })
            .child(
                rect()
                    .position(Position::new_absolute().top(4.).left(8.))
                    .width(Size::px(344.))
                    .background(p.surface)
                    .border(
                        Border::new()
                            .width(1.)
                            .alignment(BorderAlignment::Inner)
                            .fill(p.border),
                    )
                    .corner_radius(12.)
                    // The rows stay inside the border.
                    .padding(1.)
                    .overflow(Overflow::Clip)
                    .shadow(p.elevation(8., 24., 0.18))
                    .map(scope, |r, scope| r.a11y_id(scope.id).a11y_focusable(true))
                    .a11y_role(AccessibilityRole::Dialog)
                    .a11y_alt(t!("networks-networks").to_owned())
                    .on_press(|e: Event<PressEventData>| e.stop_propagation())
                    .child(card_inside(vec![content.into_element()])),
            )
            .into_element()
    }
}

/// N05: switching stops an exit node in use, or the kill switch keeps
/// internet blocked until the target is up.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ConfirmSwitch;

impl Component for ConfirmSwitch {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let backend = use_backend();
        let Some((id, why)) = store.confirm_switch.read().clone() else {
            return rect().into_element();
        };
        let networks = saved(store);
        let target = networks
            .get(&id)
            .map_or_else(|| id.0.clone(), |n| n.label.clone());
        let current = networks.active().map_or_else(
            || t!("networks-this-network").to_owned(),
            |n| n.label.clone(),
        );
        let mut confirm = store.confirm_switch;
        let cancel = Action::new(move || confirm.set(None));
        let lead = if why.exit_node.is_some() {
            t!(
                "networks-your-internet-traffic-now-goes-out",
                current = current
            )
        } else {
            t!("networks-you-ll-leave", current = current)
        };
        let mut facts = rect()
            .width(Size::fill())
            .padding(12.)
            .spacing(12.)
            .corner_radius(8.)
            .background(p.sunken);
        let fact = |icon: IconName, color, body: String| {
            rect()
                .horizontal()
                .content(Content::flex())
                .spacing(10.)
                .width(Size::fill())
                .child(Icon::new(icon, 16., color))
                .child(text(body, 13., 400, p.ink).width(Size::flex(1.)))
        };
        if let Some(exit) = &why.exit_node {
            facts = facts.child(fact(
                IconName::Exit,
                p.ink_muted,
                t!("networks-stops-being-used", exit = exit),
            ));
        }
        if why.kill_switch_blocks {
            facts = facts.child(fact(
                IconName::Lock,
                p.warning,
                t!(
                    "networks-blocking-without-vpn-stays-on-you",
                    target = target
                ),
            ));
        }
        let go = id;
        let cancel_btn = cancel.clone();
        let body = rect()
            .width(Size::fill())
            .spacing(16.)
            .child(
                text(t!("networks-switch-to", target = target), 16., 600, p.ink)
                    .width(Size::fill()),
            )
            .child(text(lead, 14., 400, p.ink_muted).width(Size::fill()))
            .child(facts)
            .child(
                rect()
                    .horizontal()
                    .width(Size::fill())
                    .main_align(Alignment::end())
                    .spacing(8.)
                    .child(
                        Btn::new(t!("networks-cancel"))
                            .secondary()
                            .on_press(move || cancel_btn.call()),
                    )
                    .child(
                        Btn::new(t!("networks-switch-to", target = target)).on_press(move || {
                            request_switch(store, &backend, go.clone(), true);
                        }),
                    ),
            );
        modal(p, look.form.is_phone(), cancel, body.into_element()).into_element()
    }
}

/// The Connection card while switching (N03) or without contact (N06).
fn switch_card(title: String, subtitle: String, unreachable: bool, p: Palette) -> Element {
    let (bg, indicator): (Color, Element) = if unreachable {
        (
            p.danger_subtle,
            Icon::new(IconName::Alert, 22., p.danger).into_element(),
        )
    } else {
        (
            p.warning_subtle,
            Spinner::new(22., p.status_connecting).into_element(),
        )
    };
    card(p)
        .horizontal()
        .content(Content::flex())
        .cross_align(Alignment::center())
        .spacing(12.)
        .padding((12., 16., 12., 12.))
        .child(
            rect()
                .width(Size::px(44.))
                .height(Size::px(44.))
                .corner_radius(22.)
                .background(bg)
                .center()
                .child(indicator),
        )
        .child(
            rect()
                .width(Size::flex(1.))
                .spacing(2.)
                .child(line(title, 16., 600, p.ink))
                .child(text(subtitle, 13., 400, p.ink_muted).width(Size::fill())),
        )
        .child(Toggle::new(!unreachable, t!("networks-network-connection")).enabled(false))
        .into_element()
}

/// One step of N03: done, running or waiting.
fn step_row(state: u8, title: String, p: Palette) -> Element {
    let mark: Element = match state {
        0 => Icon::new(IconName::CircleCheck, 18., p.accent).into_element(),
        1 => Spinner::new(18., p.status_connecting).into_element(),
        _ => rect()
            .width(Size::px(18.))
            .height(Size::px(18.))
            .corner_radius(9.)
            .border(
                Border::new()
                    .width(1.5)
                    .alignment(BorderAlignment::Inner)
                    .fill(p.border_strong),
            )
            .into_element(),
    };
    rect()
        .horizontal()
        .content(Content::flex())
        .cross_align(Alignment::center())
        .spacing(12.)
        .width(Size::fill())
        .height(Size::px(44. + crate::ui::kit::grow(14.)))
        .padding((0., 12.))
        .child(mark)
        .child(line(
            title,
            14.,
            400,
            if state > 1 { p.ink_subtle } else { p.ink },
        ))
        .into_element()
}

/// N03 / N06 in place of the Red tab while a switch is under way.
#[must_use]
pub fn switching_body(
    store: Store,
    backend: &BackendHandle,
    p: Palette,
) -> Option<(Vec<Element>, Element)> {
    let progress = store.switch.read().clone()?;
    let networks = saved(store);
    let target = networks.get(&progress.to).cloned()?;
    let from = progress
        .from
        .as_ref()
        .and_then(|id| networks.get(id).cloned());
    let from_label = from.as_ref().map_or_else(
        || t!("networks-previous-network").to_owned(),
        |n| n.label.clone(),
    );
    let host = if target.coordinator.is_empty() {
        target.domain.clone()
    } else {
        target.coordinator.clone()
    };
    let back_to = progress.from.clone();
    if let SwitchStep::Unreachable { next_attempt } = progress.step {
        let retry_backend = backend.clone();
        let retry = target.id.clone();
        let body = vec![
            switch_card(
                t!("networks-no-contact-with", target = target.label),
                t!("networks-isn-t-responding", host = host),
                true,
                p,
            ),
            Banner::new(
                Tone::Warning,
                t!("networks-we-keep-trying"),
                t!("networks-we-retry-every-30-seconds-meanwhile"),
            )
            .into_element(),
            rows(
                p,
                vec![
                    DetailRow::text(
                        t!("networks-next-attempt"),
                        t!("networks-in-s", next_attempt = next_attempt),
                    )
                    .height(48.)
                    .into_element(),
                    DetailRow::text(t!("networks-coordinator"), host)
                        .height(48.)
                        .into_element(),
                ],
            )
            .into_element(),
        ];
        let backend = backend.clone();
        let bar = rect()
            .width(Size::fill())
            .padding((12., 16.))
            .spacing(8.)
            .cross_align(Alignment::center())
            .maybe_child(back_to.map(|from| {
                Btn::new(t!("networks-back-to-2", from_label = from_label))
                    .fill()
                    .on_press(move || request_switch(store, &backend, from.clone(), true))
            }))
            .child(TextLink::new(
                t!("networks-retry-now"),
                p.accent_ink,
                Action::new(move || {
                    request_switch(store, &retry_backend, retry.clone(), true);
                }),
            ))
            .into_element();
        return Some((body, bar));
    }
    let states = match progress.step {
        SwitchStep::Leaving => [1, 2, 2],
        SwitchStep::Verifying => [0, 1, 2],
        SwitchStep::Applying | SwitchStep::Up | SwitchStep::Unreachable { .. } => [0, 0, 1],
    };
    let left = if states[0] == 0 {
        t!("networks-disconnected-from", from_label = from_label)
    } else {
        t!("networks-leaving", from_label = from_label)
    };
    let body = vec![
        switch_card(
            t!("networks-switching-to", target = target.label),
            t!("networks-you-left", from_label = from_label),
            false,
            p,
        ),
        rows(
            p,
            vec![
                step_row(states[0], left, p),
                step_row(states[1], t!("networks-verifying", host = host), p),
                step_row(
                    states[2],
                    t!("networks-routes-and-dns-of", target = target.label),
                    p,
                ),
            ],
        )
        .into_element(),
        hint(t!("networks-while-it-switches-this-device-isn"), p).into_element(),
    ];
    let cancel = backend.cancel_switch();
    let cancel = std::rc::Rc::new(std::cell::RefCell::new(Some(cancel)));
    let bar = rect()
        .width(Size::fill())
        .padding((12., 16.))
        .maybe_child(progress.from.is_some().then(|| {
            Btn::new(t!(
                "networks-cancel-and-go-back-to",
                from_label = from_label
            ))
            .secondary()
            .fill()
            .on_press(move || {
                if let Some(future) = cancel.borrow_mut().take() {
                    detach(async move {
                        if let Err(e) = future.await {
                            store.snack(Snack::error(
                                "switch",
                                t!("networks-couldn-t-cancel", e = e),
                            ));
                        }
                    });
                }
            })
        }))
        .into_element();
    Some((body, bar))
}

/// The tile, name and state of a network atop its screens.
fn identity(network: &SavedNetwork, p: Palette) -> Element {
    let word = crate::ui::kit::state_label(network.state, p).1;
    let state = match network.last_used {
        Some(when) if network.state != NetworkState::Active => {
            t!("networks-used", word = word, value = ago(when))
        }
        _ => word.to_owned(),
    };
    rect()
        .horizontal()
        .cross_align(Alignment::center())
        .spacing(12.)
        .width(Size::fill())
        .padding((4., 4., 0., 4.))
        .child(network_tile(
            &network.initial(),
            match network.state {
                NetworkState::Revoked => TileLook::Muted,
                _ => TileLook::Hue(network.hue),
            },
            44.,
            p,
        ))
        .child(
            rect()
                .spacing(2.)
                .child(line(network.label.clone(), 16., 600, p.ink))
                .child(line(state, 12., 400, p.ink_subtle)),
        )
        .into_element()
}

/// N10 / MN05: removing a saved network, with "Dar de baja este equipo"
/// on by default.
#[derive(Clone, PartialEq)]
struct RemoveDialog {
    network: SavedNetwork,
    on_done: Action,
    on_cancel: Action,
}

impl Component for RemoveDialog {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let backend = use_backend();
        let mut leave = use_state(|| true);
        let busy = use_state(|| false);
        let label = self.network.label.clone();
        let id = self.network.id.clone();
        let done = self.on_done.clone();
        let cancel = self.on_cancel.clone();
        let remove = move || {
            let future = backend.remove_network(id.clone(), *leave.peek());
            let done = done.clone();
            let label = label.clone();
            crate::ui::store::run(busy, future, move |result| match result {
                Ok(()) => {
                    store.snack(Snack::success(
                        "network",
                        t!("networks-you-removed", label = label),
                    ));
                    done.call();
                }
                Err(e) => store.snack(Snack::error(
                    "network",
                    t!("networks-couldn-t-remove-network", e = e),
                )),
            });
        };
        let label = self.network.label.clone();
        let body = rect()
            .width(Size::fill())
            .spacing(16.)
            .child(
                text(
                    t!("networks-remove-from-this-device", label = label),
                    16.,
                    600,
                    p.ink,
                )
                .width(Size::fill()),
            )
            .child(
                text(
                    t!("networks-key-and-session-of-are-deleted", label = label),
                    14.,
                    400,
                    p.ink_muted,
                )
                .width(Size::fill()),
            )
            .child(
                rect()
                    .width(Size::fill())
                    .child(
                        CheckOption::new(
                            if *leave.read() { Mark::On } else { Mark::Off },
                            t!("networks-remove-this-device-from", label = label),
                        )
                        .on_press(move || {
                            let next = !*leave.peek();
                            leave.set(next);
                        }),
                    )
                    .child(
                        rect()
                            .width(Size::fill())
                            .padding((0., 0., 0., 28.))
                            .child(hint(
                                t!(
                                    "networks-coordinator-removes-it-and-others-stop",
                                    label = label
                                ),
                                p,
                            )),
                    ),
            )
            .child(
                rect()
                    .horizontal()
                    .width(Size::fill())
                    .main_align(Alignment::end())
                    .spacing(8.)
                    .child(Btn::new(t!("networks-cancel")).secondary().on_press({
                        let cancel = cancel.clone();
                        move || cancel.call()
                    }))
                    .child(
                        Btn::new(t!("networks-remove-network"))
                            .danger()
                            .loading(*busy.read())
                            .on_press(remove),
                    ),
            );
        modal(p, look.form.is_phone(), cancel, body.into_element())
    }
}

/// N08 / MN05 behind its dialog: a saved network.
#[derive(Clone, PartialEq, Eq)]
pub struct DetailScreen {
    pub id: NetworkId,
}

impl Component for DetailScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let mut removing = use_state(|| false);
        let Some(network) = find(store, &self.id) else {
            return page(
                StackHeader::new(t!("networks-network"), store.back_action()),
                vec![hint(t!("networks-this-network-is-no-longer-saved"), p).into_element()],
                None,
            )
            .into_element();
        };
        let id = self.id.clone();
        let account = network.account.clone().map(|a| {
            if network.guest {
                t!("networks-guest", a = a)
            } else {
                a
            }
        });
        let mut details = vec![
            DetailRow::text(
                t!("networks-organization"),
                network
                    .org_name
                    .clone()
                    .unwrap_or_else(|| t!("networks-unassigned").into()),
            )
            .height(48.)
            .into_element(),
            DetailRow::text(t!("networks-domain"), network.domain.clone())
                .height(48.)
                .into_element(),
        ];
        if !network.coordinator.is_empty() {
            details.push(
                DetailRow::text(t!("networks-coordinator"), network.coordinator.clone())
                    .height(48.)
                    .into_element(),
            );
        }
        if let Some(account) = account {
            details.push(
                DetailRow::text(t!("networks-account"), account)
                    .height(48.)
                    .into_element(),
            );
        }
        details.push(
            DetailRow::text(t!("networks-this-device"), network.device.clone())
                .height(48.)
                .into_element(),
        );
        let rename = id.clone();
        let body = vec![
            identity(&network, p),
            rows(
                p,
                vec![
                    NavRow::new(IconName::Pencil, t!("networks-name-on-this-device"))
                        .value(network.label.clone())
                        .on_press(move || store.go(Route::RenameNetwork(rename.clone())))
                        .into_element(),
                ],
            )
            .into_element(),
            rows(p, details).into_element(),
            rows(
                p,
                vec![
                    NavRow::new(
                        IconName::Trash,
                        t!("networks-remove-network-from-this-device"),
                    )
                    .destructive()
                    .on_press(move || removing.set(true))
                    .into_element(),
                ],
            )
            .into_element(),
        ];
        let bar = (network.state.ready() && network.state != NetworkState::Active).then(|| {
            let backend = backend.clone();
            let id = id.clone();
            stack_bar(
                vec![
                    Btn::new(t!("networks-switch-to-2", network = network.label))
                        .fill()
                        .on_press(move || {
                            store.back();
                            request_switch(store, &backend, id.clone(), false);
                        })
                        .into_element(),
                ],
                p,
            )
            .into_element()
        });
        page(
            StackHeader::new(network.label.clone(), store.back_action()),
            body,
            bar,
        )
        .maybe(*removing.read(), |r| {
            r.child(RemoveDialog {
                network: network.clone(),
                on_done: Action::new(move || {
                    removing.set(false);
                    store.back();
                }),
                on_cancel: Action::new(move || removing.set(false)),
            })
        })
        .into_element()
    }
}

/// N09: the network's local name.
#[derive(Clone, PartialEq, Eq)]
pub struct RenameScreen {
    pub id: NetworkId,
}

impl Component for RenameScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let network = find(store, &self.id);
        let initial = network
            .as_ref()
            .map(|n| n.label.clone())
            .unwrap_or_default();
        let mut name = use_state(move || initial);
        let busy = use_state(|| false);
        let org = network
            .as_ref()
            .and_then(|n| n.org_name.clone())
            .unwrap_or_else(|| {
                network
                    .as_ref()
                    .map(|n| n.domain.clone())
                    .unwrap_or_default()
            });
        let id = self.id.clone();
        let save = move || {
            let label = name.peek().trim().to_owned();
            let future = backend.rename_network(id.clone(), label);
            crate::ui::store::run(busy, future, move |result| match result {
                Ok(()) => store.back(),
                Err(e) => store.snack(Snack::error("network", format!("{e}"))),
            });
        };
        let use_org = org.clone();
        let save_on_submit = save.clone();
        let body = vec![
            TextField::new(name)
                .label(t!("networks-name"))
                .helper(t!(
                    "networks-only-seen-on-this-device-organization",
                    org = org
                ))
                .auto_focus()
                .on_submit(save_on_submit)
                .into_element(),
            rect()
                .width(Size::fill())
                .center()
                .padding((4., 0.))
                .child(TextLink::new(
                    t!("networks-use-organization-s-name"),
                    p.accent_ink,
                    Action::new(move || name.set(use_org.clone())),
                ))
                .into_element(),
        ];
        page(
            StackHeader::new(t!("networks-name-on-this-device"), store.back_action()),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(t!("networks-save"))
                            .fill()
                            .loading(*busy.read())
                            .enabled(!name.read().trim().is_empty())
                            .on_press(save)
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
        .into_element()
    }
}

/// N11 / MN04: ways to add another network.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AddScreen;

impl Component for AddScreen {
    fn render(&self) -> impl IntoElement {
        let look = use_look();
        let p = look.palette;
        let store = use_store();
        let platform = use_platform();
        let networks = saved(store);
        let lead = networks.active().map_or_else(
            || t!("networks-before-joining-you-see-new-network").to_owned(),
            |n| t!("networks-you-re-still-in-before-joining", n = n.label),
        );
        let paste = NavRow::new(IconName::Paste, t!("networks-paste-link-or-code"))
            .on_press(move || super::join::paste(store))
            .into_element();
        let scan = NavRow::new(IconName::Scan, t!("networks-scan-qr-code"))
            .on_press(move || {
                let future = platform.scan_invite();
                detach(async move {
                    match future.await {
                        Ok(Some(invite)) => super::join::open(store, invite.link),
                        Ok(None) => {}
                        Err(e) => store.snack(Snack::error("scan", e.to_string())),
                    }
                });
            })
            .into_element();
        let mut options = if look.form.is_phone() {
            vec![scan, paste]
        } else {
            vec![paste, scan]
        };
        options.push(
            NavRow::new(IconName::Login, t!("networks-sign-in-with-your-account"))
                .on_press(move || store.go(Route::JoinAddress))
                .into_element(),
        );
        options.push(
            NavRow::new(IconName::Globe, t!("networks-type-coordinator-s-address"))
                .on_press(move || store.go(Route::JoinAddress))
                .into_element(),
        );
        let mut body = vec![
            text(lead, 13., 400, p.ink_muted)
                .width(Size::fill())
                .into_element(),
            rows(p, options).into_element(),
        ];
        if !look.form.is_phone() {
            body.push(hint(t!("networks-signing-in-works-if-your-organization"), p).into_element());
        }
        let count = t!(
            "networks-of-networks-saved-on-this-device",
            count = networks.list.len(),
            limit = networks.limit
        );
        page(
            StackHeader::new(t!("networks-add-network"), store.back_action()),
            body,
            Some(
                rect()
                    .width(Size::fill())
                    .padding((12., 16.))
                    .center()
                    .child(line(count, 12., 600, p.ink_subtle))
                    .into_element(),
            ),
        )
        .into_element()
    }
}

/// A hero mark: an icon in a soft circle.
fn mark(icon: IconName, fill: Color, ink: Color) -> Element {
    rect()
        .width(Size::px(56.))
        .height(Size::px(56.))
        .corner_radius(28.)
        .background(fill)
        .center()
        .child(Icon::new(icon, 28., ink))
        .into_element()
}

fn active_label(store: Store) -> String {
    saved(store).active().map_or_else(
        || t!("networks-your-network").to_owned(),
        |n| n.label.clone(),
    )
}

/// N12: a network that has not approved this device yet.
#[derive(Clone, PartialEq, Eq)]
pub struct PendingScreen {
    pub id: NetworkId,
}

impl Component for PendingScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let busy = use_state(|| false);
        let mut removing = use_state(|| false);
        let Some(network) = find(store, &self.id) else {
            return page(
                StackHeader::new(t!("networks-network"), store.back_action()),
                vec![],
                None,
            )
            .into_element();
        };
        if network.state != NetworkState::Pending {
            // Approved meanwhile: its detail says what to do next.
            let id = self.id.clone();
            let mut nav = store.nav;
            nav.write().back();
            store.go(Route::NetworkDetail(id));
        }
        let mut details = Vec::new();
        if let Some(when) = network.requested {
            details.push(
                DetailRow::text(t!("networks-requested"), capital(&ago(when)))
                    .height(48.)
                    .into_element(),
            );
        }
        if let Some(when) = network.checked {
            details.push(
                DetailRow::text(t!("networks-last-checked"), capital(&ago(when)))
                    .height(48.)
                    .into_element(),
            );
        }
        if let Some(invite) = &network.invite {
            details.push(
                DetailRow::text(t!("networks-invitation"), invite.clone())
                    .height(48.)
                    .into_element(),
            );
        }
        let mut body = vec![
            hero(
                Some(mark(IconName::Clock, p.warning_subtle, p.warning)),
                &t!(
                    "networks-hasn-t-approved-this-device-yet",
                    network = network.label
                ),
                &t!(
                    "networks-admin-of-has-to-approve-this",
                    domain = network.domain,
                    value = active_label(store)
                ),
                p,
            )
            .padding((24., 8., 0., 8.))
            .into_element(),
        ];
        if !details.is_empty() {
            body.push(rows(p, details).into_element());
        }
        let id = self.id.clone();
        let check = move || {
            let future = backend.check_network(id.clone());
            crate::ui::store::run(busy, future, move |result| {
                if let Err(e) = result {
                    store.snack(Snack::info("network", format!("{e}")));
                }
            });
        };
        page(
            StackHeader::new(network.label.clone(), store.back_action()),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(t!("networks-check-now"))
                            .secondary()
                            .fill()
                            .loading(*busy.read())
                            .on_press(check)
                            .into_element(),
                        Btn::new(t!("networks-remove-this-network"))
                            .ghost()
                            .fill()
                            .on_press(move || removing.set(true))
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
        .maybe(*removing.read(), |r| {
            r.child(RemoveDialog {
                network: network.clone(),
                on_done: Action::new(move || {
                    removing.set(false);
                    store.back();
                }),
                on_cancel: Action::new(move || removing.set(false)),
            })
        })
        .into_element()
    }
}

/// N13: the provider session of a network expired.
#[derive(Clone, PartialEq, Eq)]
pub struct LoginScreen {
    pub id: NetworkId,
}

impl Component for LoginScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let Some(network) = find(store, &self.id) else {
            return page(
                StackHeader::new(t!("networks-network"), store.back_action()),
                vec![],
                None,
            )
            .into_element();
        };
        let mut details = Vec::new();
        if let Some(account) = network.email.clone().or_else(|| network.account.clone()) {
            details.push(
                DetailRow::text(t!("networks-account"), account)
                    .height(48.)
                    .into_element(),
            );
        }
        if let Some(provider) = &network.provider {
            details.push(
                DetailRow::text(t!("networks-provider"), provider.clone())
                    .height(48.)
                    .into_element(),
            );
        }
        if let Some(when) = network.expired {
            details.push(
                DetailRow::text(t!("networks-expired"), capital(&ago(when)))
                    .height(48.)
                    .into_element(),
            );
        }
        let mut body = vec![
            hero(
                Some(mark(IconName::Key, p.accent_subtle, p.accent_ink)),
                &t!("networks-your-session-in-expired", network = network.label),
                &t!(
                    "networks-sign-in-again-to-switch-to",
                    value = active_label(store)
                ),
                p,
            )
            .padding((24., 8., 0., 8.))
            .into_element(),
        ];
        if !details.is_empty() {
            body.push(rows(p, details).into_element());
        }
        let provider = network.provider.clone().unwrap_or_default();
        // The proof travels over that network's own session: switch to it,
        // then sign in there.
        let sign_in = {
            let id = network.id.clone();
            move || {
                let mut after = store.sign_in_after;
                after.set(Some(id.clone()));
                request_switch(store, &backend, id.clone(), true);
            }
        };
        let continue_label = if provider.is_empty() {
            t!("networks-sign-in").to_owned()
        } else {
            t!("networks-continue-with", provider = provider)
        };
        page(
            StackHeader::new(network.label, store.back_action()),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(continue_label)
                            .fill()
                            .on_press(sign_in)
                            .into_element(),
                        Btn::new(t!("networks-not-now"))
                            .ghost()
                            .fill()
                            .on_press(move || store.back())
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
        .into_element()
    }
}

/// N14: the organization removed this device.
#[derive(Clone, PartialEq, Eq)]
pub struct RevokedScreen {
    pub id: NetworkId,
}

impl Component for RevokedScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        let busy = use_state(|| false);
        let Some(network) = find(store, &self.id) else {
            return page(
                StackHeader::new(t!("networks-network"), store.back_action()),
                vec![],
                None,
            )
            .into_element();
        };
        let mut details = Vec::new();
        if let Some(on) = &network.revoked_on {
            details.push(
                DetailRow::text(t!("networks-removed"), on.clone())
                    .height(48.)
                    .into_element(),
            );
        }
        if let Some(on) = &network.last_connected {
            details.push(
                DetailRow::text(t!("networks-last-connection"), on.clone())
                    .height(48.)
                    .into_element(),
            );
        }
        // The active network says exactly why; of the others only that they
        // no longer take this device is known.
        let end = store
            .status
            .read()
            .as_ref()
            .and_then(super::ended::of)
            .filter(|_| {
                let networks = store.networks.read();
                networks.as_ref().and_then(|n| n.active.as_ref()) == Some(&self.id)
            });
        let (title, text) = match end {
            Some(end) => (
                super::ended::title(end, &network.label),
                super::ended::body(end).to_owned(),
            ),
            None => (
                t!(
                    "networks-this-device-is-no-longer-part",
                    network = network.label
                ),
                t!(
                    "networks-admin-of-removed-it-saved-keys",
                    domain = network.domain
                ),
            ),
        };
        let mut body = vec![
            hero(
                Some(mark(IconName::Ban, p.danger_subtle, p.danger)),
                &title,
                &text,
                p,
            )
            .padding((24., 8., 0., 8.))
            .into_element(),
        ];
        if !details.is_empty() {
            body.push(rows(p, details).into_element());
        }
        let id = self.id.clone();
        let label = network.label.clone();
        let remove = move || {
            let future = backend.remove_network(id.clone(), false);
            let label = label.clone();
            crate::ui::store::run(busy, future, move |result| match result {
                Ok(()) => {
                    store.snack(Snack::success(
                        "network",
                        t!("networks-you-removed", label = label),
                    ));
                    store.back();
                }
                Err(e) => store.snack(Snack::error("network", format!("{e}"))),
            });
        };
        page(
            StackHeader::new(network.label, store.back_action()),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(t!("networks-remove-from-this-device-2"))
                            .danger()
                            .fill()
                            .loading(*busy.read())
                            .on_press(remove)
                            .into_element(),
                        Btn::new(t!("networks-back"))
                            .ghost()
                            .fill()
                            .on_press(move || store.back())
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
        .into_element()
    }
}

/// N19: Ajustes, Redes (replaces M20).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct NetworksScreen;

impl Component for NetworksScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let backend = use_backend();
        PageGate::use_until(store.networks.read().is_some());
        let networks = saved(store);
        let items: Vec<Element> = networks
            .list
            .iter()
            .map(|n| network_row(store, &backend, n, true).into_element())
            .collect();
        let list = card(p).child(card_inside(network_rows(p, items)));
        let body = vec![
            list.into_element(),
            Btn::new(t!("networks-add-network"))
                .secondary()
                .fill()
                .on_press(move || add(store))
                .into_element(),
            hint(
                t!(
                    "networks-of-networks-saved-only-active-one",
                    count = networks.list.len(),
                    limit = networks.limit
                ),
                p,
            )
            .into_element(),
        ];
        page(
            StackHeader::new(t!("networks-networks"), store.back_action()),
            body,
            None,
        )
        .into_element()
    }
}

/// N20 / MN08 / DN07: as many networks as a device keeps. The invite that
/// led here waits in memory; removing one continues with it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LimitScreen;

impl Component for LimitScreen {
    fn render(&self) -> impl IntoElement {
        let p = use_look().palette;
        let store = use_store();
        let mut removing = use_state(|| None::<SavedNetwork>);
        let networks = saved(store);
        let held = store.held_invite.read().clone();
        let mut oldest: Vec<SavedNetwork> = networks
            .list
            .iter()
            .filter(|n| n.state != NetworkState::Active)
            .cloned()
            .collect();
        oldest.sort_by_key(|n| std::cmp::Reverse(n.last_used.map_or(u64::MAX, |a| a.0)));
        oldest.truncate(3);
        let items: Vec<Element> = oldest
            .iter()
            .map(|n| {
                let shown = n.clone();
                NetworkRow {
                    network: n.clone(),
                    note: RowNote::Used(n.last_used.map_or_else(
                        || t!("networks-never-used").to_owned(),
                        |a| capital(&ago(a)),
                    )),
                    in_card: true,
                    on_press: None,
                    on_more: Some(Action::new(move || removing.set(Some(shown.clone())))),
                }
                .into_element()
            })
            .collect();
        let list = card(p).child(card_inside(network_rows(p, items)));
        let follow = held.as_ref().map_or_else(String::new, |(_, org)| {
            t!("networks-and-we-ll-continue-with-invitation", org = org)
        });
        let body = vec![
            hero(
                Some(mark(IconName::Alert, p.warning_subtle, p.warning)),
                &t!(
                    "networks-you-already-saved-networks",
                    limit = networks.limit
                ),
                &t!(
                    "networks-device-saves-up-to-networks-remove",
                    limit = networks.limit,
                    follow = follow
                ),
                p,
            )
            .padding((24., 8., 0., 8.))
            .into_element(),
            section(t!("networks-used-longest-ago"), p).into_element(),
            list.into_element(),
            hint(t!("networks-tap-network-s-three-dots-and"), p).into_element(),
            rows(
                p,
                vec![
                    NavRow::new(
                        IconName::Sliders,
                        t!("networks-see-networks", count = networks.list.len()),
                    )
                    .on_press(move || store.go(Route::Networks))
                    .into_element(),
                ],
            )
            .into_element(),
        ];
        let mut held_state = store.held_invite;
        let discard = Action::new(move || {
            held_state.set(None);
            store.back();
        });
        let back = discard.clone();
        page(
            StackHeader::new(t!("networks-add-network"), back),
            body,
            Some(
                stack_bar(
                    vec![
                        rect()
                            .width(Size::fill())
                            .center()
                            .padding((8., 0.))
                            .child(TextLink::new(
                                if held.is_some() {
                                    t!("networks-cancel-and-discard-invitation")
                                } else {
                                    t!("networks-close")
                                },
                                p.accent_ink,
                                discard,
                            ))
                            .into_element(),
                    ],
                    p,
                )
                .into_element(),
            ),
        )
        .map(removing.read().clone(), |r, network| {
            r.child(RemoveDialog {
                network,
                on_done: Action::new(move || {
                    removing.set(None);
                    // Room again: the invite that waited goes on to J01.
                    let waiting = held_state.peek().clone();
                    if let Some((link, _)) = waiting {
                        held_state.set(None);
                        store.back();
                        super::join::open(store, link);
                    }
                }),
                on_cancel: Action::new(move || removing.set(None)),
            })
        })
        .into_element()
    }
}

/// Holds `link` (naming `org`) and opens N20.
pub fn hold_for_limit(store: Store, link: String, org: String) {
    let mut held = store.held_invite;
    held.set(Some((link, org)));
    store.open(Tab::Settings, Route::NetworkLimit);
}
