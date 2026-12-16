//! Several networks, one active (page 09, design/networks.md): the header
//! switcher and its panel (N01, N02, N07, N18, MN02), switching (N03 to
//! N06), the saved networks' screens (N08 to N14, N19), adding one (N11)
//! and the limit (N20).

use freya::prelude::*;

use super::{hero, page};
use crate::backend::{
    Ago, BackendHandle, NetworkId, NetworkState, Networks, SavedNetwork, SwitchOutcome, SwitchStep,
};
use crate::ui::icons::{Icon, IconName};
use crate::ui::kit::{
    Action, Banner, Btn, CheckOption, DetailRow, Mark, NavRow, NetworkRow, NetworkSwitcher,
    RowNote, Snack, Spinner, StackHeader, SwitcherShows, TextField, TextLink, TileLook, Toggle,
    Tone, card, hint, line, modal, network_tile, rows, section, stack_bar, text,
};
use crate::ui::nav::{Route, Tab};
use crate::ui::shell::use_platform;
use crate::ui::store::{Store, detach, use_backend, use_store};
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
        0..=59 => "ahora".into(),
        60..=3_599 => format!("hace {} min", s / 60),
        3_600..=86_399 => format!("hace {} h", s / 3_600),
        86_400..=172_799 => "ayer".into(),
        _ if days < 14 => format!("hace {days} días"),
        _ if days < 60 => format!("hace {} semanas", days / 7),
        _ if days < 365 => format!("hace {} meses", days / 30),
        _ => "hace más de un año".into(),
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
            Err(e) => store.snack(Snack::error(
                "switch",
                format!("No se pudo cambiar de red: {e}"),
            )),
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
    let label = |id: &NetworkId| {
        networks
            .get(id)
            .map_or_else(|| id.0.clone(), |n| n.label.clone())
    };
    let mut snack = Snack::success("switch", format!("Ahora estás en {}", label(&to)));
    if let Some(from) = from.filter(|from| *from != to && networks.get(from).is_some()) {
        let backend = backend.clone();
        let back = format!("Volver a {}", label(&from));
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
        let list = networks.list.clone();
        let single = list.len() <= 1;
        let mut items = Vec::new();
        for (i, network) in list.iter().enumerate() {
            let row = network_row(store, &backend, network, false);
            items.push(
                rect()
                    .width(Size::fill())
                    .key(network.id.0.clone())
                    .maybe(*highlight.read() == Some(i), |r| r.shadow(p.focus_ring()))
                    .child(row)
                    .into_element(),
            );
        }
        let keys = {
            let backend = backend.clone();
            let list = list.clone();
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
        let foot = "Una red activa a la vez. Al cambiar, este equipo sale de la red actual.";
        let invite_other = "Guardá otra red, por ejemplo la de un cliente o la de tu casa, y cambiá entre ellas desde acá.";
        let mut content = rect().width(Size::fill()).padding((4., 0.)).child(
            rect()
                .width(Size::fill())
                .padding(if phone {
                    Gaps::new(4., 16., 10., 16.)
                } else {
                    Gaps::new(10., 12., 6., 12.)
                })
                .child(if phone {
                    line("Redes en este equipo", 18., 600, p.ink)
                } else {
                    section("Redes en este equipo", p)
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
                .child(NavRow::new(IconName::Plus, "Agregar red").on_press(move || add(store)));
        } else {
            content = content
                .child(full_divider(p))
                .child(NavRow::new(IconName::Plus, "Agregar red").on_press(move || add(store)))
                .child(
                    NavRow::new(IconName::Sliders, "Administrar redes").on_press(move || {
                        let mut open = store.switcher;
                        open.set(false);
                        store.open(Tab::Settings, Route::Networks);
                    }),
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
            return rect()
                .position(Position::new_global().top(0.).left(0.))
                .layer(Layer::Overlay)
                .width(Size::window_percent(100.))
                .height(Size::window_percent(100.))
                .main_align(Alignment::end())
                .on_key_down(keys)
                .child(
                    rect()
                        .width(Size::fill())
                        .height(Size::flex(1.))
                        .background(p.scrim)
                        .on_press(close),
                )
                .child(
                    rect()
                        .width(Size::fill())
                        .background(p.surface)
                        .corner_radius(CornerRadius::new(16., 16., 0., 0.))
                        .padding((8., 0., look.insets.bottom + 8., 0.))
                        .shadow(p.elevation(-4., 24., 0.2))
                        .a11y_role(AccessibilityRole::Dialog)
                        .child(
                            rect().width(Size::fill()).center().child(
                                rect()
                                    .width(Size::px(36.))
                                    .height(Size::px(5.))
                                    .corner_radius(3.)
                                    .background(p.border),
                            ),
                        )
                        .child(content),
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
                    .overflow(Overflow::Clip)
                    .shadow(p.elevation(8., 24., 0.18))
                    .a11y_role(AccessibilityRole::Dialog)
                    .on_press(|e: Event<PressEventData>| e.stop_propagation())
                    .child(content),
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
        let current = networks
            .active()
            .map_or_else(|| "esta red".to_owned(), |n| n.label.clone());
        let mut confirm = store.confirm_switch;
        let cancel = Action::new(move || confirm.set(None));
        let lead = if why.exit_node.is_some() {
            format!("Tu tráfico a internet sale ahora por un exit node de {current}.")
        } else {
            format!("Vas a salir de {current}.")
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
                format!("{exit} deja de usarse."),
            ));
        }
        if why.kill_switch_blocks {
            facts = facts.child(fact(
                IconName::Lock,
                p.warning,
                format!(
                    "El bloqueo sin VPN sigue activo: no vas a tener internet hasta que {target} conecte."
                ),
            ));
        }
        let go = id.clone();
        let cancel_btn = cancel.clone();
        let body = rect()
            .width(Size::fill())
            .spacing(16.)
            .child(text(format!("Cambiar a {target}"), 16., 600, p.ink).width(Size::fill()))
            .child(text(lead, 14., 400, p.ink_muted).width(Size::fill()))
            .child(facts)
            .child(
                rect()
                    .horizontal()
                    .width(Size::fill())
                    .main_align(Alignment::end())
                    .spacing(8.)
                    .child(
                        Btn::new("Cancelar")
                            .secondary()
                            .on_press(move || cancel_btn.call()),
                    )
                    .child(Btn::new(format!("Cambiar a {target}")).on_press(move || {
                        request_switch(store, &backend, go.clone(), true);
                    })),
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
        .child(Toggle::new(!unreachable, "Conexión a la red").enabled(false))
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
        .height(Size::px(44.))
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
    let from_label = from
        .as_ref()
        .map_or_else(|| "la red anterior".to_owned(), |n| n.label.clone());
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
                format!("Sin contacto con {}", target.label),
                format!("{host} no responde"),
                true,
                p,
            ),
            Banner::new(
                Tone::Warning,
                "Seguimos intentando",
                "Reintentamos cada 30 segundos. Mientras tanto este equipo no está en ninguna red y el tráfico a internet sale directo.",
            )
            .into_element(),
            rows(
                p,
                vec![
                    DetailRow::text("Próximo intento", format!("En {next_attempt} s"))
                        .height(48.)
                        .into_element(),
                    DetailRow::text("Coordinador", host)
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
                Btn::new(format!("Volver a {from_label}"))
                    .fill()
                    .on_press(move || request_switch(store, &backend, from.clone(), true))
            }))
            .child(TextLink::new(
                "Reintentar ahora",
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
        format!("Desconectado de {from_label}")
    } else {
        format!("Saliendo de {from_label}")
    };
    let body = vec![
        switch_card(
            format!("Cambiando a {}", target.label),
            format!("Saliste de {from_label}"),
            false,
            p,
        ),
        rows(
            p,
            vec![
                step_row(states[0], left, p),
                step_row(states[1], format!("Verificando {host}"), p),
                step_row(states[2], format!("Rutas y DNS de {}", target.label), p),
            ],
        )
        .into_element(),
        hint(
            "Mientras cambia, este equipo no está en ninguna de las dos redes. El tráfico a internet sale directo.",
            p,
        )
        .into_element(),
    ];
    let cancel = backend.cancel_switch();
    let cancel = std::rc::Rc::new(std::cell::RefCell::new(Some(cancel)));
    let bar = rect()
        .width(Size::fill())
        .padding((12., 16.))
        .maybe_child(progress.from.is_some().then(|| {
            Btn::new(format!("Cancelar y volver a {from_label}"))
                .secondary()
                .fill()
                .on_press(move || {
                    if let Some(future) = cancel.borrow_mut().take() {
                        detach(async move {
                            if let Err(e) = future.await {
                                store.snack(Snack::error(
                                    "switch",
                                    format!("No se pudo cancelar: {e}"),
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
    let state = match network.state {
        NetworkState::Active => "Activa".to_owned(),
        _ => {
            let word = crate::ui::kit::state_label(network.state, p).1;
            match network.last_used {
                Some(when) => format!("{word}, usada {}", ago(when)),
                None => word.to_owned(),
            }
        }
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
                    store.snack(Snack::success("network", format!("Quitaste {label}")));
                    done.call();
                }
                Err(e) => store.snack(Snack::error(
                    "network",
                    format!("No se pudo quitar la red: {e}"),
                )),
            });
        };
        let label = self.network.label.clone();
        let body = rect()
            .width(Size::fill())
            .spacing(16.)
            .child(
                text(format!("Quitar {label} de este equipo"), 16., 600, p.ink)
                    .width(Size::fill()),
            )
            .child(
                text(
                    format!("Se borran de este equipo la clave y la sesión de {label}. Para volver vas a necesitar otra invitación."),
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
                            format!("Dar de baja este equipo en {label}"),
                        )
                        .on_press(move || {
                            let next = !*leave.peek();
                            leave.set(next);
                        }),
                    )
                    .child(
                        rect().width(Size::fill()).padding((0., 0., 0., 28.)).child(hint(
                            format!("El coordinador lo quita y los demás dejan de verlo. Si no responde, un admin de {label} tiene que quitarlo."),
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
                    .child(Btn::new("Cancelar").secondary().on_press({
                        let cancel = cancel.clone();
                        move || cancel.call()
                    }))
                    .child(
                        Btn::new("Quitar red")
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
                StackHeader::new("Red", store.back_action()),
                vec![hint("Esta red ya no está guardada en este equipo.", p).into_element()],
                None,
            )
            .into_element();
        };
        let id = self.id.clone();
        let account = network.account.clone().map(|a| {
            if network.guest {
                format!("{a}, invitado")
            } else {
                a
            }
        });
        let mut details = vec![
            DetailRow::text(
                "Organización",
                network
                    .org_name
                    .clone()
                    .unwrap_or_else(|| "Sin asignar".into()),
            )
            .height(48.)
            .into_element(),
            DetailRow::text("Dominio", network.domain.clone())
                .height(48.)
                .into_element(),
        ];
        if !network.coordinator.is_empty() {
            details.push(
                DetailRow::text("Coordinador", network.coordinator.clone())
                    .height(48.)
                    .into_element(),
            );
        }
        if let Some(account) = account {
            details.push(
                DetailRow::text("Cuenta", account)
                    .height(48.)
                    .into_element(),
            );
        }
        details.push(
            DetailRow::text("Este equipo", network.device.clone())
                .height(48.)
                .into_element(),
        );
        let rename = id.clone();
        let body = vec![
            identity(&network, p),
            rows(
                p,
                vec![
                    NavRow::new(IconName::Pencil, "Nombre en este equipo")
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
                    NavRow::new(IconName::Trash, "Quitar red de este equipo")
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
                    Btn::new(format!("Cambiar a {}", network.label))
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
                .label("Nombre")
                .helper(format!(
                    "Solo se ve en este equipo. La organización se llama {org}."
                ))
                .auto_focus()
                .on_submit(save_on_submit)
                .into_element(),
            rect()
                .width(Size::fill())
                .center()
                .padding((4., 0.))
                .child(TextLink::new(
                    "Usar el nombre de la organización",
                    p.accent_ink,
                    Action::new(move || name.set(use_org.clone())),
                ))
                .into_element(),
        ];
        page(
            StackHeader::new("Nombre en este equipo", store.back_action()),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new("Guardar")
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
            || "Antes de unirte ves la red nueva y elegís si usarla.".to_owned(),
            |n| {
                format!(
                    "Seguís en {}. Antes de unirte ves la red nueva y elegís si cambiar a ella.",
                    n.label
                )
            },
        );
        let paste = NavRow::new(IconName::Paste, "Pegar enlace o código")
            .on_press(move || super::join::paste(store))
            .into_element();
        let scan = NavRow::new(IconName::Scan, "Escanear código QR")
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
            NavRow::new(IconName::Login, "Iniciar sesión con tu cuenta")
                .on_press(move || store.go(Route::JoinAddress))
                .into_element(),
        );
        options.push(
            NavRow::new(IconName::Globe, "Escribir la dirección del coordinador")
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
            body.push(
                hint(
                    "Iniciar sesión sirve si tu organización usa Google, GitHub u otro proveedor. Escanear necesita una cámara.",
                    p,
                )
                .into_element(),
            );
        }
        let count = format!(
            "{} de {} redes guardadas en este equipo",
            networks.list.len(),
            networks.limit
        );
        page(
            StackHeader::new("Agregar red", store.back_action()),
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
    saved(store)
        .active()
        .map_or_else(|| "tu red".to_owned(), |n| n.label.clone())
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
            return page(StackHeader::new("Red", store.back_action()), vec![], None).into_element();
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
                DetailRow::text("Pedido", capital(&ago(when)))
                    .height(48.)
                    .into_element(),
            );
        }
        if let Some(when) = network.checked {
            details.push(
                DetailRow::text("Última consulta", capital(&ago(when)))
                    .height(48.)
                    .into_element(),
            );
        }
        if let Some(invite) = &network.invite {
            details.push(
                DetailRow::text("Invitación", invite.clone())
                    .height(48.)
                    .into_element(),
            );
        }
        let mut body = vec![
            hero(
                Some(mark(IconName::Clock, p.warning_subtle, p.warning)),
                &format!("{} todavía no aprobó este equipo", network.label),
                &format!(
                    "Un admin de {} tiene que aprobar este equipo. Mientras tanto seguís en {}; cuando lo aprueben aparece un aviso en el selector de redes.",
                    network.domain,
                    active_label(store)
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
                        Btn::new("Consultar ahora")
                            .secondary()
                            .fill()
                            .loading(*busy.read())
                            .on_press(check)
                            .into_element(),
                        Btn::new("Quitar esta red")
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
        let busy = use_state(|| false);
        let Some(network) = find(store, &self.id) else {
            return page(StackHeader::new("Red", store.back_action()), vec![], None).into_element();
        };
        let mut details = Vec::new();
        if let Some(account) = network.email.clone().or_else(|| network.account.clone()) {
            details.push(
                DetailRow::text("Cuenta", account)
                    .height(48.)
                    .into_element(),
            );
        }
        if let Some(provider) = &network.provider {
            details.push(
                DetailRow::text("Proveedor", provider.clone())
                    .height(48.)
                    .into_element(),
            );
        }
        if let Some(when) = network.expired {
            details.push(
                DetailRow::text("Venció", capital(&ago(when)))
                    .height(48.)
                    .into_element(),
            );
        }
        let mut body = vec![
            hero(
                Some(mark(IconName::Key, p.accent_subtle, p.accent_ink)),
                &format!("Tu sesión en {} venció", network.label),
                &format!(
                    "Iniciá sesión de nuevo para cambiar a esta red. Seguís en {} mientras tanto.",
                    active_label(store)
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
        let sign_in = {
            let provider = provider.clone();
            move || {
                let future = backend.sign_in(provider.clone());
                crate::ui::store::run(busy, future, move |result| match result {
                    Ok(_) => store.back(),
                    Err(e) => store.snack(Snack::error("network", format!("{e}"))),
                });
            }
        };
        let continue_label = if provider.is_empty() {
            "Iniciar sesión".to_owned()
        } else {
            format!("Continuar con {provider}")
        };
        page(
            StackHeader::new(network.label.clone(), store.back_action()),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new(continue_label)
                            .fill()
                            .loading(*busy.read())
                            .on_press(sign_in)
                            .into_element(),
                        Btn::new("Ahora no")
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
            return page(StackHeader::new("Red", store.back_action()), vec![], None).into_element();
        };
        let mut details = Vec::new();
        if let Some(on) = &network.revoked_on {
            details.push(
                DetailRow::text("Dado de baja", on.clone())
                    .height(48.)
                    .into_element(),
            );
        }
        if let Some(on) = &network.last_connected {
            details.push(
                DetailRow::text("Última conexión", on.clone())
                    .height(48.)
                    .into_element(),
            );
        }
        let mut body = vec![
            hero(
                Some(mark(IconName::Ban, p.danger_subtle, p.danger)),
                &format!("Este equipo ya no es parte de {}", network.label),
                &format!(
                    "Un admin de {} lo dio de baja. Las claves guardadas ya no sirven y no se puede cambiar a esta red.",
                    network.domain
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
        let label = network.label.clone();
        let remove = move || {
            let future = backend.remove_network(id.clone(), false);
            let label = label.clone();
            crate::ui::store::run(busy, future, move |result| match result {
                Ok(()) => {
                    store.snack(Snack::success("network", format!("Quitaste {label}")));
                    store.back();
                }
                Err(e) => store.snack(Snack::error("network", format!("{e}"))),
            });
        };
        page(
            StackHeader::new(network.label.clone(), store.back_action()),
            body,
            Some(
                stack_bar(
                    vec![
                        Btn::new("Quitar de este equipo")
                            .danger()
                            .fill()
                            .loading(*busy.read())
                            .on_press(remove)
                            .into_element(),
                        Btn::new("Volver")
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
        let networks = saved(store);
        let items: Vec<Element> = networks
            .list
            .iter()
            .map(|n| network_row(store, &backend, n, true).into_element())
            .collect();
        let mut list = card(p);
        for item in network_rows(p, items) {
            list = list.child(item);
        }
        let body = vec![
            list.into_element(),
            Btn::new("Agregar red")
                .secondary()
                .fill()
                .on_press(move || add(store))
                .into_element(),
            hint(
                format!(
                    "{} de {} redes guardadas. Solo la activa se conecta; las demás no reciben tráfico ni avisos, salvo la que espera aprobación.",
                    networks.list.len(),
                    networks.limit
                ),
                p,
            )
            .into_element(),
        ];
        page(StackHeader::new("Redes", store.back_action()), body, None).into_element()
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
                    note: RowNote::Used(
                        n.last_used
                            .map_or_else(|| "Sin usar".to_owned(), |a| capital(&ago(a))),
                    ),
                    in_card: true,
                    on_press: None,
                    on_more: Some(Action::new(move || removing.set(Some(shown.clone())))),
                }
                .into_element()
            })
            .collect();
        let mut list = card(p);
        for item in network_rows(p, items) {
            list = list.child(item);
        }
        let follow = held.as_ref().map_or_else(String::new, |(_, org)| {
            format!(" y seguimos con la invitación de {org}")
        });
        let body = vec![
            hero(
                Some(mark(IconName::Alert, p.warning_subtle, p.warning)),
                &format!("Ya guardaste {} redes", networks.limit),
                &format!(
                    "Un equipo guarda hasta {} redes. Quitá una que ya no uses{follow}.",
                    networks.limit
                ),
                p,
            )
            .padding((24., 8., 0., 8.))
            .into_element(),
            section("Usadas hace más tiempo", p).into_element(),
            list.into_element(),
            hint("Tocá los tres puntos de una red y elegí Quitar.", p).into_element(),
            rows(
                p,
                vec![
                    NavRow::new(
                        IconName::Sliders,
                        format!("Ver las {} redes", networks.list.len()),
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
            StackHeader::new("Agregar red", back),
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
                                    "Cancelar y descartar la invitación"
                                } else {
                                    "Cerrar"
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
