//! Accessibility: every control of the key screens is named for assistive
//! technology with its role and state, phones give every control a 48 dp
//! target, and the main flows work with the keyboard alone.

use acequia::backend::Connection;
use acequia::backend::mock::{MockConfig, Scenario};
use acequia::ui::nav::{Route, Tab};
use acequia::ui::theme::FormFactor;
use freya::prelude::{Key, NamedKey};

use super::common::a11y::A11yNode;
use super::{Harness, Opts};

fn at(scenario: Scenario, form: FormFactor, start: Option<(Tab, Route)>) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(scenario),
        form,
        start,
        ..Opts::default()
    }
}

/// A screen: name, who and where it starts.
type Screen = (&'static str, Scenario, Option<(Tab, Route)>);

/// The screens every check walks: member and admin, tray and phone.
fn key_screens() -> Vec<(&'static str, Opts)> {
    let mut screens = Vec::new();
    for (form, suffix) in [(FormFactor::Tray, "tray"), (FormFactor::Phone, "phone")] {
        let list: [Screen; 9] = [
            ("home", Scenario::Member, None),
            (
                "peer",
                Scenario::Member,
                Some((Tab::Network, Route::Peer(acequia::backend::DeviceId(3)))),
            ),
            ("dns", Scenario::Member, Some((Tab::Dns, Route::Dns))),
            (
                "settings",
                Scenario::Member,
                Some((Tab::Settings, Route::Settings)),
            ),
            ("admin", Scenario::Admin, Some((Tab::Admin, Route::Admin))),
            ("rules", Scenario::Admin, Some((Tab::Admin, Route::Rules))),
            (
                "invite",
                Scenario::Admin,
                Some((Tab::Admin, Route::NewInvite)),
            ),
            ("onboarding", Scenario::Onboarding, None),
            ("waiting", Scenario::PendingApproval, None),
        ];
        for (name, scenario, start) in list {
            screens.push((
                Box::leak(format!("{name}-{suffix}").into_boxed_str()) as &'static str,
                at(scenario, form, start),
            ));
        }
    }
    screens
}

fn describe(nodes: &[&A11yNode]) -> String {
    nodes
        .iter()
        .map(|n| format!("{:?} {:?} {:?}", n.role, n.name, n.area))
        .collect::<Vec<_>>()
        .join("\n  ")
}

/// Every focusable control has a role and a name, switches and
/// checkboxes say whether they are on, tabs whether they are selected.
#[test]
fn every_control_of_the_key_screens_has_a_role_and_a_name() {
    let mut problems = Vec::new();
    for (screen, opts) in key_screens() {
        let h = Harness::new(opts);
        let nodes = h.a11y_nodes();
        let focusable: Vec<&A11yNode> = nodes.iter().filter(|n| n.focusable).collect();
        assert!(!focusable.is_empty(), "{screen}: nothing to focus");
        let unnamed: Vec<&A11yNode> = focusable
            .iter()
            .copied()
            .filter(|n| n.name.trim().is_empty())
            .collect();
        let roleless: Vec<&A11yNode> = focusable
            .iter()
            .copied()
            .filter(|n| {
                matches!(
                    n.role,
                    accesskit::Role::Unknown
                        | accesskit::Role::GenericContainer
                        | accesskit::Role::Label
                )
            })
            .collect();
        let stateless: Vec<&A11yNode> = focusable
            .iter()
            .copied()
            .filter(|n| match n.role {
                accesskit::Role::Switch
                | accesskit::Role::CheckBox
                | accesskit::Role::RadioButton => n.toggled.is_none(),
                accesskit::Role::Tab => n.selected.is_none(),
                _ => false,
            })
            .collect();
        for (what, list) in [
            ("unnamed", unnamed),
            ("without a role", roleless),
            ("without a state", stateless),
        ] {
            if !list.is_empty() {
                problems.push(format!("{screen}: {what}:\n  {}", describe(&list)));
            }
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// On phones every control on screen is at least 48 by 48 dp.
#[test]
fn phone_controls_are_48_dp_targets() {
    let mut problems = Vec::new();
    for (screen, opts) in key_screens() {
        if opts.form != FormFactor::Phone {
            continue;
        }
        let h = Harness::new(opts);
        let nodes = h.a11y_nodes();
        let small: Vec<&A11yNode> = nodes
            .iter()
            .filter(|n| n.clickable() && n.visible)
            .filter(|n| n.area.2 < 47.5 || n.area.3 < 47.5)
            .collect();
        if !small.is_empty() {
            problems.push(format!("{screen}:\n  {}", describe(&small)));
        }
    }
    assert!(problems.is_empty(), "{}", problems.join("\n"));
}

/// Status changes and snackbars are live regions; errors interrupt.
#[test]
fn connection_and_snackbars_are_announced() {
    let mut h = Harness::with(at(Scenario::Member, FormFactor::Tray, None), |b| {
        b.with_world(|w| w.connection(Connection::Disconnected));
    });
    let card = h
        .a11y_nodes()
        .into_iter()
        .find(|n| n.name.starts_with("Desconectado"))
        .expect("the connection card");
    assert_eq!(card.live, Some(accesskit::Live::Polite));
    h.click_toggle_of("Desconectado");
    assert!(
        h.a11y_nodes()
            .iter()
            .any(|n| n.name.starts_with("Conectado") && n.live == Some(accesskit::Live::Polite)),
        "the connected state is a live region"
    );
    let mut h = Harness::new(at(
        Scenario::Member,
        FormFactor::Tray,
        Some((Tab::Network, Route::Peer(acequia::backend::DeviceId(3)))),
    ));
    h.click("Copiar dirección");
    let snack = h
        .a11y_nodes()
        .into_iter()
        .find(|n| n.name == "Dirección copiada");
    let names: Vec<String> = h
        .a11y_nodes()
        .into_iter()
        .filter(|n| n.name.contains("copiada"))
        .map(|n| format!("{:?} {:?} {:?}", n.role, n.name, n.live))
        .collect();
    let snack =
        snack.unwrap_or_else(|| panic!("no snackbar node; texts {:?}, nodes {names:?}", h.texts()));
    assert_eq!(snack.live, Some(accesskit::Live::Polite));
}

/// Space toggles the connection once Tab reaches its switch.
#[test]
fn the_keyboard_turns_the_connection_on() {
    let mut h = Harness::with(at(Scenario::Member, FormFactor::Tray, None), |b| {
        b.with_world(|w| w.connection(Connection::Disconnected));
    });
    h.tab_to("Conexión a la red");
    let switch = h.focused().expect("the switch");
    assert_eq!(switch.toggled, Some(accesskit::Toggled::False));
    h.key(Key::Character(" ".into()));
    assert!(h.has("Conectado"), "{:?}", h.texts());
}

/// Enter opens a peer reached with Tab, Escape goes back.
#[test]
fn the_keyboard_opens_a_peer() {
    let mut h = Harness::new(at(Scenario::Member, FormFactor::Tray, None));
    h.tab_to_prefix("pixel-sergio");
    h.key(Key::Named(NamedKey::Enter));
    assert!(h.has("pixel-sergio.acme.example"), "{:?}", h.texts());
    h.key(Key::Named(NamedKey::Escape));
    assert!(h.has("Buscar dispositivos"), "{:?}", h.texts());
}

/// Left and Right move between the segments of a filter, choosing them.
#[test]
fn arrows_move_between_segments_and_tabs() {
    let mut h = Harness::new(at(Scenario::Admin, FormFactor::Tray, None));
    h.tab_to("Red");
    h.key(Key::Named(NamedKey::ArrowRight));
    let focused = h.focused().expect("a tab");
    assert_eq!(focused.name, "DNS");
    assert_eq!(focused.selected, Some(true), "the tab follows the focus");
}

/// The onboarding's join path works from the keyboard.
#[test]
fn the_keyboard_starts_joining() {
    let mut h = Harness::new(at(Scenario::Onboarding, FormFactor::Tray, None));
    h.tab_to("Tengo un enlace o código de invitación");
    h.key(Key::Named(NamedKey::Enter));
    assert!(h.has_part("enlace"), "{:?}", h.texts());
}

/// An admin edits a rule with the keyboard: open it, change its ports,
/// review.
#[test]
fn the_keyboard_edits_a_rule() {
    let mut h = Harness::new(at(
        Scenario::Admin,
        FormFactor::Tray,
        Some((Tab::Admin, Route::Rules)),
    ));
    h.tab_to_part("Lunes a viernes");
    h.key(Key::Named(NamedKey::Enter));
    h.tab_to_part("TCP 22 (SSH) y 443 (HTTPS)");
    h.key(Key::Named(NamedKey::Enter));
    h.tab_to_part("RDP 3389");
    h.key(Key::Character(" ".into()));
    h.tab_to("Listo");
    h.key(Key::Named(NamedKey::Enter));
    h.tab_to("Revisar cambios");
    h.key(Key::Named(NamedKey::Enter));
    assert!(h.has("Enviar para aprobación"), "{:?}", h.texts());
}

/// A dialog takes the focus, keeps Tab inside, closes with Escape and
/// gives the focus back.
#[test]
fn dialogs_trap_the_focus_and_give_it_back() {
    let mut h = Harness::new(at(Scenario::Member, FormFactor::Tray, None));
    h.tab_to_prefix("Exit node");
    h.key(Key::Named(NamedKey::Enter));
    h.tab_to_prefix("gw-ba");
    h.key(Key::Named(NamedKey::Enter));
    assert!(h.has("¿Usar gw-ba como exit node?"), "{:?}", h.texts());
    let dialog_controls = ["Cancelar", "Usar exit node"];
    for _ in 0..6 {
        h.tab();
        if let Some(node) = h.focused() {
            assert!(
                dialog_controls.contains(&node.name.as_str())
                    || node.role == accesskit::Role::Dialog,
                "Tab left the dialog for {:?}",
                node.name
            );
        }
    }
    h.key(Key::Named(NamedKey::Escape));
    assert!(!h.has("¿Usar gw-ba como exit node?"), "{:?}", h.texts());
    let back = h.focused().expect("the focus came back");
    assert!(
        back.name.starts_with("gw-ba"),
        "focus went to {:?}",
        back.name
    );
}
