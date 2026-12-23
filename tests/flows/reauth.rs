//! Signing in again: the person is told on Red and renews the device with
//! their provider; owners set how often, and admins renew devices.

use acequia::backend::mock::{DemoNetwork, MockBackend, MockConfig, Scenario};
use acequia::backend::{AdminRoles, Backend as _, Reauthentication};
use acequia::ui::nav::{Route, Tab};

use super::{Harness, Opts};

fn start(scenario: Scenario, tab: Tab, route: Route) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(scenario),
        start: Some((tab, route)),
        ..Opts::default()
    }
}

/// What the organization asks of this device: `days` until its date.
fn asks(backend: &MockBackend, days: i64, expired: bool, sign_in: bool) {
    let due = Some(backend.analytics_now() + days * 86_400 + 60);
    backend.with_world(|w| {
        w.reauthentication(Reauthentication {
            due,
            expired,
            sign_in,
        });
    });
}

#[test]
fn a_warned_person_signs_in_before_the_date() {
    let mut h = Harness::with(start(Scenario::Member, Tab::Network, Route::Network), |b| {
        asks(b, 5, false, true);
    });
    assert!(
        h.has("El acceso de este dispositivo vence en 5 días"),
        "{:?}",
        h.texts()
    );
    h.click("Iniciar sesión");
    assert!(h.has("Iniciar sesión de nuevo"), "{:?}", h.texts());
    h.click("Continuar con Google");
    assert!(
        h.has("Listo, este dispositivo sigue siendo tuyo"),
        "{:?}",
        h.texts()
    );
    let h = Harness::with(
        start(Scenario::Member, Tab::Settings, Route::SignInAgain),
        |_| {},
    );
    assert!(h.has("Todo al día"), "{:?}", h.texts());
}

#[test]
fn an_expired_device_without_a_provider_waits_for_an_admin() {
    let h = Harness::with(start(Scenario::Member, Tab::Network, Route::Network), |b| {
        asks(b, -2, true, false);
    });
    assert!(
        h.has("Venció el acceso de este dispositivo"),
        "{:?}",
        h.texts()
    );
    assert!(
        h.has_part("Pedile a un administrador que lo renueve"),
        "{:?}",
        h.texts()
    );
    assert!(!h.has("Iniciar sesión"), "nothing the person can do here");
}

/// The provider's page needs internet: the person chooses to go without
/// the exit node that keeps it blocked.
#[test]
fn a_blocked_exit_node_is_let_go_to_sign_in() {
    let mut h = Harness::with(
        start(Scenario::Member, Tab::Settings, Route::SignInAgain),
        |b| {
            asks(b, -2, true, true);
            b.with_world(|w| {
                w.exit_node(0);
                w.internet_blocked();
            });
        },
    );
    assert!(h.has("Internet está bloqueado"), "{:?}", h.texts());
    h.shot("reauth-internet-blocked");
    h.click("Dejar de usarlo");
    assert!(!h.has("Internet está bloqueado"), "{:?}", h.texts());
    assert!(h.has("Continuar con Google"));
}

#[test]
fn a_saved_network_asking_for_its_person_is_switched_to() {
    let mut h = Harness::with(
        start(Scenario::Member, Tab::Settings, Route::Networks),
        |b| {
            b.with_world(|w| {
                w.networks(
                    &[DemoNetwork::Trabajo, DemoNetwork::Laboratorio],
                    Some(DemoNetwork::Trabajo),
                );
            });
        },
    );
    h.click("Laboratorio");
    h.click("Continuar con GitHub");
    assert!(h.has("Iniciar sesión de nuevo"), "{:?}", h.texts());
    assert!(
        h.has("Venció el acceso de este dispositivo"),
        "{:?}",
        h.texts()
    );
    let mut switching = None;
    h.backend
        .with_world(|w| switching = w.saved_networks().active);
    assert_ne!(
        switching.map(|id| id.0),
        Some("acme.example".to_owned()),
        "the proof goes over that network's session"
    );
}

#[test]
fn a_sole_owner_applies_and_two_owners_request() {
    let mut h = Harness::with(
        start(Scenario::SoleAdmin, Tab::Admin, Route::ReauthSettings),
        |_| {},
    );
    h.click_toggle_of("También vencen");
    h.click("Guardar");
    assert!(h.has("Ajustes guardados"), "{:?}", h.texts());
    h.backend
        .with_world(|w| assert!(w.reauth_settings().admin_renews));

    let mut h = Harness::with(
        start(Scenario::Admin, Tab::Admin, Route::ReauthSettings),
        |_| {},
    );
    h.click("Guardar");
    assert!(h.has("Pedido enviado: lo aprueba ana"), "{:?}", h.texts());
}

#[test]
fn a_people_admin_renews_a_device_but_does_not_change_the_setting() {
    let mut h = Harness::with(
        start(Scenario::Admin, Tab::Admin, Route::ReauthSettings),
        |b| {
            b.with_world(|w| {
                w.roles(AdminRoles {
                    people: true,
                    ..AdminRoles::default()
                });
            });
        },
    );
    assert!(!h.has("Guardar"), "{:?}", h.texts());
    h.scroll(180., 300., -2_000.);
    assert!(h.has_part("Solo un propietario cambia"), "{:?}", h.texts());
    h.click("pixel-marta, de marta");
    assert!(h.has("pixel-marta renovado"), "{:?}", h.texts());
    h.backend
        .with_world(|w| assert_eq!(w.reauth_settings().devices.len(), 1));
}
