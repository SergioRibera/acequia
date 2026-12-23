//! Full-screen states: a screen that cannot load says why, from the
//! service's status first, and offers the action that fixes it.

use std::time::{Duration, Instant};

use acequia::backend::mock::{DemoNetwork, Fault, MockConfig, Scenario};
use acequia::backend::{Connection, SessionEnd};
use acequia::ui::nav::{Route, Tab};
use acequia::ui::theme::FormFactor;

use super::common::{Harness, Opts};

fn dns(form: FormFactor) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(Scenario::Member),
        form,
        start: Some((Tab::Dns, Route::Dns)),
        ..Opts::default()
    }
}

#[test]
fn connection_off_connects_and_loads() {
    for form in [FormFactor::Tray, FormFactor::Phone] {
        let mut h = Harness::with(dns(form), |b| {
            b.with_world(|w| w.connection(Connection::Disconnected));
            b.inject(Some(Fault::WhileDisconnected));
        });
        // The cause is the connection, not the coordinator the fetch named.
        assert!(h.has("La conexión está apagada"), "{:?}", h.texts());
        assert!(!h.has_part("coordinador"), "{:?}", h.texts());
        h.click("Conectar");
        assert!(
            h.has("Filtro DNS"),
            "the screen loads again: {:?}",
            h.texts()
        );
        assert!(!h.has("La conexión está apagada"));
    }
}

#[test]
fn connecting_shows_the_button_working() {
    let mut h = Harness::with(dns(FormFactor::Tray), |b| {
        b.with_world(|w| w.connection(Connection::Disconnected));
        b.inject(Some(Fault::WhileDisconnected));
        b.set_latency(Duration::from_millis(200));
    });
    wait_for(&mut h, "Trabajo");
    // Long enough to look at the button on a busy machine.
    h.backend.set_latency(Duration::from_secs(5));
    h.click("Conectar");
    wait_for(&mut h, "Conectando");
    h.backend.set_latency(Duration::ZERO);
    wait_for(&mut h, "Filtro DNS");
}

/// Waits until `text` is on screen, however busy the machine is.
fn wait_for(h: &mut Harness, text: &str) {
    let patience = Instant::now() + Duration::from_secs(40);
    while !h.has(text) {
        assert!(Instant::now() < patience, "no {text}: {:?}", h.texts());
        h.wait(20);
    }
}

#[test]
fn reconnecting_retries_and_opens_diagnostics() {
    let mut h = Harness::with(dns(FormFactor::Tray), |b| {
        b.with_world(|w| w.connection(Connection::Degraded));
        b.inject(Some(Fault::CoordinatorUnreachable));
    });
    assert!(h.has("Reconectando con tu red"), "{:?}", h.texts());
    h.backend.inject(None);
    h.click("Probar ahora");
    assert!(h.has("Filtro DNS"), "{:?}", h.texts());

    let mut h = Harness::with(dns(FormFactor::Tray), |b| {
        b.with_world(|w| w.connection(Connection::Degraded));
        b.inject(Some(Fault::CoordinatorUnreachable));
    });
    h.click("Ver diagnóstico");
    assert!(h.has("Diagnóstico"), "{:?}", h.texts());
}

#[test]
fn service_down_explains_how_to_start_it() {
    let mut h = Harness::with(dns(FormFactor::Tray), |b| {
        b.with_world(|w| w.connection(Connection::ServiceDown { retry_in: 5 }));
        b.inject(Some(Fault::WhileDisconnected));
    });
    assert!(
        h.has("El servicio de acequia no responde"),
        "{:?}",
        h.texts()
    );
    assert!(h.has("Reintentando en 5 s"));
    h.click("Cómo iniciarlo");
    assert!(
        h.has("En una terminal, como administrador:"),
        "{:?}",
        h.texts()
    );
    h.click("Ocultar cómo iniciarlo");
    assert!(!h.has("En una terminal, como administrador:"));
}

#[test]
fn timed_out_retries() {
    let mut h = Harness::with(dns(FormFactor::Phone), |b| b.inject(Some(Fault::TimedOut)));
    assert!(h.has("acequia tardó demasiado"), "{:?}", h.texts());
    h.backend.inject(None);
    h.click("Reintentar");
    assert!(h.has("Filtro DNS"), "{:?}", h.texts());
}

#[test]
fn not_in_this_version_offers_nothing_to_retry() {
    let h = Harness::with(dns(FormFactor::Tray), |b| {
        b.inject(Some(Fault::Unavailable));
    });
    assert!(h.has("No está en esta versión"), "{:?}", h.texts());
    assert!(!h.has("Reintentar"));
}

#[test]
fn no_active_network_opens_the_switcher() {
    let mut h = Harness::with(dns(FormFactor::Tray), |b| {
        b.with_world(|w| w.networks(&[DemoNetwork::Trabajo, DemoNetwork::Hogar], None));
        b.inject(Some(Fault::CoordinatorUnreachable));
    });
    assert!(h.has("No hay una red activa"), "{:?}", h.texts());
    h.click("Elegir una red");
    assert!(
        h.has("Hogar"),
        "the switcher lists the saved networks: {:?}",
        h.texts()
    );
}

#[test]
fn any_other_failure_keeps_its_details() {
    let mut h = Harness::with(dns(FormFactor::Tray), |b| {
        b.inject(Some(Fault::Refused("respuesta ilegible".to_owned())));
    });
    assert!(h.has("No se pudo cargar"), "{:?}", h.texts());
    assert!(!h.has("respuesta ilegible"));
    h.click("Detalles");
    assert!(h.has("respuesta ilegible"), "{:?}", h.texts());
    h.backend.inject(None);
    h.click("Reintentar");
    assert!(h.has("Filtro DNS"), "{:?}", h.texts());
}

#[test]
fn english_states_read_naturally() {
    let mut opts = dns(FormFactor::Tray);
    opts.languages = vec!["en-US".to_owned()];
    let mut h = Harness::with(opts, |b| {
        b.with_world(|w| w.connection(Connection::Disconnected));
        b.inject(Some(Fault::WhileDisconnected));
    });
    assert!(h.has("The connection is off"), "{:?}", h.texts());
    h.click("Connect");
    assert!(!h.has("The connection is off"), "{:?}", h.texts());
}

/// A device the network no longer takes is told so everywhere, and led to
/// the screen that removes the network so that it can be joined again.
#[test]
fn a_removed_device_is_told_and_led_out() {
    for form in [FormFactor::Tray, FormFactor::Phone] {
        let removed = |b: &acequia::backend::mock::MockBackend| {
            b.with_world(|w| w.connection(Connection::SessionEnded(SessionEnd::Removed)));
            b.inject(Some(Fault::CoordinatorUnreachable));
        };
        let mut h = Harness::with(dns(form), removed);
        assert!(
            h.has_part("Este equipo ya no es parte de"),
            "{:?}",
            h.texts()
        );
        assert!(!h.has_part("Reconectando"), "{:?}", h.texts());
        h.backend.inject(None);
        h.click("Ver la red");
        assert!(h.has("Quitar de este equipo"), "{:?}", h.texts());
        assert!(
            h.has_part("unite con una invitación nueva"),
            "{:?}",
            h.texts()
        );
    }
}

/// A server with another key is not a reason to join again.
#[test]
fn another_servers_key_leads_to_the_diagnostics() {
    let mut h = Harness::with(
        Opts {
            start: None,
            ..dns(FormFactor::Tray)
        },
        |b| {
            b.with_world(|w| {
                w.connection(Connection::SessionEnded(SessionEnd::CoordinatorKeyMismatch));
            });
        },
    );
    assert!(
        h.has_part("Consultá a un administrador antes de volver a unirte"),
        "{:?}",
        h.texts()
    );
    h.click("Ver diagnóstico");
    assert!(h.has("Diagnóstico"), "{:?}", h.texts());
}
