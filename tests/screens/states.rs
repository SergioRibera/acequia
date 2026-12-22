//! Full-screen states (`kit::StateScreen`): what a screen shows when it
//! cannot load, in the tray and on the phone, light and dark. The DNS tab
//! stands for every screen: they all go through `screens::loaded`.

use acequia::backend::mock::{DemoNetwork, Fault, MockBackend, Scenario};
use acequia::backend::{Connection, SessionEnd};
use acequia::ui::nav::{Route, Tab};

use super::common::Opts;
use super::{dark, opts, phone, shoot};

fn dns() -> Opts {
    opts(Scenario::Member, Some((Tab::Dns, Route::Dns)))
}

fn off(b: &MockBackend) {
    b.with_world(|w| w.connection(Connection::Disconnected));
    b.inject(Some(Fault::WhileDisconnected));
}

fn reconnecting(b: &MockBackend) {
    b.with_world(|w| w.connection(Connection::Degraded));
    b.inject(Some(Fault::CoordinatorUnreachable));
}

fn service_down(b: &MockBackend) {
    b.with_world(|w| w.connection(Connection::ServiceDown { retry_in: 5 }));
    b.inject(Some(Fault::WhileDisconnected));
}

fn timed_out(b: &MockBackend) {
    b.inject(Some(Fault::TimedOut));
}

fn unavailable(b: &MockBackend) {
    b.inject(Some(Fault::Unavailable));
}

fn no_network(b: &MockBackend) {
    b.with_world(|w| w.networks(&[DemoNetwork::Trabajo, DemoNetwork::Hogar], None));
    b.inject(Some(Fault::CoordinatorUnreachable));
}

fn removed(b: &MockBackend) {
    b.with_world(|w| w.connection(Connection::SessionEnded(SessionEnd::Removed)));
    b.inject(Some(Fault::CoordinatorUnreachable));
}

fn failed(b: &MockBackend) {
    b.inject(Some(Fault::Refused(
        "la respuesta no se pudo leer".to_owned(),
    )));
}

/// One state in the four looks: tray and phone, light and dark.
fn four(name: &str, setup: fn(&MockBackend), expect: &[&str]) {
    shoot(name, dns(), setup, expect);
    shoot(&format!("{name}-oscuro"), dark(dns()), setup, expect);
    shoot(&format!("{name}-mobile"), phone(dns()), setup, expect);
    shoot(
        &format!("{name}-mobile-oscuro"),
        dark(phone(dns())),
        setup,
        expect,
    );
}

#[test]
fn connection_off() {
    four(
        "S01-estado-conexion-apagada",
        off,
        &["La conexión está apagada", "Conectar"],
    );
}

#[test]
fn reconnecting_to_the_coordinator() {
    four(
        "S02-estado-reconectando",
        reconnecting,
        &["Reconectando con tu red", "Probar ahora", "Ver diagnóstico"],
    );
}

#[test]
fn service_not_responding() {
    // Phones have no separate service: there it is the connection off.
    shoot(
        "S03-estado-servicio-no-responde",
        dns(),
        service_down,
        &[
            "El servicio de acequia no responde",
            "Reintentando en 5 s",
            "Reintentar",
            "Cómo iniciarlo",
        ],
    );
    shoot(
        "S03-estado-servicio-no-responde-oscuro",
        dark(dns()),
        service_down,
        &["El servicio de acequia no responde"],
    );
    shoot(
        "S03-estado-servicio-no-responde-mobile",
        phone(dns()),
        service_down,
        &["La conexión está apagada", "Conectar"],
    );
    let mut h = shoot(
        "S03b-estado-servicio-como-iniciarlo",
        dns(),
        service_down,
        &["Cómo iniciarlo"],
    );
    h.click("Cómo iniciarlo");
    assert!(
        h.has_part("sudo systemctl start acequia-service"),
        "{:?}",
        h.texts()
    );
    assert!(h.has("Ocultar cómo iniciarlo"));
    h.shot("S03b-estado-servicio-como-iniciarlo");
}

#[test]
fn no_answer_in_time() {
    four(
        "S04-estado-tiempo-agotado",
        timed_out,
        &["acequia tardó demasiado", "Reintentar"],
    );
}

#[test]
fn not_in_this_version() {
    four(
        "S05-estado-no-disponible",
        unavailable,
        &["No está en esta versión"],
    );
}

#[test]
fn no_network_active() {
    four(
        "S06-estado-sin-red-activa",
        no_network,
        &["No hay una red activa", "Elegir una red"],
    );
}

#[test]
fn could_not_load() {
    four(
        "S07-estado-no-se-pudo-cargar",
        failed,
        &["No se pudo cargar", "Reintentar", "Detalles"],
    );
    let mut h = shoot("S07b-estado-detalles", dns(), failed, &["Detalles"]);
    h.click("Detalles");
    assert!(h.has("la respuesta no se pudo leer"), "{:?}", h.texts());
    h.shot("S07b-estado-detalles");
}

#[test]
fn removed_from_the_network() {
    four("S08-estado-dado-de-baja", removed, &["Ver la red"]);
}
