//! Saved networks (page 09): switching, its confirmation, cancel and
//! unreachable states, removing, adding from E05 and the limit.

use acequia::backend::NetworkId;
use acequia::backend::mock::{DemoNetwork, Scenario, network_invite_link};
use acequia::ui::nav::{Route, Tab};

use super::{Harness, opts, with_link};

fn cliente() -> NetworkId {
    NetworkId("cliente.example".into())
}

/// N01 to N04: the header opens the switcher, one tap switches, the toast
/// goes back.
#[test]
fn switch_networks_with_undo() {
    let mut h = Harness::new(opts(Scenario::Member, None));
    assert!(h.has("acme.example, sergio"), "{:?}", h.texts());
    h.click("Trabajo");
    assert!(h.has("Redes en este equipo"), "{:?}", h.texts());
    assert!(h.has("Desconectada") && h.has("Administrar redes"));
    h.click("Cliente");
    assert!(h.has("Ahora estás en Cliente"), "{:?}", h.texts());
    assert!(h.has("3 dispositivos"), "{:?}", h.texts());
    assert!(h.has("cliente.example, sergio.r"));
    h.click("Volver a Trabajo");
    assert!(h.has("12 dispositivos"), "{:?}", h.texts());
    assert!(h.has("acme.example, sergio"));
}

/// N03: a switch under way shows its steps and can be cancelled.
#[test]
fn cancel_a_switch() {
    let mut h = Harness::with(opts(Scenario::Member, None), |b| {
        b.with_world(|w| w.hold_switches(true));
    });
    h.click("Trabajo");
    h.click("Cliente");
    assert!(h.has("Cambiando a Cliente"), "{:?}", h.texts());
    assert!(h.has("Verificando coord.cliente.example"));
    assert!(h.has("Cambiando de red"));
    h.click("Cancelar y volver a Trabajo");
    assert!(h.has("12 dispositivos"), "{:?}", h.texts());
    assert!(!h.has("Cambiando a Cliente"));
}

/// N05: an exit node in use and the kill switch ask before switching.
#[test]
fn confirm_before_switching() {
    let mut h = Harness::with(opts(Scenario::Member, None), |b| {
        b.with_world(|w| {
            w.exit_node(1);
            w.kill_switch(true);
        });
    });
    h.click("Trabajo");
    h.click("Cliente");
    assert!(h.has("build-01 deja de usarse."), "{:?}", h.texts());
    assert!(h.has_part("El bloqueo sin VPN sigue activo"));
    h.click("Cancelar");
    assert!(
        h.has("Todo el tráfico sale por build-01"),
        "{:?}",
        h.texts()
    );
    h.click("Trabajo");
    h.click("Cliente");
    h.click_last("Cambiar a Cliente");
    assert!(h.has("Ahora estás en Cliente"), "{:?}", h.texts());
}

/// N06: the target does not answer; the device is in no network and the
/// app offers going back.
#[test]
fn an_unreachable_network_offers_going_back() {
    let mut h = Harness::with(opts(Scenario::Member, None), |b| {
        b.with_world(|w| w.unreachable(cliente()));
    });
    h.click("Trabajo");
    h.click("Cliente");
    assert!(h.has("Sin contacto con Cliente"), "{:?}", h.texts());
    assert!(h.has("En 24 s") && h.has("Seguimos intentando"));
    h.click("Volver a Trabajo");
    assert!(h.has("12 dispositivos"), "{:?}", h.texts());
}

/// N08 to N10: rename, then remove with and without "Dar de baja".
#[test]
fn rename_and_remove_networks() {
    let mut h = Harness::new(opts(
        Scenario::Member,
        Some((Tab::Settings, Route::NetworkDetail(cliente()))),
    ));
    assert!(
        h.has("Cliente SA") && h.has("sergio.r, invitado"),
        "{:?}",
        h.texts()
    );
    h.click("Nombre en este equipo");
    h.click("Usar el nombre de la organización");
    h.click("Guardar");
    assert!(h.has_part("Quitar red de este equipo"), "{:?}", h.texts());
    h.click("Quitar red de este equipo");
    assert!(h.has("Quitar Cliente SA de este equipo"), "{:?}", h.texts());
    h.click("Quitar red");
    let mut removed = Vec::new();
    h.backend.with_world(|w| removed = w.removed());
    assert_eq!(removed, vec![(cliente(), true)]);

    let hogar = NetworkId("casa.sergio".into());
    let mut h = Harness::new(opts(
        Scenario::Member,
        Some((Tab::Settings, Route::NetworkDetail(hogar.clone()))),
    ));
    h.click("Quitar red de este equipo");
    h.click("Dar de baja este equipo en Hogar");
    h.click("Quitar red");
    h.backend.with_world(|w| removed = w.removed());
    assert_eq!(removed, vec![(hogar, false)]);
}

/// E05 "Agregar y cambiar": J01, J02, then N15 in the new network.
#[test]
fn add_a_network_and_switch() {
    let link = network_invite_link(4, "Cliente", "cliente.example");
    let mut h = Harness::with(with_link(Scenario::Member, &link), |b| {
        b.with_world(|w| w.networks(&[DemoNetwork::Trabajo], Some(DemoNetwork::Trabajo)));
    });
    h.click("Agregar y cambiar");
    h.click("Unirme a Cliente");
    h.click("Unirme");
    assert!(h.has("Ya estás en Cliente"), "{:?}", h.texts());
    assert!(h.has("Trabajo, acme.example"));
    h.click("Ver la red");
    assert!(h.has("3 dispositivos"), "{:?}", h.texts());
}

/// E05 "Agregar sin cambiar": N16, then switching from there.
#[test]
fn add_a_network_without_switching() {
    let link = network_invite_link(4, "Cliente", "cliente.example");
    let mut h = Harness::with(with_link(Scenario::Member, &link), |b| {
        b.with_world(|w| w.networks(&[DemoNetwork::Trabajo], Some(DemoNetwork::Trabajo)));
    });
    h.click("Agregar sin cambiar");
    h.click("Unirme a Cliente");
    h.click("Unirme");
    assert!(h.has("Cliente quedó guardada"), "{:?}", h.texts());
    h.click("Cambiar a Cliente ahora");
    assert!(h.has("Ahora estás en Cliente"), "{:?}", h.texts());
}

/// N20: at ten networks the invite waits in memory; removing one goes on
/// with it, closing discards it.
#[test]
fn the_limit_keeps_the_invite() {
    let link = network_invite_link(5, "Consultora", "consultora.example");
    let ten = |b: &acequia::backend::mock::MockBackend| {
        b.with_world(|w| w.networks(&DemoNetwork::TEN, Some(DemoNetwork::Trabajo)));
    };
    let mut h = Harness::with(with_link(Scenario::Member, &link), ten);
    assert!(h.has("Ya guardaste 10 redes"), "{:?}", h.texts());
    assert!(
        h.has("Hackathon") && h.has("Hace 5 meses"),
        "{:?}",
        h.texts()
    );
    assert!(h.has_part("seguimos con la invitación de Consultora"));
    h.click_toggle_of("Hackathon");
    assert!(h.has("Quitar Hackathon de este equipo"), "{:?}", h.texts());
    h.click("Quitar red");
    // The link is read again: with Trabajo active, E05 asks first.
    assert!(h.has("Agregar y cambiar"), "{:?}", h.texts());
    h.click("Agregar y cambiar");
    assert!(h.has("Unirme a Consultora"), "{:?}", h.texts());

    let mut h = Harness::with(with_link(Scenario::Member, &link), ten);
    h.click("Cancelar y descartar la invitación");
    assert!(!h.has("Ya guardaste 10 redes"), "{:?}", h.texts());
}

/// The real IPC backend against the stand-in service: switching sends
/// `SwitchNetwork`, its events move the header, and removing sends
/// `RemoveNetwork` with "Dar de baja" on.
#[test]
fn switch_and_remove_through_the_service() {
    use acequia::backend::BackendHandle;
    use acequia::backend::ipc::IpcBackend;

    use super::common::service::{FakeService, cliente_org};

    let dir = tempfile::tempdir().unwrap();
    let service = FakeService::start(dir.path());
    let backend = || {
        let client = acequia_ipc::Client::from(acequia_ipc::endpoint().with_directory(dir.path()));
        BackendHandle(std::rc::Rc::new(IpcBackend::new(client)))
    };
    let mut h = Harness::with_backend(opts(Scenario::Member, None), backend());
    h.wait_for("Acme");
    h.click("Acme");
    h.wait_for("Cliente");
    h.click("Cliente");
    h.wait_for("Ahora estás en Cliente");
    assert_eq!(
        service.world.lock().unwrap().switches,
        vec![(cliente_org(), false)]
    );

    let id = NetworkId(cliente_org().to_string());
    let mut h = Harness::with_backend(
        opts(
            Scenario::Member,
            Some((Tab::Settings, Route::NetworkDetail(id))),
        ),
        backend(),
    );
    h.wait_for("Quitar red de este equipo");
    h.click("Quitar red de este equipo");
    h.click("Quitar red");
    h.wait_for("Quitaste Cliente");
    assert_eq!(
        service.world.lock().unwrap().removed,
        vec![(cliente_org(), true)]
    );
}

/// N07: opening the switcher checks a pending network, which shows as
/// approved with a badge.
#[test]
fn a_pending_network_is_approved() {
    let mut h = Harness::with(opts(Scenario::Member, None), |b| {
        b.with_world(|w| {
            w.networks(
                &[DemoNetwork::Trabajo, DemoNetwork::Estudio],
                Some(DemoNetwork::Trabajo),
            );
            w.approves_on_check();
        });
    });
    h.click("Trabajo");
    assert!(h.has("Aprobada"), "{:?}", h.texts());
}
