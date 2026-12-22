//! Page 09 "Redes - cambio rapido": N01 to N20, MN01 to MN08, DN01 to
//! DN07.

use acequia::backend::NetworkId;
use acequia::backend::mock::{DemoNetwork, MockBackend, network_invite_link};
use acequia::ui::nav::{Route, Tab};

use super::common::{Harness, Opts};
use super::{dark, link, member, phone, shoot};

fn id(domain: &str) -> NetworkId {
    NetworkId(domain.into())
}

fn cliente() -> String {
    network_invite_link(4, "Cliente", "cliente.example")
}

/// The five rows of N07: active, approved (with a badge), pending, sign in
/// again and removed.
fn all_states(b: &MockBackend) {
    b.with_world(|w| {
        w.networks(
            &[
                DemoNetwork::Trabajo,
                DemoNetwork::Cliente,
                DemoNetwork::Estudio,
                DemoNetwork::Laboratorio,
                DemoNetwork::ViejoTrabajo,
            ],
            Some(DemoNetwork::Trabajo),
        );
        w.network_attention(&id("cliente.example"));
    });
}

fn only_trabajo(b: &MockBackend) {
    b.with_world(|w| w.networks(&[DemoNetwork::Trabajo], Some(DemoNetwork::Trabajo)));
}

fn ten(b: &MockBackend) {
    b.with_world(|w| w.networks(&DemoNetwork::TEN, Some(DemoNetwork::Trabajo)));
}

/// Opens the switcher from the header.
fn open(name: &str, o: Opts, setup: impl FnOnce(&MockBackend), expect: &[&str]) {
    let mut h = Harness::with(o, setup);
    h.click("Trabajo");
    for text in expect {
        assert!(h.has_part(text), "{name}: {text} missing; {:?}", h.texts());
    }
    h.shot(name);
}

/// Switches to Cliente from the header.
fn switching(name: &str, o: Opts, setup: impl FnOnce(&MockBackend), expect: &[&str]) {
    let mut h = Harness::with(o, setup);
    h.click("Trabajo");
    h.click("Cliente");
    for text in expect {
        assert!(h.has_part(text), "{name}: {text} missing; {:?}", h.texts());
    }
    h.shot(name);
}

fn held(b: &MockBackend) {
    b.with_world(|w| w.hold_switches(true));
}

fn unreachable(b: &MockBackend) {
    b.with_world(|w| w.unreachable(id("cliente.example")));
}

fn exit_and_kill_switch(b: &MockBackend) {
    b.with_world(|w| {
        w.exit_node(0);
        w.kill_switch(true);
    });
}

/// Removing Cliente from its detail (N10, MN05).
fn removing(name: &str, o: Opts) {
    let mut h = Harness::new(o);
    h.click("Quitar red de este equipo");
    assert!(
        h.has("Dar de baja este equipo en Cliente"),
        "{:?}",
        h.texts()
    );
    h.shot(name);
}

/// Adding Cliente from E05 and switching (N15, MN06) or not (N16).
fn added(name: &str, o: Opts, choice: &str, expect: &str) {
    let mut h = Harness::with(link(o, &cliente()), only_trabajo);
    h.click(choice);
    h.click("Unirme a Cliente");
    if h.has("Unirme") {
        h.click_last("Unirme");
    } else {
        // Phones name the device, then explain the VPN permission (MJ03).
        h.click("Continuar");
        h.click("Aceptar y continuar");
    }
    assert!(h.has(expect), "{name}: {:?}", h.texts());
    h.shot(name);
}

#[test]
fn switcher() {
    shoot(
        "N01-red-selector-de-red-en-el-encabezado",
        member(None),
        |_| {},
        &["Trabajo", "acme.example, sergio", "12 dispositivos"],
    );
    open(
        "N02-selector-de-redes-abierto",
        member(None),
        |_| {},
        &[
            "Redes en este equipo",
            "Activa",
            "Desconectada",
            "Administrar redes",
        ],
    );
    open(
        "N07-selector-todos-los-estados",
        member(None),
        all_states,
        &["Aprobada", "Pendiente", "Iniciar sesión", "Dada de baja"],
    );
    open(
        "N18-una-sola-red-selector",
        member(None),
        only_trabajo,
        &["Guardá otra red", "Agregar red"],
    );
    shoot(
        "MN01-red-selector-de-red-movil",
        phone(member(None)),
        |_| {},
        &["Trabajo", "acme.example, sergio"],
    );
    open(
        "MN02-selector-de-redes-hoja-movil",
        phone(member(None)),
        all_states,
        &["Redes en este equipo", "Aprobada"],
    );
    open(
        "DN01-selector-de-redes-abierto-oscuro",
        dark(member(None)),
        all_states,
        &["Aprobada"],
    );
    open(
        "DN05-selector-de-redes-hoja-movil-oscuro",
        dark(phone(member(None))),
        all_states,
        &["Aprobada"],
    );
}

#[test]
fn switching_states() {
    switching(
        "N03-cambiando-de-red",
        member(None),
        held,
        &["Cambiando a Cliente", "Verificando coord.cliente.example"],
    );
    switching(
        "N04-cambio-listo-deshacer",
        member(None),
        |_| {},
        &["Ahora estás en Cliente", "Volver a Trabajo"],
    );
    switching(
        "N05-cambiar-con-exit-node-y-bloqueo-sin-vpn",
        member(None),
        exit_and_kill_switch,
        &["Cambiar a Cliente", "deja de usarse", "El bloqueo sin VPN"],
    );
    switching(
        "N06-red-elegida-sin-contacto",
        member(None),
        unreachable,
        &["Sin contacto con Cliente", "Seguimos intentando"],
    );
    switching(
        "MN03-cambiando-de-red-movil",
        phone(member(None)),
        held,
        &["Cambiando a Cliente"],
    );
    switching(
        "DN02-cambiando-de-red-oscuro",
        dark(member(None)),
        held,
        &["Cambiando a Cliente"],
    );
    switching(
        "DN03-cambiar-con-exit-node-oscuro",
        dark(member(None)),
        exit_and_kill_switch,
        &["deja de usarse"],
    );
    switching(
        "DN04-red-elegida-sin-contacto-oscuro",
        dark(member(None)),
        unreachable,
        &["Sin contacto con Cliente"],
    );
    let mut h = Harness::new(member(None));
    h.click("Trabajo");
    h.click("Hogar");
    assert!(
        h.has("Admin") && h.has("Ahora estás en Hogar"),
        "{:?}",
        h.texts()
    );
    h.shot("N17-admin-sigue-a-la-red-activa");
}

#[test]
fn saved_networks() {
    let settings = |route| member(Some((Tab::Settings, route)));
    shoot(
        "N08-red-guardada-detalle",
        settings(Route::NetworkDetail(id("cliente.example"))),
        |_| {},
        &[
            "Cliente SA",
            "coord.cliente.example",
            "sergio.r, invitado",
            "Cambiar a Cliente",
        ],
    );
    shoot(
        "N09-renombrar-red",
        settings(Route::RenameNetwork(id("cliente.example"))),
        |_| {},
        &["Nombre en este equipo", "Usar el nombre de la organización"],
    );
    removing(
        "N10-quitar-red-confirmar",
        settings(Route::NetworkDetail(id("cliente.example"))),
    );
    removing(
        "MN05-quitar-red-confirmar-movil",
        phone(settings(Route::NetworkDetail(id("cliente.example")))),
    );
    shoot(
        "N11-agregar-red-elegir-como",
        settings(Route::AddNetwork),
        |_| {},
        &[
            "Pegar enlace o código",
            "3 de 10 redes guardadas en este equipo",
        ],
    );
    shoot(
        "MN04-agregar-red-movil",
        phone(settings(Route::AddNetwork)),
        |_| {},
        &[
            "Escanear código QR",
            "3 de 10 redes guardadas en este equipo",
        ],
    );
    shoot(
        "N12-pendiente-en-una-red-no-activa",
        settings(Route::NetworkPending(id("estudio.example"))),
        all_states,
        &[
            "Estudio todavía no aprobó este equipo",
            "Consultar ahora",
            "aq-rs3bbeap",
        ],
    );
    shoot(
        "N13-red-que-pide-iniciar-sesion",
        settings(Route::NetworkLogin(id("lab.example"))),
        all_states,
        &["Tu sesión en Laboratorio venció", "Continuar con GitHub"],
    );
    shoot(
        "N14-red-dada-de-baja",
        settings(Route::NetworkRevoked(id("viejo.example"))),
        all_states,
        &[
            "Este equipo ya no es parte de Viejo trabajo",
            "Quitar de este equipo",
        ],
    );
    shoot(
        "N19-ajustes-redes",
        settings(Route::Networks),
        |b| {
            b.with_world(|w| {
                w.networks(
                    &[
                        DemoNetwork::Trabajo,
                        DemoNetwork::Hogar,
                        DemoNetwork::Estudio,
                        DemoNetwork::Laboratorio,
                    ],
                    Some(DemoNetwork::Trabajo),
                );
            });
        },
        &["Pendiente", "4 de 10 redes guardadas"],
    );
}

#[test]
fn adding_and_the_limit() {
    added(
        "N15-unirse-listo-red-activa-nueva",
        member(None),
        "Agregar y cambiar",
        "Ya estás en Cliente",
    );
    added(
        "N16-unirse-listo-sin-cambiar",
        member(None),
        "Agregar sin cambiar",
        "Cliente quedó guardada",
    );
    added(
        "MN06-unirse-listo-red-activa-nueva-movil",
        phone(member(None)),
        "Agregar y cambiar",
        "Ya estás en Cliente",
    );
    shoot(
        "MN07-ya-estas-en-otra-red-movil",
        link(phone(member(None)), &cliente()),
        only_trabajo,
        &["Este equipo ya está en Trabajo", "Agregar sin cambiar"],
    );
    shoot(
        "DN06-ya-estas-en-otra-red-oscuro",
        link(dark(member(None)), &cliente()),
        only_trabajo,
        &["Este equipo ya está en Trabajo"],
    );
    let consultora = network_invite_link(5, "Consultora", "consultora.example");
    for (name, o) in [
        ("N20-limite-de-redes-guardadas", member(None)),
        ("MN08-limite-de-redes-guardadas-movil", phone(member(None))),
        ("DN07-limite-de-redes-guardadas-oscuro", dark(member(None))),
    ] {
        shoot(
            name,
            link(o, &consultora),
            ten,
            &[
                "Ya guardaste 10 redes",
                "Hackathon",
                "Cancelar y descartar la invitación",
            ],
        );
    }
}
