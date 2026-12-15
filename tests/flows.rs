//! The main flows, driven like a person would: clicks, typing and keys on
//! the real interface over the mock backend.

mod common;

use std::time::Duration;

use acequia::backend::mock::{Fault, MockConfig, Scenario};
use acequia::backend::{Connection, Notice, NoticeChannel};
use acequia::ui::nav::{Route, Tab};
use common::{Harness, Opts};
use freya::prelude::{Key, NamedKey};

fn opts(scenario: Scenario, start: Option<(Tab, Route)>) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(scenario),
        start,
        ..Opts::default()
    }
}

#[test]
fn connect_and_disconnect() {
    let mut h = Harness::with(opts(Scenario::Member, None), |b| {
        b.with_world(|w| w.connection(Connection::Disconnected));
    });
    assert!(h.has("Desconectado"));
    h.click_toggle_of("Desconectado");
    assert!(h.has("Conectado"), "{:?}", h.texts());
    assert!(h.has("12 dispositivos"));
    h.click_toggle_of("Conectado");
    assert!(h.has("Desconectado"));
    assert!(h.has("Estás fuera de la red"));
}

#[test]
fn connecting_shows_progress_with_latency() {
    let mut h = Harness::with(opts(Scenario::Member, None), |b| {
        b.with_world(|w| w.connection(Connection::Disconnected));
        b.set_latency(Duration::from_millis(60));
    });
    h.wait(300);
    h.click_toggle_of("Desconectado");
    h.wait(80);
    assert!(h.has("Conectando"), "{:?}", h.texts());
    h.wait(400);
    assert!(h.has("Conectado"), "{:?}", h.texts());
}

#[test]
fn peers_filter_search_detail_and_back() {
    let mut h = Harness::new(opts(Scenario::Member, None));
    h.click("hogar");
    assert!(h.has("3 de 12"), "{:?}", h.texts());
    h.click("Todos");
    assert!(h.has("12 dispositivos"));
    h.click("Buscar dispositivos");
    h.type_text("pixel");
    assert!(h.has("1 de 12"));
    h.click("pixel-sergio");
    assert!(h.has("pixel-sergio.acme.example"), "{:?}", h.texts());
    h.key(Key::Named(NamedKey::Escape));
    assert!(
        h.has("Buscar dispositivos") || h.has_part("de 12"),
        "{:?}",
        h.texts()
    );
}

#[test]
fn copy_address_shows_and_dismisses_snackbar() {
    let mut h = Harness::new(opts(
        Scenario::Member,
        Some((Tab::Network, Route::Peer(acequia::backend::DeviceId(3)))),
    ));
    h.click("Copiar dirección");
    assert_eq!(
        h.platform.copied.borrow().as_slice(),
        ["pixel-sergio.acme.example"]
    );
    assert!(h.has("Dirección copiada"));
    h.wait(4_400);
    assert!(!h.has("Dirección copiada"), "the snackbar stays after 4 s");
}

#[test]
fn exit_node_with_confirmation() {
    let mut h = Harness::new(opts(Scenario::Member, None));
    h.click("Exit node");
    h.click("gw-ba");
    assert!(h.has("¿Usar gw-ba como exit node?"));
    h.click("Usar exit node");
    assert!(h.has("Tu tráfico sale por gw-ba"), "{:?}", h.texts());
    h.key(Key::Named(NamedKey::Escape));
    assert!(h.has("Todo el tráfico sale por gw-ba"), "{:?}", h.texts());
    h.click("Exit node");
    h.click("gw-us");
    assert!(
        !h.has("¿Usar gw-us como exit node?"),
        "an offline exit node cannot be picked"
    );
}

#[test]
fn dns_pause_and_unblock_request() {
    let mut h = Harness::new(opts(Scenario::Member, None));
    h.click("DNS");
    assert!(h.has("ads.tracker.example"));
    h.click("ads.tracker.example");
    assert!(
        h.has("Pediste habilitar ads.tracker.example"),
        "{:?}",
        h.texts()
    );
    h.click_toggle_of("Filtro DNS");
    assert!(
        h.has("En pausa: tus consultas no se filtran"),
        "{:?}",
        h.texts()
    );
    h.wait(4_400);
    assert!(
        h.has("Filtro DNS en pausa"),
        "the queued snackbar follows the first one: {:?}",
        h.texts()
    );
}

#[test]
fn settings_theme_autostart_and_logout() {
    let mut h = Harness::new(opts(Scenario::Member, None));
    h.click("Ajustes");
    h.click("Oscuro");
    assert!(h.has("Oscuro"));
    h.click_toggle_of("Iniciar con el sistema");
    assert_eq!(h.platform.autostart.get(), Some(false));
    h.click("Cerrar sesión");
    assert!(h.has("¿Cerrar sesión en este dispositivo?"));
    h.click_last("Cerrar sesión");
    assert!(h.has("Tu red privada, a tu manera"), "{:?}", h.texts());
}

#[test]
fn onboarding_with_an_invite_code() {
    let mut h = Harness::new(opts(Scenario::Onboarding, None));
    h.click("Tengo un código de invitación");
    h.click("ACQ-XXXX-XXXX");
    h.type_text("ACQ-12");
    h.click("Entrar a la red");
    assert!(h.has("El código no es válido o venció."), "{:?}", h.texts());
    h.click("ACQ-12");
    h.type_text("34-92LD");
    h.click("Entrar a la red");
    assert!(h.has("Conectado"), "{:?}", h.texts());
}

#[test]
fn onboarding_through_an_identity_provider() {
    let mut h = Harness::new(opts(Scenario::Onboarding, None));
    h.click("Unirme a una red");
    h.click("acequia.tu-dominio.com");
    h.type_text("acequia.acme.example");
    h.key(Key::Named(NamedKey::Enter));
    assert!(h.has("Entrá a acme.example"), "{:?}", h.texts());
    h.click("Continuar con GitHub");
    assert!(h.has("Esperando aprobación"), "{:?}", h.texts());
    h.click("Cancelar solicitud");
    assert!(h.has("Tu red privada, a tu manera"));
}

#[test]
fn notices_go_to_snackbar_or_os() {
    let mut h = Harness::new(opts(Scenario::Admin, None));
    let notice = Notice {
        id: "request:9".into(),
        title: "Solicitud de cambio".into(),
        body: "Sergio pide activar una regla".into(),
        action: Some("Revisar".into()),
        link: "acequia://requests/1".into(),
        channel: NoticeChannel::Adaptive,
    };
    h.backend.notify(notice.clone());
    h.settle();
    assert!(h.has("Solicitud de cambio"));
    h.click_last("Revisar");
    assert!(
        h.has("Aprobar y aplicar"),
        "the snackbar action opens the request: {:?}",
        h.texts()
    );
    h.platform.background.set(true);
    h.backend.notify(notice);
    h.settle();
    assert_eq!(h.platform.notified.borrow().len(), 1);
}

#[test]
fn service_down_and_back() {
    let mut h = Harness::with(opts(Scenario::Member, None), |b| {
        b.with_world(|w| w.connection(Connection::ServiceDown { retry_in: 5 }));
    });
    assert!(h.has("El servicio de acequia no responde"));
    h.backend.set_connection(Connection::Connected);
    h.settle();
    assert!(h.has("Conectado"));
    assert!(!h.has("El servicio de acequia no responde"));
}

#[test]
fn large_networks_page_their_peers() {
    let h = Harness::new(Opts {
        mock: MockConfig::default().scale(400),
        ..Opts::default()
    });
    assert!(
        h.has("412 dispositivos"),
        "{:?}",
        h.texts().iter().take(30).collect::<Vec<_>>()
    );
    assert!(h.has("Mostrar 100 más"));
}

// ---------------------------------------------------------------- admin

#[test]
fn approve_devices() {
    let mut h = Harness::new(opts(Scenario::Admin, Some((Tab::Admin, Route::Approvals))));
    assert!(h.has("3"));
    h.click("Aprobar");
    assert!(h.has("lucia-mbp aprobado"), "{:?}", h.texts());
    assert!(!h.has("lucia-mbp"));
    h.click("Rechazar");
    h.click("Aprobar");
    assert!(h.has("No hay dispositivos esperando"), "{:?}", h.texts());
}

#[test]
fn invite_someone() {
    let mut h = Harness::new(opts(Scenario::Admin, Some((Tab::Admin, Route::Admin))));
    h.click("Invitaciones");
    h.click("Nueva invitación");
    h.click("Varios");
    h.click("Crear invitación");
    assert!(h.has("Invitación lista"), "{:?}", h.texts());
    h.click("Copiar enlace");
    assert!(h.platform.copied.borrow()[0].starts_with("acequia://join?code=ACQ-"));
    h.click("Compartir");
    assert_eq!(h.platform.shared.borrow().len(), 1);
}

#[test]
fn delete_a_user() {
    let mut h = Harness::new(opts(Scenario::Admin, Some((Tab::Admin, Route::Users))));
    h.click("Martín Paz");
    h.click("Eliminar usuario");
    assert!(h.has("¿Eliminar a martin@acme.example?"));
    h.click("Cancelar");
    assert!(!h.has("¿Eliminar a martin@acme.example?"));
    h.click("Eliminar usuario");
    h.click_last("Eliminar");
    assert!(h.has("Usuario eliminado"), "{:?}", h.texts());
    assert!(!h.has("Martín Paz"));
}

#[test]
fn edit_rule_and_apply_as_sole_admin() {
    let mut h = Harness::new(opts(Scenario::SoleAdmin, Some((Tab::Admin, Route::Rules))));
    h.click("Lunes a viernes, 8:00 a 20:00");
    h.click("TCP 22 (SSH) y 443 (HTTPS)");
    h.click("RDP 3389");
    h.click("Listo");
    h.click("Revisar cambios");
    assert!(
        h.has_part("Sos la única persona con el rol Admin de red"),
        "{:?}",
        h.texts()
    );
    h.click("Aplicar");
    assert!(h.has("Regla aplicada como v17"), "{:?}", h.texts());
    h.click("Ver");
    assert!(h.has("v17"), "{:?}", h.texts());
}

#[test]
fn new_rule_needs_approval_with_two_admins() {
    let mut h = Harness::new(opts(Scenario::Admin, Some((Tab::Admin, Route::Rules))));
    h.click_header_action();
    h.click("Agregar");
    h.type_text("viaj");
    h.click("viajeros");
    h.click("Listo, 1 elegido");
    h.click_last("Agregar");
    h.click("Toda la organización");
    h.click("Listo, 1 elegido");
    h.click("Revisar cambios");
    h.click("Enviar para aprobación");
    h.click("Por ejemplo, para qué es el cambio");
    h.type_text("Viaje a Berlín");
    h.click("Enviar solicitud");
    assert!(h.has("Solicitud enviada a Marta"), "{:?}", h.texts());
    h.click("Ver");
    h.click("Mías (2)");
    assert!(
        h.has_part("viajeros puede acceder a Toda la organización"),
        "{:?}",
        h.texts()
    );
}

#[test]
fn rule_editor_validates_before_review() {
    let mut h = Harness::new(opts(Scenario::Admin, Some((Tab::Admin, Route::Rules))));
    h.click_header_action();
    h.click("Revisar cambios");
    assert!(h.has("Elegí al menos un grupo, persona o dispositivo."));
    assert!(h.has("Elegí al menos un destino."));
    h.click("Agregar");
    h.type_text("devs");
    h.click_last("devs");
    h.click("Listo, 1 elegido");
    assert!(
        !h.has("Elegí al menos un grupo, persona o dispositivo."),
        "fixed fields clear their error"
    );
}

#[test]
fn toggle_rule_sends_for_approval() {
    let mut h = Harness::new(opts(Scenario::Admin, Some((Tab::Admin, Route::Rules))));
    h.scroll(180., 300., -450.);
    h.click_toggle_of("5 dispositivos");
    assert!(h.has("Enviar para aprobación"), "{:?}", h.texts());
    h.click("Enviar solicitud");
    assert!(h.has("Pendiente: desactivar"), "{:?}", h.texts());
}

#[test]
fn approve_and_reject_requests() {
    let mut h = Harness::new(opts(Scenario::Admin, Some((Tab::Admin, Route::Requests))));
    h.click("Activar la regla viajeros puede acceder a Internet por exit-fra.");
    h.click("Aprobar y aplicar");
    assert!(h.has("Aprobada y aplicada como v17"), "{:?}", h.texts());
    h.click("Editar devs puede acceder a build-servers: agregar TCP 8000-8100.");
    assert!(h.has("La regla cambió desde que se pidió"));
    h.click("Rechazar");
    h.click("Por ejemplo, prefiero abrir solo 8080");
    h.type_text("Usá 8080");
    h.click_last("Rechazar");
    assert!(h.has("Solicitud rechazada"), "{:?}", h.texts());
}

#[test]
fn a_request_updated_while_reviewed_is_not_decided() {
    let mut h = Harness::new(opts(Scenario::Admin, Some((Tab::Admin, Route::Requests))));
    h.click("Activar la regla viajeros puede acceder a Internet por exit-fra.");
    assert!(h.has("Aprobar y aplicar"), "{:?}", h.texts());
    // The author edits it after the approver opened it: approving what was
    // reviewed is refused, and the screen shows what it asks for now.
    h.backend.with_world(|w| {
        w.update_request(
            acequia::backend::RequestId(1),
            "Para el viaje a Berlín, ahora hasta el 22.",
        );
    });
    h.click("Aprobar y aplicar");
    assert!(
        h.has("La solicitud cambió mientras la revisabas"),
        "{:?}",
        h.texts()
    );
    assert!(h.has("Para el viaje a Berlín, ahora hasta el 22."));
    assert!(!h.has_part("Aprobada y aplicada"));
    // Approving again decides on the revision now shown.
    h.click("Aprobar y aplicar");
    assert!(h.has("Aprobada y aplicada como v17"), "{:?}", h.texts());
}

#[test]
fn a_rejection_of_an_updated_request_is_refused_too() {
    let mut h = Harness::new(opts(Scenario::Admin, Some((Tab::Admin, Route::Requests))));
    h.click("Activar la regla viajeros puede acceder a Internet por exit-fra.");
    h.backend.with_world(|w| {
        w.update_request(acequia::backend::RequestId(1), "Solo hasta el 18.");
    });
    h.click("Rechazar");
    h.click_last("Rechazar");
    assert!(
        h.has("La solicitud cambió mientras la revisabas"),
        "{:?}",
        h.texts()
    );
    assert!(!h.has("Solicitud rechazada"));
    h.click("Rechazar");
    h.click_last("Rechazar");
    assert!(h.has("Solicitud rechazada"), "{:?}", h.texts());
}

#[test]
fn coordinator_offline_keeps_the_draft() {
    let mut h = Harness::new(opts(Scenario::SoleAdmin, Some((Tab::Admin, Route::Rules))));
    h.click("Lunes a viernes, 8:00 a 20:00");
    h.click("Revisar cambios");
    h.backend.inject(Some(Fault::CoordinatorUnreachable));
    h.click("Aplicar");
    assert!(
        h.has_part("No hay conexión con el coordinador"),
        "{:?}",
        h.texts()
    );
    assert!(h.has("Aplicar"), "the review stays open");
    h.backend.inject(None);
    h.click("Aplicar");
    assert!(h.has_part("Regla aplicada"));
}

#[test]
fn check_access_moments() {
    let mut h = Harness::new(opts(Scenario::Admin, Some((Tab::Admin, Route::Rules))));
    h.click("Probar acceso");
    assert!(h.has("Permitido"), "{:?}", h.texts());
    h.click("Ahora");
    assert!(h.has("No permitido ahora"));
    h.click("lucia-mbp");
    h.click("printer-3f");
    assert!(h.texts().iter().any(|t| t == "printer-3f"));
}

#[test]
fn history_undo_goes_through_review() {
    let mut h = Harness::new(opts(
        Scenario::SoleAdmin,
        Some((Tab::Admin, Route::History)),
    ));
    h.click("v14");
    h.click("Deshacer este cambio");
    assert!(h.has("Revisar cambios"), "{:?}", h.texts());
    h.click("Aplicar");
    assert!(h.has_part("Regla aplicada"), "{:?}", h.texts());
}

#[test]
fn keyboard_navigation() {
    let mut h = Harness::new(opts(Scenario::Onboarding, None));
    h.tab();
    h.key(Key::Named(NamedKey::Enter));
    assert!(
        h.has("¿Dónde vive tu red?"),
        "Tab then Enter activates the first button: {:?}",
        h.texts()
    );
    h.key(Key::Named(NamedKey::Escape));
}

#[test]
fn auditor_cannot_change_rules() {
    let mut h = Harness::new(opts(Scenario::Auditor, Some((Tab::Admin, Route::Rules))));
    assert!(h.has("Solo lectura"));
    assert!(!h.has("Solicitudes (2)"));
    h.click("Probar acceso");
    assert!(h.has("Probar acceso"));
}

/// The admin flow on the real backend: the app's IPC client against a
/// stand-in for the service (the real istmo endpoint) whose admin calls
/// reach a fake coordinator.
#[cfg(unix)]
#[test]
fn edit_rule_through_the_service() {
    use acequia::backend::BackendHandle;
    use acequia::backend::ipc::IpcBackend;
    use acequia_core::control::admin::{
        AdminEvent, Change as CoreChange, Notice as CoreNotice, PortRule,
    };
    use common::service::{FakeService, alice};

    let dir = tempfile::tempdir().unwrap();
    let service = FakeService::start(dir.path());
    let client = acequia_ipc::Client::from(acequia_ipc::endpoint().with_directory(dir.path()));
    let backend = BackendHandle(std::rc::Rc::new(IpcBackend::new(client)));
    let mut h = Harness::with_backend(
        opts(Scenario::Member, Some((Tab::Admin, Route::Rules))),
        backend,
    );

    h.wait_for("Lunes a viernes, 8:00 a 20:00");
    h.click("Lunes a viernes, 8:00 a 20:00");
    h.wait_for("TCP 22 (SSH) y 443 (HTTPS)");
    h.click("TCP 22 (SSH) y 443 (HTTPS)");
    h.click("RDP 3389");
    h.click("Listo");
    h.click("Revisar cambios");
    h.wait_for("Aplicar");
    assert!(
        h.has_part("Sos la única persona con el rol Admin de red"),
        "{:?}",
        h.texts()
    );
    h.click("Aplicar");
    h.wait_for("Regla aplicada como v17");
    {
        let submitted = service.world.lock().unwrap().submitted.clone();
        let [CoreChange::RuleUpdate { rule, .. }] = submitted.as_slice() else {
            panic!("{submitted:?}")
        };
        assert!(
            rule.ports
                .contains(&PortRule::Tcp(acequia_core::PortRange::single(3389))),
            "{:?}",
            rule.ports
        );
        assert_eq!(rule.name, "devs a db");
    }

    // A request awaiting approval goes to the OS even with the app open.
    service.notify(CoreNotice::Admin(AdminEvent::RequestCreated {
        id: acequia_core::ChangeRequestId::new(alice().org(), acequia_core::LocalId::from([9; 16])),
        author: alice(),
        summary: "enable a rule".to_owned(),
    }));
    for _ in 0..250 {
        if !h.platform.notified.borrow().is_empty() {
            break;
        }
        h.wait(20);
    }
    let notified = h.platform.notified.borrow();
    assert_eq!(notified.len(), 1, "{notified:?}");
    assert_eq!(notified[0].title, "Solicitud de cambio");
    assert_eq!(notified[0].channel, NoticeChannel::Os);
}
