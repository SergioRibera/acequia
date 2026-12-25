//! Renders every screen and variant of the boards to PNG at the boards'
//! 2x scale; `SCREENSHOT_DIR` picks the output directory. Each test also
//! asserts the content that defines its board. Boards shot with `shoot`
//! are also rendered in English into `en/`, to review the English copy
//! for overflow (no assertions on its text beyond the glyph rule).

#![allow(
    clippy::redundant_closure_for_method_calls,
    reason = "the mock world borrows; method paths do not infer its lifetime"
)]

#[path = "screens/analytics.rs"]
mod analytics;
#[path = "screens/background.rs"]
mod background;
mod common;
#[path = "screens/dns_lists.rs"]
mod dns_lists;
#[path = "screens/dns_rules.rs"]
mod dns_rules;
#[path = "screens/integrations.rs"]
mod integrations;
#[path = "screens/networks.rs"]
mod networks;
#[path = "screens/reauth.rs"]
mod reauth;
#[path = "screens/states.rs"]
mod states;
#[path = "screens/text_scale.rs"]
mod text_scale;
#[path = "screens/updates.rs"]
mod updates;

use acequia::backend::mock::{
    DemoNetwork, MockBackend, MockConfig, Scenario, demo_invite_link, network_invite_link,
};
use acequia::backend::{
    Connection, DeviceId, GroupId, JoinProblem, PeerPath, PinnedKey, RequestId, Role, RuleId,
    SessionEnd, UserId,
};
use acequia::ui::nav::{Route, Tab};
use acequia::ui::theme::FormFactor;
use common::{Harness, Opts};

fn opts(scenario: Scenario, start: Option<(Tab, Route)>) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(scenario),
        scale: 2.,
        start,
        ..Opts::default()
    }
}

fn member(start: Option<(Tab, Route)>) -> Opts {
    opts(Scenario::Member, start)
}

fn admin(route: Route) -> Opts {
    opts(Scenario::Admin, Some((Tab::Admin, route)))
}

fn phone(mut o: Opts) -> Opts {
    o.form = FormFactor::Phone;
    o
}

fn dark(mut o: Opts) -> Opts {
    o.dark = true;
    o
}

/// Every board as a tray, and as a phone in the dark.
fn both(name: &str, o: &Opts, setup: impl Fn(&MockBackend) + Copy, expect: &[&str]) {
    shoot(name, o.clone(), setup, expect);
    shoot(
        &format!("{name}-telefono"),
        dark(phone(o.clone())),
        setup,
        expect,
    );
}

fn shoot(name: &str, o: Opts, setup: impl Fn(&MockBackend), expect: &[&str]) -> Harness {
    let english = Opts {
        languages: vec!["en-US".to_owned()],
        ..o.clone()
    };
    Harness::with(english, &setup).shot(&format!("en/{name}"));
    let mut h = Harness::with(o, setup);
    for text in expect {
        assert!(
            h.has_part(text),
            "{name}: {text} missing; on screen: {:?}",
            h.texts()
        );
    }
    h.shot(name);
    h
}

// ------------------------------------------------------------- member

#[test]
fn member_network_states() {
    shoot(
        "M01-red-conectado",
        member(None),
        |_| {},
        &["Conectado", "12 dispositivos", "laptop-sergio"],
    );
    shoot(
        "M02-red-conectando",
        member(None),
        |b| {
            b.with_world(|w| {
                w.connection(Connection::Connecting { peers: 12 });
                w.all_peers(&PeerPath::Connecting);
            });
        },
        &["Conectando", "Negociando rutas con 12 dispositivos"],
    );
    shoot(
        "M03-red-desconectado",
        member(None),
        |b| {
            b.with_world(|w| {
                w.connection(Connection::Disconnected);
                w.dns_paused();
            });
        },
        &["Desconectado", "Estás fuera de la red", "En pausa"],
    );
    shoot(
        "M04-red-coordinador-inaccesible",
        member(None),
        |b| b.with_world(|w| w.connection(Connection::Degraded)),
        &["Coordinador inaccesible", "Conectado con avisos"],
    );
    shoot(
        "M05-red-servicio-caido",
        member(None),
        |b| b.with_world(|w| w.connection(Connection::ServiceDown { retry_in: 5 })),
        &[
            "Servicio no disponible",
            "Reintentando en 5 s",
            "Sin servicio, sin red",
        ],
    );
    for (name, end, expect) in [
        (
            "M06-red-dado-de-baja",
            SessionEnd::Removed,
            "Este equipo ya no es parte de",
        ),
        (
            "M06b-red-no-aprobado",
            SessionEnd::NotApproved,
            "no aprobó este equipo",
        ),
        (
            "M06c-red-equipo-desconocido",
            SessionEnd::UnknownDevice,
            "no tiene registro de este equipo",
        ),
        (
            "M06d-red-clave-del-equipo",
            SessionEnd::DeviceKeyMismatch,
            "no reconoce la clave de este equipo",
        ),
        (
            "M06e-red-clave-del-servidor",
            SessionEnd::CoordinatorKeyMismatch,
            "El servidor que responde no es el de",
        ),
        (
            "M06f-red-version-incompatible",
            SessionEnd::UnsupportedVersion,
            "Esta versión de acequia no puede hablar con",
        ),
        (
            "M06g-red-sesion-terminada",
            SessionEnd::Other,
            "terminó la sesión de este equipo",
        ),
    ] {
        let h = shoot(
            name,
            member(None),
            |b| b.with_world(|w| w.connection(Connection::SessionEnded(end))),
            &["Estás fuera de la red"],
        );
        assert!(h.has_part(expect), "{name}: {:?}", h.texts());
        assert!(!h.has_part("expiró"), "{name}: {:?}", h.texts());
    }
    shoot(
        "M07-red-sin-dispositivos",
        member(None),
        |b| b.with_world(|w| w.clear_peers()),
        &["Todavía no ves otros dispositivos"],
    );
    shoot(
        "M09-red-con-exit-node",
        member(None),
        |b| b.with_world(|w| w.exit_node(1)),
        &["Todo el tráfico sale por build-01", "sa-east"],
    );
}

#[test]
fn member_search_without_results() {
    let mut h = Harness::new(member(None));
    h.click("Buscar dispositivos");
    h.type_text("impresora");
    assert!(h.has("Nada coincide con impresora"), "{:?}", h.texts());
    assert!(h.has("0 de 12"));
    h.shot("M08-red-busqueda-sin-resultados");
}

#[test]
fn member_devices() {
    shoot(
        "M10-dispositivo-directo",
        member(Some((Tab::Network, Route::Peer(DeviceId(3))))),
        |_| {},
        &[
            "pixel-sergio",
            "Conectado",
            "pixel-sergio.acme.example",
            "Podés usar",
        ],
    );
    shoot(
        "M11-dispositivo-relay",
        member(Some((Tab::Network, Route::Peer(DeviceId(2))))),
        |_| {},
        &["Va por un relay", "relay sa-east"],
    );
    shoot(
        "M12-dispositivo-bloqueado",
        member(Some((Tab::Network, Route::Peer(DeviceId(6))))),
        |_| {},
        &[
            "Bloqueado por la policy",
            "Ninguna regla te da acceso",
            "Pedir acceso",
            "Sin acceso",
        ],
    );
    shoot(
        "P28-miembro-bloqueado-por-requisitos",
        member(Some((Tab::Network, Route::PostureBlocked(DeviceId(104))))),
        |_| {},
        &[
            "No podés acceder por ahora",
            "Cómo resolverlo",
            "Comprobar ahora",
        ],
    );
}

#[test]
fn member_exit_node() {
    let mut h = shoot(
        "M13-exit-node",
        member(Some((Tab::Network, Route::ExitNode))),
        |_| {},
        &[
            "Ninguno",
            "gw-ba",
            "build-01",
            "gw-us",
            "Acceso a mi red local",
        ],
    );
    h.click("build-01");
    assert!(h.has("¿Usar build-01 como exit node?"));
    h.shot("M22-confirmar-exit-node");
}

/// What the filter blocked on this device (not in the Penpot file).
#[test]
fn member_dns_history() {
    let tab = || Some((Tab::Dns, Route::Dns));
    let all = || Some((Tab::Dns, Route::DnsHistory));
    let recent = &["ads.tracker.example", "12 veces, Publicidad y rastreo"];
    shoot("DH01-dns-historial", member(tab()), |_| {}, recent);
    let mut h = shoot(
        "DH02-dns-lo-bloqueado",
        member(all()),
        |_| {},
        &["Lo bloqueado", "cloudflare-dns.com", "10 de 10"],
    );
    h.click_header_action();
    assert!(h.has("¿Borrar lo bloqueado?"));
    h.shot("DH03-dns-borrar-historial");
    shoot(
        "DH04-dns-sin-guardar",
        member(tab()),
        |b| b.with_world(|w| w.dns_history_off()),
        &["No se guarda qué se bloqueó. Activá Guardar lo bloqueado para verlo acá."],
    );
    shoot(
        "DH05-mobile-dns-historial",
        phone(member(tab())),
        |_| {},
        recent,
    );
    shoot(
        "DH06-mobile-dns-lo-bloqueado",
        phone(member(all())),
        |_| {},
        &["Lo bloqueado", "cloudflare-dns.com"],
    );
    shoot(
        "DH07-dns-historial-oscuro",
        dark(member(tab())),
        |_| {},
        recent,
    );
    shoot(
        "DH08-mobile-dns-historial-oscuro",
        dark(phone(member(tab()))),
        |_| {},
        recent,
    );
    shoot(
        "DH09-dns-lo-bloqueado-oscuro",
        dark(member(all())),
        |_| {},
        &["Lo bloqueado"],
    );
}

#[test]
fn member_dns() {
    shoot(
        "M14-dns-activo",
        member(Some((Tab::Dns, Route::Dns))),
        |_| {},
        &["Filtro DNS", "128", "ads.tracker.example"],
    );
    shoot(
        "M15-dns-sin-bloqueos",
        member(Some((Tab::Dns, Route::Dns))),
        |b| b.with_world(|w| w.dns_empty()),
        &["Nada bloqueado todavía"],
    );
    shoot(
        "M16-dns-exigido",
        member(Some((Tab::Dns, Route::Dns))),
        |b| b.with_world(|w| w.dns_enforced(true)),
        &[
            "No se puede pausar",
            "Tu organización lo mantiene encendido",
        ],
    );
    shoot(
        "M16b-dns-siempre-activo",
        member(Some((Tab::Dns, Route::Dns))),
        |b| b.with_world(|w| w.dns_filter_locked()),
        &[
            "No se puede pausar",
            "Tu organización no permite apagar el filtro.",
        ],
    );
    let mut h = Harness::new(member(Some((Tab::Network, Route::Peer(DeviceId(3))))));
    h.runner.scroll((360., 600.), (0., -400.));
    h.settle();
    h.click("Copiar dirección");
    assert!(h.has("Dirección copiada"));
    h.shot("M23-toast-direccion-copiada");
}

#[test]
fn member_settings() {
    shoot(
        "M17-ajustes",
        member(Some((Tab::Settings, Route::Settings))),
        |_| {},
        &[
            "Sergio Ribera",
            "Mis dispositivos",
            "Iniciar con el sistema",
            "Sistema",
            "Diagnóstico",
            "Cerrar sesión",
        ],
    );
    shoot(
        "M18-cuenta-invitado",
        opts(Scenario::Guest, Some((Tab::Settings, Route::Account))),
        |_| {},
        &[
            "invitado-ámbar-42",
            "Vinculá una cuenta",
            "Continuar con Google",
        ],
    );
    shoot(
        "M19-mis-dispositivos",
        member(Some((Tab::Settings, Route::MyDevices))),
        |_| {},
        &["La clave de nas-casa vence pronto"],
    );
    shoot(
        "M21-diagnostico",
        member(Some((Tab::Settings, Route::Diagnostics))),
        |_| {},
        &["acequia-service", "Exportar registro"],
    );
    shoot(
        "M21b-compartir-diagnostico",
        member(Some((Tab::Settings, Route::ShareDiagnostics))),
        |_| {},
        &["Incluir nombres", "Qué incluye", "Compartir el informe"],
    );
}

#[test]
fn onboarding() {
    shoot(
        "O1-bienvenida",
        opts(Scenario::Onboarding, None),
        |_| {},
        &["Tu red privada, a tu manera", "Unirme a una red"],
    );
    let mut h = Harness::new(opts(Scenario::Onboarding, None));
    h.click("Unirme a una red");
    h.click("acequia.tu-dominio.com");
    h.type_text("acequia.acme.example");
    h.shot("O2-unirse-direccion");
    let mut h = Harness::new(opts(Scenario::Onboarding, None));
    h.click("Unirme a una red");
    h.click("acequia.tu-dominio.com");
    h.type_text("acequia.acme.exmaple");
    h.click("Continuar");
    assert!(
        h.has("No se pudo contactar al coordinador"),
        "{:?}",
        h.texts()
    );
    h.shot("O3-unirse-error");
    let mut h = Harness::new(opts(Scenario::Onboarding, None));
    h.click("Unirme a una red");
    h.click("acequia.tu-dominio.com");
    h.type_text("acequia.acme.example");
    h.click("Continuar");
    assert!(h.has("Entrá a acme.example"), "{:?}", h.texts());
    h.shot("O4-elegir-acceso");
    let mut h = Harness::new(opts(Scenario::Onboarding, None));
    h.click("Unirme a una red");
    h.click("acequia.tu-dominio.com");
    h.type_text("acequia.acme.example");
    h.click("Continuar");
    h.click("Usar un enlace o código de invitación");
    h.click("aq-rs3bbeap-ty2h7lui-nxdfa54v");
    h.type_text("aq-rs3bbeap-ty2h7lui-nxdfa54v");
    assert!(h.has("Enlace o código de invitación"), "{:?}", h.texts());
    h.shot("O5-codigo-invitacion");
    shoot(
        "O6-esperando-aprobacion",
        opts(Scenario::PendingApproval, None),
        |_| {},
        &[
            "Esperando aprobación",
            "laptop-sergio",
            "Cancelar solicitud",
        ],
    );
    shoot(
        "O7-servicio-no-instalado",
        opts(Scenario::ServiceMissing, None),
        |_| {},
        &["Falta el servicio de acequia", "Instalar servicio"],
    );
}

// -------------------------------------------------------------- admin

#[test]
fn admin_home_and_directory() {
    shoot(
        "A01-red-admin",
        opts(Scenario::Admin, None),
        |_| {},
        &["3 dispositivos esperan aprobación", "Admin"],
    );
    shoot(
        "A02-admin-inicio",
        admin(Route::Admin),
        |_| {},
        &[
            "Aprobaciones",
            "Invitaciones",
            "Reglas de acceso",
            "Federación",
        ],
    );
    shoot(
        "A03-aprobaciones",
        admin(Route::Approvals),
        |_| {},
        &["lucia-mbp", "ci-runner-04", "Aprobar", "Rechazar"],
    );
    shoot(
        "A04-aprobaciones-vacio",
        admin(Route::Approvals),
        |b| b.with_world(|w| w.clear_approvals()),
        &[
            "No hay dispositivos esperando",
            "Aprobar a miembros con cuenta",
        ],
    );
    shoot(
        "A05-invitaciones",
        admin(Route::Invites),
        |_| {},
        &["aq-rs3bbeap", "Vencida", "Usada", "Nueva invitación"],
    );
    let mut h = Harness::new(admin(Route::Invites));
    h.click("Nueva invitación");
    h.click("Elegir grupos");
    h.click("hogar");
    h.click("devs");
    h.shot("I03-grupos-de-la-invitacion");
    h.click("Listo, 2 elegidos");
    assert!(h.has("2 elegidos"), "{:?}", h.texts());
    h.shot("A06-nueva-invitacion");
    h.click("Para quién");
    assert!(h.has("Persona nueva con nombre"), "{:?}", h.texts());
    h.shot("I01-para-quien-persona-nueva");
    h.click("Alguien que ya está en la red");
    h.click("Buscar personas");
    h.type_text("luc");
    h.wait(200);
    h.click("Lucía Gómez");
    assert!(h.has("Listo, Lucía Gómez"), "{:?}", h.texts());
    h.shot("I02-para-quien-alguien-de-la-red");
    let mut h = Harness::new(admin(Route::Invites));
    h.click("Nueva invitación");
    h.click("Elegir grupos");
    h.click("hogar");
    h.click("devs");
    h.click("Listo, 2 elegidos");
    h.click("Crear invitación");
    assert!(h.has("Invitación lista"), "{:?}", h.texts());
    assert!(h.has("hogar, devs"), "{:?}", h.texts());
    assert!(h.has("Copiar"), "{:?}", h.texts());
    h.shot("A07-invitacion-creada");
    shoot(
        "A08-usuarios",
        admin(Route::Users),
        |_| {},
        &["Sergio Ribera", "Lucía Gómez", "Invitado", "Suspendido"],
    );
    let mut h = shoot(
        "A09-usuario",
        admin(Route::User(UserId(2))),
        |_| {},
        &["Lucía Gómez", "Es admin", "Eliminar usuario"],
    );
    h.click("Eliminar usuario");
    assert!(h.has("¿Eliminar a lucia@acme.example?"));
    h.shot("A23-eliminar-usuario");
    shoot(
        "A10-usuario-invitado",
        admin(Route::User(UserId(3))),
        |_| {},
        &["Todavía no vinculó una cuenta", "Nombre visible"],
    );
    shoot(
        "A11-grupos",
        admin(Route::Groups),
        |_| {},
        &["devs", "build-servers", "oficina"],
    );
    shoot(
        "A12-grupo",
        admin(Route::Group(GroupId(10))),
        |_| {},
        &["Reglas que lo usan", "Filtro DNS", "Eliminar grupo"],
    );
    let mut h = Harness::new(admin(Route::Groups));
    h.click_header_action();
    assert!(h.has("Crear grupo"), "{:?}", h.texts());
    h.shot("A11-nuevo-grupo");
    shoot(
        "A09-dispositivo-de-una-persona",
        admin(Route::PersonDevice {
            user: UserId(2),
            device: acequia::backend::DeviceId(402),
        }),
        |_| {},
        &["lucia-mbp", "Nombre del dispositivo", "Revocar dispositivo"],
    );
    shoot(
        "A02-ajustes-de-la-organizacion",
        admin(Route::OrgSettings),
        |_| {},
        &[
            "Postura vencida",
            "Admin de personas crea tokens",
            "Guardar",
        ],
    );
    let mut h = Harness::new(admin(Route::Invites));
    h.click_part("vence en");
    h.click("Revocar invitación");
    h.click_last("Revocar");
    assert!(h.has("Revocada"), "{:?}", h.texts());
    h.shot("A05-invitaciones-revocada");
    shoot(
        "A17-filtro-dns-admin",
        admin(Route::DnsAdmin),
        |_| {},
        &[
            "Redes en horario",
            "Activa ahora, hasta las 18:00",
            "Listas de bloqueo",
            "¿Por qué se bloquea?",
        ],
    );
    shoot(
        "A18-infraestructura",
        admin(Route::Infrastructure),
        |_| {},
        &["Coordinadores", "gw-us no responde"],
    );
    shoot(
        "A19-identidad",
        admin(Route::Identity),
        |_| {},
        &["Google", "GitHub", "Permitir invitaciones sin cuenta"],
    );
    shoot(
        "A20-proveedor-oidc",
        admin(Route::NewProvider),
        |_| {},
        &["Issuer", "Client secret", "Guardar"],
    );
    shoot(
        "A21-federacion",
        admin(Route::Federations),
        |_| {},
        &["cliente.example", "proveedor.example"],
    );
    shoot(
        "A22-nueva-federacion",
        admin(Route::NewFederation),
        |_| {},
        &["8D2F 11A0 C3E9 7B42", "La huella coincide"],
    );
    shoot(
        "A24-dispositivo-bloqueado-admin",
        opts(
            Scenario::Admin,
            Some((Tab::Network, Route::Peer(DeviceId(6)))),
        ),
        |_| {},
        &["Como admin podés abrir el acceso", "Crear regla"],
    );
}

// -------------------------------------------------------- access rules

#[test]
fn rules_list_and_editor() {
    shoot(
        "P01-reglas-lista",
        admin(Route::Rules),
        |_| {},
        &[
            "Bloqueos, siempre ganan",
            "Permisos, el orden no importa",
            "Solicitudes (2)",
            "Pendiente: activar",
        ],
    );
    shoot(
        "P02-reglas-vacio",
        admin(Route::Rules),
        |b| b.with_world(|w| w.clear_rules()),
        &[
            "Todavía no hay reglas",
            "Cada persona a sus propios dispositivos",
        ],
    );
    let mut h = Harness::new(admin(Route::Rules));
    h.click("Lunes a viernes, 8:00 a 20:00");
    assert!(h.has("Editar regla"), "{:?}", h.texts());
    h.shot("P03-regla-editor");
    h.click("Agregar");
    assert!(h.has("Quién"));
    h.click("Buscar grupos, personas o dispositivos");
    h.type_text("dev");
    h.shot("P04-selector-quien");
    shoot(
        "P29-reglas-solo-lectura",
        opts(Scenario::Auditor, Some((Tab::Admin, Route::Rules))),
        |_| {},
        &["Solo lectura", "Activa"],
    );
    shoot(
        "P30-regla-avanzada",
        admin(Route::AdvancedRule(RuleId(7))),
        |_| {},
        &["Escrita como texto", "Avanzada, desde v9", "Borrar regla"],
    );
}

#[test]
fn rules_pickers() {
    let start = |r| admin(r);
    shoot(
        "P05-selector-puede-acceder-a",
        start(Route::PickReaches),
        |_| {},
        &[
            "Sus propios dispositivos",
            "exit-fra",
            "Otras organizaciones",
        ],
    );
    let mut h = Harness::new(start(Route::PickPorts));
    h.click("Elegir puertos");
    h.click("SSH 22");
    h.click("HTTPS 443");
    assert!(h.has_part("TCP 22 (SSH) y 443 (HTTPS)"), "{:?}", h.texts());
    h.shot("P06-selector-puertos");
    let mut h = Harness::new(start(Route::PickSchedule));
    h.click("Solo en horario");
    assert!(h.has("Activa ahora, hasta las 20:00"), "{:?}", h.texts());
    h.shot("P07-selector-horario");
    let mut h = Harness::new(start(Route::PickPosture));
    h.click_result_toggle("Sistema al día");
    h.click_result_toggle("Disco cifrado");
    h.shot("P08-selector-requisitos");
}

#[test]
fn rules_errors_and_review() {
    let mut h = Harness::new(admin(Route::Rules));
    h.click_header_action();
    h.click("Revisar cambios");
    assert!(
        h.has("Elegí al menos un grupo, persona o dispositivo."),
        "{:?}",
        h.texts()
    );
    h.shot("P09-regla-errores");
    let mut h = Harness::new(opts(Scenario::SoleAdmin, Some((Tab::Admin, Route::Rules))));
    h.click("Lunes a viernes, 8:00 a 20:00");
    h.click("TCP 22 (SSH) y 443 (HTTPS)");
    h.click("8000-8100");
    h.click("Agregar");
    h.click("Listo");
    h.click("Revisar cambios");
    assert!(
        h.has("Qué cambia".to_uppercase().as_str()) || h.has("QUÉ CAMBIA"),
        "{:?}",
        h.texts()
    );
    h.shot("P10-revisar-cambios");
    let mut h = Harness::new(admin(Route::Rules));
    h.click_header_action();
    h.click("Bloquear");
    h.click("Agregar");
    h.click("contratistas");
    h.click("Listo, 1 elegido");
    h.click_last("Agregar");
    h.click("Buscar grupos, personas o dispositivos");
    h.type_text("prod");
    h.click("prod-db");
    h.click("Listo, 1 elegido");
    h.click("Revisar cambios");
    assert!(h.has_part("pierden acceso"), "{:?}", h.texts());
    h.shot("P11-revisar-pierden-acceso");
    h.click("Enviar para aprobación");
    assert!(h.has("Puede aprobar: Marta Gómez"), "{:?}", h.texts());
    h.shot("P12-enviar-para-aprobacion");
}

#[test]
fn rules_requests() {
    shoot(
        "P13-solicitudes",
        admin(Route::Requests),
        |_| {},
        &["Para aprobar (2)", "Desactualizada", "12 ganan acceso"],
    );
    shoot(
        "P14-solicitud-revisar",
        admin(Route::Request(RequestId(1))),
        |_| {},
        &[
            "Nota de Sergio",
            "Aprobar y aplicar",
            "Calculado sobre la versión actual, v15.",
        ],
    );
    // The author updated it while it was reviewed: nothing was decided.
    let mut h = Harness::with(admin(Route::Request(RequestId(1))), |_| {});
    h.backend.with_world(|w| {
        w.update_request(RequestId(1), "Para el viaje a Berlín, ahora hasta el 22.");
    });
    h.click("Aprobar y aplicar");
    assert!(
        h.has("La solicitud cambió mientras la revisabas"),
        "{:?}",
        h.texts()
    );
    h.shot("P14-solicitud-cambio-durante-revision");
    shoot(
        "P15-solicitud-desactualizada",
        admin(Route::Request(RequestId(2))),
        |_| {},
        &[
            "La regla cambió desde que se pidió",
            "Pedir que la actualice",
        ],
    );
    shoot(
        "P16-mis-solicitudes-rechazada",
        admin(Route::Request(RequestId(3))),
        |_| {},
        &["Rechazada", "Motivo", "Editar y reenviar"],
    );
}

#[test]
fn rules_check_access() {
    shoot(
        "P17-probar-acceso-permitido",
        admin(Route::CheckAccess {
            from: Some(DeviceId(102)),
            to: Some(DeviceId(2)),
        }),
        |_| {},
        &["Permitido", "Por qué".to_uppercase().as_str()],
    );
    shoot(
        "P18-probar-acceso-bloqueado",
        admin(Route::CheckAccess {
            from: Some(DeviceId(102)),
            to: Some(DeviceId(13)),
        }),
        |_| {},
        &["Bloqueado por una regla"],
    );
    let mut h = Harness::new(admin(Route::CheckAccess {
        from: Some(DeviceId(103)),
        to: Some(DeviceId(2)),
    }));
    h.click("Ahora");
    assert!(h.has("No permitido ahora"), "{:?}", h.texts());
    h.shot("P19-probar-acceso-horario-y-requisitos");
}

#[test]
fn rules_governance() {
    shoot(
        "P20-historial",
        admin(Route::History),
        |_| {},
        &["v16", "Actual", "Aprobó Sergio"],
    );
    shoot(
        "P21-historial-version",
        admin(Route::Version(14)),
        |_| {},
        &["Pidió", "Nueva en esta versión", "Volver a v14"],
    );
    shoot(
        "P22-roles",
        admin(Route::Roles),
        |_| {},
        &["Propietario", "Admin de red", "Cambios con aprobación"],
    );
    shoot(
        "P23-rol-admin-de-red",
        admin(Route::Role(Role::NetworkAdmin)),
        |_| {},
        &["Marta Gómez", "Aprobación activa", "Agregar persona"],
    );
    shoot(
        "P24-exit-nodes",
        admin(Route::ExitNodes),
        |_| {},
        &[
            "exit-mia",
            "Aprobar",
            "En línea",
            "Sin conexión",
            "Rechazados (1)",
            "Rechazado en Casa de Lucía",
        ],
    );
    shoot(
        "P25-compartidos",
        admin(Route::Shares),
        |_| {},
        &[
            "Ofrecemos",
            "cliente.example",
            "Pendiente: nuevo compartido",
        ],
    );
    shoot(
        "P27-dispositivo-requisitos",
        admin(Route::DevicePosture(DeviceId(999))),
        |_| {},
        &["No cumple 1 requisito", "BitLocker apagado"],
    );
}

// ------------------------------------------------------------- mobile

#[test]
fn mobile() {
    shoot(
        "Mo01-red-conectado",
        phone(member(None)),
        |_| {},
        &["Conectado"],
    );
    shoot(
        "Mo02-red-admin-con-aprobaciones",
        phone(opts(Scenario::Admin, None)),
        |_| {},
        &["3 dispositivos esperan aprobación"],
    );
    let mut h = Harness::new(phone(opts(Scenario::Onboarding, None)));
    h.click("Unirme a una red");
    h.click("acequia.tu-dominio.com");
    h.type_text("acequia.acme.example");
    h.click("Continuar");
    h.click("Usar un enlace o código de invitación");
    h.click("aq-rs3bbeap-ty2h7lui-nxdfa54v");
    h.type_text("aq-7f3k92ld");
    h.click("Continuar");
    assert!(h.has("Permití la conexión VPN"), "{:?}", h.texts());
    h.shot("Mo03-permiso-vpn");
    shoot(
        "Mo04-dispositivo",
        phone(member(Some((Tab::Network, Route::Peer(DeviceId(3)))))),
        |_| {},
        &["pixel-sergio"],
    );
    let mut h = Harness::new(phone(admin(Route::Invites)));
    h.click("Nueva invitación");
    h.click("Elegir grupos");
    h.click("hogar");
    h.click("devs");
    h.click("Listo, 2 elegidos");
    h.click("Crear invitación");
    h.click("Copiar");
    assert!(h.has("Copiado"), "{:?}", h.texts());
    assert!(h.has("Compartir"), "{:?}", h.texts());
    h.shot("Mo05-invitacion-creada");
    shoot(
        "Mo06-bienvenida",
        phone(opts(Scenario::Onboarding, None)),
        |_| {},
        &["Tu red privada, a tu manera"],
    );
    shoot(
        "MP01-reglas-lista-movil",
        phone(admin(Route::Rules)),
        |_| {},
        &["Reglas de acceso"],
    );
    shoot(
        "MP05-selector-puede-acceder-a-movil",
        phone(admin(Route::PickReaches)),
        |_| {},
        &["Sus propios dispositivos"],
    );
    let mut h = Harness::new(phone(admin(Route::Rules)));
    h.runner.scroll((390., 600.), (0., -500.));
    h.settle();
    h.click_toggle_of("5 dispositivos");
    assert!(h.has("Enviar para aprobación"), "{:?}", h.texts());
    h.shot("MP12-enviar-para-aprobacion-movil");
    shoot(
        "MP14-solicitud-revisar-movil",
        phone(admin(Route::Request(RequestId(1)))),
        |_| {},
        &["Aprobar y aplicar"],
    );
    shoot(
        "MP28-miembro-bloqueado-por-requisitos-movil",
        phone(member(Some((
            Tab::Network,
            Route::PostureBlocked(DeviceId(104)),
        )))),
        |_| {},
        &["No podés acceder por ahora"],
    );
}

// --------------------------------------------------------------- dark

#[test]
fn dark_theme() {
    shoot(
        "D01-red-conectado",
        dark(member(None)),
        |_| {},
        &["Conectado"],
    );
    shoot(
        "D02-red-coordinador-inaccesible",
        dark(member(None)),
        |b| b.with_world(|w| w.connection(Connection::Degraded)),
        &["Coordinador inaccesible"],
    );
    shoot(
        "D03-red-desconectado",
        dark(member(None)),
        |b| b.with_world(|w| w.connection(Connection::Disconnected)),
        &["Desconectado"],
    );
    shoot(
        "D04-dispositivo-bloqueado",
        dark(member(Some((Tab::Network, Route::Peer(DeviceId(6)))))),
        |_| {},
        &["Bloqueado por la policy"],
    );
    shoot(
        "D05-dns-activo",
        dark(member(Some((Tab::Dns, Route::Dns)))),
        |_| {},
        &["Filtro DNS"],
    );
    shoot(
        "D06-ajustes",
        dark(member(Some((Tab::Settings, Route::Settings)))),
        |_| {},
        &["Oscuro"],
    );
    shoot(
        "D07-admin-inicio",
        dark(admin(Route::Admin)),
        |_| {},
        &["Aprobaciones"],
    );
    shoot(
        "D08-reglas",
        dark(admin(Route::Rules)),
        |_| {},
        &["Reglas de acceso"],
    );
    shoot(
        "D09-bienvenida",
        dark(opts(Scenario::Onboarding, None)),
        |_| {},
        &["Tu red privada, a tu manera"],
    );
    shoot(
        "D10-mobile-red-conectado",
        dark(phone(member(None))),
        |_| {},
        &["Conectado"],
    );
    shoot(
        "D11-unirse-confirmar-red",
        dark(link(opts(Scenario::Onboarding, None), &demo_invite_link(1))),
        |_| {},
        &["Unirse a una red", "Unirme a Acme"],
    );
}

// ------------------------------------------------------- invite links

fn link(mut o: Opts, link: &str) -> Opts {
    o.links.push(link.to_owned());
    o
}

fn joining() -> Opts {
    link(opts(Scenario::Onboarding, None), &demo_invite_link(1))
}

/// Opens the demo link, confirms and names the device; returns on what
/// the join answered.
fn join_with(o: Opts, setup: impl FnOnce(&MockBackend)) -> Harness {
    let mut h = Harness::with(o, setup);
    h.click("Unirme a Acme");
    h.click("Unirme");
    h
}

#[test]
fn join_flow() {
    let h = shoot(
        "J01-unirse-confirmar-red",
        joining(),
        |_| {},
        &[
            "Acme",
            "acme.example",
            "coord-1.acme.example",
            "Huella del coordinador",
            "QUÉ SIGNIFICA UNIRTE",
            "Unite solo si esperabas esta invitación",
            "No unirme",
        ],
    );
    drop(h);
    let mut h = Harness::new(joining());
    h.click("Unirme a Acme");
    assert!(h.has("Cómo se llama este equipo"), "{:?}", h.texts());
    h.shot("J02-unirse-nombre-del-equipo");
    let mut h = Harness::new(joining());
    h.click("Unirme a Acme");
    h.backend.set_latency(std::time::Duration::from_secs(30));
    h.click("Unirme");
    assert!(h.has("Uniéndote a Acme"), "{:?}", h.texts());
    h.shot("J03-unirse-conectando");
    let mut h = join_with(joining(), |_| {});
    assert!(h.has("Ya estás en Acme"), "{:?}", h.texts());
    assert!(h.has("Ver la red"), "{:?}", h.texts());
    h.shot("J04-unirse-listo");
    let mut h = Harness::new(opts(Scenario::Onboarding, None));
    h.click("Tengo un enlace o código de invitación");
    h.click("https://join.acequia.dev/invite#v=1&n=");
    h.type_text("https://join.acequia.dev/invite#v=1&n=Acme&d=acme.example");
    h.shot("J05-pegar-enlace-o-codigo");
    let mut h = Harness::new(opts(Scenario::Onboarding, None));
    h.click("Tengo un enlace o código de invitación");
    h.click("https://join.acequia.dev/invite#v=1&n=");
    h.type_text("aq-rs3bbeap-ty2h7lui-nxdfa54v");
    h.click("Continuar");
    assert!(
        h.has("Le faltan partes al código: copialo completo, son 8 grupos"),
        "{:?}",
        h.texts()
    );
    h.shot("J06-pegar-codigo-incompleto");
}

#[test]
fn join_errors() {
    let cases = [
        (
            "E01-invitacion-vencida",
            JoinProblem::Expired,
            "Esta invitación venció",
        ),
        (
            "E02-invitacion-sin-usos",
            JoinProblem::UsedUp,
            "Esta invitación ya se usó",
        ),
        (
            "E03-invitacion-revocada",
            JoinProblem::Revoked,
            "La invitación fue revocada",
        ),
        (
            "E04-coordinador-no-coincide",
            JoinProblem::KeyMismatch {
                key: PinnedKey::Organization,
                expected: "3f9a 0c12 77de 41b0".into(),
                received: Some("9b2c 4d1e 0a77 c3f8".into()),
            },
            "El coordinador no es el del enlace",
        ),
    ];
    for (name, problem, title) in cases {
        let mut h = join_with(joining(), move |b| b.with_world(|w| w.join_fails(problem)));
        assert!(h.has(title), "{name}: {:?}", h.texts());
        h.shot(name);
    }
    shoot(
        "E05-ya-estas-en-otra-red",
        link(
            member(None),
            &network_invite_link(4, "Cliente", "cliente.example"),
        ),
        |b| b.with_world(|w| w.networks(&[DemoNetwork::Trabajo], Some(DemoNetwork::Trabajo))),
        &[
            "Este equipo ya está en Trabajo",
            "Agregar y cambiar",
            "Agregar sin cambiar",
        ],
    );
    shoot(
        "E06-ya-sos-parte-de-esta-red",
        link(member(None), &demo_invite_link(1)),
        |_| {},
        &["Ya estás en Acme", "Abrir Acme"],
    );
    let damaged = demo_invite_link(1).replace("&i=", "&i=x");
    shoot(
        "E07-enlace-no-valido",
        link(opts(Scenario::Onboarding, None), &damaged),
        |_| {},
        &["El enlace está incompleto", "Pegar de nuevo"],
    );
    let newer = demo_invite_link(1).replace("#v=1", "#v=9");
    shoot(
        "E08-version-de-enlace-nueva",
        link(opts(Scenario::Onboarding, None), &newer),
        |_| {},
        &[
            "Actualizá acequia para usar este enlace",
            "Buscar actualización",
        ],
    );
}

#[test]
fn join_on_phones() {
    shoot(
        "MJ01-unirse-confirmar-red-movil",
        phone(joining()),
        |_| {},
        &["Unirme a Acme", "No unirme"],
    );
    let mut h = Harness::new(phone(joining()));
    h.click("Unirme a Acme");
    h.click("Continuar");
    assert!(h.has("Falta un permiso del sistema"), "{:?}", h.texts());
    h.shot("MJ03-permiso-de-vpn-explicacion-movil");
    h.click("Aceptar y continuar");
    assert!(h.has("Ya estás en Acme"), "{:?}", h.texts());
    h.shot("MJ04-unirse-listo-movil");
    let mut h = Harness::new(phone(opts(Scenario::Onboarding, None)));
    h.click("Tengo un enlace o código de invitación");
    assert!(h.has("Escanear QR"), "{:?}", h.texts());
    h.shot("MJ05-pegar-o-escanear-movil");
}

/// Who is in a group, from the group and from the person, and the account
/// of a member nobody's provider stands behind.
#[test]
fn membership_and_linking() {
    use acequia::backend::{GroupId, UserId};
    for (suffix, on_phone) in [("", false), ("-movil", true)] {
        let form = |o| if on_phone { phone(o) } else { o };
        shoot(
            &format!("A12-personas-del-grupo{suffix}"),
            form(admin(Route::GroupPeople(GroupId(10)))),
            |_| {},
            &["Personas de devs", "Listo"],
        );
        shoot(
            &format!("A09-grupos-de-la-persona{suffix}"),
            form(admin(Route::PersonGroups(UserId(4)))),
            |_| {},
            &["Grupos de Martín Paz", "Listo"],
        );
        shoot(
            &format!("M18-cuenta-sin-vincular{suffix}"),
            form(opts(Scenario::Admin, Some((Tab::Settings, Route::Account)))),
            |b| b.with_world(|w| w.unlink_account(&["Google"])),
            &["Vinculá una cuenta", "Continuar con Google"],
        );
        shoot(
            &format!("A02-primeros-pasos{suffix}"),
            form(admin(Route::Admin)),
            |b| b.with_world(|w| w.just_set_up()),
            &["Primeros pasos", "Vinculá tu cuenta"],
        );
    }
}
