//! The main flows, driven like a person would: clicks, typing and keys on
//! the real interface over the mock backend.

mod common;

use std::time::Duration;

use acequia::backend::mock::{
    DemoNetwork, Fault, MockConfig, Scenario, demo_invite_link, network_invite_link,
};
use acequia::backend::{Connection, JoinProblem, Notice, NoticeChannel, PinnedKey};
use acequia::ui::nav::{Route, Tab};
use common::{Harness, Opts};

#[path = "flows/background.rs"]
mod background;
#[path = "flows/networks.rs"]
mod networks;
#[path = "flows/phone.rs"]
mod phone;

#[path = "flows/lab.rs"]
mod lab;

#[path = "flows/a11y.rs"]
mod a11y;
#[path = "flows/admin.rs"]
mod admin;
#[path = "flows/analytics.rs"]
mod analytics;
#[path = "flows/asks.rs"]
mod asks;
#[path = "flows/checks.rs"]
mod checks;
#[path = "flows/dns_lists.rs"]
mod dns_lists;
#[path = "flows/dns_rules.rs"]
mod dns_rules;
#[path = "flows/integrations.rs"]
mod integrations;
#[path = "flows/live.rs"]
mod live;
#[path = "flows/reauth.rs"]
mod reauth;
#[path = "flows/scim.rs"]
mod scim;
#[path = "flows/stable.rs"]
mod stable;
#[path = "flows/states.rs"]
mod states;
#[path = "flows/unattended.rs"]
mod unattended;
#[path = "flows/updates.rs"]
mod updates;
use freya::prelude::{Key, NamedKey};

/// Waits real time, without any input, until `text` is on screen.
fn shows_in_time(h: &mut Harness, text: &str, within: Duration) {
    let start = std::time::Instant::now();
    while start.elapsed() < within {
        if h.has(text) {
            return;
        }
        h.wait(20);
    }
    panic!(
        "{text} did not show within {within:?} without input; texts: {:?}",
        h.texts()
    );
}

/// Waits real time, without any input, until some text contains `part`.
fn shows_part_in_time(h: &mut Harness, part: &str, within: Duration) {
    let start = std::time::Instant::now();
    while start.elapsed() < within {
        if h.has_part(part) {
            return;
        }
        h.wait(20);
    }
    panic!(
        "no text contains {part:?} within {within:?} without input; texts: {:?}",
        h.texts()
    );
}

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
    h.click_toggle_of("laptop-sergio");
    assert!(h.has("Desconectado"), "{:?}", h.texts());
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

/// A window with the snackbar of a copied address, in its place, and where
/// its text is.
fn with_snackbar() -> (Harness, (f64, f64)) {
    let mut h = Harness::new(opts(
        Scenario::Member,
        Some((Tab::Network, Route::Peer(acequia::backend::DeviceId(3)))),
    ));
    h.click("Copiar dirección");
    h.wait(260);
    let at = h.position("Dirección copiada");
    (h, at)
}

#[test]
fn snackbar_goes_with_a_tap() {
    let (mut h, (x, y)) = with_snackbar();
    h.click_at(x, y);
    h.wait(500);
    assert!(!h.has("Dirección copiada"), "{:?}", h.texts());
}

#[test]
fn snackbar_goes_where_it_is_dragged() {
    for by in [(180., 0.), (-180., 0.), (0., 50.)] {
        let (mut h, at) = with_snackbar();
        h.drag_mouse(at, by, 10, 16);
        h.wait(500);
        assert!(!h.has("Dirección copiada"), "dragged by {by:?}");
    }
}

#[test]
fn snackbar_returns_from_a_short_drag() {
    for by in [(40., 0.), (0., -60.)] {
        let (mut h, at) = with_snackbar();
        h.drag_mouse(at, by, 10, 40);
        h.wait(500);
        let back = h.position("Dirección copiada");
        assert!(
            (back.0 - at.0).abs() < 1. && (back.1 - at.1).abs() < 1.,
            "dragged by {by:?}, it rests at {back:?} and not at {at:?}"
        );
    }
}

#[test]
fn snackbar_waits_under_the_pointer() {
    let (mut h, _) = with_snackbar();
    h.hover("Dirección copiada");
    h.wait(4_600);
    assert!(h.has("Dirección copiada"), "it left while being read");
    h.hover("Direcciones");
    h.wait(4_600);
    assert!(!h.has("Dirección copiada"), "it stays with nobody on it");
}

/// A full IPv6 address on a phone stays clear of the connection's switch.
#[test]
fn a_long_address_leaves_the_switch_alone() {
    let address = "fd57:90b4:bf77:229:cc0c:9d9e:a472:1b04";
    let mut h = Harness::with(
        Opts {
            form: acequia::ui::theme::FormFactor::Phone,
            ..opts(Scenario::Member, None)
        },
        |b| b.with_world(|w| w.address(address)),
    );
    assert!(h.has(address), "{:?}", h.texts());
    h.click_toggle_of("laptop-sergio");
    h.wait(300);
    assert!(h.platform.copied.borrow().is_empty(), "it copied instead");
    assert!(h.has("Desconectado"), "{:?}", h.texts());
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
    h.click("Enviar pedido");
    assert!(
        h.has("Pedido enviado a quien administra la red"),
        "{:?}",
        h.texts()
    );
    h.click_toggle_of("Filtro DNS");
    assert!(
        h.has("En pausa: tus consultas no se filtran"),
        "{:?}",
        h.texts()
    );
    // The first one has an action and stays longer.
    h.wait(8_400);
    assert!(
        h.has("Filtro DNS en pausa"),
        "the queued snackbar follows the first one: {:?}",
        h.texts()
    );
}

#[test]
fn dns_history_see_all_search_clear_and_turn_off() {
    let mut h = Harness::new(opts(Scenario::Member, None));
    h.click("DNS");
    // The latest five names, how often and what blocked them.
    assert!(h.has("ads.tracker.example"), "{:?}", h.texts());
    assert!(h.has("12 veces, Publicidad y rastreo"), "{:?}", h.texts());
    assert!(h.has("3 veces, regla local"), "{:?}", h.texts());
    assert!(h.has("hace 1 min"), "{:?}", h.texts());
    assert!(!h.has("cloudflare-dns.com"), "only the latest five");
    h.reveal("Ver todo");
    h.click("Ver todo");
    assert!(h.has("Lo bloqueado"), "{:?}", h.texts());
    assert!(h.has("cloudflare-dns.com"), "{:?}", h.texts());
    assert!(h.has("10 de 10"), "{:?}", h.texts());
    h.click("Buscar dominio");
    h.type_text("phish");
    assert!(h.has("phish-login.example"), "{:?}", h.texts());
    assert!(!h.has("ads.tracker.example"));
    // Clearing asks first.
    h.click_header_action();
    assert!(h.has("¿Borrar lo bloqueado?"), "{:?}", h.texts());
    h.click_last("Borrar");
    assert!(h.has("Nada bloqueado todavía"), "{:?}", h.texts());
    assert!(h.has("Historial borrado"), "{:?}", h.texts());
    // Back on the tab: nothing listed, and recording can be turned off.
    h.click("DNS");
    assert!(h.has("Nada bloqueado todavía"), "{:?}", h.texts());
    assert!(h.has("Se guarda solo en este equipo: no se manda a tu organización ni a nadie."));
    h.reveal("Guardar lo bloqueado");
    h.click_toggle_of("Guardar lo bloqueado");
    assert!(h.has_part("No se guarda qué se bloqueó"), "{:?}", h.texts());
    h.click_toggle_of("Guardar lo bloqueado");
    assert!(h.has("Nada bloqueado todavía"), "{:?}", h.texts());
}

#[test]
fn dns_history_of_another_account_is_not_shown() {
    let mut h = Harness::with(opts(Scenario::Member, None), |b| {
        b.with_world(|w| {
            w.dns_history_hidden();
        });
    });
    h.click("DNS");
    assert!(h.has("Qué se bloqueó lo ve solo quien administra este equipo."));
    assert!(!h.has("Guardar lo bloqueado"));
    assert!(!h.has("ads.tracker.example"));
}

#[test]
fn settings_theme_autostart_and_logout() {
    let mut h = Harness::new(opts(Scenario::Member, None));
    h.click("Ajustes");
    h.click("Oscuro");
    assert!(h.has("Oscuro"));
    h.click_toggle_of("Iniciar con el sistema");
    assert_eq!(h.platform.autostart.get(), Some(false));
    // "Idioma" sits between Tema and the last rows (Privacidad, Cerrar
    // sesión), which sit below the fold.
    h.scroll(180., 300., -400.);
    h.click("Privacidad");
    assert_eq!(
        h.platform.opened.borrow().last().map(String::as_str),
        Some("https://github.com/SergioRibera/acequia/blob/main/PRIVACY.md")
    );
    h.click("Cerrar sesión");
    assert!(h.has("¿Cerrar sesión en este dispositivo?"));
    h.click_last("Cerrar sesión");
    // The active network is gone; the others stay and the switcher opens.
    assert!(h.has("Sin red activa"), "{:?}", h.texts());
    assert!(h.has("Cliente") && h.has("Hogar"), "{:?}", h.texts());
    let mut removed = Vec::new();
    h.backend.with_world(|w| removed = w.removed());
    assert_eq!(removed.len(), 1);
}

#[test]
fn the_language_follows_the_system_and_settings_override_it() {
    let mut english = opts(Scenario::Member, None);
    english.languages = vec!["fr-FR".to_owned(), "en-GB".to_owned()];
    let mut h = Harness::new(english);
    h.click("Settings");
    assert!(h.has("Language") && h.has("Theme"), "{:?}", h.texts());
    h.scroll(180., 300., -200.);
    h.click("Español");
    assert!(h.has("Idioma") && h.has("Tema"), "{:?}", h.texts());
    assert!(h.has("Red") && h.has("Ajustes"), "{:?}", h.texts());
    h.scroll(180., 300., -200.);
    h.click("English");
    assert!(h.has("Language") && h.has("Network"), "{:?}", h.texts());

    // A language the app lacks falls back to English.
    let mut german = opts(Scenario::Member, None);
    german.languages = vec!["de-DE".to_owned()];
    let h = Harness::new(german);
    assert!(h.has("Settings"), "{:?}", h.texts());
}

#[test]
fn onboarding_with_an_invite_code() {
    let mut h = Harness::new(opts(Scenario::Onboarding, None));
    h.click("Unirme a una red");
    h.click("acequia.tu-dominio.com");
    h.type_text("acequia.acme.example");
    h.click("Continuar");
    h.click("Usar un enlace o código de invitación");
    h.click("aq-rs3bbeap-ty2h7lui-nxdfa54v");
    h.type_text("aq-123");
    h.click("Continuar");
    assert!(h.has("El código no es válido o venció."), "{:?}", h.texts());
    h.click("aq-123");
    h.type_text("4-92ld-7f3k");
    h.click("Continuar");
    assert!(h.has("Conectado"), "{:?}", h.texts());
}

fn with_link(scenario: Scenario, link: &str) -> Opts {
    let mut o = opts(scenario, None);
    o.links.push(link.to_owned());
    o
}

/// A deep link opens J01; nothing is sent until "Unirme"; J02 names the
/// device; J04 shows the address, groups and reach; "Ver la red" lands on
/// the network tab.
#[test]
fn join_from_a_deep_link() {
    let mut h = Harness::new(with_link(Scenario::Onboarding, &demo_invite_link(1)));
    assert!(h.has("Unirse a una red"), "{:?}", h.texts());
    assert!(h.has("acme.example"));
    assert!(h.has("coord-1.acme.example"));
    assert!(
        !h.texts().iter().any(|t| t.contains("i=")),
        "the secret must not show"
    );
    h.click("Unirme a Acme");
    h.click("laptop-sergio");
    h.type_text("-2");
    h.click("Unirme");
    assert!(h.has("Ya estás en Acme"), "{:?}", h.texts());
    assert!(
        h.has_part("laptop-sergio-2 se conectó a acme.example"),
        "{:?}",
        h.texts()
    );
    assert!(
        h.has_part(
            "Esta red recoge estadísticas de este dispositivo: filtro DNS (recuentos), conectividad"
        ),
        "{:?}",
        h.texts()
    );
    h.click("Ver la red");
    assert!(h.has("Conectado"), "{:?}", h.texts());
    assert!(h.has("laptop-sergio-2"), "{:?}", h.texts());
}

/// J02 starts from the name the OS shows for this device, made a device
/// name, when the device has none yet.
#[test]
fn the_device_name_starts_from_the_system() {
    let mut h = Harness::with(
        with_link(Scenario::Onboarding, &demo_invite_link(1)),
        |backend| backend.with_world(|world| world.device("")),
    );
    h.platform
        .device_name
        .replace(Some("anas-macbook-pro".to_owned()));
    h.click("Unirme a Acme");
    assert!(h.has("anas-macbook-pro"), "{:?}", h.texts());
    h.click("Unirme");
    assert!(
        h.has_part("anas-macbook-pro se conectó a acme.example"),
        "{:?}",
        h.texts()
    );
}

/// "No unirme" discards the link without joining.
#[test]
fn a_link_can_be_declined() {
    let mut h = Harness::new(with_link(Scenario::Onboarding, &demo_invite_link(1)));
    h.click("No unirme");
    assert!(h.has("Tu red privada, a tu manera"), "{:?}", h.texts());
    assert!(!h.has("Ya estás en Acme"));
}

/// A link arriving while the app is open (a second launch, a tap) opens
/// the flow over the tabs.
#[test]
fn a_link_arrives_while_the_app_runs() {
    let mut h = Harness::new(opts(Scenario::Member, None));
    assert!(h.has("Conectado"));
    h.open_link(&demo_invite_link(1));
    assert!(h.has("Ya estás en Acme"), "{:?}", h.texts());
    h.click("Abrir Acme");
    assert!(h.has("12 dispositivos"), "{:?}", h.texts());
}

/// Every refusal of the coordinator lands on its board, and the boards
/// lead back to pasting another invitation.
#[test]
fn join_errors_map_to_their_boards() {
    let cases = [
        (JoinProblem::Expired, "Esta invitación venció"),
        (JoinProblem::UsedUp, "Esta invitación ya se usó"),
        (JoinProblem::Revoked, "La invitación fue revocada"),
        (
            JoinProblem::KeyMismatch {
                key: PinnedKey::Coordinator,
                expected: "3f9a 0c12 77de 41b0".into(),
                received: None,
            },
            "El coordinador no es el del enlace",
        ),
    ];
    for (problem, title) in cases {
        let mut h = Harness::with(with_link(Scenario::Onboarding, &demo_invite_link(1)), |b| {
            b.with_world(|w| w.join_fails(problem));
        });
        h.click("Unirme a Acme");
        h.click("Unirme");
        assert!(h.has(title), "{title}: {:?}", h.texts());
        if title.starts_with("El coordinador") {
            assert!(h.has("3f9a 0c12 77de 41b0"));
            h.click("Copiar detalles");
            assert!(h.platform.copied.borrow()[0].contains("3f9a 0c12 77de 41b0"));
        } else {
            h.click("Pegar otra invitación");
            assert!(h.has("Pegá el enlace o el código"), "{:?}", h.texts());
        }
    }
    let mut h = Harness::new(with_link(
        Scenario::Onboarding,
        &demo_invite_link(1).replace("&i=", "&i=x"),
    ));
    assert!(h.has("El enlace está incompleto"), "{:?}", h.texts());
    h.click("Pegar de nuevo");
    assert!(h.has("Pegá el enlace o el código"));
    let mut h = Harness::new(with_link(
        Scenario::Onboarding,
        &demo_invite_link(1).replace("#v=1", "#v=9"),
    ));
    assert!(
        h.has("Actualizá acequia para usar este enlace"),
        "{:?}",
        h.texts()
    );
    h.click("Buscar actualización");
    assert_eq!(h.platform.opened.borrow().len(), 1);
    let cliente = network_invite_link(4, "Cliente", "cliente.example");
    let mut h = Harness::with(with_link(Scenario::Member, &cliente), |b| {
        b.with_world(|w| w.networks(&[DemoNetwork::Trabajo], Some(DemoNetwork::Trabajo)));
    });
    assert!(h.has("Este equipo ya está en Trabajo"), "{:?}", h.texts());
    assert!(h.has("Agregar y cambiar") && h.has("Agregar sin cambiar"));
    h.click("Cancelar");
    assert!(h.has("Conectado"), "{:?}", h.texts());
}

/// J05: paste from the clipboard, J06 for an incomplete code, then a
/// whole link goes on to J01.
#[test]
fn paste_a_link_or_a_code() {
    let mut h = Harness::new(opts(Scenario::Onboarding, None));
    h.click("Tengo un enlace o código de invitación");
    h.platform
        .clipboard
        .replace(Some("aq-rs3bbeap-ty2h7lui".into()));
    h.click("Pegar");
    h.click("Continuar");
    assert!(
        h.has("Le faltan partes al código: copialo completo, son 8 grupos"),
        "{:?}",
        h.texts()
    );
    h.platform.clipboard.replace(Some(demo_invite_link(1)));
    h.click("Pegar");
    h.click("Continuar");
    assert!(h.has("Unirse a una red"), "{:?}", h.texts());
    assert!(h.has("Unirme a Acme"));
}

/// MJ05 to MJ01: the camera scanner hands over a link on phones.
#[test]
fn scan_an_invite_on_a_phone() {
    let mut o = opts(Scenario::Onboarding, None);
    o.form = acequia::ui::theme::FormFactor::Phone;
    let mut h = Harness::new(o);
    h.click("Tengo un enlace o código de invitación");
    h.platform.scanned.replace(Some(demo_invite_link(1)));
    h.click("Escanear QR");
    assert!(h.has("Unirme a Acme"), "{:?}", h.texts());
    h.click("Unirme a Acme");
    h.click("Continuar");
    assert!(h.has("Falta un permiso del sistema"), "{:?}", h.texts());
    // Said before the system asks: what the server receives, the policy,
    // and nothing sent until it is accepted.
    assert!(h.has("Qué recibe el servidor de Acme"), "{:?}", h.texts());
    assert!(h.has("Sus direcciones de red"), "{:?}", h.texts());
    h.click("Política de privacidad");
    assert!(
        h.platform
            .opened
            .borrow()
            .iter()
            .any(|u| u.ends_with("PRIVACY.md"))
    );
    h.click("Ahora no");
    assert!(!h.has("Falta un permiso del sistema"), "{:?}", h.texts());
    h.click("Continuar");
    h.click("Aceptar y continuar");
    assert!(h.has("Ya estás en Acme"), "{:?}", h.texts());
}

/// Signing in on a phone starts the VPN too: the same explanation first.
#[test]
fn a_phone_accepts_before_signing_in() {
    let mut o = opts(Scenario::Onboarding, None);
    o.form = acequia::ui::theme::FormFactor::Phone;
    let mut h = Harness::new(o);
    h.click("Unirme a una red");
    h.click("acequia.tu-dominio.com");
    h.type_text("acequia.acme.example");
    h.key(Key::Named(NamedKey::Enter));
    h.click("Continuar con GitHub");
    assert!(
        h.has("Qué recibe el servidor de tu organización"),
        "{:?}",
        h.texts()
    );
    h.click("Aceptar y continuar");
    assert!(h.has("Esperando aprobación"), "{:?}", h.texts());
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

/// A06 with the I01 to I03 pickers: someone in the network, two groups
/// (one removed again from its chip), several uses, 30 days; A07 shows the
/// link once, with its QR code, and copies it as a secret.
#[test]
fn invite_someone() {
    let mut h = Harness::new(opts(Scenario::Admin, Some((Tab::Admin, Route::Admin))));
    h.click("Invitaciones");
    h.click("Nueva invitación");
    h.click("Para quién");
    h.click("Alguien que ya está en la red");
    h.click("Lucía Gómez");
    h.click("Listo, Lucía Gómez");
    assert!(h.has("Lucía Gómez"), "{:?}", h.texts());
    h.click("Elegir grupos");
    h.click("hogar");
    h.click("devs");
    h.click("qa");
    h.click("Listo, 3 elegidos");
    assert!(h.has("3 elegidos"), "{:?}", h.texts());
    h.click("qa");
    assert!(h.has("2 elegidos"), "{:?}", h.texts());
    h.click("Varios");
    h.click("Vence");
    h.click_part("En 30 días");
    assert!(h.has("En 30 días"), "{:?}", h.texts());
    h.click("Crear invitación");
    assert!(h.has("Invitación lista"), "{:?}", h.texts());
    assert!(
        h.has("Se muestra una sola vez. Compartila ahora; después solo vas a poder revocarla.")
    );
    assert!(h.has("Lucía Gómez"));
    assert!(h.has("hogar, devs"), "{:?}", h.texts());
    assert!(h.has("0 de 10"), "{:?}", h.texts());
    h.click("Copiar");
    assert!(h.has("Copiado"), "{:?}", h.texts());
    let secret = h.platform.secrets.borrow()[0].clone();
    assert!(
        secret.starts_with("https://join.acequia.dev/invite#v=1&n=Acme&d=acme.example"),
        "{secret}"
    );
    h.wait(2_200);
    assert!(h.has("Copiar"), "{:?}", h.texts());
    h.click("Listo");
    assert!(h.has("Invitaciones"), "{:?}", h.texts());
}

/// Clipboard backend of a test runtime: records what reaches it, as the
/// OS host would see it.
#[derive(Clone, Default)]
struct RecordedClipboard(std::sync::Arc<std::sync::Mutex<Vec<istmo_clipboard::CopyText>>>);

impl RecordedClipboard {
    fn copies(&self) -> Vec<istmo_clipboard::CopyText> {
        self.0.lock().unwrap().clone()
    }
}

impl istmo_clipboard::Clipboard for RecordedClipboard {
    async fn read_text(&self) -> Result<Option<String>, istmo_clipboard::ClipboardError> {
        Ok(self.0.lock().unwrap().last().map(|item| item.text.clone()))
    }

    async fn copy_text(
        &self,
        item: istmo_clipboard::CopyText,
    ) -> Result<(), istmo_clipboard::ClipboardError> {
        self.0.lock().unwrap().push(item);
        Ok(())
    }

    async fn clear(&self) -> Result<(), istmo_clipboard::ClipboardError> {
        self.0.lock().unwrap().clear();
        Ok(())
    }
}

/// A07's "Copiar" reaches the istmo clipboard as a sensitive copy that is
/// cleared after two minutes.
#[test]
fn invite_links_are_copied_as_secrets_through_istmo() {
    let runtime = istmo::Runtime::mock().runtime;
    let clipboard = RecordedClipboard::default();
    runtime.register_host(istmo_clipboard::ClipboardHost::new(clipboard.clone()));
    let services = acequia::ui::shell::PlatformHandle(std::rc::Rc::new(
        acequia::platform::IstmoPlatform::new(&runtime),
    ));
    let mut h = Harness::with_platform(
        opts(Scenario::Admin, Some((Tab::Admin, Route::Invites))),
        services,
    );
    h.click("Nueva invitación");
    h.click("Crear invitación");
    h.click("Copiar");
    for _ in 0..100 {
        if !clipboard.copies().is_empty() {
            break;
        }
        h.wait(20);
    }
    let copies = clipboard.copies();
    assert_eq!(copies.len(), 1, "{copies:?}");
    let copy = &copies[0];
    assert!(
        copy.text
            .starts_with("https://join.acequia.dev/invite#v=1&n=Acme"),
        "{copy:?}"
    );
    assert_eq!(copy.sensitivity, istmo_clipboard::Sensitivity::Sensitive);
    assert_eq!(
        copy.clear_after_duration(),
        Some(acequia::platform::SECRET_CLEAR_AFTER)
    );
    assert_eq!(
        acequia::platform::SECRET_CLEAR_AFTER,
        Duration::from_secs(120)
    );
    assert!(h.platform.secrets.borrow().is_empty());
}

/// J05's "Pegar" reads the istmo clipboard.
#[test]
fn pasting_reads_the_istmo_clipboard() {
    let runtime = istmo::Runtime::mock().runtime;
    let clipboard = RecordedClipboard::default();
    clipboard
        .0
        .lock()
        .unwrap()
        .push(istmo_clipboard::CopyText::plain(demo_invite_link(1)));
    runtime.register_host(istmo_clipboard::ClipboardHost::new(clipboard));
    let services = acequia::ui::shell::PlatformHandle(std::rc::Rc::new(
        acequia::platform::IstmoPlatform::new(&runtime),
    ));
    let mut h = Harness::with_platform(opts(Scenario::Onboarding, None), services);
    h.click("Tengo un enlace o código de invitación");
    h.click("Pegar");
    h.wait_for("Continuar");
    for _ in 0..100 {
        if h.texts()
            .iter()
            .any(|text| text.starts_with("https://join.acequia.dev/invite#"))
        {
            break;
        }
        h.wait(20);
    }
    h.click("Continuar");
    assert!(h.has("Unirse a una red"), "{:?}", h.texts());
}

/// Phones share the link through the system share sheet (Mo05).
#[test]
fn share_an_invite_on_a_phone() {
    let mut o = opts(Scenario::Admin, Some((Tab::Admin, Route::Invites)));
    o.form = acequia::ui::theme::FormFactor::Phone;
    let mut h = Harness::new(o);
    h.click("Nueva invitación");
    h.click("Crear invitación");
    h.click("Compartir");
    let shared = h.platform.shared.borrow().clone();
    assert_eq!(shared.len(), 1);
    assert!(
        shared[0].starts_with("https://join.acequia.dev/invite#"),
        "{shared:?}"
    );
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
    h.click("TCP 22 (SSH) y 443 (HTTPS)");
    h.click("RDP 3389");
    h.click("Listo");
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
    use acequia::backend::DeviceId;
    let mut h = Harness::new(opts(
        Scenario::Admin,
        Some((
            Tab::Admin,
            Route::CheckAccess {
                from: Some(DeviceId(102)),
                to: Some(DeviceId(2)),
            },
        )),
    ));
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

/// "De una regla" asks which one and shows that rule's changes only.
#[test]
fn history_of_one_rule_asks_which() {
    let mut h = Harness::new(opts(Scenario::Admin, Some((Tab::Admin, Route::History))));
    assert!(
        h.has("v16") && h.has("v15") && h.has("v14"),
        "{:?}",
        h.texts()
    );
    h.click("De una regla");
    assert!(
        !h.has("v16"),
        "nothing before a rule is picked: {:?}",
        h.texts()
    );
    h.shot("P20-historial-elegir-regla");
    h.click("contratistas bloquea prod-db");
    h.wait(300);
    assert!(h.has("v14"), "{:?}", h.texts());
    assert!(!h.has("v16") && !h.has("v15"), "{:?}", h.texts());
    h.shot("P20-historial-de-una-regla");
    h.click("Elegir otra regla");
    assert!(!h.has("v14"));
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

/// A06 on the real backend: the groups picked in I03 and "Requiere
/// aprobación" reach the coordinator's `InviteCreate`, and A07 lists the
/// groups the coordinator stored.
#[cfg(unix)]
#[test]
fn invite_with_groups_through_the_service() {
    use acequia::backend::BackendHandle;
    use acequia::backend::ipc::IpcBackend;
    use acequia_core::control::admin::{AdminCall, InviteTargetSpec};
    use common::service::{FakeService, devs};

    let dir = tempfile::tempdir().unwrap();
    let service = FakeService::start(dir.path());
    let client = acequia_ipc::Client::from(acequia_ipc::endpoint().with_directory(dir.path()));
    let backend = BackendHandle(std::rc::Rc::new(IpcBackend::new(client)));
    let mut h = Harness::with_backend(
        opts(Scenario::Member, Some((Tab::Admin, Route::Invites))),
        backend,
    );

    h.wait_for("Nueva invitación");
    h.click("Nueva invitación");
    h.click("Elegir grupos");
    h.wait_for("devs");
    h.click("devs");
    h.click("Listo, 1 elegido");
    assert!(h.has("1 elegido"), "{:?}", h.texts());
    h.click("Crear invitación");
    h.wait_for("Invitación lista");
    assert!(h.has("devs"), "{:?}", h.texts());
    let invites = service.world.lock().unwrap().invites.clone();
    let [
        AdminCall::InviteCreate {
            target,
            groups,
            approval,
            ..
        },
    ] = invites.as_slice()
    else {
        panic!("{invites:?}")
    };
    // I01 prefills a generated name for the new person.
    assert!(
        matches!(target, InviteTargetSpec::Placeholder(name) if name.starts_with("invitado-")),
        "{target:?}"
    );
    assert_eq!(*groups, vec![devs()]);
    assert!(*approval, "the draft asks for approval by default");
}

/// A03 on the real backend: a device registered with an invitation that
/// requires approval is listed and approved through the service.
#[cfg(unix)]
#[test]
fn approve_a_device_through_the_service() {
    use acequia::backend::BackendHandle;
    use acequia::backend::ipc::IpcBackend;
    use common::service::{FakeService, tablet};

    let dir = tempfile::tempdir().unwrap();
    let service = FakeService::start(dir.path());
    let client = acequia_ipc::Client::from(acequia_ipc::endpoint().with_directory(dir.path()));
    let backend = BackendHandle(std::rc::Rc::new(IpcBackend::new(client)));
    let mut h = Harness::with_backend(
        opts(Scenario::Member, Some((Tab::Admin, Route::Approvals))),
        backend,
    );

    h.wait_for("tablet");
    h.click("Aprobar");
    h.wait_for("No hay dispositivos esperando");
    assert_eq!(
        service.world.lock().unwrap().decided,
        vec![(tablet(), true)]
    );
}

/// An organization past two thousand people on the real backend: a rule
/// names the last of them, the list reads page after page and the search
/// asks the coordinator, and only what the screens show is read by id.
#[cfg(unix)]
#[test]
fn a_large_organization_through_the_service() {
    use acequia::backend::BackendHandle;
    use acequia::backend::ipc::IpcBackend;
    use acequia_core::control::admin::{Selector, Target};
    use common::service::{FakeService, person};

    let dir = tempfile::tempdir().unwrap();
    let service = FakeService::start(dir.path());
    {
        let mut world = service.world.lock().unwrap();
        world.crowd = 2_500;
        world.rule.who = Selector {
            any_of: vec![Target::User(person(2_450))],
            except: Vec::new(),
        };
    }
    let client = acequia_ipc::Client::from(acequia_ipc::endpoint().with_directory(dir.path()));
    let backend = BackendHandle(std::rc::Rc::new(IpcBackend::new(client)));

    let mut h = Harness::with_backend(
        opts(Scenario::Member, Some((Tab::Admin, Route::Rules))),
        backend.clone(),
    );
    for _ in 0..500 {
        if h.has_part("Persona 2450") {
            break;
        }
        h.wait(20);
    }
    assert!(h.has_part("Persona 2450"), "{:?}", h.texts());
    let resolved = service.world.lock().unwrap().resolved;
    assert!(resolved < 10, "{resolved} entries read for one rule");

    let mut h = Harness::with_backend(
        opts(Scenario::Member, Some((Tab::Admin, Route::Users))),
        backend,
    );
    h.wait_for("Persona 0049");
    assert!(!h.has("Persona 0050"), "one page at first");
    h.scroll(180., 300., -20_000.);
    h.click("Mostrar más");
    h.wait_for("Persona 0099");
    assert!(h.has("Persona 0001"), "the first page stays");
    h.scroll(180., 300., 40_000.);
    h.click("Buscar usuarios");
    h.type_text("persona 2450");
    h.wait_for("Persona 2450");
    assert!(!h.has("Persona 0001"), "{:?}", h.texts());
}

/// A11 and the organization settings on the real backend: the group and
/// the settings reach the coordinator through the service.
#[cfg(unix)]
#[test]
fn groups_and_settings_through_the_service() {
    use acequia::backend::BackendHandle;
    use acequia::backend::ipc::IpcBackend;
    use common::service::FakeService;

    let dir = tempfile::tempdir().unwrap();
    let service = FakeService::start(dir.path());
    let client = acequia_ipc::Client::from(acequia_ipc::endpoint().with_directory(dir.path()));
    let backend = BackendHandle(std::rc::Rc::new(IpcBackend::new(client)));
    let mut h = Harness::with_backend(
        opts(Scenario::Member, Some((Tab::Admin, Route::Groups))),
        backend.clone(),
    );
    h.wait_for("devs");
    h.click_header_action();
    h.click("Por ejemplo, devs");
    h.type_text("ventas");
    h.click("Crear grupo");
    h.wait_for("Grupo creado");
    assert_eq!(
        service.world.lock().unwrap().created_groups,
        vec!["ventas".to_owned()]
    );

    let mut h = Harness::with_backend(
        opts(Scenario::Member, Some((Tab::Admin, Route::OrgSettings))),
        backend,
    );
    h.wait_for("24");
    assert!(h.has("7"), "{:?}", h.texts());
    h.click("7");
    h.type_text("0");
    h.click("Guardar");
    h.wait_for("Ajustes guardados");
    assert_eq!(
        service.world.lock().unwrap().settings.request_expiry_secs,
        70 * 86_400
    );
}

/// O2 and O4 on the real backend: the coordinator says how devices join
/// (one provider, open enrollment) and joining as a guest asks the service
/// to register without an invite.
#[cfg(unix)]
#[test]
fn join_an_open_network_through_the_service() {
    use acequia::backend::BackendHandle;
    use acequia::backend::ipc::IpcBackend;
    use acequia_core::control::EnrollVia;
    use common::service::FakeService;

    let dir = tempfile::tempdir().unwrap();
    let service = FakeService::start(dir.path());
    {
        let mut world = service.world.lock().unwrap();
        world.logged_out = true;
        world.networks = acequia_ipc::Networks::default();
    }
    let client = acequia_ipc::Client::from(acequia_ipc::endpoint().with_directory(dir.path()));
    let backend = BackendHandle(std::rc::Rc::new(IpcBackend::new(client)));
    let mut h = Harness::with_backend(opts(Scenario::Onboarding, None), backend);
    h.wait_for("Unirme a una red");
    h.click("Unirme a una red");
    h.click("acequia.tu-dominio.com");
    h.type_text("acequia.acme.example");
    h.click("Continuar");
    h.wait_for("Continuar con Corp SSO");
    assert!(h.has("Entrá a acme.example"), "{:?}", h.texts());
    h.click("Entrar como invitado");
    for _ in 0..250 {
        if !service.world.lock().unwrap().enrolled.is_empty() {
            break;
        }
        h.wait(20);
    }
    let enrolled = service.world.lock().unwrap().enrolled.clone();
    let [request] = enrolled.as_slice() else {
        panic!("{enrolled:?}")
    };
    assert_eq!(request.via, EnrollVia::Open);
    assert_eq!(request.target, acequia_ipc::EnrollTarget::default());
}

/// Waits until some text contains `part`.
fn wait_for_part(h: &mut Harness, part: &str) {
    for _ in 0..250 {
        if h.has_part(part) {
            return;
        }
        h.wait(20);
    }
    panic!("no text contains {part:?}: {:?}", h.texts());
}

/// Waits until the service counted `n` logouts.
fn wait_for_logouts(h: &mut Harness, service: &common::service::FakeService, n: usize) {
    for _ in 0..100 {
        if service.world.lock().unwrap().logouts == n {
            return;
        }
        h.wait(20);
    }
    assert_eq!(service.world.lock().unwrap().logouts, n);
}

/// A join the coordinator never answers: logged out, no network saved,
/// and the node reporting why while it retries.
fn unanswered_join() -> (tempfile::TempDir, common::service::FakeService, Harness) {
    use acequia::backend::BackendHandle;
    use acequia::backend::ipc::IpcBackend;
    use common::service::FakeService;

    let dir = tempfile::tempdir().unwrap();
    let service = FakeService::start(dir.path());
    {
        let mut world = service.world.lock().unwrap();
        world.logged_out = true;
        world.networks = acequia_ipc::Networks::default();
        world.registration_error = Some("connection refused by 203.0.113.7:7447".to_owned());
    }
    let client = acequia_ipc::Client::from(acequia_ipc::endpoint().with_directory(dir.path()));
    let backend = IpcBackend::new(client).with_join_wait(Duration::from_secs(2));
    let mut h = Harness::with_backend(
        with_link(Scenario::Onboarding, &demo_invite_link(1)),
        BackendHandle(std::rc::Rc::new(backend)),
    );
    h.wait_for("Unirme a Acme");
    h.click("Unirme a Acme");
    h.click("Unirme");
    (dir, service, h)
}

/// J03 says why the coordinator has not answered while the node retries,
/// and stops on its own board after the wait instead of spinning.
#[test]
fn a_join_shows_the_coordinator_problem_and_gives_up() {
    let (_dir, service, mut h) = unanswered_join();
    wait_for_part(
        &mut h,
        "connection refused by 203.0.113.7:7447. acequia sigue intentando",
    );
    assert!(h.has("Uniéndote a Acme"), "{:?}", h.texts());
    assert_eq!(service.world.lock().unwrap().joins.len(), 1);
    h.wait_for("No hay contacto con el coordinador");
    assert!(h.has("Último error"), "{:?}", h.texts());
    assert!(
        h.has("connection refused by 203.0.113.7:7447"),
        "{:?}",
        h.texts()
    );
    h.click("Cancelar");
    wait_for_logouts(&mut h, &service, 1);
    assert!(
        !h.has("No hay contacto con el coordinador"),
        "{:?}",
        h.texts()
    );
}

/// "Volver a intentar" stops the unanswered registration and goes back to
/// naming the device.
#[test]
fn an_unanswered_join_can_be_retried() {
    let (_dir, service, mut h) = unanswered_join();
    h.wait_for("No hay contacto con el coordinador");
    h.click("Volver a intentar");
    h.wait_for("Cómo se llama este equipo");
    wait_for_logouts(&mut h, &service, 1);
}

/// M01, M10, M18 and M19 on the real backend: peers show their owner,
/// groups and measured round trip, "Probar conexión" sends a real echo,
/// and the account and devices come from the coordinator.
#[cfg(unix)]
#[test]
fn peers_ping_and_account_through_the_service() {
    use acequia::backend::BackendHandle;
    use acequia::backend::ipc::IpcBackend;
    use common::service::{FakeService, db, db_peer};

    let dir = tempfile::tempdir().unwrap();
    let service = FakeService::start(dir.path());
    {
        let mut world = service.world.lock().unwrap();
        world.peers = vec![db_peer()];
        world.blocked_last_day = 7;
    }
    let client = acequia_ipc::Client::from(acequia_ipc::endpoint().with_directory(dir.path()));
    let backend = BackendHandle(std::rc::Rc::new(IpcBackend::new(client)));
    let mut h = Harness::with_backend(opts(Scenario::Member, None), backend.clone());
    h.wait_for("db");
    assert!(h.has_part("ana"), "{:?}", h.texts());
    assert!(h.has_part("devs"), "{:?}", h.texts());
    assert!(h.has("3 ms"), "{:?}", h.texts());
    assert!(h.has_part("7 bloqueados en 24 h"), "{:?}", h.texts());
    assert!(!h.has("0 ms"), "{:?}", h.texts());

    h.click("db");
    h.wait_for("Conectado por ruta directa");
    h.click("Probar conexión");
    h.wait_for("db respondió en 5 ms");
    assert_eq!(service.world.lock().unwrap().pings, vec![db()]);

    let mut h = Harness::with_backend(
        opts(Scenario::Member, Some((Tab::Settings, Route::Settings))),
        backend.clone(),
    );
    h.wait_for("Alice");
    assert!(h.has_part("alice@acme.example"), "{:?}", h.texts());
    assert!(h.has_part("Corp SSO"), "{:?}", h.texts());

    let mut h = Harness::with_backend(
        opts(Scenario::Member, Some((Tab::Settings, Route::MyDevices))),
        backend,
    );
    h.wait_for("tablet");
    assert!(h.has_part("Esperando aprobación"), "{:?}", h.texts());
    assert!(h.has_part("Este dispositivo"), "{:?}", h.texts());
}

/// The organization keeps the connection on: a lock instead of the
/// switch, the reason on the card, and no logging out.
#[test]
fn a_locked_connection_has_no_switch_and_no_logout() {
    let h = Harness::with(opts(Scenario::Member, None), |b| {
        b.with_world(|w| w.lock_connection(true));
    });
    assert!(
        h.has("Tu organización mantiene esta conexión activa"),
        "{:?}",
        h.texts()
    );
    let h = Harness::with(
        opts(Scenario::Member, Some((Tab::Settings, Route::Settings))),
        |b| b.with_world(|w| w.lock_connection(true)),
    );
    assert!(!h.has("Cerrar sesión"), "{:?}", h.texts());
    let h = Harness::new(opts(
        Scenario::Member,
        Some((Tab::Settings, Route::Settings)),
    ));
    assert!(h.has("Cerrar sesión"), "{:?}", h.texts());
}

/// A locked connection keeps the app running (started with the system
/// and again after it is killed); released, the person's own "Iniciar con
/// el sistema" applies again and was never overwritten.
#[test]
fn a_locked_connection_keeps_the_app_running_until_released() {
    let mut h = Harness::with(opts(Scenario::Member, None), |b| {
        b.with_world(|w| w.lock_connection(true));
    });
    assert_eq!(h.platform.kept.borrow().as_slice(), [(true, true)]);

    h.backend.with_world(|w| w.lock_connection(false));
    h.backend.set_connection(Connection::Connected);
    h.wait(100);
    assert_eq!(
        h.platform.kept.borrow().as_slice(),
        [(true, true), (false, true)]
    );
    // The same state again changes nothing.
    h.backend.set_connection(Connection::Connected);
    h.wait(100);
    assert_eq!(h.platform.kept.borrow().len(), 2);
    assert_eq!(h.platform.autostart.get(), None);
}
