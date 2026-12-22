//! Analítica (page 12): owners change what is collected (a rise waits for
//! another owner), readers move through the charts, other roles read
//! only, and members see what their device sends.

use acequia::backend::AdminRoles;
use acequia::backend::mock::{MockConfig, Scenario};
use acequia::soft_keyboard::Edit;
use acequia::ui::nav::{Route, Tab};
use acequia::ui::theme::FormFactor;
use freya::prelude::{Key, NamedKey};

use super::{Harness, Opts};

fn start(scenario: Scenario, tab: Tab, route: Route) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(scenario),
        start: Some((tab, route)),
        ..Opts::default()
    }
}

#[test]
fn the_admin_home_leads_to_analytics_and_its_charts() {
    let mut h = Harness::new(start(Scenario::Admin, Tab::Admin, Route::Admin));
    h.click("Analítica");
    assert!(h.has("Bloqueadas hoy"), "{:?}", h.texts());
    h.click("DNS");
    assert!(h.has("Bloqueos por día y hora"), "{:?}", h.texts());
    // Days instead of hours: no weekday by hour grid.
    h.click("30 días");
    assert!(h.has("Consultas y bloqueadas"), "{:?}", h.texts());
    assert!(!h.has("Bloqueos por día y hora"), "{:?}", h.texts());
    h.click("Ver como tabla");
    assert!(h.has("Consultas"), "{:?}", h.texts());
}

#[test]
fn a_sole_owner_applies_and_two_owners_request_a_rise() {
    let mut h = Harness::new(start(
        Scenario::SoleAdmin,
        Tab::Admin,
        Route::AnalyticsSettings,
    ));
    h.click("Y dominios");
    assert!(h.has("Esto es supervisar a personas"), "{:?}", h.texts());
    h.click("Guardar");
    assert!(h.has("Analítica guardada"), "{:?}", h.texts());

    let mut h = Harness::new(start(Scenario::Admin, Tab::Admin, Route::AnalyticsSettings));
    h.click("Y dominios");
    h.click("Guardar");
    assert!(h.has_part("Pedido a ana"), "{:?}", h.texts());
}

#[test]
fn a_network_admin_reads_the_settings_without_changing_them() {
    let o = start(Scenario::Admin, Tab::Admin, Route::AnalyticsSettings);
    let mut h = Harness::with(o, |b| {
        b.with_world(|w| {
            w.roles(AdminRoles {
                network: true,
                ..AdminRoles::default()
            });
        });
    });
    h.scroll(180., 300., -800.);
    assert!(
        h.has("Solo quien es propietario cambia la analítica."),
        "{:?}",
        h.texts()
    );
    assert!(!h.has("Guardar"), "{:?}", h.texts());
}

#[test]
fn members_see_what_their_device_sends() {
    let mut h = Harness::new(start(Scenario::Member, Tab::Dns, Route::Dns));
    h.scroll(180., 300., -1200.);
    assert!(
        h.has("Tu organización recibe estadísticas de DNS"),
        "{:?}",
        h.texts()
    );
    h.click("Ver lo que se envía");
    assert!(h.has("Esta hora, todavía abierta"), "{:?}", h.texts());
    assert!(h.has("Horas listas para enviar"), "{:?}", h.texts());
}

#[test]
fn readers_export_a_day_as_csv() {
    let mut h = Harness::new(start(Scenario::Admin, Tab::Admin, Route::AnalyticsExport));
    h.click("21 de dic.");
    assert!(h.has("Archivo listo"), "{:?}", h.texts());
    let exported = h.platform.exported.borrow().last().cloned().unwrap();
    assert!(
        std::path::Path::new(&exported.0).extension() == Some(std::ffi::OsStr::new("csv")),
        "{exported:?}"
    );
    assert!(
        exported.1.starts_with("time,group,list,blocked,devices"),
        "{exported:?}"
    );
}

#[test]
fn the_summary_leads_to_connectivity_traffic_rules_and_alerts() {
    let mut h = Harness::new(start(Scenario::Admin, Tab::Admin, Route::Analytics));
    assert!(h.has("Proporción por relay"), "{:?}", h.texts());
    h.click("Conectividad");
    assert!(h.has("Caminos entre dispositivos"), "{:?}", h.texts());
    let mut h = Harness::new(start(Scenario::Admin, Tab::Admin, Route::Analytics));
    h.click("Reglas");
    assert!(h.has("Ventas al ERP"), "{:?}", h.texts());
    let mut h = Harness::new(start(Scenario::Admin, Tab::Admin, Route::Analytics));
    h.scroll(180., 300., -300.);
    h.click("Alertas");
    assert!(h.has("Relay alto en ventas"), "{:?}", h.texts());
}

#[test]
fn an_owner_creates_an_alert() {
    let mut h = Harness::new(start(
        Scenario::SoleAdmin,
        Tab::Admin,
        Route::AnalyticsAlerts,
    ));
    h.click("Nueva alerta");
    h.click("Por ejemplo, relay alto en ventas");
    h.type_text("Pocas conexiones");
    h.click("Dispositivos activos");
    h.click("por debajo de");
    h.click("Por ejemplo, 30");
    h.type_text("10");
    h.click("Guardar");
    assert!(h.has("Alerta guardada"), "{:?}", h.texts());
    assert!(h.has("Pocas conexiones"), "{:?}", h.texts());
}

#[test]
fn an_owner_turns_on_group_pairs_with_the_monitoring_warning() {
    let mut h = Harness::new(start(
        Scenario::SoleAdmin,
        Tab::Admin,
        Route::AnalyticsCollect,
    ));
    h.click("Con pares");
    assert!(h.has("Esto es supervisar a personas"), "{:?}", h.texts());
    h.click("Guardar");
    assert!(h.has("Analítica guardada"), "{:?}", h.texts());
}

#[test]
fn the_settings_fields_take_what_is_typed() {
    for form in [FormFactor::Tray, FormFactor::Phone] {
        let mut o = start(Scenario::SoleAdmin, Tab::Admin, Route::AnalyticsSettings);
        o.form = form;
        let mut h = Harness::new(o);
        h.click("90");
        h.key(Key::Named(NamedKey::End));
        h.type_text("1");
        assert!(h.has("901"), "{form:?}: {:?}", h.texts());
    }
}

/// The on-screen keyboard's edits (Android) reach a field as presses:
/// typed text with accents, a correction, and the editor action.
#[test]
fn the_on_screen_keyboard_edits_a_field() {
    let mut o = start(Scenario::SoleAdmin, Tab::Admin, Route::AnalyticsSettings);
    o.form = FormFactor::Phone;
    let mut h = Harness::new(o);
    h.click("90");
    h.key(Key::Named(NamedKey::End));
    for edit in [
        Edit {
            removed: 0,
            added: "1".into(),
        },
        Edit {
            removed: 0,
            added: "añ".into(),
        },
        Edit {
            removed: 2,
            added: "5".into(),
        },
    ] {
        for (key, _) in edit.keys() {
            h.key(key);
        }
    }
    assert!(h.has("9015"), "{:?}", h.texts());
}

#[test]
fn readers_open_exit_nodes_posture_enrollment_administration_and_integrations() {
    for (route, title) in [
        (Route::AnalyticsExits, "Disponibilidad por exit node"),
        (Route::AnalyticsPosture, "Disco cifrado"),
        (
            Route::AnalyticsEnrollment,
            "De la invitación al dispositivo",
        ),
        (Route::AnalyticsAdministration, "Solicitudes por resultado"),
        (Route::AnalyticsIntegrations, "Llamadas a la API por día"),
    ] {
        let mut h = Harness::new(start(Scenario::Admin, Tab::Admin, route));
        assert!(h.has(title), "{title}: {:?}", h.texts());
        h.click("Ver como tabla");
        assert!(h.has("Ver como gráfico"), "{title}: {:?}", h.texts());
    }
    let mut h = Harness::new(start(Scenario::Admin, Tab::Admin, Route::Analytics));
    h.scroll(180., 300., -1600.);
    h.click("Postura");
    assert!(h.has("Disco cifrado"), "{:?}", h.texts());
}

#[test]
fn an_owner_stops_collecting_exit_node_use() {
    let mut h = Harness::new(start(
        Scenario::SoleAdmin,
        Tab::Admin,
        Route::AnalyticsCollect,
    ));
    h.scroll(180., 300., -600.);
    h.click_toggle_of("Recoger el uso de exit nodes");
    h.click("Guardar");
    assert!(h.has("Analítica guardada"), "{:?}", h.texts());
    let mut h = Harness::with(
        start(Scenario::SoleAdmin, Tab::Admin, Route::AnalyticsEnrollment),
        |b| {
            b.with_world(|w| {
                w.analytics_more_domains(acequia::backend::AnalyticsMoreDomainsSpec {
                    exit: true,
                    inventory: false,
                });
            });
        },
    );
    h.scroll(180., 300., -1600.);
    assert!(h.has("El inventario no se recoge"), "{:?}", h.texts());
}

#[test]
fn people_admins_read_enrollment_only() {
    let o = start(Scenario::Admin, Tab::Admin, Route::Admin);
    let mut h = Harness::with(o, |b| {
        b.with_world(|w| {
            w.roles(AdminRoles {
                people: true,
                ..AdminRoles::default()
            });
        });
    });
    h.click("Analítica");
    assert!(h.has("Altas e identidad"), "{:?}", h.texts());
    assert!(!h.has("Exit nodes"), "{:?}", h.texts());
    assert!(!h.has("Bloqueadas hoy"), "{:?}", h.texts());
    h.click("Altas e identidad");
    assert!(h.has("De la invitación al dispositivo"), "{:?}", h.texts());
}
