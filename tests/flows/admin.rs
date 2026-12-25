//! Admin calls the coordinator serves (groups, invitations, devices,
//! requests, organization settings) and controls hidden while the backend
//! cannot serve them.

use acequia::backend::mock::{MockConfig, Scenario};
use acequia::backend::{DeviceId, Feature, UserId};
use acequia::ui::nav::{Route, Tab};
use freya::prelude::{Key, NamedKey};

use super::{Harness, Opts};

fn admin(start: Route) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(Scenario::Admin),
        start: Some((Tab::Admin, start)),
        ..Opts::default()
    }
}

/// The real service's features: what the coordinator has no call for is
/// missing.
fn service(scenario: Scenario, tab: Tab, start: Route) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(scenario).as_service(),
        start: Some((tab, start)),
        ..Opts::default()
    }
}

/// A11: "+ Nuevo grupo" creates the group and opens it (A12), where the
/// name field renames it.
#[test]
fn create_and_rename_a_group() {
    let mut h = Harness::new(admin(Route::Groups));
    h.click_header_action();
    assert!(h.has("Nuevo grupo"), "{:?}", h.texts());
    h.click("Crear grupo");
    assert!(h.has("Poné un nombre para el grupo."), "{:?}", h.texts());
    h.click("Por ejemplo, devs");
    h.type_text("ventas");
    h.click("Crear grupo");
    assert!(h.has("Grupo creado"), "{:?}", h.texts());
    assert!(h.has("ventas"), "{:?}", h.texts());
    h.click_last("ventas");
    h.type_text("-norte");
    h.key(Key::Named(NamedKey::Enter));
    assert!(h.has("Nombre guardado"), "{:?}", h.texts());
    assert!(h.has("ventas-norte"), "{:?}", h.texts());
}

/// A12: "Agregar" opens the people of the group; the one picked is in it
/// after saving.
#[test]
fn add_a_person_to_a_group_from_the_group() {
    let mut h = Harness::new(admin(Route::Groups));
    h.click_header_action();
    h.click("Por ejemplo, devs");
    h.type_text("ventas");
    h.click("Crear grupo");
    h.wait(4_500);
    h.click("Agregar");
    assert!(h.has("Personas de ventas"), "{:?}", h.texts());
    h.click("Martín Paz");
    h.click("Guardar 1 cambio");
    assert!(h.has("Cambios guardados"), "{:?}", h.texts());
    assert!(h.has("Reglas que lo usan"), "{:?}", h.texts());
    assert!(h.has("Martín Paz"), "{:?}", h.texts());
}

/// A09: "Agregar" opens the groups of the person, and takes them out too.
#[test]
fn change_the_groups_of_a_person_from_the_person() {
    let mut h = Harness::new(admin(Route::User(UserId(4))));
    for present in [true, false] {
        h.click("Agregar");
        assert!(h.has("Grupos de Martín Paz"), "{:?}", h.texts());
        h.click_last("devs");
        h.click("Guardar 1 cambio");
        assert!(h.has("Cambios guardados"), "{:?}", h.texts());
        assert_eq!(h.has("devs"), present, "{:?}", h.texts());
        h.wait(4_500);
    }
}

/// The first owner has no provider's account behind them: Cuenta offers
/// the network's providers, as it does to guests.
#[test]
fn a_member_without_an_account_links_one() {
    let mut h = Harness::with(
        Opts {
            mock: MockConfig::default().scenario(Scenario::Admin),
            start: Some((Tab::Settings, Route::Account)),
            ..Opts::default()
        },
        |b| b.with_world(|w| w.unlink_account(&["Google"])),
    );
    assert!(h.has("Vinculá una cuenta"), "{:?}", h.texts());
    h.click("Continuar con Google");
    assert!(h.has("Cuenta vinculada"), "{:?}", h.texts());
    assert!(!h.has("Continuar con Google"), "{:?}", h.texts());
}

/// A new organization walks its owner through the first steps; each one is
/// marked when it is done, and hiding them lasts.
#[test]
fn a_new_owner_is_guided() {
    let start = || {
        Harness::with(admin(Route::Admin), |b| {
            b.with_world(|w| {
                w.just_set_up();
            });
        })
    };
    let mut h = start();
    for step in [
        "Primeros pasos",
        "Vinculá tu cuenta",
        "Creá la primera regla",
        "Sumá otro dispositivo",
    ] {
        assert!(h.has(step), "{step}: {:?}", h.texts());
    }
    assert!(!h.has("Listo"));
    h.click("Creá la primera regla");
    assert!(
        h.has("Cada persona a sus propios dispositivos"),
        "{:?}",
        h.texts()
    );
    let mut h = start();
    h.click("Vinculá tu cuenta");
    h.click("Continuar con Google");
    h.click_at(24., 28.);
    assert!(h.has("Listo"), "{:?}", h.texts());
    h.click("Ocultar");
    assert!(!h.has("Primeros pasos"), "{:?}", h.texts());

    let h = Harness::new(admin(Route::Admin));
    assert!(!h.has("Primeros pasos"), "{:?}", h.texts());
}

/// A group name taken is refused in the dialog, which stays open.
#[test]
fn a_taken_group_name_is_refused() {
    let mut h = Harness::new(admin(Route::Groups));
    h.click_header_action();
    h.click("Por ejemplo, devs");
    h.type_text("devs");
    h.click("Crear grupo");
    assert!(h.has("Ya hay un grupo con ese nombre."), "{:?}", h.texts());
    assert!(h.has("Crear grupo"));
}

/// A05/A07: an active invitation is revoked and listed as revoked.
#[test]
fn revoke_an_invitation() {
    let mut h = Harness::new(admin(Route::Invites));
    h.click_part("vence en");
    h.click("Revocar invitación");
    assert!(h.has("¿Revocar la invitación?"), "{:?}", h.texts());
    h.click_last("Revocar");
    assert!(h.has("Invitación revocada"), "{:?}", h.texts());
    assert!(h.has("Revocada"), "{:?}", h.texts());
}

/// A09 lists a person's devices; each one is renamed or revoked from its page.
#[test]
fn rename_and_revoke_a_persons_device() {
    let mut h = Harness::new(admin(Route::Users));
    h.click("Martín Paz");
    h.click("martin-mbp");
    assert!(h.has("Revocar dispositivo"), "{:?}", h.texts());
    h.click_last("martin-mbp");
    h.type_text("-2");
    h.key(Key::Named(NamedKey::Enter));
    assert!(h.has("Nombre guardado"), "{:?}", h.texts());
    assert!(h.has("martin-mbp-2"), "{:?}", h.texts());
    h.click("Revocar dispositivo");
    h.click_last("Revocar");
    assert!(h.has("Dispositivo revocado"), "{:?}", h.texts());
    assert!(!h.has("martin-mbp-2"), "{:?}", h.texts());
    assert!(h.has("martin-phone"));
}

/// A device name the coordinator would refuse is refused before.
#[test]
fn a_device_name_with_spaces_is_refused() {
    let mut h = Harness::new(admin(Route::PersonDevice {
        user: UserId(4),
        device: DeviceId(404),
    }));
    h.click_last("martin-mbp");
    h.type_text(" nuevo");
    h.key(Key::Named(NamedKey::Enter));
    assert!(h.has_part("No se pudo renombrar"), "{:?}", h.texts());
}

/// Owners change the organization settings from the admin home.
#[test]
fn change_organization_settings() {
    let mut h = Harness::new(admin(Route::OrgSettings));
    assert!(h.has("24"), "{:?}", h.texts());
    h.click("24");
    h.type_text("0");
    h.click("Guardar");
    assert!(h.has("Ajustes guardados"), "{:?}", h.texts());
    h.wait(4_500);
    h.click("240");
    h.type_text("0");
    h.click("Guardar");
    assert!(
        h.has("La postura vence entre 1 hora y 30 días; las solicitudes, entre 1 y 90 días."),
        "{:?}",
        h.texts()
    );
}

/// P14: the author edits a pending request; it keeps its place and goes
/// back to the approvers instead of becoming a new request.
#[test]
fn edit_my_pending_request() {
    let mut h = Harness::new(admin(Route::Rules));
    h.click("Lunes a viernes, 8:00 a 20:00");
    h.click("TCP 22 (SSH) y 443 (HTTPS)");
    h.click("RDP 3389");
    h.click("Listo");
    h.click("Revisar cambios");
    h.click("Enviar para aprobación");
    h.click("Enviar solicitud");
    assert!(h.has_part("Solicitud enviada a"), "{:?}", h.texts());
    h.click("Ver");
    h.click("Mías (2)");
    h.click_part("Ahora");
    assert!(h.has("Retirar"), "{:?}", h.texts());
    h.click("Editar");
    h.click("Revisar cambios");
    h.click("Actualizar solicitud");
    assert!(h.has_part("Solicitud actualizada"), "{:?}", h.texts());
    assert!(h.has("Mías (2)"), "{:?}", h.texts());
}

/// The author withdraws a pending request.
#[test]
fn withdraw_my_pending_request() {
    let mut h = Harness::new(admin(Route::Rules));
    h.click("Lunes a viernes, 8:00 a 20:00");
    h.click("TCP 22 (SSH) y 443 (HTTPS)");
    h.click("RDP 3389");
    h.click("Listo");
    h.click("Revisar cambios");
    h.click("Enviar para aprobación");
    h.click("Enviar solicitud");
    h.click("Ver");
    h.click("Mías (2)");
    h.click_part("Ahora");
    h.click("Retirar");
    // The one before leaves first.
    h.wait(400);
    assert!(h.has("Solicitud retirada"), "{:?}", h.texts());
}

/// With the real service's features, the admin home lists the identity
/// providers for reading and no federation, and the counts nobody knows are
/// not shown.
#[test]
fn the_admin_home_shows_what_the_coordinator_serves() {
    let mut h = Harness::new(service(Scenario::Admin, Tab::Admin, Route::Admin));
    assert!(h.has("Infraestructura"), "{:?}", h.texts());
    assert!(!h.has("Federación"), "{:?}", h.texts());
    assert!(h.has("Ajustes de la organización"));
    h.scroll(180., 300., -400.);
    h.click("Identidad");
    assert!(h.has("Google"), "{:?}", h.texts());
    assert!(
        h.has_part("se configuran en el servidor"),
        "{:?}",
        h.texts()
    );
    assert!(!h.has("Permitir invitaciones sin cuenta"));
    h.shot("service-A19-identity");
    // Nothing to change here: the row leads nowhere.
    h.click("Google");
    assert!(!h.has("Issuer"), "{:?}", h.texts());
    assert!(h.has("GitHub"), "{:?}", h.texts());
}

/// An administrator lets back in somebody suspended.
#[test]
fn suspension_is_offered() {
    let mut h = Harness::new(service(Scenario::Admin, Tab::Admin, Route::Users));
    h.click("Martín Paz");
    assert!(h.has("Reactivar acceso"), "{:?}", h.texts());
    let mut h = Harness::new(admin(Route::Users));
    h.click("Martín Paz");
    assert!(h.has("Reactivar acceso"), "{:?}", h.texts());
}

/// Without approval settings for members, A04 shows no switch.
#[test]
#[expect(
    clippy::redundant_closure_for_method_calls,
    reason = "the mock world borrows; method paths do not infer its lifetime"
)]
fn approving_members_is_not_offered_without_the_coordinator() {
    let h = Harness::with(
        service(Scenario::Admin, Tab::Admin, Route::Approvals),
        |b| b.with_world(|w| w.clear_approvals()),
    );
    assert!(h.has("No hay dispositivos esperando"), "{:?}", h.texts());
    assert!(!h.has("Aprobar a miembros con cuenta"), "{:?}", h.texts());
}

/// M13: the "Acceso a mi red local" switch, kept across visits; not there
/// when the service has no such setting.
#[test]
fn local_network_access_is_switched_and_remembered() {
    let screen = || service(Scenario::Member, Tab::Network, Route::ExitNode);
    let mut h = Harness::new(screen());
    assert!(h.has("Acceso a mi red local"), "{:?}", h.texts());
    h.shot("M13-red-local");
    h.click_toggle_of("Acceso a mi red local");
    h.shot("M13-red-local-apagada");
    let mut allowed = true;
    h.backend.with_world(|w| allowed = w.local_network());
    assert!(!allowed, "{:?}", h.texts());

    let mut opts = screen();
    opts.mock = opts.mock.without(Feature::LocalNetwork);
    let h = Harness::new(opts);
    assert!(h.has("Exit node"), "{:?}", h.texts());
    assert!(!h.has("Acceso a mi red local"), "{:?}", h.texts());
}

/// O7: without an install call the screen points to the installer.
#[test]
fn the_missing_service_points_to_the_installer() {
    let mut h = Harness::new(Opts {
        mock: MockConfig::default()
            .scenario(Scenario::ServiceMissing)
            .without(Feature::InstallService),
        ..Opts::default()
    });
    assert!(!h.has("Instalar servicio"), "{:?}", h.texts());
    h.click("Ver cómo instalarlo");
    assert_eq!(h.platform.opened.borrow().len(), 1);
}

/// M17: a start-at-login change the OS refuses is undone and said.
#[test]
fn autostart_reverts_when_the_os_refuses() {
    let mut h = Harness::new(Opts {
        start: Some((Tab::Settings, Route::Settings)),
        ..Opts::default()
    });
    h.platform.autostart_fails.set(true);
    h.click_toggle_of("Iniciar con el sistema");
    assert!(
        h.has("No se pudo cambiar: el sistema lo rechazó"),
        "{:?}",
        h.texts()
    );
    assert_eq!(h.platform.autostart.get(), None);
}

/// M21: the log is handed to the share sheet as a file, never claimed
/// exported otherwise.
#[test]
fn export_the_log() {
    let mut h = Harness::new(Opts {
        start: Some((Tab::Settings, Route::Diagnostics)),
        ..Opts::default()
    });
    assert!(h.has_part("últimas 1 000 líneas"), "{:?}", h.texts());
    h.click("Exportar registro");
    assert!(h.has("Registro compartido"), "{:?}", h.texts());
    let exported = h.platform.exported.borrow().clone();
    assert_eq!(exported.len(), 1);
    assert_eq!(exported[0].0, "acequia-registro.txt");
    assert!(exported[0].1.contains("peers"), "{exported:?}");
}

/// M21b: the diagnostics report says what it holds, leaves names out
/// unless the person asks for them, and goes to the share sheet as a file.
#[test]
fn share_diagnostics() {
    let mut h = Harness::new(Opts {
        start: Some((Tab::Settings, Route::Diagnostics)),
        ..Opts::default()
    });
    h.click("Compartir diagnóstico");
    h.wait_for("Qué incluye");
    assert!(h.has("Cierres inesperados"), "{:?}", h.texts());
    assert!(!h.has_part("laptop-sergio"), "{:?}", h.texts());
    h.click("Compartir el informe");
    assert!(h.has("Diagnóstico compartido"), "{:?}", h.texts());
    let exported = h.platform.exported.borrow().clone();
    assert_eq!(exported.len(), 1);
    assert_eq!(exported[0].0, "acequia-diagnostico.txt");
    let text = &exported[0].1;
    assert!(text.contains("== acequia-app ==") && text.contains("== acequia-service =="));
    assert!(text.contains("names included: no") && !text.contains("laptop-sergio"));

    h.click_toggle_of("Incluir nombres");
    h.wait(200);
    assert!(h.has_part("device: laptop-sergio"), "{:?}", h.texts());
    // The snackbar of the first share is gone by now.
    h.wait(6000);
    h.click("Compartir el informe");
    let exported = h.platform.exported.borrow().clone();
    assert_eq!(exported.len(), 2);
    assert!(
        exported[1].1.contains("device: laptop-sergio"),
        "{}",
        exported[1].1
    );
}

/// The report carries the app's own log lines after the service's
/// report, scrubbed like the rest: addresses and keys always, the device's
/// name unless names are included.
#[test]
fn share_diagnostics_with_the_apps_log() {
    let mut h = Harness::new(Opts {
        start: Some((Tab::Settings, Route::Diagnostics)),
        ..Opts::default()
    });
    h.platform.app_logs.replace(vec![
        "1 WARN acequia::backend: laptop-sergio lost 192.0.2.7:7447".to_owned(),
        "2 INFO acequia::ui: opened M21b".to_owned(),
    ]);
    h.click("Compartir diagnóstico");
    h.wait_for("Qué incluye");
    h.click("Compartir el informe");
    let exported = h.platform.exported.borrow().clone();
    assert_eq!(exported.len(), 1);
    let text = &exported[0].1;
    let log = text
        .split("== acequia-app log (2 lines) ==\n")
        .nth(1)
        .unwrap_or_else(|| panic!("no app log: {text}"));
    assert!(
        log.starts_with(
            "1 WARN acequia::backend: [name] lost [address]\n2 INFO acequia::ui: opened M21b\n"
        ),
        "{log}"
    );
    assert!(!text.contains("192.0.2.7"), "{text}");
}

/// An owner locks the members' connection after confirming, and releases
/// it with one tap.
#[test]
fn the_owner_locks_the_connection_after_confirming() {
    let mut h = Harness::new(admin(Route::OrgSettings));
    h.click_toggle_of("Conexión bloqueada");
    assert!(
        h.has("¿Bloquear la conexión de los miembros?"),
        "{:?}",
        h.texts()
    );
    h.click("Cancelar");
    let mut locked = true;
    h.backend.with_world(|w| locked = w.connection_locked());
    assert!(!locked);
    h.click_toggle_of("Conexión bloqueada");
    h.click("Bloquear");
    h.wait(200);
    h.backend.with_world(|w| locked = w.connection_locked());
    assert!(locked);
    h.click_toggle_of("Conexión bloqueada");
    h.wait(200);
    h.backend.with_world(|w| locked = w.connection_locked());
    assert!(!locked);
}
