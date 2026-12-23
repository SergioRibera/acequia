//! The organization's directory: S01 to S12 and G03.

use acequia::backend::mock::{MockConfig, Scenario};
use acequia::backend::{AdminRoles, GroupId, ScimState};
use acequia::ui::nav::{Route, Tab};

use super::{Harness, Opts};

fn with(state: Option<ScimState>, start: Route) -> Harness {
    let opts = Opts {
        mock: MockConfig::default().scenario(Scenario::Admin).as_service(),
        start: Some((Tab::Admin, start)),
        ..Opts::default()
    };
    Harness::with(opts, |backend| {
        backend.with_world(|w| {
            if let Some(state) = state {
                w.directory(state);
            }
        });
    })
}

fn as_people_admin(state: ScimState, start: Route) -> Harness {
    let opts = Opts {
        mock: MockConfig::default().scenario(Scenario::Admin).as_service(),
        start: Some((Tab::Admin, start)),
        ..Opts::default()
    };
    Harness::with(opts, |backend| {
        backend.with_world(|w| {
            w.directory(state);
            w.roles(AdminRoles {
                people: true,
                ..AdminRoles::default()
            });
        });
    })
}

/// S01, S02, S03 and S04: from nothing to waiting for the provider.
#[test]
fn connect_a_directory() {
    let mut h = with(None, Route::Integrations);
    assert!(h.has("Sin conectar"), "{:?}", h.texts());
    h.click("Directorio");
    assert!(h.has("Ningún directorio conectado"), "{:?}", h.texts());
    h.shot("S00-sin-directorio");
    h.click("Conectar directorio");
    h.click("Authentik");
    h.shot("S01-elegir-proveedor");
    h.click("Continuar");
    assert!(
        h.has("Los roles no vienen del proveedor"),
        "{:?}",
        h.texts()
    );
    h.shot("S02-cuando-alguien-se-va");
    h.click("Conectar directorio");
    assert!(h.has("Datos para el proveedor"), "{:?}", h.texts());
    h.shot("S03-credenciales");
    h.click("Ya lo guardé");
    assert!(h.has("Esperando a Authentik"), "{:?}", h.texts());
    h.shot("S04-esperando");
}

/// S04 becomes S05 by itself when the provider calls.
#[test]
fn the_first_call_changes_the_screen() {
    let mut h = with(Some(ScimState::Waiting), Route::Scim);
    assert!(h.has("Esperando a Okta"), "{:?}", h.texts());
    h.backend.with_world(|w| w.directory(ScimState::Connected));
    h.wait_for("Conectado");
}

/// S05 and S08: how it does, what it holds and what it did.
#[test]
fn a_connected_directory() {
    let mut h = with(Some(ScimState::Connected), Route::Scim);
    for text in [
        "Okta",
        "Conectado",
        "Personas por identificar: 1",
        "1 sin asignar",
        "Suspender",
    ] {
        assert!(h.has(text), "{text}: {:?}", h.texts());
    }
    h.shot("S05-conectado");
    h.scroll(180., 300., -900.);
    h.shot("S05-conectado-abajo");
    h.click("Ver todos los eventos");
    assert!(h.has("Dispositivos sin acceso: 2"), "{:?}", h.texts());
    h.shot("S08-eventos");
}

/// S06 and S07: a group is mapped; one already taken cannot be picked.
#[test]
fn map_a_group() {
    let mut h = with(Some(ScimState::Connected), Route::ScimGroups);
    h.shot("S06-grupos");
    h.click("Finanzas");
    assert!(h.has("Ya corresponde a Ingeniería"), "{:?}", h.texts());
    h.shot("S07-grupo");
    h.click("Crear el grupo Finanzas");
    h.click("Guardar");
    assert!(h.has("Guardado"), "{:?}", h.texts());
    assert!(h.has_part("Grupo Finanzas"), "{:?}", h.texts());
}

/// Somebody the directory shares with an account is told apart.
#[test]
fn link_a_person() {
    let mut h = with(Some(ScimState::Connected), Route::Scim);
    h.click("Revisar");
    assert!(h.has("Puede ser la cuenta ana"), "{:?}", h.texts());
    h.shot("S08-vincular");
    h.click("Es la misma");
    assert!(h.has("Cuenta vinculada"), "{:?}", h.texts());
    h.wait_for("Nadie por identificar");
}

/// S09, and rotating the token to fix it.
#[test]
fn a_failing_directory_is_fixed_with_a_new_token() {
    let mut h = with(Some(ScimState::Failing), Route::Scim);
    assert!(h.has("Okta no puede entrar"), "{:?}", h.texts());
    assert!(h.has_part("Nadie pierde el acceso"), "{:?}", h.texts());
    h.shot("S09-error");
    h.scroll(180., 300., -900.);
    h.click("Rotar el token");
    h.click_last("Rotar el token");
    assert!(h.has("Datos para el proveedor"), "{:?}", h.texts());
}

/// S10.
#[test]
fn disconnect_the_directory() {
    let mut h = with(Some(ScimState::Connected), Route::Scim);
    h.scroll(180., 300., -900.);
    h.click("Desconectar");
    assert!(h.has("¿Desconectar Okta?"), "{:?}", h.texts());
    assert!(h.has_part("No se borra nada"), "{:?}", h.texts());
    h.shot("S10-desconectar");
    h.click_last("Desconectar");
    assert!(h.has("Ningún directorio conectado"), "{:?}", h.texts());
}

#[test]
fn what_happens_when_people_leave_changes() {
    let mut h = with(Some(ScimState::Connected), Route::Scim);
    h.scroll(180., 300., -900.);
    h.click("Cuando alguien se va");
    h.click("Revocar dispositivos");
    h.click("Guardar");
    assert!(h.has("Guardado"), "{:?}", h.texts());
    assert!(h.has("Revocar dispositivos"), "{:?}", h.texts());
}

/// G03 and S11: people admins reach the directory and change nothing.
#[test]
fn people_admins_only_read() {
    let mut h = as_people_admin(ScimState::Connected, Route::Integrations);
    h.shot("G03-integraciones");
    h.click("Directorio");
    assert!(h.has("Solo lectura"), "{:?}", h.texts());
    assert!(h.has("Eventos recientes"), "{:?}", h.texts());
    for control in ["Rotar el token", "Desconectar", "Cuando alguien se va"] {
        assert!(!h.has(control), "{control}: {:?}", h.texts());
    }
    h.shot("S11-solo-lectura");
}

/// S12: nobody is added here to a group the directory manages.
#[test]
fn a_managed_group_says_who_manages_it() {
    let mut h = with(Some(ScimState::Connected), Route::Group(GroupId(10)));
    assert!(h.has("Lo gestiona Okta"), "{:?}", h.texts());
    assert!(!h.has("Agregar"), "{:?}", h.texts());
    h.shot("S12-grupo-gestionado");
}

#[test]
#[expect(
    clippy::redundant_closure_for_method_calls,
    reason = "the mock world borrows; method paths do not infer its lifetime"
)]
fn off_in_the_coordinator() {
    let opts = Opts {
        mock: MockConfig::default().scenario(Scenario::Admin).as_service(),
        start: Some((Tab::Admin, Route::Scim)),
        ..Opts::default()
    };
    let mut h = Harness::with(opts, |b| b.with_world(|w| w.directory_off()));
    assert!(h.has("SCIM está apagado"), "{:?}", h.texts());
    assert!(!h.has("Conectar directorio"), "{:?}", h.texts());
    h.shot("S00-apagado");
}
