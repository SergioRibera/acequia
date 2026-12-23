//! Integraciones (page 10): API tokens shown once, approvals and claims,
//! webhooks with their tests and deliveries, and read-only roles.

use acequia::backend::mock::{MockConfig, Scenario};
use acequia::backend::{AdminRoles, Feature};
use acequia::ui::nav::{Route, Tab};

use super::{Harness, Opts};

fn admin(scenario: Scenario, start: Route) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(scenario),
        start: Some((Tab::Admin, start)),
        ..Opts::default()
    }
}

/// Fills K03 with a name, the network admin role and two scopes.
fn fill_token(h: &mut Harness, name: &str) {
    h.click("terraform-red");
    h.type_text(name);
    h.click("Elegir rol");
    h.click("Admin de red");
    h.click("Elegir permisos");
    h.click("rules:read");
    h.click("rules:write");
    h.click("Listo, 2 elegidos");
    assert!(h.has("rules:write"), "{:?}", h.texts());
}

/// K03 to K07 as the only owner: the token is shown once, copied as a
/// sensitive secret, and never again.
#[test]
fn a_sole_owner_sees_a_new_token_once() {
    let mut h = Harness::new(admin(Scenario::SoleAdmin, Route::Tokens));
    h.click_header_action();
    assert!(h.has("Nuevo token"), "{:?}", h.texts());
    fill_token(&mut h, "deploy-bot");
    h.click("Crear token");
    assert!(
        h.has("Copialo ahora: se muestra una sola vez"),
        "{:?}",
        h.texts()
    );
    h.click("Copiar");
    assert!(h.has("Token copiado. Se borra en 2 min"), "{:?}", h.texts());
    let secret = h.platform.secrets.borrow().last().cloned().unwrap();
    assert!(secret.starts_with("aqt_"), "{secret}");
    assert_eq!(secret.len(), 68);
    h.click("Ya lo guardé");
    assert!(h.has("deploy-bot"), "{:?}", h.texts());
    h.click("deploy-bot");
    assert!(h.has("Revocar token"), "{:?}", h.texts());
    assert!(
        h.texts().iter().all(|t| !t.contains(&secret[4..])),
        "the secret is shown again: {:?}",
        h.texts()
    );
}

/// K14: a missing role and scopes are field errors; the form keeps going.
#[test]
fn a_token_without_role_or_scopes_is_refused() {
    let mut h = Harness::new(admin(Scenario::SoleAdmin, Route::Tokens));
    h.click_header_action();
    h.click("Crear token");
    assert!(h.has("Poné un nombre al token."), "{:?}", h.texts());
    assert!(h.has("Elegí el rol del token."), "{:?}", h.texts());
    h.click("terraform-red");
    h.type_text("terraform-red");
    h.click("Elegir rol");
    h.click("Auditor");
    h.click("Crear token");
    assert!(h.has("Elegí al menos un permiso."), "{:?}", h.texts());
    h.click("Elegir permisos");
    h.click("rules:read");
    h.click("Listo, 1 elegido");
    h.click("Crear token");
    assert!(h.has("Ya hay un token con ese nombre."), "{:?}", h.texts());
}

/// K16, K17: "Nunca vence" needs the acknowledgement before the token is
/// created; the list then marks it (K18).
#[test]
fn a_token_that_never_expires_is_acknowledged() {
    let mut h = Harness::new(admin(Scenario::SoleAdmin, Route::Tokens));
    h.click_header_action();
    fill_token(&mut h, "backup-semanal");
    h.click("Nunca vence");
    assert!(h.has("Este token no vence"), "{:?}", h.texts());
    h.click("Crear token");
    assert!(h.has("Nuevo token"), "created without acknowledging");
    h.scroll(180., 300., -400.);
    h.click("Entiendo que este token funciona hasta que alguien lo revoque");
    h.click("Crear token");
    assert!(
        h.has("Copialo ahora: se muestra una sola vez"),
        "{:?}",
        h.texts()
    );
    h.click("Ya lo guardé");
    assert!(h.has("backup-semanal"), "{:?}", h.texts());
    assert!(h.has("Sin vencimiento"), "{:?}", h.texts());
}

/// K12, K15: with two owners the token waits for the other; once approved
/// its author sees it once.
#[test]
fn two_owners_request_and_the_author_claims() {
    let mut h = Harness::new(admin(Scenario::Admin, Route::Tokens));
    h.click_header_action();
    fill_token(&mut h, "deploy-bot");
    h.click("Crear token");
    assert!(
        h.has("Esperando la aprobación de otro propietario"),
        "{:?}",
        h.texts()
    );
    assert!(h.platform.secrets.borrow().is_empty());
    h.backend.with_world(|w| w.approve_token("deploy-bot"));
    h.click("Volver a los tokens");
    assert!(h.has("Para ver una vez"), "{:?}", h.texts());
    h.click("deploy-bot");
    assert!(h.has("marta aprobó el token"), "{:?}", h.texts());
    h.click("Mostrar");
    assert!(
        h.has("Copialo ahora: se muestra una sola vez"),
        "{:?}",
        h.texts()
    );
    h.click("Copiar");
    let secret = h.platform.secrets.borrow().last().cloned().unwrap();
    assert!(secret.starts_with("aqt_"));
    h.click("Ya lo guardé");
    h.click("deploy-bot");
    assert!(!h.has("Mostrar"), "{:?}", h.texts());
    assert!(h.has("Activo"), "{:?}", h.texts());
}

/// K09: revoking asks first and names the consequence.
#[test]
fn revoking_a_token_asks_first() {
    let mut h = Harness::new(admin(Scenario::SoleAdmin, Route::Tokens));
    h.click("terraform-red");
    h.click("Revocar token");
    assert!(h.has("Revocar terraform-red"), "{:?}", h.texts());
    h.click_last("Revocar");
    assert!(h.has("terraform-red revocado"), "{:?}", h.texts());
    assert!(h.has("Token revocado"), "{:?}", h.texts());
    assert!(!h.has("Revocar token"));
}

/// W03 to W09, W07, W08: a webhook is created, its secret shown once, a
/// test delivered, and a failing delivery retried.
#[test]
fn a_webhook_is_created_tested_and_its_deliveries_read() {
    let mut h = Harness::new(admin(Scenario::SoleAdmin, Route::Webhooks));
    h.click_header_action();
    assert!(h.has("Nuevo webhook"), "{:?}", h.texts());
    h.click("alertas-ops");
    h.type_text("crm");
    h.click("https://ops.acme.example/hooks/acequia");
    h.type_text("http://10.0.0.8/in");
    h.click("Elegir eventos");
    h.click("invite.used");
    h.click("Listo, 1 elegido");
    h.click("Crear webhook");
    assert!(
        h.has_part("Esa dirección es privada o local"),
        "{:?}",
        h.texts()
    );
    h.click("http://10.0.0.8/in");
    for _ in 0.."http://10.0.0.8/in".len() {
        h.key(freya::prelude::Key::Named(
            freya::prelude::NamedKey::Backspace,
        ));
    }
    h.type_text("https://crm.acme.example/in");
    h.click("Crear webhook");
    assert!(h.has("Secreto del webhook"), "{:?}", h.texts());
    h.click("Enviar una prueba");
    assert!(h.has("Prueba entregada: 200 en 140 ms"), "{:?}", h.texts());
    h.click("Copiar");
    let secret = h.platform.secrets.borrow().last().cloned().unwrap();
    assert!(secret.starts_with("whsec_"), "{secret}");
    // The snackbars of the test and the copy go before the bar is reached.
    h.wait(8_500);
    h.click("Ya lo guardé");
    assert!(h.has("crm"), "{:?}", h.texts());
    h.click("alertas-ops");
    assert!(h.has("Falla desde hace 2 h"), "{:?}", h.texts());
    h.click("Ver entregas");
    assert!(h.has("exit.down"), "{:?}", h.texts());
    h.click("exit.down");
    assert!(h.has("upstream unavailable"), "{:?}", h.texts());
    h.click("Reintentar ahora");
    assert!(h.has("200 en 120 ms"), "{:?}", h.texts());
    assert!(!h.has("Reintentar ahora"), "{:?}", h.texts());
}

/// W10: a failed test names its cause on the detail.
#[test]
fn a_failed_webhook_test_says_why() {
    let mut h = Harness::with(admin(Scenario::SoleAdmin, Route::Webhooks), |b| {
        b.with_world(|w| {
            w.webhook_test_answers(Err(acequia::backend::DeliveryError::Tls));
        });
    });
    h.click("rrhh-plataforma");
    h.click("Enviar una prueba");
    assert!(h.has("La prueba no se entregó"), "{:?}", h.texts());
    assert!(h.has_part("Falló el certificado o TLS"), "{:?}", h.texts());
}

/// W12: deleting asks first.
#[test]
fn deleting_a_webhook_asks_first() {
    let mut h = Harness::new(admin(Scenario::SoleAdmin, Route::Webhooks));
    h.click("siem");
    h.scroll(180., 300., -400.);
    h.click("Borrar webhook");
    assert!(h.has("Borrar siem"), "{:?}", h.texts());
    h.click_last("Borrar");
    assert!(h.has("siem borrado"), "{:?}", h.texts());
    assert!(!h.has("siem"), "{:?}", h.texts());
}

/// W11: a webhook paused for failures is resumed and sends what queued.
#[test]
fn a_paused_webhook_is_resumed() {
    let mut h = Harness::with(admin(Scenario::SoleAdmin, Route::Webhooks), |b| {
        b.with_world(|w| w.webhook_paused_for_failures("alertas-ops"));
    });
    h.click("alertas-ops");
    assert!(h.has("Pausado por fallos"), "{:?}", h.texts());
    h.click("Reactivar y reenviar 142");
    assert!(
        h.has("Reactivado: se reenvían 142 eventos"),
        "{:?}",
        h.texts()
    );
}

/// G06, K22, W14: network admins and auditors read and change nothing.
#[test]
fn read_only_roles_see_no_actions() {
    for roles in [
        AdminRoles {
            network: true,
            ..AdminRoles::default()
        },
        AdminRoles {
            auditor: true,
            ..AdminRoles::default()
        },
    ] {
        let mut h = Harness::with(admin(Scenario::Admin, Route::Admin), |b| {
            b.with_world(|w| w.roles(roles));
        });
        // The row sits below the Analítica one, under the tab bar at first.
        h.scroll(180., 300., -300.);
        h.click("Integraciones");
        assert!(h.has("Solo lectura"), "{:?}", h.texts());
        assert!(!h.has("Admin de personas crea tokens"));
        h.click("Tokens de API");
        assert!(h.has("Solo lectura"), "{:?}", h.texts());
        h.click("terraform-red");
        assert!(!h.has("Revocar token"), "{:?}", h.texts());
        h.click_at(28., 28.);
        h.click_at(28., 28.);
        h.click("Webhooks");
        h.click("alertas-ops");
        assert!(h.has("Solo lectura"), "{:?}", h.texts());
        for action in [
            "Enviar una prueba",
            "Rotar el secreto",
            "Borrar webhook",
            "Cambiar URL, eventos o contenido",
        ] {
            assert!(!h.has(action), "{action}: {:?}", h.texts());
        }
        h.click("Ver entregas");
        h.click("exit.down");
        assert!(!h.has("Reintentar ahora"), "{:?}", h.texts());
    }
}

/// G05, K20, K21: with the owners' setting on, a people admin creates
/// tokens of their own role only; without it the row is gone.
#[test]
fn people_admins_create_tokens_of_their_role_when_allowed() {
    let people = AdminRoles {
        people: true,
        ..AdminRoles::default()
    };
    let mut without_directory = admin(Scenario::Admin, Route::Admin);
    without_directory.mock = without_directory.mock.without(Feature::Scim);
    let h = Harness::with(without_directory, |b| {
        b.with_world(|w| w.roles(people));
    });
    assert!(!h.has("Integraciones"), "{:?}", h.texts());

    let mut h = Harness::with(admin(Scenario::Admin, Route::Integrations), |b| {
        b.with_world(|w| {
            w.roles(people);
            w.people_admins_create_tokens(true);
        });
    });
    assert!(h.has("Podés crear tokens"), "{:?}", h.texts());
    assert!(!h.has("Webhooks"), "{:?}", h.texts());
    h.click("Tokens de API");
    h.click_header_action();
    assert!(
        h.has("Un token nunca puede más que quien lo crea."),
        "{:?}",
        h.texts()
    );
    h.click("terraform-red");
    h.type_text("rrhh-altas");
    h.click("Elegir permisos");
    assert!(
        h.has("No es de tu rol: es de Admin de red"),
        "{:?}",
        h.texts()
    );
    h.click("invites:create");
    h.click("Listo, 1 elegido");
    h.click("Crear token");
    assert!(
        h.has("Copialo ahora: se muestra una sola vez"),
        "{:?}",
        h.texts()
    );
}

/// G04: the owner turns the setting on, with an undo snackbar.
#[test]
fn the_owner_lets_people_admins_create_tokens() {
    let mut h = Harness::new(admin(Scenario::Admin, Route::Integrations));
    h.click_toggle_of("Admin de personas crea tokens");
    assert!(h.has("Deshacer"), "{:?}", h.texts());
    h.click("Deshacer");
    assert!(
        h.has("Admin de personas ya no crea tokens"),
        "{:?}",
        h.texts()
    );
}

/// G01: the row names the failing webhook; it is gone when the backend
/// cannot serve integrations.
#[test]
fn the_admin_home_row_shows_the_worst_state() {
    let h = Harness::new(admin(Scenario::Admin, Route::Admin));
    assert!(h.has("Integraciones"), "{:?}", h.texts());
    assert!(h.has("1 con fallos"), "{:?}", h.texts());
    let h = Harness::new(Opts {
        mock: MockConfig::default()
            .scenario(Scenario::Admin)
            .without(Feature::Integrations),
        start: Some((Tab::Admin, Route::Admin)),
        ..Opts::default()
    });
    assert!(!h.has("Integraciones"), "{:?}", h.texts());
}

/// Notices about tokens and webhooks open their screens.
#[test]
fn integration_links_open_their_screens() {
    let mut h = Harness::new(admin(Scenario::Admin, Route::Admin));
    h.open_link("acequia://integrations/webhooks/1/deliveries");
    assert!(h.has("Entregas"), "{:?}", h.texts());
    assert!(h.has("exit.down"), "{:?}", h.texts());
    h.open_link("acequia://integrations/tokens/2");
    assert!(h.has("rrhh-onboarding"), "{:?}", h.texts());
    h.open_link("acequia://integrations/webhooks/1");
    assert!(h.has("alertas-ops"), "{:?}", h.texts());
}
