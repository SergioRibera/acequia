//! Page 10 "Admin - Integraciones": G01, G02, G04 to G06, K01 to K22, W01
//! to W14, MI and DI copies. SCIM (S01 to S12) is not offered by the
//! coordinator yet, so its boards are not rendered.

use acequia::backend::mock::{MockBackend, Scenario};
use acequia::backend::{AdminRoles, DeliveryError, TokenId, WebhookId};
use acequia::ui::nav::Route;

use super::common::{Harness, Opts};
use super::{admin, dark, opts, phone, shoot};

fn sole(route: Route) -> Opts {
    opts(
        Scenario::SoleAdmin,
        Some((acequia::ui::nav::Tab::Admin, route)),
    )
}

fn network(b: &MockBackend) {
    b.with_world(|w| {
        w.roles(AdminRoles {
            network: true,
            ..AdminRoles::default()
        });
    });
}

fn people(b: &MockBackend) {
    b.with_world(|w| {
        w.roles(AdminRoles {
            people: true,
            ..AdminRoles::default()
        });
        w.people_admins_create_tokens(true);
    });
}

/// K03 filled in: name, role, two scopes.
fn new_token(h: &mut Harness, name: &str) {
    h.click("terraform-red");
    h.type_text(name);
    h.click("Elegir rol");
    h.click("Admin de red");
    h.click("Elegir permisos");
    h.click("rules:read");
    h.click("rules:write");
    h.click("Listo, 2 elegidos");
}

/// K06: a token just created, shown once.
fn token_shown(name: &str, o: Opts) {
    let mut h = Harness::new(o);
    new_token(&mut h, "deploy-bot");
    h.click("Crear token");
    assert!(
        h.has("Copialo ahora: se muestra una sola vez"),
        "{:?}",
        h.texts()
    );
    h.shot(name);
}

/// K16 / K17: "Nunca vence" chosen, acknowledged or not.
fn never(name: &str, o: Opts, acknowledged: bool) {
    let mut h = Harness::new(o);
    new_token(&mut h, "backup-semanal");
    h.click("Nunca vence");
    h.scroll(180., 300., -400.);
    if acknowledged {
        h.click("Entiendo que este token funciona hasta que alguien lo revoque");
    }
    assert!(h.has("Este token no vence"), "{:?}", h.texts());
    h.shot(name);
}

#[test]
fn hub() {
    let mut h = shoot(
        "G01-admin-inicio-con-integraciones",
        admin(Route::Admin),
        |_| {},
        &["Integraciones", "1 con fallos"],
    );
    h.scroll(180., 300., -400.);
    h.shot("G01-admin-inicio-con-integraciones");
    shoot(
        "G02-integraciones",
        admin(Route::Integrations),
        |_| {},
        &[
            "1 webhook con fallos",
            "Tokens de API",
            "Webhooks",
            "Admin de personas crea tokens",
        ],
    );
    let mut h = Harness::new(admin(Route::Integrations));
    h.click_toggle_of("Admin de personas crea tokens");
    assert!(h.has("Deshacer"), "{:?}", h.texts());
    h.shot("G04-integraciones-admin-de-personas-crea-tokens");
    shoot(
        "G05-integraciones-admin-de-personas-con-tokens",
        admin(Route::Integrations),
        people,
        &["Podés crear tokens", "Tokens de API"],
    );
    shoot(
        "G06-integraciones-admin-de-red-solo-lectura",
        admin(Route::Integrations),
        network,
        &["Solo lectura", "Tokens de API", "Webhooks"],
    );
}

#[test]
fn token_lists() {
    shoot(
        "K01-tokens-de-api-vacio",
        sole(Route::Tokens),
        |b| b.with_world(|w| w.clear_tokens()),
        &["Todavía no hay tokens", "Nuevo token"],
    );
    shoot(
        "K02-tokens-de-api-lista",
        admin(Route::Tokens),
        |_| {},
        &[
            "ACTIVOS",
            "rrhh-onboarding",
            "Vence en 6 días",
            "POR APROBAR",
            "VENCIDOS Y REVOCADOS",
        ],
    );
    shoot(
        "K18-tokens-de-api-token-sin-vencimiento",
        admin(Route::Tokens),
        |_| {},
        &["backup-nocturno", "Sin vencimiento"],
    );
    shoot(
        "K22-tokens-de-api-admin-de-red-solo-lectura",
        admin(Route::Tokens),
        network,
        &["Solo lectura", "terraform-red"],
    );
}

#[test]
fn token_form() {
    let mut h = Harness::new(sole(Route::Tokens));
    h.click_header_action();
    h.shot("K03-nuevo-token");
    h.click("Elegir rol");
    assert!(h.has("Un token nunca es Propietario"), "{:?}", h.texts());
    h.shot("K04-rol-del-token");
    h.click("Admin de red");
    h.click("Elegir permisos");
    h.click("rules:read");
    h.shot("K05-permisos-del-token");
    h.click("Listo, 1 elegido");
    h.click("Crear token");
    assert!(h.has("Poné un nombre al token."), "{:?}", h.texts());
    h.shot("K14-nuevo-token-errores");
    never(
        "K16-nuevo-token-nunca-vence-sin-confirmar",
        sole(Route::NewToken),
        false,
    );
    never(
        "K17-nuevo-token-nunca-vence-confirmado",
        sole(Route::NewToken),
        true,
    );
    let mut h = Harness::with(admin(Route::Tokens), people);
    h.click_header_action();
    assert!(
        h.has("Un token nunca puede más que quien lo crea."),
        "{:?}",
        h.texts()
    );
    h.shot("K20-nuevo-token-admin-de-personas");
    h.click("Elegir permisos");
    assert!(
        h.has("No es de tu rol: es de Admin de red"),
        "{:?}",
        h.texts()
    );
    h.scroll(180., 300., -600.);
    h.shot("K21-permisos-del-token-admin-de-personas");
}

#[test]
fn token_secret() {
    token_shown("K06-token-creado-se-muestra-una-vez", sole(Route::NewToken));
    let mut h = Harness::new(sole(Route::NewToken));
    new_token(&mut h, "deploy-bot");
    h.click("Crear token");
    h.click("Copiar");
    assert!(h.has("Token copiado. Se borra en 2 min"), "{:?}", h.texts());
    h.shot("K07-token-copiado");
    let mut h = Harness::new(admin(Route::NewToken));
    new_token(&mut h, "deploy-bot");
    h.click("Crear token");
    assert!(
        h.has("Esperando la aprobación de otro propietario"),
        "{:?}",
        h.texts()
    );
    h.shot("K12-token-por-aprobar-autor");
    let mut h = Harness::with(admin(Route::Tokens), |b| {
        b.with_world(|w| w.approve_token("metricas-red"));
    });
    h.click("metricas-red");
    assert!(h.has("Mostrar"), "{:?}", h.texts());
    h.shot("K15-token-aprobado-verlo-una-vez");
}

#[test]
fn token_details() {
    shoot(
        "K08-token-detalle-y-actividad",
        admin(Route::Token(TokenId(2))),
        |_| {},
        &[
            "rrhh-onboarding",
            "ACTIVIDAD RECIENTE",
            "/api/v1/invites",
            "Revocar token",
        ],
    );
    let mut h = Harness::new(admin(Route::Token(TokenId(3))));
    h.click("Revocar token");
    assert!(h.has("Revocar terraform-red"), "{:?}", h.texts());
    h.shot("K09-revocar-token-confirmar");
    shoot(
        "K10-token-vencido",
        admin(Route::Token(TokenId(4))),
        |_| {},
        &["Este token venció", "Crear uno igual"],
    );
    shoot(
        "K11-token-revocado",
        admin(Route::Token(TokenId(5))),
        |_| {},
        &["Token revocado", "token_revoked"],
    );
    shoot(
        "K19-token-sin-vencimiento-detalle",
        admin(Route::Token(TokenId(1))),
        |_| {},
        &["Este token no vence", "Sin vencimiento", "Revocar token"],
    );
}

#[test]
fn webhooks() {
    shoot(
        "W01-webhooks-vacio",
        sole(Route::Webhooks),
        |b| b.with_world(|w| w.clear_webhooks()),
        &["Todavía no hay webhooks", "Nuevo webhook"],
    );
    shoot(
        "W02-webhooks-lista",
        admin(Route::Webhooks),
        |_| {},
        &["alertas-ops", "Fallando hace 2 h", "Pausado"],
    );
    let mut h = Harness::new(sole(Route::Webhooks));
    h.click_header_action();
    h.shot("W03-nuevo-webhook");
    h.click("Elegir eventos");
    h.click("invite.used");
    h.click("device.pending_approval");
    h.shot("W04-eventos-del-webhook");
    h.click("Listo, 2 elegidos");
    h.click("alertas-ops");
    h.type_text("alertas-ops");
    h.click("https://ops.acme.example/hooks/acequia");
    h.type_text("http://169.254.169.254/x");
    h.click("Crear webhook");
    assert!(
        h.has("Ya hay un webhook con ese nombre."),
        "{:?}",
        h.texts()
    );
    h.shot("W13-nuevo-webhook-errores");
    let mut h = Harness::new(sole(Route::Webhooks));
    h.click_header_action();
    h.click("alertas-ops");
    h.type_text("crm");
    h.click("https://ops.acme.example/hooks/acequia");
    h.type_text("https://crm.acme.example/in");
    h.click("Elegir eventos");
    h.click("Todos los eventos");
    h.click("Listo, todos");
    h.click("Crear webhook");
    assert!(h.has("Secreto del webhook"), "{:?}", h.texts());
    h.shot("W05-webhook-creado-secreto-una-vez");
    shoot(
        "W06-webhook-detalle",
        admin(Route::Webhook(WebhookId(2))),
        |_| {},
        &["rrhh-plataforma", "Detalles completos", "Enviar una prueba"],
    );
    shoot(
        "W07-entregas",
        admin(Route::Deliveries(WebhookId(1))),
        |_| {},
        &["exit.down", "Reintentando", "Fallida"],
    );
    let mut h = Harness::new(admin(Route::Deliveries(WebhookId(1))));
    h.click("exit.down");
    h.shot("W08-entrega-detalle");
    let mut h = Harness::new(admin(Route::Webhook(WebhookId(2))));
    h.click("Enviar una prueba");
    assert!(h.has("Prueba entregada: 200 en 140 ms"), "{:?}", h.texts());
    h.shot("W09-prueba-entregada");
    let mut h = Harness::with(admin(Route::Webhook(WebhookId(2))), |b| {
        b.with_world(|w| w.webhook_test_answers(Err(DeliveryError::Tls)));
    });
    h.click("Enviar una prueba");
    assert!(h.has("La prueba no se entregó"), "{:?}", h.texts());
    h.shot("W10-prueba-fallida");
    shoot(
        "W11-webhook-pausado-por-fallos",
        admin(Route::Webhook(WebhookId(1))),
        |b| b.with_world(|w| w.webhook_paused_for_failures("alertas-ops")),
        &["Pausado por fallos", "Reactivar y reenviar 142"],
    );
    let mut h = Harness::new(admin(Route::Webhook(WebhookId(3))));
    h.scroll(180., 300., -400.);
    h.click("Borrar webhook");
    assert!(h.has("Borrar siem"), "{:?}", h.texts());
    h.shot("W12-borrar-webhook-confirmar");
    shoot(
        "W14-webhook-admin-de-red-solo-lectura",
        admin(Route::Webhook(WebhookId(1))),
        network,
        &["Solo lectura", "Ver entregas"],
    );
}

#[test]
fn phone_and_dark() {
    shoot(
        "MI01-integraciones",
        phone(admin(Route::Integrations)),
        |_| {},
        &["Tokens de API", "Admin de personas crea tokens"],
    );
    shoot(
        "MI02-tokens-de-api-lista",
        phone(admin(Route::Tokens)),
        |_| {},
        &["backup-nocturno", "Sin vencimiento"],
    );
    let mut h = Harness::new(phone(sole(Route::NewToken)));
    h.shot("MI03-nuevo-token");
    token_shown(
        "MI04-token-creado-se-muestra-una-vez",
        phone(sole(Route::NewToken)),
    );
    let mut h = Harness::new(phone(admin(Route::Token(TokenId(3)))));
    h.click("Revocar token");
    h.shot("MI05-revocar-token");
    shoot(
        "MI06-entregas-del-webhook",
        phone(admin(Route::Deliveries(WebhookId(1)))),
        |_| {},
        &["exit.down"],
    );
    never(
        "MI10-nuevo-token-nunca-vence",
        phone(sole(Route::NewToken)),
        false,
    );
    shoot(
        "DI01-integraciones",
        dark(admin(Route::Integrations)),
        |_| {},
        &["Admin de personas crea tokens"],
    );
    token_shown(
        "DI02-token-creado-se-muestra-una-vez",
        dark(sole(Route::NewToken)),
    );
    shoot(
        "DI03-entregas",
        dark(admin(Route::Deliveries(WebhookId(1)))),
        |_| {},
        &["exit.down"],
    );
    let mut h = Harness::new(dark(sole(Route::NewToken)));
    h.shot("DI05-nuevo-token");
    let mut h = Harness::new(dark(admin(Route::Token(TokenId(3)))));
    h.click("Revocar token");
    h.shot("DI06-revocar-token");
    shoot(
        "DI08-tokens-de-api-telefono",
        dark(phone(admin(Route::Tokens))),
        |_| {},
        &["backup-nocturno"],
    );
    never(
        "DI10-nuevo-token-nunca-vence-confirmado",
        dark(sole(Route::NewToken)),
        true,
    );
}
