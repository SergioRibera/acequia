//! Signing in again: the banners of Red, the sign-in screen and the
//! owners' setting.

use acequia::backend::mock::{MockBackend, Scenario};
use acequia::backend::{Backend as _, Reauthentication};
use acequia::ui::nav::{Route, Tab};

use super::{dark, opts, phone, shoot};

fn asks(backend: &MockBackend, days: i64, expired: bool, sign_in: bool) {
    let due = Some(backend.analytics_now() + days * 86_400 + 60);
    backend.with_world(|w| {
        w.reauthentication(Reauthentication {
            due,
            expired,
            sign_in,
        });
    });
}

fn warned(b: &MockBackend) {
    asks(b, 5, false, true);
}

fn expired(b: &MockBackend) {
    asks(b, -1, true, true);
    b.with_world(|w| w.clear_peers());
}

fn waits_for_admin(b: &MockBackend) {
    asks(b, -1, true, false);
    b.with_world(|w| w.clear_peers());
}

#[test]
fn red_says_when_access_expires() {
    let red = || opts(Scenario::Member, Some((Tab::Network, Route::Network)));
    let soon = &["El acceso de este dispositivo vence en 5 días"];
    shoot("V01-acceso-por-vencer", red(), warned, soon);
    shoot("V01-acceso-por-vencer-mobile", phone(red()), warned, soon);
    let gone = &["Venció el acceso de este dispositivo", "Iniciar sesión"];
    shoot("V02-acceso-vencido", red(), expired, gone);
    shoot("V02-acceso-vencido-oscuro", dark(red()), expired, gone);
    shoot("V02-acceso-vencido-mobile", phone(red()), expired, gone);
    shoot(
        "V03-acceso-vencido-sin-proveedor",
        red(),
        waits_for_admin,
        &["Venció el acceso de este dispositivo"],
    );
}

#[test]
fn the_person_signs_in_again() {
    let screen = || opts(Scenario::Member, Some((Tab::Settings, Route::SignInAgain)));
    let texts = &["Iniciar sesión de nuevo", "Continuar con Google"];
    shoot("V04-iniciar-sesion-de-nuevo", screen(), expired, texts);
    shoot(
        "V04-iniciar-sesion-de-nuevo-mobile",
        phone(screen()),
        expired,
        texts,
    );
}

#[test]
fn owners_set_how_often() {
    let screen = || {
        opts(
            Scenario::SoleAdmin,
            Some((Tab::Admin, Route::ReauthSettings)),
        )
    };
    let texts = &["Volver a iniciar sesión", "Cada cuántos días"];
    shoot("V05-cada-cuanto", screen(), |_| {}, texts);
    shoot("V05-cada-cuanto-mobile", phone(screen()), |_| {}, texts);
    let mut h = shoot("V05-cada-cuanto-oscuro", dark(screen()), |_| {}, texts);
    h.scroll(180., 300., -2_000.);
    assert!(h.has("pixel-marta, de marta"), "{:?}", h.texts());
    h.shot("V06-vencidos-y-por-vencer-oscuro");
}
