//! Page 11 "Android - Segundo plano y permisos": AP01 to AP06, AS01 to
//! AS04, AH01, AH02 and their dark copies. The ongoing notification (AN01
//! to AN07) is Android's own surface and is not rendered here.

use acequia::backend::mock::Scenario;
use acequia::ui::background::{BackgroundState, BatteryState, NotificationAccess};
use acequia::ui::nav::{Route, Tab};
use acequia::ui::store::{Saved, SettingsFile};
use acequia::ui::theme::FormFactor;

use super::common::{Harness, Opts};
use super::{dark, opts};

const fn restricted() -> BackgroundState {
    BackgroundState {
        notifications: NotificationAccess::NotDetermined,
        battery: BatteryState::Optimized,
        always_on: Some(false),
        vendor_autostart: true,
    }
}

const fn allowed() -> BackgroundState {
    BackgroundState {
        notifications: NotificationAccess::Granted,
        battery: BatteryState::Unrestricted,
        always_on: Some(true),
        vendor_autostart: true,
    }
}

/// An Android phone allowing `state`; `flow_done` keeps the
/// first-connection flow from opening (Ajustes and the home banner).
fn android(state: BackgroundState, flow_done: bool, start: Option<(Tab, Route)>) -> Opts {
    let settings = if flow_done {
        let dir = std::env::temp_dir().join(format!(
            "acequia-background-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let file = SettingsFile::in_dir(&dir);
        let mut saved = Saved::default();
        saved.local.background_flow_done = true;
        file.save(&saved);
        file
    } else {
        SettingsFile::default()
    };
    Opts {
        form: FormFactor::Phone,
        settings,
        allowed: Some(state),
        ..opts(Scenario::Member, start)
    }
}

fn check(h: &Harness, name: &str, expect: &[&str]) {
    for text in expect {
        assert!(h.has_part(text), "{name}: {text} missing; {:?}", h.texts());
    }
}

/// AP01 to AP06, in the order the flow shows them.
fn flow(o: &Opts, prefix: &str) {
    let mut h = Harness::new(o.clone());
    check(
        &h,
        "AP01",
        &["Avisos de acequia", "Paso 1 de 3", "Permitir"],
    );
    h.shot(&format!("{prefix}01-permiso-notificaciones"));
    h.platform
        .notification_answer
        .set(NotificationAccess::Denied);
    h.click("Permitir");
    check(
        &h,
        "AP05",
        &["Los avisos están bloqueados", "Seguir sin avisos"],
    );
    h.shot(&format!("{prefix}05-notificaciones-bloqueadas"));
    h.click("Seguir sin avisos");
    check(&h, "AP02", &["Mantener la VPN activa", "Paso 2 de 3"]);
    h.shot(&format!("{prefix}02-permiso-segundo-plano"));
    h.platform.battery_answer.set(BatteryState::Optimized);
    h.click("Permitir");
    check(&h, "AP06", &["Android puede cerrar la VPN", "Seguir así"]);
    h.shot(&format!("{prefix}06-bateria-optimizada"));
    h.click("Seguir así");
    check(&h, "AP03", &["Un paso más en Xiaomi", "Paso 3 de 3"]);
    h.click("Abrir ajustes de Xiaomi");
    check(&h, "AP03", &["Ya lo hice"]);
    h.shot(&format!("{prefix}03-inicio-automatico-xiaomi"));
    h.click("Ahora no");
    check(
        &h,
        "AP04",
        &["acequia está conectada", "Bloqueadas", "Corregir"],
    );
    h.shot(&format!("{prefix}04-listo-con-pendientes"));
}

#[test]
fn permission_flow() {
    flow(&android(restricted(), false, None), "AP");
}

#[test]
fn permission_flow_dark() {
    flow(&dark(android(restricted(), false, None)), "AD-AP");
}

fn settings(o: Opts, name: &str, expect: &[&str]) {
    let mut h = Harness::with(o, phone_name);
    check(&h, name, expect);
    h.shot(name);
}

#[test]
fn background_settings() {
    let at_settings = Some((Tab::Settings, Route::Settings));
    settings(
        android(allowed(), true, at_settings.clone()),
        "AS01-ajustes-todo-permitido",
        &[
            "Segundo plano",
            "Activada",
            "Sin restricciones",
            "Permitidas",
        ],
    );
    let blocked = BackgroundState {
        notifications: NotificationAccess::Denied,
        ..restricted()
    };
    settings(
        android(blocked, true, at_settings.clone()),
        "AS02-ajustes-restringido",
        &["Optimizada", "Sin confirmar", "Bloqueadas", "Desactivada"],
    );
    settings(
        dark(android(blocked, true, at_settings.clone())),
        "AD-AS02-ajustes-restringido",
        &["Optimizada"],
    );
    for (theme, name) in [(false, "AS03"), (true, "AD-AS03")] {
        let o = android(restricted(), true, at_settings.clone());
        let mut h = Harness::new(if theme { dark(o) } else { o });
        h.click("VPN siempre activa");
        check(
            &h,
            name,
            &["Tocá el engranaje junto a acequia.", "Abrir ajustes de VPN"],
        );
        h.shot(&format!("{name}-vpn-siempre-activa"));
    }
    settings(
        android(
            restricted(),
            true,
            Some((Tab::Settings, Route::BackgroundRun)),
        ),
        "AS04-ejecucion-en-segundo-plano",
        &["Optimizada", "Abrir ajustes de batería"],
    );
}

#[test]
fn home_banner() {
    settings(
        android(restricted(), true, None),
        "AH01-red-con-aviso-de-segundo-plano",
        &[
            "Android puede cerrar la VPN en segundo plano",
            "Corregir",
            "Más tarde",
        ],
    );
    settings(
        dark(android(restricted(), true, None)),
        "AD-AH01-red-con-aviso-de-segundo-plano",
        &["Corregir"],
    );
    let mut h = Harness::with(android(restricted(), true, None), phone_name);
    check(&h, "AH02", &["Corregir"]);
    h.platform.allowed.set(Some(BackgroundState {
        vendor_autostart: false,
        ..allowed()
    }));
    // Back from system settings: Ajustes and then the Red tab read again.
    h.click("Ajustes");
    h.click("Red");
    check(
        &h,
        "AH02",
        &["Listo: acequia puede seguir activa en segundo plano"],
    );
    assert!(!h.has("Corregir"), "{:?}", h.texts());
    h.shot("AH02-red-segundo-plano-corregido");
}

/// These boards are a phone's: its device is named like one.
fn phone_name(backend: &acequia::backend::mock::MockBackend) {
    backend.with_world(|world| world.name_this_device("telefono-sergio"));
}
