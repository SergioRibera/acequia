//! Running in the background on Android (design/android-background.md):
//! the first-connection permission flow, the settings that survive a
//! restart, the home banner and the back gesture.

use acequia::backend::mock::Scenario;
use acequia::ui::background::{BackgroundState, BatteryState, NotificationAccess, SystemPage};
use acequia::ui::nav::{Route, Tab};
use acequia::ui::store::{Saved, SettingsFile};
use acequia::ui::theme::{FormFactor, ThemeMode};
use freya::prelude::{Key, NamedKey};

use super::{Harness, Opts, opts};

/// A Xiaomi phone that allows nothing yet.
const fn restricted() -> BackgroundState {
    BackgroundState {
        notifications: NotificationAccess::NotDetermined,
        battery: BatteryState::Optimized,
        always_on: Some(false),
        vendor_autostart: true,
    }
}

/// A settings file where the first-connection flow already ran.
fn after_the_flow(dir: &std::path::Path) -> SettingsFile {
    let file = SettingsFile::in_dir(dir);
    let mut saved = Saved::default();
    saved.local.background_flow_done = true;
    file.save(&saved);
    file
}

/// Answers "Ahora no" to every step and leaves AP04.
fn wait_on_everything(h: &mut Harness) {
    while h.has("Ahora no") {
        h.click("Ahora no");
    }
    h.click("Ir a la red");
}

fn android(settings: SettingsFile, allowed: BackgroundState) -> Opts {
    Opts {
        form: FormFactor::Phone,
        settings,
        allowed: Some(allowed),
        ..opts(Scenario::Member, None)
    }
}

/// AP01 to AP06: every step once, a denied battery answer, Xiaomi's
/// confirmation, AP04 with its fixes and the home banner snoozed.
#[test]
fn the_first_connection_asks_once_for_each_permission() {
    let mut h = Harness::new(android(SettingsFile::default(), restricted()));
    assert!(h.has("Avisos de acequia"), "{:?}", h.texts());
    assert!(h.has("Paso 1 de 3"));
    h.platform
        .notification_answer
        .set(NotificationAccess::Granted);
    h.click("Permitir");
    assert!(h.has("Mantener la VPN activa"), "{:?}", h.texts());
    assert!(h.has("Paso 2 de 3"));
    h.platform.battery_answer.set(BatteryState::Optimized);
    h.click("Permitir");
    assert!(
        h.has("Android puede cerrar la VPN en segundo plano"),
        "{:?}",
        h.texts()
    );
    h.click("Seguir así");
    assert!(h.has("Un paso más en Xiaomi"), "{:?}", h.texts());
    assert!(!h.has("Ya lo hice"));
    h.click("Abrir ajustes de Xiaomi");
    assert_eq!(
        h.platform.settings_opened.borrow().last(),
        Some(&SystemPage::VendorAutostart)
    );
    h.click("Ya lo hice");
    assert!(h.has("acequia está conectada"), "{:?}", h.texts());
    assert!(h.has("Permitidas") && h.has("Optimizada") && h.has("Confirmado"));
    assert!(h.has("Corregir"));
    h.click("Ir a la red");
    assert!(h.has("12 dispositivos"), "{:?}", h.texts());
    assert!(h.has("Android puede cerrar la VPN en segundo plano"));
    h.click("Más tarde");
    assert!(
        !h.has("Android puede cerrar la VPN en segundo plano"),
        "{:?}",
        h.texts()
    );
}

/// "Ahora no" on everything, and Android's back counting as "Ahora no".
#[test]
fn every_step_can_wait() {
    let mut h = Harness::new(android(SettingsFile::default(), restricted()));
    assert!(h.has("Avisos de acequia"), "{:?}", h.texts());
    h.click("Ahora no");
    assert!(h.has("Mantener la VPN activa"), "{:?}", h.texts());
    h.key(Key::Named(NamedKey::BrowserBack));
    assert!(h.has("Un paso más en Xiaomi"), "{:?}", h.texts());
    h.click("Ahora no");
    assert!(h.has("acequia está conectada"), "{:?}", h.texts());
    assert!(h.has("Bloqueadas") && h.has("Sin confirmar"));
}

/// Nothing to ask: no flow, and no banner.
#[test]
fn an_unrestricted_phone_is_not_asked() {
    let allowed = BackgroundState {
        notifications: NotificationAccess::Granted,
        battery: BatteryState::Unrestricted,
        always_on: Some(true),
        vendor_autostart: false,
    };
    let h = Harness::new(android(SettingsFile::default(), allowed));
    assert!(h.has("12 dispositivos"), "{:?}", h.texts());
    assert!(!h.has("Avisos de acequia"));
    assert!(!h.has("Android puede cerrar la VPN en segundo plano"));
}

/// The theme, the notices switch and the flow's flag survive a restart.
#[test]
fn settings_survive_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let file = SettingsFile::in_dir(dir.path());
    {
        let mut h = Harness::new(android(file.clone(), restricted()));
        assert!(h.has("Avisos de acequia"), "{:?}", h.texts());
        wait_on_everything(&mut h);
        h.click("Ajustes");
        assert!(h.has("Segundo plano"), "{:?}", h.texts());
        assert!(h.has("VPN siempre activa") && h.has("Desactivada"));
        h.reveal("Oscuro");
        h.click("Oscuro");
        h.click_toggle_of("Avisos de acequia");
    }
    let saved = file.load();
    assert_eq!(saved.theme, Some(ThemeMode::Dark));
    assert!(!saved.local.notifications);
    assert!(saved.local.background_flow_done);
    let h = Harness::new(android(file, restricted()));
    assert!(h.has("12 dispositivos"), "{:?}", h.texts());
    assert!(
        !h.has("Avisos de acequia"),
        "the flow ran once: {:?}",
        h.texts()
    );
    assert_eq!(Saved::default().theme, None);
}

/// Ajustes on a phone: the always-on sheet opens the VPN settings, the
/// battery row leads to AS04, blocked notifications to AP05.
#[test]
fn settings_fix_background_running() {
    let dir = tempfile::tempdir().unwrap();
    let mut h = Harness::new(Opts {
        start: Some((Tab::Settings, Route::Settings)),
        ..android(
            after_the_flow(dir.path()),
            BackgroundState {
                notifications: NotificationAccess::Denied,
                ..restricted()
            },
        )
    });
    h.click("VPN siempre activa");
    assert!(
        h.has("Tocá el engranaje junto a acequia."),
        "{:?}",
        h.texts()
    );
    h.click("Abrir ajustes de VPN");
    assert_eq!(
        h.platform.settings_opened.borrow().last(),
        Some(&SystemPage::Vpn)
    );
    // Tapping above the sheet closes it.
    h.click_at(195., 120.);
    h.click("Ejecución en segundo plano");
    assert!(h.has("Abrir ajustes de batería"), "{:?}", h.texts());
    h.click("Abrir ajustes de batería");
    assert_eq!(
        h.platform.settings_opened.borrow().last(),
        Some(&SystemPage::BatteryOptimization)
    );
    h.key(Key::Named(NamedKey::BrowserBack));
    h.click("Notificaciones del sistema");
    assert!(h.has("Los avisos están bloqueados"), "{:?}", h.texts());
}

/// Android's back goes back one screen instead of leaving the app.
#[test]
fn back_gesture_goes_back_a_screen() {
    let mut h = Harness::new(Opts {
        form: FormFactor::Phone,
        start: Some((Tab::Settings, Route::Diagnostics)),
        ..opts(Scenario::Member, None)
    });
    assert!(!h.has("Cerrar sesión"), "{:?}", h.texts());
    h.key(Key::Named(NamedKey::BrowserBack));
    assert!(h.has("Cerrar sesión"), "{:?}", h.texts());
}
