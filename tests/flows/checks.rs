//! What a rule can require of a device: this device's own screen, the
//! administrator's view of someone's, and the oldest version a rule takes.

use acequia::backend::mock::{MockConfig, Scenario};
use acequia::ui::nav::{Route, Tab};
use acequia::ui::theme::FormFactor;
use freya::prelude::{Key, NamedKey};

use super::{Harness, Opts};

fn at(scenario: Scenario, tab: Tab, start: Route) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(scenario),
        start: Some((tab, start)),
        ..Opts::default()
    }
}

#[test]
fn settings_tell_what_this_device_meets() {
    let mut h = Harness::new(at(Scenario::Member, Tab::Settings, Route::Settings));
    h.click("Requisitos de este dispositivo");
    for text in [
        "No cumple 1 requisito",
        "Disco cifrado",
        "Cifrá el disco del sistema (LUKS, FileVault o BitLocker).",
        "Sin dato",
        "1.4.2",
    ] {
        assert!(h.has(text), "{text}: {:?}", h.texts());
    }
    h.shot("requisitos-de-este-dispositivo");
}

#[test]
fn a_phone_shows_the_same() {
    let mut h = Harness::new(Opts {
        form: FormFactor::Phone,
        ..at(Scenario::Member, Tab::Settings, Route::DeviceChecks)
    });
    assert!(h.has("No cumple 1 requisito"), "{:?}", h.texts());
    h.shot("Mo-requisitos-de-este-dispositivo");
}

#[test]
fn an_administrator_opens_a_device_s_requirements() {
    let mut h = Harness::new(at(Scenario::Admin, Tab::Admin, Route::Users));
    h.click_part("sergio");
    h.click("sergio-mbp");
    h.click("Requisitos que cumple");
    assert!(h.has("BitLocker apagado"), "{:?}", h.texts());
}

#[test]
fn a_rule_takes_the_version_written() {
    let mut h = Harness::new(at(Scenario::Admin, Tab::Admin, Route::PickPosture));
    let ours = env!("CARGO_PKG_VERSION");
    assert!(!h.has("Versión más antigua permitida"));
    h.click_result_toggle("Versión de acequia");
    assert!(h.has("Versión más antigua permitida"), "{:?}", h.texts());
    h.shot("P08-version-minima");
    h.click(ours);
    for _ in 0..ours.len() {
        h.key(Key::Named(NamedKey::Backspace));
    }
    h.type_text("0.1");
    assert!(h.has("Escribí una versión como 0.1.5"), "{:?}", h.texts());
    h.shot("P08-version-invalida");
    h.type_text(".3");
    assert!(!h.has("Escribí una versión como 0.1.5"), "{:?}", h.texts());
}
