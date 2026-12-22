//! Actualizaciones: the notice, the Ajustes row and what each kind of
//! installation is told to do.

use acequia::backend::NoticeChannel;
use acequia::backend::mock::{MockConfig, Scenario};
use acequia::ui::nav::{Route, Tab};
use acequia::ui::theme::FormFactor;
use acequia_ipc::updates::{
    AvailableUpdate, UpdatePhase, UpdateProblem, UpdateStatus, UpdateSupport,
};

use super::common::{Harness, Opts};

fn at(tab: Tab, route: Route) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(Scenario::Member),
        form: FormFactor::Tray,
        start: Some((tab, route)),
        ..Opts::default()
    }
}

fn newer(support: UpdateSupport) -> UpdateStatus {
    UpdateStatus {
        current: "1.0.0".to_owned(),
        available: Some(AvailableUpdate {
            version: "1.1.0".to_owned(),
            page: "https://example.org/v1.1.0".to_owned(),
            verified: true,
        }),
        support,
        phase: UpdatePhase::Idle,
        ..UpdateStatus::default()
    }
}

fn required(version: &str) -> UpdateStatus {
    UpdateStatus {
        required: version.parse().ok(),
        ..newer(UpdateSupport::Installs { automatic: false })
    }
}

#[test]
fn a_new_version_is_told_once() {
    let mut h = Harness::new(at(Tab::Settings, Route::Settings));
    assert!(h.has("Al día"), "{:?}", h.texts());
    h.backend
        .set_updates(newer(UpdateSupport::Installs { automatic: false }));
    h.settle();
    assert!(h.has("1.1.0 disponible"), "{:?}", h.texts());
    let notice = "Hay una versión nueva: acequia 1.1.0";
    assert!(h.has(notice), "{:?}", h.texts());
    h.click("Ver");
    assert!(h.has("Versión nueva"), "{:?}", h.texts());
    h.wait(8000);
    assert!(!h.has(notice));
    // The same version again, as every check says it.
    h.backend
        .set_updates(newer(UpdateSupport::Installs { automatic: false }));
    h.settle();
    assert!(!h.has(notice), "{:?}", h.texts());
}

#[test]
fn a_required_version_is_an_os_notice_and_a_banner() {
    let mut h = Harness::new(at(Tab::Network, Route::Network));
    let title = "Tu organización pide actualizar acequia";
    assert!(!h.has(title));
    h.backend.set_updates(required("1.1.0"));
    h.settle();
    assert!(h.has(title), "{:?}", h.texts());
    {
        let notices = h.platform.notified.borrow();
        assert_eq!(notices.len(), 1);
        assert_eq!(notices[0].channel, NoticeChannel::Os);
        assert_eq!(notices[0].link, "acequia://updates");
    }
    h.click("Ver");
    assert!(h.has("Cómo instalarla"), "{:?}", h.texts());
    // Told today already.
    h.backend.set_updates(required("1.1.0"));
    h.settle();
    assert_eq!(h.platform.notified.borrow().len(), 1);
}

#[test]
fn a_version_that_does_not_meet_the_rule_is_not_sold_as_the_fix() {
    let mut h = Harness::new(at(Tab::Network, Route::Network));
    h.backend.set_updates(required("2.0.0"));
    h.settle();
    assert!(
        h.has_part("Preguntale a quien administra tu red"),
        "{:?}",
        h.texts()
    );
    // The newer version is still told, as any other.
    assert!(h.platform.notified.borrow().is_empty());
    assert!(h.has("Hay una versión nueva: acequia 1.1.0"));
}

#[test]
fn each_installation_is_told_how() {
    let screen = |status: UpdateStatus| {
        // Known before the window opens, so no notice covers the actions.
        Harness::with(at(Tab::Settings, Route::Updates), |b| b.set_updates(status))
    };
    let command = "sudo acequia update install";

    let mut h = screen(newer(UpdateSupport::Installs { automatic: false }));
    assert!(h.has_part("La instala quien administra"), "{:?}", h.texts());
    h.click("Ver la versión");
    assert_eq!(
        h.platform.opened.borrow().as_slice(),
        ["https://example.org/v1.1.0"]
    );
    h.click(command);
    assert_eq!(h.platform.copied.borrow().as_slice(), [command]);

    let h = screen(newer(UpdateSupport::Managed {
        by: "nix".to_owned(),
    }));
    assert!(h.has_part("la maneja nix"), "{:?}", h.texts());
    assert!(!h.has(command));

    let mut unverified = newer(UpdateSupport::Unverifiable);
    if let Some(available) = &mut unverified.available {
        available.verified = false;
    }
    let h = screen(unverified);
    assert!(h.has_part("no puede verificar"), "{:?}", h.texts());
    assert!(!h.has(command));

    let h = screen(UpdateStatus {
        phase: UpdatePhase::Failed(UpdateProblem::Mismatch),
        ..newer(UpdateSupport::Installs { automatic: false })
    });
    assert!(h.has_part("no es el publicado"), "{:?}", h.texts());

    let h = screen(UpdateStatus::default());
    assert!(h.has("Desactivada"), "{:?}", h.texts());
    assert!(!h.has("Buscar ahora"));
}

#[test]
fn a_check_asked_for_updates_the_screen() {
    let mut h = Harness::new(at(Tab::Settings, Route::Updates));
    assert!(h.has("Hace 3 h"), "{:?}", h.texts());
    h.click("Buscar ahora");
    assert!(h.has("Ahora"), "{:?}", h.texts());
}
