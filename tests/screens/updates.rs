//! AC01 Actualizaciones, its row in Ajustes and the Red tab's banner.

use acequia::backend::Backend as _;
use acequia::backend::mock::{MockBackend, Scenario};
use acequia::ui::nav::{Route, Tab};
use acequia_ipc::updates::{
    AvailableUpdate, UpdatePhase, UpdateProblem, UpdateStatus, UpdateSupport,
};

use super::common::Opts;
use super::{dark, opts, phone, shoot};

fn screen() -> Opts {
    opts(Scenario::Member, Some((Tab::Settings, Route::Updates)))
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

fn required(support: UpdateSupport) -> UpdateStatus {
    UpdateStatus {
        required: "1.1.0".parse().ok(),
        ..newer(support)
    }
}

/// Known before the window opens: no notice covers the board.
fn known(status: UpdateStatus) -> impl Fn(&MockBackend) {
    move |b| {
        b.set_updates(UpdateStatus {
            checked_at: Some(b.analytics_now() - 3 * 3_600),
            ..status.clone()
        });
    }
}

#[test]
fn updates() {
    shoot(
        "AC01-actualizaciones-al-dia",
        screen(),
        |_| {},
        &["Tenés la última versión", "Buscar ahora"],
    );
    let admin = || known(newer(UpdateSupport::Installs { automatic: false }));
    let expect: &[&str] = &["1.1.0", "Cómo instalarla", "sudo acequia update install"];
    shoot(
        "AC02-actualizaciones-version-nueva",
        screen(),
        admin(),
        expect,
    );
    shoot(
        "AC02-actualizaciones-version-nueva-oscuro",
        dark(screen()),
        admin(),
        expect,
    );
    shoot(
        "AC03-actualizaciones-requerida",
        screen(),
        known(required(UpdateSupport::Installs { automatic: true })),
        &["Tu organización pide actualizar", "Se instala sola"],
    );
    shoot(
        "AC03-actualizaciones-requerida-mobile",
        phone(screen()),
        known(required(UpdateSupport::Manual)),
        &["Tu organización pide actualizar", "Descargala"],
    );
    shoot(
        "AC04-actualizaciones-instalando",
        screen(),
        known(UpdateStatus {
            phase: UpdatePhase::Installing,
            ..newer(UpdateSupport::Installs { automatic: false })
        }),
        &["Instalando la versión nueva"],
    );
    shoot(
        "AC05-actualizaciones-fallo",
        screen(),
        known(UpdateStatus {
            phase: UpdatePhase::Failed(UpdateProblem::Mismatch),
            ..newer(UpdateSupport::Installs { automatic: false })
        }),
        &["No se pudo actualizar"],
    );
    shoot(
        "AC06-red-version-requerida",
        opts(Scenario::Member, None),
        known(required(UpdateSupport::Installs { automatic: false })),
        &["Tu organización pide actualizar"],
    );
    let mut h = shoot(
        "AC07-ajustes-version-nueva",
        opts(Scenario::Member, Some((Tab::Settings, Route::Settings))),
        known(newer(UpdateSupport::Installs { automatic: false })),
        &["1.1.0 disponible"],
    );
    h.scroll(180., 300., -600.);
    h.shot("AC07-ajustes-version-nueva");
}
