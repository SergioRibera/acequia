//! The app on a real phone node of a one-network lab (see
//! `common::lab`): what each screen shows with the real coordinator and
//! tunnel behind it.

use acequia::ui::nav::{Route, Tab};
use acequia::ui::theme::FormFactor;

use crate::common::lab::Lab;
use crate::common::{Harness, Opts};

fn phone(start: Option<(Tab, Route)>) -> Opts {
    Opts {
        form: FormFactor::Phone,
        start,
        ..Opts::default()
    }
}

/// Opens `route` on the phone, waits for the screen to load and renders it.
fn visit(lab: &Lab, name: &str, tab: Tab, route: Route) -> Harness {
    let mut h = Harness::with_backend(phone(Some((tab, route))), lab.backend());
    h.wait(1_500);
    h.shot(name);
    h
}

/// Every screen a phone reaches, rendered against the lab. Run with
/// `SCREENSHOT_DIR` and `TEXTS_DIR` to look at them.
#[test]
#[ignore = "renders every screen against the lab for inspection"]
fn lab_tour() {
    let lab = Lab::start();
    let screens = [
        ("lab-M01-red", Tab::Network, Route::Network),
        ("lab-M13-exit", Tab::Network, Route::ExitNode),
        ("lab-M14-dns", Tab::Dns, Route::Dns),
        ("lab-M17-ajustes", Tab::Settings, Route::Settings),
        ("lab-M18-cuenta", Tab::Settings, Route::Account),
        ("lab-M19-mis-dispositivos", Tab::Settings, Route::MyDevices),
        ("lab-M21-diagnostico", Tab::Settings, Route::Diagnostics),
        ("lab-N-redes", Tab::Settings, Route::Networks),
        ("lab-A02-admin", Tab::Admin, Route::Admin),
        ("lab-A03-aprobaciones", Tab::Admin, Route::Approvals),
        ("lab-A05-invitaciones", Tab::Admin, Route::Invites),
        ("lab-A06-nueva-invitacion", Tab::Admin, Route::NewInvite),
        ("lab-A08-usuarios", Tab::Admin, Route::Users),
        ("lab-A11-grupos", Tab::Admin, Route::Groups),
        ("lab-P01-reglas", Tab::Admin, Route::Rules),
        ("lab-P02-editor", Tab::Admin, Route::RuleEditor),
        ("lab-P13-solicitudes", Tab::Admin, Route::Requests),
        (
            "lab-P17-probar",
            Tab::Admin,
            Route::CheckAccess {
                from: None,
                to: None,
            },
        ),
        ("lab-P20-historial", Tab::Admin, Route::History),
        ("lab-P22-roles", Tab::Admin, Route::Roles),
        ("lab-P24-exit-nodes", Tab::Admin, Route::ExitNodes),
        ("lab-P25-compartidos", Tab::Admin, Route::Shares),
        ("lab-P26-dns-admin", Tab::Admin, Route::DnsAdmin),
        ("lab-A18-infra", Tab::Admin, Route::Infrastructure),
        ("lab-A19-identidad", Tab::Admin, Route::Identity),
        ("lab-A21-federacion", Tab::Admin, Route::Federations),
        ("lab-A-ajustes-org", Tab::Admin, Route::OrgSettings),
    ];
    for (name, tab, route) in screens {
        visit(&lab, name, tab, route);
    }
    let details = [
        ("lab-M10-peer", Tab::Network, Route::Network, "pc-lab"),
        ("lab-A09-usuario", Tab::Admin, Route::Users, "sergio"),
        ("lab-A12-grupo", Tab::Admin, Route::Groups, "lab"),
        ("lab-P26-dns-grupo", Tab::Admin, Route::DnsAdmin, "lab"),
        ("lab-P03-regla", Tab::Admin, Route::Rules, "lab"),
        ("lab-P21-version", Tab::Admin, Route::History, "v1"),
    ];
    for (name, tab, route, click) in details {
        let mut h = visit(&lab, &format!("{name}-desde"), tab, route);
        if h.has(click) {
            h.click(click);
            h.wait(1_500);
            h.shot(name);
        }
    }
    let actions: [(&str, Tab, Route, &[&str]); 5] = [
        ("lab-M11-ping", Tab::Network, Route::Network, &["pc-lab", "Probar conexión"]),
        ("lab-A07-creada", Tab::Admin, Route::NewInvite, &["Crear invitación"]),
        ("lab-A24-dispositivo", Tab::Admin, Route::Users, &["sergio", "pc-lab"]),
        ("lab-P04-revisar", Tab::Admin, Route::Rules, &["lab", "Revisar cambios"]),
        ("lab-A11-nuevo-grupo", Tab::Admin, Route::Groups, &["Nuevo grupo"]),
    ];
    for (name, tab, route, clicks) in actions {
        let mut h = visit(&lab, &format!("{name}-desde"), tab, route);
        for click in clicks {
            if !h.has(click) {
                h.wait(1_000);
            }
            if h.has(click) {
                h.click(click);
                h.wait(1_500);
            }
        }
        h.shot(name);
    }
}
