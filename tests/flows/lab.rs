//! The app on a real phone node of a one-network lab (see
//! `common::lab`): what each screen shows with the real coordinator and
//! tunnel behind it.

use acequia::ui::background::{BackgroundState, BatteryState, NotificationAccess};
use acequia::ui::nav::{Route, Tab};
use acequia::ui::store::{Saved, SettingsFile};
use acequia::ui::theme::FormFactor;

use crate::common::lab::Lab;
use crate::common::{Harness, Opts};

/// An Android phone that already allowed running in the background, so
/// the first-connection flow stays closed.
fn phone(start: Option<(Tab, Route)>) -> Opts {
    let dir = std::env::temp_dir().join(format!(
        "acequia-lab-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let settings = SettingsFile::in_dir(&dir);
    let mut saved = Saved::default();
    saved.local.background_flow_done = true;
    settings.save(&saved);
    Opts {
        form: FormFactor::Phone,
        start,
        settings,
        allowed: Some(BackgroundState {
            notifications: NotificationAccess::Granted,
            battery: BatteryState::Unrestricted,
            always_on: Some(true),
            vendor_autostart: false,
        }),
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
    let actions: [(&str, Tab, Route, &[&str]); 10] = [
        (
            "lab-P18-probar",
            Tab::Admin,
            Route::CheckAccess {
                from: None,
                to: None,
            },
            &[
                "Elegí un dispositivo",
                "telefono",
                "Elegí un dispositivo",
                "pc-lab",
            ],
        ),
        ("lab-P23-rol", Tab::Admin, Route::Roles, &["Propietario"]),
        ("lab-N08-red", Tab::Settings, Route::Networks, &["Activa"]),
        (
            "lab-A07-detalle",
            Tab::Admin,
            Route::Invites,
            &["Para ana. 0 de 1 uso; vence en 7 días"],
        ),
        (
            "lab-A10-agregar",
            Tab::Admin,
            Route::Groups,
            &["lab", "Agregar"],
        ),
        (
            "lab-M11-ping",
            Tab::Network,
            Route::Network,
            &["pc-lab", "Probar conexión"],
        ),
        (
            "lab-A07-creada",
            Tab::Admin,
            Route::NewInvite,
            &["Crear invitación"],
        ),
        (
            "lab-A24-dispositivo",
            Tab::Admin,
            Route::Users,
            &["sergio", "pc-lab"],
        ),
        (
            "lab-P04-revisar",
            Tab::Admin,
            Route::Rules,
            &["lab", "Revisar cambios"],
        ),
        (
            "lab-A11-nuevo-grupo",
            Tab::Admin,
            Route::Groups,
            &["Nuevo grupo"],
        ),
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

/// Opens `route` on the phone and waits until `text` shows.
fn open(lab: &Lab, tab: Tab, route: Route, text: &str) -> Harness {
    let mut h = Harness::with_backend(phone(Some((tab, route))), lab.backend());
    h.wait_for(text);
    h
}

/// Waits until some text contains `part`.
fn wait_part(h: &mut Harness, part: &str) {
    for _ in 0..500 {
        if h.has_part(part) {
            return;
        }
        h.wait(20);
    }
    panic!("no text contains {part:?}: {:?}", h.texts());
}

/// Red: the device, its peer with owner, group and path, the peer's
/// detail with access, and a real echo through the tunnel.
#[test]
fn lab_home_peer_and_ping() {
    let lab = Lab::start();
    let mut h = open(&lab, Tab::Network, Route::Network, "pc-lab");
    for text in [
        "Conectado",
        "telefono",
        "1 dispositivo",
        "De sergio, en lab",
        "Directo",
    ] {
        assert!(h.has(text), "{text}: {:?}", h.texts());
    }
    h.click("pc-lab");
    h.wait_for("Tenés acceso");
    assert!(h.has("pc-lab.lab.example"), "{:?}", h.texts());
    h.click("Probar conexión");
    wait_part(&mut h, "pc-lab respondió en");
}

/// DNS, Ajustes, Mis dispositivos and Cuenta as a member of the lab sees
/// them.
#[test]
fn lab_dns_settings_devices_and_account() {
    let lab = Lab::start();
    let mut h = open(&lab, Tab::Dns, Route::Dns, "Filtro DNS");
    wait_part(&mut h, "bloqueos, 24 h");
    let mut h = open(&lab, Tab::Settings, Route::Settings, "sergio");
    assert!(h.has("Mis dispositivos"), "{:?}", h.texts());
    h.click("Mis dispositivos");
    h.wait_for("Este dispositivo");
    assert!(h.has("pc-lab") && h.has("telefono"), "{:?}", h.texts());
    let mut h = open(&lab, Tab::Settings, Route::Account, "sergio");
    h.wait_for("Cuenta de la organización");
    assert!(!h.has_part("son de ."), "{:?}", h.texts());
    let h = open(&lab, Tab::Settings, Route::Diagnostics, "Diagnóstico");
    assert!(h.has_part("conectado"), "{:?}", h.texts());
    // The phone tunnel's own report: its build and log, no names by default.
    let mut h = open(&lab, Tab::Settings, Route::ShareDiagnostics, "Qué incluye");
    assert!(h.has_part("== acequia-tunnel =="), "{:?}", h.texts());
    assert!(
        !h.has_part("telefono") && !h.has_part("pc-lab"),
        "{:?}",
        h.texts()
    );
    h.click_toggle_of("Incluir nombres");
    h.wait(300);
    assert!(h.has_part("device: telefono"), "{:?}", h.texts());
}

/// Usuarios, Grupos and Aprobaciones as the owner.
#[test]
fn lab_admin_people_and_groups() {
    let lab = Lab::start();
    let mut h = open(&lab, Tab::Admin, Route::Users, "sergio");
    assert!(
        h.has("ana") && h.has("Sin cuenta, 0 dispositivos"),
        "{:?}",
        h.texts()
    );
    h.click("sergio");
    h.wait_for("pc-lab");
    let mut h = open(&lab, Tab::Admin, Route::Groups, "lab");
    assert!(h.has("1 persona, 1 regla"), "{:?}", h.texts());
    h.click("lab");
    h.wait_for("Reglas que lo usan");
    let h = open(
        &lab,
        Tab::Admin,
        Route::Approvals,
        "No hay dispositivos esperando",
    );
    drop(h);
    let h = open(&lab, Tab::Admin, Route::Admin, "1 lista");
    assert!(h.has("1 activa"), "{:?}", h.texts());
}

/// A person joins a group from the group and leaves it from the person.
#[test]
fn lab_admin_changes_who_is_in_a_group() {
    let lab = Lab::start();
    let mut h = open(&lab, Tab::Admin, Route::Groups, "lab");
    h.click("lab");
    h.wait_for("Reglas que lo usan");
    h.click("Agregar");
    h.wait_for("ana");
    h.click("ana");
    h.click("Guardar 1 cambio");
    h.wait_for("Cambios guardados");
    h.wait_for("Miembros, 2");
    let mut h = open(&lab, Tab::Admin, Route::Users, "ana");
    h.click("ana");
    h.wait_for("lab");
    h.click("Grupos");
    h.wait_for("Grupos de ana");
    h.wait_for("lab");
    h.click("lab");
    h.click("Guardar 1 cambio");
    h.wait_for("Cambios guardados");
    let mut h = open(&lab, Tab::Admin, Route::Groups, "lab");
    h.click("lab");
    h.wait_for("Miembros, 1");
}

/// Invitaciones: listed ones by their `aq-` selector; a new one on a
/// coordinator without public endpoints shows its code once.
#[test]
fn lab_admin_invites() {
    let lab = Lab::start();
    let mut h = open(
        &lab,
        Tab::Admin,
        Route::Invites,
        "Para ana. 0 de 1 uso; vence en 7 días",
    );
    assert!(
        h.texts().iter().filter(|t| t.starts_with("aq-")).count() == 3,
        "{:?}",
        h.texts()
    );
    let before = lab
        .runtime
        .block_on(lab.coordinator.invites())
        .expect("invites")
        .len();
    let mut h2 = open(&lab, Tab::Admin, Route::NewInvite, "Crear invitación");
    h2.click("Crear invitación");
    h2.wait_for("Copiar");
    wait_part(&mut h2, "Sin enlace");
    let code = h2
        .texts()
        .into_iter()
        .find(|t| t.starts_with("aq-") && t.len() > 20)
        .expect("the code");
    assert!(code.parse::<acequia_core::InviteCode>().is_ok(), "{code}");
    let after = lab
        .runtime
        .block_on(lab.coordinator.invites())
        .expect("invites")
        .len();
    assert_eq!(after, before + 1);
    h.click("Para ana. 0 de 1 uso; vence en 7 días");
    h.wait_for("Invitación");
    assert!(h.has("El enlace se mostró una sola vez"), "{:?}", h.texts());
}

/// Reglas, edición y aplicación como única dueña, Historial en castellano,
/// Solicitudes vacías, Probar acceso entre los dos equipos.
#[test]
fn lab_admin_rules_history_requests_and_check() {
    let lab = Lab::start();
    let mut h = open(
        &lab,
        Tab::Admin,
        Route::Rules,
        "Los equipos del laboratorio se ven entre si",
    );
    h.click("Los equipos del laboratorio se ven entre si");
    h.wait_for("Editar regla");
    h.click("Todo el tráfico");
    h.click("Elegir puertos");
    h.click("SSH 22");
    h.click("Listo");
    h.click("Revisar cambios");
    h.wait_for("Aplicar");
    h.click("Aplicar");
    wait_part(&mut h, "Regla aplicada");
    let policy = lab
        .runtime
        .block_on(lab.coordinator.policy())
        .expect("policy")
        .expect("a policy");
    assert!(policy.source.contains("22"), "{}", policy.source);
    let h = open(&lab, Tab::Admin, Route::History, "Editó la regla lab.");
    assert!(h.has("Creó la regla lab."), "{:?}", h.texts());
    assert!(
        h.has("Le dio a sergio el rol Propietario."),
        "{:?}",
        h.texts()
    );
    assert!(!h.has_part("Created"), "{:?}", h.texts());
    let _ = open(&lab, Tab::Admin, Route::Requests, "No hay solicitudes acá");
    let mut h = open(
        &lab,
        Tab::Admin,
        Route::CheckAccess {
            from: None,
            to: None,
        },
        "Desde",
    );
    h.click("Elegí un dispositivo");
    h.click("telefono");
    h.click("Elegí un dispositivo");
    h.click_last("pc-lab");
    wait_part(&mut h, "Permitido");
    assert!(h.has("De sergio, en lab"), "{:?}", h.texts());
}

/// A file is imported over the control session, a rule written in the
/// editor blocks it for a group, and the coordinator explains it.
#[test]
fn lab_blocks_an_imported_list_with_a_rule() {
    let lab = Lab::start();
    let mut h = open(&lab, Tab::Admin, Route::AddDnsList, "Desde un archivo");
    *h.platform.picked.borrow_mut() = Some(Ok(acequia::backend::PickedText {
        name: "obra.txt".into(),
        content: b"uno.example\ndos.example\n".as_slice().into(),
    }));
    h.click("Desde un archivo");
    h.wait_for("obra.txt");
    h.click("Agregar lista");
    h.wait_for("Lista agregada. Ahora usala en una regla");

    let mut h = open(&lab, Tab::Admin, Route::DnsLists, "obra");
    wait_part(&mut h, "2 dominios");
    h.click("obra");
    h.wait_for("Usar en una regla nueva");
    h.click("Usar en una regla nueva");
    h.wait_for("Revisar y guardar");
    h.click("Agregar");
    h.wait_for("sergio");
    h.click_last("sergio");
    h.click_part("Listo, 1");
    h.click("Siempre");
    h.click("Solo en horario");
    h.click("Listo");
    h.click("Revisar y guardar");
    h.wait_for("Revisar la regla");
    h.click("Guardar");
    h.wait_for("Regla guardada");

    let mut h = open(&lab, Tab::Admin, Route::DnsAdmin, "obra");
    assert!(
        h.has_part("Lunes a viernes, 8:00 a 20:00"),
        "{:?}",
        h.texts()
    );
    h.shot("lab-A17-reglas");
    h.click("¿Por qué se bloquea?");
    h.click("Elegir");
    h.wait_for("sergio");
    h.click_last("sergio");
    h.click("www.instagram.com");
    h.type_text("www.uno.example");
    h.click("Averiguar");
    h.wait_for("Reglas que lo nombran");
    h.shot("lab-A17-por-que");
}

/// Filtro DNS with what the lab's old group profile became, and Exit nodes
/// with none offered.
#[test]
fn lab_admin_dns_and_exit_nodes() {
    let lab = Lab::start();
    let _ = open(&lab, Tab::Admin, Route::DnsAdmin, "lists.example: ads.txt");
    let _ = open(
        &lab,
        Tab::Admin,
        Route::ExitNodes,
        "Ningún dispositivo ofrece salida",
    );
}

/// The phone's tunnel (another process on Android) goes down from its
/// notification and up again: M01 follows without input.
#[test]
fn lab_home_follows_the_tunnel_without_input() {
    use acequia_ipc::{Reply, Request};
    use std::time::Duration;

    let lab = Lab::start();
    let mut h = Harness::with_backend(phone(Some((Tab::Network, Route::Network))), lab.backend());
    crate::shows_in_time(&mut h, "Conectado", Duration::from_secs(10));
    assert!(matches!(lab.tell_phone(Request::Down), Ok(Reply::Done)));
    crate::shows_in_time(&mut h, "Desconectado", Duration::from_secs(3));
    assert!(matches!(lab.tell_phone(Request::Up), Ok(Reply::Done)));
    crate::shows_in_time(&mut h, "Conectado", Duration::from_secs(10));
}

/// A phone that never joined opens an invite link: its tunnel only starts
/// once "Unirme" asked for it, and J03 reaches J04 by itself once the
/// network is up, then the Red tab shows it connected. Turning it off
/// stops the tunnel; turning it on starts it again and turns the device
/// on there.
#[test]
fn lab_join_from_a_link_reaches_done() {
    use std::time::Duration;

    let lab = Lab::start();
    let (backend, link) = lab.fresh_phone();
    let mut opts = phone(None);
    opts.links.push(link);
    let mut h = Harness::with_backend(opts, backend);
    crate::shows_in_time(&mut h, "Unirme a Laboratorio", Duration::from_secs(10));
    h.platform
        .device_name
        .replace(Some("telefono-nuevo".to_owned()));
    h.click("Unirme a Laboratorio");
    crate::shows_in_time(&mut h, "telefono-nuevo", Duration::from_secs(3));
    h.click("Continuar");
    crate::shows_in_time(
        &mut h,
        "Falta un permiso del sistema",
        Duration::from_secs(3),
    );
    // MJ03 replaces J02 under the same button: press again until it goes.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while h.has("Falta un permiso del sistema") && std::time::Instant::now() < deadline {
        if h.has("Aceptar y continuar") {
            h.click("Aceptar y continuar");
        }
        h.wait(100);
    }
    crate::shows_in_time(&mut h, "Ya estás en Laboratorio", Duration::from_secs(30));
    h.click("Ver la red");
    crate::shows_in_time(&mut h, "Conectado", Duration::from_secs(10));

    h.click_toggle_of("telefono-nuevo");
    crate::shows_in_time(&mut h, "Desconectado", Duration::from_secs(10));
    h.wait(1_000);
    h.click_toggle_of("Desconectado");
    crate::shows_in_time(&mut h, "Conectado", Duration::from_secs(30));
}

/// A phone turned off and opened again shows its saved network as the
/// tunnel saved it, not as if it had none, before anything starts it.
#[test]
fn lab_a_reopened_phone_shows_its_network_while_off() {
    use std::time::Duration;

    let lab = Lab::start();
    let (backend, link) = lab.fresh_phone();
    let mut opts = phone(None);
    opts.links.push(link);
    let mut h = Harness::with_backend(opts, backend);
    crate::shows_in_time(&mut h, "Unirme a Laboratorio", Duration::from_secs(10));
    h.platform
        .device_name
        .replace(Some("telefono-nuevo".to_owned()));
    h.click("Unirme a Laboratorio");
    crate::shows_in_time(&mut h, "telefono-nuevo", Duration::from_secs(3));
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while !h.has("Ya estás en Laboratorio") && std::time::Instant::now() < deadline {
        for button in ["Continuar", "Aceptar y continuar"] {
            if h.has(button) {
                h.click(button);
            }
        }
        h.wait(100);
    }
    crate::shows_in_time(&mut h, "Ya estás en Laboratorio", Duration::from_secs(30));
    h.click("Ver la red");
    crate::shows_in_time(&mut h, "Conectado", Duration::from_secs(10));
    h.click_toggle_of("telefono-nuevo");
    crate::shows_in_time(&mut h, "Desconectado", Duration::from_secs(10));
    drop(h);

    let mut h = Harness::with_backend(phone(None), lab.reopen_phone());
    crate::shows_in_time(&mut h, "Desconectado", Duration::from_secs(10));
    assert!(h.has_part("Laboratorio"), "{:?}", h.texts());
    assert!(!h.has_part("Sin red activa"), "{:?}", h.texts());
}

/// A phone an administrator revokes says so: neither an expired session
/// nor a service that is down.
#[test]
fn lab_a_revoked_phone_says_it_was_removed() {
    use std::time::Duration;

    let lab = Lab::start();
    let mut h = Harness::with_backend(phone(None), lab.backend());
    crate::shows_in_time(&mut h, "Conectado", Duration::from_secs(10));
    lab.runtime
        .block_on(lab.coordinator.revoke_device(lab.phone.id))
        .expect("revoked");
    crate::shows_in_time(&mut h, "Dado de baja en la red", Duration::from_secs(10));
    assert!(
        h.has_part("Este equipo ya no es parte de"),
        "{:?}",
        h.texts()
    );
    assert!(!h.has_part("Servicio no disponible"), "{:?}", h.texts());
    h.click("Ver la red");
    assert!(h.has("Quitar de este equipo"), "{:?}", h.texts());
}
