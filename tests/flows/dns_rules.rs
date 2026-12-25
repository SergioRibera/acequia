//! DNS rules: writing one, its hours and its end, turning it on and off,
//! and why a name is blocked.

use acequia::backend::mock::{MockConfig, Scenario};
use acequia::backend::{DnsRule, Effect};
use acequia::ui::nav::{Route, Tab};

use super::{Harness, Opts};

fn at(scenario: Scenario, route: Route) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(scenario).as_service(),
        start: Some((Tab::Admin, route)),
        ..Opts::default()
    }
}

fn admin(route: Route) -> Harness {
    Harness::new(at(Scenario::SoleAdmin, route))
}

fn rules(h: &Harness) -> Vec<DnsRule> {
    let mut rules = Vec::new();
    h.backend.with_world(|w| rules = w.dns_rules());
    rules
}

fn named(h: &Harness, name: &str) -> DnsRule {
    rules(h)
        .into_iter()
        .find(|rule| rule.form.name == name)
        .unwrap_or_else(|| panic!("no rule {name}"))
}

/// From nothing to a rule in force, through every picker.
#[test]
fn a_rule_is_written() {
    let mut h = admin(Route::DnsAdmin);
    h.click_header_action();
    h.click("Revisar y guardar");
    for wrong in [
        "Ponele un nombre",
        "Elegí a quién se aplica.",
        "Elegí una lista o escribí un dominio.",
    ] {
        assert!(h.has(wrong), "{wrong}: {:?}", h.texts());
    }
    h.click("Redes en horario");
    h.type_text("Videos");
    h.click("Agregar");
    h.click("devs");
    h.click_part("Listo, 1");
    h.reveal("Ninguno");
    h.click("Ninguno");
    h.click("youtube.com");
    h.type_text("https://www.YouTube.com/watch, vimeo.com");
    h.click("Listo");
    assert!(h.has("vimeo.com, www.youtube.com"), "{:?}", h.texts());
    h.reveal("Avisar al bloquear");
    h.click_toggle_of("Avisar al bloquear");
    h.shot("dns-rule-notify");
    h.reveal("Siempre");
    h.click("Siempre");
    h.click("Solo en horario");
    h.click("Listo");
    assert!(h.has("Activa ahora, hasta las 20:00"), "{:?}", h.texts());
    h.reveal("Sin vencimiento");
    h.click("Sin vencimiento");
    h.click("7 días");
    h.click("Listo");
    assert!(h.has("el 30 de diciembre a las 15:00"), "{:?}", h.texts());
    h.click("Revisar y guardar");
    assert!(h.has("Revisar la regla"), "{:?}", h.texts());
    h.click("Guardar");
    assert!(h.has("Regla guardada"), "{:?}", h.texts());
    let rule = named(&h, "Videos");
    assert_eq!(rule.form.effect, Effect::Block);
    assert_eq!(rule.form.names, ["vimeo.com", "www.youtube.com"]);
    let hours = rule.form.schedule.expect("hours");
    assert_eq!(hours.zone, "America/La_Paz");
    assert!(rule.form.until.is_some());
    assert!(rule.form.tell);
    assert!(
        rules(&h)
            .iter()
            .all(|one| !one.form.tell || one.id == rule.id)
    );
}

/// What is no name is told and nothing of what was pasted is lost.
#[test]
fn a_name_is_checked() {
    let mut h = admin(Route::PickDnsNames);
    h.click("youtube.com");
    h.type_text("vimeo.com, nada");
    h.click("Agregar");
    assert!(
        h.has("nada no es un dominio. Escribilo como youtube.com"),
        "{:?}",
        h.texts()
    );
    assert!(!h.has("vimeo.com"), "{:?}", h.texts());
}

/// The zone is one the coordinator knows, found by its city.
#[test]
fn the_zone_is_searched() {
    let mut h = admin(Route::DnsAdmin);
    h.click("Redes en horario");
    h.reveal("Lunes a viernes, 9:00 a 18:00");
    h.click("Lunes a viernes, 9:00 a 18:00");
    h.click("America/La Paz");
    h.click("Buscar ciudad o zona");
    h.type_text("madrid");
    h.click("Europe/Madrid");
    assert!(h.has("Europe/Madrid"), "{:?}", h.texts());
    // 20:00 in Madrid: the hours are over there.
    assert!(h.has("Empieza mañana a las 9:00"), "{:?}", h.texts());
}

#[test]
fn a_rule_is_turned_off() {
    let mut h = admin(Route::DnsAdmin);
    h.click_toggle_of("Redes en horario");
    assert!(h.has("Regla apagada"), "{:?}", h.texts());
    assert!(!named(&h, "Redes en horario").active);
}

/// One that ended asks for another end: turning it on again as it was
/// would do nothing.
#[test]
fn an_expired_rule_opens_without_its_end() {
    let mut h = admin(Route::DnsAdmin);
    assert!(h.has("Venció ayer a las 19:00"), "{:?}", h.texts());
    h.reveal("Prueba de anuncios");
    h.click_toggle_of("Prueba de anuncios");
    assert!(h.has("Sin vencimiento"), "{:?}", h.texts());
    h.click("Revisar y guardar");
    h.click("Guardar");
    assert!(named(&h, "Prueba de anuncios").active);
}

#[test]
fn a_rule_is_deleted_after_confirming() {
    let mut h = admin(Route::DnsAdmin);
    let before = rules(&h).len();
    h.click("Redes en horario");
    h.reveal("Borrar regla");
    h.click("Borrar regla");
    assert!(h.has("¿Eliminar Redes en horario?"), "{:?}", h.texts());
    h.click_last("Borrar regla");
    assert!(h.has("Regla eliminada"), "{:?}", h.texts());
    assert_eq!(rules(&h).len(), before - 1);
}

/// With a second administrator nothing changes until they approve.
#[test]
fn a_rule_waits_for_another_administrator() {
    let mut h = Harness::new(at(Scenario::Admin, Route::DnsAdmin));
    h.click("Redes en horario");
    h.click("Permitir");
    h.click("Revisar y guardar");
    assert!(
        h.has_part("Otra persona tiene que aprobarla."),
        "{:?}",
        h.texts()
    );
    h.click("Enviar para aprobación");
    assert!(h.has("Solicitud enviada a lucia"), "{:?}", h.texts());
    assert_eq!(named(&h, "Redes en horario").form.effect, Effect::Block);
}

/// Auditors read every rule and change none.
#[test]
fn auditors_only_read() {
    let mut h = Harness::new(at(Scenario::Auditor, Route::DnsAdmin));
    h.click("Redes en horario");
    assert!(
        h.has("Solo quienes administran la red cambian las reglas."),
        "{:?}",
        h.texts()
    );
    assert!(!h.has("Revisar y guardar"), "{:?}", h.texts());
}

/// The rule that decides, the ones that lose, and a permission from there.
#[test]
fn a_block_is_explained_and_lifted() {
    let mut h = admin(Route::DnsExplain);
    h.click("Elegir");
    h.click("Buscar grupos, personas o dispositivos");
    h.type_text("lucia");
    h.click("lucia-mbp");
    h.click("www.instagram.com");
    h.type_text("www.instagram.com");
    h.click("Averiguar");
    assert!(h.has("Bloqueado hasta las 18:00"), "{:?}", h.texts());
    assert!(
        h.has("Redes en horario, por la lista Redes sociales"),
        "{:?}",
        h.texts()
    );
    for role in ["Gana", "No aplica"] {
        assert!(h.has(role), "{role}: {:?}", h.texts());
    }
    h.reveal("Permitir a lucia-mbp por un tiempo");
    h.click("Permitir a lucia-mbp por un tiempo");
    assert!(h.has("lucia-mbp: www.instagram.com"), "{:?}", h.texts());
    h.click("Revisar y guardar");
    h.click("Guardar");
    let rule = named(&h, "lucia-mbp: www.instagram.com");
    assert_eq!(rule.form.effect, Effect::Allow);
    assert!(rule.form.until.is_some());
}

/// People see until when something is blocked, and what is allowed to them.
#[test]
fn the_dns_tab_says_until_when() {
    let h = Harness::new(Opts {
        start: Some((Tab::Dns, Route::Dns)),
        ..at(Scenario::Member, Route::Dns)
    });
    assert!(h.has_part("hasta las 18:00"), "{:?}", h.texts());
    assert!(h.has("youtube.com"), "{:?}", h.texts());
    assert!(h.has("Hasta el viernes a las 18:00"), "{:?}", h.texts());
}

/// An owner keeps the filter on for a group, then for everyone.
#[test]
fn nobody_turns_the_filter_off() {
    let mut h = admin(Route::DnsAdmin);
    h.reveal("Filtro siempre activo");
    h.click("Filtro siempre activo");
    h.click_toggle_of("Nadie puede apagar el filtro");
    h.click("Guardar");
    assert!(h.has("Elegí a quién se aplica."), "{:?}", h.texts());
    h.click("Agregar");
    h.click("devs");
    h.click_part("Listo, 1");
    h.click("Guardar");
    assert!(h.has("El filtro queda siempre activo"), "{:?}", h.texts());
    h.reveal("Filtro siempre activo");
    assert!(h.has("Sí"), "{:?}", h.texts());

    // It opens as it was saved.
    h.click("Filtro siempre activo");
    assert!(h.has("devs"), "{:?}", h.texts());
}

/// Whoever is not an owner reads it.
#[test]
fn only_owners_change_the_filter_lock() {
    let mut h = Harness::new(at(Scenario::Auditor, Route::DnsFilterLock));
    assert!(h.has("Solo lectura"), "{:?}", h.texts());
    assert!(!h.has("Guardar"), "{:?}", h.texts());
    h.click_toggle_of("Nadie puede apagar el filtro");
    let mut on = true;
    h.backend
        .with_world(|w| on = w.dns_filter_lock().form.enabled);
    assert!(!on);
}
