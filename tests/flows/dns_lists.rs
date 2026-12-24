//! Block lists: adding a public one, importing a file and asking from the notification of a blocked name.

use acequia::backend::mock::{MockConfig, Scenario};
use acequia::backend::{DnsList, DnsListSource, PickProblem, PickedText};
use acequia::ui::nav::{Route, Tab};

use super::{Harness, Opts};

fn at(scenario: Scenario, tab: Tab, start: Route) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(scenario).as_service(),
        start: Some((tab, start)),
        ..Opts::default()
    }
}

fn admin(route: Route) -> Opts {
    at(Scenario::SoleAdmin, Tab::Admin, route)
}

fn lists(h: &Harness) -> Vec<DnsList> {
    let mut lists = Vec::new();
    h.backend.with_world(|w| lists = w.dns_lists());
    lists
}

/// A public list needs a tap to choose it and another to add it.
#[test]
fn a_public_list_is_added() {
    let mut h = Harness::new(admin(Route::DnsLists));
    h.click_header_action();
    h.wait_for("Desde un archivo");
    h.click_part("sin romper páginas");
    h.click("Agregar lista");
    assert!(
        h.has("Lista agregada. Ahora usala en una regla"),
        "{:?}",
        h.texts()
    );
    let added = lists(&h).pop().expect("the list");
    assert!(matches!(&added.spec.source, DnsListSource::Url(url) if url.contains("light")));
    assert!(!added.spec.notify && added.spec.requests);
    // It is shown as added, and leads to the list, once the message that
    // covers it is gone.
    h.wait(10_000);
    h.click_header_action();
    h.wait_for("Desde un archivo");
    h.click_part("sin romper páginas");
    assert!(
        h.has("Ninguna regla la usa, así que no bloquea nada."),
        "{:?}",
        h.texts()
    );
}

/// Ads are blocked in silence unless the administrator says otherwise.
#[test]
fn ads_are_not_told_by_default() {
    let mut h = Harness::new(admin(Route::AddDnsList));
    h.click_part("sin romper páginas");
    assert!(
        h.has("Sin notificación. Quien mire lo bloqueado puede pedirlo."),
        "{:?}",
        h.texts()
    );
    h.click_toggle_of("Avisar cuando bloquea");
    assert!(h.has_part("aparecerían seguido"), "{:?}", h.texts());
}

#[test]
fn an_address_is_checked_before_sending() {
    let mut h = Harness::new(admin(Route::AddDnsList));
    let before = lists(&h).len();
    h.click("Desde una dirección");
    h.click("Agregar lista");
    assert!(h.has("Ponele un nombre"), "{:?}", h.texts());
    assert!(
        h.has("Escribí una dirección que empiece con https://"),
        "{:?}",
        h.texts()
    );
    assert_eq!(lists(&h).len(), before);
}

#[test]
fn a_file_is_imported() {
    let mut h = Harness::new(admin(Route::AddDnsList));
    // Backing out changes nothing; a problem is told.
    h.click("Desde un archivo");
    assert!(h.has("Desde una dirección"), "{:?}", h.texts());
    *h.platform.picked.borrow_mut() = Some(Err(PickProblem::TooLarge));
    h.click("Desde un archivo");
    assert!(h.has("El archivo pesa más de 16 MB"), "{:?}", h.texts());
    *h.platform.picked.borrow_mut() = Some(Ok(PickedText {
        name: "obra.txt".into(),
        content: b"uno.example\ndos.example\n".as_slice().into(),
    }));
    h.click("Desde un archivo");
    assert!(h.has("obra.txt"), "{:?}", h.texts());
    h.click("Agregar lista");
    let added = lists(&h).pop().expect("the list");
    assert_eq!((added.spec.name.as_str(), added.rules), ("obra", Some(2)));
}

#[test]
fn a_list_in_use_is_not_deleted() {
    let mut h = Harness::new(admin(Route::DnsLists));
    h.click("Amenazas");
    h.click("Eliminar lista");
    assert!(!h.has("¿Eliminar Amenazas?"), "{:?}", h.texts());
    let mut h = Harness::new(admin(Route::DnsLists));
    h.click("Bloqueos de la oficina");
    h.click("Eliminar lista");
    h.click_last("Eliminar lista");
    assert!(h.has("Lista eliminada"), "{:?}", h.texts());
    assert_eq!(lists(&h).len(), 3);
}

/// The notification's button asks for confirmation; nothing is sent by
/// the link alone.
#[test]
fn a_blocked_name_is_asked_for_from_its_notification() {
    let mut h = Harness::new(at(Scenario::Member, Tab::Network, Route::Network));
    h.open_link("acequia://dns/ask/www.facebook.com");
    assert!(
        h.has("¿Pedir que habiliten www.facebook.com?"),
        "{:?}",
        h.texts()
    );
    let mut asks = 0;
    h.backend.with_world(|w| asks = w.asks().len());
    h.click("Enviar pedido");
    let mut after = 0;
    h.backend.with_world(|w| after = w.asks().len());
    assert_eq!(after, asks + 1);
}

/// A link that is no name asks nothing.
#[test]
fn a_link_with_no_name_only_opens_the_tab() {
    let mut h = Harness::new(at(Scenario::Member, Tab::Network, Route::Network));
    h.open_link("acequia://dns/ask/no%20es%20un%20nombre");
    assert!(!h.has_part("¿Pedir que habiliten"), "{:?}", h.texts());
}

/// A list that takes no asks offers none, and says why it blocks.
#[test]
fn the_dns_tab_explains_the_list() {
    let h = Harness::new(at(Scenario::Member, Tab::Dns, Route::Dns));
    assert!(
        h.has("No se usan en las computadoras de la oficina"),
        "{:?}",
        h.texts()
    );
    assert!(h.has_part("Redes sociales"), "{:?}", h.texts());
}
