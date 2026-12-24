//! Asking for a device (M12) or a blocked name (M14), with its
//! confirmation, and the inbox of whoever runs the network.

use acequia::backend::mock::{MockConfig, Scenario};
use acequia::backend::{AskState, DeviceId, DnsRule};
use acequia::ui::nav::{Route, Tab};
use acequia::ui::theme::FormFactor;

use super::{Harness, Opts};

fn at(scenario: Scenario, tab: Tab, start: Route) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(scenario).as_service(),
        start: Some((tab, start)),
        ..Opts::default()
    }
}

fn mine(h: &Harness) -> Vec<acequia::backend::Ask> {
    let mut asks = Vec::new();
    h.backend.with_world(|w| asks = w.asks());
    asks.retain(|ask| ask.author.label() == "sergio");
    asks
}

/// Nothing is sent before the confirmation; afterwards the screen says it
/// was asked, and it is in "Mis pedidos".
#[test]
fn ask_for_a_device() {
    let mut h = Harness::new(at(Scenario::Member, Tab::Network, Route::Peer(DeviceId(6))));
    h.click("Pedir acceso");
    assert!(h.has("¿Pedir acceso a printer-3f?"), "{:?}", h.texts());
    assert!(h.has_part("van a ver tu nombre"), "{:?}", h.texts());
    h.shot("M12-pedir-acceso");
    assert_eq!(mine(&h), []);
    h.click("Cancelar");
    assert!(!h.has("¿Pedir acceso a printer-3f?"), "{:?}", h.texts());
    assert_eq!(mine(&h), []);

    h.click("Pedir acceso");
    h.click("Por ejemplo, lo usa la web del banco");
    h.type_text("Imprimir remitos");
    h.click("Enviar pedido");
    assert!(
        h.has("Pedido enviado a quien administra la red"),
        "{:?}",
        h.texts()
    );
    assert!(h.has("Ya lo pediste"), "{:?}", h.texts());
    assert!(!h.has("Pedir acceso"), "{:?}", h.texts());
    h.shot("M12-ya-pedido");
    let asks = mine(&h);
    assert_eq!(asks.len(), 1);
    assert_eq!(asks[0].note, "Imprimir remitos");

    h.click_last("Ver");
    assert!(h.has("Mis pedidos"), "{:?}", h.texts());
    assert!(h.has("printer-3f"), "{:?}", h.texts());
    assert!(h.has("Sin responder"), "{:?}", h.texts());
    h.shot("mis-pedidos");
}

/// The same on a phone, as a sheet, for a blocked name.
#[test]
fn ask_for_a_blocked_name_on_a_phone() {
    let mut opts = at(Scenario::Member, Tab::Dns, Route::Dns);
    opts.form = FormFactor::Phone;
    let mut h = Harness::new(opts);
    h.click("ads.tracker.example");
    assert!(
        h.has("¿Pedir que habiliten ads.tracker.example?"),
        "{:?}",
        h.texts()
    );
    h.shot("M14-pedir-dominio");
    h.click("Enviar pedido");
    assert_eq!(mine(&h).len(), 1);
    assert!(h.has_part("Ya lo pediste"), "{:?}", h.texts());
    // Asked already: the row asks no more.
    h.click("ads.tracker.example");
    assert!(
        !h.has("¿Pedir que habiliten ads.tracker.example?"),
        "{:?}",
        h.texts()
    );
}

#[test]
fn nothing_asked_yet() {
    let mut h = Harness::new(at(Scenario::Member, Tab::Settings, Route::MyAsks));
    assert!(h.has("No pediste nada"), "{:?}", h.texts());
    h.shot("mis-pedidos-vacio");
}

/// The inbox leads to a rule with both sides filled in.
#[test]
fn an_administrator_writes_the_rule_and_closes_the_ask() {
    let mut h = Harness::new(at(Scenario::Admin, Tab::Admin, Route::Admin));
    h.click("Pedidos de miembros");
    assert!(h.has("printer-3f"), "{:?}", h.texts());
    assert!(!h.has("ads.example"), "{:?}", h.texts());
    h.shot("pedidos");
    h.click("printer-3f");
    assert!(h.has("Pedido de lucia"), "{:?}", h.texts());
    assert!(h.has("Imprimo los remitos desde casa"), "{:?}", h.texts());
    h.shot("pedido-dispositivo");
    h.click("Crear regla");
    assert!(h.has("lucia"), "{:?}", h.texts());
    assert!(h.has("printer-3f"), "{:?}", h.texts());
    h.shot("pedido-regla");
}

/// Marking it done needs nothing else.
#[test]
fn an_ask_is_marked_done() {
    let mut h = Harness::new(at(Scenario::Admin, Tab::Admin, Route::Asks));
    h.click("printer-3f");
    h.click("Marcar resuelto");
    assert!(
        h.has("Pedido resuelto. Le avisamos a quien lo pidió"),
        "{:?}",
        h.texts()
    );
    assert!(!h.has("printer-3f"), "{:?}", h.texts());
    h.click("Respondidos");
    h.wait_for("printer-3f");
    h.shot("pedidos-respondidos");
}

fn rules(h: &Harness) -> Vec<DnsRule> {
    let mut rules = Vec::new();
    h.backend.with_world(|w| rules = w.dns_rules());
    rules
}

/// A name is allowed in one step, by default for that person and for a
/// while.
#[test]
fn a_name_is_allowed_for_a_while() {
    let mut h = Harness::new(at(Scenario::SoleAdmin, Tab::Admin, Route::Asks));
    h.click("cdn.segment.example");
    assert!(
        h.has("Lo bloquea Sin anuncios, por la lista Publicidad y rastreo."),
        "{:?}",
        h.texts()
    );
    h.shot("pedido-dominio");
    h.click("1 hora");
    h.click("Permitir hasta las 16:00");
    let mut asks = Vec::new();
    h.backend.with_world(|w| asks = w.asks());
    assert!(
        asks.iter()
            .any(|a| a.subject.name() == "cdn.segment.example" && a.state == AskState::Granted),
        "{asks:?}"
    );
    let rule = rules(&h).pop().expect("the rule");
    assert_eq!(rule.form.name, "ana: cdn.segment.example");
    assert_eq!(rule.form.who.any_of[0].label(), "ana");
    assert_eq!(rule.form.names, ["cdn.segment.example"]);
    assert!(rule.form.until.is_some() && rule.active);
}

#[test]
fn a_name_is_allowed_for_the_group() {
    let mut h = Harness::new(at(Scenario::SoleAdmin, Tab::Admin, Route::Asks));
    h.click("cdn.segment.example");
    h.reveal("A todo el grupo devs");
    h.click("A todo el grupo devs");
    h.click_last("Permitir");
    let rule = rules(&h).pop().expect("the rule");
    assert_eq!(rule.form.who.any_of[0].label(), "devs");
    assert_eq!(rule.form.until, None);
}

/// With a second administrator the rule waits and the ask stays open.
#[test]
fn a_permission_waits_for_another_administrator() {
    let mut h = Harness::new(at(Scenario::Admin, Tab::Admin, Route::Asks));
    let before = rules(&h).len();
    h.click("cdn.segment.example");
    h.reveal("Solo a ana, siempre");
    h.click("Solo a ana, siempre");
    h.click_last("Permitir");
    assert!(
        h.has("El cambio espera aprobación. El pedido sigue abierto"),
        "{:?}",
        h.texts()
    );
    let mut asks = Vec::new();
    h.backend.with_world(|w| asks = w.asks());
    assert!(
        asks.iter()
            .any(|a| a.subject.name() == "cdn.segment.example" && a.state == AskState::Pending),
        "{asks:?}"
    );
    assert_eq!(rules(&h).len(), before);
}

#[test]
fn an_ask_is_refused_with_a_reason() {
    let mut h = Harness::new(at(Scenario::Admin, Tab::Admin, Route::Asks));
    h.click("cdn.segment.example");
    h.click("Rechazar");
    assert!(h.has("¿Rechazar este pedido?"), "{:?}", h.texts());
    h.shot("pedido-rechazar");
    h.click_last("Rechazar");
    assert!(
        h.has("Pedido rechazado. Le avisamos a quien lo pidió"),
        "{:?}",
        h.texts()
    );
}

/// Auditors read the asks and answer none.
#[test]
fn auditors_only_read() {
    let mut h = Harness::new(at(Scenario::Auditor, Tab::Admin, Route::Asks));
    h.click("printer-3f");
    assert!(h.has("Imprimo los remitos desde casa"), "{:?}", h.texts());
    assert!(!h.has("Marcar resuelto"), "{:?}", h.texts());
    assert!(!h.has("Crear regla"), "{:?}", h.texts());
}
