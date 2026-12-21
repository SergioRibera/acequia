//! Phone behaviour: bottom sheets dragged like Material sheets and the
//! on-screen keyboard keeping the field being typed in visible.

use acequia::backend::mock::{DemoNetwork, Scenario};
use acequia::ui::nav::{Route, Tab};
use acequia::ui::theme::{FormFactor, Insets};

use super::{Harness, opts};

const TITLE: &str = "Redes en este equipo";

fn phone(scenario: Scenario, start: Option<(Tab, Route)>) -> super::common::Opts {
    let mut o = opts(scenario, start);
    o.form = FormFactor::Phone;
    o
}

/// The switcher sheet with `networks` saved.
fn switcher(networks: &[DemoNetwork]) -> Harness {
    let networks = networks.to_vec();
    let mut h = Harness::with(phone(Scenario::Member, None), move |b| {
        b.with_world(|w| w.networks(&networks, Some(DemoNetwork::Trabajo)));
    });
    h.click("Trabajo");
    assert!(h.has(TITLE), "{:?}", h.texts());
    h
}

fn title_y(h: &mut Harness) -> f64 {
    h.position(TITLE).1
}

#[test]
fn a_short_sheet_moves_snaps_back_and_closes_when_dragged_down() {
    let mut h = switcher(&[DemoNetwork::Trabajo, DemoNetwork::Cliente]);
    let rest = title_y(&mut h);
    let x = h.position(TITLE).0;

    // Content that fits does not expand when dragged up.
    h.drag_touch((x, rest), -150., 10, 16);
    h.wait(400);
    assert!(
        (title_y(&mut h) - rest).abs() < 2.,
        "a short sheet expanded"
    );

    // A slow, short drag moves it and it settles back.
    h.drag_touch((x, rest), 60., 10, 30);
    h.wait(400);
    assert!(
        (title_y(&mut h) - rest).abs() < 2.,
        "the sheet did not settle back"
    );

    // Dragged most of the way down, it closes.
    h.drag_touch((x, rest), 500., 10, 30);
    h.wait(500);
    assert!(!h.has(TITLE), "the sheet stayed open: {:?}", h.texts());
}

#[test]
fn a_fling_down_closes_a_sheet() {
    let mut h = switcher(&[DemoNetwork::Trabajo, DemoNetwork::Cliente]);
    let (x, y) = h.position(TITLE);
    h.drag_touch((x, y), 80., 4, 8);
    h.wait(500);
    assert!(!h.has(TITLE), "a fling did not close the sheet");
}

#[test]
fn a_tall_sheet_peeks_expands_and_collapses() {
    let mut h = switcher(&[
        DemoNetwork::Trabajo,
        DemoNetwork::Cliente,
        DemoNetwork::Estudio,
        DemoNetwork::Laboratorio,
        DemoNetwork::ViejoTrabajo,
    ]);
    let peek = title_y(&mut h);
    // Collapsed at 60 % of the 844 px window.
    assert!(peek > 336., "tall content did not peek: {peek}");

    h.drag_touch((195., peek), -300., 10, 30);
    h.wait(400);
    let expanded = title_y(&mut h);
    assert!(
        expanded < peek - 40.,
        "the sheet did not expand: {expanded}"
    );
    // Expanded, the whole list fits above the home indicator.
    let (_, last) = h.position("Administrar redes");
    assert!(last < 844. - 28. - 12., "the list is still cut: {last}");
    // Never over the status bar.
    assert!(
        expanded > 44.,
        "the sheet covered the status bar: {expanded}"
    );

    // A drag down from the expanded sheet collapses it, not closes it.
    h.drag_touch((195., expanded), 200., 10, 30);
    h.wait(400);
    assert!((title_y(&mut h) - peek).abs() < 2., "did not collapse back");
}

#[test]
fn an_expanded_sheet_scrolls_its_content_and_hands_the_drag_back() {
    let mut h = switcher(&DemoNetwork::TEN);
    let peek = title_y(&mut h);
    h.drag_touch((195., peek), -294., 10, 30);
    h.wait(400);
    let expanded = title_y(&mut h);
    assert!(
        expanded < 120.,
        "a list taller than the window did not expand: {expanded}"
    );

    // Up again: the sheet is full, so the list scrolls.
    h.drag_touch((195., 600.), -80., 20, 110);
    h.wait(400);
    let scrolled = title_y(&mut h);
    assert!(
        scrolled < expanded - 60.,
        "the list did not scroll: {scrolled} from {expanded}"
    );

    // Down by as much: the list comes back to its top, the sheet stays.
    h.drag_touch((195., 400.), 80., 20, 110);
    h.wait(400);
    assert!(
        (title_y(&mut h) - expanded).abs() < 2.,
        "the drag moved the sheet too early"
    );

    // Down again: now the sheet follows and collapses.
    h.drag_touch((195., 400.), 250., 10, 30);
    h.wait(400);
    assert!(
        (title_y(&mut h) - peek).abs() < 2.,
        "the sheet did not collapse"
    );
}

#[test]
fn a_tap_on_the_scrim_closes_a_sheet() {
    let mut h = switcher(&[DemoNetwork::Trabajo, DemoNetwork::Cliente]);
    h.click_at(195., 200.);
    h.wait(500);
    assert!(!h.has(TITLE));
}

#[test]
fn the_keyboard_hides_the_tab_bar() {
    let mut h = Harness::new(phone(Scenario::Member, None));
    assert!(h.has("Ajustes"));
    h.click("Buscar dispositivos");
    h.set_insets(Insets {
        keyboard: 300.,
        ..h.insets
    });
    assert!(!h.has("Ajustes"), "the tab bar stayed over the keyboard");
    h.set_insets(h.insets);
    assert!(h.has("Ajustes"), "the tab bar did not come back");
}

#[test]
fn the_keyboard_lifts_the_field_being_typed_in() {
    let mut h = Harness::new(phone(
        Scenario::Admin,
        Some((Tab::Admin, Route::NewProvider)),
    ));
    let (x, label) = h.position("Client secret");
    // The secret's input sits under its label.
    h.click_at(x, label + 30.);
    let keyboard = 520.;
    h.set_insets(Insets {
        keyboard,
        ..h.insets
    });
    h.wait(100);
    let (_, label) = h.position("Client secret");
    assert!(
        label + 30. + 22. <= 844. - f64::from(keyboard),
        "the field stays under the keyboard: label at {label}"
    );
}

#[test]
fn closing_the_keyboard_leaves_the_field() {
    let mut h = Harness::new(phone(Scenario::Member, None));
    h.click("Buscar dispositivos");
    h.set_insets(Insets {
        keyboard: 300.,
        ..h.insets
    });
    // The back gesture hides the keyboard without touching the field.
    h.set_insets(h.insets);
    h.wait(50);
    h.type_text("zq");
    assert!(
        !h.has("zq"),
        "the field kept the focus after the keyboard closed"
    );
}
