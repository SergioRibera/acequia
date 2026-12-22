//! Key screens at the system's largest text size (200 %, Android's
//! largest font scale) and at 130 %, phone and tray: nothing is cut by
//! the box holding it, and the screen still shows what defines it.
//! Rendered into `text-200/` and `text-130/` for review.

use acequia::backend::DeviceId;
use acequia::backend::mock::{MockConfig, Scenario};
use acequia::ui::nav::{Route, Tab};
use acequia::ui::theme::FormFactor;

use super::common::{Harness, Opts};

fn at(scenario: Scenario, form: FormFactor, start: Option<(Tab, Route)>, scale: f32) -> Opts {
    Opts {
        mock: MockConfig::default().scenario(scenario),
        form,
        start,
        scale: 2.,
        text_scale: scale,
        ..Opts::default()
    }
}

fn check(name: &str, opts: Opts, expect: &[&str]) {
    let percent = (opts.text_scale * 100.).round();
    let mut h = Harness::new(opts);
    for text in expect {
        assert!(
            h.has_part(text),
            "{name} at {percent} %: {text} missing; on screen: {:?}",
            h.texts()
        );
    }
    let clipped = h.clipped_texts();
    assert!(
        clipped.is_empty(),
        "{name} at {percent} %: texts cut by their box: {clipped:?}"
    );
    h.shot(&format!("text-{percent}/{name}"));
}

/// A screen to check: name, who, where it starts and what it must show.
type Screen = (
    &'static str,
    Scenario,
    Option<(Tab, Route)>,
    &'static [&'static str],
);

fn key_screens(form: FormFactor, suffix: &str, scale: f32) {
    let screens: [Screen; 7] = [
        ("home", Scenario::Member, None, &["Conectado"]),
        (
            "peer",
            Scenario::Member,
            Some((Tab::Network, Route::Peer(DeviceId(3)))),
            &["pixel-sergio"],
        ),
        (
            "dns",
            Scenario::Member,
            Some((Tab::Dns, Route::Dns)),
            &["DNS"],
        ),
        (
            "settings",
            Scenario::Member,
            Some((Tab::Settings, Route::Settings)),
            &["Tema"],
        ),
        (
            "rules",
            Scenario::Admin,
            Some((Tab::Admin, Route::Rules)),
            &["Reglas"],
        ),
        ("onboarding", Scenario::Onboarding, None, &["acequia"]),
        (
            "invite",
            Scenario::Admin,
            Some((Tab::Admin, Route::NewInvite)),
            &["Nueva invitación"],
        ),
    ];
    for (name, scenario, start, expect) in screens {
        check(
            &format!("{name}-{suffix}"),
            at(scenario, form, start, scale),
            expect,
        );
    }
}

#[test]
fn phone_screens_at_200_percent_text() {
    key_screens(FormFactor::Phone, "phone", 2.);
}

#[test]
fn tray_screens_at_200_percent_text() {
    key_screens(FormFactor::Tray, "tray", 2.);
}

#[test]
fn phone_screens_at_130_percent_text() {
    key_screens(FormFactor::Phone, "phone", 1.3);
}
