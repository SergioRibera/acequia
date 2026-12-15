use std::collections::HashMap;

use acequia::ui::icons::{Icon, IconName};
use acequia::ui::theme::{FONTS, Palette};
use freya::prelude::*;
use freya_testing::TestingRunner;

fn app() -> impl IntoElement {
    rect()
        .expanded()
        .background(Palette::LIGHT.ground)
        .padding(16.)
        .spacing(8.)
        .font_family("Inter")
        .child(label().text("Conectado").font_size(16.).font_weight(FontWeight::SEMI_BOLD).color(Palette::LIGHT.ink))
        .child(label().text("acme.example 12 dispositivos").font_size(13.).color(Palette::LIGHT.ink_muted))
        .child(Icon::new(IconName::Power, 22., Palette::LIGHT.status_connected))
        .child(Icon::new(IconName::Network, 20., Palette::LIGHT.accent_ink))
}

#[test]
fn smoke() {
    let (mut t, ()) = TestingRunner::new(app, (400., 320.).into(), |_| {}, 2.);
    for (name, bytes) in FONTS {
        t.set_fonts(HashMap::from([(name, bytes)]));
    }
    t.set_default_fonts(&["Inter".into()]);
    t.sync_and_update();
    t.render_to_file(std::env::var("SMOKE_OUT").unwrap_or_else(|_| "smoke.png".into()));
}
