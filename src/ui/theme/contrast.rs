//! WCAG 2.2 AA contrast of every text and control colour pair the
//! interface draws, in both themes, and the palette against the semantic
//! roles of `design/palette/tokens.json`.

use super::{Color, Palette};

/// Relative luminance (WCAG 2.2, sRGB).
fn luminance(c: Color) -> f64 {
    let channel = |v: u8| {
        let v = f64::from(v) / 255.;
        if v <= 0.040_45 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.0722f64.mul_add(
        channel(c.b()),
        0.2126f64.mul_add(channel(c.r()), 0.7152 * channel(c.g())),
    )
}

fn ratio(a: Color, b: Color) -> f64 {
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

/// Body text: 4.5:1.
const TEXT: f64 = 4.5;
/// Controls, focus rings, status marks and large text: 3:1.
const UI: f64 = 3.;

struct Pair {
    name: String,
    fg: Color,
    bg: Color,
    min: f64,
}

fn pair(fg: &str, bg: &str, colors: (Color, Color), min: f64) -> Pair {
    Pair {
        name: format!("{fg} on {bg}"),
        fg: colors.0,
        bg: colors.1,
        min,
    }
}

fn pairs(p: &Palette) -> Vec<Pair> {
    let mut out = Vec::new();
    let fills = [
        ("ground", p.ground),
        ("surface", p.surface),
        ("raised", p.raised),
        ("sunken", p.sunken),
        ("selection", p.selection),
        ("accent_subtle", p.accent_subtle),
    ];
    for (fg, color) in [
        ("ink", p.ink),
        ("ink_muted", p.ink_muted),
        ("ink_subtle", p.ink_subtle),
    ] {
        for (bg, fill) in fills {
            out.push(pair(fg, bg, (color, fill), TEXT));
        }
    }
    for (bg, fill) in &fills[..4] {
        out.push(pair("accent_ink", bg, (p.accent_ink, *fill), TEXT));
        for (fg, color) in [
            ("accent", p.accent),
            ("focus", p.focus),
            ("border_strong", p.border_strong),
            ("status_connected", p.status_connected),
            ("status_connecting", p.status_connecting),
            ("status_disconnected", p.status_disconnected),
            ("status_relay", p.status_relay),
            ("status_blocked", p.status_blocked),
        ] {
            out.push(pair(fg, bg, (color, *fill), UI));
        }
    }
    for (fg, bg, colors, min) in [
        ("on_accent", "accent", (p.on_accent, p.accent), TEXT),
        (
            "on_accent",
            "accent_hover",
            (p.on_accent, p.accent_hover),
            TEXT,
        ),
        (
            "accent_ink",
            "chip_hover",
            (p.accent_ink, p.chip_hover),
            TEXT,
        ),
        (
            "accent_ink",
            "chip_pressed",
            (p.accent_ink, p.chip_pressed),
            TEXT,
        ),
        ("on_danger", "danger", (p.on_danger, p.danger), TEXT),
        ("toast_ink", "toast", (p.toast_ink, p.toast), TEXT),
        ("toast_accent", "toast", (p.toast_accent, p.toast), TEXT),
        ("toast_danger", "toast", (p.toast_danger, p.toast), TEXT),
        (
            "dark warning",
            "toast",
            (Palette::DARK.warning, p.toast),
            TEXT,
        ),
        // The focus ring is drawn around a gap of the surface colour, so it
        // never touches the control (an accent button is the focus colour
        // in dark).
        ("focus", "focus gap", (p.focus, p.surface), UI),
    ] {
        out.push(pair(fg, bg, colors, min));
    }
    for (fg, color, bg, subtle) in [
        ("success", p.success, "success_subtle", p.success_subtle),
        ("warning", p.warning, "warning_subtle", p.warning_subtle),
        ("danger", p.danger, "danger_subtle", p.danger_subtle),
        ("info", p.info, "info_subtle", p.info_subtle),
    ] {
        out.push(pair(fg, bg, (color, subtle), TEXT));
        out.push(pair(fg, "surface", (color, p.surface), TEXT));
        out.push(pair("ink", bg, (p.ink, subtle), TEXT));
    }
    for (i, (fill, letter)) in p.tiles.iter().enumerate() {
        out.push(pair(
            "tile letter",
            &format!("tile {i}"),
            (*letter, *fill),
            TEXT,
        ));
    }
    out
}

#[test]
fn every_pair_meets_wcag_aa_in_both_themes() {
    let mut failing = Vec::new();
    for (theme, palette) in [("light", Palette::LIGHT), ("dark", Palette::DARK)] {
        for pair in pairs(&palette) {
            let r = ratio(pair.fg, pair.bg);
            if r < pair.min {
                failing.push(format!("{theme} {}: {r:.2} < {}", pair.name, pair.min));
            }
        }
    }
    assert!(failing.is_empty(), "{}", failing.join("\n"));
}

#[test]
fn ratios_match_the_wcag_examples() {
    let black = Color::from_rgb(0, 0, 0);
    let white = Color::from_rgb(255, 255, 255);
    assert!((ratio(black, white) - 21.).abs() < 1e-9);
    assert!((ratio(white, white) - 1.).abs() < 1e-9);
    // #767676 on white is the classic 4.54:1.
    let grey = Color::from_rgb(0x76, 0x76, 0x76);
    assert!((ratio(grey, white) - 4.54).abs() < 0.01);
}

fn hex(c: Color) -> String {
    format!("#{:02X}{:02X}{:02X}", c.r(), c.g(), c.b())
}

#[test]
fn the_palette_is_the_tokens() {
    let tokens: serde_json::Value =
        serde_json::from_str(include_str!("../../../design/palette/tokens.json"))
            .expect("tokens.json parses");
    for (theme, p) in [("light", Palette::LIGHT), ("dark", Palette::DARK)] {
        let roles = &tokens["semantic"][theme];
        for (role, color) in [
            ("ground", p.ground),
            ("surface", p.surface),
            ("raised", p.raised),
            ("sunken", p.sunken),
            ("border", p.border),
            ("border-strong", p.border_strong),
            ("ink", p.ink),
            ("ink-muted", p.ink_muted),
            ("ink-subtle", p.ink_subtle),
            ("accent", p.accent),
            ("accent-hover", p.accent_hover),
            ("on-accent", p.on_accent),
            ("accent-subtle", p.accent_subtle),
            ("accent-ink", p.accent_ink),
            ("focus", p.focus),
            ("selection", p.selection),
            ("status-connected", p.status_connected),
            ("status-connecting", p.status_connecting),
            ("status-disconnected", p.status_disconnected),
            ("status-relay", p.status_relay),
            ("status-blocked", p.status_blocked),
            ("success", p.success),
            ("warning", p.warning),
            ("danger", p.danger),
            ("on-danger", p.on_danger),
            ("info", p.info),
            ("success-subtle", p.success_subtle),
            ("warning-subtle", p.warning_subtle),
            ("danger-subtle", p.danger_subtle),
            ("info-subtle", p.info_subtle),
        ] {
            assert_eq!(
                roles[role].as_str(),
                Some(hex(color).as_str()),
                "{theme} {role}"
            );
        }
    }
    let report = tokens["contrast"].as_array().expect("contrast report");
    for row in report {
        assert_eq!(row["result"], "ok", "tokens.json reports {row}");
    }
}
