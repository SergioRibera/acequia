//! No decorative Unicode in what the interface shows (design/UX.md,
//! "No decorative glyphs"): every string and character literal of the app
//! (screens, components, mock data, backend messages) and of these tests
//! may hold ASCII and Spanish letters only. Comments are not UI and are
//! not checked. `tests/screens.rs` checks the rendered texts of every
//! board the same way.

mod common;

use std::path::{Path, PathBuf};

use common::decorative;

/// String and character literals of a Rust source, with their line.
fn literals(source: &str) -> Vec<(usize, String)> {
    let chars: Vec<char> = source.chars().collect();
    let mut out = Vec::new();
    let mut line = 1;
    let mut i = 0;
    let at = |i: usize| chars.get(i).copied().unwrap_or('\0');
    while i < chars.len() {
        let c = at(i);
        match c {
            '\n' => {
                line += 1;
                i += 1;
            }
            '/' if at(i + 1) == '/' => {
                while i < chars.len() && at(i) != '\n' {
                    i += 1;
                }
            }
            '/' if at(i + 1) == '*' => {
                i += 2;
                while i < chars.len() && !(at(i) == '*' && at(i + 1) == '/') {
                    if at(i) == '\n' {
                        line += 1;
                    }
                    i += 1;
                }
                i += 2;
            }
            'r' if at(i + 1) == '"'
                || (at(i + 1) == '#' && !at(i.wrapping_sub(1)).is_alphanumeric()) =>
            {
                let mut j = i + 1;
                let mut hashes = 0;
                while at(j) == '#' {
                    hashes += 1;
                    j += 1;
                }
                if at(j) != '"' {
                    i += 1;
                    continue;
                }
                j += 1;
                let start = line;
                let mut text = String::new();
                loop {
                    if j >= chars.len() {
                        break;
                    }
                    if at(j) == '"' && (1..=hashes).all(|k| at(j + k) == '#') {
                        j += 1 + hashes;
                        break;
                    }
                    if at(j) == '\n' {
                        line += 1;
                    }
                    text.push(at(j));
                    j += 1;
                }
                out.push((start, text));
                i = j;
            }
            '"' => {
                let start = line;
                let mut text = String::new();
                let mut j = i + 1;
                while j < chars.len() && at(j) != '"' {
                    if at(j) == '\\' {
                        text.push(at(j));
                        j += 1;
                    }
                    if at(j) == '\n' {
                        line += 1;
                    }
                    text.push(at(j));
                    j += 1;
                }
                out.push((start, text));
                i = j + 1;
            }
            '\'' => {
                // A character literal ('x', '\n', 'é'); a lifetime has no
                // closing quote within three characters.
                let close = (2..=4).find(|k| at(i + k) == '\'' && at(i + 1) != '\'');
                match close {
                    Some(k) => {
                        out.push((line, chars[i + 1..i + k].iter().collect()));
                        i += k + 1;
                    }
                    None => i += 1,
                }
            }
            _ => i += 1,
        }
    }
    out
}

/// Resolves `\u{...}` escapes, so a glyph spelled as an escape is caught
/// too.
fn unescape(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("\\u{") {
        out.push_str(&rest[..at]);
        let after = &rest[at + 3..];
        match after
            .find('}')
            .and_then(|end| Some((end, u32::from_str_radix(&after[..end], 16).ok()?)))
            .and_then(|(end, code)| Some((end, char::from_u32(code)?)))
        {
            Some((end, c)) => {
                out.push(c);
                rest = &after[end + 1..];
            }
            None => {
                out.push_str("\\u{");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn ui_strings_hold_no_decorative_characters() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    sources(&root.join("src"), &mut files);
    sources(&root.join("tests"), &mut files);
    assert!(files.len() > 20, "found only {files:?}");
    let mut hits = Vec::new();
    // This file spells the refused glyphs as escapes to test the check.
    files.retain(|f| !f.ends_with("tests/glyphs.rs"));
    for file in &files {
        let source = std::fs::read_to_string(file).expect("readable source");
        for (line, text) in literals(&source) {
            if let Some(c) = decorative(&unescape(&text)) {
                hits.push(format!(
                    "{}:{line}: {c:?} (U+{:04X}) in {text:?}",
                    file.strip_prefix(root).unwrap_or(file).display(),
                    c as u32
                ));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "decorative characters:\n{}",
        hits.join("\n")
    );
}

#[test]
fn the_check_catches_every_decorative_family() {
    for glyph in [
        "a \u{00B7} b",
        "Siguiente \u{2192}",
        "\u{2022} item",
        "\u{2713} hecho",
        "\u{2715}",
        "Cargando\u{2026}",
        "\u{00AB}oficina\u{00BB}",
        "a \u{2014} b",
        "a \u{2013} b",
        "\u{201C}x\u{201D}",
        "\u{1F512}",
    ] {
        assert!(decorative(glyph).is_some(), "{glyph:?} passed");
    }
    assert_eq!(
        decorative("¿Querés unirte a Acme? ¡Listo! Ñandú, pingüino."),
        None
    );
    let found = literals("let a = \"x \u{2192}\"; // comment \u{2192}\nlet b = '\u{00B7}';");
    assert_eq!(found.len(), 2, "{found:?}");
}
