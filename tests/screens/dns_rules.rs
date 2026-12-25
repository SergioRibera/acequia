//! DNS rules: the list, the editor, its pickers, the review and why a name
//! is blocked.

use acequia::ui::nav::Route;

use super::{Harness, Opts, admin, both, dark, phone};

/// The board after `steps`, as a tray and as a phone in the dark.
fn walked(name: &str, start: &Opts, steps: impl Fn(&mut Harness)) {
    for (suffix, opts) in [
        ("", start.clone()),
        ("-telefono", dark(phone(start.clone()))),
    ] {
        let mut h = Harness::new(opts);
        steps(&mut h);
        h.shot(&format!("{name}{suffix}"));
    }
}

#[test]
fn the_list() {
    both(
        "R01-reglas",
        &admin(Route::DnsAdmin),
        |_| {},
        &["Redes en horario", "marketing", "Listas de bloqueo"],
    );
    both(
        "R02-reglas-vacio",
        &admin(Route::DnsAdmin),
        |b| b.with_world(|w| w.dns_rules_empty()),
        &["Nada se bloquea todavía", "Nueva regla"],
    );
}

#[test]
fn the_editor() {
    let start = admin(Route::DnsAdmin);
    walked("R03-regla", &start, |h| h.click("Redes en horario"));
    walked("R04-regla-errores", &start, |h| {
        h.click_header_action();
        h.click("Revisar y guardar");
    });
    walked("R05-revisar", &start, |h| {
        h.click("Redes en horario");
        h.click("Permitir");
        h.click("Revisar y guardar");
        assert!(h.has("Revisar la regla"), "{:?}", h.texts());
    });
}

#[test]
fn the_pickers() {
    let start = admin(Route::DnsAdmin);
    let open = |h: &mut Harness, field: &str| {
        h.click("Redes en horario");
        h.reveal(field);
        h.click(field);
    };
    walked("R06-cuando", &start, |h| {
        open(h, "Lunes a viernes, 9:00 a 18:00");
    });
    walked("R07-zona", &start, |h| {
        open(h, "Lunes a viernes, 9:00 a 18:00");
        h.click("America/La Paz");
    });
    walked("R08-hasta", &start, |h| {
        open(h, "Sin vencimiento");
        h.click("Una fecha");
    });
    walked("R09-listas", &start, |h| {
        open(h, "Redes sociales");
    });
    walked("R10-dominios", &start, |h| {
        open(h, "Ninguno");
        h.click("youtube.com");
        h.type_text("vimeo.com, tiktok.com");
        h.click("Agregar");
    });
}

#[test]
fn filter_lock() {
    walked(
        "R13-filtro-siempre-activo",
        &admin(Route::DnsFilterLock),
        |h| {
            h.click_toggle_of("Nadie puede apagar el filtro");
        },
    );
    walked("R14-filtro-para-un-grupo", &admin(Route::DnsAdmin), |h| {
        h.reveal("Filtro siempre activo");
        h.click("Filtro siempre activo");
        h.click_toggle_of("Nadie puede apagar el filtro");
        h.click("Guardar");
    });
}

#[test]
fn why_blocked() {
    walked("R11-por-que", &admin(Route::DnsExplain), |h| {
        h.click("Elegir");
        h.click("Buscar grupos, personas o dispositivos");
        h.type_text("lucia");
        h.click("lucia-mbp");
        h.click("www.instagram.com");
        h.type_text("www.instagram.com");
        h.click("Averiguar");
    });
    walked("R12-pedido", &admin(Route::Asks), |h| {
        h.click("cdn.segment.example");
    });
}
