//! Block lists: adding, the form and one list.

use acequia::backend::mock::MockBackend;
use acequia::backend::{DnsListId, DnsListProblem, PickedText};
use acequia::ui::nav::Route;
use acequia::ui::screens::dns_lists::ListStart;

use super::{Harness, admin, both};

fn list(name: &str) -> DnsListId {
    let mut id = None;
    MockBackend::new(admin(Route::DnsLists).mock).with_world(|w| id = w.dns_list_id(name));
    id.expect("a demo list")
}

fn file() -> PickedText {
    PickedText {
        name: "oficina.txt".into(),
        content: b"uno.example\ndos.example\n".as_slice().into(),
    }
}

#[test]
fn lists() {
    both(
        "L01-listas",
        &admin(Route::DnsLists),
        |_| {},
        &["Listas de bloqueo", "Bloqueos de la oficina", "Sin usar"],
    );
    both(
        "L02-listas-vacio",
        &admin(Route::DnsLists),
        |b| b.with_world(|w| w.dns_lists_empty()),
        &["Todavía no hay listas", "Agregar lista"],
    );
    both(
        "L03-agregar",
        &admin(Route::AddDnsList),
        |_| {},
        &["Desde una dirección", "Desde un archivo", "Agregada"],
    );
}

#[test]
fn form() {
    both(
        "L04-lista-publica",
        &admin(Route::DnsListForm(ListStart::Preset("tiktok"))),
        |_| {},
        &["Lista nueva", "Licencia", "Avisar cuando bloquea"],
    );
    both(
        "L05-lista-direccion",
        &admin(Route::DnsListForm(ListStart::Url)),
        |_| {},
        &["Dirección", "Adblock", "Un dominio por línea"],
    );
    both(
        "L06-lista-archivo",
        &admin(Route::DnsListForm(ListStart::File(file()))),
        |_| {},
        &["oficina.txt", "Elegir otro archivo"],
    );
}

#[test]
fn one_list() {
    both(
        "L07-lista",
        &admin(Route::DnsList(list("Redes sociales"))),
        |_| {},
        &["No se usan en las computadoras", "Actualizar ahora"],
    );
    both(
        "L08-lista-con-problema",
        &admin(Route::DnsList(list("Amenazas"))),
        |b| b.with_world(|w| w.dns_list_failing("Amenazas", DnsListProblem::Unreachable)),
        &["No se pudo descargar", "última versión que funcionó"],
    );
    let mut h = Harness::new(admin(Route::DnsList(list("Bloqueos de la oficina"))));
    h.click("Eliminar lista");
    assert!(
        h.has("¿Eliminar Bloqueos de la oficina?"),
        "{:?}",
        h.texts()
    );
    h.shot("L09-lista-eliminar");
}
