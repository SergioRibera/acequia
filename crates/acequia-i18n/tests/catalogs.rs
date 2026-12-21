//! Both catalogs parse, define the same messages and read the same
//! variables in each.

use acequia_i18n::{Arg, Lang, catalog, format_in, set_thread_language, t};

#[test]
fn catalogs_parse_and_define_each_message_once() {
    for lang in Lang::ALL {
        let (_, problems) = catalog::messages(lang);
        assert!(problems.is_empty(), "{lang}: {problems:#?}");
    }
}

#[test]
fn every_message_exists_in_every_language_with_the_same_variables() {
    let (en, _) = catalog::messages(Lang::En);
    let (es, _) = catalog::messages(Lang::Es);
    let only_in_english: Vec<_> = en.keys().filter(|k| !es.contains_key(*k)).collect();
    let only_in_spanish: Vec<_> = es.keys().filter(|k| !en.contains_key(*k)).collect();
    assert!(
        only_in_english.is_empty(),
        "missing in es: {only_in_english:#?}"
    );
    assert!(
        only_in_spanish.is_empty(),
        "missing in en: {only_in_spanish:#?}"
    );
    let differ: Vec<_> = en
        .iter()
        .filter(|(k, vars)| es.get(*k) != Some(vars))
        .map(|(k, vars)| (k, vars, es.get(k)))
        .collect();
    assert!(differ.is_empty(), "variables differ: {differ:#?}");
}

#[test]
fn plurals_and_languages_resolve() {
    assert_eq!(
        format_in(Lang::Es, "month-short", &[("month", Arg::number(12.))]),
        "dic."
    );
    set_thread_language(Some(Lang::En));
    assert_eq!(t!("month-short", month = 1_u32), "Jan");
    set_thread_language(Some(Lang::Es));
    assert_eq!(t!("month-short", month = 9_u8), "sept.");
    assert_eq!(t!("no-such-message"), "no-such-message");
    set_thread_language(None);
}

#[test]
fn languages_are_negotiated_with_english_as_the_fallback() {
    assert_eq!(Lang::negotiate(["fr-FR", "es-AR", "en"]), Lang::Es);
    assert_eq!(Lang::negotiate(["es_ES.UTF-8"]), Lang::Es);
    assert_eq!(Lang::negotiate(["de"]), Lang::En);
    assert_eq!(Lang::negotiate(Vec::<String>::new()), Lang::En);
}
