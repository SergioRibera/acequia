//! docs/ops/configuration.md lists exactly the keys `config.toml` accepts,
//! each with its environment variable.

use std::collections::BTreeSet;
use std::path::Path;

use acequia_service::config::{Config, ENV_PREFIX};
use serde_json::Value;

/// Dotted paths of every leaf of `value` (sections recurse, `None`s and
/// lists are leaves).
fn leaves(value: &Value, prefix: &str, out: &mut BTreeSet<String>) {
    let Value::Object(map) = value else { return };
    for (key, value) in map {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        if value.is_object() {
            leaves(value, &path, out);
        } else {
            out.insert(path);
        }
    }
}

/// Rows of the service table: the key and the environment column.
fn documented() -> Vec<(String, String)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/ops/configuration.md");
    let text = std::fs::read_to_string(&path).expect("docs/ops/configuration.md is readable");
    let start = text
        .find("<!-- service-keys -->")
        .expect("start marker present");
    let end = text
        .find("<!-- /service-keys -->")
        .expect("end marker present");
    text[start..end]
        .lines()
        .filter(|line| line.starts_with("| `"))
        .map(|line| {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            (
                cells[1].trim_matches('`').to_owned(),
                cells[3].trim_matches('`').to_owned(),
            )
        })
        .collect()
}

#[test]
fn every_service_key_is_documented() {
    let config = serde_json::to_value(Config::default()).expect("the configuration serializes");
    let mut actual = BTreeSet::new();
    leaves(&config, "", &mut actual);

    let rows = documented();
    let listed: BTreeSet<String> = rows.iter().map(|(key, _)| key.clone()).collect();
    assert_eq!(
        listed.difference(&actual).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "documented keys that do not exist"
    );
    assert_eq!(
        actual.difference(&listed).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "undocumented keys"
    );
    for (key, env) in rows {
        let expected = format!("{ENV_PREFIX}_{}", key.to_uppercase().replace('.', "__"));
        assert_eq!(env, expected, "environment variable of {key}");
    }
}
