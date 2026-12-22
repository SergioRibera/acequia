//! docs/ops/configuration.md lists exactly the keys `config.toml` accepts,
//! each with its environment variable.

use std::collections::BTreeSet;
use std::path::Path;

use acequia_coordinator::config::{CheckConfig, Config, ENV_PREFIX, ProviderConfig};
use serde::Serialize;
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

fn keys_of(value: &impl Serialize, prefix: &str, out: &mut BTreeSet<String>) {
    let value = serde_json::to_value(value).expect("configuration types serialize to JSON");
    leaves(&value, prefix, out);
}

/// Rows of the table between `<!-- marker -->` and `<!-- /marker -->`:
/// the key and the environment column.
fn documented(marker: &str) -> Vec<(String, String)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/ops/configuration.md");
    let text = std::fs::read_to_string(&path).expect("docs/ops/configuration.md is readable");
    let start = text
        .find(&format!("<!-- {marker} -->"))
        .expect("start marker present");
    let end = text
        .find(&format!("<!-- /{marker} -->"))
        .expect("end marker present");
    text[start..end]
        .lines()
        .filter(|line| line.starts_with("| `"))
        .map(|line| {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            let key = cells[1].trim_matches('`').to_owned();
            let env = cells[3].trim_matches('`').to_owned();
            (key, env)
        })
        .collect()
}

#[test]
fn every_coordinator_key_is_documented() {
    let mut actual = BTreeSet::new();
    keys_of(&Config::default(), "", &mut actual);
    keys_of(&ProviderConfig::default(), "providers", &mut actual);
    keys_of(&CheckConfig::default(), "providers.checks", &mut actual);

    let rows = documented("coordinator-keys");
    let listed: BTreeSet<String> = rows.iter().map(|(key, _)| key.clone()).collect();
    assert_eq!(
        listed.difference(&actual).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "documented keys that do not exist"
    );
    let undocumented: Vec<&String> = actual
        .iter()
        .filter(|key| !listed.contains(*key))
        .collect();
    assert_eq!(undocumented, Vec::<&String>::new(), "undocumented keys");

    for (key, env) in rows {
        let expected = if key == "providers" || key.starts_with("providers.") {
            "file only".to_owned()
        } else {
            format!("{ENV_PREFIX}_{}", key.to_uppercase().replace('.', "__"))
        };
        assert_eq!(env, expected, "environment variable of {key}");
    }
}
