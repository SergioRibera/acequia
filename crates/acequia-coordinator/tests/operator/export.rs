//! The exports: complete, stable in shape and without secrets.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use acequia_core::control::admin::Role;
use serde_json::Value;

use crate::erase::Scene;
use crate::support::Harness;
use crate::{command, holder, member, stderr, stdout, url};

fn keys(value: &Value) -> BTreeSet<&str> {
    value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect()
}

fn names(list: &Value) -> BTreeSet<&str> {
    list.as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap())
        .collect()
}

/// Every secret and verifier of the database, as the exports would spell
/// it.
async fn secrets(h: &Harness) -> Vec<String> {
    use sqlx::{Connection as _, Row as _};
    let mut db = sqlx::AnyConnection::connect(&url(h)).await.unwrap();
    let mut found = Vec::new();
    for sql in [
        "SELECT verifier AS s FROM invites",
        "SELECT secret AS s FROM webhooks",
    ] {
        for row in sqlx::query(sql).fetch_all(&mut db).await.unwrap() {
            let bytes: Vec<u8> = row.get("s");
            found.push(bytes.iter().fold(String::new(), |mut text, byte| {
                let _ = write!(text, "{byte:02x}");
                text
            }));
        }
    }
    db.close().await.unwrap();
    assert!(found.len() >= 2, "an invite and a webhook");
    // The webhook's path, which may be a credential.
    found.push("hooks.example/audit".to_owned());
    found
}

pub(crate) async fn the_directory_holds_no_secret(h: Harness) {
    let scene = Box::pin(Scene::new(&h)).await;
    let export = serde_json::to_value(scene.admin.export_directory().await.unwrap()).unwrap();
    assert_eq!(export["format"], "acequia-directory");
    assert_eq!(export["version"], 1);
    assert_eq!(
        keys(&export),
        BTreeSet::from([
            "format",
            "version",
            "exported_at",
            "organization",
            "people",
            "groups",
            "devices",
            "invites",
            "policy",
            "provisioned_groups",
            "provisioned_people",
            "dns",
            "shares",
            "tokens",
            "webhooks",
            "settings",
        ])
    );
    assert_eq!(
        names(&export["people"]),
        BTreeSet::from(["root", "bob", "Xiomara"])
    );
    assert_eq!(
        names(&export["devices"]),
        BTreeSet::from(["root-laptop", "bob-laptop", "quetzalbook", "xiomara-phone"])
    );
    let person = export["people"]
        .as_array()
        .unwrap()
        .iter()
        .find(|person| person["name"] == "Xiomara")
        .unwrap();
    assert_eq!(person["identity"]["subject"], "sub-qwx-4242");
    let rules = &export["policy"]["rules"];
    assert!(names(rules).contains("network admins"));
    assert!(
        rules[0]["sentence"]
            .as_str()
            .is_some_and(|text| text.contains("bob-laptop"))
    );
    assert_eq!(export["webhooks"][0]["origin"], "https://hooks.example");

    let text = export.to_string();
    for secret in secrets(&h).await {
        assert!(!text.contains(&secret), "{secret} is exported");
    }
}

pub(crate) async fn a_person_gets_everything_about_them(h: Harness) {
    let scene = Box::pin(Scene::new(&h)).await;
    let export = scene
        .admin
        .export_person(scene.person, Vec::new())
        .await
        .unwrap();
    let export = serde_json::to_value(export).unwrap();
    assert_eq!(export["format"], "acequia-person");
    assert_eq!(export["person"]["contact_email"], "xio@corp.example");
    let known: Vec<&str> = export["known_as"]
        .as_array()
        .unwrap()
        .iter()
        .map(|name| name.as_str().unwrap())
        .collect();
    assert_eq!(known, ["Xiomara", "xio@corp.example", "Zulema"]);
    assert_eq!(
        names(&export["devices"]),
        BTreeSet::from(["quetzalbook", "xiomara-phone"])
    );
    assert_eq!(names(&export["tokens"]), BTreeSet::from(["tlacuache"]));
    assert_eq!(export["token_activity"][0]["client"], "192.0.2.77");
    assert_eq!(export["sign_ins"][0]["subject"], "sub-qwx-4242");
    for list in ["invites", "policy_versions", "named_by", "audit", "events"] {
        assert_ne!(export[list], serde_json::json!([]), "{list}");
    }
    // The same rows an erasure deletes.
    let rows: usize = export["analytics"]
        .as_object()
        .unwrap()
        .values()
        .map(|rows| rows.as_array().unwrap().len())
        .sum();
    assert_eq!(rows, 6);
    let texts = export["texts"].to_string();
    assert!(
        texts.contains("asked by") && texts.contains("XIOMARA asked"),
        "{texts}"
    );
    let text = export.to_string();
    for secret in secrets(&h).await {
        assert!(!text.contains(&secret), "{secret} is exported");
    }
}

pub(crate) async fn exports_go_to_new_files_only(h: Harness) {
    holder(&h, "root-laptop", "root", Role::Owner).await;
    member(&h, "quetzalbook", "Xiomara").await;
    let printed = command(&h, &["export"]).await;
    assert!(printed.status.success(), "{}", stderr(&printed));
    let printed: Value = serde_json::from_str(&stdout(&printed)).unwrap();
    assert_eq!(
        names(&printed["people"]),
        BTreeSet::from(["root", "Xiomara"])
    );

    let file = h.dir.path().join("person.json");
    let out = file.to_str().unwrap();
    let written = command(&h, &["user", "export", "Xiomara", "--out", out]).await;
    assert!(written.status.success(), "{}", stderr(&written));
    let text = std::fs::read_to_string(&file).unwrap();
    let person: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(person["person"]["name"], "Xiomara");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let again = command(&h, &["user", "export", "root", "--out", out]).await;
    assert!(!again.status.success());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
}
