//! Nothing the Android app keeps leaves the phone through the system's
//! backup or a transfer to another phone.

const MANIFEST: &str = include_str!("../android/app/src/main/AndroidManifest.xml");
const RULES: &str = include_str!("../android/app/src/main/res/xml/data_extraction_rules.xml");

#[test]
fn backup_and_transfer_take_nothing() {
    assert!(MANIFEST.contains(r#"android:allowBackup="false""#));
    assert!(MANIFEST.contains(r#"android:dataExtractionRules="@xml/data_extraction_rules""#));
    assert!(!RULES.contains("<include"));
    for way in ["cloud-backup", "device-transfer"] {
        let (_, rest) = RULES.split_once(&format!("<{way}>")).unwrap();
        let (section, _) = rest.split_once(&format!("</{way}>")).unwrap();
        for domain in [
            "root",
            "file",
            "database",
            "sharedpref",
            "external",
            "device_root",
            "device_file",
            "device_database",
            "device_sharedpref",
        ] {
            assert!(
                section.contains(&format!(r#"<exclude domain="{domain}" path="." />"#)),
                "{way} copies {domain}"
            );
        }
    }
}
