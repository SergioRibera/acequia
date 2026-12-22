//! Golden files of the service's `prefs` (docs/compatibility.md): the
//! device-wide preferences (operator included) in the state directory's
//! root and the per-network ones in each network directory.
//!
//! `ACEQUIA_UPDATE_GOLDEN=1 cargo test -p acequia-service --test state_golden`
//! appends fixtures for new variants; it never rewrites one.

#![expect(
    clippy::unwrap_used,
    reason = "helpers outside #[test] functions panic on failures"
)]

use std::fs;
use std::path::PathBuf;

use acequia_core::golden::{self, Form};
use acequia_service::state::{NetworkPrefs, Prefs, StateDir};
use serde::Serialize;
use serde::de::DeserializeOwned;

fn saved<T: Serialize>(value: &T) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let state = StateDir::from(dir.path().to_path_buf());
    state.save_prefs(value).unwrap();
    fs::read(dir.path().join("prefs")).unwrap()
}

fn check<T: Serialize + DeserializeOwned + Default>(fixture: &str, title: &str) {
    let generated = golden::generate::<T>(None);
    let uncovered: Vec<_> = generated
        .uncovered
        .iter()
        .filter(|reason| !reason.starts_with("WireOrg::Home:"))
        .collect();
    assert!(uncovered.is_empty(), "{uncovered:#?}");
    let entries: Vec<_> = generated
        .samples
        .iter()
        .map(|sample| (sample.label.clone(), saved(&sample.value)))
        .collect();
    let reencode = |bytes: &[u8]| {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir::from(dir.path().to_path_buf());
        // Created by the state code so the file is owner-only.
        state.save_prefs(&T::default()).map_err(|e| e.to_string())?;
        fs::write(dir.path().join("prefs"), bytes).map_err(|e| e.to_string())?;
        let value: T = state.prefs().map_err(|e| e.to_string())?;
        Ok(saved(&value))
    };
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(fixture);
    golden::check(&path, title, Form::Hex, &entries, &reencode)
        .unwrap_or_else(|report| panic!("{report}"));
}

#[test]
fn device_prefs_files() {
    check::<Prefs>(
        "prefs.hex",
        "State file `prefs` of the service's state directory (acequia-prefs v1).",
    );
}

#[test]
fn network_prefs_files() {
    check::<NetworkPrefs>(
        "network_prefs.hex",
        "State file `prefs` of a network directory (acequia-prefs v1).",
    );
}
