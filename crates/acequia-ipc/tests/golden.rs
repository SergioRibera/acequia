//! Golden vectors of IPC protocol 1 (docs/compatibility.md): every variant
//! of every enum reachable from what the app and the command line send the
//! service (or the mobile tunnel) and what they get back.
//!
//! `ACEQUIA_UPDATE_GOLDEN=1 cargo test -p acequia-ipc --test golden`
//! appends fixtures for new variants; it never rewrites one.

use std::path::PathBuf;

use acequia_core::golden::{self, Form};
use acequia_ipc::codec;
use acequia_ipc::tunnel::{AppMessage, StartOptions};
use acequia_ipc::{Event, Request, Response, Topics};
use serde::Serialize;
use serde::de::DeserializeOwned;

/// Every variant reachable from `T`, behind the protocol version.
fn check<T: Serialize + DeserializeOwned>(name: &str, title: &str) {
    let generated = golden::generate::<T>(None);
    // IPC ids always travel whole: no organization is home here.
    let uncovered: Vec<_> = generated
        .uncovered
        .iter()
        .filter(|reason| !reason.starts_with("WireOrg::Home:"))
        .collect();
    assert!(
        uncovered.is_empty(),
        "variants without a sample:\n{uncovered:#?}"
    );
    let entries: Vec<_> = generated
        .samples
        .iter()
        .map(|sample| {
            let bytes = codec::encode(&sample.value).expect("generated values encode");
            (sample.label.clone(), bytes)
        })
        .collect();
    let reencode = |bytes: &[u8]| {
        let value = codec::decode::<T>(bytes, usize::MAX).map_err(|e| e.to_string())?;
        codec::encode(&value).map_err(|e| e.to_string())
    };
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(name);
    golden::check(&path, title, Form::Hex, &entries, &reencode)
        .unwrap_or_else(|report| panic!("{report}"));
}

#[test]
fn requests() {
    check::<Request>(
        "request.hex",
        "IPC protocol 1: requests to the service (codec::encode).",
    );
}

#[test]
fn responses() {
    check::<Response>(
        "response.hex",
        "IPC protocol 1: replies and errors of the service (codec::encode).",
    );
}

#[test]
fn events() {
    check::<Event>(
        "event.hex",
        "IPC protocol 1: subscription events (codec::encode).",
    );
}

#[test]
fn topics() {
    check::<Topics>(
        "topics.hex",
        "IPC protocol 1: the topics of a subscription (codec::encode).",
    );
}

#[test]
fn app_messages() {
    check::<AppMessage>(
        "app_message.hex",
        "Mobile app to tunnel messages (codec::encode).",
    );
}

#[test]
fn start_options() {
    check::<StartOptions>(
        "start_options.hex",
        "Mobile tunnel start options and VPN profile configuration (codec::encode).",
    );
}
