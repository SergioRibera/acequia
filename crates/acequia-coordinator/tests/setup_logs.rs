//! The first owner's invite is a bearer secret: creating the organization
//! on first start and issuing a new owner invite log where it was written,
//! never the code or the link. One test in its own binary, so the global
//! subscriber sees every log line of the process.

#![expect(clippy::unwrap_used, reason = "test bodies panic on failures")]

use std::io::Write;
use std::sync::{Arc, Mutex};

use acequia_coordinator::Coordinator;
use acequia_coordinator::config::{Config, Paths};
use acequia_coordinator::model::SystemClock;
use acequia_coordinator::setup::{initialize_if_empty, issue_owner_invite};
use acequia_coordinator::store::Store;

/// Every byte the subscriber writes.
#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn the_owner_invite_never_reaches_the_logs() {
    let captured = Captured::default();
    let writer = captured.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .init();

    let root = tempfile::tempdir().unwrap();
    let mut settings = Config::default()
        .resolve(&Paths {
            config_dir: root.path().join("config"),
            state_dir: root.path().join("state"),
        })
        .unwrap();
    settings.invite_links.endpoints = vec!["vpn.corp.example:7447".parse().unwrap()];
    std::fs::create_dir_all(&settings.state_dir).unwrap();
    let store = Store::connect(&settings.database_url, 2).await.unwrap();
    store.migrate().await.unwrap();

    let setup = initialize_if_empty(&store, &settings, SystemClock)
        .await
        .unwrap()
        .unwrap();
    let coordinator = Coordinator::open(store, &settings.key_file, SystemClock)
        .await
        .unwrap();
    let renewed = issue_owner_invite(&coordinator, &settings).await.unwrap();
    tracing::info!(?setup, ?renewed, "debug forms");

    let logs = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("first owner invite written"), "{logs}");
    for text in [&setup.text, &renewed.text] {
        assert!(
            text.contains("aq-") && text.contains("acequia://"),
            "{text}"
        );
    }
    for secret in ["aq-", "acequia://", "https://"] {
        assert!(!logs.contains(secret), "{secret} logged:\n{logs}");
    }
}
