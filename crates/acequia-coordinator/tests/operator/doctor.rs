//! `doctor`: what it finds, that it finds it without changing anything, and
//! that it tells no secret.

use std::net::UdpSocket;
use std::path::Path;
use std::sync::Arc;

use acequia_coordinator::config::{Config, Overrides, Paths, Settings};
use acequia_coordinator::doctor::{Diagnosis, Finding, Scope, Severity, examine};
use acequia_coordinator::keys::TransportKeyFile;
use acequia_coordinator::model::Timestamp;
use acequia_coordinator::oidc::testing::FakeIssuer;
use acequia_coordinator::web::WebServer;
use acequia_core::StaticKeypair;
use acequia_core::control::admin::Role;

use crate::scan::run;
use crate::support::Harness;
use crate::{command, holder, stderr, stdout, url};

const NOTHING_LISTENS: &str = "[serve]\nlisten = \"127.0.0.1:0\"\nrelay_port = 0\n";

/// The installation of `h`, configured with `text`, its keys complete.
fn settings(h: &Harness, text: &str) -> Settings {
    let state_dir = h.dir.path().join("state");
    let transport = TransportKeyFile::from(state_dir.join("coordinator.key"));
    if !transport.path().exists() {
        transport
            .create(&StaticKeypair::generate().unwrap())
            .unwrap();
    }
    let file = h.dir.path().join("doctor.toml");
    std::fs::write(&file, text).unwrap();
    let overrides = Overrides {
        database_url: Some(url(h)),
        state_dir: Some(state_dir),
        ..Overrides::default()
    };
    Config::load(&file, true, overrides)
        .unwrap()
        .resolve(&Paths::platform())
        .unwrap()
}

fn everything() -> Scope {
    Scope {
        config_only: false,
        backups: None,
        backup_max_age_days: 7,
    }
}

fn now(h: &Harness) -> Timestamp {
    use acequia_coordinator::model::Clock as _;
    h.clock.now()
}

async fn diagnose(h: &Harness, text: &str) -> Diagnosis {
    examine(&settings(h, text), &everything(), now(h)).await
}

/// The findings of `area`.
fn about<'a>(diagnosis: &'a Diagnosis, area: &str) -> Vec<&'a Finding> {
    diagnosis
        .findings()
        .iter()
        .filter(|finding| finding.area == area)
        .collect()
}

#[track_caller]
fn found(diagnosis: &Diagnosis, severity: Severity, text: &str) {
    assert!(
        diagnosis
            .findings()
            .iter()
            .any(|finding| finding.severity == severity && finding.what.contains(text)),
        "no {severity} with `{text}` in {diagnosis:#?}"
    );
}

/// Every file under `dir` with its content.
fn files(dir: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(files(&path));
        } else {
            found.push((path.clone(), std::fs::read(&path).unwrap()));
        }
    }
    found.sort();
    found
}

pub(crate) async fn a_sound_installation_has_no_errors(h: Harness) {
    holder(&h, "root-laptop", "root", Role::Owner).await;
    let diagnosis = diagnose(&h, NOTHING_LISTENS).await;
    found(&diagnosis, Severity::Ok, "reachable, at migration");
    found(&diagnosis, Severity::Ok, "org.key is usable");
    found(&diagnosis, Severity::Ok, "coordinator.key is usable");
    let wrong: Vec<_> = diagnosis
        .findings()
        .iter()
        .filter(|finding| finding.severity == Severity::Error && finding.area != "clock")
        .collect();
    assert_eq!(wrong, [] as [&Finding; 0]);
    // Every warning and error says what to do.
    for finding in diagnosis.findings() {
        assert_eq!(
            finding.severity >= Severity::Warning,
            finding.remedy.is_some(),
            "{finding:?}"
        );
    }
}

pub(crate) async fn what_does_not_belong_together_is_an_error(h: Harness) {
    let diagnosis = diagnose(
        &h,
        &format!("{NOTHING_LISTENS}[org]\ndomain = \"other.example\"\n"),
    )
    .await;
    found(&diagnosis, Severity::Error, "org.domain is other.example");
    found(&diagnosis, Severity::Warning, "nobody is an owner");

    let state = h.dir.path().join("state");
    let key = state.join("org.key");
    std::fs::rename(&key, state.join("kept")).unwrap();
    let diagnosis = diagnose(&h, NOTHING_LISTENS).await;
    found(&diagnosis, Severity::Error, "org.key is missing");
    acequia_coordinator::keys::OrgKeyFile::from(key)
        .create(&acequia_core::OrgSigningKey::generate().unwrap())
        .unwrap();
    let diagnosis = diagnose(&h, NOTHING_LISTENS).await;
    found(
        &diagnosis,
        Severity::Error,
        "is not the key of the organization",
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let open = std::fs::Permissions::from_mode(0o644);
        std::fs::set_permissions(state.join("coordinator.key"), open).unwrap();
        let diagnosis = diagnose(&h, NOTHING_LISTENS).await;
        found(&diagnosis, Severity::Error, "is accessible by other users");
    }
}

pub(crate) async fn other_schemas_are_told_apart(h: Harness) {
    let newest = "(SELECT MAX(version) FROM _sqlx_migrations)";
    run(
        &url(&h),
        "UPDATE _sqlx_migrations SET version = version + 9000 \
         WHERE version = (SELECT MAX(version) FROM _sqlx_migrations)",
        &[],
        &[],
    )
    .await;
    let diagnosis = diagnose(&h, NOTHING_LISTENS).await;
    found(&diagnosis, Severity::Error, "are newer than this build");
    run(
        &url(&h),
        &format!("DELETE FROM _sqlx_migrations WHERE version = {newest}"),
        &[],
        &[],
    )
    .await;
    let diagnosis = diagnose(&h, NOTHING_LISTENS).await;
    found(
        &diagnosis,
        Severity::Warning,
        "1 more run at the next start",
    );
    // It did not run it.
    let diagnosis = diagnose(&h, NOTHING_LISTENS).await;
    found(
        &diagnosis,
        Severity::Warning,
        "1 more run at the next start",
    );
}

pub(crate) async fn pools_larger_than_the_server_are_an_error(h: Harness) {
    let diagnosis = diagnose(
        &h,
        &format!("{NOTHING_LISTENS}[database]\nmax_connections = 100000\n"),
    )
    .await;
    if h.postgres.is_some() {
        found(&diagnosis, Severity::Error, "and the server grants");
    } else {
        assert!(
            about(&diagnosis, "database")
                .iter()
                .all(|finding| !finding.what.contains("server grants"))
        );
    }
}

pub(crate) async fn a_port_in_use_is_told(h: Harness) {
    let taken = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = taken.local_addr().unwrap();
    let text = format!("[serve]\nlisten = \"{address}\"\nrelay_port = 0\n");
    let diagnosis = diagnose(&h, &text).await;
    found(
        &diagnosis,
        Severity::Warning,
        "no coordinator is known to run",
    );
    // A replica was heard from a moment ago.
    let id: &[u8] = &[7; 16];
    run(
        &url(&h),
        &format!(
            "INSERT INTO replicas (org, id, address, heartbeat_at) \
             VALUES ($1, $2, '127.0.0.1:1', {})",
            now(&h).0
        ),
        &[h.admin.org_id().as_bytes(), id],
        &[],
    )
    .await;
    let diagnosis = diagnose(&h, &text).await;
    found(
        &diagnosis,
        Severity::Ok,
        "is in use while a coordinator runs",
    );
}

pub(crate) async fn providers_and_the_public_page_are_read(h: Harness) {
    let clock = now(&h).0;
    let issuer = FakeIssuer::start(move || clock).await;
    let web = WebServer::bind("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let origin = format!("http://{}", web.local_addr().unwrap());
    let text = |issuer: &str| {
        format!(
            "{NOTHING_LISTENS}[web]\nlisten = \"127.0.0.1:0\"\npublic_url = \"{origin}\"\n\
             [[providers]]\nid = \"corp\"\nissuer = \"{issuer}\"\nclient_id = \"acequia\"\n\
             client_secret = \"hunter2-secret\"\n"
        )
    };
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let served = tokio::spawn(web.run(Arc::new(h.replica().await), async {
        let _ = stopped.await;
    }));
    let diagnosis = diagnose(&h, &text(&issuer.issuer)).await;
    found(
        &diagnosis,
        Severity::Ok,
        "/invite is the coordinator's page",
    );
    found(
        &diagnosis,
        Severity::Ok,
        "corp: discovery and signing keys read",
    );

    // The page is gone, and the issuer is not one.
    drop(stop);
    served.await.unwrap();
    let diagnosis = diagnose(&h, &text(&origin)).await;
    found(&diagnosis, Severity::Error, "/invite does not answer");
    assert!(
        about(&diagnosis, "providers")
            .iter()
            .any(|finding| finding.severity == Severity::Error)
    );
    assert!(!format!("{diagnosis:?}").contains("hunter2"));
}

pub(crate) async fn old_backups_are_a_warning(h: Harness) {
    let settings = settings(&h, NOTHING_LISTENS);
    let backups = h.dir.path().join("backups");
    std::fs::create_dir(&backups).unwrap();
    let scope = Scope {
        backups: Some(backups.clone()),
        ..everything()
    };
    let diagnosis = examine(&settings, &scope, now(&h)).await;
    found(
        &diagnosis,
        Severity::Error,
        "no backup of this organization",
    );
    acequia_coordinator::backup::backup(
        &h.store,
        &(&settings).into(),
        &backups.join("monday"),
        false,
        now(&h),
    )
    .await
    .unwrap();
    let diagnosis = examine(&settings, &scope, now(&h)).await;
    found(&diagnosis, Severity::Ok, "the newest is from");
    h.clock.advance(8 * 86_400);
    let diagnosis = examine(&settings, &scope, now(&h)).await;
    found(&diagnosis, Severity::Warning, "the newest is 8 days old");
}

pub(crate) async fn doctor_changes_nothing(h: Harness) {
    holder(&h, "root-laptop", "root", Role::Owner).await;
    let state = h.dir.path().join("state");
    let before = files(&state);
    let checked = command(&h, &["doctor"]).await;
    assert!(stdout(&checked).contains("coordinator.key is missing"));
    assert_eq!(checked.status.code(), Some(1), "{}", stderr(&checked));
    assert_eq!(files(&state), before);

    // Nor does it create the database it does not find.
    let missing = h.dir.path().join("elsewhere.db");
    let there = format!("sqlite://{}?mode=rwc", missing.display());
    let checked = command(&h, &["--database-url", &there, "doctor"]).await;
    assert!(!missing.exists());
    assert_ne!(checked.status.code(), Some(0));
}

#[tokio::test]
async fn exit_codes_tell_warnings_from_errors() {
    let h = Harness::sqlite_file().await;
    let config = h.dir.path().join("config.toml");
    let check = async |text: &str| {
        std::fs::write(&config, text).unwrap();
        let done = command(&h, &["doctor", "--config-only"]).await;
        (done.status.code(), stdout(&done) + &stderr(&done))
    };
    let sound = "[invite]\nendpoints = [\"vpn.acme.example\"]\n";
    let (code, text) = check(sound).await;
    assert_eq!(code, Some(0), "{text}");
    let (code, text) = check("").await;
    assert_eq!(code, Some(3), "{text}");
    let (code, text) = check("[invite]\nttl_hours = 0\n").await;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("invite.ttl_hours must be at least 1"));
}

#[tokio::test]
async fn a_rejected_configuration_is_told_without_its_values() {
    let h = Harness::sqlite_file().await;
    let config = h.dir.path().join("config.toml");
    for text in [
        "[database]\nurl = \"postgres://acequia:hunter2@db/acequia\nmax_connections = 4\n",
        "[database]\nmax_connections = \"hunter2\"\n",
        "[[providers]]\nid = \"corp\"\nclient_secret = hunter2\n",
        "[[providers]]\nid = \"corp\"\nclient_secret = [\"hunter2\"]\n",
    ] {
        std::fs::write(&config, text).unwrap();
        let done = command(&h, &["doctor"]).await;
        let said = stdout(&done) + &stderr(&done);
        assert_eq!(done.status.code(), Some(1), "{said}");
        assert!(said.contains("error    configuration"), "{said}");
        assert!(!said.contains("hunter2"), "{said}");
    }
}

#[tokio::test]
async fn an_unreachable_server_is_told_without_its_password() {
    let h = Harness::sqlite_file().await;
    // Something that hangs up on everyone.
    let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = server.local_addr().unwrap().port();
    tokio::spawn(async move { while server.accept().await.is_ok() {} });
    let there = format!("postgres://acequia:hunter2@127.0.0.1:{port}/acequia");
    let mut settings = settings(&h, NOTHING_LISTENS);
    settings.database_url = there;
    let diagnosis = examine(&settings, &everything(), now(&h)).await;
    found(
        &diagnosis,
        Severity::Error,
        "cannot connect to the Postgres",
    );
    assert!(!format!("{diagnosis:?}").contains("hunter2"));
}
