//! Checks and installs against a release served on loopback.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use acequia_core::ClientVersion;
use acequia_dns::{Resolver, ResolverConfig, Upstreams};
use acequia_ipc::{
    ExitStatus, LoginState, Networks, Preferences, SessionState, SystemDns, TunnelState,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer as _, SigningKey};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use super::manifest::{PackageKind, Product, SIGNED_PREFIX};
use super::*;
use crate::logs::LogRing;
use crate::status::{Core, DnsCore};

const PACKAGE: &[u8] = b"a package";
const TARGET: PackageTarget = PackageTarget {
    product: Product::Client,
    platform: "linux",
    arch: "x86_64",
    kind: PackageKind::Deb,
};

/// Files of a release by path, changed by the tests.
type Files = Arc<Mutex<HashMap<String, Vec<u8>>>>;

/// A key only these tests use.
fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn sign(key: &SigningKey, manifest: &[u8]) -> Vec<u8> {
    let signature = key.sign(&[SIGNED_PREFIX, manifest].concat());
    format!("{}\n", STANDARD.encode(signature.to_bytes())).into_bytes()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

/// Takes the package it is given.
#[derive(Default)]
struct Recorder {
    managed: bool,
    package: Mutex<Option<Vec<u8>>>,
    fails: AtomicBool,
}

impl Installer for Recorder {
    fn method(&self) -> InstallMethod {
        if self.managed {
            InstallMethod::Managed("nix".to_owned())
        } else {
            InstallMethod::Package(TARGET)
        }
    }

    fn install<'a>(
        &'a self,
        package: &'a Path,
    ) -> Pin<Box<dyn Future<Output = Result<(), InstallError>> + Send + 'a>> {
        Box::pin(async move {
            *self.package.lock().unwrap() = Some(std::fs::read(package).unwrap());
            if self.fails.load(Ordering::Relaxed) {
                return Err(InstallError::Unsupported);
            }
            // The service would be restarted now.
            std::future::pending().await
        })
    }
}

struct Release {
    files: Files,
    base: String,
    server: JoinHandle<()>,
}

impl Drop for Release {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Release {
    /// A server with nothing published.
    async fn empty() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let files = Files::default();
        let content = Arc::clone(&files);
        let server = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let Ok(byte) = stream.read_u8().await else {
                        break;
                    };
                    request.push(byte);
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                let path = request.split(' ').nth(1).unwrap_or_default();
                let body = content.lock().unwrap().get(path).cloned();
                let (status, body) = body.map_or(("404 Not Found", Vec::new()), |b| ("200 OK", b));
                let head = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes()).await;
                let _ = stream.write_all(&body).await;
            }
        });
        Self {
            files,
            base,
            server,
        }
    }

    fn put(&self, path: &str, body: impl Into<Vec<u8>>) {
        self.files
            .lock()
            .unwrap()
            .insert(path.to_owned(), body.into());
    }

    fn manifest(&self, version: &str, package: &[u8]) -> Vec<u8> {
        let hash: [u8; 32] = Sha256::digest(package).into();
        serde_json::to_vec(&serde_json::json!({
            "version": version,
            "tag": format!("v{version}"),
            "url": format!("https://example.org/releases/v{version}"),
            "assets": [
                {
                    "product": "client", "platform": "linux", "arch": "x86_64", "kind": "deb",
                    "name": "../../etc/passwd", "url": format!("{}/package", self.base),
                    "size": package.len(), "sha256": hex(&hash),
                },
                {
                    "product": "node", "platform": "linux", "arch": "x86_64", "kind": "deb",
                    "name": "node.deb", "url": format!("{}/other", self.base),
                    "size": 1, "sha256": hex(&[0; 32]),
                },
            ],
        }))
        .unwrap()
    }

    /// Publishes `version`, signed by `signer`.
    fn publish(&self, version: &str, signer: &SigningKey) {
        let manifest = self.manifest(version, PACKAGE);
        self.put("/latest.json.sig", sign(signer, &manifest));
        self.put("/latest.json", manifest);
        self.put("/package", PACKAGE);
    }
}

struct Device {
    config: UpdateConfig,
    installer: Arc<Recorder>,
    shared: Arc<Shared>,
    _dir: tempfile::TempDir,
}

impl Device {
    /// A device running 1.0.0 that trusts `key(1)`.
    fn of(release: &Release) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = UpdateConfig {
            current: Version::new(1, 0, 0),
            check: true,
            manifest_url: format!("{}/latest.json", release.base),
            keys: ReleaseKeys::from(vec![key(1).verifying_key()]),
            from_private: true,
            ..UpdateConfig::new(dir.path().join("state"))
        };
        Self {
            config,
            installer: Arc::default(),
            shared: Arc::new(Shared::new(
                core(),
                Arc::new(Resolver::new(
                    ResolverConfig::default(),
                    Upstreams::from(Vec::new()),
                )),
                Arc::new(LogRing::default()),
            )),
            _dir: dir,
        }
    }

    /// The task as a start of the service makes it.
    fn updater(&self) -> Updater {
        Updater::new(
            self.config.clone(),
            Arc::clone(&self.installer) as Arc<_>,
            Arc::clone(&self.shared) as Arc<_>,
        )
    }

    fn installed(&self) -> Option<Vec<u8>> {
        self.installer.package.lock().unwrap().clone()
    }

    fn problem(&self) -> Option<UpdateProblem> {
        match self.shared.updates().phase {
            UpdatePhase::Failed(problem) => Some(problem),
            _ => None,
        }
    }
}

fn core() -> Core {
    Core {
        login: LoginState::LoggedOut,
        want_up: false,
        session: SessionState::Idle,
        tunnel: TunnelState::Down,
        preferences: Preferences {
            accept_dns: true,
            exit_node: None,
        },
        operator: None,
        last_error: None,
        join_error: None,
        enroll_error: None,
        dns: DnsCore {
            stub: None,
            system: SystemDns::Off,
            domain: None,
            names: 0,
            upstreams: Vec::new(),
            blocklists: Vec::new(),
        },
        exit: ExitStatus::default(),
        networks: Networks::default(),
        switch: None,
        locked: false,
    }
}

/// Lets an install that ends in a restart reach the package tool.
async fn until_restart(install: impl Future<Output = ()>) {
    assert!(
        tokio::time::timeout(Duration::from_secs(5), install)
            .await
            .is_err(),
        "the install ended without a restart"
    );
}

#[test]
fn the_pinned_key_file_parses() {
    ReleaseKeys::pinned().unwrap();
    assert_eq!(
        ReleaseKeys::parse("# a\n\nnot a key\n"),
        ReleaseKeys::parse("# b\n\n!!\n")
    );
    assert!(ReleaseKeys::parse("AAAA").is_err());
    let text = STANDARD.encode(key(1).verifying_key().to_bytes());
    assert_eq!(
        ReleaseKeys::parse(&format!("# release\n{text}\n")).unwrap(),
        ReleaseKeys::from(vec![key(1).verifying_key()])
    );
}

#[test]
fn a_signature_covers_the_prefix_and_every_byte() {
    let keys = ReleaseKeys::from(vec![key(1).verifying_key(), key(2).verifying_key()]);
    let manifest = b"{}";
    assert!(keys.verify(manifest, &sign(&key(1), manifest)).is_ok());
    // While a key is replaced, either signature is enough.
    let both = [sign(&key(9), manifest), sign(&key(2), manifest)].concat();
    assert!(keys.verify(manifest, &both).is_ok());
    assert!(keys.verify(b"{ }", &sign(&key(1), manifest)).is_err());
    assert!(keys.verify(manifest, &sign(&key(9), manifest)).is_err());
    let bare = STANDARD.encode(key(1).sign(manifest).to_bytes());
    assert!(keys.verify(manifest, bare.as_bytes()).is_err());
    assert!(keys.verify(manifest, b"").is_err());
}

/// What `.github/scripts/sign-manifest.sh` wrote for `{}` with `key(1)`.
#[test]
fn the_release_scripts_signature_verifies() {
    let line = "zVKNG4AHA8z1ehfdBFoPRD2VK3PCxoaCzYdgp+rUli3B1AhNbDZD9M5NyVqDmTTzkx6AT0UyuMOdPwAycxOdAA==\n";
    let keys = ReleaseKeys::from(vec![key(1).verifying_key()]);
    assert!(keys.verify(b"{}", line.as_bytes()).is_ok());
}

#[tokio::test]
async fn a_signed_newer_version_is_told_and_installed_when_asked() {
    let release = Release::empty().await;
    release.publish("1.1.0", &key(1));
    let device = Device::of(&release);
    let mut updater = device.updater();
    updater.check(false).await;
    let status = device.shared.updates();
    let available = status.available.clone().unwrap();
    assert_eq!(available.version, "1.1.0");
    assert_eq!(available.page, "https://example.org/releases/v1.1.0");
    assert!(available.verified && status.installable());
    assert!(status.checked_at.is_some());
    // Not by itself: `automatic` is off.
    updater.install_if_due().await;
    assert_eq!(device.installed(), None);

    until_restart(updater.install(&Version::new(1, 1, 0))).await;
    assert_eq!(device.installed().as_deref(), Some(PACKAGE));
    assert_eq!(device.shared.updates().phase, UpdatePhase::Installing);
    drop(updater);

    // Restarted as the same version: it did not take.
    drop(device.updater());
    assert_eq!(device.problem(), Some(UpdateProblem::NotInstalled));
    assert!(!device.config.state_dir.join(DOWNLOAD_DIR).exists());
    // Restarted as the new one.
    let restarted = Device {
        config: UpdateConfig {
            current: Version::new(1, 1, 0),
            ..device.config.clone()
        },
        ..device
    };
    let mut updater = restarted.updater();
    assert_eq!(restarted.problem(), None);
    updater.check(true).await;
    assert_eq!(restarted.shared.updates().available, None);
}

#[tokio::test]
async fn tampered_and_foreign_manifests_offer_nothing() {
    let release = Release::empty().await;
    let device = Device::of(&release);

    // Changed after it was signed.
    release.publish("1.1.0", &key(1));
    release.put("/latest.json", release.manifest("9.9.9", PACKAGE));
    let mut updater = device.updater();
    updater.check(true).await;
    assert_eq!(device.problem(), Some(UpdateProblem::Signature));
    assert_eq!(device.shared.updates().available, None);

    // Signed by a key this build does not pin.
    release.publish("1.1.0", &key(2));
    updater.check(true).await;
    assert_eq!(device.problem(), Some(UpdateProblem::Signature));
    assert_eq!(device.shared.updates().available, None);

    // Not signed at all.
    release.files.lock().unwrap().remove("/latest.json.sig");
    updater.check(true).await;
    assert_eq!(device.problem(), Some(UpdateProblem::Signature));
    assert_eq!(device.shared.updates().available, None);
    assert_eq!(updater.state.update().unwrap(), None);
}

#[tokio::test]
async fn a_package_that_is_not_the_manifests_is_not_installed() {
    let release = Release::empty().await;
    let device = Device::of(&release);
    let version = Version::new(1, 1, 0);
    for wrong in [&b"b package"[..], b"a pack", b"a package and more"] {
        release.publish("1.1.0", &key(1));
        release.put("/package", wrong);
        let mut updater = device.updater();
        updater.check(true).await;
        updater.install(&version).await;
        assert_eq!(device.problem(), Some(UpdateProblem::Mismatch));
        assert_eq!(device.installed(), None);
        assert!(!device.config.state_dir.join(DOWNLOAD_DIR).exists());
    }
}

#[tokio::test]
async fn older_versions_are_never_offered() {
    let release = Release::empty().await;
    let device = Device::of(&release);
    let mut updater = device.updater();
    for old in ["0.9.0", "1.0.0", "1.0.0-rc.1"] {
        release.publish(old, &key(1));
        updater.file = UpdateFile::default();
        updater.check(true).await;
        assert_eq!(device.shared.updates().available, None, "{old}");
    }
    // Newer than this one, but older than one already seen: a replay,
    // across restarts too.
    release.publish("1.3.0", &key(1));
    updater.check(true).await;
    assert!(device.shared.updates().available.is_some());
    release.publish("1.2.0", &key(1));
    let mut updater = device.updater();
    updater.check(true).await;
    assert_eq!(device.problem(), Some(UpdateProblem::Rollback));
    assert_eq!(device.shared.updates().available, None);
}

#[tokio::test]
async fn no_manifest_is_quiet_unless_asked() {
    let release = Release::empty().await;
    let device = Device::of(&release);
    let mut updater = device.updater();
    updater.check(false).await;
    let status = device.shared.updates();
    assert_eq!(status.phase, UpdatePhase::Idle);
    assert_eq!((status.available, status.checked_at), (None, None));
    updater.check(true).await;
    assert_eq!(device.problem(), Some(UpdateProblem::Unreachable));
}

#[tokio::test]
async fn a_build_without_a_key_tells_and_installs_nothing() {
    let release = Release::empty().await;
    release.publish("1.1.0", &key(2));
    let mut device = Device::of(&release);
    device.config.keys = ReleaseKeys::default();
    device.config.automatic = true;
    device.config.delay = Duration::ZERO;
    let mut updater = device.updater();
    updater.check(false).await;
    let status = device.shared.updates();
    let available = status.available.clone().unwrap();
    assert_eq!(available.version, "1.1.0");
    // Nothing else of the manifest is believed.
    assert_eq!(available.page, RELEASES_PAGE);
    assert!(!available.verified && !status.installable());
    assert_eq!(status.support, UpdateSupport::Unverifiable);
    updater.install_if_due().await;
    updater.install(&Version::new(1, 1, 0)).await;
    assert_eq!(device.installed(), None);
}

#[tokio::test]
async fn managed_installs_are_told_and_left_alone() {
    let release = Release::empty().await;
    release.publish("1.1.0", &key(1));
    let mut device = Device::of(&release);
    device.installer = Arc::new(Recorder {
        managed: true,
        ..Recorder::default()
    });
    device.config.automatic = true;
    device.config.delay = Duration::ZERO;
    let updates = Updates::start(
        device.config.clone(),
        Arc::clone(&device.installer) as Arc<_>,
        Arc::clone(&device.shared) as Arc<_>,
    );
    updates.check();
    tokio::time::timeout(Duration::from_secs(10), async {
        while updates.status().phase.is_busy() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let status = updates.status();
    assert!(status.available.is_some());
    assert_eq!(status.support, UpdateSupport::Managed { by: "nix".into() });
    assert!(matches!(
        updates.install("1.1.0"),
        Err(IpcError::Invalid(_))
    ));
    // Asked again within the minute: nothing starts.
    assert_eq!(updates.check().phase, UpdatePhase::Idle);
    assert_eq!(device.installed(), None);
}

#[tokio::test]
async fn automatic_installs_wait_unless_a_rule_requires_the_version() {
    let release = Release::empty().await;
    release.publish("1.1.0", &key(1));
    let mut device = Device::of(&release);
    device.config.automatic = true;
    let mut updater = device.updater();
    updater.check(false).await;
    let now = unix_now();
    assert!(!updater.due(now));
    assert!(updater.due(now + 24 * 60 * 60));

    let requires = |text: &str| {
        let version = text.parse::<ClientVersion>().unwrap();
        device
            .shared
            .update_updates(|updates| updates.required = Some(version));
    };
    // What it asks for is not in this release either.
    requires("1.2.0");
    assert!(!updater.due(now));
    requires("1.1.0");
    assert!(updater.due(now));
    // Not in the middle of a registration or a switch.
    device.shared.set_unsettled(true);
    assert!(!updater.due(now));
    device.shared.set_unsettled(false);

    // One that failed is not tried again by itself, also after a restart.
    device.installer.fails.store(true, Ordering::Relaxed);
    updater.install_if_due().await;
    assert_eq!(device.installed().as_deref(), Some(PACKAGE));
    assert_eq!(device.problem(), Some(UpdateProblem::Installer));
    assert!(!updater.due(now));
    let mut updater = device.updater();
    updater.check(false).await;
    assert!(!updater.due(now + 48 * 60 * 60));
    // The next version is.
    release.publish("1.1.1", &key(1));
    updater.check(false).await;
    assert!(updater.due(now));
}
