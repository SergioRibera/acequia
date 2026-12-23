# acequia

Self-hosted, open source mesh VPN with policy-driven access and DNS filtering

Multi-platform application built on
[istmo](https://github.com/SergioRibera/istmo) (platform layer) and
[zudp](https://github.com/OxidShell/zudp) (transport), both taken from git
revisions pinned in `Cargo.toml`: one Rust crate drives the desktop app, the client service and the Android
app (see [Platforms](#platforms) for what is supported).

Author: Sergio Ribera <contact@sergioribera.rs>
License: MIT OR Apache-2.0 ([LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE); third-party notices ship with every
package as `THIRD-PARTY-NOTICES.html`, `just notices` writes them).
Security reports: [SECURITY.md](SECURITY.md). Privacy policy:
[PRIVACY.md](PRIVACY.md). Help: [SUPPORT.md](SUPPORT.md). Contributing:
[CONTRIBUTING.md](CONTRIBUTING.md).

**Nothing has been released yet.** The version is `0.1.0`; the install
commands and release links below work once the first release exists. What
is missing for 1.0 is in
[docs/production-readiness.md](docs/production-readiness.md).

## Platforms

| Platform | Status | What that means |
|---|---|---|
| Linux (x86_64, aarch64): client, node, coordinator | **Supported** | Built, installed and tested on every release ([docs/ops/install.md](docs/ops/install.md#supported-distributions)). The coordinator on SQLite or Postgres. |
| Android | **Supported** | APKs and `.aab` on every release. |
| macOS (Apple silicon) | **Preview** | Built, packaged and compile-checked; never run in production. |
| Windows (x86_64) | **Preview** | Built, packaged and compile-checked; never installed or run in production. |
| iOS | **Not available** | Does not compile (see below). |

What "preview" means today (from the [decision log](docs/decisions/README.md)):

- **Runtime untested.** The client service, the app and the coordinator
  build and pass clippy for macOS and Windows, but the tunnel device,
  routes, system DNS (resolver files, NRPT), launchd and the Windows
  service manager, the socket bypass for exit nodes, pf anchors and the
  Wintun driver have never run there (["Runtime on macOS and
  Windows is untested"](docs/decisions/data-plane.md#12-15-the-client-service-uses-istmo-vpns),
  ["Not installed on Windows"](docs/decisions/releases.md#12-15-windows-bundles-ship-the-signed-wintun)).
- **Posture reports only the client version** on macOS and Windows: no
  disk encryption, firewall or OS-update check, so a rule that requires
  them denies every Mac and Windows device ([service relay
  entry](docs/decisions/client-service.md#12-15-the-service-relays-the-admin-api)).
- **Windows refuses to be an exit node** (`exit.enabled` is a
  configuration error): its NAT has none of the guards Linux and macOS
  install ([Node hardening](docs/decisions/client-service.md#12-15-node-hardening)). macOS exit serving (`pf`) only
  builds.
- **Key files on Windows** are meant to be readable by their owner,
  `SYSTEM` and administrators only (istmo's `private_files` sets the ACL),
  but that code has never run there. The Windows coordinator is
  preview-only and requires the explicit preview opt-in documented in
  [docs/ops/install.md](docs/ops/install.md#windows-coordinator-preview).
- **Installers are unsigned.** The project has no Apple or Windows
  certificates and none are planned for now, so Gatekeeper and SmartScreen
  warn. The workflow can sign: macOS `.pkg`s are signed and notarized
  and Windows installers Authenticode-signed only when the release had
  the certificates; the release notes say which
  ([docs/ops/release-signing.md](docs/ops/release-signing.md)).

**iOS is not available.** The app does not compile for iOS until Freya
stops depending on `rfd` there ([docs/upstream.md](docs/upstream.md),
"Freya: no rfd on iOS"); the packet tunnel extension was never built or
run on a device. No iOS build is released.

## Install

One command picks the right package for your system (`.deb`, `.rpm` or
Arch package on Linux, `.pkg` on macOS), checks it against the release's
`SHA256SUMS` and installs it ([how to verify more than
that](docs/ops/verify-release.md)). The services are registered and started by
the package itself.

```sh
# Desktop client: the app (tray) and the privileged acequia-service.
curl -fsSL https://github.com/SergioRibera/acequia/releases/latest/download/install.sh | sh

# Headless node for servers: acequia-service and the acequia command line, no GUI.
curl -fsSL https://github.com/SergioRibera/acequia/releases/latest/download/install.sh | sh -s -- node

# Coordinator: the control plane of your network.
curl -fsSL https://github.com/SergioRibera/acequia/releases/latest/download/install.sh | sh -s -- coordinator
```

macOS and Windows are **preview** builds ([Platforms](#platforms)); the
install scripts say so before they download anything.
Windows (PowerShell, as an administrator for the MSI):

```powershell
iwr https://github.com/SergioRibera/acequia/releases/latest/download/install.ps1 -OutFile install.ps1
.\install.ps1 client   # or node, coordinator
```

Options: `--version vX.Y.Z`, `--format deb|rpm|archlinux|pkg|msi|nsis`,
`--list`, `--uninstall`. Android: the APKs on the release page.

**First steps.** The coordinator creates its organization the first time
it starts (domain from `org.domain` in
`/etc/acequia-coordinator/config.toml`, `acequia.internal` otherwise; its
keys and SQLite database in `/var/lib/acequia-coordinator`) and writes a
one-use invite for the first owner to an owner-only file (the log only says where; the invite is a secret and is never logged):

```sh
sudo cat /var/lib/acequia-coordinator/setup-link
# or, with the service's paths:
sudo env XDG_CONFIG_HOME=/etc XDG_STATE_HOME=/var/lib acequia-coordinator setup-link
```

`setup-link --new` issues a fresh owner invite when the first one
expired; it writes the database, so run it as the service runs, not as
root against the SQLite file:
`sudo systemd-run --pty --wait -p DynamicUser=yes -p StateDirectory=acequia-coordinator -E XDG_CONFIG_HOME=/etc -E XDG_STATE_HOME=/var/lib /usr/bin/acequia-coordinator setup-link --new`.

List the coordinator's public address in `invite.endpoints` to get a
link; without it the file holds the code, the coordinator key and the
`acequia login` command to type. On a node (or the client),
`acequia login '<link>'` registers the device; the desktop app opens
the same links.

## Documentation

- Operators: [install](docs/ops/install.md),
  [containers](docs/ops/containers.md), [configuration
  reference](docs/ops/configuration.md), [TLS proxy](docs/ops/tls-proxy.md),
  [identity providers](docs/ops/providers.md), [people and groups from a
  directory (SCIM)](docs/ops/scim.md), [upgrade](docs/ops/upgrade.md),
  [Postgres](docs/ops/postgres.md), [backup and restore](docs/ops/backup.md),
  [testing on real networks](docs/ops/field-test.md),
  [day-to-day operation](docs/ops/operations.md) (checks, bulk revocation,
  exports, erasure, retention), [key rotation](docs/ops/key-rotation.md),
  [metrics](docs/ops/metrics.md),
  [release signing](docs/ops/release-signing.md), [verifying a
  release](docs/ops/verify-release.md),
  [HTTP API](docs/api/README.md).
- Users and admins: [joining](docs/user/join.md), [exit
  nodes](docs/user/exit-nodes.md), [several networks](docs/user/networks.md),
  [administering](docs/user/admin.md), [when something does not
  work](docs/user/troubleshooting.md).
- Security: [threat model](docs/threat-model.md), [SECURITY.md](SECURITY.md).
- Project: [changelog](CHANGELOG.md), [release
  policy](docs/release-policy.md), [compatibility](docs/compatibility.md),
  [code of conduct](CODE_OF_CONDUCT.md).
- Design: [docs/design.md](docs/design.md), [decision
  log](docs/decisions/README.md).

## Selected features

- Archetype: `app`
- Platforms: Linux and Android supported; macOS and Windows preview; iOS
  not available ([Platforms](#platforms))
- CI: github-actions 
- Plugins: AppLifecycle DeepLinks istmo-opener 
- UI framework: `freya` (see `src/app.rs`)
- Desktop packaging: nix-bundle-app (`nix build .#bundles`, every product and format of `nix/targets.nix` for the host)
- Publish targets: github-release 

Rust: 1.95 or newer ([release policy](docs/release-policy.md#rust-version));
development uses the toolchain `rust-toolchain.toml` and the flake pin.

## Quickstart

```sh
cargo build         # also runs build.rs: Kotlin / Swift glue, istmo doctor
git add Cargo.lock   # Nix builds and releases read the locked versions
just run            # desktop shell
just build-android  # debug APK (Gradle runs cargo for every ABI)
just build-ios      # xcodegen + simulator build; fails today (docs/upstream.md)
just bundle-desktop # deb/rpm/arch/pkg installers of every product via nix-bundle-app
```

## How it fits together

- `istmo.toml` is the single source of truth for the app id, name,
  version, icon and minimum OS versions.
- `build.rs` (`istmo_build::emit()`) runs on every cargo build with the
  `gui` feature. It reads
  `istmo.toml` and the manifest of every istmo plugin crate the app
  depends on, and generates the native glue: dispatchers, codecs and an
  `IstmoPluginRegistry` that registers every plugin backend. Warnings
  prefixed `istmo doctor:` point at setup mistakes.
- `src/lib.rs` declares the runtime (`istmo::runtime!`) and the
  `#[istmo::mobile_app]` entry point. Plugin crates are wired
  automatically; built-in `istmo::plugins` clients are listed there.
- `src/app.rs` holds the shared app state and UI.
- `src/main.rs` + `src/desktop.rs` run the same app on an in-process runtime;
  plugins with a desktop backend run in-process, calls to the others fail
  with a log line until you emulate them.
- Features: `gui` (the app) and `cli` (`src/cli`, the command line of the
  client service, desktop only); both by default. `acequia` opens the app,
  `acequia <command>` (`acequia --help`) runs a command. A server or
  headless build is `cargo build --no-default-features --features cli`
  and links no graphics stack; phones build `gui`. On Windows the command
  line is `acequia.exe` (console) and the app `acequia-app.exe` (no
  console window, `src/bin/acequia-app.rs`).
- `android/` is a plain Gradle project. The `io.github.sergioribera.istmo`
  plugin builds the crate for every ABI, links the plugins' Kotlin sources,
  manifests and dependencies, and applies `[app]`. The launcher activity is
  `rs.sergioribera.acequia.AcequiaActivity`, a subclass of istmo's
  `IstmoGameActivity`.
  The repo ships no Gradle wrapper: run `gradle wrapper` once in
  `android/`, and `./gradlew istmoDoctor` to check the toolchain.
- `ios/` is an xcodegen project. Run one `cargo build` (or `cargo check`)
  before `xcodegen generate`: it writes `ios/AcequiaApp/istmo-plugins.yml`
  (plugin sources, app identity, link settings, the cargo pre-build phase)
  and `ios/.istmo/`. `main.swift` is `IstmoApp.run()`.

Adding a plugin crate is a `cargo add istmo-<plugin>`: the next build
wires its client in Rust and registers its native backend.

## Releases

Three desktop products, each a native installer that registers and
starts its service:

| Product | Contents | Linux (supported) | macOS (preview) | Windows (preview) |
|---|---|---|---|---|
| `acequia` (client) | `acequia` (app and command line), `acequia-service` | deb, rpm, Arch | pkg | msi, nsis |
| `acequia-node` | `acequia` (command line only), `acequia-service`, no GUI library | deb, rpm, Arch | pkg | msi, nsis |
| `acequia-coordinator` | `acequia-coordinator` | deb, rpm, Arch | pkg | msi, nsis |

Linux: x86_64 and aarch64; macOS: Apple silicon (nixpkgs dropped
x86_64-darwin); Windows: x86_64, cross-built from Linux with the MSVC SDK
(`nix/windows.nix`). The client and the node ship the same service and
conflict with each other. Android ships per-ABI and universal APKs and a
Play Store `.aab`. macOS and Windows are preview builds and iOS is not
released ([Platforms](#platforms)).

`nix/targets.nix` lists what gets built: products and formats per system,
and the Android ABIs. `nix run .#matrix` turns it into the matrix
`.github/workflows/release.yml` fans out over, and `.#install-scripts`
writes `install.sh` / `install.ps1` from the file names of every system's
bundles (nix-bundle-app's multi-product install scripts), so shipping a
new format is a change to that file only. `nix/package.nix` builds each
product from cargo steps: the client builds `acequia` with the `gui` and
`cli` features, the node with `cli` alone (no GUI library), and Windows a
console `acequia.exe` plus the windowed `acequia-app.exe`.

Pushing a `v*` tag (its version must match `Cargo.toml`), or running the
workflow by hand with a tag:

- builds every product's installers with Nix and nix-bundle-app on each
  system (Linux x86_64 and aarch64, macOS on Apple silicon, Windows from
  Linux), through the attic cache at `cache.sergioribera.rs`;
- builds the APKs and the `.aab` in the Android dev shell
  (`nix develop .#android`);
- signs when the secrets exist, and ships unsigned otherwise (every
  secret and what happens without it:
  [docs/ops/release-signing.md](docs/ops/release-signing.md)):
  `ANDROID_KEYSTORE_B64` / `ANDROID_STORE_PASSWORD` / `ANDROID_KEY_ALIAS` /
  `ANDROID_KEY_PASSWORD` (release keystore; without it the debug key),
  `APPLE_CERTIFICATE_P12_BASE64` / `APPLE_CERTIFICATE_PASSWORD` (Developer
  ID Application, the `.app` inside each `.pkg`),
  `APPLE_INSTALLER_CERTIFICATE_P12_BASE64` /
  `APPLE_INSTALLER_CERTIFICATE_PASSWORD` (Developer ID Installer, the
  `.pkg`), `APPLE_API_ISSUER_ID` / `APPLE_API_KEY_ID` /
  `APPLE_API_KEY_P8_BASE64` (notarization), `WINDOWS_CERTIFICATE_PFX_BASE64`
  / `WINDOWS_CERTIFICATE_PASSWORD` (Authenticode), `GPG_PRIVATE_KEY` /
  `GPG_PASSPHRASE` (`SHA256SUMS.asc`); `ATTIC_TOKEN` pushes to the cache;
- publishes the GitHub release with the installers, `install.sh`,
  `install.ps1`, one CycloneDX SBOM per product, `SHA256SUMS`, a build
  provenance attestation of every file, notes from git-cliff (`cliff.toml`; a
  hand-written `release-notes/<tag>.md` wins), the platform status and
  install section of `.github/release-notes.md`, which also says which
  platforms shipped unsigned, and `latest.json`: every
  file with product, platform, arch, kind, size and sha256, which installed
  clients read to tell about (and, if an administrator wants, install) new
  versions; signed as `latest.json.sig` with `UPDATE_SIGNING_KEY`, whose
  public half (`UPDATE_PUBLIC_KEY`) is compiled into them. Tags with a `-` are
  pre-releases.

The workflow has never run on GitHub.

## Continuous integration

`.github/workflows/ci.yml` runs `just lint`, the tests in four groups,
the coordinator on Postgres, the end-to-end tests in network namespaces,
clippy for the Android targets and the debug APK, `cargo deny` and the
third-party notices, the fuzz targets' build, every Linux installer with
the install scripts (`nix build .#bundles .#install-scripts`) and
actionlint. macOS and Windows get clippy and the platform-neutral tests
only, labelled preview; nothing builds the iOS app. Releases fire on `v*`
tags.
