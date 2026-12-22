# acequia

Self-hosted, open source mesh VPN with policy-driven access and DNS filtering

Multi-platform application built on [istmo](https://crates.io/crates/istmo):
one Rust crate drives Android iOS desktop.

Author: Sergio Ribera <contact@sergioribera.rs>
License: MIT OR Apache-2.0 ([LICENSE-MIT](LICENSE-MIT),
[LICENSE-APACHE](LICENSE-APACHE); third-party notices ship with every
package as `THIRD-PARTY-NOTICES.html`, `just notices` writes them).
Security reports: [SECURITY.md](SECURITY.md). Privacy policy:
[PRIVACY.md](PRIVACY.md).

## Install

One command picks the right package for your system (`.deb`, `.rpm` or
Arch package on Linux, `.pkg` on macOS), checks it against the release's
`SHA256SUMS` and installs it. The services are registered and started by
the package itself.

```sh
# Desktop client: the app (tray) and the privileged acequia-service.
curl -fsSL https://github.com/SergioRibera/acequia/releases/latest/download/install.sh | sh

# Headless node for servers: acequia-service and the acequia command line, no GUI.
curl -fsSL https://github.com/SergioRibera/acequia/releases/latest/download/install.sh | sh -s -- node

# Coordinator: the control plane of your network.
curl -fsSL https://github.com/SergioRibera/acequia/releases/latest/download/install.sh | sh -s -- coordinator
```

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

- Operators: [install](docs/ops/install.md), [configuration
  reference](docs/ops/configuration.md), [TLS proxy](docs/ops/tls-proxy.md),
  [identity providers](docs/ops/providers.md), [upgrade](docs/ops/upgrade.md),
  [backup and restore](docs/ops/backup.md), [metrics](docs/ops/metrics.md),
  [HTTP API](docs/api/README.md).
- Users and admins: [joining](docs/user/join.md), [exit
  nodes](docs/user/exit-nodes.md), [several networks](docs/user/networks.md),
  [administering](docs/user/admin.md).
- Security: [threat model](docs/threat-model.md), [SECURITY.md](SECURITY.md).
- Design: [docs/design.md](docs/design.md), decision log in
  [AGENTS.md](AGENTS.md).

## Selected features

- Archetype: `app`
- Platforms: android ios desktop
- CI: github-actions 
- Plugins: AppLifecycle DeepLinks istmo-opener 
- UI framework: `freya` (see `src/app.rs`)
- Desktop packaging: nix-bundle-app (`nix build .#bundles`, every product and format of `nix/targets.nix` for the host)
- Publish targets: github-release 

Requires Rust 1.89 or newer.

## Quickstart

```sh
cargo build         # also runs build.rs: Kotlin / Swift glue, istmo doctor
git add Cargo.lock   # Nix builds and releases read the locked versions
just run            # desktop shell
just build-android  # debug APK (Gradle runs cargo for every ABI)
just build-ios      # xcodegen + simulator build (Xcode runs cargo)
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
  `dev.istmo.runtime.IstmoGameActivity`; subclass it to add Kotlin code.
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

| Product | Contents | Linux | macOS | Windows |
|---|---|---|---|---|
| `acequia` (client) | `acequia` (app and command line), `acequia-service` | deb, rpm, Arch | pkg | msi, nsis |
| `acequia-node` | `acequia` (command line only), `acequia-service`, no GUI library | deb, rpm, Arch | pkg | msi, nsis |
| `acequia-coordinator` | `acequia-coordinator` | deb, rpm, Arch | pkg | msi, nsis |

Linux: x86_64 and aarch64; macOS: Apple silicon (nixpkgs dropped
x86_64-darwin); Windows: x86_64, cross-built from Linux with the MSVC SDK
(`nix/windows.nix`). The client and the node ship the same service and
conflict with each other. Android ships per-ABI and universal APKs and a
Play Store `.aab`.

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
- signs when the secrets exist, and ships unsigned otherwise:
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
  `install.ps1`, `SHA256SUMS`, notes from git-cliff (`cliff.toml`; a
  hand-written `release-notes/<tag>.md` wins) and `latest.json`: every
  file with product, platform, arch, kind, size and sha256, ready for an
  in-app update check. Tags with a `-` are pre-releases.

## Continuous integration

`.github/workflows/ci.yml` runs `cargo fmt --check`, `cargo clippy` and
`cargo test --workspace --all-targets` on Linux and macOS, an MSRV check,
the release APK in the Android dev shell, an iOS simulator build, every
Linux installer with the install scripts (`nix build .#bundles
.#install-scripts`) and actionlint. Releases fire on `v*` tags.
