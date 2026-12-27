# Developing acequia

How the repository builds, packages and releases. To set up a machine and
what to run before a pull request, see [CONTRIBUTING.md](../CONTRIBUTING.md);
for the architecture, [docs/design.md](design.md).

One Rust crate drives the desktop app, the command line and the Android app,
built on [istmo](https://github.com/SergioRibera/istmo) (platform layer),
[zudp](https://github.com/OxidShell/zudp) (transport) and
[Freya](https://freyaui.dev) (interface). istmo and zudp are taken from git
revisions pinned in `Cargo.toml`. Rust 1.95 or newer
([release policy](release-policy.md#rust-version)); development uses the
toolchain of `rust-toolchain.toml`.

## Commands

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
- `src/actions` (Linux) serves the actions of
  `linux/rs.sergioribera.acequia.json` on the session bus, for the broker of
  [App Actions](https://github.com/app-actions/app-actions). D-Bus starts
  `acequia --background` for them: unlike a launch by the person, it does
  not start a service that quitting stopped.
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
released ([Platforms](../README.md#platforms)).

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
  [docs/ops/release-signing.md](ops/release-signing.md)):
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

## Continuous integration

`.github/workflows/ci.yml` runs `just lint`, the tests in four groups,
the coordinator on Postgres, the end-to-end tests in network namespaces,
clippy for the Android targets and the debug APK, `cargo deny` and the
third-party notices, the fuzz targets' build, every Linux installer with
the install scripts (`nix build .#bundles .#install-scripts`) and
actionlint. macOS and Windows get clippy and the platform-neutral tests
only, labelled preview; nothing builds the iOS app. Releases fire on `v*`
tags.
