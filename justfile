set shell := ["bash", "-cu"]

# Host build. Also runs build.rs, which regenerates the Kotlin / Swift glue.
build:
    cargo build --release

test:
    cargo test --workspace --all-targets

fmt:
    cargo fmt --all

lint:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings

# Android debug APK. The `io.github.sergioribera.istmo` Gradle plugin runs
# cargo for every ABI; `./gradlew istmoDoctor` checks the toolchain.
build-android:
    cd android && ./gradlew assembleDebug

# Play Store release bundle. Requires the ANDROID_RELEASE_* env vars.
release-android:
    cd android && ./gradlew bundleRelease

# iOS simulator build. `cargo check` writes the xcodegen fragment
# (`istmo-plugins.yml`) before the project is generated; Xcode's pre-build
# phase (`ios/.istmo/build-rust.sh`) then builds the Rust library.
build-ios:
    cargo check
    cd ios && xcodegen generate && \
        xcodebuild -project AcequiaApp.xcodeproj \
                   -scheme  AcequiaApp \
                   -destination 'generic/platform=iOS Simulator' build

# Desktop bundles for the host: every format `nix/targets.nix` lists for it.
bundle-desktop:
    nix build .#bundles

# Windows bundles, cross-built from Linux (x86_64-linux hosts only).
bundle-windows:
    nix build .#windows-bundles

# Run the desktop shell (in-process runtime + Rust hosts / emulator thread).
run:
    cargo run


# The release matrix (nix/targets.nix) as the workflow sees it.
matrix:
    nix run .#matrix | jq .


# Client service tests that need a real TUN device and netlink, run as root
# of an unprivileged user + network namespace (no sudo). Built outside the
# namespace, which has no network.
test-netns:
    cargo test -p acequia-service --test netns --test daemon_netns --no-run
    unshare -rn cargo test --offline -p acequia-service --test netns --test daemon_netns -- --ignored --test-threads=1 --nocapture

# Coordinator tests against a throwaway Postgres (initdb in a temp dir,
# Unix socket only, removed afterwards). Needs `initdb`/`pg_ctl` (dev shell).
test-postgres:
    #!/usr/bin/env bash
    set -euo pipefail
    dir=$(mktemp -d)
    trap 'pg_ctl -D "$dir/data" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$dir"' EXIT
    initdb -D "$dir/data" -U postgres --auth=trust >/dev/null
    pg_ctl -D "$dir/data" -o "-k $dir -c listen_addresses=''" -l "$dir/log" -w start >/dev/null
    ACEQUIA_TEST_POSTGRES="postgres://postgres@localhost/postgres?host=$dir" \
        cargo test -p acequia-coordinator --lib --test coordinator --test control --test admin -- --nocapture postgres::
