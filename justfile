set shell := ["bash", "-cu"]

# Host build. Also runs build.rs, which regenerates the Kotlin / Swift glue.
build:
    cargo build --release

test:
    cargo test --workspace --all-targets

# Golden vectors of the frozen formats (docs/compatibility.md): append the
# fixtures of new variants (never rewrites one), and check against `base`
# that no fixture line changed.
golden-update:
    ACEQUIA_UPDATE_GOLDEN=1 cargo test --workspace --all-targets

golden-append-only base="origin/main":
    scripts/golden-append-only.sh {{base}}

# `just test` in the parts CI runs side by side; together they are every
# package of the workspace.
test-group group:
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{group}}" in
        core) packages="-p acequia-core -p acequia-ipc -p acequia-dns -p acequia-session -p acequia-policy" ;;
        coordinator) packages="-p acequia-coordinator" ;;
        tunnel) packages="-p acequia-tunnel -p acequia-service -p acequia-ios-tunnel" ;;
        app) packages="-p acequia" ;;
        *) echo "unknown group {{group}}: core, coordinator, tunnel or app" >&2; exit 2 ;;
    esac
    cargo test --locked --all-targets $packages

fmt:
    cargo fmt --all

lint:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings

# Android debug APK. The `io.github.sergioribera.istmo` Gradle plugin runs
# cargo for every ABI; `gradle istmoDoctor` checks the toolchain. Run it in
# `nix develop .#android` (SDK, NDK, JDK and Gradle).
build-android:
    cd android && gradle assembleDebug

# Release APKs (one per ABI of nix/targets.nix plus a universal one) and
# the Play Store bundle, in `nix develop .#android`. Signed with the
# ANDROID_RELEASE_KEYSTORE / _STORE_PASSWORD / _KEY_ALIAS / _KEY_PASSWORD
# keystore when set, with the debug key otherwise.
release-android:
    cd android && gradle assembleRelease bundleRelease "-Pistmo.abis=$(nix run ..#matrix | jq -r .android.abis)"

# iOS simulator build. `cargo check` writes the xcodegen fragment
# (`istmo-plugins.yml`) before the project is generated; Xcode's pre-build
# phase (`ios/.istmo/build-rust.sh`) then builds the Rust library.
build-ios:
    cargo check
    cd ios && xcodegen generate && \
        xcodebuild -project AcequiaApp.xcodeproj \
                   -scheme  AcequiaApp \
                   -destination 'generic/platform=iOS Simulator' build

# Desktop installers for the host: every product and format
# `nix/targets.nix` lists for it (`.#<client|node|coordinator>-bundle-<format>`
# builds one).
bundle-desktop:
    nix build .#bundles

# Installs, upgrades and removes the Linux packages in systemd containers of
# Debian, Ubuntu, Fedora and Arch (podman preferred; scripts/package-test.sh).
# `just package-test --distro arch --product node` narrows it.
package-test *args:
    scripts/package-test.sh {{args}}

# Runs the coordinator's and the node's container images (nix/images.nix)
# with Docker or rootful Podman (scripts/image-test.sh).
image-test *args:
    scripts/image-test.sh {{args}}

# Windows installers, cross-built from Linux (x86_64-linux hosts only).
bundle-windows:
    nix build .#windows-bundles

# install.sh / install.ps1 for every product and system of the release.
install-scripts:
    nix build .#install-scripts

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
    cargo test -p acequia-service --test netns --test daemon_netns --test mesh_netns --test exit_netns --test enroll_netns --test networks_netns --test analytics_netns --test device_keys_netns --no-run
    unshare -rn cargo test --offline -p acequia-service --test netns --test daemon_netns --test mesh_netns --test exit_netns --test enroll_netns --test networks_netns --test analytics_netns --test device_keys_netns -- --ignored --test-threads=1 --nocapture

# How long traffic waits for a session and for a dead path to be noticed, over
# a network with delay (`LAB_RUNS` repetitions, 5 by default). Prints, never fails on
# a number.
latency-lab:
    cargo test -p acequia-service --test latency_lab --no-run
    ACEQUIA_SERVICE_DATAPLANE__KEEPALIVE_SECS=10 sh -c 'for part in the_direct_path_works only_the_relay_works_at_first a_lossy_path_is_kept a_full_link; do unshare -rn cargo test --offline -p acequia-service --test latency_lab $part -- --ignored --nocapture & done; wait'

# Third-party notices (scripts/third-party-notices.sh): every package and
# the APK ship them; this writes a copy to look at. `deny` checks the
# licences, advisories, bans and sources policy of deny.toml.
notices out="target/THIRD-PARTY-NOTICES.html":
    scripts/third-party-notices.sh {{out}}

deny:
    cargo deny --all-features check

# Fuzz targets of every parser of untrusted input (fuzz/, its own
# workspace): `just fuzz <target> [seconds]` runs one with libFuzzer, from
# the committed seeds (fuzz/seeds/<target>) into a local corpus
# (fuzz/corpus/<target>); crashes land in fuzz/artifacts/<target>.
# `just fuzz-all [seconds]` runs each in turn, `just fuzz-list` lists
# them. A nightly compiler and cargo-fuzz come from `nix develop .#fuzz`,
# entered here unless cargo-fuzz is already on PATH.
fuzz target seconds="60":
    #!/usr/bin/env bash
    set -euo pipefail
    cd fuzz
    mkdir -p "corpus/{{target}}"
    run=(cargo fuzz run "{{target}}" "corpus/{{target}}" "seeds/{{target}}" -- \
        -max_total_time={{seconds}} -rss_limit_mb=4096 -timeout=10)
    if command -v cargo-fuzz >/dev/null; then "${run[@]}"; else nix develop ..#fuzz -c "${run[@]}"; fi

fuzz-list:
    @cd fuzz && sed -n 's/^name = "\([a-z_]*\)"$/\1/p' Cargo.toml | grep -vx -e acequia-fuzz -e seeds

fuzz-all seconds="60":
    #!/usr/bin/env bash
    set -euo pipefail
    for target in $(just fuzz-list); do just fuzz "$target" {{seconds}}; done

# Rewrites fuzz/seeds from the real encoders (after a wire change).
fuzz-seeds:
    #!/usr/bin/env bash
    set -euo pipefail
    cd fuzz
    rm -rf seeds
    if command -v cargo-fuzz >/dev/null; then cargo run -q --bin seeds; else nix develop ..#fuzz -c cargo run -q --bin seeds; fi

# Coordinator tests on Postgres (the SQLite variants run in `just test`):
# against the server ACEQUIA_TEST_POSTGRES names (CI's service container),
# or else a throwaway one (initdb in a temp dir, Unix socket only, removed
# afterwards; needs `initdb`/`pg_ctl` from the dev shell). The socket
# directory is kept short: Unix socket paths are limited to 107 bytes.
postgres_tests := "--lib --test analytics --test dns_lists --test dns_rules --test analytics_net --test analytics_fleet --test coordinator --test control --test admin --test admin_security --test login --test leave --test api --test webhooks --test migrations --test metrics --test backup --test key_rotation --test device_keys --test operator --test suspension --test scim"

test-postgres:
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -z "${ACEQUIA_TEST_POSTGRES:-}" ]; then
        dir=$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/aqpg.XXXXXX")
        trap 'pg_ctl -D "$dir/data" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$dir"' EXIT
        initdb -D "$dir/data" -U postgres --auth=trust >/dev/null
        pg_ctl -D "$dir/data" -o "-k $dir -c listen_addresses='' -c max_connections=500" -l "$dir/log" -w start >/dev/null
        export ACEQUIA_TEST_POSTGRES="postgres://postgres@localhost/postgres?host=$dir"
    fi
    cargo test --locked -p acequia-coordinator ${ACEQUIA_POSTGRES_TESTS:-{{postgres_tests}}} -- --nocapture postgres::

# Load and soak test (crates/acequia-coordinator/tests/soak.rs): two
# replicas over Postgres and `nodes` real node sessions for `secs` seconds
# of steady state after a registration storm, replica `a` stopped and
# started again halfway. Postgres as in `test-postgres`; release build.
# More knobs: ACEQUIA_SOAK_GROUP, ACEQUIA_SOAK_POLICY_SECS,
# ACEQUIA_SOAK_SAMPLE_SECS, ACEQUIA_SOAK_POOL.
soak nodes="2000" secs="600":
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -z "${ACEQUIA_TEST_POSTGRES:-}" ]; then
        dir=$(mktemp -d "${XDG_RUNTIME_DIR:-/tmp}/aqpg.XXXXXX")
        trap 'pg_ctl -D "$dir/data" -m immediate stop >/dev/null 2>&1 || true; rm -rf "$dir"' EXIT
        initdb -D "$dir/data" -U postgres --auth=trust >/dev/null
        pg_ctl -D "$dir/data" -o "-k $dir -c listen_addresses='' -c max_connections=200" -l "$dir/log" -w start >/dev/null
        export ACEQUIA_TEST_POSTGRES="postgres://postgres@localhost/postgres?host=$dir"
    fi
    ulimit -n "$(ulimit -Hn)"
    ACEQUIA_SOAK_NODES={{nodes}} ACEQUIA_SOAK_SECS={{secs}} \
        cargo test --locked --release -p acequia-coordinator --test soak -- soak --exact --ignored --nocapture

# Clippy for macOS and Windows from Linux, as istmo checks its desktop
# backends: checking does not link, so the targets' standard libraries are
# enough. The toolchain is the stable one of the fenix revision istmo's
# flake pins, at the istmo revision `Cargo.toml` patches in, combined with
# the targets' rust-std. Library and binary only: the tests run on Linux.
# aws-lc-sys (rustls, under the blocklist downloads) compiles C for the
# target in its build script, which needs that target's C toolchain; as
# nothing is linked, its script is overridden with the cfg that selects
# its pregenerated bindings for the target, and the `include` metadata
# aws-lc-rs's script asks for (never read when nothing is compiled).
# blake3's script compiles its SIMD C and assembly with the target's C
# compiler unless its `pure` feature is on, which it reads from
# `CARGO_FEATURE_PURE` in its environment. ring (zudp's AEAD) compiles C
# and assembly too and only emits link directives, so its script is
# overridden with none.
# `clippy-cross` checks the client service and the command line as a
# server build has it (`acequia` without `gui`); `just clippy-cross
# x86_64-pc-windows-msvc` picks targets, `just clippy-target <crates>
# <targets> [cargo args]` checks any set.

cross_targets := "aarch64-apple-darwin x86_64-apple-darwin x86_64-pc-windows-msvc x86_64-pc-windows-gnu"

clippy-cross targets=cross_targets:
    just clippy-target acequia-service "{{targets}}"
    just clippy-target acequia "{{targets}}" "--no-default-features --features cli"

clippy-target crates targets=cross_targets args="":
    #!/usr/bin/env bash
    set -euo pipefail
    rev=$(sed -n 's/^istmo-vpn .*rev = "\([0-9a-f]*\)".*/\1/p' Cargo.toml)
    awslc=$(sed -n '/^name = "aws-lc-sys"$/{n;s/^version = "\(.*\)"$/aws_lc_\1/p;}' Cargo.lock | tr . _)
    ring=$(sed -n '/^name = "ring"$/{n;s/^version = "\(.*\)"$/ring_core_\1_/p;}' Cargo.lock | tr . _)
    std=""
    for target in {{targets}}; do std="$std f.targets.$target.stable.rust-std"; done
    toolchain=$(nix build --no-link --print-out-paths --impure --expr "
      let
        istmo = builtins.getFlake \"github:SergioRibera/istmo/$rev\";
        f = istmo.inputs.fenix.packages.\${builtins.currentSystem};
      in f.combine [ f.stable.toolchain $std ]")
    awslc_version=$(sed -n '/^name = "aws-lc-sys"$/{n;s/^version = "\(.*\)"$/\1/p;}' Cargo.lock)
    for target in {{targets}}; do
        # aws-lc-sys ships bindings for some targets and `universal` ones
        # for the rest (iOS, x86_64 Android), as its build script picks;
        # every one of them declares the private-seed call its build script
        # announces with `aws_lc_has_native_private_seed`.
        bindings="${target//-/_}"
        if ! ls "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/"aws-lc-sys-$awslc_version/src/${bindings}_crypto.rs" >/dev/null 2>&1; then
            bindings=universal
        fi
        for crate in {{crates}}; do
            echo "== clippy $crate --target $target"
            PATH="$toolchain/bin:$PATH" CARGO_TARGET_DIR=target/cross CARGO_FEATURE_PURE=1 \
                cargo clippy -p "$crate" --target "$target" --lib --bins --locked {{args}} \
                --config "target.$target.$awslc.rustc-cfg=[\"$bindings\", \"aws_lc_has_native_private_seed\"]" \
                --config "target.$target.$awslc.include=\"\"" \
                --config "target.$target.$ring.rustc-link-search=[]" -- -D warnings
        done
    done

# Clippy for Android and iOS the same way (`clippy-target`): the tunnel
# core with the OS tunnel (`mobile`), the iOS packet tunnel extension, the
# shared crates it links (`acequia-dns` without blocklist downloads, as
# the tunnel links it) and the app. The app's Android build scripts need
# the Android SDK and NDK (Freya's `mundy` reads android.jar, GameActivity
# compiles C++): run it in `nix develop .#android`.
# The app is skipped for iOS targets: freya-winit 0.5 depends on rfd on
# every target but Android and rfd has no iOS backend, so it does not
# compile there until Freya gates rfd off iOS (docs/upstream.md).

mobile_targets := "aarch64-linux-android x86_64-linux-android aarch64-apple-ios aarch64-apple-ios-sim"

clippy-mobile targets=mobile_targets:
    #!/usr/bin/env bash
    set -euo pipefail
    just clippy-target "acequia-tunnel acequia-ios-tunnel" "{{targets}}" "--features acequia-tunnel/mobile"
    just clippy-target "acequia-core acequia-ipc acequia-session" "{{targets}}"
    just clippy-target acequia-dns "{{targets}}" --no-default-features
    app_targets=""
    for target in {{targets}}; do
        case "$target" in
            *-apple-ios*) echo "== skip clippy acequia --target $target (rfd has no iOS backend)" ;;
            *) app_targets="$app_targets $target" ;;
        esac
    done
    if [ -n "$app_targets" ]; then just clippy-target acequia "${app_targets# }"; fi
