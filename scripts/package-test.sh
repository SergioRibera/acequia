#!/usr/bin/env bash
# Installs, upgrades and removes the Linux packages on real distributions.
#
# Every distribution runs in a container booted with systemd, so units,
# DynamicUser and maintainer scripts behave as on a host. Podman (rootless,
# `--systemd=always`) is preferred: nothing in the container can reach the
# host. Docker needs `--privileged` for systemd, which lets the container's
# systemd act on the host's devices, so it is only used on throwaway
# machines (CI=true, or PACKAGE_TEST_PRIVILEGED=1). Each product gets a
# fresh container:
#
#   coordinator  installed: service active, `acequia-coordinator --version`
#                on PATH, the first start wrote an owner-only setup-link that
#                `setup-link` prints; upgraded to the next version: still
#                active, keys, database, setup-link and config.toml kept;
#                removed: unit gone, nothing running, state and config kept.
#   node, client installed: service active, `acequia --version` on PATH, the
#                CLI reaches the service over IPC; the other product refuses
#                to install next to it (they conflict); upgraded and removed
#                as above.
#
# Removing (and purging on Debian) keeps the state directories on purpose:
# they hold the organization and device keys, which nothing can recreate.
#
# Usage: scripts/package-test.sh [--distro NAME]... [--product NAME]... [BUNDLES]
#
#   BUNDLES    the output of `nix build .#package-test-bundles` (built when
#              left out): `<product>-<format>` and `<product>-<format>-next`.
#   --distro   debian (12), ubuntu (24.04), ubuntu-22.04, fedora (42),
#              fedora-41, arch (default: all).
#   --product  coordinator, node, client (default: all).
#
# Environment: CONTAINER_ENGINE (podman or docker; default: podman when
# found), KEEP_CONTAINERS=1 leaves failed containers running for a look.

set -euo pipefail

all_distros=(debian ubuntu-22.04 ubuntu fedora-41 fedora arch)
all_products=(coordinator node client)
distros=()
products=()
bundles=""

while [ $# -gt 0 ]; do
  case "$1" in
    --distro) distros+=("$2"); shift 2 ;;
    --product) products+=("$2"); shift 2 ;;
    -h | --help) sed -n '2,34p' "$0"; exit 0 ;;
    -*) echo "unknown option $1" >&2; exit 2 ;;
    *) bundles="$1"; shift ;;
  esac
done
[ ${#distros[@]} -gt 0 ] || distros=("${all_distros[@]}")
[ ${#products[@]} -gt 0 ] || products=("${all_products[@]}")

engine="${CONTAINER_ENGINE:-}"
if [ -z "$engine" ]; then
  if command -v podman >/dev/null 2>&1; then engine=podman
  elif command -v docker >/dev/null 2>&1; then engine=docker
  else echo "neither podman nor docker found" >&2; exit 2
  fi
fi
case "$engine" in
  # Rootless: privileged only inside the user namespace, which unmasks
  # /proc and /sys so units can set up their own mount namespaces
  # (ProtectSystem, DynamicUser).
  podman) run_flags=(--systemd=always --privileged) ;;
  docker)
    if [ "${CI:-}" != true ] && [ "${PACKAGE_TEST_PRIVILEGED:-0}" != 1 ]; then
      echo "docker runs systemd only privileged, which can disturb this host;" >&2
      echo "use podman, or set PACKAGE_TEST_PRIVILEGED=1 on a throwaway machine" >&2
      exit 2
    fi
    run_flags=(--privileged --cgroupns=private --tmpfs /run --tmpfs /run/lock)
    ;;
  *) echo "unknown container engine $engine" >&2; exit 2 ;;
esac

repo="$(cd "$(dirname "$0")/.." && pwd)"
if [ -z "$bundles" ]; then
  bundles="$repo/result-package-test"
  nix build "$repo#package-test-bundles" -o "$bundles"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Flattens `<entry>/<file>` into `<entry>.<ext>`, so the container sees
# plain files whatever store paths the links point to.
for entry in "$bundles"/*; do
  name="$(basename "$entry")"
  for file in "$entry"/*; do
    case "$file" in
      *.deb) cp "$file" "$work/$name.deb" ;;
      *.rpm) cp "$file" "$work/$name.rpm" ;;
      *.pkg.tar.zst) cp "$file" "$work/$name.pkg.tar.zst" ;;
    esac
  done
done
chmod -R a+rX "$work"

log() { printf '\n=== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

# The base image of a distribution and how to add systemd to it.
image_of() {
  case "$1" in
    debian) echo "docker.io/library/debian:12" ;;
    ubuntu) echo "docker.io/library/ubuntu:24.04" ;;
    ubuntu-22.04) echo "docker.io/library/ubuntu:22.04" ;;
    fedora) echo "registry.fedoraproject.org/fedora:42" ;;
    fedora-41) echo "registry.fedoraproject.org/fedora:41" ;;
    arch) echo "docker.io/library/archlinux:latest" ;;
    *) echo "unknown distribution $1" >&2; return 2 ;;
  esac
}

format_of() {
  case "$1" in
    debian | ubuntu*) echo deb ;;
    fedora*) echo rpm ;;
    arch) echo archlinux ;;
  esac
}

ext_of() {
  case "$1" in
    deb) echo deb ;;
    rpm) echo rpm ;;
    archlinux) echo pkg.tar.zst ;;
  esac
}

build_image() {
  local distro="$1" base setup
  base="$(image_of "$distro")"
  case "$distro" in
    debian | ubuntu*)
      setup='ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends systemd systemd-sysv dbus ca-certificates procps'
      ;;
    fedora*) setup='RUN dnf install -y systemd procps-ng && dnf clean all' ;;
    arch) setup='RUN pacman -Sy --noconfirm --needed archlinux-keyring && pacman -Syu --noconfirm --needed systemd procps-ng' ;;
  esac
  "$engine" build -q -t "acequia-package-test-$distro" - >/dev/null <<EOF
FROM $base
ENV container=docker
$setup
# Nothing that touches devices or waits for a network the container has.
RUN systemctl mask systemd-udevd.service systemd-udev-trigger.service \
      systemd-udevd-control.socket systemd-udevd-kernel.socket \
      systemd-networkd-wait-online.service systemd-homed.service \
      systemd-firstboot.service systemd-resolved.service \
      getty@tty1.service console-getty.service 2>/dev/null || true
STOPSIGNAL SIGRTMIN+3
CMD ["/usr/lib/systemd/systemd"]
EOF
}

container=""
run() { "$engine" exec "$container" sh -c "$*"; }

# Whether command $1 succeeds and prints a line matching $2. Not a pipe:
# `grep -q` leaves at the first match, and a command still writing then fails.
prints() {
  local out
  out="$(run "$1")" && grep -q "$2" <<<"$out"
}

start_container() {
  # A terminal: systemd 26x exits at once without one.
  "$engine" run -d -t --name "$container" "${run_flags[@]}" --tmpfs /tmp \
    --device /dev/net/tun -v "$work:/packages:ro" \
    "acequia-package-test-$distro" >/dev/null
  # Booted when systemd answers; "degraded" (a unit the container cannot
  # run) is fine.

  for _ in $(seq 1 60); do
    [ "$("$engine" inspect -f '{{.State.Running}}' "$container")" = true ] ||
      fail "$container exited: $("$engine" logs "$container" 2>&1 | tail -n 5)"
    state="$(run 'systemctl is-system-running 2>/dev/null' || true)"
    case "$state" in running | degraded) return 0 ;; esac
    sleep 1
  done
  fail "systemd did not boot in $container (state: $state)"
}

stop_container() {
  local status="$1"
  if [ "$status" -ne 0 ] && [ "${KEEP_CONTAINERS:-0}" = 1 ]; then
    echo "kept $container for inspection"
    return
  fi
  "$engine" rm -f "$container" >/dev/null 2>&1 || true
}

# Package manager verbs per format. `$1` is a file under /packages or a
# package name.
pm_install() {
  case "$format" in
    deb) run "apt-get update -qq && apt-get install -y -qq /packages/$1 >/dev/null" ;;
    rpm) run "dnf install -y -q /packages/$1 >/dev/null" ;;
    archlinux) run "pacman -Sy --noconfirm >/dev/null && pacman -U --noconfirm /packages/$1 >/dev/null" ;;
  esac
}

pm_remove() {
  case "$format" in
    deb) run "apt-get remove -y -qq $1 >/dev/null" ;;
    rpm) run "dnf remove -y -q $1 >/dev/null" ;;
    archlinux) run "pacman -R --noconfirm $1 >/dev/null" ;;
  esac
}

pm_version() {
  case "$format" in
    deb) run "dpkg-query -W -f '\${Version}' $1" ;;
    rpm) run "rpm -q --qf '%{VERSION}' $1" ;;
    archlinux) run "pacman -Q $1 | cut -d' ' -f2 | sed 's/-[0-9]*\$//'" ;;
  esac
}

pm_installed() {
  case "$format" in
    deb) run "dpkg-query -W -f '\${Status}' $1 2>/dev/null | grep -q 'install ok installed'" ;;
    rpm) run "rpm -q $1 >/dev/null 2>&1" ;;
    archlinux) run "pacman -Q $1 >/dev/null 2>&1" ;;
  esac
}

# Installing `$1` must be refused while `$2` is installed.
expect_conflict() {
  local file="$1" installed="$2" out
  case "$format" in
    deb) out="$(run "dpkg -i /packages/$file 2>&1" || true)" ;;
    rpm) out="$(run "dnf install -y /packages/$file 2>&1" || true)" ;;
    archlinux) out="$(run "pacman -U --noconfirm /packages/$file 2>&1" || true)" ;;
  esac
  echo "$out" | grep -qi conflict || fail "no conflict reported installing $file next to $installed: $out"
  pm_installed "$installed" || fail "$installed was removed by the conflicting install"
}

wait_active() {
  local unit="$1"
  for _ in $(seq 1 30); do
    [ "$(run "systemctl is-active $unit" || true)" = active ] && return 0
    sleep 1
  done
  run "systemctl status --no-pager $unit; journalctl -u $unit --no-pager -n 50" || true
  fail "$unit is not active"
}

wait_file() {
  local path="$1"
  for _ in $(seq 1 30); do
    run "test -s $path" && return 0
    sleep 1
  done
  fail "$path was not written"
}

expect_unit_gone() {
  local unit="$1"
  [ "$(run "systemctl is-active $unit" || true)" != active ] || fail "$unit still active after removal"
  run "systemctl daemon-reload; ! systemctl cat $unit >/dev/null 2>&1" || fail "$unit still installed after removal"
}

# Checksums of the files an upgrade must keep.
fingerprint() { run "cd / && sha256sum $* | sort"; }

test_coordinator() {
  local pkg=acequia-coordinator unit=acequia-coordinator.service
  local state=/var/lib/acequia-coordinator config=/etc/acequia-coordinator/config.toml
  local paths="$state/org.key $state/coordinator.key $state/setup-link $state/coordinator.db $config"
  local cli="env XDG_CONFIG_HOME=/etc XDG_STATE_HOME=/var/lib acequia-coordinator"

  log "$distro: coordinator install"
  pm_install "coordinator-$format.$ext"
  wait_active "$unit"
  prints "acequia-coordinator --version" '^acequia-coordinator ' || fail "acequia-coordinator --version"
  wait_file "$state/setup-link"
  [ "$(run "stat -L -c %a $state/setup-link")" = 600 ] || fail "setup-link is not owner-only"
  [ "$(run "stat -L -c %a $state/org.key")" = 600 ] || fail "org.key is not owner-only"
  prints "$cli setup-link" . || fail "setup-link printed nothing"
  prints "$cli org" acequia.internal || fail "the first start did not create the organization"
  run "printf 'log = \"info\"\n' > $config"
  run "systemctl restart $unit"
  wait_active "$unit"
  local before
  before="$(fingerprint "$paths")"

  log "$distro: coordinator upgrade"
  pm_install "coordinator-$format-next.$ext"
  [ "$(pm_version $pkg)" = "$next_version" ] || fail "version after upgrade: $(pm_version $pkg)"
  wait_active "$unit"
  [ "$(fingerprint "$paths")" = "$before" ] || fail "the upgrade changed the coordinator's state or config"
  prints "$cli org" acequia.internal || fail "the organization is gone after the upgrade"

  log "$distro: coordinator removal"
  pm_remove "$pkg"
  expect_unit_gone "$unit"
  run "! command -v acequia-coordinator" || fail "acequia-coordinator still on PATH"
  run "test -s $state/org.key && test -s $config" || fail "removal deleted state or config"
  if [ "$format" = deb ]; then
    run "apt-get purge -y -qq $pkg >/dev/null"
    run "test -s $state/org.key" || fail "purge deleted the organization key"
  fi
}

# Node and client: the same service under two packages that conflict.
test_client_service() {
  local product="$1" other="$2" pkg="$3" other_pkg="$4"
  local unit=acequia-service.service
  local state=/var/lib/acequia-service config=/etc/acequia-service/config.toml

  log "$distro: $product install"
  pm_install "$product-$format.$ext"
  wait_active "$unit"
  prints "acequia --version" '^acequia ' || fail "acequia --version"
  # The CLI reaches the service over its IPC endpoint.
  run "acequia status" >/dev/null || fail "acequia status cannot reach the service"
  run "test -d $state" || fail "no state directory"

  log "$distro: $product conflicts with $other"
  expect_conflict "$other-$format.$ext" "$pkg"
  pm_installed "$other_pkg" && fail "$other_pkg got installed next to $pkg"
  wait_active "$unit"

  run "printf 'log = \"info\"\n' > $config && echo keep > $state/package-test-marker"
  run "systemctl restart $unit"
  wait_active "$unit"
  local before
  before="$(fingerprint "$config $state/package-test-marker")"

  log "$distro: $product upgrade"
  pm_install "$product-$format-next.$ext"
  [ "$(pm_version "$pkg")" = "$next_version" ] || fail "version after upgrade: $(pm_version "$pkg")"
  wait_active "$unit"
  [ "$(fingerprint "$config $state/package-test-marker")" = "$before" ] || fail "the upgrade changed state or config"
  run "acequia status" >/dev/null || fail "acequia status after the upgrade"

  log "$distro: $product removal"
  pm_remove "$pkg"
  expect_unit_gone "$unit"
  run "! command -v acequia" || fail "acequia still on PATH"
  run "test -s $state/package-test-marker && test -s $config" || fail "removal deleted state or config"
  if [ "$format" = deb ]; then
    run "apt-get purge -y -qq $pkg >/dev/null"
    run "test -s $state/package-test-marker" || fail "purge deleted the state directory"
  fi
}

failures=0
for distro in "${distros[@]}"; do
  format="$(format_of "$distro")"
  ext="$(ext_of "$format")"
  log "$distro: building the image"
  build_image "$distro"
  for product in "${products[@]}"; do
    [ -e "$work/$product-$format.$ext" ] || { echo "no $product-$format in $bundles" >&2; exit 2; }
    # From the file name: `acequia-node_0.1.0.1_amd64.deb`,
    # `acequia-0.1.0.1-1.x86_64.rpm`, `acequia-node-0.1.0.1-1-x86_64.pkg.tar.zst`.
    next_version="$(basename "$bundles/$product-$format-next"/* | sed -E 's/^acequia(-node|-coordinator)?[-_]([0-9.]+)[-_].*/\2/')"
    container="acequia-package-test-$distro-$product-$$"
    # A subshell per product, outside any `||`, so `set -e` and `fail`
    # end it at the first failed step.
    set +e
    (
      set -e
      start_container
      case "$product" in
        coordinator) test_coordinator ;;
        node) test_client_service node client acequia-node acequia ;;
        client) test_client_service client node acequia acequia-node ;;
        *) fail "unknown product $product" ;;
      esac
    )
    status=$?
    set -e
    stop_container "$status"
    if [ "$status" -eq 0 ]; then
      echo "PASS $distro $product"
    else
      echo "FAIL $distro $product" >&2
      failures=$((failures + 1))
    fi
  done
done

[ "$failures" -eq 0 ] || { echo "$failures package test(s) failed" >&2; exit 1; }
echo "all package tests passed"
