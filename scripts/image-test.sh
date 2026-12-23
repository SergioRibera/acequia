#!/usr/bin/env bash
# Runs the container images as an operator would: a coordinator with no
# privilege and a read-only root, and two nodes with NET_ADMIN and
# /dev/net/tun on a network of their own. The nodes join with an invite, reach
# each other through the tunnel, serve as exit nodes, take over their
# container's resolver, and keep their identity when it is replaced.
#
# Usage: scripts/image-test.sh [COORDINATOR_IMAGE NODE_IMAGE]
#
#   The archives `nix build .#acequia-coordinator-image` and
#   `.#acequia-node-image` write (built when left out).
#
# Environment: CONTAINER_ENGINE (podman or docker; default: podman when
# found; podman must run as root for the tunnels), KEEP_CONTAINERS=1 leaves
# everything running for a look.
set -euo pipefail

engine=${CONTAINER_ENGINE:-}
if [ -z "$engine" ]; then
  if command -v podman >/dev/null 2>&1; then engine=podman
  elif command -v docker >/dev/null 2>&1; then engine=docker
  else echo "neither podman nor docker found" >&2; exit 2
  fi
fi

coordinator_archive=${1:-}
node_archive=${2:-}
if [ -z "$coordinator_archive" ] || [ -z "$node_archive" ]; then
  coordinator_archive=$(nix build --no-link --print-out-paths .#acequia-coordinator-image)
  node_archive=$(nix build --no-link --print-out-paths .#acequia-node-image)
fi

run=acequia-image-test-$$
nodes=("$run-a" "$run-b")
containers=("$run-coordinator" "${nodes[@]}")
config=$(mktemp)
# The coordinator reads it as its own user.
chmod 0644 "$config"
printf '[invite]\nendpoints = ["coordinator:7447"]\n' > "$config"

cleanup() {
  status=$?
  if [ $status -ne 0 ]; then
    for container in "${containers[@]}"; do
      echo "== $container" >&2
      "$engine" logs --tail 40 "$container" >&2 2>&1 || true
    done
  fi
  if [ -z "${KEEP_CONTAINERS:-}" ]; then
    rm -f "$config"
    for container in "${containers[@]}"; do
      "$engine" rm -f "$container" >/dev/null 2>&1 || true
      "$engine" volume rm "$container" >/dev/null 2>&1 || true
    done
    "$engine" network rm "$run" >/dev/null 2>&1 || true
  fi
  exit $status
}
trap cleanup EXIT

# Retries a command for up to 30 seconds; shows its last output on failure.
eventually() {
  local what=$1 output
  shift
  for _ in $(seq 60); do
    if output=$("$@" 2>&1); then
      echo "ok: $what"
      return 0
    fi
    sleep 0.5
  done
  echo "failed: $what: $output" >&2
  return 1
}

# The name an archive's image has once loaded.
load() {
  "$engine" load -i "$1" | sed -n 's/^Loaded image[^:]*: //p' | head -n 1
}

coordinator_image=$(load "$coordinator_archive")
node_image=$(load "$node_archive")
for image in "$coordinator_image" "$node_image"; do
  "$engine" image inspect "$image" --format "$image: {{.Size}} bytes, {{len .RootFS.Layers}} layers"
done

"$engine" network create "$run" >/dev/null
"$engine" run -d --name "$run-coordinator" --network "$run" --network-alias coordinator \
  --cap-drop ALL --security-opt no-new-privileges --read-only --tmpfs /tmp \
  -v "$run-coordinator:/var/lib/acequia-coordinator" \
  -v "$config:/etc/acequia-coordinator/config.toml:ro" \
  "$coordinator_image" >/dev/null
admin() { "$engine" exec "$run-coordinator" /bin/acequia-coordinator "$@"; }
link() { admin "$@" | grep -o "acequia://[^[:space:]']*" | head -n 1; }
eventually "the coordinator wrote the first owner's invite" admin setup-link

# A new organization lets nobody reach anybody.
echo 'permit (principal, action == Acequia::Action::"connect", resource);
permit (principal, action == Acequia::Action::"use_exit", resource);' |
  "$engine" exec -i "$run-coordinator" /bin/acequia-coordinator policy set - >/dev/null

# Every node may serve as an exit: /proc/sys is read-only in the container,
# so the engine turns forwarding on.
start_node() {
  "$engine" run -d --name "$1" --hostname "$1" --network "$run" \
    --sysctl net.ipv4.ip_forward=1 --sysctl net.ipv6.conf.all.forwarding=1 \
    -e ACEQUIA_SERVICE_EXIT__ENABLED=true \
    --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges \
    --device /dev/net/tun -v "$1:/var/lib/acequia-service" "$node_image" >/dev/null
}
node() { local name=$1; shift; "$engine" exec "$name" /bin/acequia "$@"; }

for name in "${nodes[@]}"; do
  start_node "$name"
  eventually "$name serves its command line" node "$name" status
done

node "${nodes[0]}" login "$(link setup-link)" --name alpha
node "${nodes[1]}" login "$(link invite create --user owner)" --name beta
eventually "alpha reaches beta through the tunnel" node "${nodes[0]}" ping beta
eventually "beta reaches alpha through the tunnel" node "${nodes[1]}" ping alpha
node "${nodes[1]}" exit advertise --region test
eventually "beta is approved as an exit node" admin exit approve beta
eventually "alpha sends its traffic through beta" node "${nodes[0]}" exit use beta
serves() { node "${nodes[1]}" status | grep '^exit node for: 1 devices'; }
eventually "beta forwards for alpha" serves
node "${nodes[0]}" exit off

# The engine mounts /etc/resolv.conf; the service rewrites it all the same.
resolver() { node "${nodes[0]}" dns status | grep '^system: *configured'; }
eventually "the container's resolver is the service's" resolver

"$engine" rm -f "${nodes[1]}" >/dev/null
start_node "${nodes[1]}"
eventually "a replaced container is the same device" node "${nodes[1]}" ping alpha
