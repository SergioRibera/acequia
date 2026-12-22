#!/usr/bin/env bash
# Writes one CycloneDX 1.5 SBOM per product into a directory:
#
#   sbom.sh <out-dir>
#
#   acequia-<version>.cdx.json              app, command line and service
#   acequia-node-<version>.cdx.json         command line and service, no GUI
#   acequia-coordinator-<version>.cdx.json
#
# Each lists the crates its binaries are built from (normal and build
# dependencies, every target, the features nix/package.nix builds), with
# versions, sources, hashes and licences from Cargo.lock and the crates'
# manifests. The client's covers the Android app too. Not crates, so not
# in it: Skia, the embedded fonts, wintun.dll, bundled C libraries of the
# toolchain and the Android app's Maven libraries.
#
# Needs cargo, cargo-cyclonedx, jq and the crates already fetched
# (`cargo fetch --locked`).
set -euo pipefail

out=${1:?usage: sbom.sh <out-dir>}
mkdir -p "$out"
out=$(cd "$out" && pwd)
root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
version=$(awk -F\" '/^version *= /{print $2; exit}' Cargo.toml)
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export SOURCE_DATE_EPOCH

work=$(mktemp -d)
# cargo-cyclonedx writes a file beside every manifest of the workspace.
name=sbom-$$
trap 'rm -rf "$work"; rm -f "$root/$name.json" "$root"/crates/*/"$name.json"' EXIT

# part <crate> <directory> <file> [cargo feature flags]
#
# cargo-cyclonedx resolves the whole workspace at once, so features other
# members turn on leak in; `cargo tree` resolves the one crate as it is
# built and its list decides which components stay.
part() {
  local crate=$1 dir=$2 file=$3
  shift 3
  cargo cyclonedx -q --format json --spec-version 1.5 --target all \
    --override-filename "$name" "$@"
  cargo tree --locked -p "$crate" -e normal,build --target all \
    --prefix none -f '{p}' "$@" |
    awk 'NF { sub(/^v/, "", $2); print $1 "@" $2 }' | sort -u >"$work/built"
  jq --rawfile built "$work/built" --arg root "file://$root" '
    ($built | split("\n") | map(select(. != "") | {(.): true}) | add) as $built
    | .components |= map(select($built["\(.name)@\(.version)"]))
    | ([.components[]["bom-ref"], .metadata.component["bom-ref"]]
        | map({(.): true}) | add) as $kept
    | .dependencies |= map(select($kept[.ref])
        | if .dependsOn then .dependsOn |= map(select($kept[.])) else . end)
    # Paths of the machine that built it.
    | walk(if type == "string" then split($root) | join("file://.") else . end)
  ' "$dir/$name.json" >"$work/$file"
  # Every crate that is built must be listed (the crate itself is the
  # metadata component).
  local listed
  listed=$(jq -r '(.components[], .metadata.component) | "\(.name)@\(.version)"' "$work/$file" | sort -u)
  if ! diff <(printf '%s\n' "$listed") "$work/built" >&2; then
    echo "::error::the SBOM of $crate does not match what cargo builds" >&2
    exit 1
  fi
}

# merge <product> <part>...
merge() {
  local product=$1
  shift
  (cd "$work" && jq -s --arg product "$product" --arg version "$version" '
    . as $parts
    | ("product:" + $product) as $ref
    | ($parts | map(.metadata.component | del(.components))) as $roots
    | $parts[0]
    | .metadata.component = {
        type: "application", "bom-ref": $ref, name: $product, version: $version,
        licenses: [{expression: "MIT OR Apache-2.0"}]
      }
    | .components = ($roots + ($parts | map(.components) | add) | unique_by(.["bom-ref"]))
    | .dependencies = ([{ref: $ref, dependsOn: ($roots | map(.["bom-ref"]))}]
        + ($parts | map(.dependencies) | add | group_by(.ref)
          | map({ref: .[0].ref, dependsOn: (map(.dependsOn // []) | add | unique)})))
  ' "$@") >"$out/$product-$version.cdx.json"
  echo "$product-$version.cdx.json: $(jq '.components | length' "$out/$product-$version.cdx.json") components"
}

part acequia . client.json --no-default-features --features gui,cli
part acequia . cli.json --no-default-features --features cli
part acequia-service crates/acequia-service service.json
part acequia-coordinator crates/acequia-coordinator coordinator.json

merge acequia client.json service.json
merge acequia-node cli.json service.json
merge acequia-coordinator coordinator.json
