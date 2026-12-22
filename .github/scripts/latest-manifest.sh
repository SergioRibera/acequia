#!/usr/bin/env bash
# Writes the update manifest the client service and the phone app read to
# offer a new version (signed by sign-manifest.sh):
#
#   latest-manifest.sh <dist-dir> <tag> <notes.md> > latest.json
#
# Published as a release asset, so the newest stable release is always at
# https://github.com/<repo>/releases/latest/download/latest.json
# (GitHub skips prereleases for `latest`). Shape:
#
#   { "version": "0.2.0", "tag": "v0.2.0", "published_at": "…",
#     "url": "<release page>", "notes": "<markdown>",
#     "assets": [ { "product": "client", "platform": "android",
#                   "arch": "aarch64", "kind": "apk", "name": "…",
#                   "url": "…", "size": 123, "sha256": "…" }, … ] }
#
# product ∈ client | node | coordinator | any; platform ∈ android | linux |
# macos | windows | any; arch ∈ x86_64 | aarch64 | universal | unknown.
set -euo pipefail
shopt -s nullglob

dist=$1
tag=$2
notes=$3
repo=${GITHUB_REPOSITORY:?}
base="https://github.com/$repo/releases/download/$tag"

arch_of() {
  case "$1" in
    *universal*) echo universal ;;
    *arm64-v8a* | *aarch64* | *arm64*) echo aarch64 ;;
    *x86_64* | *amd64* | *x64*) echo x86_64 ;;
    *) echo unknown ;;
  esac
}

# Prints "<platform> <kind>", or nothing for a file it does not know.
classify() {
  case "$1" in
    *.apk) echo "android apk" ;;
    *.aab) echo "android aab" ;;
    *.deb) echo "linux deb" ;;
    *.rpm) echo "linux rpm" ;;
    *.pkg.tar.zst) echo "linux archlinux" ;;
    *.pkg) echo "macos pkg" ;;
    *-setup.exe) echo "windows nsis" ;;
    *.msi) echo "windows msi" ;;
    *.cdx.json) echo "any sbom" ;;
    install.sh) echo "any install-sh" ;;
    install.ps1) echo "windows install-ps1" ;;
  esac
}

# client (the app), node (headless) or coordinator.
product_of() {
  case "$1" in
    acequia-node[_-]*) echo node ;;
    acequia-coordinator[_-]*) echo coordinator ;;
    install.*) echo any ;;
    *) echo client ;;
  esac
}

assets='[]'
for file in "$dist"/*; do
  name=$(basename "$file")
  # Written by the caller around this script.
  case "$name" in latest.json | latest.json.sig | SHA256SUMS | SHA256SUMS.asc) continue ;; esac
  read -r platform kind <<<"$(classify "$name")" || true
  if [ -z "${platform:-}" ]; then
    # A new format must be taught to classify() here, or it would
    # silently go missing.
    echo "::error::$name matches no platform in latest-manifest.sh" >&2
    exit 1
  fi
  assets=$(jq -c \
    --arg product "$(product_of "$name")" \
    --arg platform "$platform" \
    --arg arch "$(arch_of "$name")" \
    --arg kind "$kind" \
    --arg name "$name" \
    --arg url "$base/$name" \
    --argjson size "$(stat -c %s "$file")" \
    --arg sha256 "$(sha256sum "$file" | cut -d' ' -f1)" \
    '. + [{product: $product, platform: $platform, arch: $arch, kind: $kind, name: $name, url: $url, size: $size, sha256: $sha256}]' \
    <<<"$assets")
  platform=""
done

jq -n \
  --arg version "${tag#v}" \
  --arg tag "$tag" \
  --arg published_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --arg url "https://github.com/$repo/releases/tag/$tag" \
  --rawfile notes "$notes" \
  --argjson assets "$assets" \
  '{version: $version, tag: $tag, published_at: $published_at, url: $url, notes: $notes, assets: ($assets | sort_by(.product, .platform, .kind, .arch))}'
