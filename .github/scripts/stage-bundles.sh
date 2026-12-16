#!/usr/bin/env bash
# Flattens a nix-bundle-app `bundles` linkFarm (<product>-bundle-<format>/
# <artifact>) into a release-ready directory.
#
#   stage-bundles.sh <bundles-dir> <out-dir>
#
# Artifacts keep the names nix-bundle-app gives them: every one carries
# its product, version and architecture, and `install.sh` downloads them
# by those names (`.#install-scripts`). Only installer files ship; a
# directory (an `.app`) means a format that does not belong in a release.
set -euo pipefail
shopt -s nullglob

src=$1
out=$2
mkdir -p "$out"

for entry in "$src"/*/*; do
  name=$(basename "$entry")
  case "$name" in sign.sh) continue ;; esac
  real=$(readlink -f "$entry")
  if [ -d "$real" ]; then
    echo "::error::$name is a directory; only installer files are released" >&2
    exit 1
  fi
  if [ -e "$out/$name" ]; then
    echo "::error::two bundles are named $name" >&2
    exit 1
  fi
  cp -L "$real" "$out/$name"
done

chmod -R u+w "$out"
ls -la "$out"
