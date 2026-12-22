#!/usr/bin/env bash
# Golden vectors are append-only (docs/compatibility.md): every fixture file
# under crates/*/tests/golden in BASE must be a prefix of the same file now.
# The tests catch a frozen layout that moved; this catches a fixture edited
# to match it. Usage: scripts/golden-append-only.sh [BASE] (default
# origin/main).
set -euo pipefail

base="${1:-origin/main}"
status=0
while IFS= read -r path; do
    old=$(git show "$base:$path")
    if [ ! -f "$path" ]; then
        echo "golden fixture removed: $path" >&2
        status=1
        continue
    fi
    new=$(cat "$path")
    if [ "${new:0:${#old}}" != "$old" ]; then
        echo "golden fixture changed (only appending is allowed): $path" >&2
        status=1
    fi
done < <(git ls-tree -r --name-only "$base" -- crates | grep '/tests/golden/' || true)
exit "$status"
