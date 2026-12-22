#!/usr/bin/env bash
# Fails when an ELF file needs a glibc newer than the packages promise.
#
# The Linux packages run on the target's own glibc, so every binary and
# every library bundled with them may only use GLIBC_ symbol versions up
# to the floor they declare (`libc6 (>= FLOOR)`, `glibc >= FLOOR`).
# nix-bundle-app already refuses to build a bundle that breaks it
# (`glibcFloor`); this checks the finished packages on their own.
#
# Usage: scripts/glibc-floor.sh FLOOR PATH...
#
#   FLOOR  e.g. 2.35
#   PATH   .deb, .rpm and .pkg.tar.zst files, directories holding them
#          (searched recursively) or extracted trees.
#
# Needs readelf, file, and to unpack: dpkg-deb, rpm2cpio + cpio, bsdtar.

set -euo pipefail

[ $# -ge 2 ] || { sed -n '2,15p' "$0"; exit 2; }
floor="$1"
shift

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

newer() { [ "$1" != "$2" ] && [ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n 1)" = "$1" ]; }

unpack() {
  local pkg="$1" dest
  dest="$work/$(basename "$pkg")"
  mkdir -p "$dest"
  case "$pkg" in
    *.deb) dpkg-deb -x "$pkg" "$dest" ;;
    *.rpm) (cd "$dest" && rpm2cpio "$pkg" | cpio -idm --quiet) ;;
    *.pkg.tar.zst) bsdtar -xf "$pkg" -C "$dest" ;;
  esac
  printf '%s\n' "$dest"
}

trees=()
for arg in "$@"; do
  arg="$(realpath "$arg")"
  if [ -d "$arg" ]; then
    found=0
    while IFS= read -r -d '' pkg; do
      trees+=("$(unpack "$pkg")")
      found=1
    done < <(find -L "$arg" -type f \( -name '*.deb' -o -name '*.rpm' -o -name '*.pkg.tar.zst' \) -print0)
    [ "$found" = 1 ] || trees+=("$arg")
  else
    trees+=("$(unpack "$arg")")
  fi
done

checked=0
failed=0
for tree in "${trees[@]}"; do
  while IFS= read -r -d '' f; do
    file -b "$f" | grep -q '^ELF' || continue
    checked=$((checked + 1))
    worst=$({ readelf -V -W "$f" 2>/dev/null || true; } \
      | { grep -o 'Name: GLIBC_[0-9][0-9.]*' || true; } \
      | sed 's/^Name: GLIBC_//' | sort -V | tail -n 1)
    [ -n "$worst" ] || continue
    if newer "$worst" "$floor"; then
      failed=1
      echo "${f#"$work"/}: needs GLIBC_$worst, above $floor:" >&2
      { readelf --dyn-syms -W "$f" || true; } \
        | { grep -o '[^ ]*@GLIBC_[0-9][0-9.]*' || true; } | sort -u \
        | while IFS= read -r sym; do
            if newer "${sym##*@GLIBC_}" "$floor"; then echo "  $sym" >&2; fi
          done
    fi
  done < <(find "$tree" -type f -print0)
done

[ "$checked" -gt 0 ] || { echo "no ELF files found" >&2; exit 1; }
[ "$failed" = 0 ] || exit 1
echo "$checked ELF files need at most glibc $floor"
