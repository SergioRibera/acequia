#!/usr/bin/env bash
# Signs the update manifest so installed clients trust it:
#
#   UPDATE_SIGNING_KEY="$(cat key)" sign-manifest.sh <latest.json> > latest.json.sig
#
# UPDATE_SIGNING_KEY holds one Ed25519 private key in PEM, or two while a
# key is replaced. Each gives one base64 line: the signature of
# "acequia-release-manifest-v1\n" followed by the manifest's exact bytes.
# A key whose public half is not in
# crates/acequia-tunnel/keys/release-manifest.pub is an error: no client
# would trust what it signs (docs/ops/release-signing.md).
set -euo pipefail
umask 077

manifest=$1
root=$(cd "$(dirname "$0")/../.." && pwd)
pinned=${PINNED_KEYS:-$root/crates/acequia-tunnel/keys/release-manifest.pub}
: "${UPDATE_SIGNING_KEY:?}"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

{
  printf 'acequia-release-manifest-v1\n'
  cat "$manifest"
} > "$work/message"

awk -v dir="$work" '
  /-----BEGIN/ { n++ }
  n { print > (dir "/key" n) }
  /-----END/ { close(dir "/key" n) }
' <<<"$UPDATE_SIGNING_KEY"

signed=0
for key in "$work"/key*; do
  [ -f "$key" ] || break
  public=$(openssl pkey -in "$key" -pubout -outform DER | tail -c 32 | base64 -w0)
  if ! grep -qxF "$public" "$pinned"; then
    echo "::error::the public half of a signing key is not in $pinned: $public" >&2
    exit 1
  fi
  openssl pkeyutl -sign -rawin -inkey "$key" -in "$work/message" -out "$work/signature"
  openssl pkeyutl -verify -rawin -inkey "$key" -in "$work/message" \
    -sigfile "$work/signature" >&2
  base64 -w0 "$work/signature"
  echo
  signed=$((signed + 1))
done
if [ "$signed" -eq 0 ]; then
  echo "::error::UPDATE_SIGNING_KEY holds no PEM private key" >&2
  exit 1
fi
