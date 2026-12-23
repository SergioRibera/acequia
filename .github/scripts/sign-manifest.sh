#!/usr/bin/env bash
# Signs the update manifest so installed clients trust it:
#
#   UPDATE_SIGNING_KEY="$(cat key)" ACEQUIA_UPDATE_PUBLIC_KEY=... \
#     sign-manifest.sh <latest.json> > latest.json.sig
#
# UPDATE_SIGNING_KEY holds one Ed25519 private key in PEM, or two while a
# key is replaced. Each gives one base64 line: the signature of
# "acequia-release-manifest-v1\n" followed by the manifest's exact bytes.
# ACEQUIA_UPDATE_PUBLIC_KEY holds the public keys the clients were built with,
# one per line. A signing key whose public half is not there is an error: no
# client would trust what it signs (docs/ops/release-signing.md).
set -euo pipefail
umask 077

manifest=$1
: "${UPDATE_SIGNING_KEY:?}"
: "${ACEQUIA_UPDATE_PUBLIC_KEY:?}"
pinned=$(tr -d '\r' <<<"$ACEQUIA_UPDATE_PUBLIC_KEY" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//; /^$/d; /^#/d')

# One malformed line and clients trust none of them.
while read -r line; do
  if [ "$(base64 -d <<<"$line" 2>/dev/null | wc -c)" -ne 32 ]; then
    echo "::error::ACEQUIA_UPDATE_PUBLIC_KEY holds a line that is not a base64 Ed25519 public key" >&2
    exit 1
  fi
done <<<"$pinned"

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
  if ! grep -qxF "$public" <<<"$pinned"; then
    echo "::error::the public half of a signing key is not in ACEQUIA_UPDATE_PUBLIC_KEY: $public" >&2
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
