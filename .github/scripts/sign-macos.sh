#!/usr/bin/env bash
# Signs the macOS installers and, with an App Store Connect API key,
# notarizes and staples them. Nix builds them unsigned: the identities
# cannot live in the store. Run on macOS (pkgutil / pkgbuild).
#
#   sign-macos.sh <dist-dir>
#
# For every `.pkg` in <dist-dir>: expands it, signs each `.app` in its
# payload with the hardened runtime (Developer ID Application), rebuilds
# the package with the same identifier, version, location and scripts,
# signs it (Developer ID Installer) and notarizes it, in place.
#
# Environment:
#   APPLE_CERTIFICATE_P12_BASE64            Developer ID Application identity (.p12), base64
#   APPLE_CERTIFICATE_PASSWORD              its password
#   APPLE_INSTALLER_CERTIFICATE_P12_BASE64  Developer ID Installer identity (.p12), base64
#   APPLE_INSTALLER_CERTIFICATE_PASSWORD    its password
#   APPLE_API_ISSUER_ID                     App Store Connect API key issuer   ┐ all three or
#   APPLE_API_KEY_ID                        App Store Connect API key id       │ none: without
#   APPLE_API_KEY_P8_BASE64                 the key's .p8, base64              ┘ them, no notarization
set -euo pipefail
shopt -s nullglob

dist=$1
: "${APPLE_CERTIFICATE_P12_BASE64:?}" "${APPLE_CERTIFICATE_PASSWORD:?}"
: "${APPLE_INSTALLER_CERTIFICATE_P12_BASE64:?}" "${APPLE_INSTALLER_CERTIFICATE_PASSWORD:?}"

secrets=$(mktemp -d)
work=$(mktemp -d)
trap 'rm -rf "$secrets" "$work"' EXIT
base64 --decode <<<"$APPLE_CERTIFICATE_P12_BASE64" >"$secrets/app.p12"
printf '%s' "$APPLE_CERTIFICATE_PASSWORD" >"$secrets/app.password"
base64 --decode <<<"$APPLE_INSTALLER_CERTIFICATE_P12_BASE64" >"$secrets/installer.p12"
printf '%s' "$APPLE_INSTALLER_CERTIFICATE_PASSWORD" >"$secrets/installer.password"

rcodesign="$(nix build --no-link --print-out-paths nixpkgs#rcodesign)/bin/rcodesign"

notary=()
if [ -n "${APPLE_API_ISSUER_ID:-}" ] && [ -n "${APPLE_API_KEY_ID:-}" ] && [ -n "${APPLE_API_KEY_P8_BASE64:-}" ]; then
  base64 --decode <<<"$APPLE_API_KEY_P8_BASE64" >"$secrets/AuthKey.p8"
  "$rcodesign" encode-app-store-connect-api-key -o "$secrets/api-key.json" \
    "$APPLE_API_ISSUER_ID" "$APPLE_API_KEY_ID" "$secrets/AuthKey.p8"
  notary=(--api-key-file "$secrets/api-key.json")
else
  echo "::warning::APPLE_API_* secrets missing: the macOS installers are signed but not notarized"
fi

attr() {
  # attr <PackageInfo> <attribute of pkg-info>
  xmllint --xpath "string(/pkg-info/@$2)" "$1"
}

signed=0
for pkg in "$dist"/*.pkg; do
  name=$(basename "$pkg")
  echo "==> $name"
  x="$work/${name%.pkg}"
  pkgutil --expand-full "$pkg" "$x"
  info="$x/PackageInfo"
  identifier=$(attr "$info" identifier)
  version=$(attr "$info" version)
  location=$(attr "$info" install-location)

  for app in "$x"/Payload/*.app "$x"/Payload/Applications/*.app; do
    echo "    sign $(basename "$app")"
    "$rcodesign" sign \
      --p12-file "$secrets/app.p12" \
      --p12-password-file "$secrets/app.password" \
      --for-notarization \
      "$app"
  done

  # Install exactly where nix-bundle-app put it: no relocation to a copy
  # of the app found elsewhere on the disk.
  pkgbuild --analyze --root "$x/Payload" "$x.plist" >/dev/null
  plutil -convert xml1 "$x.plist"
  count=$(plutil -extract . raw "$x.plist" 2>/dev/null || echo 0)
  for ((i = 0; i < count; i++)); do
    plutil -replace "$i.BundleIsRelocatable" -bool NO "$x.plist"
  done

  scripts=()
  [ -d "$x/Scripts" ] && scripts=(--scripts "$x/Scripts")
  rm -f "$pkg"
  pkgbuild --root "$x/Payload" "${scripts[@]}" \
    --component-plist "$x.plist" \
    --identifier "$identifier" --version "$version" \
    --install-location "${location:-/}" \
    "$x.unsigned.pkg"

  echo "    sign $name"
  "$rcodesign" sign \
    --p12-file "$secrets/installer.p12" \
    --p12-password-file "$secrets/installer.password" \
    "$x.unsigned.pkg" "$pkg"
  if [ "${#notary[@]}" -gt 0 ]; then
    echo "    notarize $name"
    "$rcodesign" notary-submit "${notary[@]}" --staple "$pkg"
  fi
  signed=$((signed + 1))
done

if [ "$signed" -eq 0 ]; then
  echo "::error::no .pkg under $dist" >&2
  exit 1
fi
