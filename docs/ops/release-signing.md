# Release signing: secrets and variables

`.github/workflows/release.yml` signs what it can and ships the rest
unsigned. Every secret below is optional: a missing one skips the step
that needs it, the job logs a warning, and the release notes' "Signing"
section says which platforms shipped unsigned (it is written from which
secrets exist; a signing step that fails stops the release instead).

No workflow reads repository **variables** (`vars.*`); only the secrets
below. `ci.yml`, `fuzz.yml` and `packages.yml` read no secrets. The
release's jobs use their own `GITHUB_TOKEN`, which is not a secret to
configure: read only everywhere but in `publish` (`contents: write`, to
create the release) and `attest` (`id-token: write` and
`attestations: write`, to sign the build provenance). Provenance needs no
key either: GitHub signs it with the workflow's identity.

Set them under Settings > Secrets and variables > Actions > Repository
secrets. Encode base64 values on one line (`base64 -w0 file`; only the
Android keystore has line breaks and spaces stripped before decoding).
Passwords are used as given, except that the Android ones lose line
breaks.

## Android (supported)

| Secret | Used by | What it is |
|---|---|---|
| `ANDROID_KEYSTORE_B64` | `android` job, "keystores" | The release keystore (`.jks`), base64. |
| `ANDROID_STORE_PASSWORD` | same | The keystore's password. |
| `ANDROID_KEY_ALIAS` | same | The alias of the signing key in it. |
| `ANDROID_KEY_PASSWORD` | same | The key's password. |

Without `ANDROID_KEYSTORE_B64` the release APKs and the `.aab` are signed
with a throwaway debug key generated on the runner: they install, but a
later release signed with the real key will not update them (users must
uninstall first), and the Play Store refuses the `.aab`. The other three
are read only when the keystore is present; a wrong value fails the
Gradle build.

## macOS (preview)

| Secret | Used by | What it is |
|---|---|---|
| `APPLE_CERTIFICATE_P12_BASE64` | `desktop` job on macOS, "signing available" and "sign and notarize" (`.github/scripts/sign-macos.sh`) | Developer ID Application identity (`.p12`), base64: signs the `.app` inside each `.pkg` with the hardened runtime. |
| `APPLE_CERTIFICATE_PASSWORD` | same | Its password. |
| `APPLE_INSTALLER_CERTIFICATE_P12_BASE64` | same | Developer ID Installer identity (`.p12`), base64: signs each `.pkg`. |
| `APPLE_INSTALLER_CERTIFICATE_PASSWORD` | same | Its password. |
| `APPLE_API_ISSUER_ID` | "sign and notarize" | App Store Connect API key: issuer id. |
| `APPLE_API_KEY_ID` | same | API key id. |
| `APPLE_API_KEY_P8_BASE64` | same | The key's `.p8`, base64. |

Signing needs both identities: without either `*_P12_BASE64` the `.pkg`s
ship unsigned and Gatekeeper blocks them. With both identities but not all
three `APPLE_API_*`, they are signed but not notarized (Gatekeeper asks
before opening them). The release notes state which of the three cases
applied.

## Windows (preview)

| Secret | Used by | What it is |
|---|---|---|
| `WINDOWS_CERTIFICATE_PFX_BASE64` | `windows` job, "sign (Authenticode)" (`.github/scripts/sign-windows.sh`, osslsigncode, timestamped by DigiCert) | Code-signing certificate (`.pfx`/`.p12`), base64. |
| `WINDOWS_CERTIFICATE_PASSWORD` | same | Its password. |

Without the certificate the MSIs and NSIS installers ship unsigned and
SmartScreen warns. Even when signed, only the installers carry a
signature: the executables inside them are built in the Nix store and
stay unsigned.

## iOS (not available)

Nothing is built or signed: the app does not compile for iOS
([../upstream.md](../upstream.md)).

## Every release

| Secret | Used by | What it is |
|---|---|---|
| `GPG_PRIVATE_KEY` | `assemble` job, "sign SHA256SUMS (GPG)" | Armored private key: writes `SHA256SUMS.asc`, a detached signature of `SHA256SUMS`. |
| `GPG_PASSPHRASE` | same | Its passphrase (empty for a key without one). |
| `UPDATE_SIGNING_KEY` | `assemble` job, "sign latest.json" (`.github/scripts/sign-manifest.sh`) | Ed25519 private key in PEM: writes `latest.json.sig` ([below](#release-manifest)). |
| `ATTIC_TOKEN` | `setup-nix` and `attic-push` actions in the `desktop`, `windows` and `android` jobs | Token for the binary cache `cache.sergioribera.rs` (`main:main`): pushes what the release builds (reads need no token). |

Without `GPG_PRIVATE_KEY` there is no `SHA256SUMS.asc`; the install
scripts still check every file against `SHA256SUMS`, which protects
against a corrupted download but not against a tampered release (the
build provenance does, [verify-release.md](verify-release.md)). Linux
packages themselves are never signed. Without `ATTIC_TOKEN` nothing is
pushed to the cache; builds still read from it and from the public
caches (later builds are slower, the result is the same).

## Release manifest

Installed clients read `latest.json` to learn about new versions, and on
desktops and servers an administrator can have the service install them.
Whoever holds this key can therefore run code as root on every machine
with automatic installs. It is separate from the GPG key and from every
platform certificate.

No key exists yet: `crates/acequia-tunnel/keys/release-manifest.pub` holds
none, so today's builds tell about new versions and install nothing.

**Create it** on a machine you trust, outside the repository:

```sh
umask 077
openssl genpkey -algorithm ed25519 -out acequia-update-key
openssl pkey -in acequia-update-key -pubout -outform DER | tail -c 32 | base64
```

1. Add the printed line (44 characters) to
   `crates/acequia-tunnel/keys/release-manifest.pub` and commit it.
2. Store the whole text of `acequia-update-key` in the secret
   `UPDATE_SIGNING_KEY`.
3. Keep an offline copy of the file and delete the one on disk. If the key
   is lost, installed clients trust no later release and have to be
   updated by hand once.

From then on the release fails if the secret is missing, or if its public
half is not in that file. Builds made before the key was committed keep
telling and never installing.

**What is signed:** `acequia-release-manifest-v1` and a line feed,
followed by the exact bytes of `latest.json`. `latest.json.sig` has one
base64 signature per line; one that verifies with a pinned key is enough.

**Replacing it:** add the new public key next to the old one and put both
private keys, one after the other, in `UPDATE_SIGNING_KEY`: that release is
signed by both. Clients on it trust either. A release later, or when few
older clients are left, remove the old key from both places. A client that
skipped every release signed by both has to be updated by hand.

**If it leaks:** remove its public half, publish a release signed only by a
new key, and tell administrators to turn `[update] automatic` off and
install that release by hand. Clients that still pin the leaked key trust
whoever has it, as long as that person can also change what
`latest.json`'s address serves.

## Checking a release

Checksums, build provenance and the SBOMs are in
[verify-release.md](verify-release.md); these are the signatures:

```sh
sha256sum -c SHA256SUMS --ignore-missing
gpg --verify SHA256SUMS.asc SHA256SUMS          # when the release has it
acequia update check                            # latest.json.sig, by an installed client
pkgutil --check-signature acequia-*.pkg         # macOS
spctl --assess --type install -v acequia-*.pkg  # macOS, notarization
Get-AuthenticodeSignature .\acequia-*.msi       # Windows (PowerShell)
apksigner verify --print-certs acequia-*.apk    # Android
```
