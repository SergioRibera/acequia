# Verifying a release

How to check, before installing, that a file is the one the project's
release workflow built, and what is inside it.

**State today:** no release exists, and
`.github/workflows/release.yml` has never run on GitHub. The SBOM script
was run locally; the attestation and publishing steps were only linted.
What follows is how the first release is meant to be checked.

## What a release carries

| File | What it proves | Who can check |
|---|---|---|
| `SHA256SUMS` | The download is complete and unmodified since publication | anyone, offline |
| `SHA256SUMS.asc` | The checksums were signed with the project's GPG key. Only when the release has the key ([release-signing.md](release-signing.md)) | anyone holding the public key |
| `latest.json.sig` | Which files, sizes and hashes the newest version has, signed with the update key pinned in the clients. Only when the release has the key ([release-signing.md](release-signing.md#release-manifest)) | installed clients, before they offer or install a version |
| Build provenance (a GitHub attestation, not a file) | The file was built by this repository's release workflow, from which commit and on which runner | anyone with the GitHub CLI |
| `<product>-<version>.cdx.json` | Which crates, at which versions, the product was built from (SBOM) | anyone, with any CycloneDX tool |
| Platform signatures | Android APKs are signed; macOS and Windows installers are previews and ship **unsigned** unless the release notes say otherwise | the OS |

A checksum alone does not help against somebody who can replace the
release's files: they would replace `SHA256SUMS` too. The provenance and
the GPG signature are what cover that case.

The container images are not files of the release: they are on the
registry with a provenance attestation of their own
([containers.md](containers.md#checking-an-image)).

## 1. Checksums

Download the file you want and `SHA256SUMS` into one directory:

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

`install.sh` and `install.ps1` do this by themselves and refuse a file
that `SHA256SUMS` does not list. They do not check the provenance.

## 2. Build provenance

Needs the [GitHub CLI](https://cli.github.com) (`gh`), signed in:

```sh
gh attestation verify acequia-coordinator_<version>_amd64.deb \
  --repo SergioRibera/acequia \
  --signer-workflow SergioRibera/acequia/.github/workflows/release.yml \
  --source-ref refs/tags/v<version>
```

It fails when the file's hash was never attested, when another repository
or workflow attested it, or when it was built from another ref. Every
file `SHA256SUMS` lists is attested, the SBOMs and install scripts
included. `SHA256SUMS` and `SHA256SUMS.asc` are not; checking the file
itself makes them unnecessary. A release started by hand
(`workflow_dispatch`) was built from a branch, so leave `--source-ref`
out for it.

For a machine without internet access, fetch the attestation on another
one with `gh attestation download <file> --repo SergioRibera/acequia`,
take a trusted root with `gh attestation trusted-root`, and verify with
`--bundle` and `--custom-trusted-root`.

What it does not prove: that the source is free of flaws, or that the
build is reproducible. It ties a file to a commit you can read.

GitHub offers attestations to public repositories (private ones need
GitHub Enterprise Cloud). A release built while the repository is private
has none, and its notes say so.

## 3. Signatures

```sh
gpg --verify SHA256SUMS.asc SHA256SUMS          # when the release has it
apksigner verify --print-certs acequia-*.apk    # Android
```

macOS and Windows commands are in
[release-signing.md](release-signing.md#checking-a-release). The Linux
packages are not signed themselves.

## 4. What is inside (SBOM)

One CycloneDX 1.5 JSON file per product:

| File | Covers |
|---|---|
| `acequia-<version>.cdx.json` | client packages (app, command line, `acequia-service`) and the Android app's Rust code |
| `acequia-node-<version>.cdx.json` | node packages (command line, `acequia-service`) |
| `acequia-coordinator-<version>.cdx.json` | coordinator packages |

Each lists every crate of the product's build, build dependencies
included, for every platform at once (a Linux package's SBOM also names
Windows-only crates), with version, source, licence and, for crates from
crates.io, the hash. Crates taken from git carry their revision. To look
for known vulnerabilities, give the file to any scanner that reads
CycloneDX, for example:

```sh
grype sbom:acequia-coordinator-<version>.cdx.json
osv-scanner scan source --sbom acequia-coordinator-<version>.cdx.json
jq -r '.components[] | "\(.name) \(.version)"' acequia-coordinator-<version>.cdx.json
```

(The two scanner commands follow their documentation; they were not run
against these files.)

**Not listed**, because they are not crates:

- the C and C++ sources some crates bundle (SQLite, AWS-LC, ring) appear
  only as the crate that carries them;
- Skia, prebuilt, in the app;
- the embedded fonts;
- shared libraries the Linux and macOS packages bundle from the toolchain
  (`libstdc++`, for example);
- `wintun.dll` in the Windows packages;
- the Android app's Java and Kotlin libraries (AndroidX, istmo's runtime,
  Google's code scanner).

Skia's and the fonts' licences are in the `THIRD-PARTY-NOTICES.html` every
package installs.

## Generating the SBOMs yourself

```sh
nix develop -c cargo fetch --locked
nix shell --inputs-from . nixpkgs#cargo-cyclonedx nixpkgs#jq \
  -c nix develop -c bash .github/scripts/sbom.sh out/
```

The script fails when a file would not match what `cargo tree` says is
built. Run on the release's commit, it writes the same bytes, since the
timestamp is the commit's.
