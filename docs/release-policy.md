# Release policy

How acequia is versioned, which versions get fixes and how a release is
made. What may change in formats and how far apart two versions can be is
in [compatibility.md](compatibility.md); how to upgrade in
[ops/upgrade.md](ops/upgrade.md).

**State today:** nothing has been released. The workspace version is
`0.1.0`, no tag exists and the release workflow has never run on GitHub.
This policy applies from the first release.

## Version numbers

One version for everything: the app, the client service, the command
line, the coordinator and the Android app come from the same commit and
carry the same number, the workspace's `version` in `Cargo.toml`.
Versions follow [semantic versioning](https://semver.org). acequia is a
product, not a library, so what the numbers promise is this:

| Part | Goes up when |
|---|---|
| **Major** (`2.0.0`) | A supported deployment would break: protocol V1 or `/api/v1` is dropped, a state file or database can no longer be read, a configuration key or a command-line command is removed or changes meaning, a supported platform is dropped |
| **Minor** (`1.3.0`) | New features, new optional configuration keys, new protocol variants, new database migrations, a higher minimum glibc, Android or Postgres version |
| **Patch** (`1.3.2`) | Fixes only. No new protocol variants, no migrations, no new required configuration |

A security fix may break one of these promises when nothing else closes
the hole. Its release notes say so first.

The crates of the workspace are not published to crates.io, and their Rust
APIs carry no promise.

**Before 1.0.** The wire, IPC, state and link formats are already frozen
as compatibility.md describes, and `0.x` releases keep to it. Commands,
configuration keys and the HTTP API may still change in a `0.x` minor
release; the notes list it.

**Pre-releases** are tags with a hyphen (`v1.0.0-rc.1`). GitHub marks them
as such, they are never "latest", and they get no fixes: move to the next
one.

## Supported versions

The same rule as [SECURITY.md](../SECURITY.md):

| Version | Gets |
|---|---|
| Latest release | All fixes |
| The minor release before it | Security fixes, for 3 months after the new minor |
| Older ones, `main` between releases, pre-releases | Nothing |

A new patch release replaces the previous patch of its minor at once.
There is no long-term support branch.

How far apart versions may be while they work together (nodes one minor
either side of the coordinator, app and service one minor apart) is a
separate promise, in [compatibility.md §4](compatibility.md#4-version-skew).
Being able to connect does not mean being supported: an old node that
still connects gets no fixes.

## Platforms

| Level | Platforms | Means |
|---|---|---|
| Supported | Linux x86_64 and aarch64 (glibc 2.35 or newer), Android | A regression blocks a release |
| Preview | macOS on Apple silicon, Windows x86_64 | Built and compile-checked, never run in production, unsigned. Fixes on a best effort basis; may break in any release |
| Not available | iOS | Does not compile yet ([upstream.md](upstream.md)) |

A preview becomes supported in a minor release, once it is tested on real
machines.

## Rust version

The minimum is 1.95, declared once in the workspace's `Cargo.toml` and
inherited by every package; the code's `if let` guards set it, and sqlx,
the coordinator's database layer, needs 1.94. CI builds the coordinator, the client service and the command line
with exactly that version. Everything else, tests, lints and releases
included, uses the toolchain `rust-toolchain.toml` and the flake pin.
Raising the minimum is a minor change.

## Cadence

There is no calendar. A release goes out when there is something worth
upgrading for. Security fixes do not wait for one: SECURITY.md sets 90
days as the limit.

## Making a release

1. `main` is green: CI, the nightly fuzz and package jobs.
2. Check by hand what CI cannot: an upgrade from the previous release on
   Linux, and the Android app on a phone.
3. Move the *Unreleased* section of [CHANGELOG.md](../CHANGELOG.md) under
   the new version and date. Breaking changes and migrations that need
   every replica stopped go first.
4. Set `version` in `Cargo.toml`, update `Cargo.lock`, commit
   (`chore: release vX.Y.Z`).
5. Optionally write `release-notes/vX.Y.Z.md`; it replaces the generated
   notes.
6. Tag `vX.Y.Z` and push the tag. `.github/workflows/release.yml` refuses
   a tag that differs from `Cargo.toml`, builds every package, writes the
   SBOMs, checksums and provenance, and publishes the GitHub release.
   Which secrets it uses: [ops/release-signing.md](ops/release-signing.md).
7. Verify one downloaded file as an operator would:
   [ops/verify-release.md](ops/verify-release.md).

A published release is never replaced under the same number. A broken one
is marked as such in its notes and followed by a patch.
