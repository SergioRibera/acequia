# Contributing

Bug reports, fixes, documentation and translations are welcome. Report
vulnerabilities as [SECURITY.md](SECURITY.md) says, never in an issue or a
pull request. Behaviour in the project's spaces follows the
[code of conduct](CODE_OF_CONDUCT.md).

## Before a large change

Open an issue first and say what you want to change and why. Read:

- [docs/design.md](docs/design.md), the architecture;
- [docs/development.md](docs/development.md), how it builds and releases;
- the file of your topic in the [decision log](docs/decisions/README.md),
  and [what was already rejected](docs/decisions/rejected.md);
- [docs/production-readiness.md](docs/production-readiness.md), what is
  known to be missing.

[AGENTS.md](AGENTS.md) has the crate map and the rules in short form.

## Setting up

You need [Nix](https://nixos.org) with flakes. The dev shell brings the
Rust toolchain, `just`, the libraries Freya needs and Postgres:

```sh
nix develop            # desktop, services, coordinator
nix develop .#android  # adds the Android SDK, NDK, JDK and Gradle
nix develop .#fuzz     # nightly Rust and cargo-fuzz
```

Without Nix, install a recent stable Rust and the system libraries
`flake.nix` lists; that path is not tested.

`just run` starts the app. It talks to the client service; to work on the
interface alone, run a debug build on made-up data:

```sh
ACEQUIA_BACKEND=mock just run
```

## Checks

Run `just lint` and `just test` before every pull request. The rest
depends on what you touched:

| You changed | Run | Needs |
|---|---|---|
| Anything | `just lint`, `just test` | dev shell |
| One area, faster | `just test-group core` (or `coordinator`, `tunnel`, `app`) | dev shell |
| Coordinator storage, queries, migrations | `just test-postgres` | dev shell (starts a throwaway Postgres), or a server in `ACEQUIA_TEST_POSTGRES` |
| Tunnel, routes, DNS, exit nodes, the service daemon | `just test-netns` | Linux with unprivileged user namespaces and `/dev/net/tun`; no sudo |
| Code behind a macOS or Windows `cfg` | `just clippy-cross` | network on the first run; nothing is linked or run |
| Code behind an Android or iOS `cfg` | `just clippy-mobile` | `nix develop .#android` |
| The Android app | `just build-android` | `nix develop .#android` |
| A parser of untrusted input | `just fuzz <target>` (`just fuzz-list`) | enters the fuzz shell by itself |
| Dependencies | `just deny`, `just notices` | dev shell |
| Packaging | `nix build .#bundles`, `just package-test` | podman |
| Workflows | `actionlint` | dev shell |

Say in the pull request what you ran. If something could not run, say that
too; nobody expects you to own a Mac, a Windows machine and a phone.

## Rules

**Rust.** Typed errors, no `unwrap` outside tests, `#[expect(.., reason)]`
instead of `#[allow]`, `tracing` instead of `println!`, `foo.rs` plus
`foo/` for modules. Code, comments and documentation are in English.
Comments explain the code as it is, not its history.

**Platform services come from [istmo](https://github.com/SergioRibera/istmo).**
Paths, theme, notifications, tray, autostart, tunnel devices, routes,
system DNS, IPC: if istmo lacks something, the change goes to istmo, not
into a workaround here.

**Transport is [zudp](https://github.com/OxidShell/zudp).** Tunneled IP
packets only travel as unreliable encrypted datagrams, never over reliable
streams. A transport problem is fixed in zudp.

Both are pinned to git revisions in `Cargo.toml` (`[patch.crates-io]`,
repeated in `fuzz/Cargo.toml`; istmo's also in `ios/project.yml`).

**Interface text** goes in `crates/acequia-i18n/locales/`, in English and
in Spanish; tests fail for a message missing in one of them. If you do not
speak one, write your best attempt and say so.

**Frozen formats.** Wire messages, IPC, state files, links, the webhook
payload and database migrations are frozen
([docs/compatibility.md](docs/compatibility.md)):

- an enum only grows at its end, a struct never changes: new data is a new
  variant carrying a new struct;
- a migration that exists is never edited; add the next one, for SQLite
  and for Postgres;
- `just golden-update` appends the fixtures of new variants. If it asks
  you to change an existing fixture line, the change breaks compatibility.

**Decisions.** A change that settles how something works, or departs from
a recorded decision, appends an entry to the decision log
([how](docs/decisions/README.md#how-to-append)). Past entries are never
edited.

**Privacy.** Anything new that leaves a device, or that a coordinator
stores about a person, updates [PRIVACY.md](PRIVACY.md) in the same pull
request.

## Commits

One line, [Conventional Commits](https://www.conventionalcommits.org):

```text
feat(app): group picker keeps the selection when it is reopened
fix(dns): answer PTR for revoked devices with NXDOMAIN
docs: explain how to move a coordinator to Postgres
```

`feat`, `fix` and `perf` commits become the release notes, so write them
for the people who use acequia. If one line cannot describe it, split it.

## Licence

acequia is dual licensed under [MIT](LICENSE-MIT) and
[Apache-2.0](LICENSE-APACHE). Unless you say otherwise, what you
contribute is licensed the same way, without further terms.
