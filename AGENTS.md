# AGENTS.md

## Project

acequia is a self-hosted, fully open source mesh VPN: every device of an
organization joins one private network, devices reach each other directly
(peer to peer, relayed only when NAT forces it), and what each device may
reach is decided by identity-based policy over users, groups and devices. On
top of the mesh it provides exit nodes (full-tunnel VPN through the
organization's servers) and policy-driven DNS (internal names, split DNS and
rules that block names). Design: [docs/design.md](docs/design.md).

Self-hosting is the only offering: every organization brings its own servers
and domain. The first release is `0.1.0`.

Built on istmo: the root package is the client app (Freya UI and tray on
desktop, the whole client on Android/iOS), generated from the istmo template.

| Crate | Role |
|---|---|
| `.` (`acequia`) | Client app (feature `gui`): UI/tray on desktop; on mobile also hosts the tunnel through the OS VPN entry point. Command line of the client service (feature `cli`, desktop only, `src/cli`): `acequia <command>` over IPC, links nothing privileged |
| `crates/acequia-service` | Desktop client service: privileged daemon owning tunnel, routes, packet filter and DNS stub |
| `crates/acequia-coordinator` | Server binary ("head"): control plane, relay, admin and HTTP API, SQLite/Postgres |
| `crates/acequia-core` | Shared types: identities, devices, groups, netmap, control protocol, static keys |
| `crates/acequia-session` | Node side of the control protocol: the zudp session with the coordinator (service and mobile tunnel) |
| `crates/acequia-policy` | Cedar policy compiled into per-node peers and inbound rules (coordinator only) |
| `crates/acequia-dns` | Cross-platform DNS: local stub resolver, blocklists and per-OS system integration |
| `crates/acequia-ipc` | Versioned service IPC messages and client (app and CLI ↔ client service) over istmo `SystemEndpoint` |
| `crates/acequia-tunnel` | Tunnel core shared by the desktop service and the mobile tunnel: engine, filter, effective view, data plane, DNS stub glue, session glue, read model; `TunnelNode` and (feature `mobile`) istmo-vpn's tunnel handler for Android and iOS |
| `crates/acequia-i18n` | English and Spanish text (Fluent) of the app and the phone's notification |
| `crates/acequia-ios-tunnel` | iOS packet tunnel extension: a staticlib running the tunnel core, without the interface |

`fuzz/` is a workspace of its own (nightly, cargo-fuzz).

## Related repositories

`Cargo.toml` `[patch.crates-io]` holds the exact revisions; `fuzz/Cargo.toml`
repeats them and the iOS `IstmoRuntime` package (`ios/project.yml`) follows
istmo's.

| Repo | Use here | State |
|---|---|---|
| [istmo](https://github.com/SergioRibera/istmo) | App template and platform layer: tunnel device, link setup, system DNS, forwarding, network watching, IPC, services, plugins | Every crate from git (branch `acequia-0.1.8`, whose changes are in `main`) until its next release; the Android Kotlin runtime is Maven `0.1.1-alpha.14`. Gaps: docs/design.md, "Gaps in the platform layer" |
| [zudp](https://github.com/OxidShell/zudp) | Control transport, data plane and relay; `bench/tunnel` is the WireGuard comparison | `0.6` (wire version 6) from crates.io |
| [sismo](https://github.com/OxidShell/sismo) | Performance and logs | Not wired: gaps in docs/observability.md; the coordinator carries its own small metrics registry meanwhile |
| [confex](https://github.com/OxidShell/confex) | Configuration of the coordinator and the client service | `0.2` from crates.io |
| [nix-bundle-app](https://github.com/SergioRibera/nix-bundle-app) | Installers and install scripts (`flake.nix` input) | From git |

## Status

[docs/production-readiness.md](docs/production-readiness.md) is the list of
what is missing for 1.0, with the state of each item;
[docs/launch.md](docs/launch.md) is what to do next, in order.

- **Works end to end, tested in network namespaces:** joining (invite links,
  open links, OIDC and OAuth 2.0 sign-in, approval), policy with rules,
  schedules, posture and change requests, peers on demand, the zudp data
  plane with hole punching and the relay, exit nodes with a kill switch, DNS
  with blocklists, several saved networks, replicas with node failover,
  organization analytics.
- **Updates:** the client service and the phone tunnel read the signed
  `latest.json` and tell; the service installs with the system's package
  tool when an administrator asks. Release builds pin the update key; others
  only tell.
- **Coordinator:** SQLite and Postgres, admin API over the control session,
  HTTP API with tokens and webhooks, metrics, backup and restore, key
  rotation (not the organization key), device keys replaced by themselves
  and, when owners ask for it, people signing in again.
- **App:** the Penpot interface in English and Spanish for tray and phone,
  over the service's IPC; `ACEQUIA_BACKEND=mock` in debug builds. On Linux,
  `src/actions` offers what the screens do to other programs, over App
  Actions (`linux/*.json` lists the actions): a new one needs its entry
  there, an effect and an example in `tests/actions.rs`.
- **Platforms:** Linux and Android supported; macOS builds but
  never ran and Windows was tried by hand once (both preview); the iOS app does not compile until Freya drops rfd
  there ([docs/upstream.md](docs/upstream.md)).
- **People and directories:** suspending people; SCIM 2.0 server, off by
  default, administered by owners in the app or on the coordinator's command
  line and never tried against a live identity provider ([docs/ops/scim.md](docs/ops/scim.md)).
- **Block lists:** public, from a URL or a file, edited by network admins with
  history and approval; per list, a notification when it blocks and whether
  people may ask.
- **DNS rules:** block or allow lists and names for everyone, groups, people
  or devices, with exceptions, hours and an end; the closest rule wins, and
  between equals allow. They replaced DNS profiles and per-group filters
  ([design/dns-rules.md](design/dns-rules.md)).
- **Asks:** members ask for a device or a blocked name; network admins answer.
  An ask changes no access.
- **Not built:** federation.
- **Formats are frozen** as of the 1.0 baseline: wire, IPC, state files, links
  and migrations only grow ([docs/compatibility.md](docs/compatibility.md)).

## Commands

```bash
just lint           # fmt --check + clippy
just test           # tests
just test-group app # one of CI's four parts: core, coordinator, tunnel, app
just test-netns     # end-to-end tests in network namespaces (no sudo)
just test-postgres  # coordinator tests against a throwaway Postgres (dev shell)
just run            # desktop app (`cargo run -- status` runs a command)
just build-android  # debug APK (in `nix develop .#android`)
just clippy-cross   # clippy for macOS/Windows: client service, command line without `gui`
just clippy-mobile  # clippy for Android/iOS (in `nix develop .#android`)
just deny           # licences, advisories, bans, sources
just golden-update  # append golden fixtures of new variants (never rewrites one)
just fuzz <target>  # one fuzz target for 60 s
just latency-lab    # how long traffic waits for a session or a dead path, over a delayed network
cargo build --no-default-features --features cli  # command line only, no graphics stack
```

Never report a step as passing without running it. If something cannot run, say so.

## Rules

- Follow the `rustlikeapro` skill (typed errors, no `unwrap` outside tests, `#[expect(.., reason)]`
  instead of `#[allow]`, `foo.rs` + `foo/` modules, tracing instead of println, English code/docs).
- Platform services (paths, theme, network state, device info, autostart, notifications,
  tray, IPC between daemon and UI, mobile VPN entry points) come from istmo. If istmo lacks
  one, add it to istmo instead of working around it here.
- Transport is zudp. Tunneled IP packets only ever travel as unreliable encrypted
  datagrams; reliable zudp streams carry control traffic only.
- UI is Freya. Performance and logs are instrumented with sismo; configuration with confex.
- Frozen formats (docs/compatibility.md): enums grow at the end, structs never
  change, golden fixtures and shipped migrations are never edited.
- User-visible text goes through `acequia-i18n`, in both languages.
- Commits: single-line Conventional Commits (`feat: ...`, `fix: ...`).

## Session protocol

1. Read this file and `docs/design.md`.
2. Read the decision file of the topic you will touch and
   [docs/decisions/rejected.md](docs/decisions/rejected.md).
3. Confirm the task scope before large changes.
4. Implement, run `just lint` and `just test`.
5. Append any decision to its topic's file and to the index
   ([how](docs/decisions/README.md#how-to-append)).

## Decisions

The decision log is append-only and lives in
[docs/decisions/](docs/decisions/README.md); its README indexes every entry by
date and title. Open only the file you need (some are 60 KB, one entry per
line):

| File | Topic |
|---|---|
| [foundations.md](docs/decisions/foundations.md) | product shape, components, addressing, identities |
| [policy.md](docs/decisions/policy.md) | Cedar, rules model, compiler, explain and impact |
| [control-protocol.md](docs/decisions/control-protocol.md) | codec, transport, sessions, netmaps, peers on demand, frozen formats |
| [coordinator.md](docs/decisions/coordinator.md) | storage, revisions, keys, replicas, metrics, backups |
| [admin-api.md](docs/decisions/admin-api.md) | admin API, approvals, hardening, tokens, webhooks |
| [enrollment.md](docs/decisions/enrollment.md) | invites and links, approval, open enrollment, providers |
| [data-plane.md](docs/decisions/data-plane.md) | zudp, TUN, engine, filter, conntrack, relay, dialing |
| [exit-nodes.md](docs/decisions/exit-nodes.md) | forwarding, routing, kill switch, socket bypass |
| [dns.md](docs/decisions/dns.md) | stub, system DNS, blocklists, local history |
| [client-service.md](docs/decisions/client-service.md) | service IPC, lifecycle, CLI, saved networks, lock, diagnostics |
| [mobile.md](docs/decisions/mobile.md) | tunnel on phones, memory budget, processes, builds |
| [app.md](docs/decisions/app.md) | interface, screens, languages, accessibility |
| [analytics.md](docs/decisions/analytics.md) | organization analytics |
| [releases.md](docs/decisions/releases.md) | packaging, installers, CI, operator docs |
| [**rejected.md**](docs/decisions/rejected.md) | **do not propose these again** |
