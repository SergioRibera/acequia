# AGENTS.md

## Project

acequia is a self-hosted, fully open source mesh VPN: every device of an
organization joins one private network, devices reach each other directly
(peer to peer, relayed only when NAT forces it), and what each device may
reach is decided by identity-based policy over users, groups and devices. On
top of the mesh it provides exit nodes (full-tunnel VPN through the
organization's servers) and policy-driven DNS (internal names, split DNS and
per-group blocklists). Design: [docs/design.md](docs/design.md).

| Crate | Role |
|---|---|
| `crates/acequia-core` | Shared types: identities, devices, groups, netmap |
| `crates/acequia-coordinator` | `acequia-coordinator` binary: control plane |
| `crates/acequia` | `acequia` binary: client daemon; `--tray` runs the tray/UI process |

## Commands

```bash
just check        # full gate: fmt, clippy -D warnings, tests, doc tests, docs, deny
just lint         # fmt --check + clippy
just test         # nextest + doc tests
just msrv         # check against rust-version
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
- Commits: single-line Conventional Commits (`feat: ...`, `fix: ...`).

## Session protocol

1. Read this file and `docs/design.md`.
2. Confirm the task scope before large changes.
3. Implement, run `just check`.
4. Append any decision to the log below.

## Decision log

Append only; never rewrite past entries. Newest at the bottom.

### Settled

- **2026-12-13 — Two binaries: coordinator and client.** The client binary runs as a privileged daemon (tunnel device, routes, packet filter, DNS) and, with `--tray`, as the unprivileged tray/UI process; the two talk over istmo IPC. Rationale: creating TUN devices and changing routes/DNS needs privileges a desktop UI must not hold.
- **2026-12-13 — "Tunnel" means a private mesh (Tailscale model), not public service exposure.** Devices in the network know and reach each other as policy allows.
- **2026-12-13 — Multiple coordinators belong to one organization.** Coordinators form a highly available, horizontally scaled control plane, not a federation between organizations.
- **2026-12-13 — Target scale: millions of devices.** Consequences: the coordinator sends each node only the peers its policy allows, as deltas, never the full network; coordinator nodes are stateless over a shared database.
- **2026-12-13 — zudp is the data plane.** Measured against boringtun and wireguard-go with zudp's `bench/tunnel` harness: equal added latency, but the secure path reached ~56% of wireguard-go throughput with the same crypto because of per-packet allocations and locks. zudp is being optimized to beat WireGuard before acequia depends on it.

### Rejected paths (do not re-propose)

- **2026-12-13 — Carrying tunneled IP packets over reliable zudp streams.** TCP over a reliable transport collapses under loss: measured 50–160 ms latency, 80% ping loss and no TCP session at 0.5% loss with 10 ms per hop.
