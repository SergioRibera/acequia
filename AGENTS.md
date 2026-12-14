# AGENTS.md

## Project

acequia is a self-hosted, fully open source mesh VPN: every device of an
organization joins one private network, devices reach each other directly
(peer to peer, relayed only when NAT forces it), and what each device may
reach is decided by identity-based policy over users, groups and devices. On
top of the mesh it provides exit nodes (full-tunnel VPN through the
organization's servers) and policy-driven DNS (internal names, split DNS and
per-group blocklists). Design: [docs/design.md](docs/design.md).

Built on istmo: the root package is the client app (Freya UI and tray on
desktop, the whole client on Android/iOS), generated from the istmo template.

| Crate | Role |
|---|---|
| `.` (`acequia`) | Client app: UI/tray on desktop; on mobile also hosts the tunnel through the OS VPN entry point |
| `crates/acequia-service` | Desktop client service: privileged daemon owning tunnel, routes, packet filter and DNS stub |
| `crates/acequia-coordinator` | Server binary ("head"): control plane, mesh member, SQLite/Postgres |
| `crates/acequia-core` | Shared types: identities, devices, groups, netmap |
| `crates/acequia-policy` | Cedar policy compiled into per-node peers and inbound rules (coordinator only) |
| `crates/acequia-dns` | Cross-platform DNS: local stub resolver and per-OS system integration |

## Related repositories

| Repo | Use here | State |
|---|---|---|
| [istmo](https://github.com/SergioRibera/istmo) | App template and platform layer | Gaps listed in docs/design.md ("Gaps in the platform layer") |
| [zudp](https://github.com/OxidShell/zudp) | Data plane and control transport; `bench/tunnel` is the WireGuard comparison | Not a dependency yet. `main` has the fast data plane, configurable Don't Fragment (off by default), parallel decryption, optional `aws-lc-rs` and a nix dev shell with profilers. One TCP flow is bound by the per-packet TUN path in the kernel, so the client service should use TUN offloads (`IFF_VNET_HDR`, TSO/GRO) |
| [sismo](https://github.com/OxidShell/sismo) | Performance and logs | Not wired yet |
| [confex](https://github.com/OxidShell/confex) | Configuration | Not wired yet |
| [nix-bundle-app](https://github.com/SergioRibera/nix-bundle-app) | Desktop bundles (`flake.nix` input) | Ships only the NEEDED library closure plus declared `dlopenLibs` |

## Status

- Done: design (docs/design.md), logo kit (design/logo), palette (design/palette), UI/UX screens and components (design/UX.md, Penpot), dev shell, client/server bundles.
- Code: `acequia-core` (org-scoped ids, derived addresses, signed device records, netmap and deltas) and `acequia-policy` (Cedar) implemented; other crates are stubs.
- Order: core → coordinator (database, invites, netmap deltas over zudp) → Linux client service (TUN offloads, zudp data plane) → istmo gaps (system-scope IPC, service install, mobile VPN) → Freya app → DNS, exit nodes, other OSes, mobile, federation.

## Commands

```bash
just lint           # fmt --check + clippy
just test           # tests
just run            # desktop app
just build-android  # debug APK
just build-ios      # simulator build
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
3. Implement, run `just lint` and `just test`.
4. Append any decision to the log below.

## Decision log

Append only; never rewrite past entries. Newest at the bottom.

### Settled

- **2026-12-13 — Built on istmo everywhere.** The repo comes from the istmo app template; istmo is the multiplatform layer for every binary.
- **2026-12-13 — Binaries: coordinator, client service, client app.** The coordinator ("head") runs on servers, is itself a mesh member and holds the database. On desktop the client is two processes: a privileged service (tunnel device, routes, packet filter, DNS) and the unprivileged app (UI/tray), talking over istmo IPC (Unix sockets, Windows named pipes). On mobile the app hosts the tunnel through the OS VPN entry point (Android `VpnService`, iOS `NEPacketTunnelProvider`) using istmo's service strategies; missing pieces are added to istmo. Rationale: tunnel devices and route/DNS changes need privileges a desktop UI must not hold.
- **2026-12-13 — Database: SQLite and Postgres.** SQLite for single-node deployments, Postgres for replicated coordinators.
- **2026-12-13 — Groups are policy subjects, not subnets.** Each device has one stable address; group membership decides which devices/users a node discovers and reaches, computed by the coordinator and applied by the client service.
- **2026-12-13 — Invite codes instead of anonymous users.** An admin issues an invite code; the device that redeems it registers under a placeholder user (admin-named or randomly generated). If that person later logs in, the placeholder is replaced by the real identity and keeps its devices.
- **2026-12-13 — Identity providers are optional and pluggable.** Admins may configure any number of OIDC/OAuth providers (e.g. Google, GitHub, any OIDC issuer); none is required, invite codes work alone.
- **2026-12-13 — Administration happens in the client app.** Admin users manage everything from the acequia app (plus a CLI); there is no web console.
- **2026-12-13 — DNS is an acequia library.** `acequia-dns` provides a local stub resolver on each client plus per-OS system integration.
- **2026-12-13 — "Tunnel" means a private mesh (Tailscale model), not public service exposure.** Devices in the network know and reach each other as policy allows.
- **2026-12-13 — Multiple coordinators of one organization form one control plane.** Coordinators replicate for availability and horizontal scale. Federation between organizations is still open (see docs/design.md).
- **2026-12-13 — Target scale: millions of devices.** Consequences: the coordinator sends each node only the peers its policy allows, as deltas, never the full network; coordinator nodes are stateless over a shared database.
- **2026-12-13 — zudp is the data plane.** Measured against boringtun and wireguard-go with zudp's `bench/tunnel` harness: equal added latency, but the secure path reached ~56% of wireguard-go throughput with the same crypto because of per-packet allocations and locks. zudp is being optimized to beat WireGuard before acequia depends on it.
- **2026-12-13 — Federation between organizations is a goal, designed in from the start.** Ships after the single-organization product, but organization identity (key pair, self-certifying `OrgId`, domain as DNS suffix), `(OrgId, local id)` identifiers everywhere, org-signed device records, a random ULA `/48` per organization and origin-aware netmaps/filters exist from day one. Protocol: docs/design.md.
- **2026-12-13 — Overlay addresses are derived, never stored; supersedes "one stable address per device".** Organization ULA `/48` = hash of `OrgId`; device IPv6 = prefix + 80-bit hash of `DeviceId` (stable across key rotation). IPv4 is a per-node alias the client service assigns to the peers in its own netmap (1:1 translation, DNS stub answers A records with it); no global IPv4 table. Underlay endpoints live only in coordinator memory during a session and are never persisted or logged. Rationale: no allocator to coordinate across coordinator replicas, nothing to migrate or garbage-collect, no location history in the database, and `100.64.0.0/10` cannot fit millions of devices anyway.
- **2026-12-13 — Two desktop bundles from one flake.** `client` ships `acequia` (app) and `acequia-service` and registers the service on install (systemd unit, launchd daemon via the macOS `.pkg`, Windows service); `server` ships `acequia-coordinator` with its own service. Formats per system live in `nix/targets.nix` (`client` / `server`); outputs are `.#client-bundle-<format>`, `.#server-bundle-<format>`, `.#bundles` and `.#windows-bundles`. Mobile ships as the istmo app (APK / Xcode project).
- **2026-12-13 — zudp beats userspace WireGuard; supersedes "zudp is being optimized".** `bench/tunnel`, 3 × 10 s median, secure mode: 11.03 Gb/s TCP 1 flow (wireguard-go 4.11, boringtun 3.54), 0.29 ms ping under load (wireguard-go 1.62). Idle ping still trails boringtun (0.083 vs 0.054 ms). Kernel WireGuard was not measured. Decided: zudp makes Don't Fragment configurable and off by default so the outer packet can fragment, like WireGuard (done in zudp).
- **2026-12-13 — Palette approved.** design/palette/tokens.json is the single source; themes derive from it.
- **2026-12-13 — UI/UX approved.** Tray popover UI reused full-screen on mobile, member and admin variants; screens and components in Penpot (link in design/UX.md).
- **2026-12-14 — Policy language: Cedar (`cedar-policy`), in its own crate.** `acequia-policy` is linked only by the coordinator so clients (and the memory-limited iOS extension) never carry Cedar. Schema: `Org`, `Group in [Group, Org]`, `User in [Group, Org]`, `Device in [User, Group, Org]`, one action `connect` from device to device. Protocol and ports are policy annotations (`@protocol("tcp")`, `@ports("22, 8000-8100")`), none meaning any; `forbid` takes no annotations and blocks the pair entirely. A node's peers are the devices it may reach or that may reach it; its inbound rules come from the permits that matched each peer. First cut evaluates every device pair (O(devices) Cedar requests per node); candidate indexing by policy scope and group-subject rules are needed before large organizations.
- **2026-12-14 — Identity encodings.** `OrgId` = BLAKE3 `derive_key` of the Ed25519 organization public key (32 bytes); local ids are random 128-bit; `Id<K>` carries `(OrgId, LocalId)` with a sealed kind marker. Device IPv6 = ULA `/48` (`fd` + 40 bits of a BLAKE3 hash of `OrgId`) + 80 bits of a BLAKE3 hash of `DeviceId`. The signed device record covers org, local id, data-plane public key and name through a fixed, codec-independent encoding tagged `acequia/device-record/v1`; owner and groups travel unsigned in the netmap (the control session is authenticated) because they change when a placeholder user is replaced.
- **2026-12-14 — Daemon IPC is open to every local user, authorized per request (Tailscale model).** The `acequia-service` socket/pipe (istmo `SystemEndpoint`, `AnyUser` policy) accepts any local user; the daemon reads peer credentials on each request: reading state is allowed to everyone, changing it only to OS administrators or the configured operator user. No OS group gates access, so installers need not manage group membership. Per-user connection caps and deadlines in istmo are mandatory under this model.
- **2026-12-14 — Desktop services use istmo's existing pieces.** Installers (nix-bundle-app) register services; istmo provides the hardened `DesktopServiceContract`, the desktop host for `#[istmo::service]` (Windows SCM dispatcher, systemd notify/watchdog, launchd) and service status/control through `istmo.service_control`. No runtime install API.
- **2026-12-14 — DNS stub: alias table, mesh zones and crate choices.** The per-node IPv4 alias table (`acequia_core::AliasTable`) lives in `acequia-core` next to `OrgPrefix`: it is addressing state the client service owns for 1:1 tunnel translation and the DNS stub only reads when it rebuilds records, so neither crate depends on the other for it. A device's preferred alias is a hash of its `DeviceId` (stable across restarts); a released alias stays held for its device for 30 minutes and goes to another device only when the range is exhausted; the network/broadcast addresses and caller-reserved addresses (e.g. the stub's own) are never assigned. The stub answers `<device>.<org domain>` for the node and its netmap peers authoritatively (AAAA derived, A alias, PTR in the 64 `/16` zones of `100.64.0.0/10` and each organization's `/48` under `ip6.arpa`, TTL 60 s); the caller passes `MeshDomains` (own organization plus peered ones, overlapping domains rejected so one organization cannot shadow another's names); names under a mesh domain are never forwarded, names shared by two devices do not resolve. Wire format: `hickory-proto` 0.26 (std only, MSRV 1.88); forwarding (UDP, TCP on truncation, random port and id per attempt, id/question/source validation), cache (RFC 2308 negative caching) and listener are our own code on tokio, because `hickory-resolver`/`hickory-server` bring configuration and runtime layers we do not need and no per-node split authority with atomic swaps. Blocklist rules are stored as 64-bit keyed BLAKE3 hashes in sorted vectors (8 bytes per rule): hosts entries block exactly, domains and `||domain^` block subtrees, `@@||domain^` and local allow rules override; blocked names get `0.0.0.0`/`::` by default (NXDOMAIN configurable); the Firefox canary always gets NXDOMAIN and public DoH endpoints (plus iCloud Private Relay names) are blocked when configured. Query names are logged only at debug level.
- **2026-12-14 — Blocklist distribution and cadence.** The coordinator pins each list as URL + BLAKE3 + format in `NodeDns`; nodes download it themselves (HTTP(S), `fetch` feature of `acequia-dns`, 64 MiB cap), verify the hash before parsing, cache it on disk under the hash and prune lists no longer pinned. The coordinator re-fetches its sources every 24 hours and pins a new hash only when the content changed; nodes never poll, they fetch when the pinned set in their netmap changes. A list that fails to load is retried with exponential backoff (1 minute up to 1 hour) while the lists that loaded are applied; the previous filter stays active until its replacement is built. An organization that does not want nodes to contact list hosts pins URLs served by its own coordinators.

### Rejected paths (do not re-propose)

- **2026-12-13 — Carrying tunneled IP packets over reliable zudp streams.** TCP over a reliable transport collapses under loss: measured 50–160 ms latency, 80% ping loss and no TCP session at 0.5% loss with 10 ms per hop.
- **2026-12-13 — The coordinator service runs with the least identity each OS allows.** Linux (systemd: deb/rpm/tar.gz): `DynamicUser=yes` with only `CAP_NET_ADMIN` (TUN device, addresses, routes over netlink) and `CAP_NET_BIND_SERVICE` as ambient and bounding capabilities, `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `DeviceAllow=/dev/net/tun rw`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_NETLINK AF_UNIX`, `SystemCallFilter=@system-service`; state (database, keys) in `StateDirectory` `/var/lib/acequia-coordinator` (0700), configuration in `/etc/acequia-coordinator`, logs in `/var/log/acequia-coordinator`, with `XDG_*` pointing istmo's paths there. A dynamic user over a static sysusers.d account: no maintainer-script user management, nothing left behind on purge, and systemd re-owns the state directory if the UID changes; backups read `/var/lib/acequia-coordinator` as root either way. IP forwarding for exit-node use is a host sysctl the service cannot set. macOS (launchd `.pkg`): root, because creating a utun interface and using the routing socket need root unless the tunnel lives in a NetworkExtension, which a headless server daemon cannot host. Windows: `LocalSystem`, because creating the Wintun adapter needs administrator rights that virtual service accounts (`NT SERVICE\...`) and `LocalService` lack. The client's `acequia-service` stays privileged by design.
