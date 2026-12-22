# Foundations

Product shape, components, addressing, identities and what comes from istmo. Part of the [decision log](README.md): entries are never
edited; a later entry that changes one says so.

<a id="12-13-built-on-istmo-everywhere"></a>

- **2026-12-13 — Built on istmo everywhere.** The repo comes from the istmo app template; istmo is the multiplatform layer for every binary.

<a id="12-13-binaries"></a>

- **2026-12-13 — Binaries: coordinator, client service, client app.** The coordinator ("head") runs on servers, is itself a mesh member and holds the database. On desktop the client is two processes: a privileged service (tunnel device, routes, packet filter, DNS) and the unprivileged app (UI/tray), talking over istmo IPC (Unix sockets, Windows named pipes). On mobile the app hosts the tunnel through the OS VPN entry point (Android `VpnService`, iOS `NEPacketTunnelProvider`) using istmo's service strategies; missing pieces are added to istmo. Rationale: tunnel devices and route/DNS changes need privileges a desktop UI must not hold.

<a id="12-13-database"></a>

- **2026-12-13 — Database: SQLite and Postgres.** SQLite for single-node deployments, Postgres for replicated coordinators.

<a id="12-13-groups-are-policy-subjects-not-subnets"></a>

- **2026-12-13 — Groups are policy subjects, not subnets.** Each device has one stable address; group membership decides which devices/users a node discovers and reaches, computed by the coordinator and applied by the client service.

<a id="12-13-invite-codes-instead-of-anonymous-users"></a>

- **2026-12-13 — Invite codes instead of anonymous users.** An admin issues an invite code; the device that redeems it registers under a placeholder user (admin-named or randomly generated). If that person later logs in, the placeholder is replaced by the real identity and keeps its devices.

<a id="12-13-identity-providers-are-optional-and-pluggable"></a>

- **2026-12-13 — Identity providers are optional and pluggable.** Admins may configure any number of OIDC/OAuth providers (e.g. Google, GitHub, any OIDC issuer); none is required, invite codes work alone.

<a id="12-13-administration-happens-in-the-client-app"></a>

- **2026-12-13 — Administration happens in the client app.** Admin users manage everything from the acequia app (plus a CLI); there is no web console.

<a id="12-13-dns-is-an-acequia-library"></a>

- **2026-12-13 — DNS is an acequia library.** `acequia-dns` provides a local stub resolver on each client plus per-OS system integration.

<a id="12-13-tunnel-means-a-private-mesh"></a>

- **2026-12-13 — "Tunnel" means a private mesh (Tailscale model), not public service exposure.** Devices in the network know and reach each other as policy allows.

<a id="12-13-multiple-coordinators-of-one-organization-form"></a>

- **2026-12-13 — Multiple coordinators of one organization form one control plane.** Coordinators replicate for availability and horizontal scale. Federation between organizations is still open (see docs/design.md).

<a id="12-13-target-scale"></a>

- **2026-12-13 — Target scale: millions of devices.** Consequences: the coordinator sends each node only the peers its policy allows, as deltas, never the full network; coordinator nodes are stateless over a shared database.

<a id="12-13-federation-between-organizations-is-a-goal"></a>

- **2026-12-13 — Federation between organizations is a goal, designed in from the start.** Ships after the single-organization product, but organization identity (key pair, self-certifying `OrgId`, domain as DNS suffix), `(OrgId, local id)` identifiers everywhere, org-signed device records, a random ULA `/48` per organization and origin-aware netmaps/filters exist from day one. Protocol: docs/design.md.

<a id="12-13-overlay-addresses-are-derived-never-stored"></a>

- **2026-12-13 — Overlay addresses are derived, never stored; supersedes "one stable address per device".** Organization ULA `/48` = hash of `OrgId`; device IPv6 = prefix + 80-bit hash of `DeviceId` (stable across key rotation). IPv4 is a per-node alias the client service assigns to the peers in its own netmap (1:1 translation, DNS stub answers A records with it); no global IPv4 table. Underlay endpoints live only in coordinator memory during a session and are never persisted or logged. Rationale: no allocator to coordinate across coordinator replicas, nothing to migrate or garbage-collect, no location history in the database, and `100.64.0.0/10` cannot fit millions of devices anyway.

<a id="12-13-palette-approved"></a>

- **2026-12-13 — Palette approved.** design/palette/tokens.json is the single source; themes derive from it.

<a id="12-13-ui-ux-approved"></a>

- **2026-12-13 — UI/UX approved.** Tray popover UI reused full-screen on mobile, member and admin variants; screens and components in Penpot (link in design/UX.md).

<a id="12-14-identity-encodings"></a>

- **2026-12-14 — Identity encodings.** `OrgId` = BLAKE3 `derive_key` of the Ed25519 organization public key (32 bytes); local ids are random 128-bit; `Id<K>` carries `(OrgId, LocalId)` with a sealed kind marker. Device IPv6 = ULA `/48` (`fd` + 40 bits of a BLAKE3 hash of `OrgId`) + 80 bits of a BLAKE3 hash of `DeviceId`. The signed device record covers org, local id, data-plane public key and name through a fixed, codec-independent encoding tagged `acequia/device-record/v1`; owner and groups travel unsigned in the netmap (the control session is authenticated) because they change when a placeholder user is replaced.

<a id="12-14-desktop-services-use-istmos-existing-pieces"></a>

- **2026-12-14 — Desktop services use istmo's existing pieces.** Installers (nix-bundle-app) register services; istmo provides the hardened `DesktopServiceContract`, the desktop host for `#[istmo::service]` (Windows SCM dispatcher, systemd notify/watchdog, launchd) and service status/control through `istmo.service_control`. No runtime install API.
