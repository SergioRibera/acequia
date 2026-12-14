# acequia design

Status: draft. Settled decisions live in the decision log in `AGENTS.md`; this
document describes the architecture and lists what is still open.

## Goals

1. **Mesh**: every device of an organization gets a stable private address and
   reaches other devices directly, relayed only when NAT traversal fails.
2. **Policy**: access between users, groups and devices is decided by
   identity-based rules, default deny, enforced on the receiving node. Group
   membership also decides which devices and users a node discovers.
3. **Exit nodes**: route all of a device's traffic through one of the
   organization's servers.
4. **DNS**: internal names for devices and services, split DNS, per-group
   blocklists, resolved locally on each client.
5. **Identity**: invite codes that need no login, plus any number of optional
   OIDC/OAuth providers.
6. **Self-hosted and open source end to end**, scaling to millions of devices.

## Processes

| Process | Where | Privileges | Role |
|---|---|---|---|
| `acequia-coordinator` | servers | service user | Control plane ("head"), mesh member, relay/exit capable, database |
| `acequia-service` | desktop | root / SYSTEM | Tunnel device, routes, packet filter, DNS stub, zudp sessions |
| `acequia` (app) | desktop | user | Freya UI and tray; admin console for admin users |
| `acequia` (app) | Android / iOS | sandboxed | UI plus the tunnel inside the OS VPN entry point |

## Architecture

```
          ┌──────────── acequia-coordinator (1..N replicas) ─────────────┐
          │ identities · invites · OIDC providers · groups · policy      │
          │ policy → per-node netmap (deltas) · key distribution         │
          │ SQLite (single node) / Postgres (replicated)                 │
          │ also a mesh member: relay, exit node, DNS for its region     │
          └───────────────┬──────────────────────────────────────────────┘
                 zudp reliable (control)
                          │
   ┌──────────────────────┴──┐     zudp datagrams (P2P,     ┌──────────────┐
   │ acequia-service (priv)  │◄──── relayed if NAT ────────►│ other nodes  │
   │ TUN · filter · DNS stub │      forces it)              └──────────────┘
   └──────────┬──────────────┘
         istmo IPC (Unix socket / named pipe)
   ┌──────────┴──────────────┐
   │ acequia app (Freya/tray)│
   └─────────────────────────┘
```

### Control plane

- Coordinators share state through the database; any replica can serve any
  node.
- Policy compiles into a **per-node netmap**: the peers the node may reach,
  their keys and endpoints, and the inbound packet-filter rules. A node never
  receives peers it cannot reach.
- Netmaps travel as **deltas** over a long-lived zudp control session; a full
  snapshot only on first connect or resync.
- Each device generates its own static key pair; the coordinator distributes
  public keys, which enables a 1-RTT handshake on the data plane.

### Data plane

- zudp unreliable encrypted datagrams carry IP packets between peers.
- Direct path via hole punching; relays as fallback; migration back to direct.
- Each node enforces the inbound filter from its netmap.

### Addressing and discovery

- **No address is stored.** Overlay addresses are derived from identifiers the
  database already holds, and underlay endpoints are never persisted.
- **Organization prefix**: an RFC 4193 ULA `/48` whose 40-bit global id is a
  hash of the `OrgId`.
- **Device IPv6**: organization prefix + 80-bit hash of the `DeviceId` (a random
  id created at registration). Key rotation does not change it; collision odds
  at millions of devices are negligible. This is the device's address on the
  network: logs, diagnostics and DNS AAAA records use it.
- **IPv4 is a per-node alias.** `100.64.0.0/10` (~4M addresses) cannot hold a
  collision-free hash of millions of devices, and no node needs all of them:
  the client service assigns a local IPv4 from `100.64.0.0/10` to each peer in
  its own netmap, translates 1:1 at the tunnel boundary, and the DNS stub
  answers A records with that alias. The same device may have different IPv4
  aliases on different nodes; policy never depends on addresses.
- **Underlay endpoints** (public IP:port per device) live only in coordinator
  memory while a session is active and are handed to peers for hole punching;
  they are never written to the database or logs.
- Groups are policy subjects (and DNS zones), not address ranges. The client
  service learns which devices and users exist for it from its netmap.

### Identity and onboarding

- **Invite codes**: an admin issues a code (single or multi use, with expiry).
  The device that redeems it is registered under a placeholder user, named by
  the admin or randomly generated. A later login with a configured provider
  replaces the placeholder with the real identity; its devices stay.
- **Providers**: zero or more OIDC/OAuth providers configured by the admin
  (Google, GitHub, any OIDC issuer). Accounts are never linked automatically
  by email.

### Client

- Desktop: the service owns everything privileged; the app is a client of the
  service over istmo IPC and stays fully functional as a viewer/admin UI.
- Mobile: the tunnel runs inside Android `VpnService` / iOS
  `NEPacketTunnelProvider`. The iOS extension is a separate process with a
  tight memory limit, so the tunnel core is a small Rust library without UI.

### DNS (`acequia-dns`)

- Local stub resolver on every client: internal names from the netmap, split
  DNS, per-group blocklists, cache.
- Mesh names: `<device>.<org domain>` for the node and its netmap peers, AAAA
  = derived IPv6, A = the node's IPv4 alias, PTR for both; names of devices
  outside the netmap do not resolve and names under a mesh domain are never
  forwarded upstream.
- Blocklists: the coordinator pins URL + BLAKE3 hash per list in the netmap
  and re-checks its sources daily, pinning a new hash only when content
  changes; nodes download, verify and cache by hash when the pinned set
  changes, retrying failed lists with backoff while the rest apply.
- Per-OS integration: systemd-resolved / NetworkManager / resolv.conf, Windows
  NRPT, macOS resolver configuration, mobile VPN DNS settings.
- Browsers with their own DoH bypass system DNS; the resolver must handle the
  known DoH endpoints and canary domains.

## Gaps in the platform layer

- **System-scope istmo IPC.** istmo's `LocalEndpoint` serves processes of the
  same user. The desktop service runs as root/SYSTEM and the app as the user,
  so istmo needs a system-scope endpoint with peer credential checks
  (`SO_PEERCRED` / `getpeereid`, named-pipe ACLs and client token on Windows).
  To be added to istmo.
- **Mobile VPN entry points.** istmo plugins for Android `VpnService` and iOS
  `NEPacketTunnelProvider`. To be added to istmo.
- **Service install/supervision** on each desktop OS (systemd unit, Windows
  service, launchd daemon), likely next to `istmo-autostart`.

## Organizations and federation

An **organization** is one acequia deployment: one set of coordinators, one
database, one admin team, one policy, one address space. **Federation** lets
two organizations connect some of their devices without merging: each keeps
its own admins, users and policy, decides what it exposes, and can revoke it
at any time. Example: a client shares its `build-servers` group with your
`devs` group; neither side sees the rest of the other's network.

Federation ships after the single-organization product, but the data model,
identifiers, addressing and wire messages carry the organization from day one
so it lands without migrations.

### Built in from the start

- **Organization identity.** `acequia-coordinator init` generates the
  organization key pair (Ed25519), held by the coordinators. `OrgId` is derived
  from the public key (self-certifying) and paired with a human domain
  (`acme.example`) that is also the organization's DNS suffix.
- **Namespaced identifiers.** Users, devices, groups, invites and shares are
  `(OrgId, local id)` in types, database keys and wire messages. Nothing is
  addressed by a bare local id outside its own organization.
- **Signed device records.** The coordinator signs each device record
  (device public key, names, org; addresses follow from the ids) with the
  organization key. Nodes
  check that signature against the organization keys their own coordinator
  pins, for local devices today and foreign devices later.
- **Derived, collision-resistant IPv6.** The organization prefix comes from the
  `OrgId` and device addresses from `DeviceId`s, so devices keep their IPv6
  address across federation. IPv4 is always a per-node alias, so foreign
  devices need no separate mechanism.
- **Origin-aware netmaps and filters.** Netmap peer entries carry their origin
  organization; filter rules reference `(org, group)` subjects.

### Federation protocol (later phase)

1. **Peering.** Admins of A and B exchange a federation code (organization
   public key, coordinator endpoints, domain) and confirm fingerprints out of
   band. Each side stores a peering record pinning the other's key.
2. **Coordinator link.** Coordinators of A and B keep a mutually authenticated
   zudp control session (organization keys).
3. **Shares.** B exports a share: a group of its devices/services, optionally
   restricted to ports, offered to A. A imports it and grants it to some of
   its own groups. Traffic flows only when B's export and A's grant both allow
   it.
4. **Netmap merge.** B sends A only the signed records of devices in shares
   offered to A; A merges them into the netmaps of the nodes its grant covers.
   B learns, in turn, which A devices may connect, so its nodes accept them.
5. **Enforcement on both ends.** Each node enforces its own organization's
   filter, so neither side depends on the other's policy being correct.
6. **Addressing.** Foreign devices are reached on their own IPv6 address. For
   IPv4, the client service gives them a local alias like any other peer (see
   Addressing and discovery); nothing changes for federation.
7. **DNS.** Foreign names resolve under the peer's domain
   (`build1.client.example`), served by the local stub from the merged netmap.
8. **Relays.** Each side uses its own relays by default; using the peer's
   relays is a peering option.
9. **Revocation.** Removing a share or peering pushes deltas that drop the
   peers immediately and tear down their sessions.
10. **Privacy.** A peer sees only exported devices, with display names the
    exporting admin controls; never users, groups or policy.

## Open questions

- Invite codes: rights of a device under a placeholder user by default (exit
  nodes, expiry). Multi-use codes and revocation are settled (`AGENTS.md`).
- Device posture checks and key expiry/re-authentication policy.
