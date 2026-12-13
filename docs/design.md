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

- One stable address per device: IPv4 from `100.64.0.0/10` and an IPv6 ULA.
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

## Federation between organizations (open)

An **organization** is one acequia deployment: one set of coordinators, one
database, one admin team, one policy, one address space. Everything above
happens inside a single organization.

**Federation** means two separate organizations, each with its own
coordinators and admins, agreeing to let some of their devices reach each
other without merging. Example: your company and a client's company each run
acequia; the client shares a `build-servers` group with your `devs` group.
Each side keeps full control: its admins decide what to expose, revoke it at
any time, and neither sees the other's users, policies or the rest of its
network.

What federation requires that a single organization does not:

- Trust between coordinators (exchanging and pinning each other's keys).
- Namespaces so identities, groups and DNS names cannot collide
  (`alice@org-a` vs `alice@org-b`).
- Address translation or disjoint address ranges, since both sides allocate
  from `100.64.0.0/10`.
- Policy on both sides: traffic flows only if both organizations allow it.

Decision pending: whether federation is a goal, and if so it ships after the
single-organization product is solid.

## Open questions

- Policy language: Cedar (`cedar-policy`) or a custom format.
- Invite codes: rights of a device under a placeholder user by default (exit
  nodes, expiry), multi-use codes, revocation.
- Device posture checks and key expiry/re-authentication policy.
- DNS blocklist sources and update cadence.
