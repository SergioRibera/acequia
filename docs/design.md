# acequia design

Status: draft. Settled decisions live in the decision log in `AGENTS.md`; this
document describes the architecture and lists what is still open.

## Goals

1. **Mesh**: every device of an organization gets a stable private address and
   reaches other devices directly, relayed only when NAT traversal fails.
2. **Policy**: access between users, groups and devices is decided by
   identity-based rules, default deny, enforced on the receiving node.
3. **Exit nodes**: route all of a device's traffic through one of the
   organization's servers.
4. **DNS**: internal names for devices and services, split DNS, per-group
   blocklists, resolved locally on each client.
5. **Identity**: OIDC/OAuth login with several configurable providers, plus
   anonymous devices joined by invite.
6. **Self-hosted and open source end to end**, scaling to millions of devices.

## Architecture

```
            ┌────────── Coordinator nodes (stateless, N replicas) ──────────┐
            │ OIDC · users/devices · groups · policy → per-node netmap      │
            │ key distribution · admin API · shared database                │
            └───────────┬──────────────────────────────┬────────────────────┘
               zudp reliable (control)              manages
                        │                              │
   ┌────────────────────┴──┐            ┌──────────────┴──────────────┐
   │ Client daemon (priv)  │◄── P2P ───►│ Infrastructure nodes:       │
   │ TUN · packet filter   │   zudp     │ relay · exit · DNS (regions)│
   │ DNS stub · routes     │  datagram  └─────────────────────────────┘
   └───────────┬───────────┘
          istmo IPC
   ┌───────────┴───────────┐
   │ Freya UI / tray       │   mobile: istmo + VpnService / NEPacketTunnelProvider
   └───────────────────────┘
```

### Control plane

- Coordinators are stateless; state lives in a shared database so replicas
  scale horizontally and fail over.
- The coordinator compiles policy into a **per-node netmap**: the peers the node
  may talk to, their keys and endpoints, and the packet-filter rules for
  traffic it may receive. A node never receives peers it cannot reach.
- Netmaps are pushed as **deltas** over a long-lived zudp control session; a
  full snapshot only on first connect or resync.
- Keys: each device has a static key pair generated on the device; the
  coordinator distributes public keys, which lets the data plane use a 1-RTT
  handshake.

### Data plane

- zudp unreliable encrypted datagrams carry IP packets between peers.
- Direct path via hole punching; relays as fallback; path migration back to
  direct when possible.
- Each node enforces the inbound packet filter from its netmap.

### Addressing and groups

- One stable address per device (IPv4 from `100.64.0.0/10` and an IPv6 ULA).
- Groups are policy subjects and DNS zones, not address ranges: a user can be in
  many groups without needing many addresses.

### Client

- Privileged daemon per OS: Linux TUN, Windows wintun service, macOS
  utun/system extension, Android `VpnService`, iOS `NEPacketTunnelProvider`
  (separate process, tight memory limit: the tunnel core must be a small Rust
  library without UI).
- `acequia --tray` runs the Freya tray/UI, talking to the daemon over istmo IPC.

## Open questions

- Policy language: adopt Cedar (`cedar-policy`) or a custom format.
- Identity: built-in multi-provider OIDC vs a single generic OIDC connector
  with an external broker; account linking rules (never auto-link by email).
- Anonymous devices: what they may do by default (no exit node, rate limits,
  expiry), and how invites are issued and revoked.
- Database: Postgres only, or SQLite for single-node deployments as well.
- Admin surface: Freya client with an admin role plus CLI, or a web console.
- DNS: blocklist sources and update cadence; handling of browsers' DoH.
- Device posture checks and key expiry/re-authentication policy.
