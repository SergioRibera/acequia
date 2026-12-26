# acequia design

Status: draft. Settled decisions live in the [decision log](decisions/README.md);
this document describes the architecture and lists what is still open.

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

### Peers on demand

Status: implemented end to end: coordinator, `acequia-session`, client
service and phone tunnel. See [the control plane](decisions/control-protocol.md#12-15-peers-on-demand-implemented-in-the) and
[the client service](decisions/client-service.md#12-15-the-client-service-consumes-peers-on) in the decision log.

**Problem.** Without this, a node's netmap would hold every device it may reach *or that
may reach it*. A service every device may reach (a git server, the
coordinators themselves) and an admin laptop that may reach everything each
carry the whole organization. One peer entry is roughly 350 bytes on the wire
by a field count at design time (measured since: 243 bytes), so 100k devices is tens of
megabytes per such node, every
registration anywhere is a delta to all of them, and the coordinator caches
those views (64.6 M peer entries for one department move at 100k, see
[the change log entry](decisions/coordinator.md#12-14-replicas-apply-a-change-log)). The iOS packet tunnel extension runs under a tight memory
limit.

**Split by direction.**

1. **Inbound peers are never sent ahead.** A node needs to know a device that
   connects to it only when it connects. The netmap keeps only the inbound
   rules whose subject is a group or an organization (compact, already
   produced by the compiler); everything per device arrives with the
   connection.
2. **Outbound peers are sent ahead up to a budget.** The devices a node may
   reach stay in the versioned netmap (names resolve, aliases exist, no added
   latency) while there are at most `budget` of them. Above the budget the
   node runs in *lazy outbound* mode: the netmap carries no outbound peers and
   the node looks them up when it needs one. All or nothing, so which peers a
   node holds never depends on history. The node declares its budget at
   authentication from its own configuration and the coordinator caps it
   from its configuration. Defaults per platform come from measured costs
   (wire size, memory and CPU per peer on the node), not estimates.

**Connecting goes through the coordinator.** Hole punching already needs both
sides to send at the same time, so the coordinator mediates every new pair:

1. A wants B (B is in A's netmap, or A looked it up). A sends
   `Connect { peer: B, endpoints }`.
2. The coordinator checks the pair against the current compiled policy (B in
   A's outbound view) and forwards `Incoming { peer: A's entry, rules: A's
   per-device inbound rules on B, endpoints }` to B's session, on whichever
   replica holds it.
3. B admits A's static key with those rules (plus its group/org rules), starts
   punching towards A's endpoints and answers; A gets
   `ConnectResult { Delivered | Offline | Denied }` and B's endpoints. Relayed
   paths start at the same time, as today.

An introduction goes one way: B holding A's rules says nothing about what A
admits from B. B's replies to A leave at once; the first packet with which B
opens something towards A asks for an introduction of its own. A node asks
again when the peer may have forgotten it: the coordinator reported it gone,
back or elsewhere, or the pair was idle for 20 minutes.

Both ends hear of the introduction at once, so B's packet can reach A before
A has applied the rules. A keeps a refused packet that opens a flow for up to
a second and checks it again when its rules change.

Cost: one control round trip on the first packet of a new pair, which hole
punching pays anyway. Nothing about inbound peers is in any netmap or in the
coordinator's view cache.

**Lazy lookups.** In lazy outbound mode the node resolves an unknown peer by
name or address: the DNS stub asks the service for `<name>.<org domain>`, the
tunnel holds the first packet to an unknown address of an organization prefix,
and the service sends `Lookup { id, by: Name | Address | Device }`. The
coordinator answers `LookupResult { id, peer }` only for devices in the node's
outbound view, so a lookup never reveals more than an eager netmap would.
Addresses are resolved through an in-memory index from derived IPv6 to device.
Negative answers are cached on the node for 30 s; lookups are rate limited
per session.

**Session state, not netmap.** Peers that arrived on demand (inbound peers
admitted through `Incoming`, outbound peers from `Lookup`) are session state
like endpoints: the coordinator keeps each session's set in memory only and
never writes it, so the database holds no record of who talks to whom. The
node holds its set and re-declares it in `Authenticate`; the coordinator
revalidates it before anything else. On every directory revision the
coordinator rechecks the on-demand pairs of the nodes `Compiler::update`
reports as affected (or whose on-demand peers changed) and pushes
`OnDemand { upserts, removed }`; the node tears a removed pair down at once,
exactly like a peer removed by a netmap delta. A node drops pairs idle for
30 minutes and tells the coordinator with `Forget { peers }`, which bounds
both sides. On-demand pairs survive control outages like the netmap does.

**DNS.** Mesh names of on-demand peers resolve from the node's set: a peer
that connected in or was looked up has its name and PTR, like a netmap peer.
In lazy outbound mode, a name the stub does not know is looked up before the
stub answers NXDOMAIN.

**Compiler.** Views split into `outbound` (peers to send) and `inbound`
(group/org rules for the netmap, per-device rules served with `Incoming`).
Two new queries: `allows(a, b) -> Option<rules>` for `Connect`, and the
outbound view size for the budget. `affected_since` reports which direction
changed.

**Federation.** A foreign device connects the same way, one hop longer:
A → A's coordinator → coordinator link → B's coordinator → B. B's coordinator
checks its own grant before forwarding.

**Rejected alternatives.**

- *Signed membership credentials presented in the handshake* (B admits A
  offline from an org-signed list of A's groups): removing someone from a
  group needs short expiries or revocation lists pushed to every node with a
  rule on that group, and hole punching needs the coordinator anyway.
- *Coordinator-chosen subsets of outbound peers* (recently used peers):
  needs contact history on the coordinator.
- *Lazy everything*: a round trip before the first packet to every peer, even
  for a laptop that reaches five servers.

**Needs.**

- The coordinator replicas must forward `Incoming` to the replica holding B's
  session: the same inter-replica channel as peer endpoints.
- zudp: a run-time key allowlist on the data-plane socket (keys added and
  removed as netmap peers and `Incoming` admissions come and go), refusing
  every other key during the handshake and closing the sessions of removed
  keys. Done in zudp 0.5 (`KeyPolicy::AllowList`, `allow_key` /
  `revoke_key`), used by the client service's data plane.

### Data plane

- zudp unreliable encrypted datagrams carry IP packets between peers, on a
  socket of their own next to the control session.
- The socket answers only Noise IK initiations (silent to anyone without
  the node's key) from keys in its allowlist, which is the node's effective
  view (netmap peers, on-demand pairs, devices that connected in) plus the
  coordinator key for the relay. Received packets are attributed to the key
  that authenticated their session, never to their source address.
- Paths: the first packet to a peer dials the endpoints the coordinator
  reported for it, all at once; when none answered within 250 ms the relay
  of the replica holding the node's control session is dialed too, and the
  first answer carries the packets. On a relayed session both ends approve
  hole punching and probe the reported endpoints, so zudp moves it to a
  direct path when the NATs allow. Sessions follow address changes after a
  path check.
- Dead paths: when traffic goes out and nothing comes back, zudp asks every
  500 ms and after 3 s falls back to the relay or ends the session, which
  the next packet dials again
  ([measured](decisions/data-plane.md#12-23-the-relay-joins-a-dial-after-250-ms)).
- Full links: while a session sends more than 1 Mbit/s, zudp measures how
  long its datagrams take. When the link has a queue the session sends
  slightly slower than the link takes, and packets wait on the device
  instead, one queue per connection, served in turns: a call or a shell does
  not wait behind an upload
  ([measured](decisions/data-plane.md#12-23-a-full-link-queues-on-the-device)).
- The relay is a zudp relay node on its own port of each replica: IK only,
  admitting the keys of devices with a control session there, and relaying
  between two devices only when one's session watches the other (netmap
  peer or on-demand pair).
- Two nodes whose sessions sit on different replicas each use their own
  replica's relay; the relays hand frames, and the introductions for hole
  punching, to each other over the replica link, as unreliable datagrams.
  Both replicas check the pair, and a frame crosses at most one link
  ([how](decisions/data-plane.md#12-22-devices-on-different-replicas-relay)).
- Each node enforces the inbound filter from its netmap before writing to
  the TUN device.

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
- **Providers**: zero or more providers configured by the admin: OIDC
  issuers (Google, Entra, Keycloak, any issuer: the ID token names the
  account) and plain OAuth 2.0 servers without ID tokens (GitHub, GitLab,
  Discord with presets, any server with a user endpoint: the coordinator
  calls it with the access token, then drops the token). Accounts are never
  linked automatically by email.
- **Sign-in**: the coordinator is the confidential client (authorization
  code with PKCE where the provider takes it, its client secret never
  leaves it) and serves the providers'
  callback on its public web host behind the organization's TLS proxy. The
  device carries only the browser round trip through istmo's web-auth
  plugin: the coordinator sends the browser back to the app's loopback
  listener (desktop) or `acequia://auth/callback` (phones) with a one-time
  code that only the device key that started the login and the app's PKCE
  verifier redeem. Identities map to accounts by issuer and subject; for
  OAuth 2.0 by the provider's namespace (`oauth2:` + the user endpoint's
  origin unless configured) and its stable account id (GitHub's numeric
  `id`), never by login name or email, which their owners change and others
  can take over. Organization or team membership is checked with extra
  requests made with the same token. A login on a device owned by a guest
  claims that guest account.
- **Enrollment mode**: `invite` (default: new accounts only through
  invites; provider sign-in for people the organization already knows),
  `providers` (a sign-in the provider's filters admit creates the account:
  a company with its IdP) or `open` (anyone joins as a guest, from a public
  join link carrying the pinned keys and no secret: a public instance).
  Self-enrolled devices may wait for approval, join default groups, and are
  limited per account and per source network.

### Client

- Desktop: the service owns everything privileged; the app is a client of the
  service over istmo IPC and stays fully functional as a viewer/admin UI.
  Any local user registers a device nobody holds (invite link or code, open
  join link or provider sign-in) and becomes its operator; afterwards only
  that operator and OS administrators change it, linking a sign-in
  included.
- Mobile: the tunnel runs inside Android `VpnService` / iOS
  `NEPacketTunnelProvider`. The iOS extension is a separate process with a
  tight memory limit, so the tunnel core is a small Rust library without UI.
  The core (`acequia-tunnel`) is the desktop service's engine, filter,
  effective view, data plane, DNS stub and session glue over a packet
  device the OS hands it; the stub answers inside the tunnel because the
  OS owns the tunnel's addresses. The app speaks the service's IPC API to
  it through istmo's VPN plugin (provider messages), so the interface is
  the same on every platform.

### DNS (`acequia-dns`)

- Local stub resolver on every client: internal names from the netmap, split
  DNS, blocklists by rule, cache.
- Mesh names: `<device>.<org domain>` for the node and its netmap peers, AAAA
  = derived IPv6, A = the node's IPv4 alias, PTR for both; names of devices
  outside the netmap do not resolve and names under a mesh domain are never
  forwarded upstream.
- Blocklists: the coordinator pins URL + BLAKE3 hash per list in the netmap
  and re-checks its sources daily, pinning a new hash only when content
  changes; nodes download, verify and cache by hash when the pinned set
  changes, retrying failed lists with backoff while the rest apply. The
  coordinator keeps the approved content and serves it when the source does
  not, or for lists imported from a file.
- Lists have a name, a reason, and switches to tell people when they block
  and to let them ask; network admins edit them like rules.
- DNS rules say who may not look up what, when and until when. The
  coordinator sends each node the rules that name it, each with how close it
  was written (everyone, group, person or device); the node evaluates hours
  and ends itself, on the coordinator's clock. The closest rule wins and,
  between equals, allow. They are not Cedar: Cedar decides pairs of devices,
  and a list of a million names is not one.
- Owners may keep the filter on for everyone, groups, people or devices, with
  exceptions. The coordinator tells each node whether it is one of them; the
  node turns its filter on and refuses to turn it off to anyone but the
  machine's administrators. It keeps the answer on disk, so it holds before
  the coordinator is reached.
- Per-OS integration: systemd-resolved / NetworkManager / resolv.conf, Windows
  NRPT, macOS resolver configuration, mobile VPN DNS settings.
- Browsers with their own DoH bypass system DNS; the resolver must handle the
  known DoH endpoints and canary domains.

## Gaps in the platform layer

- **System-scope istmo IPC.** Closed: istmo's `SystemEndpoint` serves every
  local user with the caller's OS credentials on each request;
  `acequia-ipc` and the client service use it. Left: it has never run on
  macOS or Windows here, and an account id cannot be turned back into a
  name, so an operator who joined the device is shown by id.
- **Mobile VPN entry points.** Done: `istmo-vpn` (`tunnel` feature) with
  packet I/O on the OS tunnel device and the underlay's resolvers, and a
  synchronous `ProtectHandle` (`TunnelClient::protect_handle`): on Android
  the mobile tunnel protects every control and data-plane socket with
  `VpnService.protect` through its `SocketHook` (rebinds included), so it
  can route more than mesh prefixes (an exit node on a phone). iOS needs
  nothing: a packet tunnel provider's own sockets never enter its tunnel.
- **Service install/supervision.** Closed: the installers register and
  start the services (systemd unit, launchd daemon, Windows service)
  through nix-bundle-app, and istmo's `ServiceHost` speaks to whichever
  started the process. Left: only the systemd path has run.
- **Device posture.** Phones are covered: istmo-vpn's `device_security`
  reads screen lock, storage encryption and Android's security patch
  level. Computers too: istmo-vpn's `desktop::HostSecurity` reads disk
  encryption, the firewall, the screen lock of everyone signed in and the
  last update on Linux, macOS and Windows. Left: macOS and
  Windows have only been read in istmo's CI; window managers that lock with nothing on the session's bus or
  no idle daemon are unknown, and iOS tells no patch level.
- **Owner-only files on Windows.** Closed: istmo's `private_files` creates
  key and state files `0600` in `0700` directories on Unix and gives them a
  protected DACL (`SYSTEM`, `Administrators`, the process's user) on
  Windows, and reports any other allow entry; the coordinator's and the
  node's key files and state directories use it. Left: it has never run on
  Windows.
- **Keeping the app alive (connection lock).** Closed: istmo autostart's
  `KeepAlive` (systemd user unit, `LaunchAgent` `KeepAlive`, a watchdog
  from the `Run` value on Windows). Left: Flatpak and MSIX have no
  supervisor (a plain login start), and a user can still stop the
  supervisor until the next login.
- **Managed configuration on phones.** Android Enterprise's managed
  configurations (`RestrictionsManager.getApplicationRestrictions`) and
  iOS managed app configuration (`com.apple.configuration.managed`) are
  how an MDM tells an app its organization's settings; istmo reads
  neither. With them the app could learn the lock (and the coordinator)
  before its first netmap. To be added to istmo.
- **Installing updates on Android.** istmo has no `PackageInstaller`
  session (`REQUEST_INSTALL_PACKAGES`, a session written from a file,
  committed with the system's confirmation, its result reported back) and
  no reading of where the app was installed from
  (`PackageManager.getInstallSourceInfo`). With them the phone could hand
  the system a verified APK, and leave Play installs to Play without a
  build of their own. Until then the app opens the release page. To be
  added to istmo.
- **Text size on iOS and macOS.** istmo's theme preference reports the
  system's text scale on Android (`fontScale`), Linux (GNOME's
  `text-scaling-factor`) and Windows (`TextScaleFactor`); its iOS observer
  leaves `font_scale` at `1.0` (Dynamic Type's
  `preferredContentSizeCategory` is not mapped) and macOS has no system
  text size for AppKit applications. To be added to istmo for iOS.
- **Labels of text inputs.** Freya 0.5's `Input` names its accessibility
  node after its value or placeholder and offers no `labelled_by`, so a
  field's visible label reaches assistive technology only as the name of
  the group around it. To be added to Freya (docs/upstream.md).
- **Sleep and wake for system services.** The service re-reports posture
  after a reconnection or a network change instead of on resume; istmo has
  no suspend/resume notification for a system daemon (logind
  `PrepareForSleep`, `IOPMrootDomain`, `PBT_APMRESUMEAUTOMATIC`).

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
  nodes, expiry). Multi-use codes and revocation are settled
  ([decision log](decisions/enrollment.md#12-14-invite-codes)).
