# Threat model

What acequia protects, from whom, where the trust boundaries are, what is
in place, and what is not. Decisions are cited by the date and title of
their entry in the [decision log](decisions/README.md); architecture in
[design.md](design.md). Report vulnerabilities as [SECURITY.md](../SECURITY.md)
says.

## Assets

| Asset | Where | Loss means |
|---|---|---|
| Organization key (`org.key`, Ed25519) | coordinator state directory, every replica | forging device records: any key accepted as any device |
| Coordinator transport key (`coordinator.key`, X25519) | same | impersonating the control plane and the relay to every node |
| Integrations key (`integrations.key`) | same | reading webhook signing secrets from a database dump |
| Database | SQLite file or Postgres | directory, policy and history, invite and token verifiers (not the secrets), sealed webhook secrets, audit; never underlay endpoints |
| Device keys (`device.key` per saved network) | client service state directory (root, `0600`) | impersonating that device until it is revoked |
| Invite codes and links, API tokens, webhook secrets, login codes | shown once, bearer secrets | registering a device, calling the admin API, forging webhook events |
| Directory (SCIM) token | shown once, held by the identity provider | creating accounts, suspending anybody the directory manages, choosing who is in mapped groups |
| OIDC/OAuth client secrets | coordinator configuration | signing in through the coordinator's client at the provider |
| Tunneled traffic and DNS queries | between devices, through relays and exit nodes | confidentiality and integrity of what the mesh carries |
| Underlay endpoints (devices' real addresses) | coordinator memory only | locating people's devices |
| Who may reach what | policy, netmaps | lateral movement inside the organization |
| Update signing key (`UPDATE_SIGNING_KEY`, Ed25519) | the release workflow's secrets and an offline copy; not created yet | running code as root on every device with automatic installs, or where an administrator installs an update |
| Names the DNS filter blocked | `dns-history` per network, `0600` in the client service's or the app's private state (at most 500 names, 7 days) | what a person tried to browse |
| Analytics store ([analytics.md](analytics.md)) | `analytics.db` or `analytics_*` tables | members' activity patterns over time (per device when tier B is on; blocked domain names when tier C is on) |

## Trust boundaries and actors

```
 phones ─┐                                   ┌─ replica B ─┐
 desktops├─ zudp (UDP 7447) ── replica A ────┤  zudp link  ├── shared Postgres
 servers ┘        │                          └─────────────┘
    │  data plane (zudp, IK) ── peer devices, relay (UDP 7448), exit nodes
    │
 local users ── IPC socket ── acequia-service (root) ── OS: TUN, routes, DNS, firewall
 browsers ── TLS proxy ── web endpoint (/invite, /auth/callback, /api/v1, /scim/v2) ── providers
```

| Actor | Trusted for | Not trusted for |
|---|---|---|
| Coordinator (any replica) | identities, policy, netmaps, introductions, relaying between related devices | reading traffic (it never holds data-plane session keys), learning traffic contents through the relay |
| Other replicas | the same (they hold the same keys) | nothing less: a compromised replica is a compromised control plane |
| Database administrator | availability | secrets: keys are not in the database; verifiers only for invites and tokens; webhook secrets sealed |
| Peer devices | the traffic the policy lets them send | anything else: every packet is checked against the authenticated sender |
| Relay | forwarding encrypted datagrams | contents, and connecting devices the policy keeps apart |
| Exit node | forwarding its users' internet traffic (it sees it in clear, like any VPN server) | reaching its own LAN or host on their behalf unless configured |
| OS administrator (root) | everything on that machine, including stopping the service | n/a: this is the OS's trust boundary |
| Local non-admin users | reading status, peers, DNS and logs | changing the device, unless they are its operator |
| Organization admins | what their role permits | approving their own changes; acting beyond their role's reach |
| Identity providers | asserting `(issuer, subject)` | emails (never used to link accounts) |
| Connected directory (SCIM) | who has an account, who is suspended, who is in the groups mapped to it | roles; accounts that existed before, until an operator links them; suspending the last active owner |
| Release host (GitHub, or a mirror) | availability of updates | what they contain: the manifest is verified with a key in the build, packages with the hashes in it |
| Phones' OS | the VPN entry point, key storage of the app's process | n/a |

## Attacker models

1. **Network attacker** on the path between a device and the coordinator,
   relay or a peer (coffee-shop Wi-Fi, an ISP).
2. **Internet attacker** reaching the coordinator's public ports and web
   host with no credentials.
3. **Malicious or compromised member device** holding a valid key and some
   access.
4. **Malicious local user** on a shared desktop or server.
5. **Malicious or careless admin** within an organization.
6. **Holder of a leaked secret**: invite link, API token, webhook secret,
   device key, backup.
7. **Hostile coordinator** named by a phishing invite link.
8. **Compromised coordinator host or database**.
9. **Whoever controls the release page** or the path to it, without the
   update signing key.

## Mitigations in place

### Transport and identity

- Control and data plane are zudp with Noise: XX on the control socket,
  where the handshake proves the device key, and IK-only with a key
  allowlist on the data plane. Nodes pin the coordinator key from the
  invite; a different key fails the handshake. (2026-12-14 "Control
  transport", "Coordinator transport key in its own file"; 2026-12-15
  "The zudp data plane in the client service".)
- Device records are signed by the organization key and verified by
  every node before use. (2026-12-14 "Identity encodings";
  2026-12-15 "Ids of the home organization travel without their
  `OrgId`".)
- Overlay addresses are derived from ids, never assigned; IPv6 sources
  must be the sender's derived address and IPv4 sources are rewritten
  from the authenticated session, never read from the packet.
  (2026-12-13 "Overlay addresses are derived"; 2026-12-15 "IPv4 aliases
  travel as IPv4".)
- Invite links pin the organization and coordinator keys; a coordinator
  presenting other keys is refused before the code is sent. The name in a
  link is a claim the app shows as one. (2026-12-15 "Invite links
  implement design/invites.md".)
- Device keys are replaced every 30 days without anyone noticing. The new
  key is accepted only after the device announced it over a session its
  current key authenticated and then connected with it, so neither key
  alone moves a device; the old one is refused from then on, and peers and
  the relay stop taking it after a bounded overlap. A copy of a device key
  is therefore good until the next change, and a thief who uses it to
  replace the key locks the real device out (key mismatch), which shows.
  (2026-12-22 "Devices replace their keys by themselves".)
- An organization may require people to sign in again every so often. A
  device past its date is out of every netmap and gets none, but stays
  registered; only the identity its owner is already bound to brings it
  back, or an admin. (2026-12-22 "Organizations may ask people to prove
  their devices again".)
- Key files are `0600` in `0700` directories, created exclusively, and
  refused when readable by others; secrets are zeroized. (2026-12-14
  "Organization key in its own file"; 2026-12-15 "Coordinator hardening".)

### Policy enforcement

- The coordinator sends each node only the peers its policy allows; the
  receiver filters every inbound packet by the sender's identity and its
  rules (indexed filter, connection tracking keyed by peer identity).
  (2026-12-14 "Policy compilation is indexed by scope"; 2026-12-15
  "Inbound filter indexed per peer".)
- Peers on demand: `Connect` and `Lookup` answer only allowed pairs;
  denied, unknown and offline look alike; pairs are revalidated on every
  revision and torn down at once. (2026-12-15 "Peers on demand
  implemented in the control plane".)
- The relay carries frames only between devices with control sessions, on
  that replica or on another one linked to it, that are related by policy.
  (2026-12-15 "The coordinator relays data-plane sessions on a socket of
  its own".)
- Between replicas, frames travel only on the authenticated replica link,
  for a device the sending replica announced and holds the session of, and
  are never passed to a third replica. Each replica checks the half of the
  pair its own sessions know; a device nobody vouches for is refused on its
  own replica, exactly as if the other were offline. (2026-12-22 "Devices
  on different replicas relay to each other".)
- Revocation removes a device from every netmap, ends its sessions and
  revokes its data-plane key at peers.

### Exit nodes

- Forwarding only for the coordinator's `exit_users`, per packet from the
  authenticated key; public destinations only; kernel guards keep users
  off the host's other addresses and networks; flow caps per user.
  Windows refuses to serve. (2026-12-15 "Security review of exit
  forwarding", "Node hardening".)
- Clients keep their own sockets out of the full tunnel per socket, never
  by destination, so a peer cannot pull traffic out of the tunnel by
  reporting an endpoint. (2026-12-15 "Exit-node clients keep their own
  sockets out of the tunnel by socket"; rejected path "Host routes for
  peer-reported endpoints".)

### Local machine

- The service's IPC is open to every local user and authorized per
  request from OS credentials: reads for everyone, changes for
  administrators and the operator; bounded sizes and connections.
  (2026-12-14 "Daemon IPC is open to every local user"; 2026-12-15
  "Service IPC"; 2026-12-16 "Any local user joins a device nobody holds".)
- Quitting the app stops the service on Linux, under the same rule as
  disconnecting: administrators and the operator, and only administrators
  while the organization keeps the connection on. A polkit rule lets whoever
  is in the active local session start that unit without a password, and only
  start it. (2026-12-26 "Quitting the app stops the client service".)
- Invite codes on the command line can be read from standard input
  instead of argv.
- The coordinator runs with a dynamic user and only `CAP_NET_ADMIN` and
  `CAP_NET_BIND_SERVICE` under systemd sandboxing. (Rejected path
  "The coordinator service runs with the least identity each OS allows".)

- On Linux the app serves its actions to other programs on the session bus
  (`src/actions`, docs/user/actions.md), and only to whoever owns the name of
  the App Actions broker, which asks the person. This is no boundary against
  a program that already runs as the person outside a sandbox: it can use the
  service's IPC as they do, or take the broker's name first. It keeps out
  sandboxed programs, and puts a dialog between an AI agent and what it was
  talked into. References to changes, requests and invitations carry the
  process that listed them, and deciding on one takes the text the person is
  shown, so a decision cannot be about something else.

### Coordinator surfaces

- Unauthenticated sessions have budgets per replica and per source;
  invites are checked before taking locks; failed redemptions, joins and
  logins are limited per source. (2026-12-15 "Coordinator hardening";
  2026-12-16 "Open enrollment and its limits".)
- Admin API: every call checks a permission; ids of other organizations
  are unknown; approvals are decided inside the write under the
  organization lock; people admins cannot reach role holders. (2026-12-15
  "Security review of the admin surface"; "Directory reach decided in the
  write".)
- Provider sign-in: the coordinator is the confidential client; PKCE
  towards the provider and towards the app; the login is handed back only
  to a loopback or `acequia://` redirect on the device that started it and
  bound to its key; identities are keyed by `(issuer, subject)`, never
  email. (2026-12-16 "Provider sign-in", "Security review of open
  enrollment and provider sign-in".)
- HTTP API: hashed tokens with scopes under a role, IP allowlists read
  from one configured forwarding header of trusted proxies only,
  per-token and per-address budgets, idempotency keys, activity log
  without bodies. (2026-12-16 "API tokens and the HTTP admin API";
  rejected path "The API reads one configured forwarding header".)
- Directory (SCIM): off by default; a hashed token of its own that opens
  nothing else, replaced with an hour of grace; bodies, rates and totals
  bounded. An account that matches by address or name waits for an operator;
  roles never come from it; the last owner who is not suspended stays; groups
  change nothing until mapped. Administrators cannot undo it, the operator on
  the host can. (2026-12-22 "SCIM 2.0 server"; "What the directory decides".)
- A suspended person's devices leave every netmap, their API tokens, sign-in
  and administration are refused, on every replica. (2026-12-22 "Suspending
  people".)
- Outbound requests the coordinator makes for others (blocklists,
  webhooks) go only to public addresses unless the operator opts out, and
  follow no redirects to private ones. (2026-12-15 "One download guard
  for nodes and coordinators"; 2026-12-16 "Webhooks".)

### Privacy

- Underlay endpoints live only in replica memory, are never persisted and
  never logged; logs name sessions and device ids, not addresses, query
  names only at debug level. (2026-12-14 "Endpoints and session messages
  go through a per-replica router"; [PRIVACY.md](../PRIVACY.md).)
- The names the DNS filter blocks are kept on the device only, bounded,
  readable by the operator and administrators, and can be cleared or
  turned off. (2026-12-22 "The DNS tab shows what the blocklists
  blocked".)
- The notification of a blocked name is made on the device; the name reaches
  the coordinator only if the person confirms asking for it. Each device is
  told the names and reasons of the lists it applies, not of the others.
  (2026-12-23 "Block lists are things of the organization".)
- DNS rules are a filter of names, not a firewall: an application with its own
  resolver, a personal VPN or an address typed by hand gets through. Each
  device is sent only the rules that name it. Their hours follow the
  coordinator's clock, so changing the device's clock moves no window. A
  device whose software knows no rules blocks at every hour what a rule
  blocks at some. (2026-12-23 "DNS blocks are rules".)
- The DNS filter lock keeps a person from turning the filter off, not the
  machine's administrator, and on a phone not whoever stops the VPN in the
  system's settings. Disconnecting is its own permission (the connection
  lock). Older devices ignore it. (2026-12-25 "Owners may keep the DNS filter
  on".)
- Diagnostics reports leave only when the person shares one; keys, codes,
  addresses and, by default, names are removed. (2026-12-21 "A diagnostics
  report a person can send".)
- Metrics carry only closed label sets ([ops/metrics.md](ops/metrics.md)).
- Webhooks default to identifiers only.
- Organization analytics (every domain of docs/analytics.md built,
  2026-12-22; the relay's per-device bytes come from zudp's per-key
  counters, taken every few seconds and attributed to the device holding
  the key, never to an address):
  nodes send
  hourly aggregates only, per domain the organization turns on and
  members are told about (the app names only the DNS level today); no per-query, per-flow or per-packet record,
  no non-blocked DNS name, no device-to-device pair and no underlay address
  can be expressed in the report types; breakdown cells under `k` distinct
  owners are suppressed; every read and export is audited; per-device
  (tier B) and content (tier C) data are off by default and kept at most
  90 days. Denial attribution holds a (sender, receiver) pair in one
  replica's memory for the duration of one report and writes only the rule
  and reason.

### Supply chain and verification

- `cargo deny` (licences, advisories, sources), fuzz targets for every
  parser of untrusted input run nightly, property tests compare the
  policy compiler with Cedar's evaluator, end-to-end tests in network
  namespaces, package install tests. (2026-12-21 "CI runs what the
  release claims".)
- The release workflow writes an SBOM per product and attests the build
  provenance of every file, in jobs that hold only the permission they
  need ([ops/verify-release.md](ops/verify-release.md)). It has never run
  on GitHub.

### Updates

The client service runs as root and can install packages, so what it
accepts is narrow. (2026-12-22 "Update notices and automatic installs".)

- The manifest's Ed25519 signature is verified over its exact bytes, with
  keys compiled into the build, before anything in it is parsed. Keys
  cannot be configured. A build without one never installs.
- Only a version newer than the running one, and not older than the newest
  ever seen in a verified manifest, is offered.
- The package's size and SHA-256 are compared with the signed manifest on
  the file that is installed, in a directory only root can write. No
  command, argument or file name comes from the manifest.
- Downloads go to public addresses over https, without a proxy, with size
  and time limits.
- Installs are off by default. Turning them on takes the service's
  configuration, and asking for one takes an OS administrator, not the
  operator. An organization cannot ask for one.
- Phones and package-manager installations are told and never modified.

## Residual risks

| Risk | Why it stays | Tracked |
|---|---|---|
| A compromised coordinator (or any replica, or `org.key`) controls the organization: it can add devices and rewrite policy | the control plane is trusted by design; there is no transparency log or out-of-band device approval | design.md open questions |
| A stolen, unlocked laptop works until revoked or until its next proof is due | key changes follow the device, so whoever holds it keeps it; signing in again is off by default and as strong as the provider's own session (the browser may still be signed in) | off by default |
| Devices of people without a provider never expire unless owners say so, and at least one device of an owner never does | nobody could sign in for the first; the second keeps an organization from locking itself out | by design |
| A leaked organization key cannot be replaced: every device joins a new organization | the organization's id derives from the key; the coordinator and integrations keys do rotate | C-10 ([ops/key-rotation.md](ops/key-rotation.md)) |
| No external security audit | internal reviews only; none is planned for now | C-9 |
| Whoever controls the identity provider, or its token, can suspend everybody it manages but one owner, and join mapped groups with a new account | that is what connecting a directory delegates; map no group whose access should not be theirs to give, watch `scim events`, `scim disconnect` stops it | [ops/scim.md](ops/scim.md) |
| With Entra ID, a person who signed in before being provisioned, or signs in by themselves, may have a second account the directory does not suspend | its sign-in ids differ per application and addresses are never trusted to link | [ops/scim.md](ops/scim.md#signing-in-as-the-account-the-directory-made) |
| Posture is self-reported | no attestation | S-14 |
| Phishing links pin the attacker's keys, which then verify | a link is what the person chose to trust; the app shows domain, host and fingerprints | design/invites.md |
| Exit nodes see their users' internet traffic in clear | inherent to an exit node | — |
| While an exit node is in use, the private addresses of the network a computer is connected to are reached directly, unless its user switches that off. Public ranges the network claims go through the tunnel. The network can still see and answer for private addresses the user opens | printers and file servers are expected to work; `acequia exit local-network false` closes it | [2026-12-23](decisions/exit-nodes.md#12-23-the-local-network-takes-no-public-traffic) |
| Without an exit node, a hostile network can still route part of `100.64.0.0/10` to itself, so a device alias may not reach its device | traffic to it is not readable as mesh traffic: the peer never answers for it | [2026-12-23](decisions/exit-nodes.md#12-23-the-local-network-takes-no-public-traffic) |
| Root on a device can stop the service or read its keys | the OS trust boundary; phones need MDM to enforce always-on | 2026-12-21 "Conexión bloqueada" |
| The update signing key signs whatever its holder wants, and it sits in the release workflow's secrets | one key, no threshold and no transparency log; who controls the repository can use it, and replace the public key the next clients are built with. Automatic installs are off by default and wait a day | S-7 ([ops/release-signing.md](ops/release-signing.md#release-manifest)) |
| Whoever withholds the manifest keeps a device on an old version unnoticed | the manifest has no expiry; a rule requiring a client version is the control | S-7 |
| A version that installs and does not start is not rolled back | the package tools keep no previous version; the delay lets a bad release be withdrawn | S-7 |
| The release host sees each device's address and acequia's version about once a day | that is what downloading the manifest takes; administrators can point it at a mirror or turn it off, phones cannot yet | [PRIVACY.md](../PRIVACY.md) |
| The web endpoint relies on the operator's TLS proxy and HSTS | no built-in TLS | C-7 ([ops/tls-proxy.md](ops/tls-proxy.md)) |
| Replicas count the limits per source, per API token and of the directory together, but tell each other every 250 ms: a burst spread over N replicas can pass N times the limit once, and more while the replicas cannot reach each other | limits live in memory, so no request waits for the database | 2026-12-22 "Replicas count limits together" |
| Open enrollment can be flooded by a distributed attacker | limits are per source; approval mode is the control | 2026-12-16 "Security review of open enrollment" |
| Windows: owner-only key file DACLs have never run | istmo's `private_files` is only compile-checked for Windows | S-9, C-11 |
| macOS and Windows services never ran; their guards are compile-checked only | no run-time testing | S-8 |
| A direct sender's packet may be attributed to a session that replaced another at the same address within one batch | zudp session table timing; both keys are allowed peers | 2026-12-15 "Security review of the data plane" |
| macOS and Windows packages are unsigned: the OS cannot tell a genuine one from a tampered one | no certificates; checksums and provenance are the check | P-3 ([ops/verify-release.md](ops/verify-release.md)) |
| The install scripts check `SHA256SUMS` but not provenance: whoever controls the release controls both | needs the GitHub CLI on the machine | P-13 |
| Analytics: a malicious device can inflate its own counters | reports are self-reported; per-device caps, one report per hour, implausibility checks (more online seconds than an hour, more bytes than a link carries) and the owner threshold bound it | docs/analytics.md §4.7 |
| Analytics: a device names arbitrary senders as dropped to learn rules | dropped senders are attributed only within the reporter's organization, at most 16 per hour, and the attribution (rule or reason) is stored only as a count judged on the senders' owners; nothing is returned to the device | docs/analytics.md §5.5 |
| Analytics: alert webhooks leak what an alert watches | identifiers-only webhooks carry no alert name or group name; alerts are owners' only, audited | docs/api/README.md |
| Analytics: an exit node's volumes reveal its only user | `exit.serving` rows are shown only when the exit node served at least `k` users at once in the bucket; users are counted, never named | docs/analytics.md §3.5 |
| Analytics: coordinator-held rollups (audit, API, webhooks, policy versions) single out an administrator | they count actions, calls and versions by kind, route or event type, never by actor; people admins cannot read them | docs/api/README.md |
| Analytics: a device lies about what it is (inventory) or how often it crashes | self-reported like posture: bounded fields (codes, 16- and 32-character tokens), one report per hour, people threshold on every facet | docs/analytics.md §4.7 |
| Analytics: an admin can difference two overlapping groups that both pass `k` | suppression is per cell; reads are audited | docs/analytics.md §4.4, §10 |
| Analytics: tier B and C are employee monitoring | the organization decides; tier C waits a day after members are told; `user erase` deletes the rows of a person's devices; group totals and owner counts only expire | docs/analytics.md §4.5, [ops/operations.md](ops/operations.md#what-statistics-keep) |
| Analytics: members are not told about every area | the app's notice, join line and Network privacy name only the DNS level; connectivity, traffic, policy, exit and inventory collection is not listed | P-14 |
