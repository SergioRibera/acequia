# Organization analytics

Design and data catalog for the statistics an organization's administrators
and data team get out of acequia: what can be measured in every service, at
what grain, how sensitive each dataset is, how it is collected, stored and
exported, how members are told, and in which order it is built.

Status: **all three phases are implemented** ([decision log](decisions/analytics.md), 2026-12-22):
the organization setting and every collection domain (DNS, connectivity,
traffic, policy, exit nodes, inventory), the node collector and its
offline buffer, the coordinator's analytics store with exact
deduplication, the k threshold, presence, connect outcomes, control
health, rule tags, denial attribution, rule coverage, schedule windows,
explain verdicts, alerts with their webhook, exit-node availability,
serving and use, posture, enrollment, identity, directory, inventory,
stability, administration, integration, lock and relay datasets (per
replica and, from zudp's per-key relay counters, per device),
`/api/v1/analytics`, daily CSV and Parquet exports, per-list counters on
`/metrics`, member disclosure and the app's Analítica area (Q01 to Q15).
Differences from this design are listed in those entries; the catalog's
"Today" column describes the state before analytics was built. Not built:
DNS-7 (`exit_forwarded` stays 0), DNS-8 (the unblock-request feature does
not exist), PST-4 (derivable from policy versions), CON-4's handshake and
control-session histograms, erasing one person's or device's rows, and
telling members about any area but DNS (the notice, the join line, Network
privacy and "see what is sent" show only the DNS level and counters).
This document supersedes §4 of [observability.md](observability.md)
("Business and usage metrics for organizations"), which proposed 15-minute
delta reports, a fixed per-organization opt-in and HyperLogLog sketches on
every bucket. What changes and why is in §11. Wire and storage additions
follow [compatibility.md](compatibility.md): everything new is an appended
variant carrying a new struct, a new state file with its own magic, or a new
table; nothing frozen at the 1.0 baseline changes.

Already decided for DNS, and taken as given here:

- an organization setting with the levels **Off / Counts / Counts and
  domains**; Counts is the default when DNS analytics is turned on;
- members are told: on the join screen, in the DNS tab, and with a notice
  whenever the level rises;
- retention defaults to **90 days**;
- readable by **owners, network admins and auditors**;
- nodes report **hourly aggregates** over the control session and buffer them
  while offline;
- an admin dashboard in the app; `/api/v1` access behind a read scope; CSV
  export; aggregate per-list counters on the coordinator's `/metrics`.

## Contents

1. [Principles](#1-principles)
2. [Tiers and collection domains](#2-tiers-and-collection-domains)
3. [Data catalog](#3-data-catalog)
4. [Collection and privacy model](#4-collection-and-privacy-model)
5. [Transport: node reports](#5-transport-node-reports)
6. [Storage](#6-storage)
7. [Access for data teams](#7-access-for-data-teams)
8. [App: the Analítica area](#8-app-the-analítica-area)
9. [Phased implementation plan](#9-phased-implementation-plan)
10. [Open questions](#10-open-questions)
11. [Changes from observability.md §4](#11-changes-from-observabilitymd-4)

## 1. Principles

1. **Aggregates, never records.** Nodes send hourly counters and bounded
   histograms. No per-query, per-flow, per-packet or per-connection record
   ever leaves a device, is stored or is exported. The finest time grain is
   one hour.
2. **The coordinator's facts first.** Much of what a data team wants
   (enrollment funnels, approvals, policy history, posture, exit-node
   availability, API usage) is already in the coordinator's database or
   passes through it. Those datasets cost no new collection; they need
   history tables and a query surface.
3. **New collection is opt-in, per domain, disclosed, and bounded by tier.**
   Anything a node must measure and send is off until an owner turns its
   domain on, and every member device shows what is collected before it
   collects it.
4. **No "who talks to whom" in the database.** The peers-on-demand design
   kept pairs out of storage ([Peers on demand implemented in the
   control plane](decisions/control-protocol.md#12-15-peers-on-demand-implemented-in-the)); analytics keeps that line. Device to
   device pairs are tier D. The finest pairing offered is group to group,
   at tier C, with the k threshold.
5. **Small cells are suppressed.** Every breakdown cell whose distinct
   owners fall under the organization's `k` (default 5) folds into "Otros".
6. **Reading analytics is audited**, every read and every export, in the
   app and over the API.
7. **No underlay addresses, ever.** Endpoints stay in replica memory as
   today ([Endpoints and session messages go through a per-replica
   router](decisions/coordinator.md#12-14-endpoints-and-session-messages-go-through)); analytics never carries them, not even counted per
   address.

## 2. Tiers and collection domains

### 2.1 Sensitivity tiers

| Tier | Meaning | Examples | Who reads | Default |
|---|---|---|---|---|
| **A** | Organization- or group-level aggregates; no row names a device or person | blocked queries per list per hour; % compliant per check; active devices per day | roles allowed for the domain | on wherever the domain is on; coordinator-held tier A is always on |
| **B** | Aggregates per device or per person | blocked queries per device per day; online hours per device; client version per device | same roles, only while the per-device switch is on | **off** (`per_device = false`) |
| **C** | Content-revealing: names what was looked up or reached | top blocked domains; bytes between two groups; served destination ports outside the organization's rules | network admins and auditors (owners too), with the content scope | **off**; DNS "Counts and domains" is the only tier C level in phase 1 |
| **D** | Never collected, never stored, never exported | see §2.3 | nobody | n/a |

Tier B datasets are pseudonymous (device and user ids); they become
identifying the moment someone joins them with the directory, which every
reader can. They are treated as personal data (§4.5).

### 2.2 Collection domains (organization settings)

One setting per domain; each domain governs only the node-reported datasets
of the catalog plus the coordinator-side history that would amount to
monitoring a person (presence). Coordinator-held tier A datasets
(enrollment, administration, integrations, posture compliance, exit-node
availability, policy coverage) need no setting.

| Domain | Levels | Default once analytics exists | Datasets |
|---|---|---|---|
| `dns` | Off · Counts · Counts and domains | Off; **Counts** when turned on | DNS-1 to DNS-8 |
| `connectivity` | Off · On | Off | CON-1 to CON-7, LCK-2, NET-1 |
| `traffic` | Off · Counts · Counts and group pairs | Off; Counts when turned on | TRF-1 to TRF-5 |
| `policy` | Off · On | Off | POL-1, POL-2 (node-attributed hits and denials) |
| `exit` | Off · On | Off | EXI-2, EXI-3 |
| `inventory` | Off · On | Off (recommended on) | ENR-5, STB-1 |
| `per_device` | Off · On (applies to every domain on) | Off | every tier B dataset |

Other organization settings: `retention_days` (7 to 400, default 90; tier B
and C capped at 90), `k` (1 to 50, default 5), `purpose` (required text,
at most 280 characters, shown to members, before any node-reported domain
can be turned on), `domains_delay_hours` (24, see §4.3).

### 2.3 Tier D: never collected

- Underlay addresses and ports (public or local), NAT types per device,
  relay endpoints, Wi-Fi names, geolocation, ISP.
- Packet contents, payload sizes per packet, per-packet timestamps.
- Per-flow or per-connection records, five-tuples, destination addresses of
  exit traffic (internet destinations), destination hostnames of any
  traffic.
- DNS query names that were **not** blocked; full URLs; query types per
  name; the answers.
- Device-to-device pairs (who talks to whom), even counted.
- Anything about the other organizations a device has joined: their names,
  domains, ids or how many there are (NET-1 counts only switches into and
  out of this organization).
- Application or process names on the device, screen-lock events, keyboard
  or UI interaction telemetry of the app.
- Any time grain finer than one hour.

## 3. Data catalog

Columns: **Grain** is *event* (one row per occurrence), *hour* / *day*
(aggregate per bucket) or *snapshot* (state at the end of each day).
**Source**: *coord* (the coordinator holds or sees it) or *node* (measured
on the device, reported). **Card.** is rows per day at 10 000 devices,
50 groups, 10 pinned lists, 200 rules (order of magnitude, tier A rows only
unless the dataset is tier B). **Today**: *exists* (stored and queryable
now), *held* (the coordinator has it in a table but keeps no history or
query), *live* (only in memory or Prometheus), *new* (nothing yet).

### 3.1 DNS

| Id | Dataset | Fields | Grain | Source | Card. | Tier | Default | Retention | Today |
|---|---|---|---|---|---|---|---|---|---|
| DNS-1 | `dns.queries` | queries, answered from mesh, forwarded, cache hits, blocked, DoH endpoints blocked, Firefox canary, upstream failures (SERVFAIL), rate limited, lazy mesh lookups | hour × group | node | 1.2 k | A (B per device/day) | Counts | 90 d | live: `acequia_dns::Stats` counters on each node, never sent |
| DNS-2 | `dns.blocks_by_list` | blocked queries, devices that blocked; per list (source URL origin, format, profile it came from, group it was pinned for) | hour × group × list | node, mapped by coord | 13 k | A | Counts | 90 d | new: the filter merges lists and cannot attribute a block to one (§5.4) |
| DNS-3 | `dns.allow_overrides` | queries a list would have blocked that an allowed domain let through, per allowed-domain entry | hour × group × entry | node | ≤ 5 k | A | Counts | 90 d | new |
| DNS-4 | `dns.blocked_domains` | domain (as blocked), list, blocked queries, distinct devices, distinct owners | day × group × domain | node | ≈ 20 k | **C** | Counts and domains | 90 d | new |
| DNS-5 | `dns.filter_timeline` | per group: DNS profile assigned (from, until, who, policy version), allowed-domain set changes, each list's pinned hash with `pinned_at` and rule count | event | coord | tens | A | always | retention of policy history | held: profile changes are policy versions; pins only current (`group_blocklists.pinned_at`), no pin history |
| DNS-6 | `dns.list_health` | per list: coordinator refresh outcome, rules, bytes; per group: nodes that failed to load it by reason (too large for budget, download failed, hash mismatch) | day × list | coord + node | 10 | A | Counts | 90 d | live: refresh results in metrics; node load failures only in node status |
| DNS-7 | `dns.exit_forwarder` | queries an exit node's forwarder answered for its users, failures | hour × exit node | node (exit) | 24 × exits | A | Counts | 90 d | new |
| DNS-8 | `dns.unblock_requests` | requests, approved, refused, per list and group | event | coord | low | A (domain in the request is C) | with the feature | 90 d | n/a: the unblock-request feature does not exist yet (app hides it) |

"When filters applied": DNS-5 gives the exact intervals during which each
profile, allowed-domain set and list version was in force for each group,
and POL-6 gives the schedule windows of access rules. Together they answer
"which filters applied to group X between dates A and B" without any node
data.

### 3.2 Connectivity

| Id | Dataset | Fields | Grain | Source | Card. | Tier | Default | Retention | Today |
|---|---|---|---|---|---|---|---|---|---|
| CON-1 | `activity.daily` | active devices, active people (authenticated at least once that day), new devices, devices never seen in 30 days | day × group | coord | 50 | A | always | 400 d | new (`devices` has no last-seen; observability.md proposed `last_seen_day`) |
| CON-2 | `presence` | seconds online (control session identified), sessions started, sessions ended by reason (closed, silent, revoked, superseded), replica changes (failover) | hour × device (B), hour × group (A: devices online peak and mean, online-device-hours) | coord | B: 240 k; A: 1.2 k | A / B | connectivity | 90 d | live: session tasks and `acequia_coordinator_sessions` gauge |
| CON-3 | `paths` | bytes and packets each way by path (direct, relayed) × scope (mesh, exit use, exit serve); dials by outcome (direct, via relay, punched, failed); peer-minutes by path | hour × group | node | 1.2 k | A (B per device/day) | connectivity | 90 d | live: `TunnelMetrics` (`dials`, `paths`, bytes) on IPC, not sent |
| CON-4 | `latency` | data-plane smoothed RTT histogram (16 log buckets, 0.1 ms to over 1 s, one sample per peer per minute with traffic), handshake time histogram, control-session RTT histogram | hour × group | node | 1.2 k | A | connectivity | 90 d | live: `PeerPaths` srtt per peer |
| CON-5 | `failover` | node moved to another replica (count), coordinator list size, time without an identified session per reconnect (histogram) | hour × group | node + coord | 1.2 k | A | connectivity | 90 d | new |
| CON-6 | `control.health` | peak sessions, netmap updates and bytes, sync p50/p95, revision lag, DB transaction p95, admin calls | day × replica | coord | replicas | A | always | 400 d | live: Prometheus families of `docs/ops/metrics.md`; no persisted history |
| CON-7 | `connect.outcomes` | `Connect` answers (delivered, offline, denied, limited), `Lookup` answers (found, not found, limited), on-demand pairs alive | hour × group of the asking device | coord | 1.2 k | A | connectivity | 90 d | live: message kinds only |

### 3.3 Traffic

| Id | Dataset | Fields | Grain | Source | Card. | Tier | Default | Retention | Today |
|---|---|---|---|---|---|---|---|---|---|
| TRF-1 | `traffic.volume` | bytes and packets in and out by scope (mesh, exit use, exit serve) × protocol class (TCP, UDP, ICMP, other) | hour × group | node | 1.2 k | A (B per device/day) | traffic | 90 d | live: engine counters, no protocol split |
| TRF-2 | `traffic.served_ports` | flows accepted and bytes on the serving side by (protocol, port) when the port is named by one of the organization's rules or below 1024, else `other`; at most 32 per device-hour | day × group × (protocol, port) | node | ≈ 2 k | A | traffic | 90 d | new |
| TRF-3 | `filter.verdicts` | inbound packets admitted (by rule, by conntrack reply, by exit reply), dropped by reason (no rule, rejected source, malformed, unroutable, gate full, kill switch) | hour × group | node | 1.2 k | A (B per device/day) | traffic | 90 d | live: `Drops` in `TunnelMetrics` |
| TRF-4 | `traffic.group_pairs` | bytes and flows from devices of group G to peers of group H | day × (G, H) | node, crossed by coord | ≤ 2.5 k | **C** | Counts and group pairs | 90 d | new |
| TRF-5 | `traffic.gate` | packets held for an introduction or lookup, released, dropped; held bytes peak | hour × group | node | 1.2 k | A | traffic | 90 d | live |

Device-to-device volume is tier D (§2.3). TRF-4 is the coarsest pairing
that still answers "how much does Ventas use the ERP servers' group".

### 3.4 Policy

| Id | Dataset | Fields | Grain | Source | Card. | Tier | Default | Retention | Today |
|---|---|---|---|---|---|---|---|---|---|
| POL-1 | `rules.hits` | flows admitted per rule (TCP SYNs, UDP and ICMP first packets admitted by an inbound rule tagged with that rule) | hour × rule × group of the serving device | node, tags from coord | ≈ 50 k at 200 rules (sparse) | A | policy | 90 d | new (needs rule tags, §5.5) |
| POL-2 | `rules.denials` | first packets dropped at the receiver attributed to: no rule, blocked by rule R, outside R's schedule, R's posture unmet | hour × reason × rule | node counts, coord attributes | sparse | A | policy | 90 d | new |
| POL-3 | `rules.coverage` | per rule: devices covered on each side, pairs granted, exit users granted; enabled, scheduled | day × rule | coord | 200 | A | always | 400 d | live: computed per call by the rule list (O(rules × devices)) |
| POL-4 | `policy.versions` | version, author, approver, request, change kind, subject, summary, impact (gains, losses, nodes updated), note length (never the note), undo/restore | event | coord | low | A (authors are admins) | always | policy history (kept forever) | exists (`policies`) |
| POL-5 | `explain.usage` | admin `Explain` and member `ExplainSelf` calls by verdict (allowed, blocked, no rule, not now) | day × verdict | coord | 10 | A | always | 400 d | live: call counts by call and result in metrics, no verdict |
| POL-6 | `schedule.windows` | per scheduled rule: opened at, closed at (instants of `Compiler::next_boundary`), devices covered | event | coord | per boundary | A | always | 400 d | held: `orgs.schedule_epoch` moves; transitions not recorded |
| POL-7 | `policy.impact_previews` | previews made, by change kind, nodes affected, compile time | day | coord | low | A | always | 90 d | live |

### 3.5 Exit nodes

| Id | Dataset | Fields | Grain | Source | Card. | Tier | Default | Retention | Today |
|---|---|---|---|---|---|---|---|---|---|
| EXI-1 | `exit.availability` | per exit node and region: up intervals (a session on any replica), down intervals, advertised, approved, rejected, withdrawn | event | coord | per transition | A (exit nodes are infrastructure) | always | 400 d | held: `exit_nodes`; up/down only as webhook events (30 d) |
| EXI-2 | `exit.serving` | distinct users, bytes each way, flows opened, refusals by reason (not an exit user, destination not public, flow cap), DNS forwarded | hour × exit node | node (exit node) | 24 × exits | A | exit | 90 d | live: `forwarded`, `exit_refused` counters |
| EXI-3 | `exit.use` | seconds using each exit node, bytes through it, seconds held by the kill switch, fallbacks to direct | hour × group (A), day × device (B) | node (users) | 1.2 k | A / B | exit | 90 d | new |

### 3.6 Posture

| Id | Dataset | Fields | Grain | Source | Card. | Tier | Default | Retention | Today |
|---|---|---|---|---|---|---|---|---|---|
| PST-1 | `posture.compliance` | per check: devices meeting it, failing it, not reporting it, stale (report older than `posture_stale_secs`); devices required to report | snapshot (day) × group × check | coord | 250 | A | always | 400 d | held: `device_posture` keeps only the last report and class |
| PST-2 | `posture.device` | per device: class (satisfied checks) at end of day, report age | snapshot (day) × device | coord | 10 k | B | per_device | 90 d | held (current only) |
| PST-3 | `posture.transitions` | device went failing / ok, per check | event | coord | low | B | per_device | 90 d | exists as webhook events (`posture.failing`/`ok`, 30 d) |
| PST-4 | `posture.requirements` | checks required by enabled rules over time | event | coord | low | A | always | policy history | derivable from policy versions |

### 3.7 Enrollment, identity and inventory

| Id | Dataset | Fields | Grain | Source | Card. | Tier | Default | Retention | Today |
|---|---|---|---|---|---|---|---|---|---|
| ENR-1 | `invites` | created (by whom or which token, external reference present), target kind (person, placeholder, guest), groups, approval required, uses, max uses, expires, revoked, first and last use | event per invite | coord | low | A | always | while kept | exists (`invites`, `invite_groups`) |
| ENR-2 | `registrations` | device registered via (invite, open link, provider, approval invite), pending, approved or rejected and by whom, decision latency | event per device | coord | low | A | always | while kept | exists (`devices.created_at`, `enrolled_devices`, `admin_audit` `device.approve`/`reject`) |
| ENR-3 | `sign_ins` | logins started, finished, failed by rejection, per provider; guests converted or merged, identities linked | day × provider | coord | ≤ 10 | A | always | 400 d | held: `logins` rows are deleted when redeemed; claims and links in `admin_audit` |
| ENR-4 | `directory.counts` | devices registered, pending, revoked; people, placeholders, provider-linked; role holders; per group | snapshot (day) × group | coord | 50 | A | always | 400 d | derivable (`created_at`/`revoked_at`) for devices; people need a snapshot |
| ENR-5 | `inventory` | OS family, OS major version, form factor (desktop, phone, server), architecture, client version, packaged product (client, node) | snapshot (day) × device (B); distribution per group (A) | node | 10 k / 200 | A / B | inventory | 90 d (B), 400 d (A) | new: the coordinator knows none of these (the client version only when a rule requires it) |
| STB-1 | `stability` | crashes and service restarts by component and client version (from `CrashDir` and process exits) | day × client version | node | ≤ 50 | A | inventory | 400 d | live: only in a device's diagnostics report |

### 3.8 Administration, API and webhooks

| Id | Dataset | Fields | Grain | Source | Card. | Tier | Default | Retention | Today |
|---|---|---|---|---|---|---|---|---|---|
| ADM-1 | `requests` | change requests: role, subject kind, created, decided, outcome (applied, rejected, withdrawn, stale, expired), time to decision | event | coord | low | A | always | while kept | exists (`change_requests`) |
| ADM-2 | `audit` | direct admin actions by action and actor | event | coord | low | A | always | while kept | exists (`admin_audit`) |
| ADM-3 | `admin.calls` | admin calls by call, role and result | day | coord | ≤ 300 | A | always | 400 d | live (metrics) |
| ADM-4 | `notices` | notices delivered and missed by kind | day × kind | coord | ≤ 30 | A | always | 400 d | live (metrics) |
| INT-1 | `api.usage` | calls per token by route template and status class, problem codes | day × token × route | coord | low | A | always | 90 d | exists (`api_token_activity`, 90 d); no rollup |
| INT-2 | `webhooks.deliveries` | per webhook: delivered, retried, failed, paused, latency, by event type | day × webhook × type | coord | low | A | always | 400 d (rollup) | exists (`webhook_deliveries`, 30 d) |
| INT-3 | `tokens` | created, claimed, revoked, expired, never-expiring | event | coord | low | A | always | while kept | exists (`api_tokens`) |

### 3.9 Connection lock, networks, relay

| Id | Dataset | Fields | Grain | Source | Card. | Tier | Default | Retention | Today |
|---|---|---|---|---|---|---|---|---|---|
| LCK-1 | `lock.coverage` | devices locked, exempt by role, exempt by name | snapshot (day) | coord | 1 | A | always | 400 d | derivable (settings and roles) |
| LCK-2 | `lock.compliance` | while locked: seconds with the tunnel up, seconds down, downs by an OS administrator, service restarts | hour × group (A), day × device (B) | node | 1.2 k | A / B | connectivity | 90 d | new |
| NET-1 | `networks.switching` | switches into and out of this organization, seconds this organization was the active network on a device that holds others | day × group (A), day × device (B) | node | 50 | A / B | connectivity | 90 d | new; never anything about the other networks |
| RLY-1 | `relay.usage` | per replica: relayed frames and bytes, relay sessions, punches attempted and succeeded, budget refusals | hour × replica | coord | 24 × replicas | A | always | 400 d | live (zudp counters sampled into metrics) |
| RLY-2 | `relay.device` | relayed bytes per device | day × device | coord | 10 k | B | per_device | 90 d | new; needs per-key counters from zudp's relay (gap, §10) |

### 3.10 What is new versus what exists

| | Datasets |
|---|---|
| **Exists, needs only a query surface and export** | POL-4, ENR-1, ENR-2, ADM-1, ADM-2, INT-1, INT-3 (and INT-2 within 30 days) |
| **Held by the coordinator, needs history tables** | DNS-5 (pin history), POL-3, POL-6, PST-1, PST-2, PST-3, EXI-1, ENR-3, ENR-4, LCK-1, CON-1 |
| **Live only (memory or Prometheus), needs persisting** | CON-2, CON-6, CON-7, POL-5, POL-7, ADM-3, ADM-4, RLY-1 |
| **Node-measured today, never sent** | DNS-1, DNS-6 (node side), CON-3, CON-4, TRF-1, TRF-3, TRF-5, EXI-2, STB-1 |
| **New measurement on the node** | DNS-2, DNS-3, DNS-4, DNS-7, CON-5, TRF-2, TRF-4, POL-1, POL-2, EXI-3, ENR-5, LCK-2, NET-1 |
| **Needs upstream work** | RLY-2 (zudp per-key relay counters), DNS-8 (the unblock-request feature) |

## 4. Collection and privacy model

### 4.1 Settings and who changes them

Analytics settings are owner-only, like the other organization settings, and
are a **versioned change** (`Change::AnalyticsSettings`, appended) rather
than a direct audited action: a rise in collection is exactly the kind of
change the two-person rule exists for. With two or more owners, raising any
level is a request another owner approves; lowering or turning off applies
at once (it only collects less). The policy history shows each level change
with author, approver and summary ("DNS: Recuentos → Recuentos y dominios").

The settings travel to nodes in a new pushed message (§5.1), never in the
netmap (frozen).

### 4.2 Member disclosure surfaces

| Where | Shows | When |
|---|---|---|
| Join screen J01 (and MJ01) | a row "Esta red recoge estadísticas: DNS (recuentos), conectividad" with "Qué se recoge" opening the full list and the organization's `purpose` text. Joining is not blocked, but the person sees it before tapping "Unirme"; the information comes from the coordinator only after joining (nothing is sent before the tap, design/invites.md), so J01 shows it for links whose coordinator answered a previous join, and Q20 (below) shows it right after registering, before the first report | before joining when known; always right after |
| DNS tab | a card "Tu organización recibe: cuántas consultas se bloquean, por lista (y qué dominios bloqueados, si el nivel lo incluye)", the retention and who can read it, and "Ver lo que se envía" (Q22) | while the DNS domain is on |
| Ajustes > Red > Privacidad (Q24) | every domain, its level, per-device on or off, retention, `k`, purpose, and the last hour's report as the device will send it | always (says "No se recoge nada" when everything is off) |
| Notice (OS notification and snackbar) | "Tu organización recogerá desde el 23 de dic. a las 10:00: dominios bloqueados por el filtro DNS" | whenever any level or `per_device` rises, at least `domains_delay_hours` before tier C collection starts |
| Tray (desktop) | a line under the network name while any domain is on | always |
| Ongoing notification (Android) | nothing (kept short) | n/a |

Members can always read what their own device sends: the node keeps the
open hour and the buffered hours in readable form, and Q22 renders them
(IPC `Request::AnalyticsPreview`, §5.6). That is also the right of access
for tier B.

### 4.3 Effective times

- A level that **rises** to tier A or B takes effect at the start of the
  next full hour after the node received the new policy; the node shows the
  notice when it receives it.
- A level that rises to **tier C** takes effect `domains_delay_hours`
  (default 24, minimum 1) after the change was applied, a time carried in
  the policy, so every member has the notice a day ahead.
- A level that **lowers** takes effect at once: the node drops everything
  above the new level from its open hour and its buffer; the coordinator
  refuses sections above the level that was in force for the hour they
  describe (it keeps the settings history), so a node that had not heard of
  the change yet cannot store more.
- Turning a domain off offers "borrar los datos recogidos" (purge the
  domain's tier B and C rows now; tier A aggregates stay until retention).

### 4.4 Minimum cell size (k)

- A breakdown cell (a group, a list in a group, a domain, a port, a group
  pair, an exit node's users) is returned only when **at least `k` distinct
  owners** (people, not devices) contributed in the queried range. Counting
  owners defeats an admin who builds a "group of five" from four of their
  own devices and one person.
- Suppressed cells fold into one "Otros (menos de k personas)" cell per
  dimension, whose value is returned only if it, too, reaches `k`.
- Tier C domains (DNS-4) also need at least `k_domain = max(3, k / 2)`
  (`k` itself when it is under 3) distinct owners at organization level before a domain name is returned at
  all. A single device can therefore never make a domain name appear, which
  also bounds what a malicious device can inject (§4.7).
- Tier B datasets are per device by definition and not subject to `k`; they
  exist only while `per_device` is on.
- The organization's total, split by nothing but time, is always returned:
  small organizations see counts but no breakdown by group, list or name.
- An owner may lower `k` to 1 or 2, meant for a network of one person or a
  household: every breakdown is then shown. It counts as collecting more: a
  second owner approves it where there is one, and members are told, in the
  notice and in the network's privacy screen.
- **Two groups a few people apart are not both shown.** Subtracting one
  from the other would give the figures of those few. When a group differs
  by one to `k - 1` people from another that is shown, or from the whole
  organization, the smaller is left out: its rows are dropped, not folded
  into "Otros", and `suppressed` counts it. People are compared as the
  directory has them now and, while a range has few contributors, as those
  who contributed. The decision depends on the groups and the range, never
  on the filter: asking for one group at a time answers the same. Alerts
  and exports follow it. Groups with the same people both stay.
- Not prevented: differences that come from combining more than two groups,
  from ranges before people changed groups, from two groups' cells for one
  list or port, or from two ranges a day apart. Reads are audited (§4.6).

### 4.5 Legal note (GDPR, LGPD and similar)

acequia is self-hosted: the **organization is the controller** of everything
here; the publisher of the app receives nothing (PRIVACY.md). The design
gives the controller what these laws ask for:

| Requirement | How |
|---|---|
| Purpose limitation | `purpose` is required before any node-reported domain can be turned on, and is shown to members next to every disclosure |
| Data minimisation | hourly aggregates only; tiers; tier D excluded by construction (the wire types have no field for it); per-device data off by default; `k` |
| Transparency | §4.2 surfaces; notices ahead of tier C; members read exactly what their device sends |
| Storage limitation | `retention_days` (default 90, tier B and C at most 90), hourly rows kept 14 days then rolled up, partitions dropped on schedule (§6.4) |
| Access control and accountability | per-domain role table (§7.2), every read and export audited with actor, dataset, range and breakdown, visible to owners |
| Rights of the data subject | access: Q22/Q24 on the device, and owners can export one person's tier B rows; erasure: `acequia-coordinator user erase` deletes the tier B rows of that person's devices, and rows of devices that no longer exist go within an hour (tier A aggregates and owner buckets stay until `retention_days`, [ops/operations.md](ops/operations.md#what-statistics-keep)); "Borrar datos analíticos de esta persona / este dispositivo" in the app is not built |
| Employee monitoring | tier B and C are monitoring of employees in most jurisdictions. The app's settings screen says so, recommends a data protection impact assessment and, where applicable, works-council agreement before turning them on. acequia does not decide the lawful basis |

This is a design note, not legal advice.

### 4.6 Audit of reads

Every analytics read is an `admin_audit` row (`analytics.read`, subject
`<dataset> <from>..<to> by=<dims> filter=<group>`, actor and, over the API,
the token), and every export an `analytics.export` row. Repeated identical
reads by the same actor within 10 minutes are collapsed into the first row
with a count, so dashboards that refresh do not flood the audit. Owners see
these rows in the audit screen; the Analítica settings screen shows "leído
N veces en los últimos 30 días, por …".

### 4.7 Integrity

Node reports are self-reported, like posture. A malicious device can inflate
its own counters. Bounds: per-device caps per hour on every counter (above
them the section is refused and counted as `refused: implausible`), one
report per device per hour (exact, §5.3), domain names only from devices
that had the domain level in force, and the `k` threshold on owners, so one
device cannot make a domain, port or group pair appear. Dashboards show the
number of devices that reported for every range (coverage) so gaps and
outliers are visible.

## 5. Transport: node reports

### 5.1 New wire types (appended, compatibility.md §2)

```rust
// acequia_core::control, ServerMessage, appended:
ServerMessage::AnalyticsPolicy(AnalyticsPolicy)
ServerMessage::AnalyticsAck(AnalyticsAck)
ServerMessage::RuleTags(RuleTags)            // phase 2, §5.5

// ClientMessage, appended:
ClientMessage::AnalyticsReport(AnalyticsReport)

pub struct AnalyticsPolicy {
    /// Policy version (the analytics settings' history index).
    pub version: u32,
    /// Domain code and level; codes, not an enum: a pushed message's
    /// enums are closed for 1.x, and an older node must be able to read a
    /// policy naming a domain it does not know (it ignores the entry).
    pub domains: Vec<DomainLevel>,           // DomainLevel { code: u16, level: u8, from: Timestamp }
    pub per_device: bool,
    pub retention_days: u16,
    pub purpose: String,                     // ≤ 280
    pub readers: u8,                         // role bitmask, for the disclosure text
}

pub struct AnalyticsReport {
    /// Oldest first, at most 24 per message.
    pub hours: Vec<HourReport>,
}

pub struct HourReport {
    pub hour: HourStamp,                     // hours since the Unix epoch, UTC
    pub policy_version: u32,                 // the policy the node collected under
    pub dropped_hours: u16,                  // hours lost to the buffer cap since the last report
    pub sections: Vec<Section>,
}

/// Grows at the end. A node sends only sections of domains its
/// coordinator's policy named, so the coordinator always knows them.
pub enum Section {
    Dns(DnsHour),
    DnsDomains(DnsDomainsHour),
    Connectivity(ConnectivityHour),
    Traffic(TrafficHour),
    ServedPorts(ServedPortsHour),
    GroupPairs(GroupPairsHour),
    Policy(PolicyHour),
    ExitServing(ExitServingHour),
    ExitUse(ExitUseHour),
    Inventory(InventoryFacts),
    Lock(LockHour),
    Networks(NetworksHour),
}

pub struct AnalyticsAck { pub through: HourStamp }
```

Phase 1 adds only `AnalyticsPolicy`, `AnalyticsAck`, `AnalyticsReport` and
the `Dns`/`DnsDomains` sections; the other sections are appended in their
phase (the enum grows at the end). `DnsHour` carries the DNS-1 counters,
`lists: Vec<ListCount { pin: BlocklistHash, blocked: u32 }>`,
`overrides: Vec<OverrideCount { domain: DnsName, hits: u32 }>` and
`exit_forwarded` (DNS-7); `DnsDomainsHour` carries at most 64
`DomainCount { name: DnsName, pin: BlocklistHash, hits: u32 }`.

**Compatibility.** A 1.x coordinator without analytics never sends
`AnalyticsPolicy`, so new nodes never report to it. An older node skips the
unknown `AnalyticsPolicy` (top-level, compatibility.md §3) and never reports;
its member is not shown a disclosure it cannot render, and the coordinator's
coverage figure shows the device as not reporting. Old coordinators
receiving a report (impossible by the above, but defensively) answer
`UnexpectedMessage` and keep the session. Golden fixtures for every new
type are appended; the node state file below gets a row in
compatibility.md §1.

### 5.2 Collection on the node

- One `Collector` per network in `acequia-tunnel`, fed by the DNS stub, the
  engine and the data plane through counters they already keep (plus the
  new ones of §3). It closes an hour at the UTC hour boundary (wall clock;
  a clock jump closes the open hour early and starts the new one, never
  reopens a closed one).
- Top blocked domains: a space-saving sketch of 128 entries per hour,
  reporting the top 64; collected only while the tier C level is in force
  for that hour.
- Per-list attribution (DNS-2): the filter keeps a 16-bit list mask beside
  each 64-bit rule hash (lists are at most 16 per node; more fold into
  "other"), 2 bytes per rule, so the iOS budget of 131 072 rules grows by
  256 KiB. A block counts once for each list that holds the rule.
- Costs, phone: counters are `u32` per hour, a sketch of 128 entries, one
  buffered hour is at most 2.5 KiB (DNS with domains) and typically 300
  bytes; no allocation per query.

### 5.3 Sending, buffering, deduplication

- The node sends hour H after it closes, with a delay drawn uniformly from
  0 to 10 minutes (spreads 100 000 devices' reports over the first ten
  minutes of each hour). On reconnect it sends its backlog, oldest first,
  at most 24 hours per message, and the next message only after the ack.
- **Buffer:** a per-network state file `analytics` (`acequia-analytics v1`:
  the policy in force, the open hour, closed hours not yet acked), written
  when an hour closes and at shutdown. Bounds: 168 hours (7 days) and
  512 KiB on desktop, 72 hours and 128 KiB on phones; past either, the
  oldest hour is dropped and counted in the next report's `dropped_hours`.
  Switching networks keeps each network's buffer apart; removing a network
  deletes it.
- **Exact dedup per (device, hour).** The coordinator keeps
  `analytics_cursor (org, device, last_hour)`. In the transaction that adds
  an hour's counters it runs `UPDATE analytics_cursor SET last_hour = $h
  WHERE org = $o AND device = $d AND last_hour < $h` (inserting the row on
  the first report); zero rows updated means the hour was already counted
  (a resend after a lost ack, or another replica got it first) and nothing
  is added; the ack is sent either way. Because hours arrive strictly in
  order per device, one row per device makes it exact, with one write per
  device-hour (28/s at 100 000 devices). observability.md §4 accepted one
  duplicate per replica crash; this does not.
- Hours older than 7 days, in the future (more than 1 hour ahead of the
  coordinator's clock) or earlier than the device's registration are
  refused (`refused: out of range`) and acked, so the node drops them.
- Rate: one report message per session per 30 seconds sustained, burst 10
  (a backlog of 168 hours is 7 messages), through its own token bucket like
  posture reports.

### 5.4 Ingestion on the coordinator

The session task decodes, checks the device is identified and admitted,
checks every section against the level in force for that hour (settings
history) and the plausibility caps, maps list pins to sources and profiles
through the pin history (DNS-5), and maps the device to its groups at
ingestion time (the directory snapshot; membership changes are not
re-applied to past hours). Tier A counters go to a per-replica in-memory
aggregate keyed by `(org, hour, group, dimension, key)`, flushed every
60 seconds with additive upserts (`ON CONFLICT DO UPDATE SET n = n +
excluded.n`, the shared SQLite/Postgres dialect, as observability.md §4.3
already proposed), so replicas sum without coordinating. A device in several groups counts in each: group totals
overlap, and the organization total is kept separately.

The cursor makes this exact only if nothing is acked before it is durable.
So the ack waits for the flush: a report's tier A counters, its tier B
additions and its cursor update are written in the same flush transaction
(the cursor `UPDATE` decides, inside it, whether the report's counters are
added at all), and acks for every report in a flush are sent after it
commits. A report waits at most 60 s for its ack; the node's next message
waits for it. A replica that dies before its flush commits loses the
reports it held unacked, and their nodes send them again.

### 5.5 Rule attribution (phase 2)

Inbound rules carry no rule id and the netmap is frozen, so attribution
comes in a new pushed message, `RuleTags { revision, tags: Vec<RuleTag {
rule: RuleId, from: Subject, protocol, ports } > }`, the inbound rules of the
node's netmap and on-demand pairs with the rule each came from, sent after
each netmap update that changes them (older nodes skip it). The node's
indexed filter keeps the first matching tag per admission and counts
admitted first packets per rule (POL-1). Drops (POL-2) cannot be attributed
on the node (a denial is the absence of a rule); the node reports counts of
dropped first packets for at most 16 senders per hour by device id, and the
coordinator explains each pair with `Compiler::explain` in memory, adds the
counts to the reason and rule, and discards the pair before anything is
written. The pair exists only in the ingesting replica's memory for the
length of one report, as on-demand pairs already do in session tasks; the
threat model records it (§ Privacy there).

### 5.6 IPC and the app's view (appended to IPC protocol 1)

`Request::AnalyticsPreview` (`Access::Read`) answers
`Reply::AnalyticsPreview(AnalyticsPreview { policy, open_hour, buffered })`
for the active network: what is collected and exactly what will be sent.
`Event::AnalyticsChanged(AnalyticsPolicyView)`, a new top-level event sent
to `state` subscribers, carries a level change and its effective time so the
app raises the notice (older apps skip it; the service also posts the OS
notification itself through istmo-notifications so an older app is not the
only way to learn it). The phone tunnel answers the same over `AppMessage`.

## 6. Storage

### 6.1 A separate analytics store

Analytics has its own pool and its own migration directory
(`migrations/analytics/{sqlite,postgres}`, BLAKE3 golden fixtures like the
main schema): on SQLite a second file `analytics.db` beside
`coordinator.db` (`[analytics] database_url`), on Postgres the same database
by default, or another URL, always in a schema of its own
(`acequia_analytics`), so the store's role can be one that reaches nothing
of the directory ([postgres.md](ops/postgres.md#analytics-partitions)).
Tables an earlier build made in the default schema move there at startup.

Why: analytics writes must not contend with the organization lock that
directory writes take; retention deletes on SQLite must not bloat or lock
the directory database; `backup` copies `coordinator.db` and the keys, and
analytics is not needed to restore an organization (`backup
--with-analytics` adds it). The cost is that the API joins analytics rows
with names from the main store in the coordinator, not in SQL.

### 6.2 Tables (phase 1 and the shape of later ones)

| Table | Key | Columns |
|---|---|---|
| `analytics_settings` | `(org, version)` | domain levels, per_device, retention, k, purpose, applied_at, effective_from per domain, policy version that applied it |
| `analytics_cursor` | `(org, device)` | `last_hour` |
| `analytics_dns_hourly` | `(org, hour, group_id)` (`group_id` zero for the organization total) | the DNS-1 counters, `devices` (exact: each device reports an hour once), `exit_forwarded` |
| `analytics_dns_list_hourly` | `(org, hour, group_id, source)` | blocked, devices |
| `analytics_dns_override_hourly` | `(org, hour, group_id, domain)` | hits, devices |
| `analytics_dns_device_daily` | `(org, day, device)` | DNS-1 counters (tier B) |
| `analytics_dns_domain_daily` | `(org, day, group_id, domain, source)` | hits, devices, `owners` (HyperLogLog, 64 registers) |
| `analytics_owners_daily` | `(org, day, group_id, dimension, key)` | owners HyperLogLog (64 registers) for the `k` test of tier A cells |
| `analytics_blocklist_pins` | `(org, group_id, source, pinned_at)` | hash, rules, bytes, unpinned_at (DNS-5) |
| `analytics_reads` | `(org, at, actor)` | collapsed audit counters (§4.6) |

Later phases follow the same pattern per dataset: `<dataset>_hourly` (tier A,
14 days), `<dataset>_daily` (tier A rollup, retention), `<dataset>_device_daily`
(tier B). Exact `devices` counts come from the one-report-per-hour rule;
HyperLogLog is used only where distinct counts must merge across hours or
groups (owners per day). 64 registers give exact answers in practice at the
small counts the `k` test looks at (linear counting below about 150) and
±13 % above, where the threshold no longer matters.

### 6.3 Rollups

The coordinator's daily maintenance loop (it already prunes the change log)
rolls hourly rows of the previous UTC day into daily rows, merges owner
sketches, and records the day as rolled up (idempotent: a rerun replaces the
day). Hourly tier B rows are never stored: tier B is written daily by
adding each report into `(org, day, device)` rows in the flush transaction.

### 6.4 Retention and partitioning

- **Postgres:** hourly and device tables are declaratively partitioned by
  range on `hour`/`day`, one partition per UTC day for hourly tables and per
  month for daily ones. The maintenance loop creates partitions three
  periods ahead and drops expired ones whole (`DROP TABLE`, no `DELETE`
  bloat, no autovacuum pressure; docs/ops/postgres.md gets the procedure).
  The loop runs on whichever replica wins a `pg_try_advisory_lock`.
- **SQLite:** plain tables with an index on the time column, expired rows
  deleted in batches of 10 000 per transaction once a day, `PRAGMA
  incremental_vacuum` afterwards (the file is created with
  `auto_vacuum = INCREMENTAL`). Recommended up to 10 000 devices with DNS at
  Counts; above that, or with tier C on, Postgres.
- Retention is applied per organization setting and per tier: hourly rows 14
  days (or less if retention is shorter), daily tier A rows `retention_days`,
  tier B and C rows `min(retention_days, 90)`.

### 6.5 Cost estimates

Assumptions: groups = devices / 200 (5, 50, 500), 10 pinned lists, each
device in 5 groups, DNS at Counts unless stated; row overhead ~40 bytes plus
index. Estimates, not measurements; phase 1 must measure them (§9).

| | 1 000 devices | 10 000 devices | 100 000 devices |
|---|---|---|---|
| Report messages | 0.3/s | 2.8/s | 28/s |
| Report size (DNS Counts / all domains / with domains) | 0.3 / 1 / 2.5 KiB | same | same |
| Ingest bandwidth, all domains | 0.3 KiB/s | 3 KiB/s | 28 KiB/s |
| Cursor writes | 0.3/s | 2.8/s | 28/s |
| Flush upserts (every 60 s, per replica) | ≈ 70 rows | ≈ 600 rows | ≈ 5 500 rows |
| DNS tier A hourly rows per day (total + groups × (1 + lists)) | 1.6 k (0.2 MB) | 13.5 k (1.6 MB) | 132 k (16 MB) |
| … kept 14 days | 3 MB | 23 MB | 220 MB |
| DNS tier A daily rows with owner sketches, 90 days | 1 MB | 20 MB | 200 MB |
| DNS tier B (`per_device`), 90 days | 13 MB | 130 MB | 1.3 GB |
| DNS tier C domains (≈ 5 k / 20 k / 50 k distinct domains a day, top 200 per group), 90 days | 50 MB | 0.6 GB | 4 GB |
| All domains on, tier A only, 90 days | ≈ 30 MB | ≈ 250 MB | ≈ 2.5 GB |
| All domains and `per_device`, 90 days | ≈ 80 MB | ≈ 0.8 GB | ≈ 8 GB |
| Node, phone: memory for the open hour and buffer | ≤ 130 KiB | | |
| Node: CPU per DNS query (counter and sketch) | < 50 ns | | |

## 7. Access for data teams

### 7.1 Query API

```
GET /api/v1/analytics/datasets
GET /api/v1/analytics/query
      ?dataset=dns.blocks_by_list
      &metric=blocked&metric=devices
      &group_by=hour&group_by=list         (time, group, list, check, rule, exit_node, region, provider, os, client_version, …: per dataset)
      &filter[group]=<id>&filter[list]=<id>
      &from=2026-12-01T00:00:00Z&to=2026-12-22T00:00:00Z
      &granularity=hour|day|week|month     (hour only within the last 14 days)
      &limit=1000&cursor=…
GET /api/v1/analytics/exports?dataset=&from=&to=
GET /api/v1/analytics/exports/{dataset}/{date}.csv.gz
GET /api/v1/analytics/settings
GET /api/v1/analytics/coverage?from=&to=  (devices reporting per hour per domain, dropped hours)
```

`datasets` is the machine-readable catalog of §3 for this coordinator: id,
tier, domain, enabled, level, retention, fields with units, allowed
`group_by` and filters, and the first available bucket. `query` answers

```json
{
  "dataset": "dns.blocks_by_list",
  "granularity": "day",
  "columns": [{"name": "time", "type": "timestamp"}, {"name": "list", "type": "id", "label": "list_name"},
              {"name": "blocked", "type": "count"}, {"name": "devices", "type": "count"}],
  "rows": [["2026-12-01T00:00:00Z", "a1…", 18234, 412]],
  "labels": {"a1…": "oisd big (hosts)"},
  "suppressed": {"cells": 3, "reason": "k", "k": 5},
  "coverage": {"devices_expected": 1200, "devices_reporting": 1146, "hours_dropped": 2},
  "next_cursor": null
}
```

Rules: at most 10 000 rows per page; ranges within retention; hourly
granularity only inside the hourly window; `group_by` at most three
dimensions; results are deterministic for a closed range (so a data team's
incremental loads can cache). Names (groups, lists, rules, exit nodes) come
in `labels`, ids in rows, so a rename never rewrites history. Errors are the
existing RFC 9457 problems (`range_out_of_retention`, `dimension_not_allowed`,
`domain_off`, `tier_not_allowed`). Every call is an audited read (§4.6) and
counts against the token's budget as usual.

### 7.2 Scopes and roles

Three scopes are appended to `Scope` (a new value of a request field: an
older coordinator refuses it, compatibility.md §2 rule 4; the app checks the
coordinator's version before offering it):

| Scope | Grants | Within role (token ceiling) |
|---|---|---|
| `analytics:read` | tier A and B datasets the role may read | network admin, auditor; people admin for the people datasets only |
| `analytics:content` | tier C datasets | network admin, auditor |
| `analytics:export` | bulk files | network admin, auditor |

The decided "`dns:read`-style scope" for DNS is `analytics:read`: one scope
per tier instead of one per domain, because what a domain may expose is
already the organization's setting, and a data team wants one token for one
dashboard. If a per-domain split is preferred, `dns:read` can be added as a
narrower alternative later (§10).

Who reads which dataset (app and API alike):

| Datasets | Owners | Network admins | People admins | Auditors |
|---|---|---|---|---|
| DNS, connectivity, traffic, policy, exit, relay, coordinator health, lock | yes | yes | no | yes |
| Enrollment, identity, inventory, stability, directory counts | yes | yes | yes | yes |
| Administration, API and webhooks | yes | yes | own actions only | yes |
| Posture | yes | yes | no | yes |
| Tier C | yes | yes | no | yes |
| Tier B | yes, while `per_device` | yes, while `per_device` | enrollment and inventory only | yes, while `per_device` |
| Settings (change) | yes | no | no | no |

### 7.3 Bulk export: daily files through the API (recommended)

Recommendation: **daily partitioned files served by the API**, CSV (gzip) in
phase 1 and Parquet in phase 3, one file per dataset per UTC day,
immutable once the day is rolled up (ETag = content hash). A data team's
loader lists `exports`, fetches missing days and lands them in its
warehouse (BigQuery, Snowflake, ClickHouse, DuckDB) where its BI tool
already points.

Rejected: a read-only Postgres schema or views for BI tools to connect to
directly. Reasons:

- it bypasses `k` suppression, tier and role checks, and per-read audit,
  which live in the coordinator; reproducing them in SQL views per role
  means a second implementation of the privacy rules that drifts;
- it exposes the database to the network the BI tool lives on, beyond the
  replicas and the operator's backup, a new trust boundary for the most
  sensitive asset (threat-model.md);
- it does not exist on SQLite deployments, the default single-node setup;
- it freezes internal table layouts as a public interface (compatibility.md
  would have to cover every analytics table and view), whereas the CSV
  columns are documented and grow additively like webhook JSON;
- BI tools hold long-running connections and run unbounded queries against
  the coordinator's database; exports are computed once per day.

Organizations that want SQL get it in their warehouse with ten lines of
loader. CSV columns are the query's: `time,<dimension ids>,<metrics>`, plus
a `labels` file per day.

### 7.4 Webhooks for thresholds

Owners define analytics alerts (`AdminCall::AnalyticsAlerts*`, appended;
at most 50): dataset, metric, optional group or list filter, comparison,
threshold, window (1 hour to 7 days), cooldown. Evaluated by the replica
that wins the maintenance lock after each flush covering the window. A
firing alert is a webhook event `analytics.alert` (a new `EventType` value,
offered only by coordinators that know it) with identifiers only: alert id,
dataset, metric, value, threshold, window, group id; full content adds the
alert and group names. Examples: blocked queries in group X above N per
hour (a device infected), posture compliance below 90 %, relay share above
30 % for a day, an exit node down more than 15 minutes in a region. Owners
and network admins also get an `AdminEvent` notice.

### 7.5 Prometheus

Only bounded, organization-level aggregates, on the existing metrics
listener (never on `[web]`):

- `acequia_coordinator_analytics_reports_total{result}` (accepted, duplicate,
  out_of_range, refused, implausible);
- `acequia_coordinator_analytics_dns_queries_total` and
  `acequia_coordinator_analytics_dns_blocked_total{list}`, where `list` is the
  administrator's short label of a blocklist source (at most 64 per
  organization, the rest `other`): the decided per-list counters;
- `acequia_coordinator_analytics_flush_seconds`, `_flush_rows_total`,
  `_lag_seconds` (age of the oldest unflushed bucket).

Counters are per replica (each counts what it ingested); `sum by (list)`
gives the organization. No group, device, rule or domain ever becomes a
label. docs/ops/metrics.md gets the families and the grafana dashboard a
DNS row.

### 7.6 OpenAPI

`docs/api/openapi.json` gains the routes above, the `AnalyticsQuery`,
`AnalyticsResult`, `DatasetDescription`, `ExportListing` and
`AnalyticsSettingsView` schemas, the three scopes and the new problem codes;
the drift test regenerates it as for every route. Every dataset's columns
are described in `datasets`, not in OpenAPI (they grow per phase without
schema churn).

## 8. App: the Analítica area

A new admin row "Analítica" in A01 (between Reglas de acceso and
Integraciones), visible to the roles of §7.2, and a Penpot page **12 Admin -
Analítica** with boards Q01 to Q15 (admin), Q20 to Q24 (member disclosure),
MQ01 to MQ08 (phone) and DQ01 to DQ08 (dark). The Penpot file stays the UI
contract: boards come before code.

### 8.1 Shared layout and chart rules

- **Filter row** above the charts, one row: range (24 h, 7 d, 30 d, 90 d,
  custom), group (single picker, "Toda la organización" by default),
  dataset-specific dimension where it exists. Granularity follows the range
  (hourly up to 7 days, daily beyond), never a control of its own.
- **Coverage line** under the filter row: "1 146 de 1 200 dispositivos
  informaron; faltan 2 horas" (from `coverage`), so gaps are never mistaken
  for quiet.
- **Charts** per the dataviz method: one y-axis per chart, never two; time
  series as 2 px lines; magnitude comparisons as thin bars with 4 px rounded
  ends on the baseline and 2 px gaps; stat tiles for single headlines;
  legend for two or more series, direct labels for up to four; hover (or
  tap on phones) shows a tooltip for the mark under the pointer and a
  crosshair on lines; every chart has a "Ver como tabla" toggle (also the
  accessible path for screen readers, and the source of its CSV export).
- **Colors.** A categorical order drawn from the palette's ramps, validated
  with the dataviz validator against both surfaces (ran 2026-12-22, passes
  lightness band, chroma floor, colour-vision separation (worst ΔE 12.0
  protan), normal-vision floor (ΔE 18.8) and 3:1 contrast in light and
  dark): **surco-500 `#249B80`, ámbar-500 `#B77614`, cielo-500 `#5188CD`,
  arcilla-500 `#D95544`**, then "Otros" in tierra-500 `#7E8985` with the
  texture fill. Four series at most, the rest fold into Otros. Colors follow
  the entity (a list keeps its color when a filter hides others). Sequential
  data (heatmaps) uses the surco ramp, light to dark; diverging (changes
  against the previous period) cielo and ámbar around tierra. Status colors
  (connected, blocked, warning) stay reserved for state with icon and label,
  never a series; because arcilla is near `status-blocked`, it is the fourth
  slot, not used where status appears in the same chart.
- **Text** in the theme's ink tokens, never in series colors.
- **Freya kit additions** (`src/ui/kit/chart`): `StatTile`, `Sparkline`,
  `LineChart`, `BarChart` (vertical, stacked, horizontal ranked),
  `Heatmap`, `Timeline` (interval bands), `Histogram`, `ChartLegend`,
  `ChartTooltip`, `DataTable`; rendering in Freya's canvas, hit targets
  larger than marks, focusable marks for keyboard (arrow keys move the
  tooltip). Page 01 gets them as components.

### 8.2 Screens

| Board | Screen | What it shows |
|---|---|---|
| Q01 | Resumen | stat tiles: dispositivos activos hoy, consultas bloqueadas 24 h, cumplimiento de postura, proporción por relay (each with a 30-day sparkline); below, one card per enabled domain linking to its screen; disabled domains as "Desactivado" rows for owners with "Activar" |
| Q02 | DNS | line: consultas y bloqueadas per hour/day (same unit, one axis); stacked bars: bloqueadas por lista per day (four lists + Otros); ranked horizontal bars: listas por bloqueos in the range; heatmap: bloqueos por día de la semana × hora (surco ramp); table of allowed-domain overrides with hits |
| Q03 | Dominios bloqueados (tier C) | ranked horizontal bars of the top 25 domains with list and people count, then a table; banner "Solo se muestran dominios bloqueados en al menos 3 personas"; hidden entirely below the level |
| Q04 | Filtros y horarios | timeline per group: DNS profile bands, allowed-domain changes and list version ticks (DNS-5), and rule schedule windows (POL-6) as bands; clicking a band opens the policy version |
| Q05 | Conectividad | line: dispositivos y personas activos por día; line: proporción por relay (%); lines: RTT p50 and p95 (ms, one axis); bars: reconexiones y cambios de réplica per day |
| Q06 | Tráfico | stacked bars: bytes por día por ámbito (malla, salida); ranked bars: puertos servidos; stacked bars: paquetes descartados por motivo; group-pair matrix (tier C) as a heatmap with suppressed cells hatched |
| Q07 | Reglas | ranked bars: aciertos por regla; ranked bars: denegaciones por regla y motivo; table: cobertura por regla (dispositivos, pares); unused rules (no hits in the range) listed |
| Q08 | Exit nodes | timeline: disponibilidad por exit node, grouped by region; bars: usuarios y bytes por exit node; stacked bars: rechazos por motivo |
| Q09 | Postura | small multiples: % que cumple per check per day (one line each, same 0–100 % axis); histogram: antigüedad de los informes; table of failing devices (tier B only) |
| Q10 | Altas e identidad | funnel as horizontal bars: invitaciones creadas → usadas → dispositivos aprobados; histogram: tiempo hasta aprobar; stacked bars: inicios de sesión por proveedor; 100 % stacked bars per week: versiones del cliente (four + Otros) and sistemas operativos |
| Q11 | Administración | bars per week: cambios por tipo; histogram: tiempo de aprobación de solicitudes; outcome counts as stat tiles |
| Q12 | Integraciones | stacked bars: llamadas a la API por día por clase de estado; line: entregas de webhooks con éxito (%) |
| Q13 | Ajustes de analítica (owners) | per domain a segmented control with the level, per-device switch, retention, k, purpose (required), a preview of the member notice, a warning block for tier B and C (monitoring, DPIA, works council), the request flow when another owner must approve, "Borrar datos" per domain and per person or device |
| Q14 | Exportar | dataset and date range, "Descargar CSV", the API recipe with the scopes needed |
| Q15 | Alertas | list and form of §7.4 |
| Q20 | Join, disclosure | the J01 row and the post-registration sheet "Esta red recoge estadísticas" |
| Q21 | DNS tab card | what is collected, retention, readers, "Ver lo que se envía" |
| Q22 | Lo que se envía | the open hour and buffered hours of this device as readable tables |
| Q23 | Notice | OS notification and snackbar for a rise, with the effective time |
| Q24 | Ajustes > Privacidad de la red | every domain and level, purpose, retention, readers |

Empty states: "La analítica está desactivada" (owners get "Activar", others
"Pídelo a quien sea propietario"); "Aún no hay datos: los dispositivos
informan cada hora" for the first hour; "Este grupo es demasiado pequeño
para mostrar datos (menos de 5 personas)"; "Ningún dispositivo informó en
este rango"; "Tu rol no puede ver estos datos"; "El coordinador no admite
esta analítica" for coordinators of an older version. Loading keeps the
previous chart dimmed rather than a spinner over an empty frame.

Phones: the same screens stacked in one column, charts at full width, the
filter row as chips that open a sheet; tables scroll horizontally inside
their card only.

## 9. Phased implementation plan

### Phase 1: DNS (the decided part)

**Protocol.** `ServerMessage::{AnalyticsPolicy, AnalyticsAck}`,
`ClientMessage::AnalyticsReport` with `Section::{Dns, DnsDomains}`;
`AdminCall::{AnalyticsSettings, AnalyticsQuery, AnalyticsExports}` and
`Change::AnalyticsSettings`, with their replies; IPC
`Request::AnalyticsPreview`, `Event::AnalyticsChanged`; `Scope::{AnalyticsRead,
AnalyticsContent, AnalyticsExport}`; golden fixtures appended for all.

**Node.** `acequia-dns`: per-list masks in the filter, per-hour counters,
override hits, the domain sketch, exit forwarder counts. `acequia-tunnel`:
`Collector`, the `analytics` state file, sending, buffering, acks, level
changes and purges, the local notice, preview; the same in the service and
the phone tunnel.

**Coordinator.** Analytics pool and migrations; settings history and the
policy push on stream start and on change; ingestion with cursor dedup,
level and plausibility checks, pin mapping, flush-then-ack; pin history
(DNS-5) from the blocklist refresh path; rollups, retention and partition
management; the `k` test; read audit; query, datasets, coverage, exports
(CSV) over `/api/v1` and `AdminCall`; Prometheus families.

**App.** Kit chart components; Q01 (DNS tiles only), Q02, Q03, Q04 (DNS
part), Q13, Q14; Q20 to Q24 for members; Penpot boards first.

**Docs.** PRIVACY.md and threat-model.md drafts in this change become final;
compatibility.md rows; docs/api/README.md section; docs/ops/metrics.md and
postgres.md (partitions); docs/user/admin.md.

**Tests.**
- Golden and compatibility: an older node (no `AnalyticsPolicy` handling)
  keeps its session and never reports; a new node against a coordinator
  without analytics never sends; an unknown domain code in a policy is
  ignored.
- Dedup on SQLite and Postgres with two replicas: the same hour sent to
  both, resent after a dropped ack, and after a replica crash between flush
  and ack, is counted exactly once (property test over random interleavings).
- Buffer: offline for 10 days keeps 7 (phone 3), `dropped_hours` reported;
  restart mid-hour resumes the open hour; a clock jump never reopens an hour.
- Levels: lowering drops buffered sections; a stale node's tier C section
  for an hour after the lowering is refused; tier C starts only after the
  delay.
- `k`: property test that no query result contains a cell with fewer than
  `k` owners, including the "Otros" cell and domains at `k_domain`, for
  random directories and reports; the four-devices-of-one-owner case.
- Audit: every query and export writes (or collapses into) an audit row;
  roles and scopes per §7.2 allowed and denied on both backends.
- End to end (`just test-netns`): two daemons with blocklists pinned, a
  manual clock moved across hours, blocked lookups, reports arriving, the
  API answering the counts by list and by group, domains appearing only
  when three owners blocked them.
- App flows and screenshots for every Q board, light and dark, and the
  member notice.
- Measured: report size, ingest and flush cost at 10 000 and 100 000
  simulated devices (soak harness), DNS per-query overhead (`cargo bench`),
  phone memory with the collector (`tests/memory.rs` stays under 10 MB).

**Acceptance.** An owner turns DNS on at Counts with a purpose; within two
hours an auditor sees blocked queries per list per group in the app and over
`/api/v1/analytics/query`, downloads yesterday's CSV, and the audit shows
both reads; every member device showed the disclosure and Q22 matches what
the coordinator stored for it; raising to Counts and domains notifies members
and starts 24 h later; no stored row or log line holds a non-blocked name or
an address; costs within 2× of §6.5.

### Phase 2: connectivity, traffic and policy

**Protocol.** `Section::{Connectivity, Traffic, ServedPorts, GroupPairs,
Policy}`; `ServerMessage::RuleTags`; `EventType` `analytics.alert` and the
alert admin calls.

**Node.** Path, latency (histograms from `PeerPaths`), failover counters,
traffic by scope and protocol, served ports, group pairs, filter verdicts,
gate, rule-tagged admissions and top dropped senders, lock compliance,
network switches.

**Coordinator.** Presence from session tasks (CON-2), activity per day
(CON-1), connect and lookup outcomes (CON-7), control health rollup (CON-6),
denial attribution in memory (§5.5), rule coverage snapshots (POL-3),
schedule windows (POL-6), explain verdicts (POL-5), alerts evaluation and
webhooks.

**App.** Q01 complete, Q04 schedules, Q05, Q06, Q07, Q15.

**Tests.** As phase 1 per section; denial attribution equals
`Compiler::explain` for random policies and no pair outlives the report
(memory test); rule tags follow netmap deltas and on-demand pairs; presence
sums equal session durations across a failover; alerts fire once per
cooldown and deliver signed webhooks.

**Acceptance.** A data team charts direct versus relayed share, p95 RTT and
traffic per group for 30 days, sees which rules carry traffic and which
deny it, and gets an alert webhook when a group's relay share crosses a
threshold; no device pair is stored anywhere.

### Phase 3: everything else

Exit nodes (EXI-1 to 3), posture history (PST-1 to 3), enrollment and
identity (ENR-1 to 4 as datasets), inventory and stability (ENR-5, STB-1),
administration and integrations rollups (ADM, INT), lock coverage (LCK-1),
relay per replica (RLY-1) and per device once zudp exposes per-key relay
counters (RLY-2), Parquet exports, Q08 to Q12. Tests as above; acceptance:
every dataset of §3 marked "exists", "held" or "live" is queryable and
exportable with its tier rules, and the catalog endpoint lists them all.

## 10. Open questions

1. Scope naming: tier-based `analytics:*` (proposed) or per-domain
   `dns:read`, `traffic:read`…, as "dns:read-style" suggested.
2. Settled: of two groups a few people apart, one is left out (§4.4).
3. Should people admins see enrollment tier B (who registered which device
   when), which they partly see already through the directory?
4. Device-level malware hunting (which device resolved a malicious domain)
   is tier B × C and rejected here; organizations needing it want endpoint
   tooling. Confirm.
5. zudp: per-key relay counters for RLY-2 (to be proposed in zudp).
6. Settled: the store has its own schema on Postgres (§6.1); a role of its
   own is the operator's choice.

## 11. Changes from observability.md §4

| observability.md §4 | Here | Why |
|---|---|---|
| 15-minute delta reports, at most one duplicate per replica crash | hourly reports, exact dedup with a per-device cursor and flush-then-ack | hourly is the decided grain and the finest time grain allowed; one cursor row per device is cheap at one write per device-hour |
| One opt-in (`[usage] traffic`) in the coordinator configuration | per-domain levels as an organization setting changed through the app, versioned and approved | settings are the organization's, not the operator's; a rise is a change another owner should see |
| HyperLogLog (256 B) on every bucket | exact device counts per hour, owner sketches (64 B) on daily cells only | each device reports an hour once, so hourly counts are exact; owners, not devices, are what `k` protects |
| `k` on devices (≥ 5) | `k` on distinct owners, plus `k_domain` for domains | four devices of one person must not pass as five people |
| `/metrics/usage` for organization metrics | Prometheus only for bounded per-list counters; datasets through `/api/v1/analytics` and daily exports | the metrics listener carries operator metrics; organization data needs roles, `k` and audit |
| `ViewUsage` permission | per-dataset role table and three scopes | the decided DNS readers (owners, network admins, auditors) and people admins' datasets |
