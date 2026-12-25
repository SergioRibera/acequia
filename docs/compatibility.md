# Compatibility

What acequia promises across releases about the bytes it puts on the
wire, on disk and in the database, and how far apart two acequia
versions may be and still work together. The baseline is **1.0**: every
format below is frozen as it was at the 2026-12-21 decision [The 1.0 wire
and state baseline](decisions/control-protocol.md#12-21-the-1-0-wire-and-state). Before that, formats were changed in
place because nothing had shipped; from then on they are not.

## 1. The frozen surfaces

| Surface | Version | Where it is defined | Golden fixtures |
|---|---|---|---|
| Control protocol, node ↔ coordinator | `ProtocolVersion::V1` | `acequia_core::control` (`ClientMessage`, `ServerMessage` and everything they carry: admin, login, on-demand, netmap, posture) | `crates/acequia-core/tests/golden/{client,server}_message.hex` |
| Replica protocol, coordinator ↔ coordinator | V1 (same `Envelope`) | `acequia_core::control::ReplicaMessage` | `crates/acequia-core/tests/golden/replica_message.hex` |
| Netmaps as stored and chunked | V1 | `Netmap::encode`, `NetmapPayload::encode` | `crates/acequia-core/tests/golden/netmap{,_payload}.hex` |
| IPC, app and CLI ↔ client service | `acequia_ipc::PROTOCOL_VERSION` = 1 | `acequia_ipc` (`Request`, `Response`, `Event`, `Topics`) | `crates/acequia-ipc/tests/golden/{request,response,event,topics}.hex` |
| Mobile app ↔ tunnel | IPC 1 | `acequia_ipc::tunnel` (`AppMessage`, `StartOptions`) | `crates/acequia-ipc/tests/golden/{app_message,start_options}.hex` |
| Invite and open links | `v=1` | `acequia_core::{InviteLink, OpenLink}` | `crates/acequia-core/tests/golden/links.txt` |
| Invite codes, API tokens, coordinator keys (text) | `aq-`, `aqt_`, hex | `acequia_core::{InviteCode, ApiToken, CoordinatorKey}` | `crates/acequia-core/tests/golden/texts.txt` |
| Directory (SCIM) tokens (added after the baseline, 2026-12-22) | `aqs_` and the digits of an API token | `acequia_core::ScimToken` | none: unit tests in `scim_token.rs` |
| SCIM server (added after the baseline, 2026-12-22) | `/scim/v2`, RFC 7643 and 7644 | `acequia_coordinator::scim` | none: `crates/acequia-coordinator/tests/scim.rs` |
| Node state files: `identity`, `prefs`, `netmap`, `on-demand` | magic `acequia-<kind> v1` | `acequia_tunnel::state` | `crates/acequia-tunnel/tests/golden/*.hex`, `crates/acequia-service/tests/golden/*.hex` |
| Node state file `coordinators` (added after the baseline, 2026-12-22) | `acequia-coordinators v1` | `acequia_tunnel::state::StateDir::coordinators` | `crates/acequia-tunnel/tests/golden/coordinators.hex` |
| Node state file `next-coordinator-key` (added after the baseline, 2026-12-22) | `acequia-next-coordinator-key v1` | `acequia_tunnel::state::StateDir::next_coordinator_key` | `crates/acequia-tunnel/tests/golden/next_coordinator_key.hex` |
| Node state file `dns-history` (added after the baseline, 2026-12-22) | `acequia-dns-history v1` | `acequia_tunnel::state::StateDir::dns_history` | `crates/acequia-tunnel/tests/golden/dns_history.hex` |
| Node state file `analytics` (added after the baseline, 2026-12-22) | `acequia-analytics v1` | `acequia_tunnel::state::StateDir::analytics` (hours collected and not yet acknowledged) | `crates/acequia-tunnel/tests/golden/analytics.hex` |
| Node state file `update` (added after the baseline, 2026-12-22) | `acequia-update v1` | `acequia_tunnel::state::StateDir::update` (newest version seen, last install tried) | `crates/acequia-tunnel/tests/golden/update.hex` |
| Node state file `local-network` (added after the baseline, 2026-12-23) | `acequia-local-network v1` | `acequia_tunnel::state::StateDir::local_network` (whether the local network stays reachable through an exit node) | `crates/acequia-tunnel/tests/golden/local_network.hex` |
| Node state file `dns-filter-lock` (added after the baseline, 2026-12-25) | `acequia-dns-filter-lock v1` | `acequia_tunnel::state::StateDir::dns_filter_lock` (whether the organization keeps the DNS filter on) | `crates/acequia-tunnel/tests/golden/dns_filter_lock.hex` |
| `networks/index`, `networks/active` | `acequia-networks v2`, `acequia-active-network v1` | `acequia_tunnel::state::networks` | `crates/acequia-tunnel/tests/golden/networks_*.hex` |
| `device.key` | `acequia-device-key v1` | `acequia_tunnel::state::DeviceKeyFile` | `crates/acequia-tunnel/tests/golden/device_key.txt` |
| `next-device-key`, `previous-device-key` (added after the baseline, 2026-12-22) | `acequia-device-key v1`, the format of `device.key` | `acequia_tunnel::state::DeviceKeys` | the fixture of `device.key` |
| `org.key`, `coordinator.key`, `integrations.key` | `acequia-<kind>-key v1` | `acequia_coordinator::keys` | `crates/acequia-coordinator/tests/golden/key_files.txt` |
| Webhook payload | v1 | `acequia_coordinator` webhooks (`payload`) | `crates/acequia-coordinator/tests/golden/webhook_payload.txt` |
| HTTP admin API | `/api/v1` | `acequia_coordinator::api` | `docs/api/openapi.json` (drift test in `tests/api.rs`) |
| Database schema | migration `0012` at the baseline; `0013` to `0025` appended since | `crates/acequia-coordinator/migrations/{sqlite,postgres}` | `crates/acequia-coordinator/tests/golden/migrations.txt` (BLAKE3 per file) |
| Analytics store schema (added after the baseline, 2026-12-22) | migrations `0001` and `0002`, its own `_analytics_migrations` table | `crates/acequia-coordinator/migrations/analytics/{sqlite,postgres}` | `crates/acequia-coordinator/tests/golden/migrations.txt` |

Not acequia's to freeze: the link, DNS, forwarding and socket-bypass
journals (`link.journal`, `dns.journal`, `forward.journal`,
`bypass.journal`) are istmo's format and follow istmo's compatibility;
zudp's wire is zudp's (acequia pins a wire version through its
dependency). `config.toml` keys are additive (see §5).

## 2. Rules for postcard messages and files

postcard writes no field names or tags: a struct is its fields in order,
an enum is its variant index (a varint) followed by that variant's
fields. So, for every type reachable from a surface above:

1. **Enums only grow at the end.** A new variant is appended after the
   last one. Variants are never removed, reordered, or given other
   fields. A variant that should no longer be used stays and is refused
   by the receiver.
2. **Structs never change.** No field is added, removed, reordered,
   renamed into another position or retyped (not even `T` to
   `Option<T>` or `u32` to `u64`). New data travels in a new enum
   variant carrying a new struct (`Authenticate` stays; an
   `AuthenticateV2(..)` variant is appended), or in a new message.
3. **Validation never tightens.** A value an older build accepted must
   stay accepted (a shorter maximum name length would make old netmaps
   undecodable). Loosening it is a new value old readers refuse, so it
   follows rule 4.
4. **New variants of nested enums are sent only to peers that know
   them.** A receiver can recognise an unknown variant only at the top of
   a message (§3). Inside a message, an unknown variant makes the whole
   message undecodable. So:
   - an enum inside a reply (an `AdminReply`, a `LoginReply`, an IPC
     `Reply`) may gain a variant that answers only a request variant that
     is itself new: an older peer never asks for it;
   - an enum inside anything pushed unasked (netmaps and deltas,
     `Notice`, `OnDemand`, `Incoming`, IPC `Event`s and the `Status` they
     carry, replica messages) is closed for 1.x: a new kind of notice or
     state is a new top-level variant (`ServerMessage::NoticeV2(..)`,
     `Event::..`), which older receivers skip;
   - a new value of an existing request field (a new `Scope`, a new
     `EventType` in a webhook spec) is refused by an older coordinator or
     service as malformed; clients check the peer's version (§4) before
     offering it.
5. **Ids are organization-relative inside control frames.** A home
   organization's `OrgId` travels as a one-byte tag (`crate::wire`); that
   encoding is part of the frozen layout.
6. **Hello stays frozen forever.** `ClientHello`, `ServerHello` and
   `ControlError::UnsupportedVersion` are encoded at
   `ProtocolVersion::HELLO` with a layout tested byte for byte, so peers
   of any version can negotiate.

Text formats (links, codes, tokens, keys, webhook JSON) follow the same
spirit: links ignore unknown query keys, so a `v=1` link may gain
optional keys; nothing else may change. Webhook payloads may gain JSON
fields (receivers must ignore unknown fields, docs/api/README.md) but
never lose or rename one. The JSON of `acequia-coordinator export` and
`user export` ([ops/operations.md](ops/operations.md#exports)) may gain keys
within its `version`, never lose, rename or change one; anything else moves
`version`.

## 3. What a receiver does with something newer

| Receiver | Gets | Does |
|---|---|---|
| Coordinator | a `ClientMessage` variant it does not know | answers `ControlError::UnexpectedMessage`, keeps the session (`DecodeError::Unsupported`) |
| Coordinator | an `AdminCall` variant it does not know | answers that call `AdminError::Invalid` (field `Request`), keeps the session (`Envelope::newer_admin_call`) |
| Node | a `ServerMessage` variant it does not know | skips it with a debug log, keeps the session |
| Replica | a `ReplicaMessage` variant it does not know | skips it, keeps the link |
| Service, tunnel | an IPC `Request` (or `Request::Admin` call) it does not know | answers `IpcError::Unsupported` (`codec::decode_request`, `decode_app_message`) |
| App, CLI | a `Reply` or `IpcError` variant it does not know | `ClientError::Codec(CodecError::Unsupported)`; the connection stays usable |
| App, CLI | an `Event` variant it does not know | skips it (`EventStream`) |
| Anyone | a frame of a protocol version it does not speak | the typed version error (`ControlError::UnsupportedVersion`, `IpcError::UnsupportedVersion`); the control session ends, IPC answers per request |
| Service, tunnel | a state file `acequia-<kind> vN` with N above its own | `StateError::NewerVersion`; reading fails with it and nothing writes over the file. Identity, preferences and the networks index stop the start; a newer held netmap or on-demand file is ignored (fetched again from the coordinator) and left in place |
| Service, tunnel | `device.key` of a newer version | `StateError::NewerVersion`, never replaced by a fresh key |
| Coordinator | a key file of a newer version | `KeyError::NewerVersion`; `integrations.key` is not replaced |
| Coordinator | a database a newer coordinator migrated | refuses to start (`StoreError::Migrate(VersionMissing)`), leaves the database as it is |

## 4. Version skew

**Within 1.x** every component speaks control protocol V1, the replica
protocol V1 and IPC protocol 1. Any 1.x node works with any 1.x
coordinator, and any 1.x app or CLI with any 1.x service; what a pair
can do is what the older of the two knows (§3 gives the typed answer for
the rest). The supported and tested skew is narrower:

- **Nodes and coordinators:** a coordinator release supports nodes of the
  previous minor release, the same one, and the next one (N-1 to N+1).
  Upgrade coordinators first.
- **Replicas:** replicas of two adjacent minor releases share a database
  during a rolling upgrade. A migration that a previous minor cannot run
  against (rare; called out in its release notes) needs every replica
  stopped first; the older replica refuses the migrated database (§3)
  rather than corrupting it.
- **App and CLI against the service:** one minor apart either way. The
  app and the CLI ship with the service on desktop; on phones they are
  one binary.

**Protocol 2.** A layout change that the rules of §2 cannot express is a
new protocol version:

- control: the node's `ClientHello` lists the versions it speaks, the
  coordinator answers in `ServerHello` with the newest both speak
  (`VersionRange::negotiate`), and both encode at it from then on. A
  coordinator that introduces V2 keeps speaking V1 for at least one minor
  release after the first nodes that speak V2 ship (so N-1 nodes keep
  working), and drops V1 only in a major release;
- replicas encode their links at V1 until every replica speaks V2; the
  release that moves them to V2 needs the previous one on every replica
  first;
- IPC: the version is a header of every message, without negotiation.
  A service that introduces IPC 2 answers both 1 and 2 for at least one
  minor release; an older app gets `IpcError::UnsupportedVersion` from a
  service that no longer speaks 1.

## 5. State files, keys and the database

- **Forward.** A release reads every layout the previous releases wrote
  and rewrites it in its own (the networks index already reads v1 and
  writes v2). A layout change bumps the file's magic (`v2`), keeps a
  reader of the old one and comes with a test that reads a fixture of the
  old one.
- **Downgrade.** Not supported beyond refusing cleanly: an older release
  refuses a newer file with `NewerVersion` and never writes over it, so
  upgrading again finds the file as the newer release left it. Caches (the
  held netmap, on-demand pairs) are refused, left in place and fetched
  again; anything else stops the service with the file named in the
  error.
- **Database.** Migrations are forward-only and append-only: a migration
  that shipped is never edited, renamed or removed (BLAKE3 of every file
  is a golden fixture). Stored netmaps follow the netmap rules; a change
  to their layout is protocol 2. A coordinator refuses a database another
  coordinator migrated further.
- **Configuration.** `config.toml` keys are only added, with defaults
  that keep the previous behaviour. Unknown keys are errors, so a
  downgrade must drop keys the older release does not know.

## 6. Golden fixtures

Fixtures are `label value` lines (hex for binary formats, the text itself
for text ones) under `crates/*/tests/golden/`. For postcard formats the
values come from `acequia_core::golden::generate`, which builds a value
for every variant of every enum reachable from a root type
(deterministically, from the types' layouts and validation), so a new
variant anywhere reachable is a new label. The tests:

- decode every fixture with the real codec and re-encode it to the same
  bytes (what the next release must still read);
- encode every generated value and compare it with its fixture (a frozen
  layout that moved fails here);
- fail for a generated value without a fixture: `ACEQUIA_UPDATE_GOLDEN=1`
  (or `just golden-update`) appends the missing lines and never rewrites
  one.

CI runs them with every test group, and on pull requests
`scripts/golden-append-only.sh` (`just golden-append-only`) checks that
every fixture file of the base branch is a prefix of the new one: a
fixture line edited to match a moved layout fails there.

`acequia_core::golden`'s candidate values are part of the baseline: a
new candidate can let an optional field or a variant that used to fall
back take a richer value, which changes existing samples. Add one only
together with the type that needs it, and only when no existing fixture
changes.
