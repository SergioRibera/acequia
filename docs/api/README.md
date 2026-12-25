# acequia HTTP admin API (`/api/v1`)

The coordinator's HTTP admin API lets the organization's other systems (an
HR platform, a provisioning script, an audit export) act on the network
without anyone opening the app. It is for machines, never a second console:
everything a token does, a person can do in the app, with the same
permission, reach and approval rules, and every call is logged with the
token as author.

- Contract: [design/integrations.md](../../design/integrations.md), section 5.
- Document: [openapi.json](openapi.json) (OpenAPI 3.1, generated from the
  code; `GET /api/v1/openapi.json` serves the same document). A test fails
  when the committed file is out of date; regenerate it with
  `ACEQUIA_UPDATE_OPENAPI=1 cargo test -p acequia-coordinator --test api`.

## Enabling it

The API is off by default (`/api/v1` answers `404`). It is served on the
coordinator's web endpoint (`[web] listen`, the same plain-HTTP listener as
the provider callback and the `/invite` page) behind the organization's TLS
reverse proxy:

```toml
[web]
listen = "127.0.0.1:7480"
public_url = "https://join.acme.example"
# The proxy (or proxies) in front of the listener. Only their forwarding
# header names the client address that token allowlists, budgets and logs
# use; for anyone else the TCP peer is the client. Without this, every
# call seems to come from the proxy.
trusted_proxies = ["127.0.0.1/32", "::1/128"]
# The one header those proxies set or append to: "x-forwarded-for"
# (default; nginx, Caddy, Traefik, HAProxy) or "forwarded" (RFC 7239).
# The other header is ignored: proxies pass it through as the client sent
# it, so reading it would let a client choose its own address.
forwarded_header = "x-forwarded-for"

[api]
enabled = true
requests_per_minute = 600     # per token, sustained
burst = 60                    # per token
failed_auth_per_minute = 30   # per client address, then 429
```

Environment overrides follow the usual form
(`ACEQUIA_COORDINATOR_API__ENABLED=true`).

**Exposure.** Nothing is public unless the proxy routes it. A reasonable
default is to route only `/invite` and `/auth/callback` to the internet and
keep `/api/v1` reachable from the systems that call it (the mesh, an
internal network or an allowlist at the proxy). When `/api/v1` must be
public (a SaaS HR platform), give each token an IP allowlist of the
caller's egress ranges: with `trusted_proxies` set to the proxy, the
allowlist is checked against the real client address, not the proxy's.

Every replica serves the API; it keeps nothing but request budgets in
memory (per replica), so any replica can answer any call.

## Tokens

A token is `aqt_` followed by 64 lowercase base32 digits (selector,
secret, checksum). The coordinator stores only a verifier of the secret:
a token is shown once and cannot be shown again.

- **Who creates them.** Owners, from the app (Admin, Integraciones, Tokens
  de API) or the operator with `acequia-coordinator token create`. Owners
  may let people admins create tokens of their own role
  (`acequia-coordinator settings set --people-admins-create-tokens true`,
  or the organization settings in the app).
- **Role and scopes.** A token acts as one role (people admin, network
  admin or auditor; never owner) on behalf of the person who created it,
  limited to 1 to 32 `resource:action` scopes within the role. Calls go
  through the role's permissions and reach (a people-admin token touches
  nobody holding a role), and changes that need approval for the role
  become change requests people approve.
- **Lifetime.** 30, 90 (default) or 365 days after it is claimed, or
  never (only with an explicit acknowledgement; owners are notified, and
  the token is marked in lists, details and the history).
- **Approval.** When the creator's role has two or more members, a token is
  a change request; once approved, its author claims it within 24 hours
  (the secret is generated then and shown once; the approver never sees
  it), or it is revoked.
- **Revocation** applies at once. A token also stops when its creator can
  no longer create it (lost the owner role, or people admins may no longer
  create tokens).
- **IP allowlist.** Up to 16 networks; empty for any address.
- **Activity.** Every call, reads and refusals included, is logged for 90
  days with its route template, status, problem code, client address and
  request id (never bodies, headers or query strings).

| Scope | Allows | People admin | Network admin | Auditor |
|---|---|---|---|---|
| `invites:read` | List and read invites (never links) | yes | | yes |
| `invites:create` | Create invites, receive the link once | yes | | |
| `invites:revoke` | Revoke invites | yes | | |
| `users:read` | People, placeholders, their groups and devices | yes | yes | yes |
| `users:write` | Create placeholders with a contact address | yes | | |
| `groups:read` | Groups and members | yes | yes | yes |
| `groups:write` | Change members of groups | yes | | |
| `devices:read` | Devices and pending approvals | yes | yes | yes |
| `devices:approve` | Approve or reject pending devices | yes | | |
| `devices:revoke` | Revoke devices | yes | | |
| `rules:read` | Rules, history, requests, block lists, DNS rules and why a name is blocked | yes | yes | yes |
| `rules:write` | Submit rule changes | | yes | |
| `dns:write` | Submit DNS filtering changes | | yes | |
| `audit:read` | Integration activity and the audit log | | | yes |

Operator commands:

```sh
acequia-coordinator token create rrhh-onboarding --as olga --role people-admin \
    --scope invites:create --scope users:read --expires 90 --allow 203.0.113.0/24
acequia-coordinator token list
acequia-coordinator token revoke rrhh-onboarding --reason "rotated"
```

## Calls

| Call | Scope | Does |
|---|---|---|
| `GET /api/v1/whoami` | any | The token: name, role, scopes, expiry |
| `GET /api/v1/invites?state=&cursor=` | `invites:read` | Invites, newest first, 50 per page |
| `POST /api/v1/invites` | `invites:create` | Creates an invite (and its placeholder); `201` with the link, once |
| `GET /api/v1/invites/{id}` | `invites:read` | One invite, never its link |
| `POST /api/v1/invites/{id}/revoke` | `invites:revoke` | `204` |
| `GET /api/v1/users?name=&email=&group=&cursor=` | `users:read` | People by name |
| `POST /api/v1/users` | `users:write` | A placeholder with a contact address |
| `GET /api/v1/users/{id}` | `users:read` | One person |
| `GET /api/v1/groups?cursor=` | `groups:read` | Groups with their direct members |
| `PUT /api/v1/groups/{id}/members` | `groups:write` | The people directly in the group: one membership change per person, applied or requested |
| `GET /api/v1/devices?name=&cursor=` | `devices:read` | Devices |
| `GET /api/v1/devices/pending` | `devices:read` | Devices waiting for approval |
| `GET /api/v1/devices/{id}` | `devices:read` | One device |
| `POST /api/v1/devices/{id}/approve`, `/reject` | `devices:approve` | Decide a pending device |
| `POST /api/v1/devices/{id}/revoke` | `devices:revoke` | Revoke a device |
| `GET /api/v1/rules?cursor=` | `rules:read` | Rules and what they cover |
| `GET /api/v1/dns/lists` | `rules:read` | Block lists rules can name |
| `GET /api/v1/dns/rules` | `rules:read` | DNS rules, whether each applies now and until when |
| `GET /api/v1/dns/explain` | `rules:read` | Why a name is blocked for a person or a device, or is not |
| `GET /api/v1/history?before=` | `rules:read` | Policy versions |
| `GET /api/v1/requests?mailbox=` | `rules:read` | Change requests (`mine`, `to_approve`, `closed`) |
| `POST /api/v1/changes` | `rules:write` / `dns:write` | `201` applied, `202` requested |
| `GET /api/v1/activity?before=` | `audit:read` | Calls of every token |
| `GET /api/v1/audit?before=` | `audit:read` | Admin actions that are not policy versions |
| `GET /api/v1/webhooks` | `audit:read` | Webhooks (URLs as their origin, never secrets) |
| `GET /api/v1/webhooks/{id}` | `audit:read` | One webhook |
| `GET /api/v1/webhooks/{id}/deliveries?state=&before=` | `audit:read` | Its delivery log, newest first (30 days) |

Ids are the 32 hexadecimal digits of an entity's id; times are RFC 3339 in
UTC. Listings answer `{ "items": [...], "next_cursor": "..." | null }`; pass
`next_cursor` back as `cursor` (or `before`).

`POST /api/v1/changes` takes `rule_enable`, `rule_delete`, `undo`,
`dns_rule_create`, `dns_rule_update`, `dns_rule_enable`, `dns_rule_delete`,
`dns_profile` and `dns_allowed_domains` in this version; creating and
editing access rules stays in the app. `dns_profile` and
`dns_allowed_domains` write the group's own DNS rules.

### Errors

Errors are RFC 9457 problems (`application/problem+json`):

```json
{
  "type": "urn:acequia:problem:scope_missing",
  "title": "Scope missing",
  "status": 403,
  "code": "scope_missing",
  "detail": "this call needs the invites:read scope",
  "scope": "invites:read"
}
```

| Status | `code` |
|---|---|
| 401 | `token_missing`, `token_invalid`, `token_expired`, `token_revoked` |
| 403 | `ip_not_allowed`, `scope_missing` (names the scope), `forbidden` (the role or its reach) |
| 404 | `not_found` (also every unknown id; and every path while the API is off) |
| 405 | `method_not_allowed` |
| 409 | `name_taken`, `last_owner`, `managed_by_scim`, `idempotent_replay` (with `id`), `stale_base`, `conflict` |
| 413 | `body_too_large` (64 KiB) |
| 422 | `invalid`, with `errors: [{ field, code, message }]` |
| 429 | `rate_limited`, with `Retry-After` |
| 503 | `unavailable` (nothing was applied) |

Every answer carries `x-request-id` (also in the token's activity) and
`Cache-Control: no-store`.

### Idempotency

Writes (`POST`, `PUT`) honour `Idempotency-Key` for 24 hours per token. A
retry with the same key and body answers `409 idempotent_replay` with the
id of what the first call made, and never the secret or link: a system
that lost the first answer revokes the invite and creates another. The same
key with another body is `422 invalid` (`field: Idempotency-Key`). A call
that failed leaves its key free.

## Analytics

Statistics the organization chose to collect (docs/analytics.md): DNS,
connectivity, traffic, access rules, exit nodes and device inventory, and
what the coordinator itself holds (posture, enrollment, administration,
integrations, the connection lock, the relay). Owners, network admins and
auditors read them in the app; people admins read the enrollment,
identity, directory, inventory and stability datasets only; tokens need an
`analytics:*` scope, which people admins cannot grant.

| Call | Scope | Does |
|---|---|---|
| `GET /api/v1/analytics/datasets` | `analytics:read` | Datasets, their tier, dimensions and metrics, and whether this organization collects them |
| `GET /api/v1/analytics/query?dataset=&from=&to=&granularity=&group_by=` | `analytics:read` (`analytics:content` for `dns.blocked_domains`) | Rows of one dataset; the organization's total is always there; other cells under its k threshold are folded into `other` or dropped, and the answer says how many |
| `GET /api/v1/analytics/settings` | `analytics:read` | What is collected, since when, retention, k and the purpose members see |
| `GET /api/v1/analytics/coverage?from=&to=` | `analytics:read` | Devices expected and reporting, hours missing |
| `GET /api/v1/analytics/exports?dataset=&from=&to=` | `analytics:export` | Closed UTC days ready to download |
| `GET /api/v1/analytics/exports/{dataset}/{date}.csv` | `analytics:export` | One day as CSV (`text/csv`), hourly rows |
| `GET /api/v1/analytics/exports/{dataset}/{date}.parquet` | `analytics:export` | The same day as Parquet (`application/vnd.apache.parquet`): the CSV file's columns, `time` a UTC timestamp in milliseconds, ids and texts UTF-8, metrics 64-bit integers |

Datasets: `dns.queries`, `dns.blocks_by_list`, `dns.allow_overrides`,
`dns.blocked_domains` (only while the level is counts and domains, and
only domains at least `max(3, k/2)` people blocked, `k` when it is under 3), `dns.device` (only
with per-device data on) and `dns.filter_timeline`.

With connectivity on: `connectivity.activity` (devices and people active
per day), `connectivity.presence` (online device-hours, from the
coordinator's sessions), `connectivity.presence_device` (tier B, only with
per-device data on), `connectivity.sessions` (reconnects, replica changes,
offline gaps), `connectivity.paths` (peer-minutes direct and relayed,
dials), `connectivity.latency` (round-trip histogram of the transport),
`lock.compliance` (seconds with the connection lock in force and seconds
the tunnel was down under it) and `networks.switching`. Always kept, from
the coordinator alone: `control.health` (per replica and day: sessions,
syncs and their 50th/99th percentiles), `connect.outcomes` (connect and
lookup answers by kind), `rules.coverage` (pairs each rule allows, daily
snapshot), `explain.usage` (explain calls by verdict) and
`schedule.windows`.

With traffic on: `traffic.volume` (bytes and packets by scope, protocol
and direction), `traffic.served_ports` (new inbound flows by port; ports
above 1023 only when one rule names that single port), `filter.verdicts`
(admitted by rule, reply or exit, dropped by reason, gate peak), and,
only at the level with group pairs, `traffic.group_pairs` (tier C, needs
`analytics:content`: bytes and flows from a group to a peer group, judged
on both sides' people).

With policy on: `rules.hits` (new flows each rule admitted, tagged by the
coordinator) and `rules.denials` (dropped senders attributed to the rule
or reason that kept them out, the way explain decides; the pair is never
stored).

With exit nodes on: `exit.serving` (per exit node: seconds serving, bytes
each way, packets, refusals and the most users at once; shown only for an
exit node that served at least `k` users at once), `exit.use` (per group
and exit node: seconds, bytes, seconds the kill switch held traffic and
fallbacks to direct) and `exit.use_device` (tier B).

With inventory on: `inventory` (devices per facet: `os/linux`,
`os_version/linux 6`, `form/phone`, `arch/aarch64`, `version/0.1.0`,
`product/client`; a day's count is its busiest hour's),
`inventory.device` (tier B) and `stability` (process starts and crashes by
component and client version).

Always kept, from the coordinator alone: `exit.availability` (seconds each
approved exit node held a session), `posture.compliance` (per group and
check: devices meeting, failing, not reporting, stale and required; a
daily snapshot), `posture.device` and `posture.transitions` (tier B),
`enrollment.invites` (by target kind), `enrollment.registrations` (by how:
invite, approval invite, open link, provider; approvals with their time to
decide), `identity.sign_ins` (per provider), `directory.counts` (devices
and people per group, pending and revoked devices), `admin.requests` (by
outcome and time to decision), `admin.audit` (by action), `admin.calls`
(by call and result), `admin.notices` (delivered and missed by kind),
`api.usage` (per token, route and status class), `webhooks.deliveries`
(per webhook and event type), `api.tokens` (created, claimed, revoked,
expired), `policy.versions` (by what changed), `policy.impact_previews`,
`lock.coverage` (devices locked and exempt), `relay.usage` (per replica:
frames, bytes, clients, introductions, refusals), `relay.device` (tier B:
relayed bytes and frames per device) and `dns.list_health` (blocklist
refreshes by outcome). Daily files of datasets with a group dimension break
every group out; the organization total is the query without `group_by`.

`GET /api/v1/analytics/settings` also answers `connectivity`, `traffic`,
`policy`, `exit` and `inventory` with the time each took effect. Alerts (an owner's threshold
on one metric of one dataset, evaluated every 5 minutes) are managed in the
app; one firing sends the `analytics.alert` webhook event (identifiers only
unless the webhook asks for full details: then the alert's name and group
too) at most once per its cooldown. Every read and export
goes to the audit log; repeated reads of one dataset by one token within
10 minutes are one row. Errors: `422` with `range_out_of_retention`,
`dimension_not_allowed`, `granularity_not_allowed`, `invalid_range` or
`day_not_closed`; `403 forbidden` with `domain_off` or `tier_not_allowed`.

```sh
curl -s -H "Authorization: Bearer $TOKEN" \
  "https://join.example.com/api/v1/analytics/exports/dns.blocks_by_list/2026-12-21.csv"
curl -s -o inventory.parquet -H "Authorization: Bearer $TOKEN" \
  "https://join.example.com/api/v1/analytics/exports/inventory/2026-12-21.parquet"
duckdb -c "SELECT kind, devices FROM 'inventory.parquet' ORDER BY devices DESC"
```

## HR onboarding, end to end

An owner creates the HR platform's token (people admin; `invites:create`,
`users:read`; allowlisted to the platform's egress range):

```sh
acequia-coordinator token create rrhh-onboarding --as olga --role people-admin \
    --scope invites:create --scope users:read --allow 203.0.113.0/24
# aqt_...  (shown once)
export TOKEN=aqt_...
export API=https://join.acme.example/api/v1
```

1. HR registers Ana: one invite for a placeholder named after her, in the
   `devs` group, with HR's ticket as reference.

   ```sh
   curl -sS -X POST "$API/invites" \
     -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/json" \
     -H "Idempotency-Key: HR-2291" \
     -d '{
       "target": { "placeholder": { "name": "ana.gomez", "contact_email": "ana@acme.example" } },
       "groups": ["devs"],
       "uses": 1,
       "expires_in_days": 7,
       "external_ref": "HR-2291"
     }'
   ```

   ```json
   {
     "id": "5f0c...",
     "selector": "5f0c...",
     "link": "https://join.acme.example/invite#v=1&n=Acme&d=acme.example&...",
     "code": "aq-...",
     "qr": "https://join.acme.example/invite#v=1&...",
     "qr_fits": true,
     "expires_at": "2026-12-23T10:00:00Z",
     "invite": { "id": "5f0c...", "user": "9a1b...", "groups": ["77d0..."],
                 "max_uses": 1, "uses": 0, "state": "active",
                 "requires_approval": false,
                 "created_by_token": "rrhh-onboarding", "external_ref": "HR-2291" }
   }
   ```

   The link is in this answer only. Admins see the invite in the app as
   created by `rrhh-onboarding` with reference `HR-2291`.

2. HR hands the link over (personal email, welcome portal). Ana opens it
   and joins; her device belongs to `ana.gomez`, who joins `devs`.

3. HR checks the hire's state:

   ```sh
   curl -sS "$API/users?email=ana@acme.example" -H "Authorization: Bearer $TOKEN"
   ```

   ```json
   { "items": [ { "id": "9a1b...", "name": "ana.gomez", "placeholder": true,
                  "roles": [], "groups": ["77d0..."], "devices": 1,
                  "contact_email": "ana@acme.example",
                  "created_by_token": "rrhh-onboarding" } ],
     "next_cursor": null }
   ```

4. A retry of step 1 (a timeout, say) with the same key answers
   `409 idempotent_replay` with the invite id and no link.

Offboarding without SCIM: with `devices:revoke`, HR revokes the person's
devices (`GET /users/{id}` lists how many; `GET /devices` finds them,
`POST /devices/{id}/revoke` revokes each). With `users:write`,
`POST /users/{id}/suspend` takes all access away at once and keeps the
account, devices, groups and roles for `POST /users/{id}/reactivate`. The
last owner who is not suspended cannot be suspended (`409 last_owner`).

With an identity provider connected ([SCIM](../ops/scim.md)), people it
manages are suspended and reactivated there, and the people of a mapped group
change there: those calls answer `409 managed_by_scim`.

## Webhooks

Webhooks tell the organization's other systems what happens in the network
as it happens: signed HTTP `POST`s following
[Standard Webhooks](https://www.standardwebhooks.com/). Owners create,
change, switch, test, rotate and delete them in the app (or with
`acequia-coordinator webhook`); network admins and auditors read them;
tokens read them and their deliveries with `audit:read`. Tokens never
manage webhooks.

### Configuration

```toml
[webhooks]
# Signing secrets are sealed (ChaCha20-Poly1305) under this key in the
# database. Created on the first start when missing; every replica needs
# the same file (a replica with another key refuses to start).
key_file = "/var/lib/acequia-coordinator/integrations.key"
# Lets webhooks deliver to loopback and private addresses and over plain
# http://, for receivers inside the operator's network. Off by default.
allow_private_destinations = false
```

### URLs

- `https://` to a host whose every resolved address is public unicast, or
  `http(s)://` to a device of the organization's mesh
  (`<device>.<org domain>` or an address of its `/48`; the coordinator's
  host must be on the mesh to reach it).
- Refused: loopback, link-local (`169.254.169.254` included), private
  (RFC 1918), `100.64.0.0/10`, unique local addresses outside the
  organization's `/48`, multicast, unspecified, user info, fragments, and a
  URL another webhook of the organization uses. Names are resolved again
  for every attempt and the connection goes to the addresses just checked.
- Redirects are never followed (a `3xx` is a failed attempt); certificates
  are always verified; no proxy is used.

### Events

| Type | `data` |
|---|---|
| `device.pending_approval` | `device`, `user`, `invite?` |
| `device.approved`, `device.rejected` | `device`, `user`, `by` |
| `device.revoked` | `device`, `user`, `by`, `reason` (`admin`, `token`, `left`, `scim`) |
| `invite.created`, `invite.revoked` | `invite { id, selector, target, groups, external_ref? }`, `by` |
| `invite.used` | `invite`, `device`, `user` |
| `user.created`, `user.linked` | `user`, `by` |
| `user.suspended`, `user.reactivated` | `user`, `by`, `reason` (`admin`, `token`, `scim`: who decided it; the operator's command line is `admin`) |
| `scim.failing` | `provider`, `last_error` |
| `request.created` | `request { id, author, role, summary }` |
| `request.decided` | `request`, `decision` (`approved`, `rejected`, `withdrawn`, `expired`), `version?` |
| `posture.failing`, `posture.ok` | `device`, `user`, `checks` |
| `exit.down`, `exit.up` | `exit { device, name, region }`, `users_now` |
| `token.expiring` | `token { id, name }`, `expires_at` (7 days before) |
| `webhook.test` | empty; only from a test |

A webhook subscribes to some types or to all (types added later
included). Directory events carry `data.revision`, the directory revision
they happened at. `exit.*` and `posture.*` are emitted by the replica that
notices them, once per device and type within 5 minutes.

Each webhook chooses what its payloads carry:

- **Identifiers only** (`identifiers`, the default and the recommended
  choice): the event type, its time and ids (device, user, invite, request,
  token, group), enumerated values, counts and times. No names, emails,
  summaries, regions or references: the receiver reads what it needs with
  an API token (`GET /api/v1/users/{id}`, ...).
- **Full details** (`full`): names, summaries and references too.

No payload ever carries an underlay endpoint or any device address, a DNS
query name, a secret, an invite code or link, or policy text.

The payload layout is version 1 and frozen (docs/compatibility.md):
fields are never removed or renamed, but new fields and new event types
may appear, so receivers ignore fields and types they do not know.

```http
POST /hooks/acequia HTTP/1.1
content-type: application/json
user-agent: acequia-coordinator/0.1.0
webhook-id: msg_4x7qk2m3l5n6p7q8r9s2t3u4v5
webhook-timestamp: 1797240600
webhook-signature: v1,K5oZfzN95Z9UVu1EsfQmfVNQhnkZ2pj9o9NDN/H/pI4=

{"id":"evt_7vgryjoqzjwxh5prx2b6h2a73e","type":"invite.used",
 "timestamp":"2026-12-14T09:30:00Z","org":"acme.example",
 "data":{"invite":{"id":"88b6034eea54eb71846b910eee62ad2e"},
         "device":{"id":"5b0c1f7e0d2a4c6e8f1a3b5c7d9e1f20"},
         "user":{"id":"82d806a9d7f5e237164df8235e339606"},"revision":7}}
```

### Delivery

- At least once, unordered: deduplicate by `webhook-id` (the same on every
  attempt of one event to one webhook) and order directory events by
  `data.revision`.
- Events are written in the same transaction as the change that causes
  them: a change that fails emits nothing, a change that commits always
  emits. Workers on every replica claim due deliveries under a 60-second
  lease (`FOR UPDATE SKIP LOCKED` on Postgres), so two replicas never send
  the same attempt; at most 4 in flight per webhook and 64 per replica.
- Success is a `2xx` within 10 seconds. Attempts at 0 s, 5 s, 5 min,
  30 min, 2 h, 5 h, 10 h and 10 h (8 attempts, about 27 hours).
  `Retry-After` (seconds) on `429` and `503` waits longer, up to the next
  slot. `410 Gone` pauses the webhook and queues nothing more.
- No success for 3 days and at least 20 failed events pauses the webhook
  for failures: events keep queuing (at most 10 000, and 3 days old at
  most, oldest dropped first and counted) until an owner resumes it, which
  sends what is queued and what failed meanwhile ("Reactivar y reenviar").
  Owners hear when a webhook has failed for an hour and when it is paused.
  A webhook switched off queues nothing.
- The delivery log keeps, per delivery, the attempt, status code, duration,
  error (`timeout`, `connect`, `dns`, `tls`, `redirect`, `refused_address`,
  `body_too_large`) and the first KiB of the answer as text, for 30 days.
  Payloads are at most 256 KiB.

### Verifying a delivery

The secret (`whsec_` and base64) is shown once: when the webhook is made,
to its author after approval (within 24 hours), and on every rotation.
During the 24 hours after a rotation, `webhook-signature` carries the
signatures of both secrets, separated by a space; accept the delivery when
any `v1` signature verifies. Reject timestamps far from now (5 minutes) to
stop replays.

```python
import base64, hashlib, hmac, time

def verify(secret: str, headers: dict, body: bytes) -> bool:
    key = base64.b64decode(secret.removeprefix("whsec_"))
    msg_id = headers["webhook-id"]
    timestamp = headers["webhook-timestamp"]
    if abs(time.time() - int(timestamp)) > 300:
        return False
    signed = f"{msg_id}.{timestamp}.".encode() + body
    expected = base64.b64encode(hmac.new(key, signed, hashlib.sha256).digest())
    return any(
        hmac.compare_digest(expected, sig.removeprefix("v1,").encode())
        for sig in headers["webhook-signature"].split()
        if sig.startswith("v1,")
    )
```

Verify the raw body as received, before parsing it. The official Standard
Webhooks libraries (`standardwebhooks` for Python, JavaScript, Go, Rust and
others) verify the same headers with the same secret.

### Managing them

In the app (Admin, Integraciones, Webhooks), or as the server operator:

```sh
acequia-coordinator webhook create hr-events https://hr.acme.example/hooks/acequia \
    --as olga --event invite.used --event device.pending_approval
# whsec_...  (shown once)
acequia-coordinator webhook test hr-events
acequia-coordinator webhook list
acequia-coordinator webhook delete hr-events
```

`--full` asks for full details instead of identifiers only. With two or
more owners, creating a webhook or changing its URL, events or content in
the app is a change request another owner approves; switching it off,
rotating its secret, testing, retrying and deleting apply at once.
