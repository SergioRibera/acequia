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
| `rules:read` | Rules, history, requests | yes | yes | yes |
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
| `GET /api/v1/history?before=` | `rules:read` | Policy versions |
| `GET /api/v1/requests?mailbox=` | `rules:read` | Change requests (`mine`, `to_approve`, `closed`) |
| `POST /api/v1/changes` | `rules:write` / `dns:write` | `201` applied, `202` requested |
| `GET /api/v1/activity?before=` | `audit:read` | Calls of every token |
| `GET /api/v1/audit?before=` | `audit:read` | Admin actions that are not policy versions |

Ids are the 32 hexadecimal digits of an entity's id; times are RFC 3339 in
UTC. Listings answer `{ "items": [...], "next_cursor": "..." | null }`; pass
`next_cursor` back as `cursor` (or `before`).

`POST /api/v1/changes` takes `rule_enable`, `rule_delete`, `undo`,
`dns_profile` and `dns_allowed_domains` in this version; creating and
editing rules stays in the app.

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
| 409 | `name_taken`, `last_owner`, `idempotent_replay` (with `id`), `stale_base`, `conflict` |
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
`POST /devices/{id}/revoke` revokes each). Suspending a person
(`/users/{id}/suspend`) arrives with SCIM provisioning.
