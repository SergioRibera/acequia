# acequia: integrations (API tokens, webhooks, SCIM)

Status: proposal, 2026-12-16. Lets the organisation's other systems talk to
acequia without anyone opening the app: an HTTP admin API authenticated by
**API tokens**, signed **webhooks** that report what happens in the network,
and **SCIM 2.0 provisioning** from the identity provider. Implementation
order: tokens and the HTTP API, then webhooks, then SCIM.

Penpot: file **acequia**, page **10 Admin - Integraciones**
(<https://design.penpot.app/#/workspace?team-id=0934fdb1-9078-8011-8004-2106f834990c&file-id=b0f0dfde-066d-80eb-8009-165bf1b00b0b&page-id=deadeaac-9a3f-808f-8009-1a9ec0cc4c88>).
Every board is built from page 01 instances (Header, TabBar, NavRow,
DetailRow, PickerField, PickerRow, SelectCard, Segmented, Switch, Input,
Search, Chip, Banner, Toast, Dialog, InviteLink, SecretField, Checkbox,
Icon, Button) in the
semantic colours of `design/palette/tokens.json`, light and dark, tray
(360 by 600) and phone (390 by 844). Screen copy is Spanish like the rest
of the file; no text layer holds a character outside ASCII and Spanish
letters (checked on 2026-12-16: 0 of 1 445 layers on page 10, 0 of 900 on page 01). Roles, approvals and
notifications follow `design/policy-editor.md` section 3; invite links
follow `design/invites.md`.

This feature adds an HTTP surface to a product whose administration lives
in the app ("no web console"): the API is for machines, never a second UI.
Everything an API token can do, a person can do in the app, and every
change it makes shows in the same history with the token as author.

---

## 1. Where it lives and who sees it

- **Admin, Integraciones** (G01): a NavRow in the second Admin group,
  between Identidad and Federación. Leading icon `plug`. The value shows the worst state
  ("1 con fallos") or, when all is well, the number of active integrations.
- **Integraciones** (G02): three NavRows (Tokens de API, Webhooks with the
  `webhook` icon, Aprovisionamiento SCIM), a warning Banner when something
  fails, the owner-only setting "Admin de personas crea tokens" (a toggle
  NavRow under "Permisos de los administradores", off by default, with a
  sentence saying they only grant their own role's scopes and that turning
  it off ends their tokens), and the last integration-made changes.
- Elsewhere, integrations show where their effects land: an invite created
  by a token reads "Creada por el token rrhh-onboarding" (H02, H03), a user
  created through the API or SCIM names its origin (H04), a group whose
  members come from SCIM is read-only with "Lo gestiona Okta" (S12), and
  history entries name the token or the SCIM connection as author.

| Role | Integraciones row | Tokens | Webhooks | SCIM |
|---|---|---|---|---|
| Propietario | yes | see, create, approve, revoke | see, create, change, delete | connect, map, rotate, disconnect |
| Admin de personas | yes, SCIM only (G03, S11); tokens too when owners allow them (G05) | only when owners allow it (org setting, off by default; G02, G04): see, create and revoke their own Admin de personas tokens (K20, K21) | no | see status, mapping and events |
| Auditor | yes, all read-only | see, activity | see, deliveries | see status, mapping and events |
| Admin de red | yes, all read-only (G06) | see, activity (K22) | see, deliveries (W14) | see status |

Tokens and webhooks stay with owners because a token is a delegation of a
role and a webhook sends organisation data outside it; owners may let
people admins delegate their own role (decision 2 in section 8). People
admins see SCIM because its effects (new people, suspensions) are their
daily work; network admins read everything because exit and request
webhooks concern them.

## 2. Screens (page 10)

| Board | Content |
|---|---|
| G01 Admin - inicio con Integraciones | Admin home with the new row (list scrolled: Federación shows below) |
| G02 Integraciones | Hub: failing-webhook Banner, three entries, the owner-only setting "Admin de personas crea tokens" (off) with its explanation, recent integration activity |
| G03 Integraciones - Admin de personas | Read-only hub with only SCIM, and who sees what (Admin de red: "Ve todo, sin cambios") |
| G04 Integraciones - Admin de personas crea tokens | The owner turns the setting on; undo snackbar "Admin de personas crea tokens" |
| G05 Integraciones - Admin de personas con tokens | People admin's hub with the setting on: info Banner "Podés crear tokens" (own role only; SCIM read-only; webhooks stay with owners), Tokens de API ("1 tuyo") and SCIM |
| G06 Integraciones - Admin de red, solo lectura | Info Banner "Solo lectura" naming what the role sees and that owners manage it; the three entries and activity, no setting |
| K01 Tokens de API - vacío | Empty state with what a token is for; "a token is never Propietario and never approves" |
| K02 Tokens de API - lista | Activos (role, permissions count, creator, last use, expiry; "Vence en 6 días" chip), Por aprobar, Vencidos y revocados |
| K03 Nuevo token | Name, Rol PickerField, Permisos PickerField, Segmented expiry (30 días, 90 días, 365 días, Nunca vence; 90 selected), optional IP allowlist |
| K04 Rol del token | Single-select roles the creator may delegate; Propietario locked with the reason |
| K05 Permisos del token | Multi-select `resource:action` scopes in mono with a sentence each; scopes outside the role locked with the reason |
| K06 Token creado - se muestra una vez | Warning Banner, the token in a SecretField (`revealed`) with Copiar, role, permissions, expiry |
| K07 Token copiado | SecretField `copied` and snackbar "Token copiado. Se borra en 2 min" |
| K08 Token - detalle y actividad | Estado, Rol, Permisos, Creado por, Vence, IP permitidas; recent calls with status codes; Revocar |
| K09 Revocar token - confirmar | Destructive Dialog naming the consequence |
| K10 Token vencido | Danger Banner with the error the caller gets; "Crear uno igual" |
| K11 Token revocado | Who revoked it and the calls still arriving after revocation |
| K12 Token por aprobar - autor | Waiting for another owner; the token is shown once after approval |
| K13 Aprobar token - Propietario | Request with note, role, permissions, expiry, IPs and what the token can do; Rechazar, Aprobar |
| K14 Nuevo token - errores | Name taken, no permission chosen, invalid network |
| K15 Token aprobado - verlo una vez | Approved, one view available for 24 hours: SecretField `reveal` (prefix, masked rest, "Mostrar") replaces the bottom button |
| K16 Nuevo token - nunca vence, sin confirmar | Form scrolled to the expiry: "Nunca vence" selected, danger Banner "Este token no vence" (a leaked token works until someone revokes it; prefer an expiry; review and revoke it regularly), unchecked Checkbox "Entiendo que este token funciona hasta que alguien lo revoque", "Crear token" disabled |
| K17 Nuevo token - nunca vence, confirmado | Same with the Checkbox on and "Crear token" enabled |
| K18 Tokens de API - token sin vencimiento | K02 with `backup-nocturno` first in Activos, marked by the danger Chip "Sin vencimiento" |
| K19 Token sin vencimiento - detalle | Danger Banner, Estado Activo, Vence with the Chip "Sin vencimiento", role, permissions, creator, last use; "Revocar token" always present |
| K20 Nuevo token - Admin de personas | The form as a people admin: Rol read-only (Admin de personas, lock, "Un token nunca puede más que quien lo crea"), Permisos limited to the role |
| K21 Permisos del token - Admin de personas | Scope picker with `rules:write` and `audit:read` locked: "No es de tu rol" naming the role that has it |
| K22 Tokens de API - Admin de red, solo lectura | K02 with an info Banner "Solo lectura" and no "+" in the header; rows open read-only details |
| W01 Webhooks - vacío | Empty state |
| W02 Webhooks - lista | Name, event count, host, last delivery, "Fallando hace 2 h" or "Pausado", Switch per row |
| W03 Nuevo webhook | Name, URL, Eventos PickerField, Contenido Segmented (Solo identificadores, selected; Detalles completos) with "Recomendado" and what identifiers-only sends, active switch |
| W04 Eventos del webhook | Multi-select of event types with a sentence each |
| W05 Webhook creado - secreto una vez | Signing secret shown once in a SecretField, "Enviar una prueba" |
| W06 Webhook - detalle | URL with copy, active switch, events, Contenido ("Solo identificadores"), secret age, 24 h delivery count, rotate secret, delete, test |
| W07 Entregas | Filter chips; event, status code (200, 503, ERR), attempt and next retry |
| W08 Entrega - detalle | Estado "Reintentando", delivery id, attempt, response, next attempt, first KB of the response; "Reintentar ahora" |
| W09 Prueba entregada | Snackbar "Prueba entregada: 200 en 140 ms" |
| W10 Prueba fallida | Danger Banner with the cause (expired certificate; no redirects) |
| W11 Webhook pausado por fallos | Paused after 3 days of failures; "Reactivar y reenviar 142" |
| W12 Borrar webhook - confirmar | Destructive Dialog |
| W13 Nuevo webhook - errores | Name taken, URL refused, error snackbar with Reintentar |
| W14 Webhook - Admin de red, solo lectura | W06 with an info Banner "Solo lectura": Estado as a value, events, content, secret age and deliveries; no switch, rotate, delete or test |
| S01 SCIM - elegir proveedor | Okta, Microsoft Entra ID, Authentik, other SCIM 2.0 (Google Workspace removed, section 8) |
| S02 SCIM - qué se sincroniza | Personas and Grupos switches; on deactivation: Suspender or Revocar dispositivos; roles never come from the IdP |
| S03 SCIM - credenciales una vez | Base URL (InviteLink) and bearer token (SecretField) with copy, token shown once |
| S04 SCIM - esperando la primera llamada | Waiting state with what to check after 30 minutes |
| S05 SCIM - conectado | Estado, people count, mapped groups, deactivation behaviour, events, rotate, disconnect |
| S06 SCIM - mapeo de grupos | Each IdP group with the acequia group it maps to, "Sin asignar" or "No se sincroniza" |
| S07 SCIM - grupo de acequia para Finanzas | Single-select picker: create a group with the IdP name, existing groups, groups already mapped locked, do not sync |
| S08 SCIM - eventos recientes | Altas, group changes, bajas with what happened to devices, unassigned group, link to an existing account |
| S09 SCIM - error de conexión | 401 from the IdP's calls; nobody loses access meanwhile |
| S10 SCIM - desconectar | Destructive Dialog: nothing is deleted |
| S11 SCIM - Admin de personas, solo lectura | Status and events without actions |
| S12 Grupo gestionado por Okta | Group detail with members from the IdP and "Agregar personas" disabled |
| H01 Alta de una persona nueva - de punta a punta | Six steps from the HR platform to the joined device, plus offboarding |
| H02 Invitaciones - creada por la API | A05 with an invite created by a token |
| H03 Invitación - origen API | Creada por, Referencia externa, the link already handed over |
| H04 Persona provisional desde la API | Placeholder created by the API, its device, the `invite.used` delivery |

Phone (MI01 to MI10): hub (with the setting), token list (with
`backup-nocturno` and "Sin vencimiento"), new token (four expiry options),
token shown once, revoke, webhook deliveries, SCIM connected, group
mapping, SCIM credentials, and MI10 new token with "Nunca vence" (Banner,
unchecked acknowledgement, 48 px row, "Crear token" disabled). Dark (DI01
to DI10): hub (with the setting), token shown once, deliveries, SCIM
connected, new token, revoke, group mapping, phone token list and SCIM
credentials, and DI10 new token with "Nunca vence" acknowledged.

## 3. Interaction decisions

- **Secrets are shown once, in a SecretField, and copied as sensitive.**
  API tokens, SCIM tokens and webhook signing secrets follow the invite
  rule: shown on the screen that creates them, never again. The SecretField
  (page 01) leads with the `key` icon; `revealed` shows the value cut by a
  fade with Copiar, `copied` confirms, `reveal` shows only the prefix and a
  masked rest with "Mostrar" (the one claim after approval, K15), and
  `masked` shows the prefix with "Ya se mostró". The mask is drawn as dots,
  not characters. URLs (webhook URL, SCIM base URL) stay in InviteLink.
  Copy goes through `istmo-clipboard` `CopyText::sensitive(..).clear_after`
  with the invite's 120 seconds, so it stays out of clipboard history and
  cloud sync where the OS allows. Leaving the screen asks nothing; the
  Banner already said it is the only chance, and "Ya lo guardé" is the exit.
- **Choose, don't type.** Role and scopes are pickers (K04, K05); events
  are a picker (W04); the IdP and the acequia group for each IdP group are
  pickers (S01, S07). Free text is left for names, URLs and networks.
- **Delegation never widens.** The role picker lists only roles the creator
  may delegate (owners: every role but Propietario; people admins, when
  owners allow it: Admin de personas); the scope picker lists the role's
  scopes and locks the rest with the reason.
- **Expansions wait, reductions apply.** Creating a token, creating a
  webhook or changing its URL or events, connecting SCIM, changing the
  deactivation behaviour or mapping an IdP group to an existing acequia
  group are change requests when the owners' role has two or more members
  (policy-editor 3.2). Revoking a token, pausing or deleting a webhook,
  rotating a secret and disconnecting SCIM apply at once, because they
  only take power away.
- **An approved token is claimed by its author.** The secret does not exist
  until the author opens K15 after approval: it is generated then, shown
  once, and the approver never sees it. Unclaimed after 24 hours, the
  token is revoked and the author asks again.
- **A token that never expires is a deliberate, visible choice.** "Nunca
  vence" is the fourth expiry segment, never the default. Choosing it shows
  a danger Banner (a leaked token works until someone revokes it; prefer an
  expiry; review and revoke it regularly) and a Checkbox that must be
  checked before "Crear token" enables (K16, K17); the app sends
  `acknowledge_no_expiry` only then. Lists put the danger Chip "Sin
  vencimiento" where the expiry goes (K18), the detail repeats the Banner
  and the Chip, and "Revocar token" is always on the detail (K19).
- **People admins' tokens are bounded by their role.** With the owner
  setting on (G04), a people admin's form shows the role read-only (K20)
  and the scope picker locks every scope outside Admin de personas with
  "No es de tu rol" and the role that has it (K21).
- **Read-only roles see an explanation, not missing buttons.** Admin de
  red and Auditor get an info Banner "Solo lectura" saying what they see
  and that owners manage it; create, revoke, test, rotate, pause and delete
  are absent, not disabled (G06, K22, W14).
- **Webhook content defaults to identifiers.** W03 asks "Contenido" with a
  Segmented, "Solo identificadores" first and selected, the helper saying
  it is recommended, what it sends and that the receiver reads details
  with an API token; W06 shows it as a detail row.
- **State is a chip with a word.** Vencido, Revocado, Por aprobar, Vence en
  6 días, Sin vencimiento, Fallando hace 2 h, Pausado, Reintentando, Sin
  conexión, Esperando. DetailRow `badge` (green, check) is used only for good states
  (Activo, Conectado); other states use a Chip in a detail row (proposed
  `DetailRow` Kind `chip`, see 7).
- **Status codes are columns.** Activity and delivery rows lead with a
  44 px code tile in mono (`201`, `403`, `503`, `ERR`) on success or
  danger subtle colours, so a column of failures reads at a glance.
- **Nothing breaks when an integration breaks.** A failing webhook or SCIM
  connection never changes access: SCIM errors leave people as they were
  (S09), webhook failures only queue events.

## 4. HR onboarding, end to end (H01 to H04)

1. HR registers Ana as a new hire. Its platform calls
   `POST /api/v1/invites` with the token `rrhh-onboarding` (Admin de
   personas; `invites:create`, `users:read`), an `Idempotency-Key`, and:
   `target: { placeholder: { name: "ana.gomez", contact_email: "ana@acme.example" } }`,
   `groups: ["devs"]`, `uses: 1`, `expires_in_days: 7`,
   `external_ref: "HR-2291"`.
2. The coordinator creates the placeholder and the invite in one
   transaction and answers `201` with `id`, `selector`, `link` (HTTPS
   spelling when `invite.web_host` is set, else `acequia://join?...`),
   `expires_at`, and `Cache-Control: no-store`. The link is in this response
   only; the database keeps the verifier, as for every invite.
3. HR hands the link over (personal email, welcome portal). Admins see the
   invite in Invitaciones as "Creada por el token rrhh-onboarding" (H02);
   its detail says the link was already delivered and cannot be shown again
   (H03).
4. Ana opens the link and joins (page 08, J01 to J04, or O6 when the
   invite requires approval).
5. Webhooks report it: `invite.used` (and `device.pending_approval` when
   approval is required) to `rrhh-plataforma`; HR closes the task. H04
   shows the placeholder, its device and the delivery.
6. With SCIM connected, when Okta creates Ana's account acequia links it to
   the placeholder whose `contact_email` matches, unclaimed and created by
   an owner or a people-admin token: devices and groups stay (S08 "ya
   existía"). Without SCIM, Ana stays a placeholder until she signs in with
   a provider.

Offboarding: Okta deactivates Ana, SCIM suspends (or revokes) her devices,
`user.suspended` goes out. Without SCIM, HR calls
`POST /api/v1/users/{id}/suspend` with a token holding `users:write`.

Idempotency: a retried `POST /invites` with the same key and body inside 24
hours returns `409 idempotent_replay` with the invite id and no link, since
the secret is never stored; HR revokes and creates again if it lost the
first answer.

---

## 5. Implementation contract

Names are proposals; shapes and rules are the contract. Two surfaces:

- **HTTP API** (`/api/v1`, `/scim/v2`) on the coordinator's existing web
  endpoint (`[web] listen`, served behind the organisation's TLS reverse
  proxy at `[web] public_url`, `hyper` HTTP/1 as for `/auth/callback` and
  `/invite`). Off unless `[api] enabled = true` (and `[scim] enabled`).
  Client addresses for allowlists and logs come from the one forwarding
  header `[web] forwarded_header` names (`X-Forwarded-For` by default, or
  `Forwarded`) only when the peer is in `[web] trusted_proxies` (CIDRs);
  otherwise the socket address. The other header is never read. Every replica serves it; it is
  stateless over the shared database.
- **Admin API** over the authenticated control session (policy-editor
  9.2): what the app uses to manage tokens, webhooks and SCIM. Tokens
  cannot call it.

### 5.1 Entities and fields

| Entity | Fields | Notes |
|---|---|---|
| ApiToken | `id` (TokenId, `(OrgId, LocalId)`), `name` (1 to 64, `[a-z0-9-]`, unique per organisation among tokens not deleted), `role` (`network_admin` / `people_admin` / `auditor`), `scopes: BTreeSet<Scope>` (1 to 32, subset of the role's ceiling), `ip_allow: Vec<IpNet>` (0 to 16; empty = any), `created_by: UserId`, `created_at`, `lifetime` (30, 90 or 365 days after activation, or never with `acknowledge_no_expiry`), `claimed_at`, `expires_at` (`null` for tokens that never expire), `request: Option<RequestId>`, `approved_by`, `approved_at`, `claim_deadline` (approval + 24 h), `state` (`pending` / `unclaimed` / `active` / `expired` / `revoked`), `revoked_by`, `revoked_at`, `reason` (0 to 280), `last_used_at`, `last_used_from: Option<IpAddr>`, `verifier` (32 bytes) | Secret never stored. `last_used_*` written at most once a minute per token. Deleted from lists 90 days after expiry or revocation; activity stays for its own retention |
| Token string | `aqt_` + base32 (RFC 4648, lowercase, no padding) of selector (128-bit token id) + secret (160 bits) + 4-byte BLAKE3 checksum: 64 characters after the prefix | Verifier `derive_key("acequia 2026-12-16 api token verifier", secret)`, constant-time compare, unknown selector and wrong secret give the same `token_invalid`, as invites |
| Scope | `resource:action` from the table in 5.2 | Unknown scopes rejected on write; new scopes never added to existing tokens |
| TokenActivity | `token`, `at`, `method`, `route` (template, never the query), `status`, `error_code`, `object: Option<(kind, id)>`, `from: IpAddr`, `request_id` | Reads included. 90 days. Bodies and headers never stored |
| Webhook | `id`, `name` (1 to 64, unique), `url` (absolute, at most 2 048 bytes, rules in 5.5), `events: BTreeSet<EventType>` (1 to 32) or `all`, `content` (`identifiers` / `full`, default `identifiers`), `enabled`, `paused: Option<Pause>` (`manual` / `failing { since }` / `gone`), `secret`, `previous_secret` (valid 24 h after rotation), `secret_created_at`, `created_by`, `created_at`, `last_success_at`, `failing_since` | Secrets kept encrypted under `integrations.key` in the state directory (hardening of `org.key`), never in clear in the database or a dump; every replica needs the file |
| Event | `id` (`evt_` + 128-bit random, base32), `type: EventType`, `org`, `occurred_at`, `revision: Option<u64>` (directory revision for directory events), `data` (typed per 5.4) | Written in the same transaction as the change that causes it (outbox) |
| Delivery | `id` (= `webhook-id` header: `msg_` + event id hash per webhook), `webhook`, `event`, `attempt` (1 to 8), `state` (`pending` / `retrying` / `succeeded` / `failed` / `dropped`), `next_attempt_at`, `status: Option<u16>`, `duration_ms`, `error` (`timeout` / `connect` / `dns` / `tls` / `redirect` / `refused_address` / `body_too_large`), `response_excerpt` (first 1 KiB, text only, control characters stripped), `created_at` | 30 days |
| ScimConnection | `id`, `provider` (`okta` / `entra` / `authentik` / `generic`, display only), `verifier`, `previous_verifier` (valid 1 h after rotation), `sync_users`, `sync_groups`, `on_deactivate` (`suspend` / `revoke`), `state` (`waiting` / `connected` / `failing` / `disconnected`), `created_by`, `created_at`, `last_call_at`, `last_success_at`, `last_error: Option<(status, code, at)>` | One per organisation in v1. Token `aqs_`, same encoding as `aqt_`, verifier context `"acequia 2026-12-16 scim token verifier"` |
| ScimGroup | `connection`, `external_id`, `display_name`, `members` (IdP user ids), `target` (`unassigned` / `ignored` / `group(GroupId)`) | A group of acequia maps from at most one IdP group |
| ScimEvent | `connection`, `at`, `kind` (`user_created` / `user_updated` / `user_suspended` / `user_reactivated` / `user_revoked` / `user_linked` / `group_members` / `group_unassigned` / `rejected`), `subject`, `detail`, `devices_affected` | 90 days |
| User (added) | `external_id: Option<String>` (SCIM, 1 to 255), `managed_by: Option<ScimConnectionId>`, `suspended_at`, `contact_email: Option<String>` (placeholders only; set by an owner, a people admin or a token with `users:write` or `invites:create`) | A suspended user's devices are removed from every netmap and their sessions closed; records kept |
| Group (added) | `managed_by: Option<ScimConnectionId>` | Membership writes from the app or `/api/v1` are refused (`managed_by_scim`) |
| Invite (added) | `created_by_token: Option<TokenId>`, `external_ref` (0 to 128, printable ASCII) | Shown in H02 and H03 |
| Change (added) | `TokenCreate { name, role, scopes, ip_allow, expires_in }`, `WebhookCreate`, `WebhookUpdate { url?, events? }`, `ScimConnect { provider, sync, on_deactivate }`, `ScimSetDeactivation`, `ScimMap { external_id, target }` | Go through `changes.*` and approvals like rule changes (policy-editor 3.2, 9.1) |

### 5.2 Scopes and role ceilings

| Scope | Allows | Admin de personas | Admin de red | Auditor |
|---|---|---|---|---|
| `invites:read` | List and read invites (never links) | yes | no | yes |
| `invites:create` | Create invites, receive the link once | yes | no | no |
| `invites:revoke` | Revoke invites | yes | no | no |
| `users:read` | Users, placeholders, their groups and devices | yes | yes | yes |
| `users:write` | Create placeholders, set `contact_email`, suspend, reactivate | yes | no | no |
| `groups:read` | Groups and members | yes | yes | yes |
| `groups:write` | Change members of groups not managed by SCIM | yes | no | no |
| `devices:read` | Devices, state, posture summary | yes | yes | yes |
| `devices:approve` | Approve or reject pending devices | yes | no | no |
| `devices:revoke` | Revoke devices | yes | no | no |
| `rules:read` | Rules, history, `access.explain` | yes | yes | yes |
| `rules:write` | Submit rule changes (`changes.submit`) | no | yes | no |
| `dns:write` | Submit DNS filtering changes | no | yes | no |
| `audit:read` | Integration activity, deliveries, SCIM events | no | no | yes |

A token's writes that need approval (rules, DNS, and people changes once
policy-editor open question 1 decides so) become change requests with the
token as author; humans approve. No scope approves requests, assigns roles
or manages integrations.

### 5.3 HTTP API (v1)

`Authorization: Bearer aqt_...` on every call. JSON bodies; errors are
`application/problem+json` (RFC 9457) with `type`, `title`, `status`,
`code` and, for validation, `errors: [{ field, code }]`. Every response
carries `x-request-id`; responses holding a link or secret carry
`Cache-Control: no-store`.

| Call | Scope | Returns / does |
|---|---|---|
| `GET /api/v1/whoami` | any | Token name, role, scopes, `expires_at` |
| `GET /api/v1/invites?state=&cursor=` | `invites:read` | Invites with selector, target, groups, uses, expiry, `created_by`, `external_ref`; 50 per page |
| `POST /api/v1/invites` | `invites:create` | Body: `target` (`{ user }`, `{ placeholder: { name?, contact_email? } }` or `{ guest: {} }`), `groups` (ids or names, at most 20, only groups the role may assign), `uses` (1 to 1 000, or `null` for unlimited), `expires_in_days` (1 to 30, default 7), `requires_approval`, `external_ref`. `201` with `id`, `selector`, `link`, `expires_at`. `Idempotency-Key` honoured 24 h (replay: `409 idempotent_replay` with the id, no link) |
| `POST /api/v1/invites/{id}/revoke` | `invites:revoke` | `204` |
| `GET /api/v1/users`, `GET /api/v1/users/{id}` | `users:read` | Filter by `email`, `external_id`, `group` |
| `POST /api/v1/users/{id}/suspend`, `/reactivate` | `users:write` | `409 managed_by_scim` when SCIM owns the user; `409 last_owner` for the last owner |
| `GET /api/v1/groups`, `PUT /api/v1/groups/{id}/members` | `groups:read`, `groups:write` | `409 managed_by_scim` |
| `GET /api/v1/devices`, `POST /api/v1/devices/{id}/approve`, `/reject`, `/revoke` | `devices:*` | |
| `GET /api/v1/rules`, `GET /api/v1/history` | `rules:read` | As `rules.list` and `history.list` |
| `POST /api/v1/changes` | `rules:write` / `dns:write` | `201` with the version when applied, `202` with the request id when approval is needed; `409 stale_base` |
| `GET /api/v1/activity` | `audit:read` | Integration activity across tokens, webhooks and SCIM |

Errors: `401 token_missing`, `401 token_invalid`, `401 token_expired`,
`401 token_revoked`, `401 token_unclaimed`, `403 ip_not_allowed`,
`403 scope_missing` (names the scope), `404 not_found`, `409 conflict`
(`name_taken`, `managed_by_scim`, `last_owner`, `idempotent_replay`,
`stale_base`), `413 body_too_large` (64 KiB), `422 invalid`,
`429 rate_limited` with `Retry-After`, `503 unavailable` (database down;
nothing applied). A revoked or expired token is still recognised so its
callers get the precise code (K10, K11); after the 90-day retention it
becomes `token_invalid`.

Limits: 600 requests a minute per token (burst 60); 30 failed
authentications a minute per client address, then `429` for that address;
API disabled entirely answers `404` (no hint that it exists).

### 5.4 Webhook events and delivery

Format: Standard Webhooks. Headers `webhook-id` (delivery id, stable across
retries), `webhook-timestamp` (Unix seconds), `webhook-signature`
(`v1,<base64 HMAC-SHA256 of id.timestamp.body>`; two signatures during the
24 h after a rotation), `content-type: application/json`,
`user-agent: acequia-coordinator/<version>`. Body:
`{ "id": "evt_...", "type": "invite.used", "timestamp": "...", "org": "<domain>", "data": { ... } }`.
Secret `whsec_` + base64 of 32 random bytes.

| Type | `data` |
|---|---|
| `device.pending_approval` | `device { id, name, os }`, `user { id, name }`, `invite?` |
| `device.approved` / `device.rejected` | `device`, `user`, `by { kind: user / token, id, name }` |
| `device.revoked` | `device`, `user`, `by`, `reason` (`admin` / `scim` / `token`) |
| `invite.created` / `invite.used` / `invite.revoked` | `invite { id, selector, target, groups, external_ref? }`, `by`, `device?` (used) |
| `user.created` / `user.suspended` / `user.reactivated` / `user.linked` | `user { id, name, external_id? }`, `by` |
| `request.created` / `request.decided` | `request { id, author, role, summary }`, `decision?` (`approved` / `rejected` / `withdrawn` / `expired`), `version?` |
| `posture.failing` / `posture.ok` | `device`, `user`, `checks` |
| `exit.down` / `exit.up` | `exit { device, name, region }`, `users_now` |
| `token.expiring` | `token { id, name }`, `expires_at` (7 days before) |
| `scim.failing` | `provider`, `last_error` |
| `webhook.test` | empty; only from "Enviar una prueba" |

The table is the full-details shape. With `content = identifiers` (the
default, decision 9) the coordinator strips every name before signing:
`name` on devices, users, groups, tokens and `by`; `invite.selector` and
`invite.external_ref`; `request.summary`; `exit.name` and `exit.region`.
What stays is the event type, its time, ids (an invite's target user and
groups keep their ids), enumerated values (`kind`, `reason`, `decision`,
`role`), counts, times and `revision`. The same `invite.used`, identifiers
only and then full details:

```json
{ "id": "evt_7vgryjoqzjwxh5prx2b6h2a73e", "type": "invite.used",
  "timestamp": "2026-12-14T09:30:00Z", "org": "acme.example",
  "data": { "invite": { "id": "88b6034eea54eb71846b910eee62ad2e" },
            "device": { "id": "5b0c1f7e0d2a4c6e8f1a3b5c7d9e1f20" },
            "user": { "id": "82d806a9d7f5e237164df8235e339606" },
            "revision": 7 } }
```

```json
{ "id": "evt_7vgryjoqzjwxh5prx2b6h2a73e", "type": "invite.used",
  "timestamp": "2026-12-14T09:30:00Z", "org": "acme.example",
  "data": { "invite": { "id": "88b6034eea54eb71846b910eee62ad2e",
                        "selector": "aq-rs3bbeap",
                        "external_ref": "HR-2291" },
            "device": { "id": "5b0c1f7e0d2a4c6e8f1a3b5c7d9e1f20", "name": "ana-laptop" },
            "user": { "id": "82d806a9d7f5e237164df8235e339606", "name": "ana.gomez" },
            "revision": 7 } }
```

The receiver of the first reads names with an API token
(`GET /api/v1/users/{id}`, `GET /api/v1/devices`), so it needs `users:read`
or `devices:read`, never the webhook. `docs/api/README.md` documents both
shapes for integrators.

Never in a payload: underlay endpoints or any device address, DNS query
names, secrets, invite links, policy source text.

Delivery:

- At least once, unordered; consumers deduplicate by `webhook-id` and
  order directory events by `data.revision`.
- Success is a `2xx` within 10 seconds. Attempts at 0, 5 s, 5 min, 30 min,
  2 h, 5 h, 10 h and 10 h (8 attempts, about 27 hours); `Retry-After` on
  `429` and `503` is honoured up to the next slot. `3xx` is a failure
  (redirects are not followed). `410 Gone` pauses the webhook (`gone`).
- Pause for failures: no success for 3 days and at least 20 failed events
  sets `paused = failing`; events keep queuing (at most 10 000 or 3 days,
  oldest dropped first, counted) and "Reactivar y reenviar" sends them in
  order (W11). A manual pause (Switch, W02) does not queue.
- Workers run on every replica and claim due deliveries with
  `FOR UPDATE SKIP LOCKED` on Postgres (a leased `UPDATE ... RETURNING` on
  SQLite), lease 60 s; at most 4 in flight per webhook, 64 per replica.
- Runtime events (`exit.down`, `posture.failing`) are emitted by the
  replica that detects them and deduplicated per subject and type inside a
  5-minute window.

### 5.5 SCIM 2.0

Base URL `<public_url>/scim/v2`; bearer `aqs_...`. Resources: `/Users`,
`/Groups`, `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`.
Supported: `GET` with `filter` `eq` on `userName`, `externalId`, `id` and
`displayName`, `startIndex`/`count` (at most 200); `POST`; `PUT`; `PATCH`
(`add`, `remove`, `replace`, including `members` and `active`); `DELETE`.
Not supported (advertised as such): bulk, sort, ETags, password change.
1 200 requests a minute per connection.

- **Users.** `userName` (email form, unique), `externalId`, `name`,
  `displayName`, `emails[primary]`, `active`. On `POST` acequia links
  instead of creating, in this order: a user with the same `externalId`; a
  user whose provider-verified email equals `userName`; an unclaimed
  placeholder whose `contact_email` equals it (claimed in place, keeps
  devices, groups and pending invites). Each link is a `user_linked` event.
- **Deactivation.** `active: false` or `DELETE` applies `on_deactivate`:
  `suspend` (devices out of every netmap, sessions closed, records kept,
  `active: true` restores them) or `revoke` (devices and pending invites
  revoked; reactivation restores the user only). The last owner is never
  suspended or revoked (`409`, `rejected` event); other owners are, and
  keep their role.
- **Groups.** IdP groups arrive `unassigned`; their people are created
  without the group. Mapping (S06, S07) to an existing group or to a new
  group with the IdP name sets `managed_by` and replaces its members with
  the IdP's; unmapping keeps the current members and clears `managed_by`.
  `ignored` groups are never shown again in the mapping list unless asked.
- **Roles never come from SCIM.**
- **Every SCIM write** bumps the directory revision like any directory
  change, so netmaps follow through the normal delta path.
- **Errors** follow RFC 7644 (`scimType`): `uniqueness` (`userName` taken
  by an unlinkable user), `invalidFilter`, `invalidValue`, `mutability`
  (writing `id`), `tooMany`. `401` for a wrong or rotated-out token puts
  the connection in `failing` after 5 consecutive failures or 2 hours
  without a success following one (S09).

### 5.6 URL rules for webhooks (validation, coordinator authoritative)

- `https://` to a host whose every resolved address is public unicast, or
  `http://` / `https://` to a name under one of the organisation's mesh
  domains or an address of its `/48` (delivered over the mesh, since the
  coordinator is a member).
- Refused: loopback, link-local (including `169.254.169.254`), RFC 1918,
  `100.64.0.0/10`, ULA outside the organisation's `/48`, multicast,
  unspecified, userinfo in the URL, fragments. Names are resolved for each
  attempt and the connection goes to the checked address (no DNS
  rebinding); certificate verification is never disabled.
- Same URL may be used by at most one webhook per organisation.

### 5.7 Admin API (control session)

| Call | Roles | Returns / does |
|---|---|---|
| `integrations.summary()` | owner, people admin (SCIM part, tokens part when allowed), auditor, network admin | States for G01, G02, G05, G06; owners also get the `people_admins_create_tokens` setting |
| `integrations.set_people_admins_create_tokens(bool)` | owner | Immediate; turning it off revokes the tokens people admins created; history entry (G02, G04) |
| `tokens.list(state?)` / `tokens.get(id)` / `tokens.activity(id, cursor)` | owner, auditor, network admin; people admin (own tokens, when allowed) | 50 per page; `expires_at: null` marks a token that never expires (K18, K19) |
| `tokens.delegable()` | owner; people admin when allowed | Roles and per-role scopes the caller may delegate (K04, K05; people admin: Admin de personas only, K20, K21) |
| `changes.submit(TokenCreate, ...)` | owner; people admin when allowed | Applies returning `{ token, secret }` once, or creates a request; a lifetime of never without `acknowledge_no_expiry` is `422 invalid` |
| `tokens.claim(id)` | the author, once, before `claim_deadline` | Generates and returns the secret (K15) |
| `tokens.revoke(id, reason?)` | owner; people admin (tokens they created) | Immediate; `token.revoked` history entry |
| `webhooks.list()` / `webhooks.get(id)` / `webhooks.deliveries(id, filter, cursor)` / `webhooks.delivery(id)` | owner, auditor, network admin | `get` includes `content` (W06, W14) |
| `changes.submit(WebhookCreate / WebhookUpdate)` | owner | Returns the secret once when applied directly; when approved, the author sees it once like a token |
| `webhooks.set_enabled(id, bool)` / `webhooks.rotate_secret(id)` / `webhooks.delete(id)` / `webhooks.test(id)` / `webhooks.retry(delivery)` / `webhooks.resume(id)` | owner | `test` waits up to 10 s and returns status and duration (W09, W10) |
| `scim.get()` / `scim.groups(query, cursor)` / `scim.events(filter, cursor)` | owner, people admin, auditor; network admin `scim.get()` only | |
| `changes.submit(ScimConnect / ScimSetDeactivation / ScimMap)` | owner | `ScimConnect` returns base URL and token once |
| `scim.rotate()` / `scim.disconnect()` | owner | Immediate |

### 5.8 Notifications and events to the app

| Event | Who | Channel | Title / body (ES) | Actions |
|---|---|---|---|---|
| Token or webhook request awaiting approval | other owners | OS | "Solicitud de token" / "Sergio pide un token Admin de red: terraform-red." | "Revisar" |
| Token approved | author | OS if closed, snackbar otherwise | "Marta aprobó terraform-red" / "Podés verlo una vez en las próximas 24 horas." | "Ver token" |
| Token expires in 7 days | creator, owners | OS once | "rrhh-onboarding vence en 7 días" | "Ver" |
| Webhook failing for 1 hour | owners | OS once per failing period | "alertas-ops falla" / "Responde 503 desde hace 1 hora." | "Ver entregas" |
| Webhook paused | owners | OS | "alertas-ops pausado" / "Falló durante 3 días; los eventos se guardan." | "Ver" |
| SCIM failing | owners, people admins | OS once per failing period | "Okta no se conecta" / "Hace 2 horas que sus llamadas fallan." | "Ver" |
| Created, copied, revoked, test result | actor | snackbar | "Token copiado. Se borra en 2 min", "Prueba entregada: 200 en 140 ms" | "Ver" / "Reintentar" |

istmo channel `integrations` (default importance); ids `token:<id>`,
`webhook:<id>`, `scim:<org>`; deep links `acequia://integrations/...`.
Coordinator to app: `AdminEvent::{TokenRequested, TokenApproved,
TokenExpiring, WebhookFailing, WebhookPaused, ScimFailing,
IntegrationsChanged}` over the control session to the devices of people
who can act, as in policy-editor 9.3.

### 5.9 Audit

- History entries (one per applied change, approver and request as for
  rules): token created, claimed, revoked, expired; webhook created,
  changed, paused, resumed, secret rotated, deleted; SCIM connected,
  deactivation behaviour changed, group mapped or unmapped, token rotated,
  disconnected.
- Changes made through the API carry `author = Token(id)` and
  `on_behalf_of = created_by`; the history row reads "rrhh-onboarding
  (token de Sergio)". SCIM changes carry `author = Scim(connection)`.
- Token activity (5.1) logs every call, reads included, with the route
  template and the client address; `Authorization` headers, bodies and
  query strings are never logged, and secrets never appear in tracing at
  any level.
- Auditor reads everything above; nobody can edit or delete it before its
  retention ends.

### 5.10 Permissions summary

| Action | Owner | People admin | Network admin | Auditor | Token |
|---|---|---|---|---|---|
| See Integraciones | yes | SCIM only (and tokens when allowed) | read-only | yes | no |
| Create, revoke tokens | yes | own role, when owners allow it | no | no | no |
| See tokens and their activity | yes | when owners allow them to create | yes | yes | no |
| Approve token or webhook requests | other owners | no | no | no | no |
| Create, change, delete webhooks; test, retry | yes | no | no | no | no |
| Connect, map, rotate, disconnect SCIM | yes | no | no | no | no |
| Read activity, deliveries, SCIM events | yes | SCIM events | token activity, deliveries | yes | `audit:read` |
| Call `/api/v1` | no | no | no | no | per scopes |

### 5.11 Limits and timing

- 50 tokens in `pending`, `unclaimed` or `active` per organisation; 20
  webhooks; 1 SCIM connection; 2 000 mapped IdP groups.
- Token expiry 30, 90 (default) or 365 days, or never (acknowledged;
  owners are notified); claim window 24 hours; `token.expiring` 7 days
  before.
- Webhook timeout 10 s, 8 attempts over about 27 hours, pause after 3 days,
  delivery log 30 days, response excerpt 1 KiB, payload at most 256 KiB.
- SCIM: page size 200, rotation grace 1 hour, events 90 days.
- Retention: token activity 90 days; revoked and expired tokens listed 90
  days.

## 6. Error states (screens)

| Situation | Where | What the person sees |
|---|---|---|
| Name taken, no scope, bad network | K14, W13 | Field errors under each field; primary stays enabled and re-validates |
| Create failed (coordinator unreachable) | W13 | Error snackbar with "Reintentar"; the form keeps its values |
| Token expired / revoked, still called | K10, K11 | The exact error the caller gets and the calls still arriving |
| Approval pending, rejected, unclaimed | K12, K15 | Banner with who decides and what happens next; rejected uses P16 |
| Webhook failing, paused, test failed | G02, W07, W08, W10, W11 | Banner with cause, code column, next retry, "Reintentar ahora", "Reactivar y reenviar" |
| SCIM waiting, failing, unmapped group | S04, S09, S08 | What to check, last good call, "nobody loses access", "Revisar" chip |
| Read-only role | G03, S11, G06, K22, W14 | Info Banner "Solo lectura" naming who can change it; no create, revoke, test, rotate or delete actions |
| Token without expiry not acknowledged | K16, MI10 | Danger Banner and unchecked Checkbox; "Crear token" disabled until it is checked |

## 7. Component notes

New patterns on page 10 built from library pieces, candidates for page 01:

- **ListRow**: lead tile (36 px, `sunken` or `accent-subtle`, nested Icon),
  title 14/600 (or 13/500 mono), one or two 12/400 lines, optional Chip row,
  trailing chevron or Switch. The same row already exists detached on A05.
- **DetailRow Kind `chip`**: label plus a Chip, for states that are not
  good (Vencido, Por aprobar, Reintentando, Sin conexión); `badge` stays for
  good states.
- **StatusCode tile**: 44 by 24, radius 6, 12/600 mono, success or danger
  subtle.
- **SecretField** (page 01, done): `Theme` light/dark by `State`
  revealed/hover/focus/pressed/copied/reveal/masked. Nested Icon `key`,
  value in 12 px mono cut by a fade, trailing Copiar / Copiado / Mostrar /
  "Ya se mostró"; the mask is ten 5 px dots in the text colour. Used for
  every token and secret on page 10 (K06, K07, K15, W05, S03, MI04, MI09,
  DI02, DI09); InviteLink stays for URLs.
- **Icon** glyphs `plug` and `webhook` (page 01, done; muted, light and
  dark, same stroke and path naming as the rest of the set). `plug` leads
  the Integraciones row (G01), `webhook` the Webhooks row and webhook
  rows (G02, G04, G06, W01, W02, MI01, DI01); `activity` stays for event
  and delivery rows.
- **Segmented** (page 01): every variant has a hidden fourth segment
  ("segment / Cuarto") a copy can show, plus `Selected = Cuarto` for light
  and dark; the expiry control uses four segments, the webhook content
  control two (the third and fourth hidden).
- **Acknowledgement row**: Checkbox plus a 13 px sentence (15 px and 48 px
  tall on phones), built in place on K16, K17, MI10 and DI10; a candidate
  for page 01 if another flow needs it.

## 8. Decisions (2026-12-16; were open questions)

1. **Exposure.** `/api/v1` and `/scim/v2` are off by default
   (`[api] enabled`, `[scim] enabled`) and, when on, served on the `[web]`
   endpoint behind the organisation's TLS proxy. Nothing is public unless
   the proxy routes it; public exposure is the operator's choice, combined
   with per-token IP allowlists (checked against the client address the
   trusted proxies forward, `[web] trusted_proxies`).
2. **People admins and tokens.** Owners may let people admins create
   tokens: organisation setting `people_admins_create_tokens`, changed by
   owners only, off by default. When on, people admins create tokens of
   their own role only (scopes within Admin de personas, never above it),
   with the approval rules of their role (a request when the role has two
   or more members), see them and revoke the ones they created. Turning it
   off ends the tokens people admins created. Screens: G02, G04, G05, K20,
   K21.
3. **Admin de red sees Integraciones read-only**: tokens (list, detail,
   activity), webhooks (list, deliveries) and SCIM status; it creates,
   changes and revokes nothing. Screens: G06, K22, W14 (SCIM as S11).
4. Still open: whether SCIM may suspend an owner who is not the last one.
5. **One SCIM connection (one IdP) per organisation** in v1.
6. **Google Workspace is dropped for now**: nothing Google-specific is
   built; S01 lists Okta, Microsoft Entra ID, Authentik and other SCIM 2.0.
7. Still open: whether a `contact_email` link needs confirmation in S08.
8. **Claim window**: 24 hours after approval, author only.
9. **Per-webhook content** ("Contenido" in W03 and W06): **identifiers
   only** (default, recommended): the event type, its time and ids
   (device, user, request, invite, token, group), enumerated values,
   counts and times, with no names, emails, summaries, regions or
   references, the receiver reading details with an API token; or **full
   details** (names included). Neither ever carries addresses, endpoints,
   secrets or invite links. Changing it is a webhook change (a request
   when owners need approval). Screens: W03, W06; payloads in 5.4.
10. **Icons and SecretField**: `plug` and `webhook` are in the Icon family
    and SecretField is a page 01 component (section 7); page 10 uses them.
11. Still open: full management or view-only on phones.
12. **Lifetimes**: 30, 90 (default) or 365 days, the cap for expiring
    tokens, or **never**. A token that never expires needs an explicit
    acknowledgement in the create request (`acknowledge_no_expiry`), is
    marked in lists, details and the history ("never expires"), can be
    revoked at any time, and its creation notifies the owners
    (`AdminEvent::TokenWithoutExpiry`). Screens: K03, K16 to K19, MI02,
    MI10, DI08, DI10.
