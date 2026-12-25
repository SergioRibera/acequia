# acequia: visual access-rule editor (admin)

Status: proposal, revised 2026-12-15 with the answers to the first round of
open questions. Extends the approved UI/UX (`design/UX.md`, screens A13 to
A17) so admins configure access, approvals, exit nodes, shares and DNS
filtering entirely from the app: no Cedar, no text, no code.

Penpot: file **acequia**, page **07 Admin - Reglas de acceso**
(<https://design.penpot.app/#/workspace?team-id=0934fdb1-9078-8011-8004-2106f834990c&file-id=b0f0dfde-066d-80eb-8009-165bf1b00b0b&page-id=deadeaac-9a3f-808f-8009-1948b8371fec>).
The first rule boards on page 04 (A13 to A16) were superseded by this page
and removed on 2026-12-15, when pages 00 to 06 also lost every decorative
glyph and gained the picker components (section 6). The new boards reuse the library components (Header, TabBar, Search,
Chip, Switch, Button, Input, Banner, EmptyState, Toast, Avatar) and the light
semantic colours of `design/palette/tokens.json`. Icons are the outline set
the file already uses (check, x, ban, alert, info, chevrons, plus, clock,
globe, shield, user, users, laptop, server, lock, disk, filter, building,
send, network). Screen copy is Spanish like the rest of the file; English
strings are in [Copy](#7-copy). No decorative characters (arrows, middle
dots, check marks, ellipsis, emoji) appear in any text layer: direction is
an icon or the words "puede acceder a", state is an icon plus a word.

---

## 1. Rules and policies

A **rule** is what the admin sees and edits: one card in the list, one
on/off switch, one entry in history, one approval. It compiles to **one or
more Cedar policies** that all carry the rule's `@rule("<id>")` annotation:
one per pair of subject and target and per protocol, so every policy stays
on the compiler's unconditional fast path. Admins never see policies; the
coordinator stores and versions the Cedar text, and the app reads it back
as rules. Policies outside the canonical subset (hand-written text) show as
read-only **advanced rules**.

## 2. Analysis and engine decision

### 2.1 What the admin needs to say

| Need | Example |
|---|---|
| Who may open connections to what | devs puede acceder a build-servers |
| Protocol and ports | SSH, HTTPS, 8000-8100 |
| Several subjects or targets, exceptions | devs y qa, excepto interns |
| A hard "never" | contratistas nunca llegan a prod-db |
| Each person to their own devices | Toda la organización puede acceder a sus propios dispositivos |
| Internet through an exit node | viajeros salen a internet por exit-fra |
| Partner resources | devs puede acceder a build-servers de cliente.example |
| Time windows | lunes a viernes, 8:00 a 20:00, Buenos Aires |
| Device posture | solo con disco cifrado y sistema al día |
| DNS filtering per group | devs filtra DNS con el perfil Estricto |
| On/off | desactivar una regla sin borrarla |

### 2.2 Decision: keep Cedar

Cedar stays the engine and the stored format. Every item above maps onto
Cedar plus acequia annotations that the compiler already handles the same
way it handles `@protocol` and `@ports` today. No item needs a different
engine; three need schema or compiler work, listed below with exactly what
changes. Replacing Cedar would only pay off for ordered or prioritised
rules or port-scoped partial denies, and the design has neither.

### 2.3 Canonical Cedar for a rule

| Rule part | Cedar emitted |
|---|---|
| Identity and text | `@rule("<id>")`, `@name("...")`, `@description("...")` on every policy of the rule |
| On/off | `@enabled("false")` when off; absent means on |
| One subject, one target | scopes only: `principal in X`, `resource in Y` (`==` for a device, nothing for the organization) |
| n subjects by m targets | n by m policies sharing `@rule`; never `when { a \|\| b }` |
| TCP and UDP ports | one policy per protocol, sharing `@rule` |
| Exceptions | `unless { principal in E1 \|\| principal in E2 }` |
| Block | `forbid`, same scopes, no `@protocol` / `@ports` |
| Own devices | `when { principal has owner && resource has owner && resource.owner == principal.owner }` plus `@target("own-devices")` |
| Exit node | action `use_exit` instead of `connect`, resource the exit node device |
| Time window | `@schedule("mon-fri 08:00-20:00 America/Argentina/Buenos_Aires")` |
| Posture | `@requires("os-current, disk-encrypted")` |

### 2.4 Own devices: `owner` attribute

Schema: `entity Device in [User, Group, Org] { owner?: User };` (devices
without an owner, such as servers registered by invite to a placeholder,
simply never match). The coordinator fills `owner` from the directory.

Compiler: the condition above would make the policy conditional, and the
per-pair answer cache keys pairs by which named entities each device is in;
"same owner" is a relation between the two devices, not a property of
either, so the cache would be wrong. The compiler therefore recognises the
exact emitted pattern (marked by `@target("own-devices")`) and resolves it
as a scope relation: for a node, candidates are the other devices of its
owner, read from the index's member rows of that user (O(devices of the
owner)). A hand-written policy that uses `owner` in any other way stays
conditional and its cache key gains a "same owner" bit per pair. The
`Policy::reference` oracle evaluates the attribute through Cedar with real
entity attributes, so the property tests keep checking the shortcut.

### 2.5 On/off

`@enabled("false")` keeps the policy in the stored text and in the parsed
set for display, history and diffs; `Policy::parse` leaves it out of the
compiled sets and shapes. Turning a rule on or off is a change like any
other: one version, one review, one approval when the role needs it. The
switch on the card (approved A13) stays.

### 2.6 Time windows

Two ways to express them, and the one chosen:

- As Cedar context (`context.now`, datetime extension) in `when` clauses:
  every such policy becomes conditional, so every pair it covers is asked
  of Cedar, and the answer depends on the moment, so it cannot be cached
  per signature. Netmaps would still have to be recomputed when a window
  opens or closes, because nodes enforce precomputed rules. Rejected.
- As the `@schedule` annotation (chosen): the compiler takes an "active
  set" of policies, the enabled policies whose schedule contains the
  revision's instant. Cedar never sees time; the fast path stays.

Coordinator: netmaps are a function of committed revisions, so the instant
must be part of the revision. `orgs` gains `schedule_epoch` (Unix seconds).
Every replica computes the next boundary of any enabled schedule (time zone
database, DST included) and, at that instant, runs
`UPDATE orgs SET revision = revision + 1, schedule_epoch = $t WHERE schedule_epoch < $t`;
one replica wins, the change log records `policy` changes for the rules
whose activity flips, and nodes get deltas. Peers removed when a window
closes are torn down like any removed peer (the UI says so in P07). The
coordinator clock is authoritative; node clocks do not matter. Check access
evaluates the active set at the chosen instant.

### 2.7 Device posture

Checks in the first set, all booleans or versions the client service can
read without extra privileges on each OS:

| Check | Meaning | Sources |
|---|---|---|
| `os-current` | updated within 30 days (45 on Windows, 90 for a phone's patch level) | Windows Update API, macOS softwareupdate history, distro package manager metadata, Android security patch level, iOS version |
| `disk-encrypted` | system volume encrypted | BitLocker, FileVault, LUKS on the root device, mobile always-on encryption |
| `screen-lock` | lock with password, PIN or biometrics | OS policy APIs, Android KeyguardManager, iOS LAContext |
| `firewall` | OS firewall on (computers only) | Windows Firewall, macOS ALF, nftables/firewalld |
| `client-version` | acequia at or above a minimum | the client itself |

Engine, same reasoning as time: posture as Cedar attributes in `when`
clauses would make policies conditional; posture has few classes (five
checks), so the signature cache could absorb it, but the simpler and faster
form is the `@requires` annotation. The compiler keeps a posture index
(device to satisfied checks) and narrows a policy's principal set to the
devices that satisfy all its required checks before pairing. Posture
applies to WHO only (the device that opens the connection).

Control protocol (v1 has not shipped, so messages change in place):

- `ServerMessage::PostureRequired { checks, interval }`: the coordinator
  asks each node only for the checks some enabled rule could apply to it
  (data minimisation).
- `ClientMessage::Posture(PostureReport { checks: Vec<(Check, Value)>, collected_at })`:
  sent at connect, every `interval` (1 hour) and on local change.
- `Netmap.own_posture`: the node's own compliance as the coordinator sees
  it, so the app can explain a block offline (P28).

Coordinator: the last report per device is stored (`device_posture`,
needed so every replica computes the same netmap); a revision is bumped
only when a device's compliance class changes, not on every report.
Staleness: a report older than 24 hours (configurable) counts as failing
every check; an hourly sweep turns stale devices non-compliant through the
same revision bump. Trust model: reports are produced by the privileged
`acequia-service` (desktop) or the app (mobile) and are **self-reported**:
a modified client can lie. The UI says "Lo informó el dispositivo". Later,
platform attestation (Apple managed device attestation, Android key
attestation and Play Integrity, TPM on Windows and Linux) can mark checks
as verified; a rule can then require verified posture.

What a member sees: the coordinator answers `ExplainSelf { target }` with
the unmet checks of the rule that would give them access, and nothing else
about the policy (P28).

### 2.8 Exit nodes

Schema: `action use_exit appliesTo { principal: Device, resource: Device };`.
An exit-node rule is a normal rule whose target is "Internet por
<exit node>"; it compiles to `use_exit` policies. The compiler returns, per
node, the exit nodes it may use (and the exit node gets the reverse as
inbound rules for forwarding). Devices advertise themselves as exit nodes;
a network admin approves the advertisement (through the approval workflow
when the role has more than one member). Table `exit_nodes (org, device,
advertised_at, approved_by, approved_at)`.

### 2.9 Federation

Imported shares are resources owned by the partner organization (`Group`
ids carry their `OrgId`), so a rule granting access to them is a normal
permit; the card and picker show a partner badge with the partner domain.
What the organization exports is not a rule: shares live in their own
**Compartidos** screen and table (`shares`, later phase per
`docs/design.md`).

### 2.10 Changes summary

`acequia-policy`:

- Schema: `owner?: User` on `Device`; action `use_exit`.
- `Policy::parse`: annotations `@rule`, `@name`, `@description`,
  `@enabled`, `@target`, `@schedule`, `@requires`; disabled policies out
  of the compiled sets.
- Compiler: active set per instant, posture index and principal
  narrowing, own-devices relation, `use_exit` views.
- New `rules` module: `Rule` and `Selector` with `emit` and `recognise`,
  round-trip property test against `Policy::reference`.
- `Compiler::explain(from, to, port, at)` returning verdict, deciding and
  overridden rules, membership paths, unmet schedule and posture.
- `Compiler::impact(candidate)` returning gained and lost pairs, affected
  nodes, largest outbound view (with the measured snapshot cap warning).

Coordinator:

- Migration 0003: `policies.author`, `policies.summary`,
  `policies.request` (the change request that produced the version);
  `orgs.schedule_epoch`; tables `change_requests`, `roles`,
  `role_members`, `device_posture`, `exit_nodes`, `dns_profiles`,
  `dns_profile_lists`, `group_dns_profile`, `group_allowed_domains`.
- `set_policy(source, base_version)` with a typed stale-base error.
- Change requests, roles and notifications (section 3).
- Control messages: posture (2.7), `AdminEvent` for notifications,
  `ExplainSelf`.

Migration of existing Cedar text: recognised policies become rules (ids
written back as `@rule` on the next version); the rest are advanced rules.

## 3. Roles and approvals

### 3.1 Roles

| Role | Sees | Changes | Approves |
|---|---|---|---|
| Propietario | everything | everything, including roles and organization settings | any change request |
| Admin de red | everything | rules (create, edit, on/off, delete), exit nodes, shares, DNS filtering | requests of other network admins |
| Admin de personas | users, groups, invitations, devices, rules read-only | users, groups, invitations, device approvals | requests of other people admins |
| Auditor | everything, history, check access | nothing | nothing |

A person may hold several roles. Only owners assign roles; there is always
at least one owner. When there are two or more owners, role changes are
change requests too.

### 3.2 When a change needs approval

- A change needs approval when the role that makes it has **more than one
  member**. The approver is any other member of that role or an owner;
  nobody approves their own request.
- With one member the change applies directly, still after Review.
- It applies to every change of access: creating, editing, deleting a rule,
  flipping its switch, DNS filtering changes, exit-node approvals, shares,
  undo and restore from history.
- **One change per request, one request per version.** A request holds a
  single rule change (or a single DNS, exit-node or share change); bundles
  are not allowed. History and requests line up one to one.

### 3.3 Request lifecycle

1. Author edits (or flips a switch) and reaches Review: diff, impact,
   examples.
2. The primary action reads "Enviar para aprobación". Pressing it (or
   flipping a switch on the list) opens a modal on desktop (P12) or a
   bottom sheet on mobile (MP12): what will happen, who can approve, an
   optional note.
3. The card shows the pending state: amber border, a "Pendiente: activar"
   (or editar, borrar) chip, the switch disabled in its current position.
   The live network is unchanged.
4. Approvers get a notification and a badge (3.4); the request appears in
   Solicitudes (P13).
5. The approver opens it (P14): note, rule card, diff, impact recomputed on
   the current version. "Aprobar y aplicar" applies it as a new version;
   "Rechazar" asks for an optional reason.
6. The author gets the result (P16). Rejected requests can be edited and
   sent again as a new request.
7. Requests expire after 7 days; the author can withdraw while pending.

### 3.4 Notifications

Two channels, never both for the same event on the same device:

- **OS notification** through `istmo-notifications` when the person must
  act or loses something while the app may be closed.
- **Snackbar** (floating, section 6) for feedback on something the person
  just did in the app, or for an event that arrives while the relevant
  screen is open (then the OS notification is suppressed).

Plus two passive signals: the Admin tab badge counts the requests the
viewer can approve (same badge as A02), and the tray icon shows "needs
attention" while any wait.

| Event | Who | Channel | Title / body (ES) | Actions |
|---|---|---|---|---|
| Change request awaiting your approval | other members of the role, owners | OS | "Solicitud de cambio" / "Sergio pide activar una regla: viajeros puede acceder a Internet por exit-fra." | "Revisar" (opens P14), "Más tarde" (snooze 1 h) |
| Your request approved | author | OS if the app is closed, snackbar otherwise | "Solicitud aprobada" / "Marta aprobó tu cambio. Ya está aplicado como v17." | "Ver" |
| Your request rejected | author | OS if closed, snackbar otherwise | "Solicitud rechazada" / "Marta rechazó tu cambio: Prefiero abrir solo 8080." | "Ver" (opens P16) |
| Your request became stale | author | OS | "Tu solicitud quedó desactualizada" / "La regla cambió en v16. Actualizala para que se pueda aprobar." | "Actualizar" |
| Request expired | author | snackbar at next open | "Venció tu solicitud de cambio" | "Ver" |
| Posture blocks access | the device's user, on that device | OS, once per check and day | "Falta un requisito" / "Sin disco cifrado no podés acceder a build-servers." | "Cómo resolverlo" (opens P28) |
| Posture fixed | same | snackbar | "Ya cumplís los requisitos" | none |
| Access revoked (rule change removed a peer the person used in the last 24 h) | the device's user | OS | "Cambió tu acceso" / "Ya no podés acceder a prod-db-1." | "Ver detalles" |
| Schedule closes with open connections | the device's user | OS, 5 minutes before | "Tu acceso termina a las 20:00" / "Las conexiones a build-servers se cortan en 5 minutos." | none |
| Exit node down while in use | users of that exit node | OS | "exit-fra no responde" / "Tu tráfico a internet sale directo hasta que vuelva." | "Elegir otro" |
| Exit node down | network admins | OS, after 5 minutes down | "exit-fra sin conexión" / "9 dispositivos lo estaban usando." | "Ver" (opens P24) |
| Exit node advertised | network admins | OS | "Nuevo exit node para aprobar" / "mia-gw-01 ofrece salir a internet como exit-mia." | "Revisar" |
| Change applied / request sent / rule turned on directly | actor | snackbar | "Regla aplicada como v17" / "Solicitud enviada a Marta" | "Deshacer" / "Ver" |

`istmo-notifications` mapping: one channel per category declared in
`istmo.toml` (`[[app.notification_channel]]`): `approvals` (default
importance), `access` (high: posture, revoked, schedule end),
`infrastructure` (exit nodes). Notification ids are stable per subject so
updates replace instead of stacking: `request:<id>`, `posture:<device>`,
`access:<device>`, `exit:<device>`. Buttons are `Action::button` with a
URL (`acequia://requests/<id>`, `acequia://posture`, `acequia://exit-nodes`)
so taps arrive as deep links; "Más tarde" is `Action::snooze` (one hour).
Where a platform lacks buttons the plugin simulates them; on Linux without
the portal, taps while the app is closed are lost, so the badge and the
tray state remain the source of truth. A resolved event (request decided,
posture fixed, exit node back) removes its notification by id. Approving
from the notification itself is not offered: approval always shows the
impact first.

Delivery: the coordinator sends `AdminEvent` (approvals, exit nodes) and
`AccessEvent` (posture, revoked, schedule end) over the control session to
the affected person's devices only; the desktop service forwards them to the
app over istmo IPC, and the app (or the mobile tunnel) shows them.

### 3.5 Stale requests and conflicts

A request records its base version. When the approver opens it:

- Same base: approve as is.
- Newer versions changed **other** rules: the request is rebased
  automatically and the impact recomputed; approve as usual.
- A newer version changed **the same rule**: the request is "Desactualizada"
  (P15). It cannot be approved; the approver can reject it or ask the author
  to update it, which reopens the editor on the current rule with the
  requested change applied on top.
- Two pending requests on the same rule: the second one shows a warning
  "Hay otra solicitud pendiente para esta regla"; approving one makes the
  other stale.
- If the role drops to one member while requests are pending, they stay
  pending; the remaining member may approve others' requests and may
  withdraw and apply their own directly.

## 4. Interaction design

### 4.1 Mental model

- **Everything is closed by default.** Each rule opens a path: QUIÉN puede
  acceder a QUÉ, en PUERTOS, CUÁNDO, con REQUISITOS. Replies always flow
  back.
- **Block and allow.** Allow: green tag with check icon "Permite", white
  card. Block: solid red tag with ban icon "Bloquea", red-tinted card.
  Blocks are listed first ("Bloqueos, siempre ganan"), allows after
  ("Permisos, el orden no importa"). No ordering or priority.
- **Direction** is the chevron icon between subject and target chips (as
  in approved A13) and the words "puede acceder a" in sentences.
- **Targets have types** with their own chip: group or device (grey),
  "Sus propios dispositivos" (user icon), "Internet por exit-fra" (globe,
  blue), partner resources (building icon, amber, partner domain).
- **DNS filtering** uses the same card shape: devs, chevron, profile
  (blue "Filtra DNS" tag).
- **Every card has its on/off switch**; a pending change shows amber.

### 4.2 Building blocks

| Block | Behaviour |
|---|---|
| Effect | Segmented "Permitir / Bloquear". Block hides ports, schedule stays (a block can be timed), posture is hidden (blocks apply to every device). |
| Quién | Chips plus "Agregar"; "Excepto" adds red-outlined exception chips. Helper with live counts. |
| Requisitos del dispositivo | Value field opening P08; devices only report what a rule asks for, so no count of who meets it. |
| Puede acceder a | Chips plus "Agregar"; picker P05 with sections Atajos (Sus propios dispositivos, Toda la organización), Internet por un exit node, Otras organizaciones grouped by partner. |
| Puertos | Value field opening P06: presets (SSH 22, HTTPS 443, HTTP 80, RDP 3389, VNC 5900, SMB 445, PostgreSQL 5432, MySQL 3306, DNS 53, Ping) and custom TCP/UDP ranges. |
| Cuándo | Value field opening P07: "Siempre / Solo en horario", day toggles, from/to, time zone (organization default), "Activa ahora" status with the next change. |
| En palabras | Generated sentence of the whole rule. |
| Rule card | Tag, count, switch; subject chips, chevron, target chips; ports; clock line for schedule; shield line for requirements; pending chip; description. States: on, off, pending, error, advanced, overridden (dimmed), selected. |
| Impact panel | Ganan acceso, Pierden acceso, Reciben una actualización, Más peers en un equipo. |
| Diff | Field name with two columns "Antes" and "Ahora"; no plus or minus signs. |
| Verdict | Icon plus title plus body: Permitido (check, green), Bloqueado por una regla (ban, red), No permitido ahora (clock or shield, amber). |

### 4.3 Flows

**F1 Create a rule** (P01, P03, P04 to P08, P10 or P12): "+" in the header
or a template (P02) opens the editor; fill Quién, Requisitos, Puede acceder
a, Puertos, Cuándo; "Revisar cambios"; Review; "Aplicar" (one member) or
"Enviar para aprobación" (more than one).

**F2 Turn a rule on or off** (P01, MP12): flip the switch. One member: a
compact review of the impact opens and applies on confirm. More than one:
the approval sheet opens directly with the impact in its text; on send, the
card turns pending.

**F3 Edit or delete**: tap a card, edit, Review with the field diff; delete
lives at the bottom of the editor and goes through Review ("12 dispositivos
pierden acceso").

**F4 Block** (P11): Review lists who loses access, who is connected now, and
the allows it overrides ("Gana sobre").

**F5 Approve** (P13, P14, P15, P16): notification, Solicitudes, request
detail, approve or reject; stale handling per 3.5.

**F6 Check access** (P17, P18, P19): pick devices, optional port and
moment ("Ahora" by default). Verdict, deciding rules and membership path;
for schedules and posture, each condition with its state ("Fuera de
horario", "No cumple: disco sin cifrar", "Cumple: sistema al día").

**F7 History** (P20, P21): one version per change with author, approver,
note and impact; "Deshacer este cambio" and "Volver a vN" go through Review
and approval like any change.

**F8 Roles** (P22, P23): owners assign people to roles; the role detail
shows members, what the role can do and whether approval is active.

**F9 Exit nodes** (P24): pending advertisements to review, active exit
nodes with health (online, latency, devices using it, rules using it).

**F10 Shares** (P25): what the organization offers to partners
("Ofrecemos") and what it receives ("Recibimos"), each with its switch and
pending state.

**F11 DNS filtering per group** (P26): group, profile, lists, always-allowed
domains, multi-group rule.

**F12 Device posture** (P27 admin, P28 and MP28 member): per-device check
list with "Cumple" or "No cumple" and the report age; the member sees what
is missing and how to fix it, with "Comprobar ahora".

**F13 Read-only** (P29): auditors see cards with the state as text instead
of a switch.

### 4.4 Decisions

- Review before every change of access; approval on top when the role has
  more than one member.
- Switch stays on the card (approved on the old A13, now P01); flipping it starts F2.
- Editor, pickers and review hide the tab bar and use a sticky action bar
  (approved on the old A14, now P03).
- Search first in every picker, at most 20 results, counts on every row.
- Time and posture are conditions of a rule, shown as their own lines on the
  card, never hidden in the description.

### 4.5 Validation and errors (P09)

| Case | Message (ES) |
|---|---|
| Quién empty | Elegí al menos un grupo, persona o dispositivo. |
| Target deleted | El grupo qa ya no existe. Quitalo o elegí otro. |
| Port out of range | 70000 no es un puerto: van de 1 a 65535. |
| Reversed range | El rango va de menor a mayor, por ejemplo 8000-8100. |
| Ping with ports | Ping no usa puertos. |
| Empty schedule | Elegí al menos un día. |
| Hours reversed | Para horarios que cruzan la medianoche, elegí Hasta al día siguiente. |
| No effect (warning) | Esta regla no cambiaría nada. La regla admins a toda la organización ya permite todo esto. |
| Overridden (warning) | Un bloqueo ya cubre esto: contratistas bloquea prod-db. |
| No device meets the requirements (warning) | Ningún dispositivo de devs cumple hoy estos requisitos. |
| Peer budget (warning) | ci-mac-mini tendría 2400 peers; un teléfono recibe hasta unos 1900. |
| Offline coordinator | No hay conexión con el coordinador. No se aplicó nada; tu borrador queda guardado. |

### 4.6 Mobile

Same screens full screen (390 by 844): 48 px targets, 15 to 16 px body,
pickers as full-height stack screens, approval as a bottom sheet with a
grabber and room for the home indicator, member tab bar on member screens.

## 5. Screen inventory

Page **07 Admin - Reglas de acceso**. Desktop tray, 360 by 600:

| Board | Content |
|---|---|
| P01 Reglas - lista | Check access, Solicitudes (2), search; block card, scheduled allow, pending exit-node rule with posture; floating snackbar "Solicitud enviada a Marta" |
| P02 Reglas - vacío | Empty state, templates including "Cada persona a sus propios dispositivos" |
| P03 Regla - editor | Effect, Quién, Requisitos, Puede acceder a, Puertos, Cuándo with "Activa ahora", summary |
| P04 Selector - quién | Search, type filters, results with counts, Toda la organización |
| P05 Selector - puede acceder a | Sus propios dispositivos, organization, exit nodes, partner section with badge |
| P06 Selector - puertos | Presets and custom ranges |
| P07 Selector - horario | Days, hours, time zone, active-now card |
| P08 Selector - requisitos del dispositivo | Five checks with switches, the oldest version allowed when the version is asked for, staleness note |
| P09 Regla - errores | Field errors and "no effect" warning |
| P10 Revisar cambios | Diff, impact, examples, direct apply (one member) |
| P11 Revisar cambios - pierden acceso | Block review, losses, "Gana sobre", send for approval |
| P12 Enviar para aprobación | Modal with approver and optional note |
| P13 Solicitudes | Inbox: to approve, mine, closed; stale request |
| P14 Solicitud - revisar | Note, rule, Antes/Ahora diff, impact on current version, approve or reject |
| P15 Solicitud - desactualizada | Same rule changed: cannot approve, ask for update |
| P16 Mis solicitudes - rechazada | Floating snackbar, rejected verdict with reason, edit and resend |
| P17 Probar acceso - permitido | Verdict, deciding rule with schedule and posture met, membership path |
| P18 Probar acceso - bloqueado | Block wins, overridden allow |
| P19 Probar acceso - horario y requisitos | Moment picker, "No permitido ahora", each condition with its state |
| P20 Historial | One version per change, approver pills |
| P21 Historial - versión | Requested by, approved by, note, impact, undo or restore |
| P22 Roles | Four roles, member counts, approval pill |
| P23 Rol - Admin de red | Members, approval status, permissions |
| P24 Exit nodes | Pending advertisement, health of active exit nodes |
| P25 Compartidos | Offered shares with partner badge, switch and pending state |
| P26 Filtro DNS - grupo | DNS card with switch, profile lists, allowed domains |
| P27 Dispositivo - requisitos | Admin view of a device's posture |
| P28 Miembro - bloqueado por requisitos | Member view with how to fix and "Comprobar ahora" |
| P29 Reglas - solo lectura | Auditor view |
| P30 Regla avanzada | Hand-written policy, test, on/off, delete |

Mobile, 390 by 844: MP01 list (with partner rule and floating snackbar), MP03 editor with "Sus
propios dispositivos", MP05 target picker, MP10 review, MP12 approval bottom
sheet from the switch, MP14 approve request, MP19 check access with time and
posture, MP28 member blocked by posture.

Page 04: A13 to A16 (the first rule list, editor, editor error and check
access) were removed on 2026-12-15; P01, P03, P09 and P17 replace them and
the navigation map on page 02 points to page 07 ("P01 Reglas de acceso").

## 6. Component specs

The selection pieces are now library components on page 01 with every
behaviour variant (see "Selection components" below); the rest are still
proposed additions, built on page 07 from library instances plus detached
boards with the same geometry.

| Component | Spec |
|---|---|
| RuleCard (extended) | 328 wide, padding 12, gap 8, radius 10. Top row: EffectTag, count 12/400 `ink-subtle`, Switch. Second row: target chips with a 14 px chevron icon between subject and target. Ports 13/500. Condition lines: 14 px icon (clock, shieldCheck) plus 12/400 `ink-muted`. States: allow (border `border`), block (fill `danger-subtle`, border 1.5 `danger`), pending (border 1.5 `status-connecting`, Chip pending, Switch disabled), selected (border 1.5 `focus`), overridden (opacity 0.6), off (ports in `ink-subtle`). |
| EffectTag | padding 2 by 6/8, radius 6, 12 px icon plus 11/700 word. Allow `accent-subtle` / `accent-ink` check; Block `danger` / white ban; DNS `info-subtle` / `info` filter. |
| TargetChip | Chip geometry (26 high, radius 13, padding 10) with a 12 px icon: own devices (user, grey), exit node (globe, `info`), partner (building, `warning` on `warning-subtle`), exception (x, `danger` outline), broken (library Chip blocked). |
| ValueField | Label 13/500; field radius 8, border `border-strong`, 16 px leading icon, 14/400 value, trailing chevron; helper or status below. |
| Status | 8 px dot plus 12/600 text: `focus` and `success` when on, `border-strong` and `ink-muted` when off. Never colour alone. |
| Pill | padding 2 by 8, radius 6, 11/600: gain (`success-subtle`/`success`), loss (`danger-subtle`/`danger`), wait (`warning-subtle`/`warning`), info, neutral. |
| Diff | Field label 12/600; two equal columns radius 8: "ANTES" on `sunken`, "AHORA" on `accent-subtle`, label 10/700, value 13/500. |
| Verdict | padding 12, radius 10, 18 px icon plus 15/700 title, 13/400 body; success, danger or warning hues. |
| RequestCard | Card with Avatar, name 13/600, time 12/400, chevron; body 13/400; pills. Stale: border `status-connecting`. |
| ApprovalDialog / ApprovalSheet | padding 20, radius 14 (sheet 16 top, grabber 36 by 5), icon badge (send) plus 16/600 title, 14/400 body, approver row with Avatar, Input for the note, Cancelar and Enviar solicitud. Sheet adds 34 px bottom padding. |
| DayToggle | 36 high, radius 18; on `accent` with white 13/600, off `surface` with `border`. |
| ToggleRow | ResultRow with a type badge (success when on) and a Switch. |
| ActionBar | `surface`, top border, padding 12 by 16, optional info line above the buttons. |
| Snackbar (Toast, floating) | Overlay, never in the layout flow. Anchored 12 px above the top edge of the bottom bar (tab bar, or the action bar on screens without tabs) and above the home indicator on mobile; centred with 16 px side margins; max width 328 (tray) and 358 (phone), height 44, radius 10, shadow 0 6 20 at 28 % `ink`, z above content and below dialogs and sheets. Content: 16 px icon, message 13/500 (one line, two at most, then truncated), optional single action 13/600 in `accent` dark-theme colour (`#2DD4BF`) at the right with a 44 px hit area. Auto-dismiss: 4 s without action, 8 s with an action ("Deshacer", "Ver"); paused while hovered or focused, and while a screen reader is reading it; Esc or swipe dismisses. Queue: one at a time; a new one replaces the visible one when it supersedes it (same subject), otherwise waits; at most 3 queued, older ones dropped. It never covers primary actions: because it sits above the bottom bar, the bar's buttons stay reachable; when the keyboard is open it sits above the keyboard. Live region: polite. Boards: P01, P16, MP01. |

Dark theme comes from `semantic.dark` like D01 to D10.

### Selection components (page 01, added 2026-12-15)

Every form field that names something in the directory (groups, people,
devices, exit nodes, DNS profiles, roles, invite targets) is a picker, never
free text. Multi-select opens PickerRow `Mode=multi` (P04, P05, I03);
single-select opens PickerRow `Mode=single` (I02) or, for a short fixed set,
SelectCard (I01). The closed field is PickerField (chips of what is chosen,
count in the label row) or a NavRow `value` / DetailRow `link` when one value
is shown. Variants, all in `light` and `dark`:

| Component | Properties and states |
|---|---|
| Checkbox | Value off, on, mixed (indeterminate) by State default, hover, focus, pressed, disabled, error. 18 px, radius 4; focus is a 2 px `focus` ring. |
| Radio | Value off, on by the same six states. 18 px circle, 8 px dot. |
| PickerRow | Mode multi: default, hover, focus, pressed, selected, indeterminate, disabled. Mode single: default, hover, focus, pressed, selected, disabled. 56 high: control, 32 px type badge (group, person, device, exit node, DNS profile, role), title 14/600, subtitle 12/400 written as a phrase ("Grupo: 41 personas, 48 dispositivos"). Disabled rows say why and show a lock. |
| PickerField | State empty, filled, hover, focus, error, disabled, read-only, loading. Label row with the count at the right ("2 elegidos", "Opcional", "Ninguno elegido" in `danger`), field with Chip `input` instances and a chevron, helper below. |
| Chip | New State property (default, hover, focus, pressed, disabled) for `filter` and `filter-selected`, and the removable `input` kind (default, hover, focus, pressed, disabled, error for an entity that no longer exists). |
| SelectCard | Value off, on by State default, hover, focus, pressed, disabled: radio, title 14/600, description 12/400. |
| DetailRow | Kind text, copy, badge, link: label at the left, value at the right; the replacement for "label · value" metadata. |

States added to existing families: IconButton pressed; Switch hover, pressed,
loading; Input hover, read-only, loading; Search hover, disabled, loading;
NavRow State (default, hover, focus, pressed); PeerRow Interaction (default,
hover, focus, pressed); Segmented State (default, focus, disabled); RuleCard
focus and pending; Toast warning, loading and success-undo (snackbar with
"Deshacer").

## 7. Copy

English is the reference string; Spanish is what the Penpot boards show.

| Key | English | Spanish |
|---|---|---|
| rules.title | Access rules | Reglas de acceso |
| rules.search | Search rules, groups or people | Buscar reglas, grupos o personas |
| rules.requests | Requests ({n}) | Solicitudes ({n}) |
| rules.section.blocks | Blocks, always win | Bloqueos, siempre ganan |
| rules.section.allows | Allows, order does not matter | Permisos, el orden no importa |
| rule.tag.allow / block / dns | Allows / Blocks / Filters DNS | Permite / Bloquea / Filtra DNS |
| rule.reaches | can access | puede acceder a |
| rule.allTraffic | All traffic | Todo el tráfico |
| rule.pending.on / off / edit / delete | Pending: turn on / turn off / edit / delete | Pendiente: activar / desactivar / editar / borrar |
| target.own | Their own devices | Sus propios dispositivos |
| target.org | Whole organization | Toda la organización |
| target.exit | Internet through {exit} | Internet por {exit} |
| target.partnerSection | Other organizations | Otras organizaciones |
| target.exitSection | Internet through an exit node | Internet por un exit node |
| rules.empty.title | No rules yet | Todavía no hay reglas |
| rules.empty.body | Everything is closed: no device reaches another until a rule allows it. | Todo está cerrado: ningún dispositivo llega a otro hasta que una regla lo permita. |
| tpl.own | Each person to their own devices | Cada persona a sus propios dispositivos |
| tpl.admins | Admins to the whole network | Admins a toda la red |
| tpl.team | A team to its servers | Un equipo a sus servidores |
| editor.new / edit | New rule / Edit rule | Nueva regla / Editar regla |
| editor.allow / block | Allow / Block | Permitir / Bloquear |
| editor.who | Who | Quién |
| editor.except | Except | Excepto |
| editor.add | Add | Agregar |
| editor.requirements | Device requirements | Requisitos del dispositivo |
| editor.reaches | Can access | Puede acceder a |
| editor.ports | Ports | Puertos |
| editor.when | When | Cuándo |
| editor.plain | In plain words | En palabras |
| editor.test / review | Test / Review changes | Probar / Revisar cambios |
| picker.results | {k} of {n} results. Keep typing to narrow it down. | {k} de {n} resultados. Seguí escribiendo para acotar. |
| picker.done | Done, {n} chosen | Listo, {n} elegido |
| ports.all / choose | All traffic / Choose ports | Todo el tráfico / Elegir puertos |
| ports.helper | One port (8080), a range (8000-8100) or several separated by commas. | Un puerto (8080), un rango (8000-8100) o varios separados por coma. |
| ports.empty | If you leave it empty, all traffic | Si lo dejás vacío, todo el tráfico |
| when.always / schedule | Always / Only on a schedule | Siempre / Solo en horario |
| when.days / hours / from / to / tz | Days / Hours / From / To / Time zone | Días / Horas / Desde / Hasta / Zona horaria |
| when.activeNow | Active now | Activa ahora |
| when.activeUntil | Active now, until {time} | Activa ahora, hasta las {time} |
| when.endNote | When it ends, open connections are cut. | Al terminar, las conexiones abiertas se cortan. |
| posture.lead | Only devices that meet every checked requirement use this rule. | Solo los dispositivos que cumplen todos los requisitos marcados usan esta regla. |
| posture.os | System up to date | Sistema al día |
| posture.disk | Disk encrypted | Disco cifrado |
| posture.lock | Screen lock | Bloqueo de pantalla |
| posture.firewall | System firewall on | Firewall del sistema activo |
| posture.client | acequia version | Versión de acequia |
| posture.meets / fails | Meets / Does not meet | Cumple / No cumple |
| posture.stale | A report older than 24 hours counts as not meeting. | Un informe de más de 24 horas cuenta como que no cumple. |
| posture.selfReported | Reported by the device | Lo informó el dispositivo |
| review.title | Review changes | Revisar cambios |
| review.lead | Nothing has been applied yet. This is the network if you confirm. | Todavía no se aplicó nada. Así queda la red si confirmás. |
| review.gain / lose / update / peers | Gain access / Lose access / Get an update / Most peers on one device | Ganan acceso / Pierden acceso / Reciben una actualización / Más peers en un equipo |
| review.before / after | Before / Now | Antes / Ahora |
| review.winsOver | Wins over | Gana sobre |
| review.apply | Apply | Aplicar |
| review.send | Send for approval | Enviar para aprobación |
| review.single | You are the only person with the Network admin role: the change applies when you confirm. | Sos la única persona con el rol Admin de red: el cambio se aplica al confirmar. |
| approval.title | Send for approval | Enviar para aprobación |
| approval.body | There are {n} people with the {role} role. Your change applies when another one approves it; until then the rule stays as it is. | Hay {n} personas con el rol {role}. Tu cambio se aplica cuando otra lo apruebe; hasta entonces la regla sigue como está. |
| approval.approver | Can approve: {names} | Puede aprobar: {names} |
| approval.note | Note for the approver (optional) | Nota para quien aprueba (opcional) |
| approval.send / cancel | Send request / Cancel | Enviar solicitud / Cancelar |
| requests.title | Change requests | Solicitudes de cambio |
| requests.toApprove / mine / closed | To approve ({n}) / Mine ({n}) / Closed | Para aprobar ({n}) / Mías ({n}) / Cerradas |
| requests.rule | Each request is a single change. It is approved or rejected whole and expires after 7 days. | Cada solicitud es un solo cambio. Se aprueba o rechaza entera, y vence a los 7 días. |
| request.title | Request from {name} | Solicitud de {name} |
| request.ifApproved | What changes if you approve it | Qué cambia si la aprobás |
| request.computedOn | Computed on the current version, v{n}. | Calculado sobre la versión actual, v{n}. |
| request.approve / reject | Approve and apply / Reject | Aprobar y aplicar / Rechazar |
| request.stale.title | The rule changed since it was requested | La regla cambió desde que se pidió |
| request.stale.ask | Ask for an update | Pedir que la actualice |
| request.rejected | Rejected | Rechazada |
| request.reason | Reason | Motivo |
| request.resend | Edit and resend | Editar y reenviar |
| notify.request | {name} asks to {action} a rule: {rule} | {name} pide {action} una regla: {rule} |
| notify.approved / rejected | {name} approved your request / {name} rejected your request | {name} aprobó tu solicitud / {name} rechazó tu solicitud |
| check.title | Check access | Probar acceso |
| check.from / to / moment | From / To / Moment | Desde / Hacia / Momento |
| check.allowed | Allowed | Permitido |
| check.blockedRule | Blocked by a rule | Bloqueado por una regla |
| check.notNow | Not allowed now | No permitido ahora |
| check.outside | Outside the schedule: {schedule}. Back {next}. | Fuera de horario: {schedule}. Vuelve {next}. |
| check.overridden | Overridden by the block | Superada por el bloqueo |
| history.title | Rule history | Historial de reglas |
| history.note | One version per change. All are kept; going back creates a new version. | Una versión por cambio. Se guardan todas; volver atrás crea una versión nueva. |
| history.undo / restore | Undo this change / Go back to v{n} | Deshacer este cambio / Volver a v{n} |
| roles.title | Roles | Roles |
| roles.owner / network / people / auditor | Owner / Network admin / People admin / Auditor | Propietario / Admin de red / Admin de personas / Auditor |
| roles.approvalOn | Approval on | Aprobación activa |
| roles.approvalBody | With 2 or more people, every change is approved by another person in this role or an owner. Nobody approves their own changes. | Con 2 o más personas, cada cambio lo aprueba otra persona de este rol o un propietario. Nadie aprueba sus propios cambios. |
| exit.title | Exit nodes | Exit nodes |
| exit.lead | Devices that offer a way out to the internet. Who uses them is decided with rules. | Dispositivos que ofrecen salir a internet. Quién los usa se decide con reglas. |
| exit.online / offline | Online / Offline | En línea / Sin conexión |
| shares.title | Shares | Compartidos |
| shares.offer / receive | We offer / We receive | Ofrecemos / Recibimos |
| dns.multi | A device in several groups gets the sum of their filters. A domain allowed in any of its groups wins. | Si un dispositivo está en varios grupos recibe la suma de sus filtros. Un dominio permitido en cualquiera de sus grupos gana. |
| member.postureBlocked | You cannot access it for now | No podés acceder por ahora |
| member.fix | How to fix it | Cómo resolverlo |
| member.checkNow | Check now | Comprobar ahora |
| readonly.body | With the Auditor role you can view rules, check access and read the history. Changing rules needs the Network admin role. | Con el rol Auditor podés ver, probar acceso y leer el historial. Para cambiar reglas hace falta el rol Admin de red. |
| advanced.body | Uses conditions the visual editor does not show. You can test it, turn it on or off, or delete it; editing it needs the text. | Usa condiciones que el editor visual no muestra. Podés probarla, activarla, desactivarla o borrarla; para editarla hace falta el texto. |

## 8. Accessibility

- State is never colour alone: tags and verdicts carry an icon and a word,
  pending carries a chip, status dots carry text, diffs carry "Antes" and
  "Ahora" labels.
- Accessible names: rule card "{Permite|Bloquea}: {quién} puede acceder a
  {qué}, {puertos}. {horario}. {requisitos}. {Activa|Desactivada}"; the
  switch is named "Activar regla {name}" and announces "Se enviará para
  aprobación" when approval applies.
- Icons inside text lines are decorative for screen readers; the text
  carries the meaning.
- Keyboard on desktop: `/` focuses search, `n` new rule, arrows move between
  cards, Space toggles the focused card's switch, Enter opens, Esc goes
  back, `Ctrl+Enter` runs the primary action of the action bar. Focus
  states still missing in the library (Chip, RuleCard, Search) must be added
  before handoff.
- Day toggles are a group of toggle buttons with full day names as labels.
- Mobile: 48 px targets, 15 to 16 px body, text grows with the system font
  size and chips wrap.

## 9. Implementation contract

Everything the screens rely on. Names are proposals; shapes and rules are
the contract. "Admin API" means requests over the authenticated control
session from an admin's device (desktop app through `acequia-service` and
istmo IPC, mobile tunnel directly); every call is authorised on the
coordinator by the caller's roles, never by the client.

### 9.1 Entities and fields

| Entity | Fields | Notes |
|---|---|---|
| Rule | `id` (RuleId, `(OrgId, LocalId)`), `name` (1 to 80 chars), `description` (0 to 280), `effect` (`allow` / `block`), `enabled` (bool), `who: Selector`, `reaches: Selector`, `ports: Vec<(Protocol, PortRange)>` (empty = all traffic; `allow` only), `schedule: Option<Schedule>`, `requires: Vec<PostureCheck>` (`allow` only), `kind` (`visual` / `advanced`), `source` (advanced only), `created_by`, `updated_at`, `version` (last policy version that changed it) | Stored as Cedar per 2.3; the coordinator also returns the parsed form |
| Selector | `any_of: Vec<Target>` (1 to 50), `except: Vec<Target>` (0 to 20) | `except` only on `who` |
| Target | `Org(OrgId)`, `Group(GroupId)`, `User(UserId)`, `Device(DeviceId)`, `OwnDevices` (`reaches` only), `Internet { exit: DeviceId }` (`reaches` only, `allow` only, then `ports` must be empty), `Shared { share: ShareId }` (partner resource, `reaches` only) | Each carries display data in responses: name, type, device and person counts, partner domain |
| Schedule | `days: WeekdaySet` (non-empty), `from: HH:MM`, `to: HH:MM` (`to` before `from` means it ends the next day), `zone` (IANA name, default organization zone) | Minute granularity |
| PostureCheck | `os-current`, `disk-encrypted`, `screen-lock`, `firewall`, `client-version(min)` | Extensible enum; unknown checks are rejected on write |
| PolicyVersion | `version` (u64), `source`, `author`, `approver: Option<UserId>`, `request: Option<RequestId>`, `summary` (generated, one sentence), `impact: Impact`, `created_at` | Exactly one rule (or DNS, exit-node, share) change per version |
| ChangeRequest | `id`, `author`, `role`, `base_version`, `change: Change`, `note` (0 to 280), `status` (`pending` / `approved` / `rejected` / `withdrawn` / `expired` / `stale`), `impact_at_submit: Impact`, `created_at`, `expires_at` (created + 7 days), `decided_by`, `decided_at`, `reason` (0 to 280), `applied_version: Option<u64>` | |
| Change | `RuleCreate(Rule)`, `RuleUpdate { id, rule }`, `RuleDelete { id }`, `RuleEnable { id, enabled }`, `DnsProfileAssign { group, profile }`, `DnsAllowedDomains { group, domains }`, `ExitNodeApprove { device, approve }`, `ShareCreate / ShareUpdate / ShareEnable / ShareDelete`, `Restore { version }`, `Undo { version }` | Undo is the inverse of one version, Restore replaces the whole set; both compute to one of the other changes for approval and history |
| Impact | `gain_devices`, `lose_devices`, `connected_losing` (now), `updated_nodes`, `max_outbound: (DeviceId, usize, delta)`, `examples: Vec<(DeviceId, DeviceId, String)>` (up to 5), `warnings: Vec<Warning>` | `Warning`: `NoEffect { covered_by }`, `Overridden { by }`, `NoDeviceMeetsRequirements`, `PeerBudget { device, peers, cap }`, `TooManyExceptions` |
| Role / RoleMember | `role` (`owner` / `network_admin` / `people_admin` / `auditor`), `user`, `since` | At least one owner always |
| DevicePosture | `device`, `checks: Vec<(PostureCheck, Value)>`, `collected_at`, `received_at`, `compliance: BTreeSet<PostureCheck>` (satisfied), `source` (`self_reported` / `verified`) | Last report only |
| ExitNode | `device`, `region_label`, `advertised_at`, `approved_by`, `approved_at`, `state` (`pending` / `approved` / `rejected`) | Health is runtime: `online`, `latency_ms` (from coordinator), `users_now` |
| DnsProfile | `id`, `name`, `lists: Vec<BlocklistSource>`, `block_doh` | Built-in Estricto, Familiar, Mínimo; custom allowed |
| Share (later phase) | `id`, `group`, `partner: OrgId`, `ports`, `enabled`, display names per device | |

### 9.2 Admin API

| Call | Roles | Returns / does |
|---|---|---|
| `rules.list(filter: all / blocks / errors / pending, query, cursor)` | all admin roles, auditor | Rules with counts, state, pending request id; 50 per page |
| `rules.get(id)` | same | Rule plus who/reaches counts and compliance count |
| `directory.search(query, kinds, scope: who / reaches, limit up to 20)` | same | Ranked matches with type, counts, partner domain; total count; shortcuts `OwnDevices`, `Org`, exit nodes, shares when `scope = reaches` |
| `changes.preview(change, base_version)` | network admin, owner (people admin for its own changes) | `Impact` plus validation errors (9.4); no write |
| `changes.submit(change, base_version, note)` | same | Applies (role has 1 member) returning the new version, or creates a `ChangeRequest`; typed errors `StaleBase { current }`, `Invalid(errors)`, `PendingConflict { request }` (warning only) |
| `requests.list(box: to_approve / mine / closed)` | all admin roles | Requests with recomputed state (`stale` evaluated on read) |
| `requests.get(id)` | author, approvers, owners, auditors | Request plus impact recomputed on the current version and rebase outcome |
| `requests.approve(id)` | other members of the role, owners; never the author | Rebases if needed, applies as one version, notifies; `Stale` error if the same rule changed |
| `requests.reject(id, reason)` / `requests.withdraw(id)` / `requests.update(id, change)` | approver / author / author | `update` replaces the change and base, keeps the id, restarts expiry |
| `access.explain(from, to, port?, at?)` | all admin roles, auditor | Verdict (`allowed` / `blocked_by_rule` / `no_rule` / `not_now`), deciding rules, overridden rules, membership paths, per-condition state (schedule, each posture check with report age) |
| `history.list(cursor, rule?, author?)` / `history.get(version)` | same | Versions with summary, author, approver, note, impact |
| `roles.list()` / `roles.set(user, role, member)` | everyone reads; owners write | Role changes are change requests when there are 2 or more owners |
| `exit_nodes.list()` | all admin roles | Pending and approved with health and the rules using each |
| `posture.get(device)` | admins, auditor, and the device's own user | Checks, ages, source |
| `dns.group(group)` / DNS changes through `changes.*` | network admin | Profile, lists with freshness, allowed domains |

Member-side: `access.explain_self(target)` returns only the unmet checks or
schedule of the rule that would give the caller access, or `no_access`.

### 9.3 Events

- `AdminEvent::{RequestCreated, RequestDecided, RequestStale, RequestExpired, ExitNodeAdvertised, ExitNodeDown, ExitNodeUp}` to the devices of people who can act or authored the request.
- `AccessEvent::{PostureFailing { checks, target }, PostureOk, AccessRevoked { peer }, ScheduleEnding { rule, at }}` to the affected person's devices.
- `PolicyChanged { version }` to every admin device with the app open, so lists refresh.
- Desktop: the service forwards events to the app over istmo IPC; the app chooses OS notification or snackbar per 3.4.

### 9.4 Validation (coordinator, authoritative; the app mirrors it)

- `who.any_of` non-empty; `reaches.any_of` non-empty; every referenced entity exists and is not revoked; no target appears twice.
- `OwnDevices` only in `reaches`; `Internet` only in `reaches` of an `allow`, and then `ports` empty and the device is an approved exit node.
- Ports 1 to 65535, ranges ascending, at most 32 entries; ICMP has no ports.
- `block` takes no ports and no requirements.
- Schedule: at least one day; `from != to`; valid IANA zone.
- `except` at most 20 entries; more gives `TooManyExceptions` (warning).
- Names unique per organization among rules (case-insensitive).
- Notes and reasons at most 280 characters, plain text.
- Advanced rules: only `enabled` and delete are accepted through `changes.*`.

### 9.5 Permissions summary

| Action | Owner | Network admin | People admin | Auditor | Member |
|---|---|---|---|---|---|
| See rules, history, check access | yes | yes | yes | yes | no |
| Change rules, DNS filtering, exit nodes, shares | yes | yes | no | no | no |
| Change users, groups, invitations | yes | no | yes | no | no |
| Approve a request | yes | role's requests, not own | role's requests, not own | no | no |
| Assign roles | yes | no | no | no | no |
| Explain own access | yes | yes | yes | yes | yes |

### 9.6 Limits and timing

- Pickers: 20 results per query, server-side search, response target under 400 ms.
- Requests expire after 7 days; at most 20 pending per author.
- Posture: report every hour and on change; stale after 24 hours.
- Schedules: boundaries applied within 1 second of the instant by the winning replica; nodes get deltas through the normal path.
- Snackbar timings per section 6; OS notifications for posture at most once per check per day per device.
- Every applied change is exactly one policy version; there is no batch apply.

## 10. Open questions

1. Should group membership changes (Admin de personas) also go through
   approval, since they change access as much as rules do?
2. Default posture staleness of 24 hours and report interval of 1 hour:
   acceptable for laptops that sleep for a weekend (they reconnect
   non-compliant until the first report)?
3. Should a rule be able to require **verified** posture once attestation
   exists, or is self-reported enough for v1 everywhere?
4. Approval expiry of 7 days: right default, and should it be configurable
   per organization?
5. Exit-node rules on mobile: should "Internet por exit-fra" also appear in
   the member's own exit-node picker (existing NavRow "Exit node") filtered
   to the ones their rules allow? Proposed yes.
