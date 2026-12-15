# acequia · Visual access-rule editor (admin)

Status: proposal, 2026-12-15. Extends the approved UI/UX (`design/UX.md`,
screens A13–A17) so an admin configures access and DNS filtering entirely
from the app: no Cedar, no text, no code.

Penpot: file **acequia**, page **07 · Admin · Reglas de acceso**
(<https://design.penpot.app/#/workspace?team-id=0934fdb1-9078-8011-8004-2106f834990c&file-id=b0f0dfde-066d-80eb-8009-165bf1b00b0b&page-id=deadeaac-9a3f-808f-8009-1948b8371fec>).
The approved pages 00–06 were not modified. The new boards reuse the library
components (Header, TabBar, Search, Chip, Button, Input, Banner, EmptyState)
and the light semantic colours from `design/palette/tokens.json`. Screen copy
in Penpot is Spanish like the rest of the file; the English strings are in
[Copy](#copy).

---

## 1. Analysis

### 1.1 What the admin needs to say

| Need | Example | Today in Cedar |
|---|---|---|
| Who may open connections to what | `devs` → `build-servers` | `permit (principal in Group, …, resource in Group)` |
| On which protocol and ports | SSH, HTTPS, 8000–8100 | `@protocol`, `@ports` (one protocol per policy) |
| Several subjects or targets in one rule | `devs`, `qa` → `staging`, `qa-lab` | one scope entity per side; more needs `when { … \|\| … }` or several policies |
| Exceptions | `devs` except `interns` | `unless { principal in Group::"interns" }` |
| A hard "never" that beats every permit | contractors never reach `prod-db` | `forbid` (whole pair; no ports allowed, `PolicyError::ScopedForbid`) |
| Everyone reaches their own devices | Tailscale's `autogroup:self` | **not expressible**: entities have no attributes (`schema.cedarschema`), so "same owner" can only be written as one policy per user |
| DNS filtering per group | `devs` get the Strict profile | not Cedar: `group_blocklists` table, union over the device's groups (`NodeDns::blocklists`) |
| Exit nodes (later) | `travellers` may use `exit-fra` | not modelled yet |
| Time windows, device posture (later) | office hours, disk encrypted | not modelled; no request context or attributes |

Because entities carry no attributes and requests no context, every
condition a policy can contain today is a boolean combination of
`principal`/`resource` `==`, `in` and `is` against directory entities. The
whole policy language, as acequia uses it, is **set algebra over the
directory plus ports**. That is exactly what a visual editor can show.

### 1.2 What a visual rule covers

One visual rule:

```
effect:   Allow | Block
who:      any of [org | group | user | device]      minus  except [..]
reaches:  any of [org | group | user | device | own devices]  minus  except [..]
on:       all traffic | [(tcp|udp, port range)…] | ICMP      (Allow only)
name, description, paused
```

It maps onto a **canonical Cedar subset**:

| Visual | Cedar emitted |
|---|---|
| Rule id, name, description | `@rule("<id>")`, `@name("…")`, `@description("…")` on every policy of the rule |
| one subject × one target | scope constraints only: `principal in X`, `resource in Y` (or `==` for a device, nothing for the organization) — the compiler's unconditional fast path |
| n subjects × m targets | n × m policies sharing `@rule`, still unconditional (do **not** emit `when { a \|\| b }`: it turns the rule conditional) |
| TCP and UDP ports in one rule | one policy per protocol, sharing `@rule` |
| Except | `unless { principal in E1 \|\| principal in E2 }` (conditional; answered through the per-signature cache) |
| Block | `forbid` with the same scopes, no annotations besides the metadata ones |
| Paused | `@paused("true")`: kept in the source, skipped by `Policy::parse` when building the sets |

Anything outside the subset (cross-coupled disjunctions, `is` mixed with
literals, hand-written conditions) stays valid and is shown as a read-only
**Advanced rule** (board P16). The admin can test, pause or delete it, but
not edit it in the app.

### 1.3 Should Cedar be replaced?

Default: keep Cedar. I checked every need of the design against what Cedar
and the current compiler already do:

| Design need | Covered by | Engine change? |
|---|---|---|
| Rule cards, multi-subject, excepts, ports | canonical subset above | no |
| "Block always wins", order-free list | Cedar semantics (forbid overrides permit, default deny) | no |
| Check access: verdict and the rules that decided it | `Response` diagnostics give the determining policy ids; the compiler resolves scopes and can return the permits/forbids whose scopes contain the pair; membership path from the index's ancestor rows | no (new compiler query) |
| Impact preview before saving | `Coordinator::check_policy` already compiles a candidate policy without saving; extend `PolicyReport` into a diff | no |
| History, rollback, diff | `policies (org, version, source)` already versions the text; per-rule diff by `@rule` id | no (columns for author/summary) |
| Scale (thousands of groups/devices) | pickers search the directory; scope-indexed compiler | no |
| Federation shares/grants (later) | separate objects in the design (docs/design.md); grants can compile to permits over imported groups | no |
| Port-scoped Block | Cedar can, acequia forbids it on purpose (`ScopedForbid`); the design keeps Block = whole pair, which is easier to explain | no |
| **Own devices** | not expressible without an `owner` attribute | **yes, small** (see below) |

Only one concrete gap: **"own devices"**. Options, both staying on Cedar:

1. Give `Device` an `owner: User` attribute in the schema and recognise the
   exact pattern `when { resource in principal.owner }` (or the reverse) in
   the compiler as a dedicated scope (pairs grouped by owner), so it never
   falls into per-pair Cedar evaluation.
2. Skip it in v1: the template "Each person to their own devices" is
   generated as one rule per user. Too many policies at 100k users.

Recommendation: **keep Cedar** as the engine and as the stored format. The
visual model is a view over a canonical Cedar subset, not a new engine. Do
option 1 if "own devices" ships in v1 (open question Q1). Replacing Cedar
would only be worth it if acequia later needs ordered/prioritised rules,
port-scoped denies with partial overlap, or many attribute conditions that
the compiler must special-case anyway. None of these are in the design.

Trade-offs accepted by keeping Cedar:

- The emitter must avoid conditional policies (cross product instead of
  `||`), because past 128 entity literals the compiler asks Cedar per pair
  (decision log, 2026-12-14). Excepts are the only conditional part; the
  editor warns when one rule has more than about 20 excepts.
- The source text gets larger (n × m policies per rule). This is cheap: it
  is parsed once per version.
- Two representations exist (card and Cedar). Only the canonical emitter
  writes text from the app, and a round-trip test (`emit ∘ recognise = id`)
  keeps them in step.

### 1.4 What changes in `acequia-policy` and the coordinator

No change to the netmap, the wire protocol or the compiler's semantics.

`acequia-policy`:

- `Policy::parse`: read `@rule`, `@name`, `@description`, `@paused`; paused
  policies are kept in `set` for display but left out of the compiled sets
  and shapes. `@rule` is required to be the same for all policies of a rule
  and unique across rules.
- New module `rules` (visual model): `Rule { id, effect, who: Selector,
  reaches: Selector, ports: Grant, name, description, paused }`,
  `Selector { any_of, except }`, `Target::{Org, Group, User, Device,
  OwnDevices}`. `Rule::emit(&self) -> String` (canonical text) and
  `Rules::recognise(&Policy) -> Vec<Recognised>` where `Recognised` is
  `Visual(Rule)` or `Advanced { id, source }`. Property test: random rules
  emit, parse, recognise back to themselves and compile to the same views as
  `Policy::reference`.
- `Compiler::explain(from, to, port) -> Explanation { verdict, grants,
  deciding: Vec<RuleId>, overridden: Vec<RuleId>, paths }`: from the scoped
  policies containing the pair (plus Cedar's determining policies for
  conditional ones); `paths` are the membership chains from the index
  ("lucia-mbp → owner Lucía → member of devs").
- `Compiler::impact(&self, candidate: &Policy) -> Impact { gained_pairs,
  lost_pairs, affected_nodes, max_outbound: (DeviceId, usize), examples }`,
  reusing `affected_since` to bound the work.
- Option 1 for "own devices" if Q1 says so: schema attribute plus compiler
  scope.

Coordinator:

- Migration 0003: `policies` gains `author` (user id), `summary` (generated
  text, e.g. "Edited devs → build-servers: added TCP 8000-8100") and
  `impact` (stored counts) so history shows what each version did.
- `set_policy(source, base_version)`: rejects with a typed
  `StaleBase { current }` when another admin applied a version in between;
  the app recomputes the impact on top of the new version (board P15).
  Rule-level merge: if the other version touched different `@rule` ids the
  app rebases automatically; same id → the admin picks.
- Admin API (over the control session, admin users only): `rules()`,
  `preview(rules)`, `apply(rules, base_version)`, `explain(a, b, port)`,
  `history()`, `version(n)`, `search_directory(query, kinds, limit)`.
- Roles (Q3): `owner`, `network admin` (edits rules and DNS), `auditor`
  (reads and tests). Today there is only "admin".
- DNS: today groups point straight at list URLs. The design groups lists
  into **profiles** (Strict, Family, Minimal, custom) and adds per-group
  **always-allowed domains**; both need coordinator tables
  (`dns_profiles`, `dns_profile_lists`, `group_dns_profile`,
  `group_allowed_domains`) and `NodeDns` gaining allowed domains. The
  per-device semantics stay: union of the lists of all its groups; an
  allowed domain from any of its groups wins.

Migration of existing Cedar text: on first open, recognised policies become
visual rules (ids assigned and written back as `@rule` on the next save);
the rest are Advanced rules. Nothing is rejected or rewritten without a save.

---

## 2. Interaction design

### 2.1 Mental model

- **Everything is closed by default.** Each rule opens a path:
  **WHO → CAN REACH → WHAT, ON PORTS**. Replies always flow back; the admin
  never opens the return path.
- **Two kinds of rule.** *Allow* (green tag "ALLOWS", white card) and
  *Block* (solid red tag "BLOCKS", red-tinted card, red border). Blocks are
  listed first under "Blocks · always win"; allows under "Allows · order
  does not matter". There is no ordering and no priority to manage.
- **DNS filtering uses the same card shape**: WHO → FILTERED WITH profile
  (blue tag "FILTERS DNS").
- **Groups are the unit.** Subjects and targets are groups, people,
  devices or the whole organization; there are no IP addresses anywhere.

### 2.2 Building blocks

| Block | Behaviour |
|---|---|
| Effect switch | Segmented "Allow / Block". Switching to Block hides the ports field and explains "Blocks all traffic between them". |
| Selector field (Who / Can reach) | Chips of chosen entities plus "+ Add". Helper line shows live counts ("48 devices of 41 people"). "+ Except" opens the same picker for exclusions, shown as red-outlined chips prefixed "except". |
| Picker (P04) | Full-height stack screen. Search first, filters All / Groups / People / Devices, results capped at the first 20 with "4 of 23 results. Keep typing to narrow it down." Each row: type badge (G square, person round, D square, organization), name, one meta line with counts. Shortcuts: Whole organization; Own devices (only in Can reach). Never lists the whole directory. |
| Ports picker (P05) | Segmented "All traffic / Choose ports". Preset chips: SSH 22, HTTPS 443, HTTP 80, RDP 3389, VNC 5900, SMB 445, PostgreSQL 5432, MySQL 3306, DNS 53, Ping (ICMP). Custom: TCP/UDP + "8080", "8000-8100" or comma list, validated on "Add". |
| "In plain words" summary | Green panel generated from the rule: "The 48 devices of devs will be able to open SSH and HTTPS on the 6 of build-servers. Replies flow back on their own." |
| Rule card | Tag, optional reach count, from chips → to chips, ports line, description. States: allow, block, paused (muted, "Paused · applies to no one"), error (red border, broken chip "qa (deleted)"), advanced, overridden (60 % opacity in check-access). |
| Impact panel | Key/value rows: Gain access · Lose access · Get an update · Most peers on one device. Losses in danger colour. |
| Verdict panel | Allowed (green, check) or Blocked (red, prohibition sign), always icon plus text, never colour alone. |

### 2.3 Flows

**F1 Create a rule** (P01 → P03 → P04/P05 → P07 → P01)
1. Rules list, "+" in the header (or a template on the empty state P02).
2. Editor opens with Allow selected and focus in Who.
3. Who: picker, type "dev", choose `devs`, Done. Counts appear under the field.
4. Can reach: picker, choose `build-servers`.
5. On: ports picker, tap SSH and HTTPS, Done. Empty means all traffic.
6. Optional "What it is for" description.
7. The plain-words panel updates on every change.
8. "Review changes" (disabled while there are errors).
9. Review (P07): diff, impact, examples. "Apply" commits a new version, the
   list returns with a toast "Rule applied · v15 · Undo". Undo opens the
   review of the reverting change (it may remove access, so it is never
   silent).

**F2 Edit a rule**: tap a card → editor with the current values → Review
shows a field-level diff (struck old value, new value) → Apply.

**F3 Block something** (P03 with Block → P08): choosing Block hides ports.
Review lists who loses access, how many are connected now, and which allow
rules it overrides ("Wins over"). Primary button becomes danger:
"Apply and cut 12".

**F4 Check access** (P09/P10): from the list, a device, a group, or a
blocked device (A24). Pick From and To (device search), optional port.
Verdict plus "Why": the deciding rule cards and the membership path. When a
block wins, the allows it overrides are shown below "Overridden by the block".
"Create rule" appears when the verdict is "No rule connects them" (existing
A16 behaviour).

**F5 History and rollback** (P11 → P12): versions newest first, author,
time, generated summary, impact at the time. A version offers "Undo this
change" (applies the inverse of that version only) and "Go back to v13"
(restores the whole set). Both go through Review with today's impact.

**F6 Conflict** (P15): when another admin applied a version since the editor
opened, Review shows a warning banner, rebases automatically when they
touched other rules, and recomputes the impact. Same rule touched: the admin
chooses which one stays.

**F7 DNS filtering per group** (P13): Group detail → "DNS filter" → card
`devs → Strict profile`, lists of the profile with freshness and size,
always-allowed domains count, explanation of the multi-group rule, "Test a
domain". Changing a profile goes through the same Review screen (impact =
devices whose filter changes).

**F8 Read-only** (P14): users without the edit role see the list with an info
banner, can open cards and use Check access; editing controls are absent
(not disabled), "Request access" notifies owners.

**F9 Advanced rule** (P16): rules written as text show their source (names
in place of ids), Test, Pause, Delete.

### 2.4 Decisions (with the law behind them)

- **Blocks first, visually distinct, and always win.** No ordering to learn
  (Tesler's law: the complexity stays in the engine), Block colour plus tag
  plus label (never colour alone).
- **Nothing applies without a review.** Every change to access shows its
  impact first. This replaces the approved "apply at once with undo" for
  rules only, because one tap can cut a whole team off (peak-end rule: the
  painful moment is the outage, not the extra tap). Approved A13 has a
  pause switch on each card; here pausing moves into the editor and goes
  through Review (Q4).
- **Counts on every selector.** "48 devices" next to `devs` makes the
  blast radius visible while editing (feedback, Doherty threshold: counts
  come from the coordinator in under 400 ms; show a skeleton otherwise).
- **Search, not lists.** Pickers show at most 20 results; Hick's law and
  scale (thousands of groups).
- **Editor and review are focused tasks**: no tab bar, a sticky action bar
  at the bottom (approved A14 keeps the tab bar; Q5).
- **Templates on the empty state** for the three rules almost every
  organization starts with (Jakob's law: Tailscale admins expect them).

### 2.5 Validation and errors (P06)

| Case | When | Message |
|---|---|---|
| Who empty | on Review attempt and on leaving the field | "Choose at least one group, person or device." |
| Target deleted | on open | "The group "qa" no longer exists. Remove it or choose another." (chip with prohibition sign) |
| Port out of range | on Add | "70000 is not a port: ports go from 1 to 65535." |
| Range reversed | on Add | "The range must go from low to high, like 8000-8100." |
| Ports with ICMP | on Add | "Ping has no ports." |
| No effect | live, warning | "This rule would change nothing. "admins → Whole organization" already allows all of this." (save still allowed) |
| Fully overridden | live, warning | "A block already covers this: "contractors → prod-db" wins." |
| Too many excepts | live, warning | "Many exceptions slow rule checks. Consider a group for them." |
| Peer budget | on Review | "ci-mac-mini would have 2 400 peers; phones receive up to about 1 900." (ties to the measured snapshot cap) |
| Stale base | on Apply | P15 |
| Offline coordinator | any | Banner "Coordinator unreachable. Rules cannot be changed right now; nothing was applied." Editor keeps the draft. |

Drafts survive navigation and app restarts locally (per admin, never
synced) until applied or discarded.

### 2.6 Mobile

Same screens, full screen 390 × 844 (MP boards): 48 px targets for buttons,
search and fields, 15–16 px body text, pickers as full-height stack screens,
action bar above the home indicator, Review and Check access identical in
content. Long-press on a rule card opens a native action sheet (Edit,
Check access, Pause, Delete).

---

## 3. Screen inventory (Penpot page "07 · Admin · Reglas de acceso")

Desktop tray, 360 × 600:

| Board | Content |
|---|---|
| P01 Reglas · lista | Check access + History, search, filters (All / Blocks / With errors), Blocks section, Allows section |
| P02 Reglas · vacío | Empty state "No rules yet", three templates, "Create rule from scratch" |
| P03 Regla · editor | Allow/Block, Who (+ Except), Can reach, On, plain-words summary, description, Test / Review changes |
| P04 Selector · quién | Search, type filters, results with counts, shortcuts (Whole organization, Own devices), Done · 1 chosen |
| P05 Selector · puertos | All traffic / Choose ports, presets, custom TCP/UDP range, summary |
| P06 Regla · errores | Empty Who, deleted group, invalid port, "would change nothing" warning, disabled actions |
| P07 Revisar cambios | Field diff, impact, examples, Back / Apply |
| P08 Revisar cambios · pierden acceso | New block, loss banner, impact, "Wins over" allow, Apply and cut 12 |
| P09 Probar acceso · permitido | From/To, Allowed verdict, deciding rule, membership path |
| P10 Probar acceso · bloqueado | Blocked by a rule, block card, overridden allow |
| P11 Historial | Versions with author, time, summary; "Current" chip |
| P12 Historial · versión | Version detail, impact at the time, Undo this change / Go back to v13 |
| P13 Filtro DNS · grupo | `devs → Strict profile`, lists, allowed domains, multi-group explanation |
| P14 Reglas · solo lectura | Read-only banner, Check access, cards without edit controls |
| P15 Revisar cambios · conflicto | Stale-base warning, rebased diff and impact, Discard / Apply on v15 |
| P16 Regla avanzada | Rule written as text: source, Test, Pause, Delete |

Mobile, 390 × 844: MP01 list, MP03 editor, MP04 picker, MP07 review,
MP09 check access (blocked).

Open the page from the link at the top; boards are named as above (filter
the layers panel by "P0", "P1" or "MP").

---

## 4. Component specs (new or extended)

Proposed additions to page 01 · Componentes; on page 07 they are detached
boards with the same geometry.

| Component | Spec |
|---|---|
| RuleCard (extended) | 328 wide, padding 12, gap 6, radius 10, border 1 `border`. New `Kind`: allow / block / dns / advanced; `State`: active / paused / error / overridden / selected (2 px `focus` border). Block: fill `danger-subtle`, border 1.5 `danger`, tag fill `danger` with `on-danger` text "⊘ BLOCKS". Allow tag: `accent-subtle` / `accent-ink` "✓ ALLOWS". DNS tag: `info-subtle` / `info`. No switch on the card. |
| EffectTag | 11/700 caps, padding 2 × 8, radius 6, icon plus word. |
| SelectorField | Label 13/500 `ink-muted` with optional right action 13/600 `accent`; field radius 8, border 1 `border-strong` (2 `focus` focused, 2 `danger` error), wrapping chips, "+ Add" 13/600 `accent`; helper 12/400 `ink-subtle` (`danger` on error). |
| ResultRow | padding 10 × 12 (12 on mobile), type badge 32 (square radius 8 for groups/devices, round for people), name 14/600, meta 12/400, check 15/700 `accent` when chosen, selected row fill `accent-subtle`. |
| PortPreset | Chip `filter` / `filter-selected`, label "Name · port". |
| ImpactPanel | Card with key/value rows 13/400 `ink-muted` vs 13/600 value; gains `success`, losses `danger`. |
| DiffRow | Field name 12/500; old value 13/400 `danger` struck through, prefixed "−"; new 13/600 `success`, prefixed "+". |
| Verdict | padding 12, radius 10, fill `success-subtle`/`danger-subtle`, border same hue, title 15/700 with icon, body 13/400. |
| MembershipPath | Card with 12/400 `ink-muted` lines. |
| ActionBar | Fill `surface`, top border, padding 12 × 16, buttons fill width. |

Dark theme: every colour above is a semantic token, so the dark variants
come from `semantic.dark` like D01–D10.

---

## 5. Copy

| Key | English | Spanish (Penpot) |
|---|---|---|
| rules.title | Access rules | Reglas de acceso |
| rules.search | Search rules, groups, people… | Buscar reglas, grupos, personas… |
| rules.filter.all | All · {n} | Todas · {n} |
| rules.filter.blocks | Blocks · {n} | Bloquean · {n} |
| rules.filter.errors | With errors · {n} | Con error · {n} |
| rules.section.blocks | Blocks · always win | Bloqueos · siempre ganan |
| rules.section.allows | Allows · order does not matter | Permisos · el orden no importa |
| rule.tag.allow | ALLOWS | PERMITE |
| rule.tag.block | BLOCKS | BLOQUEA |
| rule.tag.dns | FILTERS DNS | FILTRA DNS |
| rule.allTraffic | All traffic | Todo el tráfico |
| rule.paused | Paused · applies to no one | Pausada · no aplica a nadie |
| rules.empty.title | No rules yet | Todavía no hay reglas |
| rules.empty.body | Everything is closed: no device reaches another until a rule allows it. | Todo está cerrado: ningún dispositivo llega a otro hasta que una regla lo permita. |
| rules.empty.templates | Start from a template | Empezá con una plantilla |
| tpl.own | Each person to their own devices | Cada persona a sus dispositivos |
| tpl.admins | Admins to the whole network | Admins a toda la red |
| tpl.team | A team to its servers | Un equipo a sus servidores |
| rules.empty.scratch | Create rule from scratch | Crear regla desde cero |
| editor.new / edit | New rule / Edit rule | Nueva regla / Editar regla |
| editor.allow / block | Allow / Block | Permitir / Bloquear |
| editor.who | Who | Quién |
| editor.except | + Except | + Excepto |
| editor.reaches | Can reach | Puede llegar a |
| editor.on | On | En |
| editor.add / addPort | + Add / + Port | + Agregar / + Puerto |
| editor.portsHelper | No ports = all traffic | Sin puertos = todo el tráfico |
| editor.purpose | What it is for | Para qué es |
| editor.purposeHelper | Other admins see this | Lo ven los demás admins |
| editor.plain | In plain words | En palabras |
| editor.plainBody | The {n} devices of {who} will be able to open {ports} on the {m} of {target}. Replies flow back on their own. | Los {n} dispositivos de {who} van a poder abrir {ports} en los {m} de {target}. Las respuestas vuelven solas. |
| editor.test / review | Test / Review changes | Probar / Revisar cambios |
| picker.results | {k} of {n} results. Keep typing to narrow it down. | {k} de {n} resultados. Seguí escribiendo para acotar. |
| picker.org | Whole organization | Toda la organización |
| picker.own | Own devices | Sus propios dispositivos |
| picker.done | Done · {n} chosen | Listo · {n} elegido(s) |
| ports.all / choose | All traffic / Choose ports | Todo el tráfico / Elegir puertos |
| ports.common / custom | Common / Other port or range | Comunes / Otro puerto o rango |
| ports.helper | One port (8080), a range (8000-8100) or several separated by commas. | Un puerto (8080), un rango (8000-8100) o varios separados por coma. |
| review.title | Review changes | Revisar cambios |
| review.lead | Nothing has been applied yet. This is the network if you confirm. | Todavía no se aplicó nada. Así queda la red si confirmás. |
| review.gain / lose / update / peers | Gain access / Lose access / Get an update / Most peers on one device | Ganan acceso / Pierden acceso / Reciben una actualización / Más peers en un equipo |
| review.nobody | Nobody | Nadie |
| review.lossTitle | {n} devices lose access | {n} dispositivos pierden acceso |
| review.lossBody | Their connections to {target} are cut as soon as you apply. {k} are connected now. | Se cortan sus conexiones a {target} en cuanto apliques. Incluye {k} que están conectados ahora. |
| review.winsOver | Wins over | Gana sobre |
| review.apply / applyCut / back | Apply / Apply and cut {n} / Back | Aplicar / Aplicar y cortar {n} / Volver |
| toast.applied | Rule applied · v{n} | Regla aplicada · v{n} |
| check.title | Check access | Probar acceso |
| check.from / to | From / To | Desde / Hacia |
| check.allowed | Allowed | Permitido |
| check.blockedRule | Blocked by a rule | Bloqueado por una regla |
| check.blockedRuleBody | A block always wins, even if another rule allows it. | Un bloqueo siempre gana, aunque otra regla lo permita. |
| check.noRule | No rule connects them | Ninguna regla los une |
| check.why / overridden | Why / Overridden by the block | Por qué / Superada por el bloqueo |
| history.title | Rule history | Historial de reglas |
| history.current | Current | Actual |
| history.note | Every version is kept. Restoring creates a new one; nothing is deleted. | Se guardan todas las versiones. Restaurar crea una nueva; nada se borra. |
| history.undo / restore | Undo this change / Go back to v{n} | Deshacer este cambio / Volver a v{n} |
| conflict.title | Rules changed while you were editing | Las reglas cambiaron mientras editabas |
| conflict.body | {who} applied v{n}. Your change is intact; the impact was recalculated with theirs. | {who} aplicó v{n}. Tu cambio sigue intacto; el impacto se recalculó con el de ella/él. |
| readonly.title / body | Read only / You can view and test rules. Changing them needs the Network admin role. | Solo lectura / Podés ver y probar reglas. Para cambiarlas hace falta el rol «Admin de red». |
| advanced.title / body | Written as text / Uses conditions the visual editor does not show yet. You can test, pause or delete it; editing it needs the text. | Escrita como texto / Usa condiciones que el editor visual no muestra todavía… |
| dns.multi | A device in several groups gets the sum of their filters. A domain allowed in any of its groups wins. | Si un dispositivo está en varios grupos recibe la suma de sus filtros… |

Validation strings: see 2.5.

---

## 6. Accessibility

- Effect is tag text plus icon plus colour; verdicts are icon plus title;
  diff lines carry "−"/"+" and are read as "removed"/"added".
- Accessible names: rule card = "{Allows|Blocks} {who} to {target}, {ports}.
  {description}"; chips inside are not separate tab stops in the list.
- Keyboard (desktop tray): `/` focuses search, `n` new rule, arrow keys move
  through cards, Enter opens, Esc goes back, `Ctrl+Enter` = primary action of
  the action bar. Focus states missing in the approved library (Chip,
  RuleCard, Search…) must be added before handoff.
- Pickers announce result counts ("4 of 23 results") through a live region;
  selection toggles announce "devs chosen".
- Counts that load async show a skeleton, never a jumping layout.
- Contrast: all text pairs use the semantic tokens already checked in
  `tokens.json`'s contrast table; `ink-subtle` on `danger-subtle` (block
  card description) needs checking.
- Mobile: 48 px targets, 15–16 px body, Dynamic Type / font scale grows
  cards vertically (chips wrap).

---

## 7. Open questions

1. **Own devices**: ship in v1 (needs an `owner` attribute in the Cedar
   schema plus a compiler fast path) or leave the template out?
2. **Paused rules**: `@paused` annotation in the stored text (proposed) or
   kept outside the policy source?
3. **Roles**: owner / network admin / auditor, or keep a single admin role
   for now? Who may edit DNS profiles?
4. **Pause switch on cards** (approved A13) removed in favour of pause
   through Review. Accept?
5. **Tab bar hidden** in editor, pickers and review (approved A14 shows it).
   Accept?
6. **Batch drafts**: one change per review (proposed), or several rule edits
   reviewed and applied together as one version?
7. **DNS profiles and per-group allowed domains** need new coordinator
   tables; confirm the profile model (A17 already shows profiles).
8. **Exit nodes**: a third card kind "USES EXIT NODE" (who → exit node) in
   the same list, or a separate screen under Infrastructure?
9. **Federation grants**: show imported shares as targets in the picker
   (with the peer organization's badge) or only in Federation (A21)?
10. **Time windows and posture**: out of v1. If wanted later they need
    request context or attributes and scheduled revisions; confirm they can
    wait.
