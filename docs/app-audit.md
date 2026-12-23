# Client app audit (2026-12-21)

Read-only gap audit of the acequia client app (`src/ui`, `src/backend`,
`src/platform.rs`, `src/desktop.rs`, `src/mobile.rs`) against the Penpot file
(design/UX.md, design/screens/app/README.md), design/policy-editor.md §9,
design/integrations.md, design/networks.md and the [decision log](decisions/README.md).
It starts from the real-device report of 2026-12-16 (POCO X4 Pro running
Android, plus a Linux PC node): "many screens not implemented, much data
missing, it doesn't work in the background".

Scope: what the **real** backend (`IpcBackend` over `acequia-ipc`, and on
phones `TunnelTransport`) puts on screen. The mock (`src/backend/mock.rs`) fills
every board, so the screenshots in `design/screens/app/` are not evidence that
a screen works against the service.

Stack: Freya 0.5. Form factors: desktop tray popover (360×600) and Android
phone, full screen. Register: operate.

---

## 1. Penpot boards not implemented, and screens that exist only as placeholders

### 1.1 Boards with no screen in the app

| Page | Boards | Count | Backend support today |
|---|---|---|---|
| 10 Admin - Integraciones | G01–G06 (hub, per-role hubs, "Admin de personas crea tokens" setting) | 6 | `AdminCall::Settings/SettingsSet` exist (`people_admins_create_tokens`); the app never calls them |
| 10 | K01–K22 API tokens (list, new, role and scope pickers, shown once, copied, detail and activity, revoke, expired, revoked, waiting for approval, approve, errors, claim once, never expires ×4, people admin ×2, read-only) | 22 | Complete: `Tokens, Token, TokenActivity, TokenDelegable, TokenCreate, TokenClaim, TokenRevoke`, `Change::TokenCreate` |
| 10 | W01–W14 webhooks (list, new, events, content mode, secret once, detail, deliveries, delivery detail, test ok/failed, paused, delete, errors, read-only) | 14 | Complete: `Webhooks … WebhookResume`, `Change::WebhookCreate/Update` |
| 10 | S01–S12 SCIM | 12 | **None**: the coordinator has no SCIM yet ([API tokens](decisions/admin-api.md#12-16-api-tokens-and-the-http-admin): "SCIM follow") |
| 10 | H01–H04 HR onboarding through the API (invite "Creada por el token …", external reference, placeholder made by the API) | 4 | Partly: `InviteView.{created_by_token, external_ref}` exist in core; `UserView` has no API origin |
| 10 | MI01–MI10 phone, DI01–DI10 dark | 20 | Same as above |
| **Total page 10** | | **78** | |

Notices for tokens and webhooks are already mapped
(`src/backend/ipc/notices.rs:192-245`) and link to
`acequia://integrations/tokens/<id>` and `acequia://integrations/webhooks/<id>`.
`open_link` has no `integrations` arm and sends them to the Network tab
(`src/ui/screens.rs:141`), so tapping one of these notices does nothing useful.

Other boards:

- **T1 tray icon and native menu** (page 03): built in `src/desktop.rs:165-395`.
  Two gaps: "Exit node" is a plain item that opens the popover instead of the
  submenu of exit nodes the board shows (`src/desktop.rs:271`), and the
  "needs attention" state ignores pending approvals and failing posture
  (`src/desktop.rs:301-309`).
- **MJ02** is the OS scanner, so the app correctly draws nothing for it.
- **MP03, MP10, MP19** (page 07, phone): the screens exist and lay themselves
  out as phone screens, but `tests/screens.rs` has no screenshot for them. Not
  verified against the boards.
- **M08** is rendered by `tests/screens.rs` (`"M08-red-busqueda-sin-resultados"`),
  but `design/screens/app/` has no M08 file: the screenshots are stale.

Every other board on pages 03 to 09 (O, M, A, P, MP, Mo, D, J, E, I, MJ, N, MN,
DN) has a screen. Section 1.2 lists the ones that do nothing against the real
backend.

### 1.2 Screens that exist but are placeholders, or fake their result

| Board | Screen and element | What happens with the real backend | Evidence |
|---|---|---|---|
| M10/M11 | Peer, "Probar conexión" | Nothing is sent. A snackbar always says "`<name>` respondió" | `src/ui/screens/network.rs:617-619` |
| M10–M12 | Peer, Acceso section | `access` is always `None`, so every peer shows "Desde tus grupos: Sin acceso" in red, even a peer you are talking to | `ipc.rs:631`, `network.rs:589-591` |
| M12 | Peer, "Pedir acceso" | `request_access` answers `Unavailable` (there is no coordinator call) | `ipc.rs:717-719`, `network.rs:523-531` |
| M13 | Exit node, "Acceso a mi red local" | The toggle flips locally, the call answers `Unavailable` and an error snackbar follows, but the toggle stays flipped | `ipc.rs:681-683`, `network.rs:734-743` |
| M14 | DNS, "Bloqueados recientemente", unblock request | `recent` is always empty (the service keeps no history), so the screen always reads "Nada bloqueado hoy". `request_unblock` answers `Unavailable` | `ipc.rs:701,713-715`, `dns.rs:157-166,180` |
| M21 | Diagnóstico, "Exportar registro" | Fetches the logs, throws them away and says "Registro exportado". The hint says the log keeps "los últimos 30 minutos", but it holds the last 1 000 lines | `settings.rs:418-430,449` |
| M21 | Diagnóstico, values | `service_ok` is always `true`. The "NAT" row shows `last_error` or "Sin errores" | `ipc.rs:785-797` |
| M17 | Ajustes, "Iniciar con el sistema" and "Notificaciones" | Kept in memory only (`LocalSettings`, both default `true`). They are never read from the OS and are lost on restart. On phones the autostart row is shown and only logs a line | `store.rs:19-31`, `settings.rs:85-105`, `platform.rs:222-223` |
| M17 | Tema | Not persisted | `store.rs:91` |
| A02 | Admin home counters | "Filtro DNS 0 listas", "Infraestructura 0 con avisos", "Identidad 0 proveedores", "Federación 0 organización" are hard-coded zeros. "Exit nodes N activos" counts pending and rejected exit nodes too | `admin.rs:445-449` (ipc), `screens/admin.rs:72-91` |
| A03/A04 | "Aprobar a miembros con cuenta" switch | `set_approve_members` answers `Unavailable` and the error is ignored, so the switch looks applied | `ipc.rs:965-967`, `screens/admin.rs:131-140` |
| A09 | Suspend person | `Unavailable` (no coordinator call; suspension is planned together with SCIM) | `ipc.rs:983-985`, `screens/admin.rs:517` |
| A11 | Grupos, "+ Nuevo grupo" | Shows a snackbar "Creá grupos desde el editor de reglas", but the editor cannot create groups. `AdminCall::GroupCreate` exists and is not used | `screens/admin.rs:630-636` |
| A12 | Group detail | `zone` is empty and `dns_profile` is `None`, although `DnsGroup` has both | `admin.rs:751,837` (ipc) |
| A05 | Invitaciones | No revoke, although `AdminCall::InviteRevoke` exists. Expired and revoked invites both map to `Expired` | `admin.rs:491-495` (ipc) |
| A18 | Infraestructura | Only this node's coordinator, with "Directo 0 ms". No relays, no other replicas, never a warning | `ipc.rs:1001-1026` |
| A19/A20 | Identidad, new provider | `Unavailable`. The coordinator has providers (configuration only; no admin call lists them) | `ipc.rs:1027-1032` |
| A21/A22 | Federación | The list is always empty and preview/confirm answer `Unavailable` (federation is not built) | `ipc.rs:1033-1041` |
| A24/M19 | Devices of a person / Mis dispositivos | No rename or revoke, although `DeviceRename`/`DeviceRevoke` exist. Every device is a laptop, `path` is always `Connecting`, and `os` is empty or "Revocado" | `admin.rs:638-654,1828-1837` (ipc) |
| P15 | Request out of date, "Pedir que la actualice" | `ask_update` answers `Unavailable` | `ipc.rs:1077-1081` |
| P16 | "Editar y reenviar" | Starts a new draft. `AdminCall::RequestUpdate` (keep the id, restart the expiry) is never used | `rules/requests.rs:409-417` |
| P17–P19 | Probar acceso | Before both ends are chosen it shows the error banner "Todavía no está disponible" (it answers `Unavailable` on purpose). The defaults look up the mock's names `lucia-mbp` and `build-01`. Candidates are the first 8 of this node's own peers, so an admin cannot test arbitrary devices from the directory, nor the current device as the source | `rules/governance.rs:134-158` |
| P24 | Exit nodes | `latency_ms: None`, `users_now: 0` | `admin.rs:1571-1572` (ipc) |
| P25 | Compartidos | `used_by` is empty and `pending` is `false` | `admin.rs:1621,1628` (ipc) |
| P26/A17 | DNS admin | `unblock_requests: 0`, `enforced: false`. Building it costs one `DnsGroup` call per group, up to 50 (N+1) | `admin.rs:1657-1691` (ipc) |
| P27 | Device posture | `rules_affected: 0` | `admin.rs:1785` (ipc) |
| O7 | "Instalar servicio" | `install_service` answers `Unavailable` | `ipc.rs:940-942`, `onboarding.rs:529` |

---

## 2. Data that is missing or fake in the real backend

`BackendError::Unavailable` is returned by `set_local_network`,
`request_unblock`, `request_access`, `set_approve_members`, `suspend_user`,
`identity`, `save_provider`, `preview_federation`, `confirm_federation`,
`ask_update`, `install_service`, `peer` (when the id is unknown) and
`set_exit_node` (when the id is unknown). The tables below go screen by screen:
what the screen shows, what actually arrives, and what the service or the
coordinator could supply.

### 2.1 Member screens

| Screen | Field | Real value | Available upstream? |
|---|---|---|---|
| M01 Red, rows | `Peer.kind` | Always `Laptop` (`ipc.rs:332`) | No. Neither the IPC nor the coordinator carries the device OS or kind (the webhook entry says the same: "the coordinator does not know it") |
| M01 | `Peer.owner` | The peer's **FQDN** (`ipc.rs:333`), so the "De sergio" phrase and the owner search read `x.acme.internal` | The netmap has the owner (`Peer::owner`), but `PeerInfo` does not expose it. Needs IPC |
| M01 | `Peer.groups` | Always empty (`ipc.rs:334`), so there are no group filter chips and "Grupos: Ninguno" | The netmap has groups, `PeerInfo` lacks them. Needs IPC |
| M01, M10, M13 | `PeerPath` | `online` becomes `Direct { latency_ms: 0 }` ("Directo 0 ms"), else `Offline { since: 0 }` ("visto ahora"); `Relay` is never produced (`ipc.rs:336-340,657-661`) | No direct/relay flag, latency or last-seen in `PeerInfo`. The data plane knows the route (direct or relay). Needs IPC |
| M01 | DNS row "N bloqueados hoy" | `dns_blocked_today: 0` (`ipc.rs:314`) | `DnsStatus.stats.blocked` exists (counts since the service started) |
| M01, M09 | Exit node row | `name` and `region` are empty (`ipc.rs:304-313`), so the row reads " ()" (`network.rs:195`). An active exit shows "Directo 0 ms" | `ExitNodeInfo` (from `Request::ExitNodes`) has the name; the region is not in the IPC |
| M01 header | Avatar initials | The **device** name's first two letters (`ipc.rs:301`) | The account name comes from `WhoAmI` |
| M10 | `PeerDetail.os`, `seen` | Empty / `Ago(0)` (`ipc.rs:626-627`) | Not available |
| M10 | `access`, `my_groups` | `None` / empty (`ipc.rs:631-632`) | `ExplainSelf` gives allowed/no access; the ports and rule name are not member-visible by design |
| M13 | Exit choices | `region` empty; latency 0 (`ipc.rs:653-661`) | Region: coordinator `ExitNodeView.region`, admin only. Needs IPC to carry it |
| M14 | `policy_group` | The organization **domain**, so "Política de acme.internal" (`ipc.rs:696`) | The group that assigned the profile is not in `NodeDns`. Needs IPC |
| M14 | `blocked_today`, `queries_today` | Counters since the service started, labelled "hoy" (`ipc.rs:698-699`) | Daily counters do not exist |
| M14/M16 | `enforced` | Always `false` (`ipc.rs:695`) | Not modelled |
| M18 | `Account.email`, `provider` | `None` (`admin.rs:1807-1808` ipc), so a non-guest card shows two empty meta parts (`settings.rs:44-47`) | `WhoAmI` has no email or provider |
| M18 | `devices` | Forced to at least 1 (`admin.rs:1802`) | A member cannot read the directory, so it is always 1 |
| M19 | Mis dispositivos | For members: only this device, `PeerPath::Direct { latency_ms: 0 }` (`admin.rs:1828-1837`) | Members have no "my devices" call. Needs coordinator (`WhoAmI` devices or `MyDevices`) |
| M21 | Diagnóstico | See 1.2 | The NAT type is not known |
| N01–N20 | `SavedNetwork.coordinator` | Empty (`ipc/networks.rs:68`); N06/N08 show the domain | `NetworkInfo` has no coordinator host (known limit) |
| N | `account` | `NetworkInfo.account` is never filled by the service; the app falls back to the `WhoAmI` name for the active network only (`ipc/networks.rs:56-59`) | Needs the service to fill it |
| N | `guest`, `email`, `requested`, `checked`, `invite`, `provider`, `expired`, `revoked_on`, `last_connected` | All `false`/`None` (`ipc/networks.rs:60-75`). N12 cannot say when the request went out or was last checked; N13 cannot name the provider; N14 cannot give the date | `SavedNetwork` has `Standing`, `last check` and `added`, but `NetworkInfo` does not expose them |
| N05 | The target's saved exit node | Not reported (known limit) | Needs IPC |
| N13 | `NeedsLogin` | Never set: nothing tracks the provider session's expiry (known limit) | Needs service |
| E01/E02 | Expiry date, use count | Missing; the coordinator refuses without them | By design (README) |
| J02 | "needs approval" notice | Not in the link | By design |

### 2.2 Admin screens

| Screen | Field | Real value |
|---|---|---|
| A03 | `DeviceApproval.kind` | Always `Laptop` (`admin.rs:571`) |
| A08/A09 | `UserSummary.email` | `None` (`admin.rs:609`). `users.contact_email` exists for API placeholders; `UserView` lacks it |
| A08 | `admin` flag | Any role (`!roles.is_empty()`), including Auditor |
| A08 | Suspended state | Never (no suspension) |
| A09 | `provider`, `since`, `invite` | `None` / `""` / `None` (`admin.rs:677-679`). `joined` is the oldest device's creation date, used as a proxy |
| A09 | "Hacer admin" | `set_user_admin` grants **Admin de red** and revokes every role on "off" (known limit) |
| A11/A12 | `dns_profile`, `zone` | Not filled; see 1.2 |
| A24 | Blocked device detail | Same `PeerDetail` gaps as M10 |
| P01–P30 | Rules, requests, history, roles | Wired to real calls, but names come from a directory capped at 2 000 per kind, refreshed every 30 s, so larger organizations show short ids. `Explain` sends no instant (`Moment` is free text) |

### 2.3 Calls the coordinator offers that the app never makes

`DeviceRename`, `DeviceRevoke`, `DnsProfileCreate`, `ExplainExit`,
`GroupCreate`, `GroupRename`, `InviteRevoke`, `RequestUpdate`, `Settings`,
`SettingsSet`, `UserCreate`, every `Token*` and every `Webhook*`. Compare
`crates/acequia-core/src/control/admin.rs` (`enum AdminCall`) with
`grep -o 'AdminCall::[A-Za-z]*' src/backend/ipc/*.rs`.

---

## 3. Platform gaps

### 3.1 Android

| Area | State | Evidence |
|---|---|---|
| **Foreground service and ongoing notification** | None. The tunnel runs in the app process under istmo's `IstmoVpnService` (`foregroundServiceType=systemExempted`), but nothing sets its foreground notification ([The tunnel core is its own crate](decisions/mobile.md#12-15-the-tunnel-core-is-its-own): "Android needs `IstmoVpnService`'s optional foreground notification set from Kotlin"). Nothing in `crates/acequia-tunnel/src/mobile.rs` or the app configures it. Without it, MIUI/HyperOS (POCO) kills the process once the activity goes to the background, and with it the tunnel. This is the most likely cause of "doesn't work in the background" | `mobile.rs` (no notification), istmo gap |
| Battery and autostart restrictions | The app never asks to be excluded from battery optimization (`REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`) and never points the user to MIUI's autostart setting | istmo gap (opener intents / power plugin) |
| Always-on VPN | `StartOptions::default()` is stored as the profile configuration, so an always-on start resumes the device (`tunnel.rs:148-153`). But the app never offers the system "Always-on VPN" setting, and on phones "Iniciar con el sistema" is a no-op (`platform.rs:222-223`). A tunnel the OS stopped is restarted only when the UI asks for `Status` (`tunnel.rs:253-261`) | app + istmo (open `Settings.ACTION_VPN_SETTINGS`) |
| Blocklists | Not downloaded on phones: "the node does not … download blocklists" (`crates/acequia-tunnel/src/node.rs:19-21`). DNS shows pinned lists that block nothing | tunnel |
| Posture | Not reported on phones (same doc comment). Rules with `@requires` deny phones; P28/MP28 "Comprobar ahora" cannot pass | tunnel + an istmo device-posture source |
| Exit nodes | Not used on phones (`node.rs:19-25`, `node.rs:369` "Phones use no exit node"). M13 still lists exit nodes and lets the user pick one | tunnel (route `0/0` in `InterfacePlan`, kill switch); the `protect` hook is already in place |
| Notifications | Delivered only while the app process **and** its Freya event loop run: `relay_notices` (`ipc.rs:414-466`) feeds `deliver` inside the UI task (`shell.rs:276-294,346-362`). Dormant or killed UI means no approval notices. `POST_NOTIFICATIONS` is declared, but the app never asks for it at run time (Android 13+). `IstmoPlatform::notify` runs the istmo client future inside Freya's executor (`platform.rs:109-118`), the class of cross-thread wake the Android executor drops (see 4.1). **Not verified on a device** | app + istmo |
| Clipboard, share, opener, paste | All `spawn` an istmo client future in Freya's executor (`platform.rs:120-203`). Same risk: they may hang or only finish on the next input event. Not verified on a device | app / istmo |
| Deep links | `acequia://` VIEW filter is generated and the links feed is wired (`mobile.rs:61-73`). https links are not App Links (by design) | ok |
| Device name | Comes from `DeviceInfo.name`, which the Maven runtime `0.1.1-alpha.11` does not provide. The build now uses istmo alpha.14, so this is fixed only if alpha.14's Kotlin runtime has `name`. Needs a check | istmo |
| Logs | `log::info!("local tunnel: asking")` and `answered=` on **every** request (`tunnel.rs:200,205,211`), plus the VPN-consent infos. The events thread fetches every peer page on each `Peers` event, which multiplies these lines | app |
| Back button / predictive back | Not handled: Escape is handled on desktop (`shell.rs:391-404`); the Android back gesture probably closes the activity instead of popping the stack. Needs a device check | app / Freya |

### 3.2 Desktop

| Area | State |
|---|---|
| Tray | Works (five states, menu, network submenu). The exit node entry is not a submenu (`desktop.rs:271`); "attention" ignores approvals and posture (`desktop.rs:305`); the menu re-reads Status and Networks over blocking IPC on every event (`desktop.rs:419-424`) |
| Autostart | `istmo_autostart` registered (`desktop.rs:95-97`). The UI toggle defaults to `true` and never reads the OS state, so it can claim autostart is on when it is not (`store.rs:24-30`) |
| Service missing (O7) | "Instalar servicio" answers `Unavailable` (`ipc.rs:940`) |
| Windows | `acequia-app.exe` and the bundles are built but were never run on Windows ([Windows bundles](decisions/releases.md#12-15-windows-bundles-ship-the-signed-wintun)) |
| macOS | Popover placement and the `.pkg` are untested at run time |

### 3.3 iOS

The app does not compile for iOS: freya-winit 0.5 pulls `rfd` on every target
but Android, and rfd has no iOS backend ([Freya's rfd comes from
crates.io again](decisions/mobile.md#12-15-freyas-rfd-comes-from-crates-io); the change Freya needs is in docs/upstream.md). The tunnel
extension crate (`crates/acequia-ios-tunnel`) is clippy-checked but has never
run. Rendering would be software-only (Freya has no iOS GPU driver).

---

## 4. Behavioural bugs and risks

### 4.1 Android: requests block the UI thread, and the timeouts disagree

- `TunnelTransport::request_async` runs `pollster::block_on` on the calling
  thread, which is Freya's UI thread (`tunnel.rs:294-300`). Every backend
  call freezes the UI until the node answers.
  - Admin screens make many sequential calls. `Admin::directory()` reads
    every page of users, groups and devices, then exit nodes and roles
    (`ipc/admin.rs:188-297`). `dns_profiles` adds up to 50 `DnsGroup`
    calls (`ipc/admin.rs:1657-1665`). `status()` makes Status, Networks,
    `WhoAmI` and Requests (`ipc.rs:561-596`).
  - Each of these goes to the coordinator, so the UI hangs for a full
    coordinator round trip per call. Android raises an ANR at 5 s.
- `Up`, `Login` and `Join` while the tunnel is down call `start_blocking`.
  It waits for the VPN consent dialog plus up to `START_WAIT` = 20 s for the
  node to answer, all on the UI thread (`tunnel.rs:185-190,229-249`). The
  consent `Activity` needs the UI to stay responsive, so this risks an ANR or
  a deadlock.
- **Timeout mismatch.** The app waits 3 s for the in-process node
  (`tunnel.rs:206`). The node waits `CHANGE_WAIT` = 5 s for changes and
  `ADMIN_WAIT` = 10 s for admin relays (`crates/acequia-tunnel/src/node.rs:62-64`).
  The coordinator gets `ADMIN_TIMEOUT` = 8 s (`crates/acequia-ipc/src/lib.rs:73`).
  - `Request::Join` first resolves the coordinators (up to 3 s), then waits
    `CHANGE_WAIT` (`node.rs:355-371`).
  - Any admin call or join slower than 3 s comes back as "the tunnel did not
    answer". That is a `TransportError`, which `map_error` turns into
    `ServiceDown` ("El servicio de acequia no responde", `ipc.rs:219`).
  - The coordinator's typed answer, a join error (E01 to E08) or an
    `AdminError`, is lost. **This matches "join screen did not show
    coordinator errors".**
- **Cross-thread wakes.** Only timers were moved to the thread-and-oneshot
  `sleep` (`backend.rs:244-259`, commit ce0677f).
  - The UI still awaits futures woken from other threads: the events channel
    (`shell.rs:276-294`), the theme and link feeds (`shell.rs:194-231`) and
    every istmo plugin future in `platform.rs`.
  - Pick one rule and apply it everywhere. Either every await that crosses
    threads goes through a waker Freya resumes (and that is verified on a
    device), or the work moves off the UI thread and comes back through a
    single proven channel.

### 4.2 The join flow hides coordinator errors (all platforms)

- `join_outcome` waits up to 5 minutes (`JOIN_WAIT`, `ipc.rs:122`).
- While the state is `Registering` it never looks at `status.last_error`
  (`ipc.rs:160`). An unreachable coordinator, or a refusal the node keeps
  retrying, leaves J03 spinning for 5 minutes and then shows
  `CoordinatorUnreachable`.
- J03 should show `last_error` (and the session's backoff) while it waits.
- On phones the start path answers `Done` as soon as the OS tunnel answers
  (`tunnel.rs:242-249`), so everything goes through this polling loop.
- Errors that are not join errors come back as a snackbar after going back to
  J02 (`join.rs:580-583`), not as a board.

### 4.3 Data shown as fact that is not

- "Directo 0 ms" for every online peer, exit node and coordinator: `online`
  only means "has a coordinator session".
- "Sin acceso" in red on every peer.
- "Probar conexión" always succeeds.
- "Registro exportado".
- "N bloqueados hoy" is always 0 on M01, while M14 shows the real counter.
- The exit row reads " ()".
- These erode trust more than an honest "Sin dato" would. UX.md says "an empty
  value is a word (Sin asignar)".

### 4.4 Optimistic toggles that never revert on failure

- LAN access (`network.rs:734-743`).
- Approve members (`screens/admin.rs:131-140`, error swallowed).
- Autostart (`settings.rs:90-94`, error only logged).
- Each should revert on `Err` or be hidden while the call is `Unavailable`.

### 4.5 Events and caches

- **Events.** The events thread re-subscribes every 5 s while the service is
  down (`ipc.rs:479-492`).
  - On each `Peers` event it reads the whole peer list synchronously, page by
    page (`ipc.rs:515`, `ipc.rs:1124-1141`). That is O(peers) IPC per change;
    on phones it means log lines and allocations for every netmap delta.
  - On each `State` event with a stale account it calls `WhoAmI` and
    `Requests` (`ipc.rs:510-512`). With no coordinator these fail every time
    and `forget_account` resets freshness, so each state event retries (the
    comment at `ipc.rs:378-380` says the opposite).
- **Caches.** The directory is reused for 30 s and the account for 60 s.
  `invalidate()` runs on notices, switches and writes. An admin who changes
  something from the CLI or another device sees stale names for up to 30 s
  unless a `PolicyChanged` notice arrives, and directory-only changes emit
  none.
- **Notice relay.** `relay_notices` waits `NOTICE_RETRY` = 30 s after every
  refusal (`ipc.rs:47,424-428`). A user who becomes operator gets notices up
  to 30 s late.

### 4.6 Smaller issues

- `map_status` maps any `SessionState::Stopped` (revoked, key mismatch, not
  approved) to M06 "Sesión expirada" (`ipc.rs:287`), and the Revoked/rejected
  cases have their own wording in the design.
- `Status` avatar initials come from the device, not the person
  (`ipc.rs:301`).
- `check-access` defaults to mock device names (`governance.rs:141-152`).
- P17 shows an error banner as its empty state (`governance.rs:156-158`).
- The `Diagnóstico` hint promises 30 minutes of logs.

---

## 5. Prioritized fix list

Effort: S < ½ day, M 1–3 days, L > 3 days. Dep: where the change lives.

### P0: blocks testing on the phone

| # | What | Where | Effort | Dep | Penpot |
|---|---|---|---|---|---|
| P0-1 | Foreground service with an ongoing notification for the VPN (status, network, Disconnect action), started with the tunnel. Plus a prompt for battery-optimization exclusion and the MIUI autostart hint | `crates/acequia-tunnel/src/mobile.rs` start path; istmo-vpn (`IstmoVpnService` notification API) | M | istmo + tunnel | No (design needed: ongoing notification copy, battery prompt) |
| P0-2 | Stop blocking the UI thread on phones: run `request_inner` and `start` on a worker thread and hand the result back through the one channel type proven to wake Freya on Android (or fix the executor wake in Freya or istmo) | `src/backend/tunnel.rs:185-190,289-300` | M | app (maybe Freya/istmo) | n/a |
| P0-3 | Align the timeouts. The local request timeout must exceed the node's wait per request kind: ≥ `ADMIN_WAIT` (10 s) for `Admin`, ≥ 3 s + `CHANGE_WAIT` for `Join`/`Login`/`Enroll`. A timeout must not become `ServiceDown`; give it its own error | `tunnel.rs:206`, `ipc.rs:217-231`, `node.rs:62-64` | S | app | n/a |
| P0-4 | Join shows coordinator problems while it waits: surface `status.last_error` (and that the node keeps retrying) on J03 and stop after a bounded wait with a board (E-style "No hay contacto con el coordinador") instead of 5 minutes of spinner | `ipc.rs:128-164`, `join.rs:553-586,800+` | S | app | Partly (O3 Unirse-error exists; J03 error state not drawn) |
| P0-5 | Verify on the device which UI awaits resume (events feed, notifications, clipboard, share, paste, opener) and route every cross-thread wake through the proven mechanism | `shell.rs:194-294`, `platform.rs:109-203` | M | app/istmo | n/a |
| P0-6 | Remove per-request info logs (`local tunnel: asking/answered`) or demote them to `trace` | `tunnel.rs:200,205,211` | S | app | n/a |

### P1: visible gaps

| # | What | Where | Effort | Dep | Penpot |
|---|---|---|---|---|---|
| P1-1 | Stop showing invented facts: "Probar conexión" either pings for real (add `Request::Ping` to the IPC, as the CLI already wants) or is hidden; "Sin acceso" only when `ExplainSelf` says so; `Directo 0 ms` becomes "En línea" with no latency until the data plane reports one; "Exportar registro" saves a file (istmo share/file save) or is renamed to copy; the M01 DNS row uses `dns.stats.blocked`; the exit row uses the `ExitNodes` name | `network.rs:589,617`, `ipc.rs:304-340`, `settings.rs:418-430` | S–M | app (+IPC for ping) | Yes (M10, M11, M21) |
| P1-2 | Extend `PeerInfo` with owner name, groups, path (direct/relay plus region) and last handshake/latency, and map them | `crates/acequia-ipc/src/types.rs:1023`, service and tunnel `status.rs`, `ipc.rs:328-342` | M | IPC + service/tunnel | Yes (M01, M10, M11) |
| P1-3 | Exit nodes on phones (route `0/0` while in use, DNS through the exit node, kill switch); until then hide M13 on phones | `crates/acequia-tunnel/src/node*`, `network.rs:654+` | L | tunnel | Yes (M13, M22, N05) |
| P1-4 | Blocklist downloads on phones (compact `FetchConfig`, cache in the state directory) | `crates/acequia-tunnel/src/node*` | M | tunnel | Yes (M14) |
| P1-5 | Posture on phones: screen lock, OS current, client version through istmo device info | tunnel + istmo | M | istmo + tunnel | Yes (P28, MP28) |
| P1-6 | Integrations, tokens and webhooks first (the coordinator API is complete): G01/G02/G06 hub, K01–K22, W01–W14, a SecretField component, an `integrations` arm in `open_link` | new `src/ui/screens/integrations*.rs`, `src/backend/ipc/admin.rs`, `screens.rs:111-142` | L | app | Yes (page 10) |
| P1-7 | Wire the existing coordinator calls: `GroupCreate`/`GroupRename` (A11 "+"), `InviteRevoke` (A05), `DeviceRename`/`DeviceRevoke` (A24, M19, A09), `RequestUpdate` (P16), `Settings`/`SettingsSet` (request expiry, posture staleness, `people_admins_create_tokens`) | `src/backend/ipc/admin.rs`, `screens/admin.rs:630`, `invites.rs`, `settings.rs` | M | app | Yes |
| P1-8 | Persist local settings (theme, notifications, autostart) and read autostart's real state from istmo; hide autostart on phones or turn it into "VPN siempre activa" (open the system VPN settings) | `store.rs:19-31`, `settings.rs:85-118`, `platform.rs:205-224` | S | app (+istmo opener intent) | Partly (M17; the phone variant is not drawn) |
| P1-9 | Ask for `POST_NOTIFICATIONS` at the right moment (after joining, or when an admin role appears) | `platform.rs`, onboarding | S | istmo-notifications | No |
| P1-10 | Fill the network list fields the service already holds: `account`, coordinator host, standing times (`requested`, `checked`), revoked date | `crates/acequia-ipc/src/types/networks.rs:113`, service, `ipc/networks.rs:56-75` | S–M | IPC + service | Yes (N06, N08, N12, N14) |
| P1-11 | My devices and account for members: a coordinator call for the caller's own devices and the identity (email, provider) | coordinator `WhoAmI`/new call, `ipc/admin.rs:1792-1844` | M | coordinator | Yes (M18, M19) |
| P1-12 | Hide or disable, with a reason, every control whose call is `Unavailable` (LAN access, request access, unblock, approve members, suspend, ask update, install service), and revert optimistic toggles on error | `network.rs:523,734`, `dns.rs:180`, `screens/admin.rs:131,517`, `requests.rs:244`, `onboarding.rs:529` | S | app | Yes (the boards assume they work) |
| P1-13 | Back gesture on Android pops the stack (`Nav::back`) before leaving | `shell.rs:391-404` | S | app/Freya | n/a |
| P1-14 | Admin home counters from real data: DNS lists (from `DnsProfiles`), approved exit nodes only; hide Identidad, Federación and Infraestructura counts until they exist | `ipc/admin.rs:438-451` | S | app | Yes (A02) |

### P2: polish

| # | What | Where | Effort | Dep | Penpot |
|---|---|---|---|---|---|
| P2-1 | Tray: exit node submenu; "needs attention" for approvals and posture | `desktop.rs:271,294-314` | S | app | Yes (T1) |
| P2-2 | Map `SessionState::Stopped` reasons to distinct screens (revoked, not approved, key mismatch) instead of M06 | `ipc.rs:285-292` | S | app | Yes |
| P2-3 | Avatar initials from the account, not the device | `ipc.rs:301` | S | app | Yes |
| P2-4 | DNS: label the counters "desde que arrancó" or add daily counters; the policy group name in `NodeDns` | `ipc.rs:685-704`, IPC | S/M | IPC | Yes (M14) |
| P2-5 | Probar acceso: device pickers from the directory (all devices, including this one), no mock defaults, neutral empty state | `rules/governance.rs:134-158` | S | app | Yes (P17) |
| P2-6 | Events: refresh peers incrementally (or page lazily) instead of reading every page per `Peers` event; back off `refresh_account` when the coordinator is unreachable | `ipc.rs:510-518,1124-1141` | S | app | n/a |
| P2-7 | Done (`AdminCall::DnsGroups`). `dns_profiles` N+1: one call returning assignments (coordinator) or cache per group | `ipc/admin.rs:1657-1665` | S | coordinator/app | n/a |
| P2-8 | Re-render the missing screenshots (M08, MP03, MP10, MP19) and fix the 30-minute log hint | `design/screens/app`, `settings.rs:449` | S | app | Yes |
| P2-9 | SCIM (S01–S12), suspension (A09) and federation (A21/A22): coordinator work first | coordinator | L | coordinator | Yes |
| P2-10 | iOS build: Freya without rfd on iOS (upstream), then device bring-up | Freya upstream | L | Freya | Yes (Mo) |

### Counts

- Section 1: 78 page-10 boards with no screen; 3 more boards partly
  implemented or unverified (T1, MP03/MP10/MP19); 27 screens or controls
  that are placeholders or fake their result.
- Section 2: 13 backend methods returning `Unavailable`; about 40 fields
  hard-coded, empty or mislabelled across member and admin screens; 31
  coordinator admin calls never used by the app (11 named, plus 7 `Token*`
  and 13 `Webhook*`).
- Section 3: 12 Android gaps (one of them, deep links, has no gap), 5 desktop
  gaps, iOS not buildable.
- Section 4: 6 groups of behavioural risks (UI blocking and timeouts, join
  errors, invented facts, optimistic toggles, events and caches, smaller
  issues).
- Section 5: 6 P0, 14 P1, 10 P2.

---

## Pass 2 (2026-12-21)

Screen by screen on the **real** backend: `tests/common/lab.rs` runs a
coordinator (SQLite in memory) and two tunnel nodes in the test process,
over the loopback data plane, and the app's `IpcBackend` talks to the
phone's node with the same `AppMessage`s it sends through istmo's VPN plugin
(`LabTransport`, topics unioned like `TunnelTransport`). The organization is
the lab the report came from: owner `sergio` with `telefono` (the app) and
`pc-lab` (a Linux PC that answers echoes), group `lab` with a pinned
blocklist, rule `lab` (the group reaches itself), one unused invitation for
`ana`. The phone is an Android phone that allowed background running.
`cargo test -p acequia --test flows lab_tour -- --ignored` with
`SCREENSHOT_DIR` / `TEXTS_DIR` renders every screen below; `lab_*` flows
assert the main paths.

Found first, under every screen on phones: the tunnel node keeps **one**
set of topics for the whole app, and the app subscribes twice (state and
peers; notices). Whichever subscribed last won, so on a phone either the
state and peer events or the notices never arrived, and a tunnel started
again (Down then Up) published nothing until the app subscribed again.
`TunnelTransport` now sends the union of every subscription's topics,
filters what each receives (`Topics::union`, `Topics::wants`) and tells a
newly started tunnel the union.

| Screen | Before (real backend) | After |
|---|---|---|
| M01 Red | "1 dispositivos" | "1 dispositivo"; owner, group, path, DNS blocks in 24 h as before |
| M10/M11 Dispositivo, Probar conexión | Worked | Checked against a real echo through the lab ("pc-lab respondió en N ms") |
| M13 Exit node | "Ninguno" with no exits | Unchanged (phones use no exit node yet; another change) |
| M14 DNS | "0 listas" on phones | Unchanged here: phones do not download blocklists yet (another change) |
| M17 Ajustes | Empty second line under the name when there is no email or provider | Line only when there is something to say |
| M18 Cuenta | "Cuenta vinculada. Tus dispositivos son de ." for an account an admin made | "Cuenta de la organización: la creó un administrador de la red. Tus N dispositivos están a tu nombre"; with an email or a provider, says which |
| M19 Mis dispositivos | Worked | Checked |
| M21 Diagnóstico | "NAT: Sin errores" (the NAT is unknown) | Coordinator with the session state ("127.0.0.1:7447, conectado"); NAT only when known; "Último error" only when there is one |
| N Redes | Worked | Checked |
| A02 Admin | "Filtro DNS 0 listas" (counted profile lists only), "1 activas", "Compartidos 0" without federation | Lists the groups apply, by profile or their own; singular and plural; Compartidos hidden until federation or a share exists |
| A03 Aprobaciones | Worked | Checked (empty) |
| A05 Invitaciones | Every row's title empty (the code is shown once) | Each row named by its `aq-` selector, as J01 shows it; expiry counts started days ("7 días" for a week-long invite) |
| A06/A07 Nueva invitación | On a coordinator without `[invite] endpoints` (every LAN lab) the new invite said "El enlace se mostró una sola vez" and showed nothing to share | Shows the code once with Copiar (copied as a secret) and says to paste it with the coordinator's address; an invite opened from the list is titled "Invitación", not "Invitación lista" |
| A08 Usuarios | "0 dispositivo" | "0 dispositivos" |
| A09 Usuario | Empty line under the name | Line only with content |
| A11/A12 Grupos | "1 personas" | "1 persona"; detail checked |
| A17/P26 Filtro DNS | No profiles in a lab and no way to a group's lists; "Dominios permitidos" opened the mock's group 10; "Pedidos de desbloqueo 0" (no such call) showed a snackbar "3 pedidos de devs"; "Exigir el filtro" toggled nothing | Groups listed with what filters each (profile, "1 lista", "Sin filtro") and their allowed domains, each opening its group; profiles only when there are some; unblock requests and enforcement hidden where the backend has none |
| P26 Filtro DNS de un grupo | "Perfil Sin filtro" for a group with its own lists; the on/off toggle changed nothing; "Dominios siempre permitidos" and "Probar un dominio" opened a snackbar and the device check | "1 lista" with "Listas"; a state chip instead of the dead toggle; no dead actions |
| P01/P03 Reglas, editor | "Revisar cambios" with nothing changed led to "No se pudo cargar: No hay nada que cambiar" | Disabled until the rule differs from the saved one |
| P04 Revisar, aplicar | Worked | Checked: applying a port change as the sole owner reaches the coordinator's policy |
| P13 Solicitudes | Worked | Checked (empty) |
| P17-P19 Probar acceso | Candidates were the first 8 of this node's peers from a store the Admin tab never filled (empty on a phone opened on Admin), never this device; defaults were the mock's `lucia-mbp` and `build-01` | Every live device of the directory, this one first, with groups held directly or through the owner (`Backend::access_devices`); no defaults unless the route names them |
| P20/P21 Historial | Summaries and notes in English ("Created rule lab.", "applied with the coordinator CLI") | Spanish from the typed change ("Creó la regla lab.", "Le dio a sergio el rol Propietario."), the coordinator's CLI note hidden; requests too |
| P22/P23 Roles | Worked | Checked |
| P24 Exit nodes | "ACTIVOS (0)" alone; a pending exit node's "Revisar" only showed a snackbar, so nobody could approve one from the app | Empty state saying how a device offers itself; Aprobar and Rechazar (`Backend::decide_exit_node`, `Change::ExitNodeApprove`, applied or sent for approval) |
| P25 Compartidos | Reachable without federation | Hidden from A02 until federation or a share exists |
| A18 Infraestructura | "Relays y exit nodes" heading over nothing | Lists the exit nodes the device may use with their state; the section only when there is something |
| A19/A21 Identidad, Federación | Unavailable | Entry points stay hidden (no coordinator call) |
| AS Ajustes (Android) | "Permitidos/Bloqueados", AS03 "No hace falta bloquear conexiones sin VPN", AH01/AH02 boards with a laptop's name | "Permitidas/Bloqueadas", "No hace falta activar Bloquear conexiones sin VPN", `telefono-sergio` |

Still missing for lack of a source: the device OS and kind, per-peer
last-seen times, DNS query history and the policy group's name on M14,
blocklists, posture and exit nodes on phones (another change), identity
providers, federation, suspension, unblock and access requests.
