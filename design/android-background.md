# acequia on Android: running in the background and permissions

Status: proposal, 2026-12-21. Answers P0-1, P1-8, P1-9 and P1-13's
neighbour in `docs/app-audit.md`: the tunnel must survive the app going to
the background, the person must see that it runs and be able to stop it, and
the permissions Android (and Xiaomi/MIUI/HyperOS) need for that are asked
for once, explained, and fixable later.

Penpot: file **acequia**, page **11 Android - Segundo plano y permisos**,
drawn 2026-12-21: all 27 boards below (AN01 to AN07, AP01 to AP06, AS01 to
AS04, AH01, AH02, AD01 to AD08), built from page 01 copies; no text layer
holds a character beyond ASCII and Spanish letters. The Icon family gained
`battery` and `alert` (muted, light and dark, from `assets/icons`) and an
accent tone of `bell`, `battery`, `power` and `alert` for the step tiles.
Where the app (`design/screens/app/AP*`, `AS*`, `AH*`) differs from this
contract the boards follow the contract; see "Boards and app" at the end.
Boards (phone 390 by 844, light; dark copies prefixed `AD`):

| Board | Content |
|---|---|
| AN01 | Ongoing notification, collapsed: conectado |
| AN02 | Ongoing notification, expanded: conectado (with exit node line) |
| AN03 | Reconectando, collapsed and expanded |
| AN04 | Coordinador sin conexión, collapsed and expanded |
| AN05 | Esperando aprobación, collapsed and expanded |
| AN06 | Small icon: spec of `ic_stat_acequia` (24 dp grid, safe area, alpha only) |
| AN07 | Notification shade in context (status bar key icon, VPN notification next to others) |
| AP01 | Pre-permission: notificaciones (Android 13+) |
| AP02 | Pre-permission: ejecución en segundo plano (battery optimization) |
| AP03 | Guide: inicio automático en Xiaomi, Redmi y POCO |
| AP04 | Done: what was allowed and what was not, with "Corregir" per row |
| AP05 | Notifications denied: what stops working, "Abrir ajustes" |
| AP06 | Battery still optimized after the system dialog (limited) |
| AS01 | Ajustes on Android, everything allowed |
| AS02 | Ajustes on Android, restricted (battery optimized, notifications blocked, Xiaomi unconfirmed) |
| AS03 | Sheet: VPN siempre activa (what it does, steps, "Abrir ajustes de VPN") |
| AS04 | Detail: Ejecución en segundo plano (state, why, action) |
| AH01 | Red home with the background banner |
| AH02 | Red home after "Corregir" came back allowed (success snackbar) |
| AD01 to AD08 | Dark: AN01, AN02, AP01, AP02, AP03, AS02, AS03, AH01 |

Components reused from page 01: Icon, Banner (warning, info, success),
Btn (primary, secondary, ghost), Switch, NavRow (value, badge, toggle),
Segmented, Toast, Dialog, Header (stack), TabBar. Nothing on this page adds
a component; the notification boards draw the system's surface (they are
Android's, not ours) with the app's text and icon inside.

## 1. The ongoing notification

### Why

Android keeps a `VpnService` alive only while it runs as a foreground
service, and a foreground service must show a notification. Without it
MIUI/HyperOS kills the app process (and the in-process tunnel) a few
seconds after the activity leaves the screen. The notification is the
service's notification: one, ongoing, not dismissable, updated in place.

### Anatomy (Material, Android 12+ template)

- Small icon: `ic_stat_acequia` (section 1.3), tinted by the system.
- Header: app name "acequia", then the network label as the header's
  subtext ("Acme"), then the time the state began (the system draws the
  separators; the boards draw them as 2 px dots).
- Title (one line, semibold): the state sentence below.
- Text (one line collapsed, up to four expanded with `BigTextStyle`).
- One action: **Desconectar**. Tapping the body opens the app on the Red
  tab (`acequia://network`); when waiting for approval it opens O6.
- No large icon, no progress bar, no colour (`setColorized(false)`), no
  sound, no vibration, no heads-up. Channel "Estado de la VPN", importance
  `LOW`, category `service`, `setOngoing(true)`,
  `setForegroundServiceBehavior(IMMEDIATE)`, `setOnlyAlertOnce(true)`,
  visibility `PUBLIC` with a public version that says only "acequia está
  activa" (no network or device names on the lock screen).

### States and copy

| State (from `Status`) | Title | Collapsed text | Expanded text |
|---|---|---|---|
| Connected, N peers online | Conectado a **Acme** | N dispositivos en línea | N dispositivos en línea. Este equipo es **pixel-ana**, 100.64.3.7. |
| Connected, exit node in use | Conectado a **Acme** | N dispositivos en línea | N dispositivos en línea. Tu tráfico de internet sale por **madrid-1**. |
| Connected, 0 or 1 peers | Conectado a **Acme** | Ningún otro dispositivo en línea / 1 dispositivo en línea | same plus the device line |
| Reconnecting (session lost, backoff) | Reconectando a **Acme** | Probando de nuevo en 8 s | La red del teléfono cambió o se cortó. Las conexiones vuelven solas; no hace falta hacer nada. |
| Coordinator unreachable, tunnel up | **Acme**: coordinador sin conexión | Tus dispositivos siguen conectados | Tus dispositivos siguen conectados entre sí. Los cambios de la red llegan cuando el coordinador vuelva. |
| Pending approval | Esperando aprobación en **Acme** | Código 4F2A 9C10 | Un administrador de Acme tiene que aprobar este dispositivo. Dale este código: 4F2A 9C10. |

Rules:

- Counts are the peers the service reports online (`Event::Peers.online`),
  never "Directo 0 ms" style facts it does not have.
- The countdown ("en 8 s") comes from the session backoff; when it is not
  known the text is "Probando de nuevo".
- Updates are coalesced: at most one update every 2 s, and only when the
  text changes (peer counts that flap are not worth a redraw).
- "Desconectar" sends `Down`. The service stops, the notification goes away
  with it; a snackbar is not possible (the app may be closed), so nothing
  else is shown. The next tap on the app shows the Connection card off.
- Disconnected by the person: no notification (the service is not running).
  Disconnected by the OS or a crash: no notification either; the home
  banner (section 4) and "VPN siempre activa" (section 3) are the remedies.
- Notices (approvals, posture, requests) stay on their own channel
  "Avisos" and never replace this notification.

### 1.3 Small icon

`ic_stat_acequia`: the partidor's small-size cut
(`design/logo/final/acequia-symbol-small-white.svg`, 30-unit gutters, open
channels) scaled to a 20 dp live area inside a 24 dp canvas, alpha only
(white on transparent), shipped as a vector drawable. The source dot stays
(it reads as the centre at 24 dp; at 16 dp in the status bar the gutters
stay open because of the small cut). One icon for every state: Android
already puts its own key icon in the status bar while a VPN runs, and the
state is the title's job, never the icon's colour.

## 2. First connection on a phone: permission flow

### When it shows

Once, right after the first successful connection on this phone: after
J04/MJ04 "Listo", or after the first `Up` that follows the VPN consent
(Mo04). Never during onboarding (the person has not seen the value yet),
never on a later launch automatically. Each step is skipped when it has
nothing to ask:

1. **AP01 Notificaciones**: Android 13+ and `ensure_permission` would ask
   (`PermissionState::NotDetermined`). Below 13 or already decided: skip.
2. **AP02 Ejecución en segundo plano**: `PowerManager.isIgnoringBatteryOptimizations`
   is false. Already exempt: skip.
3. **AP03 Inicio automático (Xiaomi)**: `Build.MANUFACTURER` is Xiaomi,
   Redmi or POCO and the person has not confirmed it before. Other brands:
   skip.
4. **AP04 Listo**: only when at least one step was answered "Ahora no" or
   came back denied; otherwise the flow ends on the Red tab with the
   snackbar "Todo listo para funcionar en segundo plano".

The flow is a stack above the tabs (like the join flow): Android back on
any step means "Ahora no" for that step and moves on; a progress line
("Paso 1 de 3") counts only the steps that will show.

### Copy

**AP01** (icon `bell`):
- Title: "Avisos de acequia"
- Body: "acequia te avisa cuando hay algo que hacer: un dispositivo
  esperando tu aprobación, una regla que te quitó acceso o una revisión de
  seguridad que falla. Además, Android muestra la VPN activa en la barra
  de notificaciones, con un botón para desconectarla."
- Reassurance line (muted): "No usamos avisos para publicidad. Podés
  elegir cuáles recibir en Ajustes."
- Buttons: **Permitir** (primary), **Ahora no** (ghost).
- Permitir runs `NotificationsClient::ensure_permission`; the system
  dialog appears on top.

**AP02** (icon `battery`):
- Title: "Mantener la VPN activa"
- Body: "Para que tus dispositivos te sigan encontrando con la app
  cerrada, acequia tiene que seguir funcionando en segundo plano. Android
  te va a preguntar si la dejás sin restricciones de batería."
- Detail row: "Uso de batería: casi nada mientras no hay tráfico." (muted)
- Buttons: **Permitir**, **Ahora no**.
- Permitir opens `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` for the
  package (a VPN app is an accepted use of this permission in Play policy);
  if the intent is not resolvable, `ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS`.

**AP03** (icon `power`):
- Title: "Un paso más en Xiaomi"
- Body: "MIUI y HyperOS cierran las apps que no tienen permiso de inicio
  automático, aunque la VPN esté activa. Sin este permiso, acequia se
  desconecta cuando cerrás la app o reiniciás el teléfono."
- Steps (numbered circles drawn as shapes, not glyphs):
  1. "Activá Inicio automático para acequia."
  2. "En Ahorro de batería, elegí Sin restricciones."
- Buttons: **Abrir ajustes de Xiaomi** (primary; Permitir's role here,
  since there is no system dialog), **Ya lo hice** (secondary, shown after
  returning from the settings), **Ahora no** (ghost).
- The setting cannot be read back; "Ya lo hice" stores
  `xiaomi_autostart_confirmed = true`. Intents tried in order:
  `com.miui.securitycenter/com.miui.permcenter.autostart.AutoStartManagementActivity`,
  then the app's details page (`ACTION_APPLICATION_DETAILS_SETTINGS`).

**AP04** Listo con pendientes:
- Title: "acequia está conectada"
- Body: "Algunas cosas quedaron sin permitir. Podés cambiarlas cuando
  quieras desde Ajustes."
- One NavRow per step with its result as a value word ("Permitidos",
  "Bloqueados", "Sin restricciones", "Optimizada", "Sin confirmar") and a
  "Corregir" action on the ones not allowed. Button **Ir a la red**.

### Denied and limited states

- **AP05 Notificaciones bloqueadas** (after the system dialog says no, or
  from Ajustes): Banner warning "Los avisos están bloqueados". Body: "La
  VPN sigue funcionando, pero no vas a ver aprobaciones pendientes ni
  cambios de acceso hasta que abras la app, y Android puede esconder el
  aviso de VPN activa." Button **Abrir ajustes de notificaciones**
  (`ACTION_APP_NOTIFICATION_SETTINGS`; after two refusals Android no longer
  shows its dialog, so every later fix goes there), ghost **Seguir sin
  avisos**.
- **AP06 Batería optimizada** (the person refused the system dialog or the
  phone ignored it): Banner warning "Android puede cerrar la VPN en segundo
  plano". Body: "Con la batería optimizada, Android detiene acequia al rato
  de cerrar la app. Vas a ver que tus dispositivos no te encuentran."
  Buttons **Abrir ajustes de batería**, **Seguir así**.
- Restricted (`ActivityManager.isBackgroundRestricted`, the "Restringida"
  battery setting of Android 9+): same as AP06 with the value word
  "Restringida"; the only fix is the app's battery page.

## 3. Ajustes on Android

The phone's Ajustes replaces "Iniciar con el sistema" (a desktop setting)
with a **Segundo plano** section. Rows and their values:

| Row (Icon) | Value | Action |
|---|---|---|
| VPN siempre activa (`shield`) | "Activada" / "Desactivada" (from `VpnService.isAlwaysOn()`, reported by the tunnel) | Opens AS03 |
| Ejecución en segundo plano (`battery`) | Badge: "Sin restricciones" (success), "Optimizada" (warning), "Restringida" (danger) | Opens AS04 |
| Inicio automático de Xiaomi (`power`; Xiaomi only) | "Confirmado" / "Sin confirmar" | Opens AP03 again |
| Notificaciones del sistema (`bell`) | "Permitidas" / "Bloqueadas" | Opens AP05 when blocked, the app notification settings when allowed |
| Avisos de acequia (`bell`) | Switch | The app's own setting: when off, notices are not shown as OS notifications (the ongoing VPN notification stays) |

Then "Tema" (Segmented Sistema, Claro, Oscuro), Diagnóstico, Acerca de,
Cerrar sesión as today.

- Values are re-read every time Ajustes or the home screen becomes visible
  (`onResume`), because every fix happens in system settings outside the
  app.
- **AS03 VPN siempre activa** (bottom sheet): "Con VPN siempre activa,
  Android vuelve a conectar acequia cuando reiniciás el teléfono o si el
  sistema la detiene." Steps: "Tocá Abrir ajustes de VPN. Tocá el engranaje
  junto a acequia. Activá VPN siempre activa." Info Banner: "No hace falta
  activar Bloquear conexiones sin VPN: acequia solo lleva el tráfico de tu
  red, y con esa opción te quedarías sin internet si acequia se detiene."
  Button **Abrir ajustes de VPN** (`Settings.ACTION_VPN_SETTINGS`).
- **AS04 Ejecución en segundo plano**: the state as a Banner (success,
  warning or danger), the why in one paragraph (AP02's body), the action
  **Abrir ajustes de batería** and, on Xiaomi, a NavRow to AP03.

### Persisted settings

`LocalSettings` is written to the app's data directory (istmo paths) on
every change and read at start: `theme` (System, Light, Dark),
`notices` (bool, default true), `autostart` (desktop only, default true;
the shown value is read from istmo autostart, not from the file),
`xiaomi_autostart_confirmed` (Android), `background_flow_done` (Android:
the first-connection flow ran), `background_banner_snoozed_until`
(Android, Unix seconds).

## 4. Home banner when background running is restricted

Shown on the Red tab (M01/Mo01), under the Connection card, when the
tunnel is on and either the battery state is Optimizada or Restringida, or
the phone is a Xiaomi without the autostart confirmation.

- Banner warning, icon `alert`: title "Android puede cerrar la VPN en
  segundo plano", text "Con la batería optimizada, acequia se detiene al
  cerrar la app." (Xiaomi: "Falta el permiso de inicio automático de
  Xiaomi."), actions **Corregir** (opens AP02 or AP03, whichever applies
  first) and **Más tarde** (snoozes for 7 days).
- Never shown before the first-connection flow ran, never while
  disconnected, and never more than one banner at a time (it ranks below
  connection errors).
- When the person comes back from system settings with the restriction
  gone, the banner leaves and the success snackbar says "Listo: acequia
  puede seguir activa en segundo plano" (AH02).

## 5. What the app and the tunnel call

| Need | Call | Where it lives |
|---|---|---|
| Foreground notification of the VPN service | Notification set on `IstmoVpnService` (`startForeground`), updated from the tunnel's status | **istmo gap**: istmo-vpn has no API for the service notification; add `TunnelHandler` notification content (title, text, big text, action ids, content intent) to istmo-vpn, driven by `acequia-tunnel::mobile` |
| "Desconectar" action | Action intent handled by the service, delivered to the tunnel as `Down` | istmo-vpn (action callback) + tunnel |
| Notification permission | `istmo_notifications::NotificationsClient::ensure_permission` / `permission()` (`PermissionState::{Granted, Denied, NotDetermined, NotRequired}`) | exists |
| Channel "Estado de la VPN" | channel declared by the app's notification config | istmo-notifications build config |
| Battery state | `PowerManager.isIgnoringBatteryOptimizations`, `ActivityManager.isBackgroundRestricted` | **istmo gap**: a power plugin (state + request) |
| Ask for the exemption | `ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` (+ `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS` in the manifest) | same istmo plugin |
| Open system pages | `ACTION_VPN_SETTINGS`, `ACTION_APP_NOTIFICATION_SETTINGS`, `ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS`, `ACTION_APPLICATION_DETAILS_SETTINGS`, the MIUI autostart activity | **istmo gap**: istmo-opener opens URLs only; add named system-settings targets |
| Manufacturer | `Build.MANUFACTURER` | istmo device info (check it exposes it) |
| Always-on state | `VpnService.isAlwaysOn()` / `isLockdownEnabled()` in the service, reported in `Status` | istmo-vpn + tunnel + IPC (`Status` field) |
| Resume re-check | app lifecycle resume | istmo lifecycle plugin |

## 6. Open questions

1. Should the ongoing notification offer "Cambiar red" for people with
   several saved networks? Not now: one action keeps the row simple and
   switching needs the switcher's confirmation rules.
2. Android 14 lets the person dismiss some foreground-service
   notifications; `IMMEDIATE` plus `systemExempted` keeps it, to verify on
   a device.
3. iOS has no equivalent of any of this (the system owns the VPN status);
   the page is Android only.

## Boards and app

Differences found on 2026-12-21 between the drawn boards and the app's
screenshots; the boards follow the contract unless said otherwise.

1. AS01/AS02 "Notificaciones del sistema": the contract says "Permitidas" /
   "Bloqueadas"; the app reuses AP04's "Permitidos" / "Bloqueados" (avisos).
2. AS01/AS02 "Inicio automático de Xiaomi": the contract gives a value word;
   the app draws it as a warning or success pill like the battery row.
3. AS03: the contract's info Banner reads "No hace falta activar Bloquear
   conexiones sin VPN: ..." (drawn as that title plus the rest as body); the
   app's title is "No hace falta bloquear conexiones sin VPN", dropping
   "activar" and the setting's name.
4. AS04: the contract asks for AP02's whole body; the app keeps only the
   first sentence, since nothing on AS04 opens a system dialog. The app's
   wording is better here; the boards keep the contract's text until this
   section is settled. The state banner sentences and the "Uso de batería"
   note on AS04 are the app's (the contract names neither); the boards
   draw them as the app does.
5. AP04 rows: the contract gives a value word per row; app and boards show
   it as a toned pill (NavRow `badge` copy) followed by "Corregir" and a
   chevron.
6. AP05 and AP06 keep the step header of AP01/AP02 (progress line, icon,
   title) with the warning Banner as the body, as the app does; the
   contract does not say.
7. AH01: Banner has one action slot, so "Corregir" and "Más tarde" share
   the action line on the board; the app draws two actions.
8. The Connection card on AH01/AH02 shows `laptop-sergio` in both app and
   boards (the component's and the mock's default); on a phone it should be
   the phone's own name.
9. AN01 to AN07 have no app counterpart: the notification depends on the
   istmo-vpn gap in section 5.
