# acequia: UI/UX

Source of truth for screens and components: the Penpot file **acequia**
(project "Apps Desktop"):
<https://design.penpot.app/#/workspace?team-id=0934fdb1-9078-8011-8004-2106f834990c&file-id=b0f0dfde-066d-80eb-8009-165bf1b00b0b>.
Approved 2026-12-13, revised 2026-12-15 (no decorative glyphs, pickers,
invite links and QR) and 2026-12-16 (several networks with fast switching). Colours come from `design/palette/tokens.json`.

## Shape of the app

One UI everywhere. On desktop it is the tray popover (360 by 600) of the
`acequia` app; on Android and iOS the same screens fill the display
(390 by 844). The desktop window is never a "normal" app window.

- **Tabs:** Red, DNS, Ajustes. Admins get a fourth tab, Admin, with a badge
  for pending approvals. The role changes the tab bar and adds admin-only
  actions inside shared screens (e.g. "Crear regla" on a blocked device);
  nothing else forks.
- **Network switcher:** the root header shows the active network (initial
  tile, name, domain and account) and opens the list of saved networks:
  a dropdown panel in the tray popover, a bottom sheet on phones. One
  network is active at a time; tapping another switches in one step.
  Behaviour contract: `design/networks.md`.
- **Stacks:** each tab pushes detail screens with a back header. No sidebar,
  no nested tabs.
- **Language:** the boards are written in Spanish; the app also speaks
  English. It follows the system's interface language (the first of the
  person's preferred languages it has, English otherwise) and changes
  live; Ajustes offers "Idioma" (Sistema, English, Español) below "Tema".
  Copy lives in the catalogs of `crates/acequia-i18n/locales`, never in
  screens; the English copy is written for the product, not translated
  word for word, and follows the same no-glyph rule.
- **Tray icon:** monochrome template icon with five states (connected,
  connecting, disconnected, needs attention, error). Click opens the popover;
  right-click opens the native menu (connect/disconnect, network, exit node,
  DNS, open, settings, quit) with the platform's accelerators (Ctrl on Linux and
  Windows, Cmd on macOS, drawn by the OS).

## Penpot pages

| Page | Content |
|---|---|
| 00 - Fundamentos | Semantic colours (light/dark), type scale (Inter Tight), spacing and shape, UX decisions |
| 01 - Componentes | 31 component families (SecretField added for page 10) with variants; `Theme` is a variant property |
| 02 - Flujo | Navigation map per tab and role, including the invite-link column |
| 03 - Tray - Miembro | O1 to O7 onboarding, M01 to M23 member screens, T1 tray icon and native menu |
| 04 - Tray - Admin | A01 to A12 and A17 to A24 admin screens (A13 to A16 removed, see page 07) |
| 05 - Mobile | Mo01 to Mo06 phone layouts, VPN permission, invite created |
| 06 - Oscuro | D01 to D11 dark theme from the same instances |
| 07 Admin - Reglas de acceso | P01 to P30 and MP boards, see `design/policy-editor.md` |
| 08 Invitaciones - enlace y QR | J01 to J06 join from a link, E01 to E08 link errors, I01 to I03 invite pickers, MJ01 to MJ05 mobile, see `design/invites.md` |
| 09 Redes - cambio rapido | N01 to N20 switcher, switching, edge states, saved-network management, the end of joining an additional network and the 10-network limit; MN01 to MN08 mobile; DN01 to DN07 dark; see `design/networks.md` |
| 10 Admin - Integraciones | G01 to G06 navigation and per-role hubs; K01 to K22 API tokens (never-expiring, people-admin and read-only views); W01 to W14 webhooks (content choice, read-only detail); S01 to S12 SCIM provisioning; H01 to H04 HR onboarding through the API; MI01 to MI10 mobile; DI01 to DI10 dark. Contract in `design/integrations.md` |
| 11 Android - Segundo plano y permisos | AN01 to AN07 ongoing VPN notification (conectado, reconectando, coordinador sin conexión, esperando aprobación; small icon `ic_stat_acequia`); AP01 to AP06 first-connection permission flow (notificaciones, batería, inicio automático de Xiaomi, pendientes, denied and limited); AS01 to AS04 Ajustes on Android (VPN siempre activa, ejecución en segundo plano, notificaciones); AH01 and AH02 home banner; AD01 to AD08 dark. Contract in `design/android-background.md` |

## Components

Button (4 kinds by default/hover/pressed/focus/disabled/loading), IconButton
(default/hover/focus/pressed/disabled), Switch (on/off by
default/hover/focus/pressed/disabled/loading), Checkbox (off/on/mixed by
default/hover/focus/pressed/disabled/error), Radio (off/on by the same),
Status (connected/relay/connecting/offline/blocked, each with its own shape),
Connection (connected/connecting/degraded/disconnected/error; device name and
copyable address on their own lines), Chip (filter and filter-selected by
default/hover/focus/pressed/disabled, removable `input` chips with an error
state, group/admin/guest/pending/blocked), Badge, Avatar (user/guest),
Banner (info/success/warning/danger), Input
(default/hover/focus/filled/error/disabled/read-only/loading), PickerField
(empty/filled/hover/focus/error/disabled/read-only/loading), Search
(default/hover/focus/filled/disabled/loading), PickerRow (multi and single by
default/hover/focus/pressed/selected/indeterminate/disabled; the type badge
is a nested Icon: `users` group, `user` person, `laptop` device, `ticket`
placeholder), SelectCard
(off/on by default/hover/focus/pressed/disabled), PeerRow (5 network states by
selected, plus hover/focus/pressed), NavRow
(link/value/badge/toggle/destructive/disabled, plus hover/focus/pressed;
its leading icon is a nested Icon, chosen per copy by switching `Name`),
DetailRow (text/copy/badge/link), InviteLink
(default/hover/focus/pressed/copied/expired), QRCode
(default/loading/expired/used/revoked), Header (root: `NetworkSwitcher` plus Avatar, stack, stack-action),
TabBar (member by 3, admin by 4), Segmented (default/focus/disabled), Dialog
(destructive/confirm), Toast (success/success-undo/info/warning/loading/error),
EmptyState (peers/search/approvals/blocked), RuleCard
(active/disabled/error/focus/pending), NetworkSwitcher
(closed/open/attention/switching), NetworkRow
(active/available/switching/pending/relogin/unreachable/revoked, with a
hidden alert Badge for an approval), TrayIcon (5 states by light or dark
menu bar), Keycap, Icon (18 px, `Theme` light/dark by `Tone` muted, danger
or accent by `Name`: 37 names in muted (`battery` and `alert` added for
page 11 from `assets/icons`), `trash`/`logout`/`ban` in danger,
`users`/`user`/`laptop`/`ticket`/`bell`/`battery`/`power`/`alert` in
accent; each glyph's paths carry
unique names so switching `Name` on a nested copy never keeps the old
shape, and the colour lives in the variant because a colour override is
lost on a switch).

## Decisions

- Status first: the Connection card and its switch lead every Red screen.
- A network state is never colour alone: shape plus text on every indicator.
- No decorative glyphs in the UI text: no arrows, middle dots, bullets,
  check or cross marks, ellipsis characters, guillemets or dashes used as
  separators. What they tried to say is designed instead:
  - metadata is a phrase with commas ("De sergio, en devs") or a labelled
    DetailRow, never "a · b";
  - path and latency are their own columns in PeerRow (latency right-aligned
    in a 36 px column, so values line up across rows);
  - direction and navigation are chevron icons from the icon set (rule
    subject to target, submenus, pushes in the flow map);
  - status is a chip or badge with colour and a word ("Usada", "Vencida");
  - a check in a menu is the `check` icon; keyboard accelerators are text
    ("Ctrl+D") because the OS draws them;
  - work in progress is a spinner icon plus a verb without an ellipsis
    ("Conectando");
  - long values (links, fingerprints) are cut by the layout with a fade at
    the right edge, never with an ellipsis character;
  - quoted names are set in semibold instead of quotation marks;
  - an empty value is a word ("Sin asignar"), never a dash.
- Choose, don't type: every field that names something in the directory
  (groups, people, devices, exit nodes, DNS profiles, roles, invite target)
  is a picker: search, checkbox or radio rows with counts, chips of what is
  chosen and the count in the field label. Free text is left for names,
  addresses, secrets and descriptions.
- Blocked explains itself: the detail names the missing rule and offers
  "Pedir acceso" (member) or "Crear regla" and "Probar acceso" (admin).
- Admin lives in the tray, no web console: short lists, one-column editors,
  "Probar acceso" to check a rule before saving it.
- Destructive actions use a dialog naming the object and the consequence;
  everything else applies at once with a snackbar and undo.
- Invites travel as a link and a QR that carry everything needed to join;
  the person who opens one confirms the organisation and coordinator before
  joining. The invite is shown once. Details in `design/invites.md`.
- Invite-code users appear as guests ("Invitado") with a path to link an
  account; linking keeps their devices and groups.
- Federation screens exist from the start: peer organisations, pending
  peerings, fingerprint check, and what each side shares.
- Several networks, one active: switching is one tap with an undo toast;
  a dialog appears only when an exit node or the kill switch is affected.
  Every saved network shows its state as icon plus word (Activa,
  Desconectada, Conectando, Pendiente, Aprobada, Iniciar sesión, Sin
  contacto, Dada de baja) and each network has its own initial tile, so
  colour is never the only cue. Dormant networks send no notifications;
  an approval shows as a badge on the switcher. Admin follows the active
  network.
- On Android the VPN runs as a foreground service with one ongoing
  notification (state sentence plus "Desconectar"); notifications, the
  battery exemption and Xiaomi's autostart are asked for once after the
  first connection, each with a pre-permission screen ("Permitir" /
  "Ahora no"), and stay fixable from Ajustes and a home banner. "VPN
  siempre activa" replaces "Iniciar con el sistema" on phones. Details in
  `design/android-background.md`.
- Mobile keeps the structure and adds status bar, home indicator, 48 px
  targets, 16 px body, the native share sheet and a QR scanner.

## Known gaps in the Penpot file

- Text layers whose stored text and rendered text disagree are a known
  Penpot failure (the text changed but its layout cache did not). Check
  both before handing off: on 2026-12-16 Mo01, Mo02, Mo04, the page 05
  title, D04 and five boards on page 04 rendered old copy (middle dots,
  guillemets, a multiplication sign, old numbers) although their text was
  already fixed; they were re-laid out and the whole file now has no
  character outside ASCII and Spanish letters, stored or rendered.
- Some rows on pages 03 to 06 are detached PeerRow copies; they carry the
  new latency column by hand. Re-link them before handing off.
- M20 Redes (page 03) is superseded by N19 Ajustes - Redes (page 09).
- Resolved 2026-12-16: every NavRow and PickerRow in the file is a
  component copy (132 detached NavRows on pages 03 to 06 and 09 and 3
  PickerRows on I02 were re-linked through the nested Icon); J05, J06 and
  MJ05 show the `globe` icon.
