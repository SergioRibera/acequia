# acequia · UI/UX

Source of truth for screens and components: the Penpot file **acequia**
(project "Apps Desktop"):
<https://design.penpot.app/#/workspace?team-id=0934fdb1-9078-8011-8004-2106f834990c&file-id=b0f0dfde-066d-80eb-8009-165bf1b00b0b>.
Approved 2026-12-13. Colours come from `design/palette/tokens.json`.

## Shape of the app

One UI everywhere. On desktop it is the tray popover (360 × 600) of the
`acequia` app; on Android and iOS the same screens fill the display
(390 × 844). The desktop window is never a "normal" app window.

- **Tabs:** Red, DNS, Ajustes. Admins get a fourth tab, Admin, with a badge
  for pending approvals. The role changes the tab bar and adds admin-only
  actions inside shared screens (e.g. "Crear regla" on a blocked device);
  nothing else forks.
- **Stacks:** each tab pushes detail screens with a back header. No sidebar,
  no nested tabs.
- **Tray icon:** monochrome template icon with five states (connected,
  connecting, disconnected, needs attention, error). Click opens the popover;
  right-click opens the native menu (connect/disconnect, exit node, DNS,
  open, settings, quit) with standard shortcuts.

## Penpot pages

| Page | Content |
|---|---|
| 00 · Fundamentos | Semantic colours (light/dark), type scale, spacing and shape, UX decisions |
| 01 · Componentes | 24 component families with variants; `Theme` is a variant property |
| 02 · Flujo | Navigation map per tab and role |
| 03 · Tray · Miembro | O1–O7 onboarding, M01–M23 member screens, T1 tray icon and native menu |
| 04 · Tray · Admin | A01–A24 admin screens |
| 05 · Mobile | Mo01–Mo06 phone layouts, VPN permission, share sheet |
| 06 · Oscuro | D01–D10 dark theme from the same instances |

## Components

Button (4 kinds × default/hover/pressed/focus/disabled/loading), IconButton,
Switch, Status (connected/relay/connecting/offline/blocked, each with its own
shape), Connection (connected/connecting/degraded/disconnected/error), Chip,
Badge, Avatar (user/guest), Banner (info/success/warning/danger), Input
(default/focus/filled/error/disabled), Search, PeerRow (5 states × selected),
NavRow (link/value/badge/toggle/destructive/disabled), Header
(root/stack/stack-action), TabBar (member × 3, admin × 4), Segmented, Dialog
(destructive/confirm), Toast (success/error/info), EmptyState (peers/search/
approvals/blocked), RuleCard (active/paused/error), TrayIcon (5 states × light
or dark menu bar).

## Decisions

- Status first: the Connection card and its switch lead every Red screen.
- A network state is never colour alone: shape plus text on every indicator.
- Blocked explains itself: the detail names the missing rule and offers
  "Pedir acceso" (member) or "Crear regla" and "Probar acceso" (admin).
- Admin lives in the tray, no web console: short lists, one-column editors,
  "Probar acceso" to check a rule before saving it.
- Destructive actions use a dialog naming the object and the consequence;
  everything else applies at once with a toast and undo.
- Invite-code users appear as guests ("Invitado") with a path to link an
  account; linking keeps their devices and groups.
- Federation screens exist from the start: peer organisations, pending
  peerings, fingerprint check, and what each side shares.
- Mobile keeps the structure and adds status bar, home indicator, 48 px
  targets, 16 px body and the native share sheet.

## Known gaps in the Penpot file

- The QR on the invite screen is a placeholder.
- Focus states are missing for Chip, NavRow, PeerRow, Search, Segmented and RuleCard.
- Some rows are detached instances (swapped icons); re-link them before handing off.
