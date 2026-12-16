# acequia: several networks on one device

Status: proposal, 2026-12-16. A device keeps credentials for several
networks (organisations) and uses exactly one at a time, switching from the
app in one step, like Tailscale's fast user switching.

Penpot: file **acequia**, page **09 Redes - cambio rapido** (N01 to N20
desktop, MN01 to MN08 mobile, DN01 to DN07 dark), components
`NetworkSwitcher` and `NetworkRow` on page 01 (the root `Header` is
`NetworkSwitcher` plus `Avatar`), E05 updated on page 08.

## 1. Model

- A **saved network** is one registration of this device in one
  organisation: its own device key, identity, coordinator, preferences and
  last netmap. It is keyed by `OrgId`; a device holds at most one
  registration per organisation (a link for a saved organisation is E06).
- Exactly **one network is active**. Only the active network has a control
  session, a data plane, routes, addresses, DNS records and notifications.
  The others are dormant files.
- "Connected" (the switch on the Connection card, `Up` / `Down`) applies to
  the active network. Switching to a network while down makes it active and
  leaves the device down.

### Data kept per network

The current single state directory (`acequia_tunnel::state`) becomes one
directory per network plus an index:

| Path | Content | Notes |
|---|---|---|
| `networks/index` | Ordered list of saved networks: id (`OrgId`), local label, added at, last active at, last known state, pending-check time | Magic line + postcard, written atomically like the other files |
| `networks/active` | Id of the active network | Written last in a switch, so a crash leaves the previous one active |
| `networks/<org>/device.key` | X25519 static key | A new key per network, never reused: organisations cannot correlate the device across networks |
| `networks/<org>/identity` | Device id, organisation key and domain, coordinators and pinned key, device name | Device names may differ per network |
| `networks/<org>/prefs` | Exit node, accept DNS | Per network: an exit node is a `DeviceId` of that organisation |
| `networks/<org>/netmap`, `on-demand` | Last netmap and pairs, without endpoints | Lets a switch bring the tunnel up at once from the held netmap |
| `networks/<org>/account` | Provider session for re-login (expiry time) | Lets the app show "Iniciar sesión" without contacting anyone |

Global, not per network: service configuration (`[exit] kill_switch`,
tunnel and DNS settings), the operator account, autostart, theme. The
blocklist cache is shared, since lists are stored by BLAKE3 hash.

The local label defaults to the organisation's display name from the
invite (`n`) and can be renamed (N09); it is never sent anywhere.

### Limits

- **10 saved networks** per device (copy: "3 de 10 redes guardadas"). Each
  dormant network costs only its files (a held netmap is about 0.5 kB per
  peer on disk); the limit keeps the switcher a short list without search
  and bounds the pending checks.
- Label: 1 to 32 characters, trimmed; duplicates allowed but the switcher
  always shows the domain under it.
- One switch at a time; a second request while switching replaces the
  target (the last tap wins) and cancels the first.

## 2. What switching does

The service runs a switch as one state machine and streams its steps to
the app (N03). From the user's side it is one tap.

1. **Preflight.** The target must be ready: not pending, not revoked, with
   a valid provider session. Otherwise the switch is refused and the app
   opens that network's screen (N12, N13, N14). An unsaved admin draft in
   the app asks before discarding it.
2. **Confirmation only when something the user relies on changes** (N05):
   an exit node in use, or the kill switch would block internet during the
   switch. Everything else switches at once with an undo toast (N04,
   "Volver a Trabajo", 8 s; undo is just another switch).
3. **Leave the current network.** Save its netmap and on-demand pairs,
   stop the control session (zudp has no close frame, so the coordinator
   notices by silence as with any disconnect), stop the data plane, remove
   the mesh routes and addresses, drop the exit node routes. The TUN
   interface stays; only its addresses and routes change, which is faster
   than recreating it and keeps the OS VPN entry point alive on mobile.
4. **Exit node and kill switch.** The previous network's exit node stops
   being used. If the kill switch is on and internet was going through an
   exit node, internet stays blocked from this step until the target is up
   (and, if the target has a saved exit node, until that exit node is
   online). Without the kill switch internet goes direct during the gap
   (copy on N03).
5. **DNS.** The stub keeps running. Mesh zones, split DNS and the blocklist
   filter are swapped to the target's (zones empty until its netmap is
   applied). Names under the domain of **any saved network** are never
   forwarded upstream; a dormant network's names get NXDOMAIN, so switching
   never leaks internal names to the public resolver.
6. **Join the target.** Write `networks/active`, load its identity and held
   netmap, bring addresses, routes, filter and DNS records up from the held
   netmap immediately, start the session with that netmap so the
   coordinator answers with a delta, restore its exit node preference.
7. **Unreachable target** (N06): if the session is not identified in 15 s
   the app shows "Sin contacto" with the next attempt; the session keeps
   its usual backoff (1 s to 60 s). The device is in no network meanwhile.
   The service never switches back by itself; the app offers "Volver a
   Trabajo".

Target time from tap to tunnel up with a held netmap: under 2 s on desktop
(snapshot verification is about 25 µs per peer, decision log 2026-12-14).

## 3. Dormant networks

- No session, no traffic and **no OS notifications** from a dormant
  network. Their row shows the last known state.
- Exception, **pending approval**: while a dormant network waits for
  approval, the service checks it every 15 minutes and when the switcher
  opens (at most once a minute): a short session that authenticates and
  closes. The coordinator already knows the device asked to join, so this
  reveals nothing new. Approval shows as a badge on the header switcher
  and an "Aprobada" row (N07); there is no system notification.
- **Needs re-login** is known locally from the provider session's expiry.
- **Revoked** is learned when switching (`Auth(Rejected(Revoked))`) or by
  the pending check; the row turns "Dada de baja" and can only be removed
  (N14).
- Admin approvals and coordinator notices of a dormant network are not
  shown: the device has no session there. Admin tools, the Admin tab and
  its badge follow the active network (N17).

## 4. Adding and removing

- **First network**: onboarding O1 to O6 and J01 to J06 are unchanged.
  The header switcher is shown from the first network (N18) because it is
  where "Agregar red" lives.
- **Additional network**: from the switcher or Ajustes, "Agregar red"
  (N11, MN04: paste link or code, scan QR, sign in with a provider, type
  the coordinator address). Opening an invite link while another network
  is active shows E05 first, then J01 (confirm) and J02 (name):
  - "Agregar y cambiar": redeem, then switch (J03, then N15). If the
    invite requires approval the device stays in the current network and
    the new one is saved as pending.
  - "Agregar sin cambiar": redeem with a short session that closes after
    registration, then N16. The device never leaves the active network.
- **Limit reached** (N20, MN08, DN07): an eleventh network is refused
  before anything is sent. The screen says "Ya guardaste 10 redes", lists
  the saved networks least recently used first (with when each was last
  used) so one can be removed in place, and keeps the pending invite in
  memory only: removing a network continues with J01 for the new one,
  closing the screen discards the link. The active network is not offered
  for removal there.
- **Remove** (N10, MN05): deletes the network's directory (key, identity,
  netmap, provider session) and its index entry. "Dar de baja este equipo"
  (on by default) first asks the coordinator to revoke the device through a
  short session; if the coordinator is unreachable the local removal still
  happens and the device stays listed until an admin removes it. Removing
  the active network leaves the device in no network, down, and opens the
  switcher.

## 5. IPC and state (service and mobile tunnel)

New requests in `acequia-ipc`, with access levels as today:

| Request | Access | Reply |
|---|---|---|
| `Networks` | Read | Saved networks: id, label, org name, domain, account, device name, state (`Active`, `Dormant`, `Pending`, `Approved`, `NeedsLogin`, `Revoked`), last active, attention flag |
| `SwitchNetwork { id, confirmed }` | Change | `NeedsConfirmation { exit_node, kill_switch_blocks }` when `confirmed` is false and step 2 applies; otherwise `Switching` |
| `CancelSwitch` | Change | Back to the previous network |
| `RenameNetwork { id, label }` | Change | |
| `RemoveNetwork { id, leave }` | Change | `leave` asks the coordinator to revoke the device first |
| `CheckNetwork { id }` | Read | Runs the pending check now (rate limited) |

Changes to existing messages: `Status` gains the active network and an
optional `SwitchProgress { from, to, step }` (`Leaving`, `Verifying`,
`Applying`, `Up`, `Unreachable { next_attempt }`); `Join` gains
`activate: bool`, and `InspectInvite` and `Join` answer
`TooManyNetworks { saved, limit }` at the limit (N20); `Logout` becomes `RemoveNetwork` for the active network.
Events to subscribers: `NetworkSwitched`, `SwitchProgress`,
`NetworksChanged`.

Control protocol: a new `ClientMessage::Leave` (revoke this device, sent on
an authenticated session) for "Dar de baja"; nothing else changes, every
session is still one device in one organisation.

Mobile: one OS VPN configuration for the app (Android `VpnService`, iOS
`NETunnelProviderManager`); a switch is a provider message to the tunnel,
which reconfigures the running tunnel (`setTunnelNetworkSettings` on iOS,
a new `VpnService.Builder` interface on Android) instead of stopping the
VPN. The iOS extension loads only the active network's netmap, so the
memory budget of the decision log applies unchanged.

Desktop tray: the native menu gains a "Red" submenu listing the saved
networks with the `check` mark on the active one. In the popover the
switcher is keyboard reachable: Enter or Space opens it, arrows move,
Enter switches, Escape closes.

## 6. Open questions

1. **Operator account.** `Operator::Joined` is forgotten with the
   registration today. With several networks: keep it while any network
   that account joined is saved, or tie it to each network?
2. **Pending checks and privacy.** Is a check every 15 minutes acceptable,
   or only when the switcher opens?
3. **Auto-switch rules** (per Wi-Fi or per app) are out of scope; Tailscale
   does not have them either. Worth it later?
4. **Same organisation, two accounts** (personal and admin in one org) is
   refused by keying on `OrgId`. Needed?
5. **Exit node during the switch with the kill switch on**: blocking until
   the target is up is the safe default; should the confirmation offer
   "Cambiar sin bloqueo" for that one switch?
