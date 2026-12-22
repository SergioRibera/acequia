# Privacy policy

Last updated: 2026-12-21 (draft additions 2026-12-22, marked as such)

This policy covers the acequia app for Android, Linux, macOS and Windows,
the `acequia-service` client service and the `acequia` command line
(together "the app"), published by Sergio Ribera
(<contact@sergioribera.rs>). It also describes what the self-hosted
coordinator stores, because the app talks to it.

## Summary

- acequia is self-hosted. The app connects only to the **coordinator of
  the organization you join** (the server named in your invite link or
  chosen by you), to the devices of that network, and to the services
  that organization configures. The publisher of the app runs no server
  the app talks to and receives no data from it.
- **No analytics, no advertising, no telemetry, no crash reporting** to
  the publisher or anyone else.
- Logs stay on the device.
- Your traffic is not inspected, logged or sold.
- *(Draft, not in any release yet: see "Statistics your organization may
  collect" below.)* Your organization may turn on hourly statistics that
  your device sends to **its own coordinator**, never to the publisher. The
  app tells you what is collected before it is collected.

## Statistics your organization may collect

> DNS, connectivity, traffic, access-rule, exit-node and device-inventory
> statistics ship from this release ([docs/analytics.md](docs/analytics.md)).

Your organization's owners can turn on statistics per area: DNS filtering,
connectivity, traffic, access rules, exit nodes and device inventory. All of
it is off until they do, and the app shows you, before collection starts:
what is collected, why (the purpose your organization wrote), how long it is
kept, and which administrators can read it. You can see, on your device,
exactly what it will send ("Ver lo que se envía").

- **What is sent:** counters per hour (for example how many DNS lookups the
  filter blocked, per blocklist; bytes through the network, by direct or
  relayed path; how many connections an access rule admitted), and, only if
  your organization chooses it, which **blocked** domain names were looked
  up and per-device totals. Your organization is told, and must tell you
  one day ahead, before blocked domain names are collected.
- **Connectivity, traffic and access rules:** time online and reconnects,
  how many peers your device reached directly or through a relay, the
  transport's round-trip times as a histogram, bytes and packets by kind
  (never by destination), which ports of your device received new
  connections, how many connections each access rule let in, and the
  device ids of at most 16 devices per hour whose first packets your
  device refused. The coordinator turns those ids into the rule or reason
  that kept them out while it holds the report and stores only that; the
  ids are never written. Traffic between groups (which group your traffic
  went to, never which device) is collected only when your organization
  chooses it, with the same day of notice as blocked domain names.
- **Exit nodes and inventory:** if your device uses an exit node, how long
  and how many bytes went through each one (never to where), how long the
  kill switch held your traffic and how often it fell back to direct; if
  it is an exit node, how much it forwarded for its users and the most
  users at once (never who). Inventory: your operating system's family and
  major version, whether the device is a computer, a phone or a server, its
  processor architecture, acequia's version, and how often acequia started
  and crashed. Never the device's model, name, serial number or any
  identifier.
- **What the coordinator already holds:** the organization's own records
  (whether your device met the posture checks a rule requires, how it was
  registered, the connection lock, how much the coordinator's relay carried
  for your device) are summarized per day for administrators; per-device
  rows exist only while your organization keeps per-device data.
- **What is never sent:** names you look up that were not blocked, web
  addresses, the content or destinations of your traffic, which devices you
  talk to, your network addresses, your location, the apps you use, or
  anything about other networks you have joined.
- **Who reads it:** the roles your organization allows (by default owners,
  network administrators and auditors). Every read is recorded in your
  organization's audit log. Breakdowns that would cover fewer than five
  people (or the number your organization sets) are hidden.
- **How long:** 90 days by default; per-device and domain statistics at most
  90 days.
- **Your rights:** your organization is responsible for this data. Ask its
  administrators for access to or deletion of the statistics about your
  devices. Deleting them per person or device is not in the app yet: until
  it is, statistics expire with the retention your organization set.

## The VPN service (Android `VpnService`)

The app uses Android's `VpnService` to create a private network between
the devices of your organization (a mesh VPN). This is the app's core
function: without it the devices cannot reach each other.

- Only addresses of your organization's private network are routed into
  the VPN on Android. The rest of your traffic does not enter it.
- Packets between devices are end-to-end encrypted (Noise protocol,
  X25519 keys). When two devices cannot connect directly, the
  organization's coordinator relays the encrypted packets; it cannot
  read them.
- The app does not collect, log, store or share the content, the
  destinations or the timing of your traffic. The packet filter that
  applies your organization's rules runs on your device.
- DNS: names of your organization's network are answered on the device.
  Other names are sent to the resolvers your device already uses (on
  desktop, through an exit node when you choose one). Query names are
  never written to logs at the default log level.

## What leaves the device, and to whom

| Data | Sent to | Why | Kept by the recipient |
|---|---|---|---|
| Device public key, device name, the invite code or link you entered | Your organization's coordinator | Registering the device in the network | While the device is registered (the invite code is checked and never stored; only a verifier is) |
| The device's network addresses and ports (public and local) | Your organization's coordinator, and the devices of your network your rules let you connect to | Setting up direct connections | Only in memory while you are connected; never written to disk or logs by the coordinator |
| Identity from a sign-in provider (provider, account id, and the name or e-mail it returns) | Your organization's coordinator | Only when you choose to sign in with a provider your organization configured | While your account exists |
| Device checks your organization's rules ask for (disk encryption on or off, firewall on or off, whether system updates are recent, app version) | Your organization's coordinator | Access rules that require them | The last report per device |
| Admin actions you take (rules, invitations, approvals) | Your organization's coordinator | Administering the network | In the organization's history and audit log |
| Requests for blocklist files your organization pins | The host serving each list | DNS filtering your organization enables | Whatever that host logs about a download |
| Your network traffic | The devices of your network you connect to, or an exit node you select | The VPN's purpose | Not kept by acequia |
| Hourly statistics (draft, only the areas your organization turns on; see above) | Your organization's coordinator | Statistics for your organization's administrators | Your organization's retention, 90 days by default |

The coordinator is run by your organization, not by the publisher of the
app. Your organization decides how long it keeps its data, who
administers it and whether it sends events to its own systems (webhooks
carry identifiers by default, never addresses or traffic). Ask your
organization's administrators for their policy and for access to,
correction or deletion of your data.

## What stays on the device

- Device keys, the networks you joined, your preferences and the last
  network map, in the app's private storage (or the service's state
  directory on desktop, readable only by the system).
- Logs: an in-memory buffer of recent messages and, on desktop, the
  system log (journald, the Windows event log). Nothing is uploaded. You
  can share them yourself, for example with your administrator.

## Permissions (Android)

- `BIND_VPN_SERVICE`, `FOREGROUND_SERVICE`,
  `FOREGROUND_SERVICE_SYSTEM_EXEMPTED`: run the VPN, also while the app
  is closed.
- `INTERNET`, `ACCESS_NETWORK_STATE`: reach the coordinator and the
  other devices, and reconnect when the network changes.
- No camera permission: scanning an invite QR code uses Google's code
  scanner, which hands the app only the decoded text.
- Notifications (`POST_NOTIFICATIONS`): requests awaiting your approval, access changes and the
  VPN's status.

## Children

The app is a tool for organizations and is not directed at children.

## Changes

Changes to this policy are published in this file in the source
repository (<https://github.com/SergioRibera/acequia/blob/main/PRIVACY.md>)
with the date above.

## Contact

Sergio Ribera, <contact@sergioribera.rs>. Security problems:
see [SECURITY.md](SECURITY.md).
