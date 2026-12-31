# Changelog

What changes for the people who use or run acequia, newest first. The
format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and versions follow [semantic versioning](https://semver.org), as the
[release policy](docs/release-policy.md) spells out.

Each GitHub release carries its own notes, generated from the `feat`,
`fix` and `perf` commits (`cliff.toml`); this file is the edited summary.

## [Unreleased]

## [0.1.8] - 2026-12-31

### Added

- On Windows, macOS and phones too, a device answers to its name alone,
  without the domain: `ssh laptop` as well as `ssh laptop.corp.example`.

### Fixed

- On Windows, the app no longer closes with an error when its window opens.
- One click on the tray icon shows the window. It could hide right after
  opening and take several clicks.

### Security

- On Linux, another program on the same D-Bus could cut acequia off from it
  or make it use a lot of memory with a single message (RUSTSEC-2026-0724,
  RUSTSEC-2026-0740, RUSTSEC-2026-0741).

## [0.1.7] - 2026-12-27

### Added

- On Linux, other programs of the session (an AI assistant, KRunner) can ask
  the app for almost everything it does, through the App Actions draft. The
  person allows it first and is asked again before anything that lowers
  their protection, reaches others or cannot be undone. No secret is handed
  over ([docs/user/actions.md](docs/user/actions.md)).
- On Linux, a device answers to its name alone, without the domain:
  `ssh laptop` as well as `ssh laptop.corp.example`.

### Changed

- The app starts silently, in the tray. A click on the icon, or opening the
  app again, shows its window. Where nothing shows tray icons, the window
  opens as before.
- On Linux, "Quit acequia" also stops the client service, so the connection
  and the DNS filter end with it. Opening the app or starting the computer
  brings it back as it was. While the organization keeps the connection on,
  the menu still offers only "Close window".

### Fixed

- Notices arrive while the app has no window; on Wayland, closing it silenced
  them.
- Opening the app from the menu of applications while it runs shows its
  window.
- On NixOS with dhcpcd and systemd-resolved, the devices' names resolve:
  dhcpcd cleared the tunnel's DNS settings.

## [0.1.6] - 2026-12-26

### Fixed

- A click on the tray icon opens the window again: since 0.1.3 it opened the
  menu, which no longer had an entry for it.
- On Wayland, a second click on the icon and Escape close the window; they
  did nothing there.
- Installed with Nix, notifications and the tray icon say `acequia` instead of
  `.acequia-wrapped`.

## [0.1.5] - 2026-12-25

### Added

- Settings, "Requirements of this device": what this device meets of what a
  rule can ask for (system up to date, disk encrypted, screen lock,
  firewall, acequia version), which ones are asked for and how to fix them.
- Administrators open a person's device and see the requirements it meets.
- The oldest acequia version a rule takes is written in the rule.
- Computers with macOS and Windows report every requirement, and Linux
  reports the screen lock. Before, rules that asked for them left those
  computers out.

### Fixed

- Links and the sign-in page bring the browser to the front on Wayland;
  they opened behind, on another workspace.
- The firewall of NixOS, and others that jump to chains of their own, is
  recognized.
- "Check now" compares the version of acequia with the one asked for.
- The first packet towards a device that had connected first is no longer
  lost when it arrives before the rule that admits it.
- openSUSE, Void and image-based systems (Silverblue, Kinoite) tell their
  updates and disk encryption.
- The rule editor no longer shows made-up counts of devices that meet the
  requirements.

## [0.1.4] - 2026-12-25

### Added

- Owners can keep the DNS filter on for everyone, groups, people or devices,
  with exceptions (Admin, DNS filter, "Filter always on"). Their people see
  the switch locked and cannot turn it off; the machine's administrator can.
  Needs the coordinator and the devices updated.

## [0.1.3] - 2026-12-25

### Changed

- Analytics always show the organization's totals, however few people it has.
  Groups, lists and names keep the minimum of people per figure, which an
  owner can now lower to 1, for a network of one person or a household;
  members are told. Needs the coordinator updated.
- Analytics say when collection starts, or that too few people are behind a
  figure, instead of only that there is no data.
- Messages at the bottom of the app behave as such: a tap or a drag to a side
  or down dismisses them, and they stay while the pointer is on them.
- The tray icon opens the app with a click, so its menu no longer has "Open
  acequia". It names the network as the app does, not by its domain.

### Fixed

- In the app, rows, cards and figures line up, texts that were cut wrap, and
  corners of cards are whole.
- On phones, a long address no longer puts its copy button over the switch of
  the connection.
- The DNS filter's switch shows locked when the organization keeps the
  connection on. It could be pressed, and failed.
- Block lists survive a restart of the client. Each start deleted the ones on
  disk and got them again, and nothing was blocked meanwhile: from one minute
  to several. Names written in a rule also apply without waiting for lists.
- A list or rule applies within a minute to names already visited. The system
  and browsers kept the old answer for as long as the site said, so a site
  opened while the lists loaded stayed open, with no notification.
- The client empties the computer's DNS cache when its filter changes.
- Notifications of blocked names count sites, not each of a page's hosts, and
  allow 20 an hour per list instead of 6: a few visits used them up.

## [0.1.2] - 2026-12-24

The coordinator's database gains a column: update the coordinator first.

### Added

- Devices reach each other over IPv4 and IPv6 at once, whichever the
  coordinator is on. Two devices whose networks only let IPv6 through, as with
  many mobile carriers, talk directly instead of through the relay.
- DNS rules can notify people of the names they block. Each rule has a switch,
  off unless an administrator turns it on; lists keep their own.
- On Android, notices of blocked names arrive with the app closed.

### Fixed

- The network's DNS rules filter every name on desktops. Before, a computer
  asked acequia only for the network's own names, so browsers were not
  filtered. `dns.default_route = false` keeps the old behavior on a machine.

## [0.1.1] - 2026-12-24

### Added

- First steps for the owner of a new organization, at the top of Admin: link
  the account, create the first rule, add another device. Each step is marked
  when it is done, and the guide goes with the last one or when hidden.
- A node behind a published or forwarded port says so with
  `dataplane.public_endpoint`, and devices reach it directly instead of through
  the relay: containers, routers.

### Fixed

- Two devices that may open connections to each other both can, whoever talked
  first. Before, once one had connected, everything the other opened towards it
  was dropped. The same happened to a device that connected before its peer
  restarted, or after half an hour without traffic. Devices need this version;
  coordinators do not.
- The app installed with Nix starts with the session: its autostart entry
  named the program without the libraries it needs.
- Adding people to a group works, from the group and from the person: both
  buttons only opened the other list.
- The first owner, and members an administrator created, link their account
  with a provider from Settings, Account; only guests were offered it.
- The access rule templates no longer carry example names; "Admins to the
  whole network" named a group that does not exist.

## [0.1.0] - 2026-12-23

The first release. Before 1.0, commands, configuration keys and the HTTP
API may still change; the notes will say so. What still blocks a 1.0 is in
[docs/production-readiness.md](docs/production-readiness.md).

### Added

- **Private mesh network.** Devices connect to each other directly,
  end-to-end encrypted over zudp, and through the coordinator's relay when
  they cannot. Each device sees only what the organization's rules allow.
  When a path dies, traffic moves to another in about four seconds.
  Uploads that fill the connection do not delay calls, games or shells.
- **Coordinator** on SQLite, or on Postgres with several replicas that
  devices fail over between and relay across. Online backup with verification and restore,
  rotation of the coordinator and integrations keys, OpenMetrics metrics.
- **Joining** with signed invite links and QR codes, open links, and sign-in
  through OpenID Connect or OAuth 2.0 (GitHub, GitLab, Discord),
  optionally held for an administrator's approval.
- **Access rules** over users, groups and devices, with ports, schedules
  and device checks, a preview of who gains or loses access, approval by a
  second administrator, history and undo.
- **Exit nodes** with an optional kill switch, for desktops and phones. A
  hostile Wi-Fi cannot take public traffic out of the tunnel by claiming
  its addresses; access to the local network is a switch.
- **DNS**: names of the network's devices, blocking by rule, and a
  history of blocked names that stays on the device.
- **Block lists in the app**: public lists to choose from, your own from an
  address or a file. Every list can say why it blocks, tell people when it
  does, and let them ask to unblock. The coordinator keeps a copy, so a list keeps working when its source is down.
- **DNS rules**: block or allow lists and names for everyone, a group, a
  person or a device, with exceptions, days and hours, and an end date. Asks
  for a blocked name are answered with one, for a while or for good. The app
  and the HTTP API say why a name is blocked.
- **Apps** for the Linux desktop (tray) and Android, in English and
  Spanish, and the `acequia` command line. Several saved networks with
  switching.
- **Connection lock**: an organization can keep its members' connection
  on.
- **HTTP admin API** with scoped tokens, and signed webhooks.
- **Suspending people**: their devices, tokens and sign-in stop at once and
  come back as they were. In the app, the command line and the HTTP API.
- **SCIM 2.0**, off by default: Okta, Microsoft Entra ID and others create
  accounts, suspend people who leave and fill the groups mapped to them.
  Owners connect it, map groups and see what it did in the app or on the
  coordinator's command line.
- **Asking administrators**: from a device they cannot reach or a name the DNS
  filter blocked, people ask for it after confirming what is sent. Whoever
  runs the network writes the rule, and answers.
- **Organization analytics**, off by default and shown to members before
  anything is collected, with exports and alerts.
- **Diagnostics report** without keys, addresses or names, to share when
  asking for help.
- **Updates**: the app and `acequia update` tell when there is a new
  version, more insistently when an access rule requires it. An
  administrator can have the service install it, by command or by itself
  (off by default).
- **Operator tools** on the coordinator's command line: `doctor` checks an
  installation, `device revoke-bulk` answers an incident, `export` and `user
  export` write what is held as JSON, `user erase` removes a person and leaves
  a pseudonym in the records, and `[retention]` can limit the audit log and
  the history (kept without limit by default).
- **Packages** for Debian, Ubuntu, Fedora and Arch (x86_64 and aarch64,
  glibc 2.35 or newer), an install script, SBOMs and build provenance.
- **NixOS module** of the client, in the flake.
- **Container images** of the coordinator and the headless node, without a
  shell and without privileges beyond `NET_ADMIN` for the node.

### Known limitations

- macOS and Windows packages are unsigned previews that have never run in
  production. There is no iOS app.
- The organization key cannot be rotated.
- Networks that block UDP cannot be used: there is no fallback over TCP.
- SCIM has not been tried against a live identity provider.
- People can only ask for devices their list shows; the rest are not named to
  them.
- Phones open the release page to update; nothing installs there.
- No external security audit has been done.
