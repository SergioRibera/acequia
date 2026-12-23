# Privacy policy

Last updated: 2026-12-22

This policy covers the acequia app for Android, Linux, macOS and Windows,
the `acequia-service` client service and the `acequia` command line
(together "the app"), published by Sergio Ribera
(<contact@sergioribera.rs>). It also describes what the self-hosted
coordinator stores, because the app talks to it.

## Summary

- acequia is self-hosted. The app connects to the **coordinator of the
  organization whose network you join** (the server named in your invite
  link or chosen by you), to the devices of that network, and to the
  services that organization configures. It also asks the project's release
  page on GitHub about new versions. The publisher runs no server the app
  talks to and receives no data from it.
- **Your organization, not the publisher, is responsible for the data its
  coordinator holds.** It decides what is collected, for how long and who
  reads it.
- No advertising, no tracking, and no telemetry or crash reports to the
  publisher. Your data is not sold.
- The content and destinations of your traffic are not inspected, logged
  or used for anything but delivering it.
- Your organization may turn on hourly statistics that your device sends
  to its own coordinator. All of it is off by default.
- On Android, scanning an invite's QR code uses a scanner that belongs to
  Google Play services, and Google collects usage data about it
  ([below](#google-code-scanner-android)).

## The VPN service (Android `VpnService`)

The app uses Android's `VpnService` to create a private network between
the devices of your organization (a mesh VPN). This is the app's core
function: without it the devices cannot reach each other. Android asks for
your consent before the first connection.

- **What goes through it.** Normally only traffic to your organization's
  private addresses. The rest of your traffic does not enter the VPN. DNS
  lookups do go through the app on the device, so that it can answer the
  network's names and apply the blocklists your organization chose.
- **If you choose an exit node**, all your internet traffic and DNS go
  through that device of your organization until you turn it off. Whoever
  runs it can see what any VPN server sees: the addresses you connect to,
  the names you look up, and any content that is not encrypted by the site
  or app itself. Your organization may also require the connection to stay
  on, but the app never selects an exit node for you.
- **Encryption.** Everything between your device and the other end of the
  tunnel (another device or the exit node) is encrypted end to end (Noise
  protocol, X25519 keys). When two devices cannot connect directly, the
  organization's coordinator relays the encrypted packets; it cannot read
  them.
- **No other use.** The app does not redirect, alter or read your traffic
  to make money, does not show or change advertising, and does not collect
  the content or destinations of your traffic. The filter that applies
  your organization's rules runs on your device. Blocklists stop lookups
  of the domains your organization chose to block.
- **DNS.** Names that are not your organization's go to the resolvers your
  device already uses, or to the exit node while you use one. Names you
  look up are not written to logs at the default level. Those that a
  blocklist blocked are listed on your device
  ([below](#what-stays-on-the-device)).

## What leaves the device, and to whom

| Data | Sent to | Why | Kept by the recipient |
|---|---|---|---|
| Device public key and device name; the invite or link you used | Your organization's coordinator | Registering the device | The device's record stays after it is revoked, marked as revoked, until its owner's account is deleted. The invite's secret is not stored, only a value to check it |
| The device's network addresses and ports, public and local | Your organization's coordinator, and the devices your rules let you connect to or that may connect to you | Direct connections | The coordinator keeps them in memory while you are connected and never writes them to its database or logs. The other devices keep them in memory |
| Which account you signed in with: the provider, your account id there and an account name | Your organization's coordinator, which gets them from the provider | Only if you sign in with a provider your organization set up | While your account exists. An e-mail address the provider returns is checked and, if there is no user name, its first part becomes your account name; the address is not stored |
| Your account name, your groups' names and your devices' names | The devices of your network that may reach yours or be reached by it | Showing who is who | In their copy of the network map |
| Device checks: disk encryption, firewall, screen lock, whether system updates are recent, app version | Your organization's coordinator | Only the checks your organization's rules ask for | The last report per device |
| Actions as an administrator (rules, invitations, approvals) | Your organization's coordinator | Running the network, accountability | In the history and audit log, without a time limit unless your organization sets one |
| What you ask administrators for: the device you want to reach or the blocked name, your reason, and the device you ask from | Your organization's coordinator, for owners, network administrators and auditors | Only when you confirm the request | Until your account is erased; answered ones without a time limit unless your organization sets one |
| Hourly statistics, only the areas your organization turned on ([below](#statistics-your-organization-may-collect)) | Your organization's coordinator | Statistics for its administrators | As long as your organization sets: 90 days by default, 400 at most |
| A download of each blocklist your organization uses, which shows your IP address and acequia's version | The host that serves the list | DNS filtering | Whatever that host logs |
| A download of the list of versions about once a day, and of the new version if it is installed automatically or by command. It shows your IP address and acequia's version, and nothing about you, your device or your organization | The host of the project's releases (GitHub), or the address the computer's administrator set | Telling you about new versions | Whatever that host logs ([GitHub's policy](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement)) |
| Your network traffic | The devices you connect to, or the exit node you choose | The VPN's purpose | Not kept by acequia |
| A diagnostics report | Whoever you share it with | Only when you create and share one | Up to them |

The coordinator also writes when a device connects, by its id and without
addresses, to its operator's system log. The operator's own servers and
proxies may log more, addresses included; acequia does not control that.

Your organization may send events about devices, people and requests to its
own systems (webhooks) or read its data through an API. By default those
events carry identifiers only; it can choose to include names. They never
carry network addresses or traffic. If its programs create an account for
you before you join, they may store a contact e-mail address with it.

The app opens web pages (its documentation, this policy, your sign-in
provider, the page of a new version) in your browser when you ask it to.

The app looks for new versions by itself about once a day. On a computer,
its administrator can turn that off (`[update] check = false` in the
service's configuration). On a phone there is no switch for it yet; it
happens only while the VPN is on.

### Google code scanner (Android)

The app has no camera permission. When you scan an invite, Google Play
services opens its own scanner and hands the app only the decoded text;
Google states that images are processed on the device. Google also collects
data about the use of this component, for diagnostics and usage analytics:
device information (such as manufacturer, model and Android version), the
app's package name and version, an identifier per installation and
performance figures. See
[Google's disclosure](https://developers.google.com/ml-kit/android-data-disclosure).
The publisher of acequia does not receive it. To avoid it, open the invite
as a link or paste it instead of scanning.

## Statistics your organization may collect

The owners of your organization can turn on statistics per area: DNS
filtering, connectivity, traffic, access rules, exit nodes and device
inventory. Your device sends none of these until they do.

The app names every area that is on: on the screen that confirms you
joined, in a notification when collection grows (with what is added and
the time each part starts), and in Settings, Network privacy, with the
time each one started. That screen also shows the purpose your
organization wrote, how long the data is kept, which roles can read it
and whether it is kept per device, and opens the exact values your device
is about to send.

- **DNS filtering:** how many lookups there were and how many each
  blocklist blocked. Only if your organization chooses it, also **which
  blocked domain names** were looked up. Those start at least 24 hours
  after the change, so that you can be told first.
- **Connectivity and traffic:** time online and reconnections, how many
  devices yours reached directly or through a relay, round-trip times,
  amounts of data by kind, and which ports of your device received
  connections. Only if your organization chooses it, and with the same
  delay, the amount of data between **groups** (never between devices).
- **Access rules:** how many connections each rule let in, and the ids of
  at most 16 devices per hour that yours turned away. The coordinator uses
  those ids to find which rule or reason kept them out, stores only that,
  and discards the ids.
- **Exit nodes:** how long and how much data went through each exit node,
  never to where. If your device is an exit node: how much it carried and
  the most users it had at once, never who.
- **Inventory:** the family and major version of your operating system,
  computer or phone, processor architecture, acequia's version, and how
  often it started and crashed. Never the model, name or serial number.

**Per device.** Totals for each device, and so for each person, are stored
only if your organization turns on per-device statistics. Network privacy
says whether it does.

**What the coordinator counts by itself.** From the records it needs to
work, and also while the areas above are off, it keeps daily counts per
group, such as active people and devices, how many meet the device checks,
how devices were registered and how many administrative actions there were.

**Never sent:** names you looked up that were not blocked, web addresses,
the content or destinations of your traffic, which devices you talk to
(other than the ids of the ones turned away, above), your network
addresses, your location, the apps you use, or anything about other
networks you joined.

**Who reads it:** owners, network administrators and auditors, and for
registrations, sign-ins, inventory and stability also people
administrators. Reads are recorded in the organization's audit log.
Breakdowns that cover fewer than five people (or the number your
organization sets, at least three) are hidden; blocked domain names need
at least three people. Per-device statistics are about one device by
nature and are not hidden this way.

**How long:** 90 days unless your organization changes it, between 7 and
400 days; per-device statistics, blocked domains and traffic between
groups at most 90 days.

## What stays on the device

- The device's keys, the networks you joined, your preferences and the
  last network map, in the app's private storage. On desktop, in the
  service's directory, which only the system's administrators can read.
- **Domains the filter blocked**: the last 500 names at most, for 7 days,
  per network, with how often and by which list. This helps you find out
  why a site does not work. It is on by default. You can clear it or turn
  it off in the DNS tab. Only you, and on a shared computer its
  administrators and the account that manages acequia, can read it.
- Statistics waiting to be sent: up to 7 days on a computer, 3 on a phone.
- Logs: recent messages in memory and, on desktop, the system's log. On
  Android, the system's log buffer.
- The last five crash reports of each part of the app.
- An invite link you copy is cleared from the clipboard after two minutes
  where the system allows it.

None of this is uploaded by the app. On a **shared computer**, every local
account can see the connection's status, the names of the network's
devices and acequia's recent log.

**Android backup:** the app takes no part in it. Nothing it keeps is copied
to your Google account or moved to a new phone; join again from the new
phone.

**Diagnostics report:** you can create one and choose where to send it. It
leaves out keys, invites, addresses and looked-up names, and the names of
people, devices and networks unless you include them. The app shows it to
you first.

## Permissions (Android)

- `BIND_VPN_SERVICE`, `FOREGROUND_SERVICE`,
  `FOREGROUND_SERVICE_SYSTEM_EXEMPTED`: run the VPN, also while the app is
  closed, with its notification.
- `INTERNET`, `ACCESS_NETWORK_STATE`: reach the coordinator and the other
  devices, and reconnect when the network changes.
- `POST_NOTIFICATIONS`: the VPN's status, requests waiting for your
  approval and changes to your access.
- `REQUEST_IGNORE_BATTERY_OPTIMIZATIONS`: ask you, once, to let the VPN
  run in the background. You can refuse.
- `RECEIVE_BOOT_COMPLETED`: declared by the notifications component.

The app asks for no access to your camera, location, contacts, files,
microphone or list of apps.

## Your choices and rights

| You want to | How |
|---|---|
| Stop looking for new versions | On a computer, `[update] check = false`; on a phone, only by turning the connection off |
| Stop everything | Turn the connection off, unless your organization locks it on; on a phone the system can always stop a VPN. Or leave the network |
| Delete what is on your device | Remove the network in the app, or uninstall the app. On Linux, uninstalling keeps `/var/lib/acequia-service`; delete it by hand |
| End your device's access | Remove the network and choose to take the device out of it, or ask an administrator. The record of the device stays, marked as revoked |
| See, correct or delete what your organization holds | Ask your organization's administrators |

The publisher has no access to any organization's coordinator and cannot
see, correct or delete anything there.

What the operator of your organization's server can do today:

- **Give you a copy** of everything the coordinator holds about you, as a
  file (`user export`).
- **Erase you** (`user erase`): your account, its devices, their last checks
  and its memberships go, with the statistics about each of your devices. In
  the change history, the audit log and webhook events your names and your
  devices' names are replaced by a pseudonym; the random number that
  identified your account stays, so the record of what happened still makes
  sense. Statistics added up by group stay until they expire: they hold no
  name or id, only sums and a rough count of the people behind them. So do backups, server
  logs and what the organization already sent to other systems, which the
  operator deletes separately.

Deleting an account in the app, instead of erasing it, leaves your name in
the history and the audit log.

Depending on where you live, data protection law (the GDPR in the European
Union, for example) gives you rights of access, correction, deletion,
restriction, portability and objection, and the right to complain to a
supervisory authority. They are exercised with your organization.

## For organizations that run acequia

If you run a coordinator, **you decide why and how the data above is
processed**. Under the GDPR that makes you its controller, and the hosting
company and other services you choose your processors. The publisher
provides software, receives none of this data and does not process it for
you, so there is no data processing agreement to sign with the publisher.
If you run acequia for another organization, you are likely its processor.

What this asks of you, in general:

- Tell the people in your network who you are, why you process this data,
  on what legal basis, how long you keep it, who receives it and what
  their rights are. This policy describes the software; it does not
  replace your own notice.
- Ask for no more than you need. Statistics, device checks and webhooks
  with names are all off until you turn them on.
- Per-device statistics, blocked domain names and the connection lock are
  ways of monitoring people. With employees, many countries ask for an
  impact assessment, information in advance or an agreement with their
  representatives first.
- Decide how long you keep what has no automatic limit: the audit log and
  the change history (`[retention]` in the coordinator's configuration sets
  one), revoked devices, your system logs and your backups.
- Answer requests for a copy or for erasure with `user export` and `user
  erase` ([docs/ops/operations.md](docs/ops/operations.md)), and erase again
  after restoring a backup taken before.
- Exit nodes show their operator the destinations of other people's
  traffic. Say who runs them.

How long the coordinator keeps things by itself:

| Data | Kept |
|---|---|
| Accounts, groups, devices, revoked devices | Until the account is deleted |
| Change history and audit log | No limit, unless the organization sets one of 30 days or more |
| Change requests | Until the account that made them is deleted, or the limit of the history |
| Last device checks | Replaced by the next report |
| Sign-in in progress | 10 minutes |
| API activity, with the calling program's address | 90 days |
| API tokens after they end | 90 days |
| Webhook events and deliveries | 30 days |
| Statistics | 7 to 400 days as set, 90 by default; hourly figures 14 days |
| Devices' network addresses | In memory only, while connected |

## Children

The app is a tool for organizations and is not directed at children.

## Changes

Changes to this policy are published in this file in the source
repository (<https://github.com/SergioRibera/acequia/blob/main/PRIVACY.md>)
with the date above.

## Contact

Sergio Ribera, <contact@sergioribera.rs>. Security problems:
see [SECURITY.md](SECURITY.md).
