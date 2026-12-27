# Joining a network

You need one of:

- an **invite link** from an admin (`acequia://join?…` or
  `https://<host>/invite#…`, also as a QR code), or an invite **code**
  (`aq-…`) plus the coordinator's address and key;
- an **open join link** of a network that lets devices join by themselves,
  as a guest or by signing in with the organization's identity provider.

A link carries the coordinator's address and the keys to pin, so the
device only ever talks to the coordinator the link names. The network
name in a link is a claim: check the domain and the coordinator host the
app shows before you tap "Unirme".

Platforms: Linux and Android are supported; macOS and Windows are
preview builds (built, never run in production; see the platform status
in [../ops/install.md](../ops/install.md#platform-status)); there is no
iOS app yet.

## Phone and desktop app

Open the link (tap it, or scan the QR code from the join screen). The app
shows the network, its domain and coordinator, then asks for a device name
and joins. On Android it first asks to set up the VPN. If the invite needs
an admin's approval, the app says so and shows a code the admin sees next
to your device; it connects by itself once approved.

## Command line (servers, desktops)

```sh
acequia login 'acequia://join?v=1&…'     # a link
echo 'acequia://join?…' | acequia login -   # keeps it out of the process list
acequia login aq-xxxx… --coordinator 203.0.113.7:7447 --coordinator-key <64 hex>
acequia sign-in '<open join link>'        # sign in with the network's provider
acequia status
acequia peers
```

`--name` picks the device name (default: the host name). The first local
user to register a device nobody holds becomes its **operator**: only the
operator and administrators may change it afterwards. Other local users
can read status, peers and logs.

## After joining

- `acequia status` shows the connection, the device's addresses (an IPv6
  address in the organization's range and an IPv4 alias in
  `100.64.0.0/10`) and whether the coordinator is reachable.
- Peers are reachable as `<device>.<domain>`, and on Linux as `<device>`
  alone; `acequia ping <peer>` sends
  one echo through the tunnel and prints the round trip and whether it went
  direct or through the relay.
- Which peers you can reach is decided by the organization's access rules.
  `acequia admin explain <from> <to>` (admins) says why.
- `acequia down` / `acequia up` disconnect and reconnect. An organization
  can lock the connection on, in which case only an OS administrator can
  turn it off.

## Signing in again

Some organizations ask you to sign in again every so often. The app and
`acequia status` say so days before. Sign in from the notice, or with
`acequia sign-in`, using the account the device is registered with.

If the date passes, the device loses its access but not its place: sign in
and it is back with the same name and address. If you joined with an
invitation and have no account to sign in with, an administrator renews it.

If you use an exit node that blocks internet when it is unavailable, the
sign-in page cannot open while the device is out: run `acequia exit off`
first.

## Problems

| You see | Meaning |
|---|---|
| The invite has expired, been used up or revoked | Ask the admin for a new one. |
| The keys do not match | The coordinator answering is not the one the link pins. Do not retry; tell the admin. |
| You are already a member / another network | The device already holds that organization, or you are about to add a second network ([networks.md](networks.md)). |
| This device's access expired | Sign in again (`acequia sign-in`), or ask an admin to renew it. |
| Waiting for approval | An admin approves the device (`acequia-coordinator device approve`, or the app's approvals screen). |
| `acequia: … denied` | Another local account holds this device; ask it, or an administrator, to act. |

## Sending a diagnostics report

When something does not work, send your admin (or support) a diagnostics
report: in the app, Ajustes > Diagnóstico > Compartir diagnóstico, or
`acequia diagnostics -o report.txt` on a computer. It holds versions, the
platform, the connection's state, counters, peers by path, recent log lines,
warnings and crashes. It never holds addresses, keys, invitations, links or
the names looked up through DNS; the names of devices, people, groups and
the network only when you turn on "Incluir nombres" (`--include-names`).
