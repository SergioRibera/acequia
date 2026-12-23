# When something does not work

Start with two commands, or the app's main screen and Settings >
Diagnostics:

```sh
acequia status      # this device: connected or not, and why
acequia peers       # the others: online or not, direct or relayed
```

Problems while joining are in [join.md](join.md#problems).

## This device does not connect

| You see | What it is | What to do |
|---|---|---|
| "acequia's service isn't responding", or the command line cannot reach the service | The background service is stopped (computers) | `sudo systemctl start acequia-service` on Linux; if it stops again, `journalctl -u acequia-service` says why |
| "Reconnecting to your network" | The organization's server does not answer. Devices you already reach keep working | Check that you have internet. If you do, wait or tell an administrator. A network that blocks UDP keeps acequia out: try another one, such as your phone's |
| "This device is no longer part of …" | An administrator removed it, or it left | Remove the network and join with a new invitation |
| "Your access to the network is suspended" | An administrator or the organization's directory paused it | Ask an administrator. The device keeps its name and address |
| "This device's access expired" | The organization asks people to sign in again | Sign in from the notice, or `acequia sign-in` |
| "The server that answers isn't …'s" | Its key is not the one this device saved | Do not insist. Ask an administrator, by another channel, whether the server changed |
| "This version of acequia can't talk to …" | Too many versions apart | Update this device, or ask for the server to be updated |
| "This device's key isn't valid" | acequia's data was copied or restored from another device | Remove the network and join again |

## Connected, but another device does not answer

1. `acequia peers`. If the device is not listed, no rule lets you reach it:
   ask for access in the app, or ask an administrator.
2. If it is offline, the problem is there: it is off, asleep or
   disconnected.
3. `acequia ping <device>`. If it answers, the network works and the
   problem is the program or port: the program is not running, it listens
   only on its own address, that device's firewall blocks it, or the rule
   does not cover that port.
4. If it is online and does not answer, send a report from both devices.

## Slow, or with cuts

| You see | What it is |
|---|---|
| `relayed` in `acequia peers` | The two devices could not reach each other directly, so traffic goes through the organization's server. It works, slower. It becomes direct by itself when the networks allow. Opening the UDP port `dataplane.port` at one of the two ends usually fixes it |
| A pause of a few seconds when changing networks | Expected: the connection finds its new way |
| Slow only with an exit node | All your internet goes through that server: pick another, or `acequia exit off` |
| Slow while a large download runs | The device that sends the download decides who goes first: update it too |

## Names or web pages do not open

- **A device's name does not open, its address does.** `acequia dns status`
  must say the stub is running. A browser with its own "secure DNS" skips
  acequia: turn that off in the browser.
- **One web page does not open.** The organization may block it.
  `acequia dns history` lists what was blocked on this device, and the app
  lets you ask for it to be unblocked.
- **No page opens.** With an exit node that blocks internet when it is
  unavailable, `acequia exit off`. Otherwise `acequia down`: if pages still
  do not open, it is not acequia.

## Android

- **It disconnects by itself.** Allow acequia to run in the background and
  exclude it from battery saving. Some makers (Xiaomi, Huawei, Oppo) also
  have an "autostart" permission.
- **Another VPN turns it off.** Android allows one VPN at a time.

## Asking for help

Send your administrator what you were doing, when, on what network, and a
[diagnostics report](join.md#sending-a-diagnostics-report) taken while it
fails. Never send an invitation link.
