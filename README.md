<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="design/logo/final/acequia-horizontal-dark.svg">
    <img src="design/logo/final/acequia-horizontal.svg" alt="acequia" width="320">
  </picture>
</p>

<p align="center">
  <b>A private network for all your devices, on your own server.</b><br>
  Open source mesh VPN with access rules, exit nodes and DNS filtering.
</p>

<p align="center">
  <a href="#get-started">Get started</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="CONTRIBUTING.md">Contribute</a>
</p>

acequia connects your laptops, phones and servers as if they were on the same
local network, wherever they are. Devices talk **directly to each other**,
encrypted, without opening ports. You decide who can reach what, and nothing
depends on somebody else's cloud: the server that coordinates the network is
yours.

If you know Tailscale, it is the same idea, with every piece open source and
self-hosted.

<table>
  <tr>
    <td width="25%"><img src="docs/images/network.webp" alt="The app's main screen: connected, with the list of devices, whether each is reached directly or through the relay, and its latency"></td>
    <td width="25%"><img src="docs/images/rules.webp" alt="Access rules: one blocks contractors from the production database, another lets developers use SSH and HTTPS on the build servers in working hours"></td>
    <td width="25%"><img src="docs/images/exit-node.webp" alt="Choosing the exit node that internet traffic goes through"></td>
    <td width="25%"><img src="docs/images/dns.webp" alt="The DNS filter: how many lookups were blocked in a day and the latest blocked names"></td>
  </tr>
  <tr>
    <td align="center"><b>Your devices</b></td>
    <td align="center"><b>Who reaches what</b></td>
    <td align="center"><b>Exit nodes</b></td>
    <td align="center"><b>DNS filter</b></td>
  </tr>
</table>

<p align="center"><sub>The app with sample data. It is the same on the desktop and on Android, in English and Spanish.</sub></p>

## What it does

- **Direct connections.** Devices find a way to each other through home
  routers and firewalls. When there is none, traffic goes through your server,
  still encrypted end to end.
- **Access rules.** Nothing is reachable until a rule allows it. Rules use
  people, groups and devices, and can ask for working hours, an encrypted
  disk or an updated system.
- **Exit nodes.** Send all your internet traffic through one of your servers. An
  optional switch blocks the internet if that server becomes unavailable.
- **DNS.** Every device gets a name, such as `laptop.corp.example`. Ads,
  trackers or any list you choose are blocked per group.
- **Easy to join.** An invitation link or QR code is enough. People can also
  sign in with your identity provider (OpenID Connect or OAuth 2.0).
- **Made to be administered.** Approvals, history of changes, statistics
  (off by default), an HTTP API and webhooks.

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/how-it-works-dark.svg">
  <img src="docs/images/how-it-works.svg" alt="The coordinator, on your server, tells every device who is who and which rules apply. The devices send their traffic directly to each other, encrypted.">
</picture>

There are three programs:

| Program | Where it goes | What it does |
|---|---|---|
| `acequia-coordinator` | A server with a public address | Knows the devices, people and rules. Relays traffic only when two devices cannot connect directly |
| `acequia` | Computers and phones | The app |
| `acequia-node` | Servers without a screen | The same client, from the command line |

If the coordinator goes down, devices that are already connected keep talking
to each other.

## Get started

You need a Linux server that receives UDP ports **7447** and **7448**.

**1. Say what your network is called.** On the server, before installing,
create `/etc/acequia-coordinator/config.toml`:

```toml
[org]
name = "My network"
domain = "corp.example.net"           # your devices' names end in this; it cannot be changed later

[invite]
endpoints = ["vpn.example.net:7447"]  # the server's public address
```

**2. Install the coordinator** and read your invitation, which makes you the
owner:

```sh
curl -fsSL https://github.com/SergioRibera/acequia/releases/latest/download/install.sh | sh -s -- coordinator
sudo cat /var/lib/acequia-coordinator/setup-link
```

**3. Join your devices.** Install the app and open the invitation in it:

```sh
curl -fsSL https://github.com/SergioRibera/acequia/releases/latest/download/install.sh | sh
```

On a server without a screen:

```sh
curl -fsSL https://github.com/SergioRibera/acequia/releases/latest/download/install.sh | sh -s -- node
acequia login '<invitation>'
```

That invitation works once. For the next devices and people, create more in
the app, under Admin > Invitations.

Before other people depend on it, [back up the coordinator's
keys](docs/ops/backup.md): they cannot be recreated. The whole installation is
in the [installation guide](docs/ops/install.md); there are also [container
images](docs/ops/containers.md).

## Platforms

| Platform | Status |
|---|---|
| Linux (x86_64, aarch64) | **Supported**: `.deb`, `.rpm` and Arch packages |
| NixOS | **Supported**: a [module](docs/ops/install.md#nixos) of the flake |
| Android | **Supported**: APK |
| macOS (Apple silicon) | **Preview**: it builds, but has never been run. Unsigned |
| Windows (x86_64) | **Preview**: it builds, but has never been run. Unsigned |
| iOS | Not available yet |

What is missing in the previews is in the [installation
guide](docs/ops/install.md#platform-status), and what is missing for 1.0 in
[production readiness](docs/production-readiness.md).

## Build from source

With [Nix](https://nixos.org) (flakes enabled):

```sh
git clone https://github.com/SergioRibera/acequia && cd acequia
nix build .#acequia-coordinator   # or .#acequia-node, .#acequia
```

To look at the app without a network, on sample data:

```sh
nix develop -c env ACEQUIA_BACKEND=mock just run
```

## Documentation

| I want to... | |
|---|---|
| **Use it** | [Join a network](docs/user/join.md) · [Exit nodes](docs/user/exit-nodes.md) · [From other programs](docs/user/actions.md) · [Several networks](docs/user/networks.md) · [When something does not work](docs/user/troubleshooting.md) |
| **Administer a network** | [People, devices and rules](docs/user/admin.md) · [Sign-in providers](docs/ops/providers.md) · [Directory (SCIM)](docs/ops/scim.md) · [HTTP API](docs/api/README.md) |
| **Run the server** | [Install](docs/ops/install.md) · [Containers](docs/ops/containers.md) · [Configuration](docs/ops/configuration.md) · [TLS proxy](docs/ops/tls-proxy.md) · [Postgres](docs/ops/postgres.md) · [Backup](docs/ops/backup.md) · [Upgrade](docs/ops/upgrade.md) · [Day to day](docs/ops/operations.md) · [Metrics](docs/ops/metrics.md) · [Key rotation](docs/ops/key-rotation.md) · [Test on real networks](docs/ops/field-test.md) |
| **Check its security** | [Security policy](SECURITY.md) · [Threat model](docs/threat-model.md) · [Verify a download](docs/ops/verify-release.md) · [Privacy](PRIVACY.md) |
| **Change the code** | [Contributing](CONTRIBUTING.md) · [Development](docs/development.md) · [Design](docs/design.md) · [Decisions](docs/decisions/README.md) · [Compatibility](docs/compatibility.md) · [Releases](docs/release-policy.md) · [Release signing](docs/ops/release-signing.md) |

acequia has not had an external security audit.

Questions and problems: [SUPPORT.md](SUPPORT.md). Changes in each version:
[CHANGELOG.md](CHANGELOG.md). [Code of conduct](CODE_OF_CONDUCT.md).

## License

[MIT](LICENSE-MIT) or [Apache 2.0](LICENSE-APACHE), whichever you prefer.
Made by Sergio Ribera.
