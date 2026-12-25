# Installing a coordinator and nodes

An acequia network is one organization served by one or more
**coordinators** (the control plane: identities, policy, netmaps, the
relay) and joined by **devices**: desktops and laptops with the client
(`acequia` package: app, tray, `acequia-service`, command line), servers
with the node (`acequia-node`: `acequia-service` and the command line, no
graphics libraries), and phones with the Android app.

Related: [configuration.md](configuration.md) (every key),
[operations.md](operations.md) (`doctor` after installing, and daily work),
[tls-proxy.md](tls-proxy.md) (the public web endpoint),
[providers.md](providers.md) (sign-in), [upgrade.md](upgrade.md),
[backup.md](backup.md), [metrics.md](metrics.md),
[postgres.md](postgres.md) (replicated coordinators),
[containers.md](containers.md) (Docker images),
[../threat-model.md](../threat-model.md).

## Packages

| Package | Contents | Service | Conflicts with |
|---|---|---|---|
| `acequia` | app, `acequia-service`, `acequia` command line | `acequia-service` (root) | `acequia-node` |
| `acequia-node` | `acequia-service`, `acequia` command line | `acequia-service` (root) | `acequia` |
| `acequia-coordinator` | `acequia-coordinator` | `acequia-coordinator` (systemd `DynamicUser`, `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE` only) | |

Formats: `.deb`, `.rpm` and Arch packages for x86_64 and aarch64 Linux,
`.pkg` for Apple silicon, MSI and NSIS for Windows.

### Platform status

| Platform | Client | Node | Coordinator | Status |
|---|---|---|---|---|
| Linux x86_64, aarch64 | yes | yes | yes (SQLite, Postgres) | **supported** |
| Android | app (tunnel in the app) | | | **supported** |
| macOS, Apple silicon | `.pkg` | `.pkg` | `.pkg` | **preview** |
| Windows x86_64 | MSI, NSIS | MSI, NSIS | MSI, NSIS | **preview** |
| iOS | | | | **not available** |

Preview means built, packaged and compile-checked, never run in
production. Known gaps ([decision log](../decisions/README.md)):
the services' tunnel, routes, system DNS, launchd and Windows service
registration, socket bypass, pf anchors and Wintun loading have never run
(["Runtime on macOS and Windows is untested"](../decisions/data-plane.md#12-15-the-client-service-uses-istmo-vpns),
["Not installed on Windows"](../decisions/releases.md#12-15-windows-bundles-ship-the-signed-wintun));
the requirements a rule can ask of a device (disk, firewall, screen lock,
updates) are read there but untried on a real machine; Windows refuses `exit.enabled` (its NAT lacks the guards,
[Node hardening](../decisions/client-service.md#12-15-node-hardening)) and macOS exit serving only builds; the Windows coordinator
(owner-only key file ACLs included) has never run, so it needs the
opt-in in [Windows coordinator (preview)](#windows-coordinator-preview).
Installers for a platform whose signing certificates were missing ship
unsigned; the release notes say so ([release-signing.md](release-signing.md)).
`install.sh` and `install.ps1` print the preview notice of macOS and Windows
(and of the Windows coordinator's opt-in) before they download anything.

iOS does not compile until Freya stops depending on `rfd` there
([../upstream.md](../upstream.md), "Freya: no rfd on iOS"); no iOS build
is released.

Installing a package registers its service, enables it at boot and starts
it; the commands land in `/usr/bin` (the files in `/opt/<package>`).
Removing a package stops and disables the service and keeps
`/etc/<service>` and `/var/lib/<service>` on every distribution, `apt
purge` included: the state directories hold the organization and device
keys, which nothing can recreate. Delete them by hand to start over
(`/var/lib/private/acequia-coordinator` holds the coordinator's, behind
the `/var/lib/acequia-coordinator` link systemd makes for `DynamicUser`).

### NixOS

The flake has a module for the client, app included:

```nix
{
  inputs.acequia.url = "github:SergioRibera/acequia/v0.1.4";

  outputs = { nixpkgs, acequia, ... }: {
    nixosConfigurations.laptop = nixpkgs.lib.nixosSystem {
      system = "x86_64-linux";
      modules = [
        acequia.nixosModules.default
        {
          services.acequia.enable = true;
          # Reachable from the network as the organization's rules say.
          services.acequia.trustInterface = true;
        }
      ];
    };
  };
}
```

- The client of every push to `main` is built by CI and pushed to a binary
  cache: with `https://cache.sergioribera.rs/main` in
  `nix.settings.extra-substituters` and
  `main:vFI3N1JP9edRFwBwdk9ebUKTIPWK9R1ECbkdA7Q593M=` in
  `nix.settings.extra-trusted-public-keys`, updates are downloaded instead
  of compiled. The flake's `nixpkgs` must not `follows` yours, or nothing
  matches.
- `trustInterface` is off by default: the NixOS firewall then blocks what
  other devices start, whatever the rules allow, except on ports it already
  opens.
- `settings` is the service's `config.toml` ([configuration.md](configuration.md)).
  It ends in the Nix store, readable by everybody on the machine.
- On a server, `package = acequia.packages.${system}.acequia-node` leaves the
  app out.
- Without the cache above it builds from source. New versions come from
  updating the flake's input; `acequia update` does not install anything
  here.
- The module sets `networking.firewall.checkReversePath` to `"loose"` unless
  you set it: exit nodes need it.

There is no module for the coordinator: run its [container](containers.md).
`nix build .#checks.x86_64-linux.nixos-module` tries the module in virtual
machines.

### Supported distributions

The Linux packages need **glibc 2.35 or newer** and declare it
(`libc6 (>= 2.35)`, `glibc >= 2.35`, `glibc>=2.35`): any distribution
from Debian 12, Ubuntu 22.04, Fedora 36 and RHEL 10 on, x86_64 and
aarch64. They are linked against glibc 2.35 and gcc 12; SQLite and AWS-LC
are compiled into the binaries, the app carries its own libstdc++, and
the app takes the graphics and font libraries (GL, EGL, Vulkan, Wayland,
X11, xkbcommon, fontconfig, freetype) from the system, which the package
manager installs. Every release build fails if a shipped file needs a
newer glibc (`nix build .#checks.<system>.glibc-floor` checks the
finished packages on their own).

`scripts/package-test.sh` installs, upgrades and removes every Linux
package in systemd containers (`just package-test`; nightly in
`.github/workflows/packages.yml`). Results at 0.1.0, x86_64:

| | `acequia-coordinator` | `acequia` | `acequia-node` |
|---|---|---|---|
| Arch Linux (rolling) | passes | passes | passes |
| Fedora 42 | passes | passes | passes |
| Fedora 41 | passes | passes | passes |
| Ubuntu 24.04 | passes | passes | passes |
| Ubuntu 22.04 | passes | passes | passes |
| Debian 12 | passes | passes | passes |

aarch64 packages are built against the same floor and checked by it, but
not installed in a container yet.

### One command

`install.sh` picks the package for the system, checks it against the
release's `SHA256SUMS` and installs it:

```sh
curl -fsSL https://github.com/SergioRibera/acequia/releases/latest/download/install.sh | sh -s -- coordinator
curl -fsSL https://github.com/SergioRibera/acequia/releases/latest/download/install.sh | sh -s -- node
curl -fsSL https://github.com/SergioRibera/acequia/releases/latest/download/install.sh | sh          # client
```

Options: `--version vX.Y.Z`, `--format deb|rpm|archlinux|pkg|msi|nsis`,
`--list`, `--uninstall`. By hand: `apt install ./acequia-coordinator_<v>_amd64.deb`,
`dnf install ./acequia-coordinator-<v>-1.x86_64.rpm`,
`pacman -U acequia-coordinator-<v>-1-x86_64.pkg.tar.zst`.

## Coordinator

### Before the first start

The first start creates the organization, so set what it uses first in
`/etc/acequia-coordinator/config.toml` (the package starts the service at
once; `systemctl stop acequia-coordinator` before editing if the
organization should not be created yet, and remove
`/var/lib/private/acequia-coordinator` if it already was):

```toml
[org]
domain = "corp.example.net"   # DNS suffix of every device; default acequia.internal
name = "Example Corp"         # shown when someone opens an invite link

[invite]
endpoints = ["vpn.example.net:7447"]   # what devices dial; makes invites links
web_host = "join.example.net"          # https spelling of links (needs [web])

# Optional: the web endpoint behind a TLS proxy (tls-proxy.md).
[web]
listen = "127.0.0.1:7480"
trusted_proxies = ["127.0.0.1/32", "::1/128"]
```

Pick a domain you control or one reserved for private use
(`acequia.internal` is under `.internal`). It cannot be changed later.

### First start and the owner's invite

On the first start with an empty database the coordinator creates, in
`/var/lib/acequia-coordinator`:

- `org.key`: the organization's Ed25519 key (signs every device record),
- `coordinator.key`: the transport key every node pins,
- `integrations.key`: seals webhook secrets,
- `coordinator.db`: SQLite (unless `database.url` names Postgres),
- `setup-link`: a one-use invite for the user `owner`, who holds the
  owner role. The log says where it is but never prints it.

All are owner-only (`0600` in a `0700` directory). Read the invite:

```sh
sudo cat /var/lib/acequia-coordinator/setup-link
# or, through the command line with the service's paths:
sudo env XDG_CONFIG_HOME=/etc XDG_STATE_HOME=/var/lib acequia-coordinator setup-link
```

With `invite.endpoints` set it holds a link (`acequia://join?…`, and the
`https://<web_host>/invite#…` spelling with `invite.web_host`); without it,
the code, the coordinator key and the `acequia login` command to type.
Open the link in the app, or on a node run `acequia login '<link>'`
(`acequia login -` reads it from standard input, out of the process list).
That device's user is the first owner; rename it later.

The invite expires after `invite.ttl_hours` (a week). A new one, run as
the service runs because it writes the database:

```sh
sudo systemd-run --pty --wait -p DynamicUser=yes -p StateDirectory=acequia-coordinator \
  -E XDG_CONFIG_HOME=/etc -E XDG_STATE_HOME=/var/lib \
  /usr/bin/acequia-coordinator setup-link --new
```

Back up the three key files now ([backup.md](backup.md)). Losing
`org.key` loses the organization; losing `coordinator.key` strands every
node.

### Ports and firewall

| Port | Protocol | Who connects | Exposed |
|---|---|---|---|
| 7447 (`serve.listen`) | UDP | every node; other replicas | public |
| 7448 (`serve.relay_port`) | UDP | nodes that cannot reach a peer directly | public |
| `web.listen` (e.g. 7480) | TCP, plain HTTP | the TLS proxy only | never directly; the proxy's 443 is public |
| `metrics.listen` (9447) | TCP | Prometheus | never public ([metrics.md](metrics.md)) |

```sh
# nftables (inet filter input chain)
nft add rule inet filter input udp dport { 7447, 7448 } accept
# ufw
ufw allow 7447/udp && ufw allow 7448/udp
# firewalld
firewall-cmd --permanent --add-port=7447/udp --add-port=7448/udp && firewall-cmd --reload
```

Nodes need no inbound port: their data plane uses a random UDP port and
punches through NAT, falling back on the relay. Fix `dataplane.port` on
servers and open it to let peers reach them directly.

### Single node (SQLite)

The default. One coordinator, its database in the state directory. Good
for an organization of any size that tolerates the coordinator's restart
time as downtime of the control plane (established tunnels keep working
while it is down; new connections, joins and policy changes wait).

### Windows coordinator (preview)

`acequia-coordinator serve` on Windows refuses to start unless `--preview`
is passed, `preview = true` is in `config.toml` or
`ACEQUIA_COORDINATOR_PREVIEW=true` is set in its environment.
Its key files (`org.key`, `coordinator.key`, `integrations.key`, the
setup link) and the directories created for them get a protected DACL
granting only `SYSTEM`, `Administrators` and the service's account
(istmo's `private_files`), and it refuses to load a key file anyone else
can open; that code compiles for Windows but has never run there, so check
the state directory with `icacls` before giving the opt-in. Everything
else about Windows is a preview too ([Platform status](#platform-status)).

### Replicated (Postgres)

Several coordinators share one Postgres database and form one control
plane. Each replica serves its own nodes; replicas link to each other over
zudp on their control port to route endpoints and messages.

1. Create a database and a role: `CREATE ROLE acequia LOGIN PASSWORD '…';
   CREATE DATABASE acequia OWNER acequia;` (Postgres 17 and 18 are
   tested; the coordinator migrates the schema itself). Pool sizes, server
   `max_connections`, autovacuum, backups and upgrades: [postgres.md](postgres.md).
2. On the first replica, before starting it:

   ```toml
   [database]
   max_connections = 16    # the URL comes from the environment file below

   [serve]
   advertise = "10.0.0.11:7447"   # address the other replicas reach
   ```

   The service runs as a dynamic user, so `config.toml` must stay
   world-readable (`0644`): keep the password out of it. systemd reads an
   environment file as root before dropping privileges, so a root-only
   file works:

   ```sh
   sudo install -m 600 /dev/null /etc/acequia-coordinator/env
   echo 'ACEQUIA_COORDINATOR_DATABASE__URL=postgres://acequia:…@db.example.net/acequia' \
     | sudo tee /etc/acequia-coordinator/env >/dev/null
   sudo systemctl edit acequia-coordinator   # [Service] EnvironmentFile=/etc/acequia-coordinator/env
   ```
3. Start it; it creates the organization and the key files.
4. Copy `org.key`, `coordinator.key` and `integrations.key` from its
   state directory to each other replica's
   (`/var/lib/private/acequia-coordinator/`, mode `0600`) **before** their
   first start. A replica with a different `integrations.key` refuses to
   start; one without `org.key` cannot open the organization; one with
   another `coordinator.key` is rejected by every node and replica.
5. Configure the others the same way with their own `serve.advertise` and
   start them. They find each other through the `replicas` table.

Nodes learn every replica from the coordinator they connect to
(`serve.advertise_public`, then `[invite] endpoints`) and move to another
one when theirs stops answering, after its silence timeout.

Two nodes on different replicas that cannot connect directly relay through
both: the replicas pass their packets to each other at `serve.advertise`,
over the UDP port they already use between them, so nothing else has to be
open. The path between replicas should carry UDP packets of 1 460 bytes
whole, and more if `tunnel.mtu` is raised on the nodes. While replicas of
two releases run side by side, one from before this does not take part:
nodes on it still connect directly to those on others.

Limits today (docs/production-readiness.md, C-5): rate limits are per
replica. Put the replicas behind one DNS name only if every node can reach
every replica.

## Nodes

Install `acequia-node` (servers) or `acequia` (desktops), then join with
an invite link or code from an admin:

```sh
acequia login 'acequia://join?v=1&…'
acequia status
```

Any local user may register a device that nobody holds and becomes its
operator; after that only the operator and OS administrators change it
(`acequia set operator <user>` as an administrator reserves it). Further
steps: [../user/join.md](../user/join.md).
