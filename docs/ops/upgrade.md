# Upgrading

Upgrade the coordinators first, then the devices. Devices may stay one
minor release behind or ahead of the coordinator while you do it; what
each pair of versions can do together is in
[compatibility.md](../compatibility.md#4-version-skew), and which versions
get fixes in the [release policy](../release-policy.md).

No version has been released yet, so no upgrade between two releases has
been tried. What is tested is the package upgrade below (the same binaries
repackaged as a newer version), and databases of every earlier migration
opened by the current coordinator.

## Packages

Installing a newer package over an older one keeps `/etc/<service>` and
`/var/lib/<service>` and restarts the service on the new binaries:

| | Upgrade | What the service sees |
|---|---|---|
| Debian, Ubuntu | `apt install ./acequia-coordinator_<v>_amd64.deb` | stopped by the old package's `prerm`, started by the new `postinst` |
| Fedora | `dnf install ./acequia-coordinator-<v>-1.x86_64.rpm` | `try-restart` by the new package |
| Arch | `pacman -U acequia-coordinator-<v>-1-x86_64.pkg.tar.zst` | `try-restart` by `post_upgrade` |
| Any | `install.sh --version vX.Y.Z coordinator` | as the format above |

`scripts/package-test.sh` checks this on every format: the upgrade keeps
the key files, the database, `setup-link`, `config.toml` and the service's
state, and the service is active afterwards. There are no apt or dnf
repositories yet, so `apt upgrade` does not find new versions
(docs/production-readiness.md, S-7).

## Devices: finding and installing new versions

The client service (`acequia` and `acequia-node`) reads the release
manifest `latest.json` a few minutes after it starts and about once a day.
The app shows a newer version in Settings, Updates, and with a
notification; `acequia update` prints the same. A manifest that is not
published or not reachable is only a debug line in the log. Coordinators
are not covered: upgrade them by hand, first.

```sh
acequia update                 # what the service knows
acequia update check           # look now (operator or administrator)
sudo acequia update install    # download, verify, install, restart
```

**Automatic installs are off by default.** An administrator turns them on
in the service's configuration
([configuration.md](configuration.md#client-service)):

```toml
[update]
automatic = true
delay_hours = 24
```

- The version is installed `delay_hours` after the service first saw it.
  If an access rule of the organization requires a newer client version
  that this release meets, it is installed at once.
- The package is checked against the signed manifest, then installed with
  the system's tool: `apt-get`, `dnf`, `zypper`, `rpm` or `pacman` in the
  systemd unit `acequia-update` (`journalctl -u acequia-update`),
  `msiexec` for the MSI, `installer` on macOS. macOS and Windows are
  previews: this has never run there.
- The service restarts and restores the connection, which drops for a
  moment. It never installs during a registration or a network switch.
- A version whose install failed is not tried again by itself.
- Going back to an older version is never automatic: install its package
  by hand and turn `automatic` off.

Who only gets told: builds without a release key (today's), Nix
installations, installs from the Windows `-setup.exe`, binaries that no
package owns, and phones, which open the release page. To serve releases
from inside the network, copy `latest.json` and `latest.json.sig`
unchanged and set `update.manifest_url`. The packages still come from the
addresses in the signed manifest. `update.check = false` turns all of it
off.

## Coordinator

### Database migrations

The coordinator applies pending schema migrations every time it opens the
database (`serve` and every command-line call), with sqlx's migrator
(`crates/acequia-coordinator/migrations/{sqlite,postgres}`). Migrations
are forward only: there is no downgrade, and a binary refuses a database
that holds a migration it does not know. Some migrations drop stored
netmaps (every node then gets a fresh snapshot on its next sync, a burst
of work on the first start after the upgrade). Postgres specifics (index
builds during migrations, Postgres major upgrades) are in
[postgres.md](postgres.md).

So, for every coordinator upgrade:

1. Take a backup and verify it ([backup.md](backup.md)):
   `acequia-coordinator backup <dir>` then `backup verify <dir>`.
2. Upgrade.
3. Watch the first start: `journalctl -u acequia-coordinator -f`. A failed
   migration stops the service with `cannot migrate the database schema`;
   restore the backup with the previous package to roll back.

### Replicas

Every replica migrates the shared database when it starts, and a replica
on the older binary cannot start against a database the newer one
migrated. A replica already running keeps running, and two adjacent minor
releases are meant to share a database while you upgrade them one by one,
unless the release notes say otherwise. That has not been tried between
releases, so the safe way is to upgrade them as one unit:

1. Back up the database and the key files.
2. Stop every replica (`systemctl stop acequia-coordinator` on each).
   Nodes keep their tunnels and held netmaps; new connections, joins and
   policy changes wait.
3. Upgrade the package on every replica.
4. Start one replica and let it migrate; then start the others.

Nodes reconnect with their backoff (up to 60 s) and resume from their held
netmaps.

## Devices

Upgrade the client and node packages (or the Android app) after the
coordinators. The service keeps every saved network, its keys and
preferences across the upgrade. A device and a coordinator without a
common protocol version stop at the start of the session with an
"unsupported version" error; every 1.x release speaks version 1, so that
is only for a future major release.

Do not downgrade: an older service refuses state files a newer one wrote,
and leaves them untouched.

## Removing

`apt remove`, `dnf remove`, `pacman -R` (and `apt purge`) stop and disable
the service and keep the configuration and state directories, so
reinstalling resumes where it was. Delete `/var/lib/<service>` (for the
coordinator `/var/lib/private/acequia-coordinator`) and `/etc/<service>`
to remove everything; a removed coordinator's `org.key` cannot be
recreated.
