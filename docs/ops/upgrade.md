# Upgrading

Before 1.0 acequia gives **no compatibility guarantee** between versions:
the control protocol, the replica messages, the service's IPC, invite links
and the state files were changed in place while nothing had shipped.
Freezing them and writing the skew policy is item P-1 of
docs/production-readiness.md; until it lands, upgrade every coordinator
and every device to the same release. A peer on another protocol version
is refused at the hello (`UnsupportedVersion`), not misread.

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
migrated. Mixed versions are not supported. Upgrade a replicated
coordinator as one unit:

1. Back up the database and the key files.
2. Stop every replica (`systemctl stop acequia-coordinator` on each).
   Nodes keep their tunnels and held netmaps; new connections, joins and
   policy changes wait.
3. Upgrade the package on every replica.
4. Start one replica and let it migrate; then start the others.

Nodes reconnect with their backoff (up to 60 s) and resume from their held
netmaps.

## Devices

Upgrade the client and node packages (or the Android app) to the same
release as the coordinators. The service keeps every saved network, its
keys and preferences across the upgrade. A device on another protocol
version than its coordinator stops its session with an "unsupported
version" error instead of running half-compatible; upgrading it fixes
that.

## Removing

`apt remove`, `dnf remove`, `pacman -R` (and `apt purge`) stop and disable
the service and keep the configuration and state directories, so
reinstalling resumes where it was. Delete `/var/lib/<service>` (for the
coordinator `/var/lib/private/acequia-coordinator`) and `/etc/<service>`
to remove everything; a removed coordinator's `org.key` cannot be
recreated.
