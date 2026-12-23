# Backup, restore and disaster recovery

A coordinator is its database **plus three secrets that are not in the
database**. A backup that has only one of the two cannot bring the
organization back.

| What | Default path | In the database? | Lost means |
|---|---|---|---|
| Database (SQLite `coordinator.db` or Postgres) | `/var/lib/acequia-coordinator/coordinator.db` | — | Every user, group, device, rule, invite and history |
| `org.key` (Ed25519, signs every device record) | `/var/lib/acequia-coordinator/org.key` | Only its public half | The organization: nothing can be signed or opened again |
| `coordinator.key` (X25519 transport key) | `/var/lib/acequia-coordinator/coordinator.key` | No | Every node: nodes pin its public half and refuse any other |
| `integrations.key` (seals webhook secrets) | `/var/lib/acequia-coordinator/integrations.key` | Only a check value | Webhook secrets: replicas with another key refuse to start |

Every replica of an organization holds the **same** three files; only the
database is shared.

## Taking a backup

```console
# acequia-coordinator backup /var/backups/acequia/2026-12-21
backup of acme.example at revision 4812 (migration 12) in /var/backups/acequia/2026-12-21
  coordinator.db
  coordinator.key
  integrations.key
  org.key
The key files are secrets: store the backup encrypted and readable by operators only.
```

- The directory must be new or empty. It is created `0700` and every file
  in it is `0600`. `backup.json` records the organization, the revision,
  the schema migration, the coordinator key nodes pin and the BLAKE3 hash
  of every file.
- **SQLite**: the copy is taken online with `VACUUM INTO`, consistent
  while replicas serve. An in-memory database is refused.
- **Postgres**: `backup` writes the manifest and the keys only. Dump the
  database next to them:

  ```console
  # pg_dump --format=custom --file /var/backups/acequia/2026-12-21/coordinator.pgdump "$DATABASE_URL"
  ```

  `pg_dump` is consistent without stopping the replicas (it runs in one
  snapshot transaction). Continuous archiving (`pg_basebackup` plus WAL
  archiving, or the provider's point-in-time recovery) is the better fit
  for large organizations; the keys still have to be backed up beside it.
- `--no-keys` leaves the key files out, for operators who keep them in a
  separate, more protected place (a secrets manager, an offline copy).
  Then back up all three yourself: there is no other copy anywhere.
- Run it from cron or a systemd timer as root (the state directory is
  `0700`), rotate old backups, and copy them off the host encrypted
  (`age`, `restic`, `borg`).

## Checking a backup

```console
# acequia-coordinator backup verify /var/backups/acequia/2026-12-21 \
    --expect-coordinator-key "$(acequia-coordinator coordinator-key)"
ok   files            4 files intact
ok   schema           at migration 12, current
ok   organization     acme.example at revision 4812
ok   org.key          signs for the organization in the database
ok   coordinator.key  9c1f…, the key nodes pin
ok   integrations.key unseals the database's webhook secrets
```

Nothing is changed. It checks that the files match their hashes, that the
database opens and its migrations are known to this build (a backup from
an older release shows the migrations the next start applies; one from a
newer release fails), that the organization matches the manifest, that
`org.key` signs for it, that `coordinator.key` is what the manifest and
(with `--expect-coordinator-key`) the nodes pin, and that
`integrations.key` matches the check value webhook secrets were sealed
under. A missing key is a warning; a wrong one fails. The exit status is
non-zero when anything fails.

For Postgres, restore the dump into a scratch database and point verify at
it:

```console
$ createdb acequia_verify
$ pg_restore --no-owner --dbname acequia_verify /var/backups/acequia/2026-12-21/coordinator.pgdump
$ acequia-coordinator backup verify /var/backups/acequia/2026-12-21 \
    --database-url postgres://localhost/acequia_verify
$ dropdb acequia_verify
```

Verify every backup you take; a backup never restored is a hope, not a
backup.

## Restoring

1. **Stop every replica.** A running replica keeps its netmap cache at the
   newer revision and would serve it over the restored database.
2. SQLite:

   ```console
   # acequia-coordinator restore /var/backups/acequia/2026-12-21
   ```

   It verifies first and changes nothing if verification fails. It copies
   the database and the keys to the configured paths; files already there
   are refused unless `--force`, which renames them to
   `<name>.before-restore` (including SQLite's `-wal`/`-shm` files). Keys
   already there with the same contents are kept.

   Postgres: restore the dump into an empty database
   (`pg_restore --clean --if-exists --no-owner --dbname …`), copy the three
   key files into the state directory of every replica (`0600`, owned by
   the service), and run `backup verify --database-url` against it.
3. Start the replicas. Migrations newer than the backup run at start.

### What a restore does to nodes

Netmap versions are directory revisions. A node that synced after the
backup holds a version the restored database never stored, so it gets a
full snapshot on its next connection and goes on from there; later
revisions reuse the numbers of the lost ones without confusion, because the
coordinator answers a held version only when it stored that version for
that device (`tests/backup.rs`,
`nodes_holding_newer_netmaps_resync_after_a_restore`, on SQLite and
Postgres).

What happened after the backup is lost, and some of it matters:

- **Revocations come back to life.** A device revoked after the backup is
  live again: revoke it again first (the audit log of the lost database,
  or your incident notes, say which). Do this before starting the replicas
  to the public, for instance with the control port firewalled.
- Devices registered after the backup are unknown: their nodes stop with
  `UnknownDevice` and must join again with a new invite.
- Devices that replaced their key after the backup find their way back: each
  keeps its previous key, which is the one the database knows. One that
  replaced it twice since (a backup older than a month or two) stops with a
  key mismatch and joins again.
- Devices renewed after the backup may be past their date again; their
  people sign in once more, or an admin renews them.
- Rules, groups, invites and roles changed after the backup are back to
  their old state; change requests made since are gone.
- Webhook events not yet delivered are lost; deliveries already made are
  not sent again.

## Disaster scenarios

### `org.key` lost

The database holds only the public half. Without the secret the
coordinator refuses to open the organization (`key file … not found`), and
nothing can sign device records again. The organization id is derived from
the key, and every id, overlay address and stored row is keyed by it, so
there is **no re-signing**: a new key is a new organization.

Recovery: restore `org.key` from a backup. Without one, create a new
organization (`init`), recreate users, groups and rules, and have every
device join again. Treat `org.key` as the most valuable file you hold:
keep at least two offline copies.

### `org.key` leaked

Whoever holds it can sign device records that every node accepts. The
organization id derives from the key, so it cannot be rotated in place;
the remedy is a new organization and every device joining again
([key-rotation.md](key-rotation.md#when-orgkey-leaked)).
Keep the file `0600` and out of any image, repository or log.

### `coordinator.key` lost

Nodes pin the public half of the transport key; a coordinator with another
key fails their Noise handshake and the nodes stop with a coordinator key
mismatch, which they do not retry. Nothing in the database depends on it.

Recovery: restore the file from a backup (`backup verify
--expect-coordinator-key` confirms it is the pinned one). Without one,
create a new key (`acequia-coordinator coordinator-key --create`, copied to
every replica) and re-pin every node. A rotation
([key-rotation.md](key-rotation.md#the-coordinator-key)) needs the old key
to announce the new one, so with the old key gone each device logs out and
joins again with an invite or join link carrying
the new key. Their device records, groups and rules stay in the database;
the new registrations are new devices, so revoke the old ones.

### `coordinator.key` or `integrations.key` leaked

Rotate it: [key-rotation.md](key-rotation.md).

### `integrations.key` lost

Webhook secrets are sealed under it. A replica started with a different key
refuses to start (`Error::IntegrationsKeyMismatch`), and removes the key it
just created. Restore the file; without it, clear the check value
(`UPDATE orgs SET integrations_key_check = NULL`), start with a new key,
and rotate the secret of every webhook (the old ones cannot be unsealed),
telling each receiver.

### Replicas with different keys

- Different `org.key`: the replica holding the foreign key refuses to open
  (`ForeignKey`).
- Different `coordinator.key`: nodes that pinned the other key cannot
  connect to it, and replicas do not link to each other (a link is a
  handshake proving the shared key). Copy the right file to every replica.
- Different `integrations.key`: the later replica refuses to start.

### Database restored to an older revision

See "What a restore does to nodes" above: nodes resync with a snapshot;
revocations and registrations since the backup need attention.

### Database lost, keys kept

Nothing to do but restore the last backup: the keys alone hold no
directory. A fresh `init` would make a new organization (a new key file is
refused while one exists).

## Checklist

- [ ] A scheduled backup, copied off the host, encrypted.
- [ ] `backup verify` on every backup, alerting on failure.
- [ ] `org.key` also stored offline, twice.
- [ ] A restore rehearsed on a scratch host at least once a release.
- [ ] `acequia-coordinator doctor --backups <dir>` in the monitoring, for the
      age of the newest backup ([operations.md](operations.md)).
- [ ] People erased since the backup are erased again after a restore.
- [ ] Incident notes record revocations, so they can be repeated after a
      restore.
