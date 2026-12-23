# Postgres

Running the coordinator on Postgres: which versions, how many
connections, which tables churn and how to keep them vacuumed, how the
hot queries are planned, backups and upgrades. A single coordinator can
stay on SQLite; replicas need Postgres ([install.md](install.md),
"Replicated (Postgres)").

Related: [configuration.md](configuration.md) (`database.*`),
[backup.md](backup.md), [upgrade.md](upgrade.md), [metrics.md](metrics.md),
[../compatibility.md](../compatibility.md).

## Versions

| Postgres | Status |
|---|---|
| 17 | Tested in CI on every change: the `postgres` job of `.github/workflows/ci.yml` runs `just test-postgres` (every coordinator test on SQLite and Postgres, migration upgrades included) against a `postgres:17` service container |
| 18 | Tested by hand: the dev shell's Postgres (18.7) runs `just test-postgres`, `just soak` and `scripts/pg-plans.sh` with a throwaway server |
| 16 and older | Not tested. The schema uses nothing newer than Postgres 12 (partial indexes, `ON CONFLICT`, `RETURNING`, `FOR UPDATE … SKIP LOCKED`), but only 17 and 18 are supported |

The coordinator needs a database it owns (`CREATE DATABASE acequia OWNER
acequia`): it creates and migrates its tables itself, in the `public`
schema, and needs no extension and no superuser.

## Connections

### Pool per replica

Each replica holds one pool of `database.max_connections` connections
(default 8; `ACEQUIA_COORDINATOR_DATABASE__MAX_CONNECTIONS`). Connections
are opened on demand and closed when idle, so the pool is a ceiling, not a
reservation. A replica uses them for:

- one short transaction per node sync, acknowledgement, endpoint report,
  on-demand connect or admin call (most hold a connection for a few
  milliseconds);
- the revision poll (`serve.revision_poll_ms`, every second), the replica
  heartbeat (every 10 s), the webhook delivery loop (every second), the
  sweeps (every 60 s) and the daily blocklist refresh and change-log
  pruning;
- registrations, which write the device and bump the revision under the
  organization's row lock, so a registration storm queues on that lock and
  fills the pool.

Measured with `just soak` (two replicas, Postgres 18 on tmpfs, a pool of
16 per replica, release build; decision log, [2026-12-21](../decisions/coordinator.md#12-21-nodes-fail-over-between-replicas) and
[2026-12-22](../decisions/coordinator.md#12-22-a-stopped-server-lets-go-of)):

| Phase | Pool in use per replica |
|---|---|
| Steady state, 2 000 nodes (keepalives, an endpoint report per node every ~30 s, a connect per node every ~60 s, a policy change every 5 s) | at most 1 of 16 at every sample, no database error in 600 s |
| Registration storm, 2 000 nodes at once | 16 of 16; the 2 000 registered in 2.2 s, then bound by the database |
| Failover, 1 000 nodes moving to the other replica | every node on the other replica 16.5 s after the crash (15 s silence timeout plus a handshake) |

So 8 is enough for steady state at this size; 16 makes storms (a
replica restarting, a network outage ending, a mass rollout) shorter.
Larger pools rarely help: the storm is serialized by the organization's
revision lock. Watch `acequia_coordinator_db_connections{state="used"}`
against `{state="max"}` and `db_begin_seconds` ([metrics.md](metrics.md),
"Database slow").

### Server `max_connections`

The command line (`acequia-coordinator <command>`) opens a pool with the
same `database.max_connections` but uses one or two connections; `backup`
uses one. Size the server for the worst case:

```
max_connections >= replicas × pool
                 + concurrent command-line runs × 2
                 + backups and monitoring (pg_dump 1, an exporter 1–3)
                 + superuser_reserved_connections (3 by default)
                 + 20 % headroom
```

Examples: three replicas with a pool of 16, two command-line runs at once,
pg_dump and an exporter: `48 + 4 + 3 + 3 = 58`, with headroom 70. The
Postgres default of 100 covers up to four replicas of 16. A replica that
cannot open a connection logs it and counts it in
`db_begin_failures_total`; nodes retry with their backoff.

A pooler in front (PgBouncer) is not needed: each replica's pool already
keeps its connections few and long-lived. Nothing has been tested through
one; if you use one, use session pooling (sqlx prepares statements per
connection).

## Tables that churn

Most tables change only when an administrator acts. These change all the
time, roughly by volume:

| Table | Writes | Cleanup by the coordinator |
|---|---|---|
| `netmap_state` | one upsert per netmap sent (`sent`, a TOASTed blob of about 243 B per peer) and one update per acknowledgement (copies `sent` into `acked`), per node, on every revision that affects it | rows live with their device; migrations that change the netmap layout delete them all |
| `orgs` | one update of the organization's row per revision (`revision`), per webhook event (`event_seq`) and per schedule boundary | none needed: one row, many dead versions |
| `directory_changes` | a few rows per revision (what it changed) | pruned to the last 10 000 revisions once every 1 000 revisions, and daily (`CHANGES_RETAINED`) |
| `webhook_deliveries` | one row per event and webhook; updated when leased, attempted, retried | deleted after 30 days (sweep, every 60 s) |
| `webhook_events` | one row per event | deleted after 30 days |
| `webhook_runtime` | upsert per runtime event (exit nodes, posture), deduplicated within 5 minutes | deleted after 30 days |
| `api_token_activity` | one row per API call (reads included) | deleted after 90 days |
| `api_idempotency` | one row per write carrying `Idempotency-Key` | deleted after 24 hours |
| `logins` | one row per provider sign-in, deleted when redeemed | expired rows deleted by the sweep |
| `replicas` | one update per replica every 10 s | rows of replicas silent for 30 s deleted |
| `device_posture` | an update per posture report (hourly per device by default, or when a value changes) | rows live with their device |
| `admin_audit` | one row per non-versioned admin action | kept forever, or `retention.audit_days` (sweep, every 60 s) |

Autovacuum's defaults (`autovacuum_vacuum_scale_factor = 0.2`) wait until a
fifth of a table is dead. On the tables above that means large bursts of
work and bloat in between; tune them per table. Starting points for an
organization of tens of thousands of devices:

```sql
-- Rewritten on every sync: vacuum often, leave room on each page so the
-- acknowledgement update can stay on the same page (HOT: none of its
-- columns is indexed).
ALTER TABLE netmap_state SET (
    fillfactor = 80,
    autovacuum_vacuum_scale_factor = 0.02,
    autovacuum_vacuum_cost_delay = 0,
    toast.autovacuum_vacuum_scale_factor = 0.02
);

-- One hot row: vacuum as soon as a few hundred versions are dead.
ALTER TABLE orgs SET (
    autovacuum_vacuum_scale_factor = 0,
    autovacuum_vacuum_threshold = 500,
    fillfactor = 50
);

-- Append-mostly with bulk deletes by age: vacuum after each prune, and
-- after inserts so index-only scans keep the visibility map current.
ALTER TABLE directory_changes SET (
    autovacuum_vacuum_scale_factor = 0.05,
    autovacuum_vacuum_insert_scale_factor = 0.05
);
ALTER TABLE webhook_events SET (
    autovacuum_vacuum_scale_factor = 0.05,
    autovacuum_vacuum_insert_scale_factor = 0.05
);
ALTER TABLE api_token_activity SET (
    autovacuum_vacuum_scale_factor = 0.05,
    autovacuum_vacuum_insert_scale_factor = 0.05
);

-- Updated several times per row (lease, attempt, finish).
ALTER TABLE webhook_deliveries SET (
    fillfactor = 85,
    autovacuum_vacuum_scale_factor = 0.05
);

-- Small tables whose rows are all replaced within minutes or hours.
ALTER TABLE replicas SET (autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_threshold = 100);
ALTER TABLE logins SET (autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_threshold = 200);
ALTER TABLE api_idempotency SET (autovacuum_vacuum_scale_factor = 0.1);
ALTER TABLE webhook_runtime SET (autovacuum_vacuum_scale_factor = 0.1);
ALTER TABLE device_posture SET (autovacuum_vacuum_scale_factor = 0.05);
```

These are storage parameters, not part of acequia's schema: migrations
never set or reset them, and a dump with `pg_dump` keeps them. A
`fillfactor` change applies to pages written afterwards (`VACUUM FULL` or
`pg_repack` rewrites the table now). Apply them as the database owner.

Things that stop vacuum whatever the settings:

- **Long transactions.** A transaction open for an hour keeps every row
  version since it began. The coordinator's transactions are short; look
  for others (`SELECT pid, now() - xact_start, state, query FROM
  pg_stat_activity WHERE xact_start < now() - interval '5 minutes'`), and
  set `idle_in_transaction_session_timeout` for roles that are not the
  coordinator's. A `pg_dump` of a large database is one long transaction
  too; dump from a standby when that matters.
- **Abandoned replication slots** (`pg_replication_slots` with `active =
  false`) hold back the cleanup horizon and WAL.

Check bloat and vacuum activity:

```sql
SELECT relname, n_live_tup, n_dead_tup, last_autovacuum, autovacuum_count,
       pg_size_pretty(pg_total_relation_size(relid)) AS size
FROM pg_stat_user_tables ORDER BY n_dead_tup DESC LIMIT 15;
```

`admin_audit` and `policies` (one row per policy version) only grow; at
100 000 audit rows the table is about 19 MB. `[retention]` bounds both
([operations.md](operations.md#how-long-records-are-kept)); it is off by
default.

## Analytics partitions

The analytics store (`[analytics] database_url`, the main database when
unset) lives in the schema `acequia_analytics`, created at startup; tables
an earlier build left in the default schema are moved there. The role needs
`CREATE` on the database for that, or the schema made beforehand. To keep
analytics away from the directory's tables, give it a role of its own and
put that role in `[analytics] database_url`:

```sql
CREATE ROLE acequia_analytics LOGIN PASSWORD '…';
CREATE SCHEMA acequia_analytics AUTHORIZATION acequia_analytics;
```

Do this before analytics is first used: tables already there belong to the
main role, and only their owner can change them. `pg_dump` of the database
includes the schema.

The store keeps per-hour tables (`analytics_dns_hourly`,
`analytics_dns_list_hourly`, `analytics_dns_override_hourly`) and per-day
ones (`analytics_dns_daily`, `analytics_dns_list_daily`,
`analytics_dns_override_daily`, `analytics_dns_device_daily`,
`analytics_dns_domain_daily`, `analytics_owners_daily`) partitioned by
range on their time column: hourly tables one partition per UTC day,
daily tables one per 32 days, named `<table>_p<first hour or day>`. The
coordinator creates the partitions for the next two periods every hour
(any replica; creating one that another replica made at the same time is
caught with a savepoint) and drops every partition entirely past the
organization's retention, so expiry is a `DROP TABLE` with no `DELETE`
bloat and no autovacuum work. Rows inside a partition that is only partly
expired are deleted. Ingestion is one transaction per flush per device:
the device's cursor row (`analytics_cursor`) moves forward with a
conditional `UPDATE`, then the counters are added with `INSERT ... ON
CONFLICT DO UPDATE`, so two replicas flushing the same hour count it once.

## Index checks

`scripts/pg-plans.sh` (in `nix develop`) starts a throwaway Postgres,
applies the migrations, seeds a large organization
(`scripts/pg-plans/seed.sql`: 50 000 devices plus 5 000 revoked, 25 000
people, 400 groups, 150 000 device memberships, a sent and an acknowledged
netmap per device, 300 000 change-log rows over 100 000 revisions,
400 000 webhook deliveries of 100 000 events, 270 000 API calls, 25 000
invitations, 5 000 logins) and prints `EXPLAIN (ANALYZE, BUFFERS)` of the
coordinator's hot queries as `crates/acequia-coordinator/src/store` issues
them (`scripts/pg-plans/plans.sql`). Point `PG_PLANS_URL` at an empty
database of your own server to see plans with its settings; `DEVICES`
scales the seed.

Results on Postgres 18.7 (2026-12-22, Ryzen 9 9950X3D, data on tmpfs,
`shared_buffers = 256MB`, after migration 0014):

| Query | Plan | Rows | Time |
|---|---|---|---|
| Revision poll, revision bump (`orgs` by id) | Seq Scan (one or two rows: correct) | 1 | 0.01 ms, 0.1 ms |
| Change-log catch-up, distinct changes of 100 revisions | Index Only Scan `directory_changes_pkey` | 300 | 0.2 ms |
| Change-log catch-up, changed devices and their memberships | Index Only Scan `directory_changes_pkey`, then `devices_pkey` / `device_groups_pkey` per id | 75 | 0.2 ms |
| Change-log pruning (1 000 revisions) | Bitmap Index Scan `directory_changes_pkey` | 3 000 | 1.0 ms |
| Netmap sync: digests, stored body, upsert of the sent netmap, acknowledgement | Index Scan `netmap_state_pkey` | 1 | 0.002–0.04 ms |
| Session authentication: device by key | Index Scan `devices_live_key` | 1 | 0.02 ms |
| Device by name, by id, of an owner | `devices_live_name`, `devices_pkey`, `devices_owner` | 1–2 | 0.01–0.03 ms |
| Devices waiting for approval | Index Scan `devices_pending` | 100 | 0.3 ms |
| Invite redemption by selector, use taken | Index Scan `invites_pkey` | 1 | 0.01–0.06 ms |
| API token by selector | Seq Scan (at most 50 live tokens per organization: correct) | 1 | 0.02 ms |
| API call recorded, listed, pruned (90 days) | insert; Index Scan `api_token_activity_token`; Bitmap Index Scan `api_token_activity_at` | 50; 10 000 | 0.15; 0.05; 2.4 ms |
| Idempotency key, pruning | `api_idempotency_pkey`; `api_idempotency_at` | 1; 1 000 | 0.01; 0.2 ms |
| Login by state hash, pruning | `logins_pkey`; `logins_expiry` | 1; 400 | 0.01; 0.14 ms |
| Replica registry, heartbeat cleanup | Seq Scan (a row per replica: correct) | 3 | 0.01 ms |
| Webhook delivery lease (`FOR UPDATE OF d SKIP LOCKED`, 64 of 1 600 due) | Index Scan `webhook_deliveries_due`, hash join with `webhooks` | 64 | 1.5 ms |
| Deliveries a webhook has leased | Index Only Scan `webhook_deliveries_leased` | 0 | 0.01 ms |
| Deliveries of a webhook, newest first | Index Scan Backward `webhook_deliveries_webhook`, `webhook_events_pkey` per row | 50 | 0.5 ms |
| Delivery, event and runtime-event pruning (30 days) | Bitmap Index Scan `webhook_deliveries_webhook` (skip scan over the webhooks, Postgres 18), `webhook_events_at`, Seq Scan of the small `webhook_runtime` | 9 228; 2 307; 199 | 2.3; 0.7; 0.2 ms |
| Direct members of a group | Index Scan `user_groups_group`, `device_groups_group` | 188; 375 | 0.5; 0.9 ms |
| A placeholder's invites moved to the claiming account | Index Scan `invites_user` | 1 | 0.2 ms |
| Deleting a group, a user (foreign-key cascades) | indexes on every referencing column | | 0.5 ms each |

Found and fixed by migration `0014_lookup_indexes` (both backends):

| Query | Before | After |
|---|---|---|
| Deliveries a webhook has leased (on every delivery round, per webhook with work) | Bitmap Heap Scan of all 40 000 deliveries the webhook kept for 30 days, 12–33 ms | Index Only Scan `webhook_deliveries_leased` (partial: only rows holding a lease), 0.01 ms |
| Direct members of a group (reach checks of membership changes, group deletion) | Seq Scan of `user_groups` (75 000 rows, 3 ms) and `device_groups` (150 000 rows, 6 ms) | Index Scan `user_groups_group`, `device_groups_group`, 0.3 and 0.6 ms |
| Deleting a group (cascade to memberships) | 10 ms, the cascades scanning both membership tables | 0.4 ms |
| A placeholder's invites moved or cascaded (sign-in claims a guest, a user is deleted) | Seq Scan of `invites` (25 000 rows), 1.8 ms | Index Scan `invites_user`, 0.1 ms |

The partial index costs the lease update its HOT eligibility (it now
changes an indexed column); the finishing update already changed indexed
columns (`state`, `next_attempt_at`).

On Postgres 17 and older the delivery pruning cannot skip-scan
`webhook_deliveries_webhook` on its leading `webhook` column; it reads
that whole index or the table once a day. At hundreds of thousands of
deliveries that is a second or two of background work; nothing waits for
it.

Check plans on your own data the same way when a query shows up slow
(`log_min_duration_statement = 250`, or `pg_stat_statements`): every hot
query filters by `org` first and every one above uses an index whose
leading columns are `org` plus the lookup key.

## Backups

`acequia-coordinator backup <dir>` writes the manifest and the three key
files; on Postgres the database itself is dumped beside them
([backup.md](backup.md)):

```console
# acequia-coordinator backup /var/backups/acequia/2026-12-22
# pg_dump --format=custom --file /var/backups/acequia/2026-12-22/coordinator.pgdump "$DATABASE_URL"
# acequia-coordinator backup verify /var/backups/acequia/2026-12-22
```

`pg_dump` reads one consistent snapshot while replicas keep serving.
Restoring (`pg_restore --clean --if-exists --no-owner`, the key files of
the same backup, then one replica first) is in [backup.md](backup.md),
"Restoring".

For larger organizations, or to lose less than a day, use continuous
archiving instead of (or besides) nightly dumps:

- `archive_mode = on` with an `archive_command` (or a tool such as
  pgBackRest or WAL-G) shipping WAL off the host, plus a base backup
  (`pg_basebackup`, or the tool's) every day or week;
- recovery to a point in time with `restore_command` and
  `recovery_target_time`;
- a managed provider's point-in-time recovery does the same.

Either way the key files are **not** in the database: keep a copy of the
three key files (what `acequia-coordinator backup` writes) with every base
backup. A database restored to an earlier point
holds an earlier revision than nodes have seen: nodes then get snapshots
instead of deltas on their next sync (stored netmaps are compared by
content), and changes made after the restore point are gone.

## Upgrades

### acequia

Every replica applies pending migrations when it opens the database. The
procedure (backup, stop every replica, upgrade, start one, then the rest)
is in [upgrade.md](upgrade.md). Migrations are **forward-only and
append-only** ([../compatibility.md](../compatibility.md), §5): a
migration that shipped is never edited, renamed or removed (the BLAKE3 of
every file is a golden fixture,
`crates/acequia-coordinator/tests/golden/migrations.txt`), there is no
down migration, and a coordinator refuses a database another coordinator
migrated further (`StoreError::Migrate(VersionMissing)`). Rolling back an
upgrade means restoring the backup taken before it.

Migrations that add an index (`0014_lookup_indexes`) build it with plain
`CREATE INDEX`, which blocks writes to that table while it builds: a
second or two at 150 000 memberships or 400 000 deliveries, and replicas
are stopped during migrations anyway. Do not create these indexes by hand
beforehand (`CREATE INDEX CONCURRENTLY`): the migration would then fail on
the existing name. Plan the maintenance window for the largest table the
release notes name.

Migrations that drop stored netmaps (`DELETE FROM netmap_state`) make
every node fetch a snapshot on its next sync: expect the first minutes
after such an upgrade to look like a registration storm in the pool
metrics.

### Postgres major versions

acequia does not depend on the server's major version beyond §Versions.
Upgrade Postgres with every replica stopped:

- **`pg_upgrade`** (minutes, `--link` or `--clone` for large data
  directories): stop the replicas, take a backup, run `pg_upgrade` from
  the old to the new cluster, start the new server, run `vacuumdb
  --all --analyze-in-stages` (pg_upgrade does not carry planner
  statistics before Postgres 18), start the replicas.
- **Dump and restore** (simplest, slower): stop the replicas, `pg_dump
  --format=custom` from the old server, `pg_restore` into an empty
  database on the new one, point `database.url` at it, start the
  replicas.
- **Logical replication** to a new server keeps downtime to a switch-over
  but does not replicate schema changes; do not upgrade acequia while it
  runs, and stop the replicas for the switch-over.

Per-table storage parameters (the autovacuum settings above) survive all
three. Minor Postgres releases need only a server restart; replicas
reconnect on their own.
