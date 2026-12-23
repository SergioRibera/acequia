# Running a coordinator day to day

Checking an installation, revoking many devices at once, exporting what the
coordinator holds, erasing a person and how long records are kept. Every
command runs on the coordinator's host, as its user or as root, with the
service's directories:

```sh
sudo env XDG_CONFIG_HOME=/etc XDG_STATE_HOME=/var/lib acequia-coordinator <command>
```

The commands work on the database, so they may run while the coordinator and
its replicas serve; run them once, on any replica's host.

Related: [configuration.md](configuration.md), [backup.md](backup.md),
[postgres.md](postgres.md), [key-rotation.md](key-rotation.md).

## What the command line may do

**Whoever runs `acequia-coordinator` on the host is the organization.** They
hold `org.key` and the database, so the commands skip on purpose the checks
the app and the HTTP API apply to a person's changes: the reach of their
role, approval by a second administrator, rate limits. A people admin cannot
revoke an owner's device; the command line can. Protect shell access to the
host as you protect the owners' accounts.

It also decides over a connected identity provider: `user reactivate` lets in
somebody the directory suspended, which administrators cannot do
([scim.md](scim.md#suspended-people)).

What it leaves behind:

| Change | Recorded |
|---|---|
| `policy set`, `role`, `exit` and what else prints `saved as policy version` | In the change history, without an author |
| `device revoke-bulk`, `user erase`, `user suspend`, `user reactivate` | In the audit log, by `(operator)` |
| Other single changes (`device revoke`, `user delete`, `group`, `invite`, `settings set`, ...) | Not in the audit log. Some are webhook events |

## Checking an installation

```sh
acequia-coordinator doctor
acequia-coordinator doctor --backups /var/backups/acequia --backup-max-age 2
acequia-coordinator doctor --config-only --config new-config.toml
```

`doctor` changes nothing: it creates no file or database and runs no
migration. Every warning and error says what to do. It prints no key,
password or database URL, so its output can be shared; it does name paths,
hosts and the domain.

| Checked | |
|---|---|
| configuration | the file and the environment are accepted, and the values fit together (public endpoints, web host, listeners, proxies, metrics) |
| database, analytics store | reachable, at this release's schema, of the configured organization, with an owner; on Postgres, `max_connections` against the pools of the replicas running now |
| keys | present, readable by their owner only, owned by the same user as the state directory, and the ones this database expects |
| clock | against the Postgres server, the sign-in providers and the newest record |
| ports | free, or in use while a coordinator runs |
| public address | `invite.endpoints` resolve; `<public_url>/invite` is the coordinator's page through the TLS proxy |
| providers | discovery and signing keys of each OpenID Connect provider (OAuth 2.0 ones have nothing to read) |
| backups | the age of the newest one under `--backups`, by its `backup.json` |

It cannot see from the inside whether UDP reaches the host from the
internet, nor whether the proxy lets clients forge the forwarding header:
[tls-proxy.md](tls-proxy.md) has the test for that. To tell whether a port is
free it opens it for an instant.

Exit codes: `0` nothing to do, `3` warnings only, `1` at least one error (`2`
is a wrong command line, as in every command).

`--config-only` reads the values and nothing else, for checking a file
before it is installed. It needs no database, key or network.

## Revoking many devices

For an incident: an invite that leaked, an open network filled with
strangers, an account taken over.

```sh
# What it would revoke; nothing changes.
acequia-coordinator device revoke-bulk --since 2h --placeholders
# Do it.
acequia-coordinator device revoke-bulk --since 2h --placeholders --yes
```

Criteria narrow the selection together, and at least one is needed:

| Option | Devices |
|---|---|
| `--since <WHEN>`, `--until <WHEN>` | registered from, or before, a time: `2026-12-22`, `2026-12-22T09:30:00Z`, or how long ago (`90m`, `12h`, `7d`) |
| `--invite <ID>` | registered with that invite |
| `--no-invite` | registered without one (open enrollment, provider sign-in) |
| `--owner <USER>` | of a person |
| `--group <GROUP>` | in a group, directly or through their person or a nested group |
| `--pending` | never approved |
| `--placeholders` | of guests nobody signed in as |

- Without `--yes` it lists the devices and asks on a terminal; anywhere else
  it stops with an error. Only the devices listed are revoked: one that
  registers in between is not.
- **The last devices of the owners are held back** when revoking them would
  leave no owner with a device: they are listed apart. `--include-last-owner`
  revokes them too; then only this command line can administer the
  organization (`setup-link --new` invites an owner again).
- It works like revoking each one: sessions close within a second on every
  replica, other devices drop them, webhooks get `device.revoked`. All of
  them are revoked in one transaction, or none.
- Revoking devices does not stop new ones. Revoke the invite (`invite
  revoke`), or close open enrollment (`enrollment.mode = "invite"`), first.

## Exports

```sh
acequia-coordinator export --out directory.json
acequia-coordinator user export ana --out ana.json
```

JSON to standard output, or to a new file only its owner can read; an
existing file is never replaced. Neither holds a secret: no key, invite code,
token or webhook secret, nor their stored verifiers, and of a webhook's URL
only `scheme://host[:port]`. They do hold personal data: store them as you
store the database.

Both start with `format` and `version`. **Within a version, keys are only
added** ([compatibility.md](../compatibility.md)); a program that reads them
must ignore keys it does not know and refuse a `version` it does not. Ids are
the 32 hexadecimal digits the HTTP API uses; times are RFC 3339 in UTC.

**`export`** (`acequia-directory`, version 1): `organization`, `people` (with
account at the provider, contact address and roles), `groups`, `devices`
(revoked ones too, with their exit-node state), `invites`, `policy` (the
Cedar text in force, and its rules in words), `dns`, `shares`, `tokens`,
`webhooks`, `settings`, and what an identity provider said
(`provisioned_people`, `provisioned_groups`). It is one snapshot of the database. The history,
the audit log and statistics are not in it.

**`user export`** (`acequia-person`, version 1), everything held about one
person: `person`, `known_as` (every name the records give them), `devices`
with their last posture report, `provisioned` (what the identity provider
said about them), `invites`, `tokens` and `token_activity`,
`webhooks`, `change_requests`, `policy_versions`, `texts` (every note, reason
and line of a policy, past or in force, that names them), `named_by`
(configuration in use that does), `audit`, `events`, `sign_ins` and
`analytics` (the rows about their devices, by table). Add `--also <NAME>` for
names they are known by that no record ties to them. **Read it before handing
it over**: other people appear by id only, but notes and names someone typed
may name them.

Statistics by group and the owner counts are not in it: they cannot be told
apart by person ([below](#what-statistics-keep)).

**There is no import.** Devices are bound to the organization's key, their ids
and what they pinned, and the history to its versions: a directory written
into another database would be a different organization that no device
accepts. To move or copy an organization use `backup` and `restore`
([backup.md](backup.md)).

## Erasing a person

```sh
acequia-coordinator user erase ana           # shows it, then asks
acequia-coordinator user erase ana --also "Ana from sales" --yes
```

`user delete` removes an account and leaves its name in the records. `user
erase` answers a request to be forgotten:

- Their devices are revoked, as a single revocation does, and removed with
  their posture, memberships and stored network maps.
- The account goes, with its provider identity, contact address, roles,
  sign-ins under way, change requests, and **the API tokens and webhooks they
  created**: whatever uses those needs new ones. The list shows them before
  you confirm.
- In the history, the audit log, webhook events and other people's requests,
  their names (current, earlier, and `--also`) become `erased-1a2b3c4d`, and
  their devices' `erased-device-…`. The pseudonym comes from the account's
  random id, which stays: the records still tell that one person did several
  things, and in what order.
- Statistics about their devices are deleted.
- The erasure is in the audit log, by id. SQLite files are compacted, so the
  deleted rows do not stay in their free pages.

It is refused for the only owner. **It also stops when configuration in use
names them** (a rule, a group, a DNS profile, a webhook, another person's
device), and lists it: edit or delete that first. `--keep-mentions` erases
the rest and leaves that text as it is, in use and in the records.

Names are found as whole words in any letter case. Someone else's longer name
that contains theirs is left alone. What it does not do:

- Find what no record ties to them: a nickname, initials, a misspelling
  (`--also`), or a name inside a blocklist address or an allowed domain.
- Work after `user delete`: the account that ties the names together is gone.
  Erase instead of deleting.
- Tell the identity provider: with a directory connected, delete them there
  first, or it creates them again ([scim.md](scim.md#erasing-a-person)).
- Reach what left the database: **backups** (they keep the person until you
  delete them, and restoring one brings them back: erase again), logs, what
  webhooks delivered, exports, and what other devices keep locally (their
  network maps are replaced at the next update).
- Clean Postgres's own remains: deleted rows stay on disk until `VACUUM`
  reuses their space, and in the write-ahead log and its archives as long as
  you keep them.

### What statistics keep

| Rows | On erasure |
|---|---|
| Per device (DNS per device, exit-node use, presence), an exit node's own traffic, who read statistics | deleted |
| Totals per group and organization | stay until `retention_days`: sums with no trace of whose they are |
| Owner counts, which tell how many people are behind a total | stay until `retention_days` |

The owner counts put each person in one of 64 buckets, by a hash of their id
keyed with a secret derived from `org.key`, and store which buckets a total
had. In an organization of more than a few people several share a bucket, so
removing one would take others out of the count: they are left to expire.
Until then, whoever holds `org.key` and the person's old id can compute the
bucket and tell that they, or someone who shares it, were part of a total. In
a very small organization that may be enough to single a person out; lower
`retention_days` if it matters.

A replica may hold an hour of reports in memory when a device is erased; once
an hour the coordinator deletes the rows of devices that no longer exist.

## How long records are kept

| Record | Kept |
|---|---|
| Admin audit log | **forever**, unless `retention.audit_days` is set |
| Replaced policy versions, decided change requests, answered requests of members | **forever**, unless `retention.history_days` is set |
| Webhook events and deliveries | 30 days |
| API activity; ended API tokens | 90 days |
| Idempotency keys | 24 hours |
| Sign-ins under way | 10 minutes |
| Statistics | `retention_days` of the organization's settings, 90 by default |
| Devices, revoked ones too | as long as their person's account |

```toml
[retention]
audit_days = 365
history_days = 365
```

Both take at least 30 days; `0`, the default, keeps everything. The version in
force is never deleted, nor those since the one a pending change request started from,
so approving it keeps working; versions older than the limit can no longer be
shown or restored. Rows are deleted by the sweep every running replica
does each minute. Two replicas sweeping at once is harmless, but **give every
replica the same values**: the shortest wins. Raising a value brings nothing
back.
