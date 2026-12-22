# Key rotation and key compromise

A coordinator holds three secrets in its state directory, beside the
database and never in it ([backup.md](backup.md) covers losing them).
This page covers replacing them, routinely or because one leaked.

| File | What it is | Who depends on it | Rotation |
|---|---|---|---|
| `coordinator.key` | X25519 static key of the control transport and the relay | every node pins its public half (`identity`), and so do invite and join links (`ck=`) | yes, with a window in which nodes learn the next key ([below](#the-coordinator-key)) |
| `integrations.key` | key webhook secrets are sealed under in the database | every replica (its check value is stored) | yes, offline, one command ([below](#the-integrations-key)) |
| `org.key` | Ed25519 key that signs every device record; the organization id derives from it | every node (pins it), every id, overlay address and row | no: a new key is a new organization ([below](#the-organization-key)) |

Every replica needs the same three files. Commands below run as the
service's user (root on packaged installs) with the replica's
configuration, like every `acequia-coordinator` command.

## The coordinator key

Nodes complete the control handshake only with a coordinator that proves
the key they pinned, so a new key has to reach them before the
coordinators start using it. A rotation therefore has a window:

1. **Start.** On one replica:

   ```console
   # acequia-coordinator coordinator-key rotate
   next coordinator key 7d2c…
   ```

   This writes `coordinator.key.next` (same format as `coordinator.key`,
   `0600`) beside the current key. Copy it to the state directory of
   every other replica (owner-only, like the other key files). No restart
   is needed: each replica reads the file at start and every
   `serve.replica_heartbeat_secs`, logs `rotating the coordinator key`, and
   tells every node with a streaming session the next key
   (`ServerMessage::NextCoordinatorKey`, a control message appended after
   the 1.0 baseline, docs/compatibility.md), at once and to every node that
   connects later.

2. **Window.** A node that is told keeps the key in its network's
   directory (`next-coordinator-key`) and from then on accepts a
   coordinator with either key: the old one, which the replicas still
   use, or the next one. Leave the window open long enough for the
   organization's devices to connect at least once: a laptop that sleeps
   over a holiday or a phone that stays off learns nothing while it is
   away. There is no metric of how many nodes learned the key yet; a
   window of two to four weeks covers ordinary absences.

3. **Finish.** On every replica:

   ```console
   # acequia-coordinator coordinator-key finish
   coordinator key 7d2c…
   ```

   The next key replaces `coordinator.key` (the old secret is gone; take a
   new [backup](backup.md) afterwards, `backup verify
   --expect-coordinator-key` names the new key). Then restart the replicas,
   together: the control socket and the relay take their key at start.
   Until every replica runs with the new key, replicas with different keys
   do not link to each other (a link is a handshake proving the shared
   key), so endpoints and messages do not cross between them for those
   minutes; nodes keep their sessions on whichever replica they reach.

4. **After.** A node that learned the key reconnects, sees the coordinator
   authenticate with it, and adopts it: the key replaces the one in its
   `identity`, `next-coordinator-key` is removed and the old key is no
   longer accepted. It then uses the relay with the new key too.
   Invite links, join links and the setup link carry the coordinator key,
   so links issued before the finish no longer work (the joining device
   reports a key mismatch, E04): revoke the unused ones, issue new ones,
   and run `acequia-coordinator setup-link --new` if the owner has not
   joined yet.

A node that was offline for the whole window still pins only the old key.
It stops with a coordinator key mismatch (`Stop::CoordinatorKeyMismatch`)
and does not retry. It must log out and join again
with a new invite or join link; its registration is a new device, so
revoke the old one. Nothing else recovers it: accepting a key it never
learned over an authenticated session is exactly what pinning prevents.

To give up a rotation before finishing it, run `acequia-coordinator
coordinator-key cancel` on every replica (it removes
`coordinator.key.next`). Nodes that were told the next key keep accepting
it; with its secret deleted nobody can present it.

### When `coordinator.key` leaked

Whoever holds the key can answer for the coordinator: run a control server
nodes connect to (by tricking their packets to it), see their endpoints,
withhold or delay netmaps, act as their relay and announce a next key of
its own. It cannot forge device records (they are signed by `org.key`), so
it cannot add devices to nodes' views.

Rotate as above with a short window, and know its limits: until the
finish, the old key still works for anyone holding it, and a node that
talked to an impostor during the window may have stored the impostor's
next key instead of yours. After the finish such a node holds the old key
and the impostor's, your coordinators present neither, and it stops with a
key mismatch and joins again like an offline node. Take care of the cause first (how the file leaked)
and check that every replica's state directory is owner-only.

## The integrations key

Webhook signing secrets are sealed under `integrations.key`
(ChaCha20-Poly1305) in the database, and the first replica stores a check
value of the key so a replica with another one refuses to start. Rotating
it re-seals every secret (the current one and, during a webhook's secret
rotation, the replaced one) under a new key; receivers notice nothing,
because the secrets themselves do not change.

1. Stop every replica: one still running with the old key could no longer
   open the secrets. The command refuses while a replica's heartbeat is
   younger than `serve.replica_expiry_secs` (a crashed replica keeps its
   registration that long; `--force` goes ahead anyway).
2. On one of them:

   ```console
   # acequia-coordinator integrations-key rotate
   re-sealed the secrets of 3 webhook(s)
   /var/lib/acequia-coordinator/integrations.key replaced; copy it to every replica before starting them
   ```

   It writes the new key to `integrations.key.next` first, re-seals every
   secret and replaces the stored check value in one transaction, then
   renames the new key over `integrations.key`. If it is interrupted after
   the transaction, running it again finds the secrets re-sealed and only
   renames the file.
3. Copy the new `integrations.key` to every replica, then start them.
4. Take a new [backup](backup.md): an older backup's `integrations.key`
   does not open the re-sealed secrets.

### When `integrations.key` leaked

The key alone opens nothing; with a copy of the database (a dump, a
backup) it opens every webhook's signing secret, so a receiver could be
sent forged events. Rotate the key as above, which protects copies of the
database taken from then on, and rotate every webhook's secret
(`WebhookRotateSecret` in the app or the API), telling each receiver: the
secrets in the copies that leaked stay valid until then.

## The organization key

`org.key` signs every device record nodes accept. The organization's id
is derived from its public half (`OrgId` is a BLAKE3 key derivation of
it), so the id is self-certifying: a node checks that the key it pinned
derives the organization id every record names, the overlay prefix of
every address derives from that id, and every id in the database and on
the wire carries it.

A new key is therefore a new organization. Re-signing the records under a
new key while keeping the id would need the id to stop being a function
of the key: a succession certificate (the old key signing the new one)
that every node, every replica and every stored record would follow, and
a protocol change on the frozen 1.0 wire (docs/compatibility.md, protocol
2). It is not part of 1.0.

### When `org.key` leaked

Whoever holds it can sign device records that every node of the
organization accepts as real. Delivering them still needs a control
session nodes trust (the coordinator key, or a replica's database), so
treat the whole state directory as compromised and assume
`coordinator.key` leaked too. The procedure is a new organization:

1. Keep the old coordinators running for now: they still serve the
   devices while the new organization is set up, and revoking is how you
   end the old one.
2. Set up the new organization on fresh state: a new state directory and
   database (`acequia-coordinator init`, or the first start of a packaged
   coordinator), new keys on every replica, a new domain if names must not
   collide while both run.
3. Recreate users, groups, rules, DNS profiles, exit nodes and webhooks
   (there is no export and import yet; the HTTP API and the command line
   script it).
4. Have every device join the new organization with new invites (a
   device keeps several networks, docs/user/networks.md, so it can join
   before leaving the old one).
5. Revoke every device of the old organization, stop its coordinators and
   destroy its state directory, `org.key` first.

Nodes of the old organization never trust the new one by accident: they
pin the old organization key and coordinator key, and the new
organization has a different id, prefix and keys.

## Device keys

Every device has a key of its own per network (`device.key` in the node's
state directory). It identifies the device to the coordinator and to its
peers. Nobody has to do anything about it: a connected device replaces a
key older than `keys.rotation_days` (30) by itself.

1. The coordinator asks. The device writes its next key to disk and
   announces it over its session, which the current key authenticated.
2. The device connects a second time with the new key. That connection is
   what makes the coordinator take the new key, sign the device's record
   again and refuse the old one. Its first session ends after that.
3. The device answers its peers on both keys for ten minutes, and the relay
   carries both. Peers move as their netmaps arrive; connections stay up.

A step that is lost costs nothing: the device keeps its current, next and
previous keys and tries each, and the coordinator holds the one it last
took. A device that was off for weeks connects with its old key and
replaces it then. A saved network that is not active replaces its key once
it is.

To replace one now, for example because a disk image leaked:

```sh
acequia-coordinator device rotate-key laptop-ana
```

If the device itself was stolen, revoke it instead: its key follows it.

A device that stops with a key mismatch although nobody reinstalled it
means someone else replaced its key with a copy of the old one. Revoke it
and have it join again.
