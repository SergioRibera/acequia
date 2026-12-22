-- EXPLAIN (ANALYZE, BUFFERS) of the coordinator's hot queries, as the
-- store issues them (crates/acequia-coordinator/src/store), with
-- representative parameters against the seed of seed.sql. Writes run in a
-- transaction that is rolled back.

\pset pager off
SELECT decode(repeat('aa', 32), 'hex') AS org \gset
CREATE FUNCTION pg_temp.id(n bigint) RETURNS bytea LANGUAGE sql IMMUTABLE AS
    $$ SELECT decode(lpad(to_hex(n), 32, '0'), 'hex') $$;
SELECT pg_temp.id(2012345) AS device, pg_temp.id(12345) AS owner, pg_temp.id(1000017) AS grp,
       pg_temp.id(7000003) AS webhook, pg_temp.id(6000007) AS token,
       pg_temp.id(4001234) AS invite, sha256(convert_to('state77', 'UTF8')) AS login,
       sha256(convert_to('key12345', 'UTF8')) AS devkey \gset

\echo '### revision poll (orgs by id)'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT revision FROM orgs WHERE id = :'org';

\echo '### revision bump'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) UPDATE orgs SET revision = revision + 1 WHERE id = :'org' RETURNING revision;
ROLLBACK;

\echo '### change-log catch-up: distinct changes in a span'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT DISTINCT kind, id FROM directory_changes
WHERE org = :'org' AND revision > 119900 AND revision <= 120000 LIMIT 10001;

\echo '### change-log catch-up: rows of one kind'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT id, name, public_key, owner, created_at, revoked_at, pending, invite
FROM devices WHERE org = :'org' AND id IN (SELECT id FROM directory_changes
    WHERE org = :'org' AND kind = 'device' AND revision > 119900 AND revision <= 120000);

\echo '### change-log catch-up: memberships of changed devices'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT device_id AS member, group_id FROM device_groups
WHERE org = :'org' AND device_id IN (SELECT id FROM directory_changes
    WHERE org = :'org' AND kind = 'device' AND revision > 119900 AND revision <= 120000);

\echo '### change-log pruning'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) DELETE FROM directory_changes WHERE org = :'org' AND revision <= 21000;
ROLLBACK;

\echo '### netmap sync: digests'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT acked_version, acked_digest, sent_version, sent_digest
FROM netmap_state WHERE org = :'org' AND device_id = :'device';

\echo '### netmap sync: stored body'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT acked_version AS version, acked AS body
FROM netmap_state WHERE org = :'org' AND device_id = :'device';

\echo '### netmap sync: store the sent netmap'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) INSERT INTO netmap_state (org, device_id, sent_version, sent, sent_digest)
VALUES (:'org', :'device', 120001, '\x00', '\x00')
ON CONFLICT (org, device_id) DO UPDATE SET sent_version = excluded.sent_version,
    sent = excluded.sent, sent_digest = excluded.sent_digest;
ROLLBACK;

\echo '### netmap ack'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) UPDATE netmap_state SET acked_version = sent_version, acked = sent,
    acked_digest = sent_digest WHERE org = :'org' AND device_id = :'device';
ROLLBACK;

\echo '### session auth: device by key'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT id, name, public_key, owner, created_at, revoked_at, pending, invite
FROM devices WHERE org = :'org' AND public_key = :'devkey' AND revoked_at IS NULL;

\echo '### device by name'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT id, name, public_key, owner, created_at, revoked_at, pending, invite
FROM devices WHERE org = :'org' AND name = 'device-12345' AND revoked_at IS NULL;

\echo '### device by id'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT id, name, public_key, owner, created_at, revoked_at, pending, invite
FROM devices WHERE org = :'org' AND id = :'device';

\echo '### devices of an owner'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT id, name FROM devices
WHERE org = :'org' AND owner = :'owner' AND revoked_at IS NULL ORDER BY name, id;

\echo '### devices waiting for approval'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT id, name FROM devices
WHERE org = :'org' AND pending = 1 AND revoked_at IS NULL ORDER BY created_at, id;

\echo '### invite redemption by selector'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT verifier, user_id, max_uses, uses, expires_at, revoked_at
FROM invites WHERE org = :'org' AND id = :'invite';

\echo '### invite use taken'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) UPDATE invites SET uses = uses + 1
WHERE org = :'org' AND id = :'invite' AND revoked_at IS NULL AND expires_at > 1766000000
  AND (max_uses IS NULL OR uses < max_uses);
ROLLBACK;

\echo '### API token by selector'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT verifier, expires_at, revoked_at FROM api_tokens
WHERE org = :'org' AND id = :'token';

\echo '### API activity row'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) INSERT INTO api_token_activity
    (org, token, at, method, route, status, error_code, object, client, request_id)
VALUES (:'org', :'token', 1766000000, 'GET', '/api/v1/whoami', 200, NULL, NULL, '203.0.113.7', 'r');
ROLLBACK;

\echo '### API activity listing (newest first)'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT token, at, method, route, status FROM api_token_activity
WHERE org = :'org' AND at < 9223372036854775807 AND token = :'token' ORDER BY at DESC LIMIT 50;

\echo '### API activity pruning (90 days)'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) DELETE FROM api_token_activity WHERE org = :'org' AND at < 1758300000;
ROLLBACK;

\echo '### idempotency key'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT route, body, object, created_at FROM api_idempotency
WHERE org = :'org' AND token = :'token' AND key = sha256(convert_to('idem77', 'UTF8'));

\echo '### idempotency pruning'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) DELETE FROM api_idempotency WHERE org = :'org' AND created_at < 1765901000;
ROLLBACK;

\echo '### login by state hash'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT provider, nonce, verifier, redirect FROM logins
WHERE org = :'org' AND id = :'login';

\echo '### login pruning'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) DELETE FROM logins WHERE org = :'org' AND expires_at < 1766001000;
ROLLBACK;

\echo '### replica heartbeat and registry'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) DELETE FROM replicas WHERE org = :'org' AND heartbeat_at < 1765999970;
ROLLBACK;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT id, address, public_address FROM replicas WHERE org = :'org';

\echo '### posture of a device'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT report, collected_at, class FROM device_posture
WHERE org = :'org' AND device_id = :'device';

\echo '### webhook delivery lease'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) UPDATE webhook_deliveries SET lease = '\x01', lease_until = 1766000060
WHERE (org, id) IN (
    SELECT d.org, d.id FROM webhook_deliveries d
    JOIN webhooks w ON w.org = d.org AND w.id = d.webhook
    WHERE d.org = :'org' AND d.state IN ('pending', 'retrying')
    AND d.next_attempt_at <= 1766000000
    AND (d.lease_until IS NULL OR d.lease_until <= 1766000000) AND w.paused IS NULL
    ORDER BY d.next_attempt_at, d.seq LIMIT 64 FOR UPDATE OF d SKIP LOCKED)
AND (lease_until IS NULL OR lease_until <= 1766000000)
RETURNING id, webhook, event, attempt;
ROLLBACK;

\echo '### deliveries leased by a webhook'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT COUNT(*) AS n FROM webhook_deliveries
WHERE org = :'org' AND webhook = :'webhook' AND lease_until > 1766000000;

\echo '### deliveries of a webhook (newest first)'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT d.id, d.state, e.type FROM webhook_deliveries d
JOIN webhook_events e ON e.org = d.org AND e.id = d.event
WHERE d.org = :'org' AND d.webhook = :'webhook' AND (NULL::text IS NULL OR d.state = NULL::text)
AND (NULL::bigint IS NULL OR d.created_at < NULL::bigint)
ORDER BY d.created_at DESC, d.seq DESC LIMIT 50;

\echo '### delivery pruning (30 days)'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) DELETE FROM webhook_deliveries WHERE org = :'org' AND created_at < 1763460000;
ROLLBACK;

\echo '### event pruning'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) DELETE FROM webhook_events WHERE org = :'org' AND occurred_at < 1763460000;
ROLLBACK;

\echo '### runtime-event pruning'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) DELETE FROM webhook_runtime WHERE org = :'org' AND at < 1763460000;
ROLLBACK;

\echo '### direct members of a group'
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT user_id FROM user_groups WHERE org = :'org' AND group_id = :'grp';
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) SELECT device_id FROM device_groups WHERE org = :'org' AND group_id = :'grp';

\echo '### invites moved to another user (placeholder claimed)'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) UPDATE invites SET user_id = :'owner' WHERE org = :'org' AND user_id = pg_temp.id(777);
ROLLBACK;

\echo '### deleting a group (cascades to memberships)'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) DELETE FROM groups WHERE org = :'org' AND id = :'grp';
ROLLBACK;

\echo '### deleting a user (cascades to devices, invites, memberships)'
BEGIN;
EXPLAIN (ANALYZE, BUFFERS, COSTS OFF) DELETE FROM users WHERE org = :'org' AND id = :'owner';
ROLLBACK;
