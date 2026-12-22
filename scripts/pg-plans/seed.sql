-- Seeds a migrated, empty acequia coordinator database with the volume of
-- a large organization, for checking query plans (scripts/pg-plans.sh).
-- Ids are derived from integers; blobs are filler of realistic size.
-- psql variables: devices (default 50000).

\if :{?devices}
\else
\set devices 50000
\endif

CREATE FUNCTION pg_temp.id(n bigint) RETURNS bytea LANGUAGE sql IMMUTABLE AS
    $$ SELECT decode(lpad(to_hex(n), 32, '0'), 'hex') $$;
CREATE FUNCTION pg_temp.blob(len int, n bigint) RETURNS bytea LANGUAGE sql IMMUTABLE AS
    $$ SELECT substring(convert_to(repeat(md5(n::text), len / 32 + 1), 'UTF8') FROM 1 FOR len) $$;

SELECT decode(repeat('aa', 32), 'hex') AS org \gset

INSERT INTO orgs (id, domain, public_key, revision, created_at, changes_from)
VALUES (:'org'::bytea, 'acme.example', decode(repeat('bb', 32), 'hex'), 120000, 1700000000, 20000);
-- A second, small organization, so every lookup must filter by org.
INSERT INTO orgs (id, domain, public_key, revision, created_at)
VALUES (decode(repeat('cc', 32), 'hex'), 'other.example', decode(repeat('dd', 32), 'hex'), 10, 1700000000);

INSERT INTO users (org, id, name, placeholder, created_at)
SELECT :'org'::bytea, pg_temp.id(u), 'user-' || u, 0, 1700000000 + u
FROM generate_series(1, :devices / 2) u;

INSERT INTO groups (org, id, name, created_at)
SELECT :'org'::bytea, pg_temp.id(1000000 + g), 'group-' || g, 1700000000
FROM generate_series(1, 400) g;

INSERT INTO group_parents (org, child, parent)
SELECT :'org'::bytea, pg_temp.id(1000000 + g), pg_temp.id(1000000 + 1 + g % 40)
FROM generate_series(41, 400) g;

INSERT INTO user_groups (org, user_id, group_id)
SELECT :'org'::bytea, pg_temp.id(u), pg_temp.id(1000000 + 1 + (u * 7 + k * 131) % 400)
FROM generate_series(1, :devices / 2) u, generate_series(0, 2) k
ON CONFLICT DO NOTHING;

-- Live devices plus 10 % revoked ones (names and keys reused by live ones).
INSERT INTO devices (org, id, name, public_key, owner, created_at, revoked_at, pending)
SELECT :'org'::bytea, pg_temp.id(2000000 + d), 'device-' || d,
       sha256(convert_to('key' || d, 'UTF8')), pg_temp.id(1 + d % (:devices / 2)),
       1700000000 + d, NULL, CASE WHEN d % 500 = 0 THEN 1 ELSE 0 END
FROM generate_series(1, :devices) d;
INSERT INTO devices (org, id, name, public_key, owner, created_at, revoked_at, pending)
SELECT :'org'::bytea, pg_temp.id(3000000 + d), 'device-' || d,
       sha256(convert_to('key' || d, 'UTF8')), pg_temp.id(1 + d % (:devices / 2)),
       1690000000 + d, 1695000000, 0
FROM generate_series(1, :devices / 10) d;

INSERT INTO device_groups (org, device_id, group_id)
SELECT :'org'::bytea, pg_temp.id(2000000 + d), pg_temp.id(1000000 + 1 + (d * 13 + k * 97) % 400)
FROM generate_series(1, :devices) d, generate_series(0, 2) k
ON CONFLICT DO NOTHING;

-- Every live device holds a sent and an acknowledged netmap (about 20 kB
-- each before compression: an outbound view of ~80 peers).
INSERT INTO netmap_state (org, device_id, acked_version, acked, acked_digest, sent_version, sent, sent_digest)
SELECT :'org'::bytea, pg_temp.id(2000000 + d), 119990, pg_temp.blob(20000, d),
       sha256(convert_to('a' || d, 'UTF8')), 120000, pg_temp.blob(20000, d + 1),
       sha256(convert_to('s' || d, 'UTF8'))
FROM generate_series(1, :devices) d;

INSERT INTO device_posture (org, device_id, report, collected_at, received_at, class)
SELECT :'org'::bytea, pg_temp.id(2000000 + d), pg_temp.blob(200, d), 1766000000, 1766000000, 'disk_encrypted firewall'
FROM generate_series(1, :devices) d;

-- 100 000 revisions of change log, three changes each.
INSERT INTO directory_changes (org, revision, kind, id)
SELECT :'org'::bytea, r, (ARRAY['device', 'user', 'group', 'blocklist'])[1 + (r + k) % 4],
       pg_temp.id(2000000 + 1 + (r * 3 + k) % :devices)
FROM generate_series(20001, 120000) r, generate_series(0, 2) k;

INSERT INTO policies (org, version, source, created_at, summary, subject)
SELECT :'org'::bytea, v, repeat('permit (principal, action, resource);', 50), 1700000000 + v,
       'rule change ' || v, 'rule:' || v % 100
FROM generate_series(1, 3000) v;

INSERT INTO invites (org, id, verifier, user_id, max_uses, uses, expires_at, created_at, approval)
SELECT :'org'::bytea, pg_temp.id(4000000 + i), sha256(convert_to('inv' || i, 'UTF8')),
       pg_temp.id(1 + i % (:devices / 2)), 1, i % 2, 1766000000 + i, 1765000000 + i, 0
FROM generate_series(1, :devices / 2) i;

INSERT INTO logins (org, id, provider, nonce, verifier, device_key, redirect, app_state,
                    app_challenge, created_at, expires_at)
SELECT :'org'::bytea, sha256(convert_to('state' || l, 'UTF8')), 'google', md5('n' || l), md5('v' || l),
       sha256(convert_to('key' || l, 'UTF8')), 'http://127.0.0.1:4000/acequia/callback',
       md5('s' || l), md5('c' || l), 1766000000 + l, 1766000600 + l
FROM generate_series(1, 5000) l;

INSERT INTO replicas (org, id, address, heartbeat_at, public_address)
SELECT :'org'::bytea, pg_temp.id(5000000 + r), '10.0.0.' || r || ':7447', 1766000000, 'c' || r || '.acme.example'
FROM generate_series(1, 3) r;

INSERT INTO admin_audit (org, at, actor, action, subject)
SELECT :'org'::bytea, 1760000000 + a * 60, pg_temp.id(1 + a % 100), 'device.revoke', 'device-' || a
FROM generate_series(1, 100000) a;

INSERT INTO role_members (org, role, user_id, since)
SELECT :'org'::bytea, (ARRAY['owner', 'network_admin', 'people_admin', 'auditor'])[1 + u % 4], pg_temp.id(u), 1700000000
FROM generate_series(1, 20) u;

INSERT INTO api_tokens (org, id, name, role, scopes, ip_allow, lifetime_days, created_by, created_at,
                        claim_deadline, verifier, claimed_at, expires_at)
SELECT :'org'::bytea, pg_temp.id(6000000 + t), 'token-' || t, 'people_admin', 'invites:write', '', 90,
       pg_temp.id(1), 1765000000, 1765086400, sha256(convert_to('tok' || t, 'UTF8')), 1765000100, 1772776100
FROM generate_series(1, 50) t;

-- 90 days of API calls from 50 tokens (about 3 000 a day).
INSERT INTO api_token_activity (org, token, at, method, route, status, client, request_id)
SELECT :'org'::bytea, pg_temp.id(6000000 + 1 + a % 50), 1758000000 + a * 30, 'POST', '/api/v1/invites', 201,
       '203.0.113.7', md5('r' || a)
FROM generate_series(1, 270000) a;

INSERT INTO api_idempotency (org, token, key, route, body, status, object, created_at)
SELECT :'org'::bytea, pg_temp.id(6000000 + 1 + i % 50), sha256(convert_to('idem' || i, 'UTF8')),
       '/api/v1/invites', sha256(convert_to('b' || i, 'UTF8')), 201, 'inv', 1765900000 + i
FROM generate_series(1, 20000) i;

INSERT INTO webhooks (org, id, name, url, events, content, secret, secret_created_at, created_by, created_at)
SELECT :'org'::bytea, pg_temp.id(7000000 + w), 'hook-' || w, 'https://hooks.example/' || w, '*', 'identifiers',
       pg_temp.blob(60, w), 1760000000, pg_temp.id(1), 1760000000
FROM generate_series(1, 10) w;

-- 30 days of events, each delivered to four webhooks; the last 400 are
-- still queued.
INSERT INTO webhook_events (org, id, type, seq, occurred_at, revision, data)
SELECT :'org'::bytea, 'evt_' || e, 'device.approved', e, 1763400000 + e * 26, 100000 + e,
       '{"device":"' || md5(e::text) || '"}'
FROM generate_series(1, 100000) e;

INSERT INTO webhook_deliveries (org, id, webhook, event, seq, attempt, state, next_attempt_at,
                                status, duration_ms, created_at, updated_at)
SELECT :'org'::bytea, 'msg_' || e || '_' || w, pg_temp.id(7000000 + 1 + (e + w) % 10), 'evt_' || e, e,
       CASE WHEN e > 99600 THEN 0 ELSE 1 END,
       CASE WHEN e > 99600 THEN 'pending' ELSE 'succeeded' END,
       CASE WHEN e > 99600 THEN 1766000000 ELSE NULL END,
       CASE WHEN e > 99600 THEN NULL ELSE 200 END, 40, 1763400000 + e * 26, 1763400000 + e * 26
FROM generate_series(1, 100000) e, generate_series(0, 3) w;

INSERT INTO webhook_runtime (org, subject, type, at)
SELECT :'org'::bytea, 'device-' || r, 'exit.down', 1763400000 + r * 300
FROM generate_series(1, 5000) r;

ANALYZE;
