-- API tokens of the HTTP admin API, their activity, idempotency keys, and
-- where invitations and placeholders made through the API came from.

-- A token exists once its creation was applied (at once, or approved):
-- unclaimed until its author claims it (verifier and claimed_at set then,
-- expires_at too unless it never expires: lifetime_days 0),
-- revoked when unclaimed past claim_deadline. Only the verifier of its
-- secret is stored. Rows are deleted 90 days after expiry or revocation,
-- which frees the name.
CREATE TABLE api_tokens (
    org            BLOB    NOT NULL REFERENCES orgs (id),
    id             BLOB    NOT NULL,
    name           TEXT    NOT NULL,
    role           TEXT    NOT NULL CHECK (role IN ('network_admin', 'people_admin', 'auditor')),
    -- Space-separated `resource:action` scopes.
    scopes         TEXT    NOT NULL,
    -- Space-separated CIDR networks; empty for any client.
    ip_allow       TEXT    NOT NULL,
    lifetime_days  INTEGER NOT NULL CHECK (lifetime_days IN (0, 30, 90, 365)),
    created_by     BLOB    NOT NULL,
    created_at     INTEGER NOT NULL,
    request        BLOB,
    approved_by    BLOB,
    approved_at    INTEGER,
    claim_deadline INTEGER NOT NULL,
    verifier       BLOB,
    claimed_at     INTEGER,
    expires_at     INTEGER,
    revoked_by     BLOB,
    revoked_at     INTEGER,
    reason         TEXT    NOT NULL DEFAULT '',
    last_used_at   INTEGER,
    last_used_from TEXT,
    PRIMARY KEY (org, id),
    UNIQUE (org, name),
    FOREIGN KEY (org, created_by) REFERENCES users (org, id) ON DELETE CASCADE,
    CHECK ((verifier IS NULL) = (claimed_at IS NULL))
);

-- Every call made with a known token, reads included; never bodies,
-- headers or queries. Kept 90 days.
CREATE TABLE api_token_activity (
    org        BLOB    NOT NULL REFERENCES orgs (id),
    token      BLOB    NOT NULL,
    at         INTEGER NOT NULL,
    method     TEXT    NOT NULL,
    route      TEXT    NOT NULL,
    status     INTEGER NOT NULL,
    error_code TEXT,
    object     TEXT,
    client     TEXT    NOT NULL,
    request_id TEXT    NOT NULL
);
CREATE INDEX api_token_activity_token ON api_token_activity (org, token, at);
CREATE INDEX api_token_activity_at ON api_token_activity (org, at);

-- Idempotency keys of writes, per token, for 24 hours. key is the BLAKE3
-- of the client's key; body the BLAKE3 of the request; object what the
-- first call created (never a secret). status NULL while the first call is
-- in flight.
CREATE TABLE api_idempotency (
    org        BLOB    NOT NULL REFERENCES orgs (id),
    token      BLOB    NOT NULL,
    key        BLOB    NOT NULL,
    route      TEXT    NOT NULL,
    body       BLOB    NOT NULL,
    status     INTEGER,
    object     TEXT,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (org, token, key)
);
CREATE INDEX api_idempotency_at ON api_idempotency (org, created_at);

-- Owners may let people admins create tokens of their own role.
ALTER TABLE orgs ADD COLUMN people_admins_create_tokens INTEGER NOT NULL DEFAULT 0
    CHECK (people_admins_create_tokens IN (0, 1));

-- Invitations and placeholders an API token made, and the reference its
-- system gave them.
ALTER TABLE invites ADD COLUMN created_by_token BLOB;
ALTER TABLE invites ADD COLUMN external_ref TEXT;
ALTER TABLE users ADD COLUMN created_by_token BLOB;
-- A placeholder's contact address, set by an owner, a people admin or a
-- token; never used to send anything by the coordinator.
ALTER TABLE users ADD COLUMN contact_email TEXT;

-- The token a non-versioned admin action, a version or a request was made
-- with (the actor or author is the token's creator, on whose behalf it acts).
ALTER TABLE admin_audit ADD COLUMN token BLOB;
ALTER TABLE policies ADD COLUMN author_token BLOB;
ALTER TABLE change_requests ADD COLUMN author_token BLOB;
