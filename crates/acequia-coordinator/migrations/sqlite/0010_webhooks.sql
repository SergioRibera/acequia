-- Webhooks: signed deliveries of the organization's events to systems
-- outside it.

-- Secrets are sealed (ChaCha20-Poly1305) under integrations.key in the
-- state directory, never stored in clear. events is `*` for every type or
-- the space-separated dotted names. paused: NULL while delivering;
-- `manual` and `gone` queue nothing, `failing` keeps queuing.
-- claim_until: until when the author of a webhook created through an
-- approved request may see its secret once (NULL once seen or never
-- claimable).
CREATE TABLE webhooks (
    org               BLOB    NOT NULL REFERENCES orgs (id),
    id                BLOB    NOT NULL,
    name              TEXT    NOT NULL,
    url               TEXT    NOT NULL,
    events            TEXT    NOT NULL,
    content           TEXT    NOT NULL CHECK (content IN ('identifiers', 'full')),
    paused            TEXT    CHECK (paused IN ('manual', 'failing', 'gone')),
    paused_at         INTEGER,
    secret            BLOB    NOT NULL,
    secret_created_at INTEGER NOT NULL,
    previous_secret   BLOB,
    previous_until    INTEGER,
    claim_until       INTEGER,
    created_by        BLOB    NOT NULL,
    created_at        INTEGER NOT NULL,
    request           BLOB,
    approved_by       BLOB,
    last_success_at   INTEGER,
    failing_since     INTEGER,
    last_status       INTEGER,
    failing_notified  INTEGER NOT NULL DEFAULT 0 CHECK (failing_notified IN (0, 1)),
    dropped           INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (org, id),
    UNIQUE (org, name),
    UNIQUE (org, url),
    FOREIGN KEY (org, created_by) REFERENCES users (org, id) ON DELETE CASCADE
);

-- The outbox: one row per event, written in the transaction of the change
-- that caused it. seq orders an organization's events; data is the event's
-- JSON with names (webhooks asking for identifiers only get them stripped).
CREATE TABLE webhook_events (
    org         BLOB    NOT NULL REFERENCES orgs (id),
    id          TEXT    NOT NULL,
    type        TEXT    NOT NULL,
    seq         INTEGER NOT NULL,
    occurred_at INTEGER NOT NULL,
    revision    INTEGER,
    data        TEXT    NOT NULL,
    PRIMARY KEY (org, id)
);
CREATE INDEX webhook_events_at ON webhook_events (org, occurred_at);

-- One event to one webhook, written with the event. A worker on any
-- replica claims a due delivery by setting lease_until and lease (a random
-- token) in one conditional statement; only the holder of the lease
-- records the attempt. Kept 30 days.
CREATE TABLE webhook_deliveries (
    org             BLOB    NOT NULL REFERENCES orgs (id),
    id              TEXT    NOT NULL,
    webhook         BLOB    NOT NULL,
    event           TEXT    NOT NULL,
    seq             INTEGER NOT NULL,
    attempt         INTEGER NOT NULL DEFAULT 0,
    state           TEXT    NOT NULL
        CHECK (state IN ('pending', 'retrying', 'succeeded', 'failed', 'dropped')),
    next_attempt_at INTEGER,
    lease_until     INTEGER,
    lease           BLOB,
    status          INTEGER,
    duration_ms     INTEGER,
    error           TEXT,
    excerpt         TEXT    NOT NULL DEFAULT '',
    created_at      INTEGER NOT NULL,
    updated_at      INTEGER,
    PRIMARY KEY (org, id),
    FOREIGN KEY (org, webhook) REFERENCES webhooks (org, id) ON DELETE CASCADE
);
CREATE INDEX webhook_deliveries_due ON webhook_deliveries (state, next_attempt_at);
CREATE INDEX webhook_deliveries_webhook ON webhook_deliveries (org, webhook, created_at);

-- Runtime events (exit nodes, posture) the replica that notices them
-- emits, deduplicated per subject and type within 5 minutes.
CREATE TABLE webhook_runtime (
    org     BLOB    NOT NULL REFERENCES orgs (id),
    subject TEXT    NOT NULL,
    type    TEXT    NOT NULL,
    at      INTEGER NOT NULL,
    PRIMARY KEY (org, subject, type)
);

-- The organization's event counter, and a check value of integrations.key
-- so every replica proves it holds the same key.
ALTER TABLE orgs ADD COLUMN event_seq INTEGER NOT NULL DEFAULT 0;
ALTER TABLE orgs ADD COLUMN integrations_key_check BLOB;

-- Whether `token.expiring` went out for a token.
ALTER TABLE api_tokens ADD COLUMN expiring_notified INTEGER NOT NULL DEFAULT 0
    CHECK (expiring_notified IN (0, 1));
