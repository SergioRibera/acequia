-- Directory, invites, policy and netmap state of one organization.
-- Ids are (org, local id) blobs; timestamps are Unix seconds. Overlay
-- addresses and underlay endpoints are never stored.

CREATE TABLE orgs (
    id         BYTEA   NOT NULL PRIMARY KEY,
    domain     TEXT    NOT NULL UNIQUE,
    public_key BYTEA   NOT NULL,
    -- Bumped by every change that can alter a netmap; netmap versions.
    revision   BIGINT NOT NULL DEFAULT 0,
    created_at BIGINT NOT NULL
);

CREATE TABLE users (
    org         BYTEA   NOT NULL REFERENCES orgs (id),
    id          BYTEA   NOT NULL,
    name        TEXT    NOT NULL,
    placeholder BIGINT NOT NULL CHECK (placeholder IN (0, 1)),
    admin       BIGINT NOT NULL DEFAULT 0 CHECK (admin IN (0, 1)),
    provider    TEXT,
    subject     TEXT,
    created_at  BIGINT NOT NULL,
    PRIMARY KEY (org, id),
    UNIQUE (org, name),
    UNIQUE (org, provider, subject),
    CHECK ((provider IS NULL) = (subject IS NULL)),
    CHECK (placeholder = 0 OR provider IS NULL)
);

CREATE TABLE groups (
    org        BYTEA   NOT NULL REFERENCES orgs (id),
    id         BYTEA   NOT NULL,
    name       TEXT    NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (org, id),
    UNIQUE (org, name)
);

CREATE TABLE group_parents (
    org    BYTEA NOT NULL,
    child  BYTEA NOT NULL,
    parent BYTEA NOT NULL,
    PRIMARY KEY (org, child, parent),
    FOREIGN KEY (org, child) REFERENCES groups (org, id) ON DELETE CASCADE,
    FOREIGN KEY (org, parent) REFERENCES groups (org, id) ON DELETE CASCADE,
    CHECK (child <> parent)
);

CREATE TABLE user_groups (
    org      BYTEA NOT NULL,
    user_id  BYTEA NOT NULL,
    group_id BYTEA NOT NULL,
    PRIMARY KEY (org, user_id, group_id),
    FOREIGN KEY (org, user_id) REFERENCES users (org, id) ON DELETE CASCADE,
    FOREIGN KEY (org, group_id) REFERENCES groups (org, id) ON DELETE CASCADE
);

CREATE TABLE devices (
    org        BYTEA   NOT NULL,
    id         BYTEA   NOT NULL,
    name       TEXT    NOT NULL,
    public_key BYTEA   NOT NULL,
    owner      BYTEA   NOT NULL,
    created_at BIGINT NOT NULL,
    revoked_at BIGINT,
    PRIMARY KEY (org, id),
    FOREIGN KEY (org, owner) REFERENCES users (org, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX devices_live_name ON devices (org, name) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX devices_live_key ON devices (org, public_key) WHERE revoked_at IS NULL;
CREATE INDEX devices_owner ON devices (org, owner);

CREATE TABLE device_groups (
    org       BYTEA NOT NULL,
    device_id BYTEA NOT NULL,
    group_id  BYTEA NOT NULL,
    PRIMARY KEY (org, device_id, group_id),
    FOREIGN KEY (org, device_id) REFERENCES devices (org, id) ON DELETE CASCADE,
    FOREIGN KEY (org, group_id) REFERENCES groups (org, id) ON DELETE CASCADE
);

CREATE TABLE invites (
    org        BYTEA   NOT NULL REFERENCES orgs (id),
    id         BYTEA   NOT NULL,
    -- Hash of the code's secret; the secret itself is never stored.
    verifier   BYTEA   NOT NULL,
    -- Owner of redeemed devices; NULL: a new random placeholder per use.
    user_id    BYTEA,
    -- NULL: unlimited.
    max_uses   BIGINT CHECK (max_uses IS NULL OR max_uses > 0),
    uses       BIGINT NOT NULL DEFAULT 0,
    expires_at BIGINT NOT NULL,
    revoked_at BIGINT,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (org, id),
    FOREIGN KEY (org, user_id) REFERENCES users (org, id) ON DELETE CASCADE
);

CREATE TABLE policies (
    org        BYTEA   NOT NULL REFERENCES orgs (id),
    version    BIGINT NOT NULL,
    source     TEXT    NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (org, version)
);

-- Blocklist sources assigned to groups. The coordinator downloads each
-- source and pins the BLAKE3 of its content; nodes apply only pinned lists.
CREATE TABLE group_blocklists (
    org        BYTEA NOT NULL,
    group_id   BYTEA NOT NULL,
    url        TEXT NOT NULL,
    format     TEXT NOT NULL CHECK (format IN ('hosts', 'domains', 'adblock')),
    -- NULL until the source was first fetched (or pinned by hand).
    blake3     BYTEA,
    pinned_at  BIGINT,
    checked_at BIGINT,
    PRIMARY KEY (org, group_id, url),
    FOREIGN KEY (org, group_id) REFERENCES groups (org, id) ON DELETE CASCADE,
    CHECK ((blake3 IS NULL) = (pinned_at IS NULL))
);

-- Last netmap sent to and acknowledged by each device, so any replica can
-- answer with a delta.
CREATE TABLE netmap_state (
    org           BYTEA NOT NULL,
    device_id     BYTEA NOT NULL,
    acked_version BIGINT,
    acked         BYTEA,
    sent_version  BIGINT,
    sent          BYTEA,
    PRIMARY KEY (org, device_id),
    FOREIGN KEY (org, device_id) REFERENCES devices (org, id) ON DELETE CASCADE
);
