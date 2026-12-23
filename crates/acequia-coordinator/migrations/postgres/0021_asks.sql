-- What members ask administrators for. kind: 'device' (reaching target, a
-- device) or 'domain' (letting domain through the DNS filter). device: the
-- one it was asked from. state: 'pending', 'granted' or 'refused'; reason
-- is what the administrator said.
CREATE TABLE asks (
    org        BYTEA   NOT NULL REFERENCES orgs (id),
    id         BYTEA   NOT NULL,
    author     BYTEA   NOT NULL,
    device     BYTEA   NOT NULL,
    kind       TEXT    NOT NULL CHECK (kind IN ('device', 'domain')),
    target     BYTEA,
    domain     TEXT,
    note       TEXT    NOT NULL,
    state      TEXT    NOT NULL CHECK (state IN ('pending', 'granted', 'refused')),
    created_at BIGINT  NOT NULL,
    decided_by BYTEA,
    decided_at BIGINT,
    reason     TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (org, id),
    FOREIGN KEY (org, author) REFERENCES users (org, id) ON DELETE CASCADE
);
CREATE INDEX asks_state ON asks (org, state, created_at);
CREATE INDEX asks_author ON asks (org, author, created_at);
CREATE UNIQUE INDEX asks_device ON asks (org, author, target)
    WHERE state = 'pending' AND kind = 'device';
CREATE UNIQUE INDEX asks_domain ON asks (org, author, domain)
    WHERE state = 'pending' AND kind = 'domain';
