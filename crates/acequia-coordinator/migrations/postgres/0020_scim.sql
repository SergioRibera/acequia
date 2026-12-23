-- The organization's directory (SCIM 2.0): the identity provider's
-- connection, the people and groups it told about, and what happened.
--
-- scim_connections: one per organization. verifier: hash of the token's
-- secret; the previous one works until previous_until. on_deactivate:
-- 'suspend' or 'revoke' (devices and invites too). failures counts refused
-- tokens since the last good call, the first at failing_since;
-- failing_told: 1 once `scim.failing` went out. disconnected_at: the
-- records stay, and nothing here manages anyone.
CREATE TABLE scim_connections (
    org              BYTEA    NOT NULL PRIMARY KEY REFERENCES orgs (id),
    id               BYTEA    NOT NULL,
    provider         TEXT    NOT NULL,
    verifier         BYTEA    NOT NULL,
    previous_verifier BYTEA,
    previous_until   BIGINT,
    on_deactivate    TEXT    NOT NULL CHECK (on_deactivate IN ('suspend', 'revoke')),
    created_at       BIGINT NOT NULL,
    last_success_at  BIGINT,
    failures         BIGINT NOT NULL DEFAULT 0,
    failing_since    BIGINT,
    failing_told     BIGINT NOT NULL DEFAULT 0 CHECK (failing_told IN (0, 1)),
    disconnected_at  BIGINT
);

-- user_id: the account it is; null while an administrator has to confirm
-- that it is `candidate`, an account that only shares its address or name.
-- user_name_key: user_name in lower case. deleted_at: the directory deleted
-- it; the account stays, and the same external_id brings it back.
CREATE TABLE scim_users (
    org           BYTEA    NOT NULL REFERENCES orgs (id),
    id            BYTEA    NOT NULL,
    user_id       BYTEA,
    candidate     BYTEA,
    external_id   TEXT,
    user_name     TEXT    NOT NULL,
    user_name_key TEXT    NOT NULL,
    display_name  TEXT,
    given_name    TEXT,
    family_name   TEXT,
    email         TEXT,
    active        BIGINT NOT NULL CHECK (active IN (0, 1)),
    created_at    BIGINT NOT NULL,
    updated_at    BIGINT NOT NULL,
    deleted_at    BIGINT,
    PRIMARY KEY (org, id),
    FOREIGN KEY (org, user_id) REFERENCES users (org, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX scim_users_user ON scim_users (org, user_id) WHERE user_id IS NOT NULL;
CREATE UNIQUE INDEX scim_users_name ON scim_users (org, user_name_key) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX scim_users_external ON scim_users (org, external_id)
    WHERE external_id IS NOT NULL;

-- target: the group whose people are this one's; null: none yet, or
-- ignored: 1 when the administrator wants none.
CREATE TABLE scim_groups (
    org          BYTEA    NOT NULL REFERENCES orgs (id),
    id           BYTEA    NOT NULL,
    external_id  TEXT,
    display_name TEXT    NOT NULL,
    target       BYTEA,
    ignored      BIGINT NOT NULL DEFAULT 0 CHECK (ignored IN (0, 1)),
    created_at   BIGINT NOT NULL,
    updated_at   BIGINT NOT NULL,
    PRIMARY KEY (org, id),
    CHECK (target IS NULL OR ignored = 0)
);
CREATE UNIQUE INDEX scim_groups_target ON scim_groups (org, target) WHERE target IS NOT NULL;
CREATE UNIQUE INDEX scim_groups_external ON scim_groups (org, external_id)
    WHERE external_id IS NOT NULL;

CREATE TABLE scim_group_members (
    org      BYTEA NOT NULL,
    group_id BYTEA NOT NULL,
    member   BYTEA NOT NULL,
    PRIMARY KEY (org, group_id, member),
    FOREIGN KEY (org, group_id) REFERENCES scim_groups (org, id) ON DELETE CASCADE,
    FOREIGN KEY (org, member) REFERENCES scim_users (org, id) ON DELETE CASCADE
);
CREATE INDEX scim_group_members_member ON scim_group_members (org, member);

-- What the directory did, for 90 days. subject: the person's user name or
-- the group's name.
CREATE TABLE scim_events (
    org     BYTEA    NOT NULL REFERENCES orgs (id),
    id      BYTEA    NOT NULL,
    at      BIGINT NOT NULL,
    kind    TEXT    NOT NULL,
    subject TEXT    NOT NULL,
    detail  TEXT    NOT NULL,
    devices BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (org, id)
);
CREATE INDEX scim_events_at ON scim_events (org, at);
