-- Administration: roles, change requests, policy version metadata,
-- schedules, device posture, exit nodes, DNS profiles and shares.

-- Instant schedules are evaluated at; part of the netmap revision. Moved
-- by exactly one replica at each schedule boundary (conditional update).
ALTER TABLE orgs ADD COLUMN schedule_epoch BIGINT NOT NULL DEFAULT 0;
-- Posture reports older than this count as failing every check.
ALTER TABLE orgs ADD COLUMN posture_stale_secs BIGINT NOT NULL DEFAULT 86400;
-- Change requests expire after this long.
ALTER TABLE orgs ADD COLUMN request_expiry_secs BIGINT NOT NULL DEFAULT 604800;

-- Each version is exactly one applied change: who made and approved it,
-- the request it came from, what it changed (`subject`, for stale
-- requests), the change and its inverse (undo) and what it did.
ALTER TABLE policies ADD COLUMN author BYTEA;
ALTER TABLE policies ADD COLUMN approver BYTEA;
ALTER TABLE policies ADD COLUMN request BYTEA;
ALTER TABLE policies ADD COLUMN note TEXT NOT NULL DEFAULT '';
ALTER TABLE policies ADD COLUMN summary TEXT NOT NULL DEFAULT '';
ALTER TABLE policies ADD COLUMN subject TEXT;
ALTER TABLE policies ADD COLUMN rule BYTEA;
ALTER TABLE policies ADD COLUMN change BYTEA;
ALTER TABLE policies ADD COLUMN inverse BYTEA;
ALTER TABLE policies ADD COLUMN impact BYTEA;
CREATE INDEX policies_rule ON policies (org, rule, version);

CREATE TABLE role_members (
    org     BYTEA    NOT NULL REFERENCES orgs (id),
    role    TEXT    NOT NULL
            CHECK (role IN ('owner', 'network_admin', 'people_admin', 'auditor')),
    user_id BYTEA    NOT NULL,
    since   BIGINT NOT NULL,
    PRIMARY KEY (org, role, user_id),
    FOREIGN KEY (org, user_id) REFERENCES users (org, id) ON DELETE CASCADE
);
-- Existing administrators become owners: the first owner of an upgraded
-- organization.
INSERT INTO role_members (org, role, user_id, since)
    SELECT org, 'owner', id, created_at FROM users WHERE admin = 1;

CREATE TABLE change_requests (
    org             BYTEA    NOT NULL REFERENCES orgs (id),
    id              BYTEA    NOT NULL,
    author          BYTEA    NOT NULL,
    role            TEXT    NOT NULL,
    base_version    BIGINT NOT NULL,
    subject         TEXT    NOT NULL,
    change          BYTEA    NOT NULL,
    summary         TEXT    NOT NULL,
    note            TEXT    NOT NULL,
    status          TEXT    NOT NULL
                    CHECK (status IN ('pending', 'approved', 'rejected', 'withdrawn', 'expired')),
    impact          BYTEA    NOT NULL,
    created_at      BIGINT NOT NULL,
    expires_at      BIGINT NOT NULL,
    decided_by      BYTEA,
    decided_at      BIGINT,
    reason          TEXT    NOT NULL DEFAULT '',
    applied_version BIGINT,
    PRIMARY KEY (org, id),
    FOREIGN KEY (org, author) REFERENCES users (org, id) ON DELETE CASCADE
);
CREATE INDEX change_requests_status ON change_requests (org, status, created_at);

-- Last posture report per device and the compliance class netmaps use
-- (moved only by a revision bump, so every replica computes the same
-- netmap for a revision).
CREATE TABLE device_posture (
    org          BYTEA    NOT NULL,
    device_id    BYTEA    NOT NULL,
    report       BYTEA    NOT NULL,
    collected_at BIGINT NOT NULL,
    received_at  BIGINT NOT NULL,
    class        TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (org, device_id),
    FOREIGN KEY (org, device_id) REFERENCES devices (org, id) ON DELETE CASCADE
);

CREATE TABLE exit_nodes (
    org           BYTEA    NOT NULL,
    device_id     BYTEA    NOT NULL,
    region        TEXT    NOT NULL,
    state         TEXT    NOT NULL CHECK (state IN ('pending', 'approved', 'rejected')),
    advertised_at BIGINT NOT NULL,
    approved_by   BYTEA,
    approved_at   BIGINT,
    PRIMARY KEY (org, device_id),
    FOREIGN KEY (org, device_id) REFERENCES devices (org, id) ON DELETE CASCADE
);

CREATE TABLE dns_profiles (
    org        BYTEA    NOT NULL REFERENCES orgs (id),
    id         BYTEA    NOT NULL,
    name       TEXT    NOT NULL,
    block_doh  BIGINT NOT NULL CHECK (block_doh IN (0, 1)),
    builtin    BIGINT NOT NULL CHECK (builtin IN (0, 1)),
    created_at BIGINT NOT NULL,
    PRIMARY KEY (org, id),
    UNIQUE (org, name)
);

CREATE TABLE dns_profile_lists (
    org     BYTEA NOT NULL,
    profile BYTEA NOT NULL,
    url     TEXT NOT NULL,
    format  TEXT NOT NULL CHECK (format IN ('hosts', 'domains', 'adblock')),
    PRIMARY KEY (org, profile, url),
    FOREIGN KEY (org, profile) REFERENCES dns_profiles (org, id) ON DELETE CASCADE
);

CREATE TABLE group_dns_profile (
    org      BYTEA NOT NULL,
    group_id BYTEA NOT NULL,
    profile  BYTEA NOT NULL,
    PRIMARY KEY (org, group_id),
    FOREIGN KEY (org, group_id) REFERENCES groups (org, id) ON DELETE CASCADE,
    FOREIGN KEY (org, profile) REFERENCES dns_profiles (org, id) ON DELETE CASCADE
);

CREATE TABLE group_allowed_domains (
    org      BYTEA NOT NULL,
    group_id BYTEA NOT NULL,
    domain   TEXT NOT NULL,
    PRIMARY KEY (org, group_id, domain),
    FOREIGN KEY (org, group_id) REFERENCES groups (org, id) ON DELETE CASCADE
);

-- Shares with partner organizations. Federation is not built: rows are
-- stored and listed only.
CREATE TABLE shares (
    org            BYTEA    NOT NULL REFERENCES orgs (id),
    id             BYTEA    NOT NULL,
    direction      TEXT    NOT NULL CHECK (direction IN ('offered', 'received')),
    group_org      BYTEA    NOT NULL,
    group_id       BYTEA    NOT NULL,
    partner        BYTEA    NOT NULL,
    partner_domain TEXT    NOT NULL,
    ports          BYTEA    NOT NULL,
    enabled        BIGINT NOT NULL CHECK (enabled IN (0, 1)),
    created_at     BIGINT NOT NULL,
    PRIMARY KEY (org, id)
);

-- Admin actions that are not policy versions (people, groups, devices,
-- invitations, profiles, settings, exit-node advertisements, request
-- decisions), with who made them. Policy versions carry their own author.
CREATE TABLE admin_audit (
    org     BYTEA    NOT NULL REFERENCES orgs (id),
    at      BIGINT NOT NULL,
    actor   BYTEA    NOT NULL,
    action  TEXT    NOT NULL,
    subject TEXT    NOT NULL
);
CREATE INDEX admin_audit_at ON admin_audit (org, at);

-- Netmaps gained exit nodes, forwarding, own posture and allowed domains:
-- stored ones of the previous layout are dropped (snapshots follow).
DELETE FROM netmap_state;
