-- Administration: roles, change requests, policy version metadata,
-- schedules, device posture, exit nodes, DNS profiles and shares.

-- Instant schedules are evaluated at; part of the netmap revision. Moved
-- by exactly one replica at each schedule boundary (conditional update).
ALTER TABLE orgs ADD COLUMN schedule_epoch INTEGER NOT NULL DEFAULT 0;
-- Posture reports older than this count as failing every check.
ALTER TABLE orgs ADD COLUMN posture_stale_secs INTEGER NOT NULL DEFAULT 86400;
-- Change requests expire after this long.
ALTER TABLE orgs ADD COLUMN request_expiry_secs INTEGER NOT NULL DEFAULT 604800;

-- Each version is exactly one applied change: who made and approved it,
-- the request it came from, what it changed (`subject`, for stale
-- requests), the change and its inverse (undo) and what it did.
ALTER TABLE policies ADD COLUMN author BLOB;
ALTER TABLE policies ADD COLUMN approver BLOB;
ALTER TABLE policies ADD COLUMN request BLOB;
ALTER TABLE policies ADD COLUMN note TEXT NOT NULL DEFAULT '';
ALTER TABLE policies ADD COLUMN summary TEXT NOT NULL DEFAULT '';
ALTER TABLE policies ADD COLUMN subject TEXT;
ALTER TABLE policies ADD COLUMN rule BLOB;
ALTER TABLE policies ADD COLUMN change BLOB;
ALTER TABLE policies ADD COLUMN inverse BLOB;
ALTER TABLE policies ADD COLUMN impact BLOB;
CREATE INDEX policies_rule ON policies (org, rule, version);

CREATE TABLE role_members (
    org     BLOB    NOT NULL REFERENCES orgs (id),
    role    TEXT    NOT NULL
            CHECK (role IN ('owner', 'network_admin', 'people_admin', 'auditor')),
    user_id BLOB    NOT NULL,
    since   INTEGER NOT NULL,
    PRIMARY KEY (org, role, user_id),
    FOREIGN KEY (org, user_id) REFERENCES users (org, id) ON DELETE CASCADE
);
-- Existing administrators become owners: the first owner of an upgraded
-- organization.
INSERT INTO role_members (org, role, user_id, since)
    SELECT org, 'owner', id, created_at FROM users WHERE admin = 1;

CREATE TABLE change_requests (
    org             BLOB    NOT NULL REFERENCES orgs (id),
    id              BLOB    NOT NULL,
    author          BLOB    NOT NULL,
    role            TEXT    NOT NULL,
    base_version    INTEGER NOT NULL,
    subject         TEXT    NOT NULL,
    change          BLOB    NOT NULL,
    summary         TEXT    NOT NULL,
    note            TEXT    NOT NULL,
    status          TEXT    NOT NULL
                    CHECK (status IN ('pending', 'approved', 'rejected', 'withdrawn', 'expired')),
    impact          BLOB    NOT NULL,
    created_at      INTEGER NOT NULL,
    expires_at      INTEGER NOT NULL,
    decided_by      BLOB,
    decided_at      INTEGER,
    reason          TEXT    NOT NULL DEFAULT '',
    applied_version INTEGER,
    PRIMARY KEY (org, id),
    FOREIGN KEY (org, author) REFERENCES users (org, id) ON DELETE CASCADE
);
CREATE INDEX change_requests_status ON change_requests (org, status, created_at);

-- Last posture report per device and the compliance class netmaps use
-- (moved only by a revision bump, so every replica computes the same
-- netmap for a revision).
CREATE TABLE device_posture (
    org          BLOB    NOT NULL,
    device_id    BLOB    NOT NULL,
    report       BLOB    NOT NULL,
    collected_at INTEGER NOT NULL,
    received_at  INTEGER NOT NULL,
    class        TEXT    NOT NULL DEFAULT '',
    PRIMARY KEY (org, device_id),
    FOREIGN KEY (org, device_id) REFERENCES devices (org, id) ON DELETE CASCADE
);

CREATE TABLE exit_nodes (
    org           BLOB    NOT NULL,
    device_id     BLOB    NOT NULL,
    region        TEXT    NOT NULL,
    state         TEXT    NOT NULL CHECK (state IN ('pending', 'approved', 'rejected')),
    advertised_at INTEGER NOT NULL,
    approved_by   BLOB,
    approved_at   INTEGER,
    PRIMARY KEY (org, device_id),
    FOREIGN KEY (org, device_id) REFERENCES devices (org, id) ON DELETE CASCADE
);

CREATE TABLE dns_profiles (
    org        BLOB    NOT NULL REFERENCES orgs (id),
    id         BLOB    NOT NULL,
    name       TEXT    NOT NULL,
    block_doh  INTEGER NOT NULL CHECK (block_doh IN (0, 1)),
    builtin    INTEGER NOT NULL CHECK (builtin IN (0, 1)),
    created_at INTEGER NOT NULL,
    PRIMARY KEY (org, id),
    UNIQUE (org, name)
);

CREATE TABLE dns_profile_lists (
    org     BLOB NOT NULL,
    profile BLOB NOT NULL,
    url     TEXT NOT NULL,
    format  TEXT NOT NULL CHECK (format IN ('hosts', 'domains', 'adblock')),
    PRIMARY KEY (org, profile, url),
    FOREIGN KEY (org, profile) REFERENCES dns_profiles (org, id) ON DELETE CASCADE
);

CREATE TABLE group_dns_profile (
    org      BLOB NOT NULL,
    group_id BLOB NOT NULL,
    profile  BLOB NOT NULL,
    PRIMARY KEY (org, group_id),
    FOREIGN KEY (org, group_id) REFERENCES groups (org, id) ON DELETE CASCADE,
    FOREIGN KEY (org, profile) REFERENCES dns_profiles (org, id) ON DELETE CASCADE
);

CREATE TABLE group_allowed_domains (
    org      BLOB NOT NULL,
    group_id BLOB NOT NULL,
    domain   TEXT NOT NULL,
    PRIMARY KEY (org, group_id, domain),
    FOREIGN KEY (org, group_id) REFERENCES groups (org, id) ON DELETE CASCADE
);

-- Shares with partner organizations. Federation is not built: rows are
-- stored and listed only.
CREATE TABLE shares (
    org            BLOB    NOT NULL REFERENCES orgs (id),
    id             BLOB    NOT NULL,
    direction      TEXT    NOT NULL CHECK (direction IN ('offered', 'received')),
    group_org      BLOB    NOT NULL,
    group_id       BLOB    NOT NULL,
    partner        BLOB    NOT NULL,
    partner_domain TEXT    NOT NULL,
    ports          BLOB    NOT NULL,
    enabled        INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    created_at     INTEGER NOT NULL,
    PRIMARY KEY (org, id)
);

-- Admin actions that are not policy versions (people, groups, devices,
-- invitations, profiles, settings, exit-node advertisements, request
-- decisions), with who made them. Policy versions carry their own author.
CREATE TABLE admin_audit (
    org     BLOB    NOT NULL REFERENCES orgs (id),
    at      INTEGER NOT NULL,
    actor   BLOB    NOT NULL,
    action  TEXT    NOT NULL,
    subject TEXT    NOT NULL
);
CREATE INDEX admin_audit_at ON admin_audit (org, at);

-- Netmaps gained exit nodes, forwarding, own posture and allowed domains:
-- stored ones of the previous layout are dropped (snapshots follow).
DELETE FROM netmap_state;
