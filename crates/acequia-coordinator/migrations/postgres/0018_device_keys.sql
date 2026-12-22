-- Device keys are replaced, and people prove their devices again.
--
-- key_since: when the registered key was registered, Unix seconds (null:
-- at registration). next_key: the key the device announced it moves to,
-- until it authenticates with it. rotate_key: 1 when the operator asked
-- for a rotation now. proven_at: when the device's person last proved it
-- is theirs (null: at registration). warned_at: when it was first found
-- close to expiring since then; it never expires without having been
-- warned for the whole warning period. expired: 1 when its time passed;
-- the device keeps its registration but is outside every netmap.
ALTER TABLE devices ADD COLUMN key_since BIGINT;
ALTER TABLE devices ADD COLUMN next_key BYTEA;
ALTER TABLE devices ADD COLUMN rotate_key BIGINT NOT NULL DEFAULT 0 CHECK (rotate_key IN (0, 1));
ALTER TABLE devices ADD COLUMN proven_at BIGINT;
ALTER TABLE devices ADD COLUMN warned_at BIGINT;
ALTER TABLE devices ADD COLUMN expired BIGINT NOT NULL DEFAULT 0 CHECK (expired IN (0, 1));
CREATE UNIQUE INDEX devices_next_key ON devices (org, next_key)
    WHERE next_key IS NOT NULL AND revoked_at IS NULL;
CREATE INDEX devices_proof ON devices (org, (COALESCE(proven_at, created_at)))
    WHERE revoked_at IS NULL AND expired = 0;
CREATE INDEX devices_warned ON devices (org)
    WHERE revoked_at IS NULL AND (expired = 1 OR warned_at IS NOT NULL);

-- The re-authentication setting in force; no row: off.
-- without_provider: 0 devices of people without a sign-in provider are
-- exempt, 1 an admin renews them.
CREATE TABLE reauthentication (
    org              BYTEA PRIMARY KEY REFERENCES orgs (id),
    period_days      BIGINT NOT NULL CHECK (period_days >= 0),
    warning_days     BIGINT NOT NULL CHECK (warning_days >= 0),
    without_provider BIGINT NOT NULL CHECK (without_provider IN (0, 1))
);
CREATE TABLE reauth_exempt_groups (
    org      BYTEA NOT NULL,
    group_id BYTEA NOT NULL,
    PRIMARY KEY (org, group_id),
    FOREIGN KEY (org, group_id) REFERENCES groups (org, id) ON DELETE CASCADE
);
CREATE TABLE reauth_exempt_devices (
    org       BYTEA NOT NULL,
    device_id BYTEA NOT NULL,
    PRIMARY KEY (org, device_id),
    FOREIGN KEY (org, device_id) REFERENCES devices (org, id) ON DELETE CASCADE
);
