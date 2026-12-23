-- People whose access is suspended.
--
-- suspended_at: since when, Unix seconds (null: not suspended). The
-- person keeps devices, groups and roles; none of their devices is in a
-- netmap meanwhile. suspended_by_directory: 1 when the organization's
-- directory (SCIM) suspended them, 0 when an administrator did; only the
-- one who did lifts it.
ALTER TABLE users ADD COLUMN suspended_at INTEGER;
ALTER TABLE users ADD COLUMN suspended_by_directory INTEGER NOT NULL DEFAULT 0
    CHECK (suspended_by_directory IN (0, 1));
CREATE INDEX users_suspended ON users (org) WHERE suspended_at IS NOT NULL;
