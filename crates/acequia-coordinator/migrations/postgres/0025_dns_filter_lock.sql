-- Who may not turn the DNS filter of their devices off. everyone: the lock
-- is for the whole organization. No row: never set, which is off.
CREATE TABLE dns_filter_lock (
    org      BYTEA NOT NULL PRIMARY KEY REFERENCES orgs (id),
    enabled  BIGINT NOT NULL CHECK (enabled IN (0, 1)),
    everyone BIGINT NOT NULL CHECK (everyone IN (0, 1))
);

-- The groups, people and devices it is for, and the excepted ones: one per
-- row. Deleting one takes it out of the lock.
CREATE TABLE dns_filter_lock_who (
    org       BYTEA NOT NULL REFERENCES dns_filter_lock (org) ON DELETE CASCADE,
    excepted  BIGINT NOT NULL CHECK (excepted IN (0, 1)),
    group_id  BYTEA,
    user_id   BYTEA,
    device_id BYTEA,
    FOREIGN KEY (org, group_id) REFERENCES groups (org, id) ON DELETE CASCADE,
    FOREIGN KEY (org, user_id) REFERENCES users (org, id) ON DELETE CASCADE,
    FOREIGN KEY (org, device_id) REFERENCES devices (org, id) ON DELETE CASCADE,
    CHECK (num_nonnulls(group_id, user_id, device_id) = 1)
);
