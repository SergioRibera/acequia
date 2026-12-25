-- Who may not turn the DNS filter of their devices off. everyone: the lock
-- is for the whole organization. No row: never set, which is off.
CREATE TABLE dns_filter_lock (
    org      BLOB NOT NULL PRIMARY KEY REFERENCES orgs (id),
    enabled  INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    everyone INTEGER NOT NULL CHECK (everyone IN (0, 1))
);

-- The groups, people and devices it is for, and the excepted ones: one per
-- row. Deleting one takes it out of the lock.
CREATE TABLE dns_filter_lock_who (
    org       BLOB NOT NULL REFERENCES dns_filter_lock (org) ON DELETE CASCADE,
    excepted  INTEGER NOT NULL CHECK (excepted IN (0, 1)),
    group_id  BLOB,
    user_id   BLOB,
    device_id BLOB,
    FOREIGN KEY (org, group_id) REFERENCES groups (org, id) ON DELETE CASCADE,
    FOREIGN KEY (org, user_id) REFERENCES users (org, id) ON DELETE CASCADE,
    FOREIGN KEY (org, device_id) REFERENCES devices (org, id) ON DELETE CASCADE,
    CHECK ((group_id IS NOT NULL) + (user_id IS NOT NULL) + (device_id IS NOT NULL) = 1)
);
