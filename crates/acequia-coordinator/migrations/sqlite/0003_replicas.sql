-- Running coordinator replicas and the control address each listens on,
-- so they find and link to each other. Holds no device data: which replica
-- holds which device's session travels over the links, in memory. A row
-- whose heartbeat is older than the expiry belongs to a replica that is
-- gone and is deleted by the next heartbeat of another.

CREATE TABLE replicas (
    org          BLOB    NOT NULL REFERENCES orgs (id),
    id           BLOB    NOT NULL,
    address      TEXT    NOT NULL,
    heartbeat_at INTEGER NOT NULL,
    PRIMARY KEY (org, id)
);
