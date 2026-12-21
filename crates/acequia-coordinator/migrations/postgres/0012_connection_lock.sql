-- "Conexión bloqueada": the organization keeps its members' connection
-- on. lock_exempt_roles: space-separated role names whose holders are
-- exempt; lock_exempt_users: people exempt by name (a deleted user leaves
-- the list). Netmaps carry whether each node is locked, so stored netmaps
-- of the previous layout are dropped: nodes get a snapshot on their next
-- sync.

ALTER TABLE orgs ADD COLUMN lock_connection BIGINT NOT NULL DEFAULT 0
    CHECK (lock_connection IN (0, 1));
ALTER TABLE orgs ADD COLUMN lock_exempt_roles TEXT NOT NULL DEFAULT '';

CREATE TABLE lock_exempt_users (
    org     BYTEA NOT NULL REFERENCES orgs (id),
    user_id BYTEA NOT NULL,
    PRIMARY KEY (org, user_id),
    FOREIGN KEY (org, user_id) REFERENCES users (org, id) ON DELETE CASCADE
);

DELETE FROM netmap_state;
