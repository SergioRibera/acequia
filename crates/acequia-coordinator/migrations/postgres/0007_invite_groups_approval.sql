-- Invitations name groups and may require approval of the devices they
-- register.
--
-- approval: 0 none, 1 an admin approves each device, 2 an admin other
-- than the invitation's author approves it (the author's role needs a
-- second person for membership changes).
ALTER TABLE invites ADD COLUMN approval BIGINT NOT NULL DEFAULT 0 CHECK (approval IN (0, 1, 2));

-- Groups the owner of each registered device joins once the device is
-- admitted. A deleted group leaves the list.
CREATE TABLE invite_groups (
    org       BYTEA NOT NULL,
    invite_id BYTEA NOT NULL,
    group_id  BYTEA NOT NULL,
    PRIMARY KEY (org, invite_id, group_id),
    FOREIGN KEY (org, invite_id) REFERENCES invites (org, id) ON DELETE CASCADE,
    FOREIGN KEY (org, group_id) REFERENCES groups (org, id) ON DELETE CASCADE
);

-- A pending device registered with an invitation requiring approval and
-- is outside every netmap until approved; a rejected one is revoked and
-- stays pending. invite: the invitation it registered with, if any.
ALTER TABLE devices ADD COLUMN pending BIGINT NOT NULL DEFAULT 0 CHECK (pending IN (0, 1));
ALTER TABLE devices ADD COLUMN invite BYTEA;
CREATE INDEX devices_pending ON devices (org, created_at) WHERE pending = 1 AND revoked_at IS NULL;
