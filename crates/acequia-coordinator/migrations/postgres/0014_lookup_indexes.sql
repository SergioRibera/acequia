-- Indexes for lookups that scanned whole tables: a group's direct members
-- (reach checks, and the cascade when a group is deleted), the invites of
-- a placeholder that is claimed or deleted, and the deliveries a webhook
-- has leased (asked on every delivery round; finished deliveries clear
-- their lease, so the partial index holds only what is in flight).

CREATE INDEX user_groups_group ON user_groups (org, group_id);
CREATE INDEX device_groups_group ON device_groups (org, group_id);
CREATE INDEX invites_user ON invites (org, user_id) WHERE user_id IS NOT NULL;
CREATE INDEX webhook_deliveries_leased ON webhook_deliveries (org, webhook, lease_until)
    WHERE lease_until IS NOT NULL;
