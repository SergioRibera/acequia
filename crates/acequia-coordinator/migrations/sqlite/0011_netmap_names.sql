-- Netmaps carry the names of their peers' owners and groups. Stored
-- netmaps of the previous layout are dropped: nodes get a snapshot on
-- their next sync.

DELETE FROM netmap_state;
