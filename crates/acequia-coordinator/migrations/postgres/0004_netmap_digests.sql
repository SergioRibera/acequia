-- Content digests of the stored netmaps (BLAKE3 of everything but the
-- version), so a sync whose netmap did not change answers without decoding
-- the stored one. Stored netmaps of the previous encoding (ids with their
-- full organization) are dropped: nodes get a snapshot on their next sync.

DELETE FROM netmap_state;
ALTER TABLE netmap_state ADD COLUMN acked_digest BYTEA;
ALTER TABLE netmap_state ADD COLUMN sent_digest BYTEA;
