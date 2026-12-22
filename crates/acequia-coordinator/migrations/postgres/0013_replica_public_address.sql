-- Each replica's public control endpoint (`host[:port]`, from
-- `serve.advertise_public`), listed to nodes so they reconnect to another
-- replica when theirs goes away. NULL for a replica that advertises none,
-- or one of a release before this column.

ALTER TABLE replicas ADD COLUMN public_address TEXT;
