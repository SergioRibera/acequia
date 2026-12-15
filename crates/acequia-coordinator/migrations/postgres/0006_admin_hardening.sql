-- Who created an invite; NULL for the server operator (CLI). A device for
-- a person holding roles is registered only with an invite from an owner
-- or the operator.
ALTER TABLE invites ADD COLUMN created_by BYTEA;
