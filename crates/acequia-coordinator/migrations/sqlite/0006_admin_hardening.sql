-- Who created an invite; NULL for the server operator (CLI). A device for
-- a person holding roles is registered only with an invite from an owner
-- or the operator.
ALTER TABLE invites ADD COLUMN created_by BLOB;
-- Moves with every update of a request's change by its author; approvals
-- and rejections name the revision they saw.
ALTER TABLE change_requests ADD COLUMN revision INTEGER NOT NULL DEFAULT 0;
