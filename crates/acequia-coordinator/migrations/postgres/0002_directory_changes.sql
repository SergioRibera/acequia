-- What each revision changed, so replicas apply the changes since the
-- revision they cached instead of reloading the directory. Written in the
-- transaction that bumps orgs.revision; rows up to orgs.changes_from are
-- pruned.

CREATE TABLE directory_changes (
    org      BYTEA   NOT NULL REFERENCES orgs (id),
    revision BIGINT  NOT NULL,
    kind     TEXT    NOT NULL
             CHECK (kind IN ('device', 'user', 'group', 'blocklist', 'policy')),
    -- Local id of the device, user or group ('blocklist': the group whose
    -- assignments changed); empty for 'policy'.
    id       BYTEA   NOT NULL,
    PRIMARY KEY (org, revision, kind, id)
);

-- Every change after this revision is in directory_changes. Existing
-- databases start with an empty log at their current revision.
ALTER TABLE orgs ADD COLUMN changes_from BIGINT NOT NULL DEFAULT 0;
UPDATE orgs SET changes_from = revision;
