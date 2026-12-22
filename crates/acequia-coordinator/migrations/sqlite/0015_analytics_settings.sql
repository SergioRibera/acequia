-- Organization analytics settings, one row per applied change (its
-- history: the level in force for any past hour is the last row applied
-- before it, which is how reports for hours after a lowering are judged).
-- They live in the directory database because each change is a policy
-- version written in the same transaction; what nodes report lives in the
-- separate analytics store.
--
-- dns: 0 off, 1 counts, 2 counts and domains. dns_from: Unix seconds from
-- which the DNS level applies (a rise starts at the next full hour, or a
-- day after members were told for domains; a lowering at once).

CREATE TABLE analytics_settings (
    org            BLOB    NOT NULL REFERENCES orgs (id),
    version        INTEGER NOT NULL,
    dns            INTEGER NOT NULL CHECK (dns IN (0, 1, 2)),
    per_device     INTEGER NOT NULL CHECK (per_device IN (0, 1)),
    retention_days INTEGER NOT NULL,
    k              INTEGER NOT NULL,
    purpose        TEXT    NOT NULL,
    applied_at     INTEGER NOT NULL,
    dns_from       INTEGER NOT NULL,
    PRIMARY KEY (org, version)
);
