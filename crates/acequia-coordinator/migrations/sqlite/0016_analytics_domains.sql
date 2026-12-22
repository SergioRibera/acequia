-- The connectivity, traffic and policy levels of the analytics settings,
-- and the organization's analytics alerts.
--
-- connectivity and policy: 0 off, 1 on; traffic: 0 off, 1 counts, 2
-- counts and group pairs. *_from: Unix seconds from which the level
-- applies (a rise starts at the next full hour, or a day after members
-- were told for group pairs; a lowering at once). Rows written before
-- these domains existed collected none of them.

ALTER TABLE analytics_settings ADD COLUMN connectivity INTEGER NOT NULL DEFAULT 0
    CHECK (connectivity IN (0, 1));
ALTER TABLE analytics_settings ADD COLUMN traffic INTEGER NOT NULL DEFAULT 0
    CHECK (traffic IN (0, 1, 2));
ALTER TABLE analytics_settings ADD COLUMN policy INTEGER NOT NULL DEFAULT 0
    CHECK (policy IN (0, 1));
ALTER TABLE analytics_settings ADD COLUMN connectivity_from INTEGER NOT NULL DEFAULT 0;
ALTER TABLE analytics_settings ADD COLUMN traffic_from INTEGER NOT NULL DEFAULT 0;
ALTER TABLE analytics_settings ADD COLUMN policy_from INTEGER NOT NULL DEFAULT 0;

-- An alert sums one metric of one dataset over its window, within the
-- organization or one group, and fires a webhook event when it crosses
-- the threshold, at most once per cooldown. comparison: 0 above, 1 below.
CREATE TABLE analytics_alerts (
    org            BLOB    NOT NULL REFERENCES orgs (id),
    id             BLOB    NOT NULL,
    name           TEXT    NOT NULL,
    dataset        TEXT    NOT NULL,
    metric         TEXT    NOT NULL,
    group_id       BLOB,
    comparison     INTEGER NOT NULL CHECK (comparison IN (0, 1)),
    threshold      INTEGER NOT NULL,
    window_hours   INTEGER NOT NULL,
    cooldown_hours INTEGER NOT NULL,
    enabled        INTEGER NOT NULL CHECK (enabled IN (0, 1)),
    created_at     INTEGER NOT NULL,
    fired_at       INTEGER,
    last_value     INTEGER,
    evaluated_at   INTEGER,
    PRIMARY KEY (org, id)
);
CREATE UNIQUE INDEX analytics_alerts_name ON analytics_alerts (org, name);
