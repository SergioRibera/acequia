-- The connectivity, traffic and policy levels of the analytics settings,
-- and the organization's analytics alerts.
--
-- connectivity and policy: 0 off, 1 on; traffic: 0 off, 1 counts, 2
-- counts and group pairs. *_from: Unix seconds from which the level
-- applies (a rise starts at the next full hour, or a day after members
-- were told for group pairs; a lowering at once). Rows written before
-- these domains existed collected none of them.

ALTER TABLE analytics_settings ADD COLUMN connectivity BIGINT NOT NULL DEFAULT 0
    CHECK (connectivity IN (0, 1));
ALTER TABLE analytics_settings ADD COLUMN traffic BIGINT NOT NULL DEFAULT 0
    CHECK (traffic IN (0, 1, 2));
ALTER TABLE analytics_settings ADD COLUMN policy BIGINT NOT NULL DEFAULT 0
    CHECK (policy IN (0, 1));
ALTER TABLE analytics_settings ADD COLUMN connectivity_from BIGINT NOT NULL DEFAULT 0;
ALTER TABLE analytics_settings ADD COLUMN traffic_from BIGINT NOT NULL DEFAULT 0;
ALTER TABLE analytics_settings ADD COLUMN policy_from BIGINT NOT NULL DEFAULT 0;

-- An alert sums one metric of one dataset over its window, within the
-- organization or one group, and fires a webhook event when it crosses
-- the threshold, at most once per cooldown. comparison: 0 above, 1 below.
CREATE TABLE analytics_alerts (
    org            BYTEA  NOT NULL REFERENCES orgs (id),
    id             BYTEA  NOT NULL,
    name           TEXT   NOT NULL,
    dataset        TEXT   NOT NULL,
    metric         TEXT   NOT NULL,
    group_id       BYTEA,
    comparison     BIGINT NOT NULL CHECK (comparison IN (0, 1)),
    threshold      BIGINT NOT NULL,
    window_hours   BIGINT NOT NULL,
    cooldown_hours BIGINT NOT NULL,
    enabled        BIGINT NOT NULL CHECK (enabled IN (0, 1)),
    created_at     BIGINT NOT NULL,
    fired_at       BIGINT,
    last_value     BIGINT,
    evaluated_at   BIGINT,
    PRIMARY KEY (org, id)
);
CREATE UNIQUE INDEX analytics_alerts_name ON analytics_alerts (org, name);
