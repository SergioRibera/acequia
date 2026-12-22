-- Connectivity, traffic and policy (docs/analytics.md §3.2 to §3.4), in
-- one layout shared by every dataset: a row is a dataset's cell (its group,
-- and up to two keys: a path, protocol, port, rule, reason, peer group or
-- histogram bucket) with six summed counters (v0 to v5), a count of
-- devices (summed within an hour, the busiest hour's in a day) and a peak
-- (the largest seen). Which counter means what is the coordinator's
-- (`analytics::metric`), so a new dataset needs no new table.
--
-- No row holds a device pair, an address or a name: keys are codes, port
-- numbers, rule ids and group ids. Per-device rows (tier B) exist only
-- while the organization keeps them.

CREATE TABLE analytics_metric_hourly (
    org      BLOB    NOT NULL,
    hour     INTEGER NOT NULL,
    group_id BLOB    NOT NULL,
    dataset  TEXT    NOT NULL,
    k1       TEXT    NOT NULL,
    k2       TEXT    NOT NULL,
    v0       INTEGER NOT NULL,
    v1       INTEGER NOT NULL,
    v2       INTEGER NOT NULL,
    v3       INTEGER NOT NULL,
    v4       INTEGER NOT NULL,
    v5       INTEGER NOT NULL,
    devices  INTEGER NOT NULL,
    peak     INTEGER NOT NULL,
    PRIMARY KEY (org, hour, group_id, dataset, k1, k2)
);
CREATE INDEX analytics_metric_hourly_hour ON analytics_metric_hourly (hour);

CREATE TABLE analytics_metric_daily (
    org      BLOB    NOT NULL,
    day      INTEGER NOT NULL,
    group_id BLOB    NOT NULL,
    dataset  TEXT    NOT NULL,
    k1       TEXT    NOT NULL,
    k2       TEXT    NOT NULL,
    v0       INTEGER NOT NULL,
    v1       INTEGER NOT NULL,
    v2       INTEGER NOT NULL,
    v3       INTEGER NOT NULL,
    v4       INTEGER NOT NULL,
    v5       INTEGER NOT NULL,
    devices  INTEGER NOT NULL,
    peak     INTEGER NOT NULL,
    PRIMARY KEY (org, day, group_id, dataset, k1, k2)
);
CREATE INDEX analytics_metric_daily_day ON analytics_metric_daily (day);

-- Content cells (group pairs) and per-device cells, daily only.
CREATE TABLE analytics_metric_sensitive_daily (
    org      BLOB    NOT NULL,
    day      INTEGER NOT NULL,
    group_id BLOB    NOT NULL,
    dataset  TEXT    NOT NULL,
    k1       TEXT    NOT NULL,
    k2       TEXT    NOT NULL,
    v0       INTEGER NOT NULL,
    v1       INTEGER NOT NULL,
    v2       INTEGER NOT NULL,
    v3       INTEGER NOT NULL,
    v4       INTEGER NOT NULL,
    v5       INTEGER NOT NULL,
    devices  INTEGER NOT NULL,
    peak     INTEGER NOT NULL,
    PRIMARY KEY (org, day, group_id, dataset, k1, k2)
);
CREATE INDEX analytics_metric_sensitive_daily_day ON analytics_metric_sensitive_daily (day);

-- The last UTC day each device had an identified session, so a device
-- counts once per day as active (CON-1) whichever replica saw it.
CREATE TABLE analytics_activity (
    org      BLOB    NOT NULL,
    device   BLOB    NOT NULL,
    last_day INTEGER NOT NULL,
    PRIMARY KEY (org, device)
);

-- Each replica's day (CON-6), rewritten by that replica only.
CREATE TABLE analytics_control_daily (
    org              BLOB    NOT NULL,
    day              INTEGER NOT NULL,
    replica          BLOB    NOT NULL,
    peak_sessions    INTEGER NOT NULL,
    netmap_updates   INTEGER NOT NULL,
    netmap_bytes     INTEGER NOT NULL,
    sync_p50_ms      INTEGER NOT NULL,
    sync_p95_ms      INTEGER NOT NULL,
    revision_lag_max INTEGER NOT NULL,
    db_tx_p95_ms     INTEGER NOT NULL,
    admin_calls      INTEGER NOT NULL,
    PRIMARY KEY (org, day, replica)
);
CREATE INDEX analytics_control_daily_day ON analytics_control_daily (day);

-- When each scheduled rule opened and closed (POL-6); rule is its id.
CREATE TABLE analytics_schedule_windows (
    org       BLOB    NOT NULL,
    rule      TEXT    NOT NULL,
    opened_at INTEGER NOT NULL,
    closed_at INTEGER,
    devices   INTEGER NOT NULL,
    PRIMARY KEY (org, rule, opened_at)
);
CREATE INDEX analytics_schedule_windows_opened ON analytics_schedule_windows (opened_at);
