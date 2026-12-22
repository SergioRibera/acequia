-- Connectivity, traffic and policy (docs/analytics.md §3.2 to §3.4), in
-- one layout shared by every dataset: a row is a dataset's cell (its group,
-- and up to two keys: a path, protocol, port, rule, reason, peer group or
-- histogram bucket) with six summed counters (v0 to v5), a count of
-- devices (summed within an hour, the busiest hour's in a day) and a peak
-- (the largest seen). Which counter means what is the coordinator's
-- (`analytics::metric`), so a new dataset needs no new table. Partitioned
-- like the DNS tables: hourly per UTC day, daily per 32 days.
--
-- No row holds a device pair, an address or a name: keys are codes, port
-- numbers, rule ids and group ids. Per-device rows (tier B) exist only
-- while the organization keeps them.

CREATE TABLE analytics_metric_hourly (
    org      BYTEA  NOT NULL,
    hour     BIGINT NOT NULL,
    group_id BYTEA  NOT NULL,
    dataset  TEXT   NOT NULL,
    k1       TEXT   NOT NULL,
    k2       TEXT   NOT NULL,
    v0       BIGINT NOT NULL,
    v1       BIGINT NOT NULL,
    v2       BIGINT NOT NULL,
    v3       BIGINT NOT NULL,
    v4       BIGINT NOT NULL,
    v5       BIGINT NOT NULL,
    devices  BIGINT NOT NULL,
    peak     BIGINT NOT NULL,
    PRIMARY KEY (org, hour, group_id, dataset, k1, k2)
) PARTITION BY RANGE (hour);

CREATE TABLE analytics_metric_daily (
    org      BYTEA  NOT NULL,
    day      BIGINT NOT NULL,
    group_id BYTEA  NOT NULL,
    dataset  TEXT   NOT NULL,
    k1       TEXT   NOT NULL,
    k2       TEXT   NOT NULL,
    v0       BIGINT NOT NULL,
    v1       BIGINT NOT NULL,
    v2       BIGINT NOT NULL,
    v3       BIGINT NOT NULL,
    v4       BIGINT NOT NULL,
    v5       BIGINT NOT NULL,
    devices  BIGINT NOT NULL,
    peak     BIGINT NOT NULL,
    PRIMARY KEY (org, day, group_id, dataset, k1, k2)
) PARTITION BY RANGE (day);

-- Content cells (group pairs) and per-device cells, daily only.
CREATE TABLE analytics_metric_sensitive_daily (
    org      BYTEA  NOT NULL,
    day      BIGINT NOT NULL,
    group_id BYTEA  NOT NULL,
    dataset  TEXT   NOT NULL,
    k1       TEXT   NOT NULL,
    k2       TEXT   NOT NULL,
    v0       BIGINT NOT NULL,
    v1       BIGINT NOT NULL,
    v2       BIGINT NOT NULL,
    v3       BIGINT NOT NULL,
    v4       BIGINT NOT NULL,
    v5       BIGINT NOT NULL,
    devices  BIGINT NOT NULL,
    peak     BIGINT NOT NULL,
    PRIMARY KEY (org, day, group_id, dataset, k1, k2)
) PARTITION BY RANGE (day);

-- The last UTC day each device had an identified session, so a device
-- counts once per day as active (CON-1) whichever replica saw it.
CREATE TABLE analytics_activity (
    org      BYTEA  NOT NULL,
    device   BYTEA  NOT NULL,
    last_day BIGINT NOT NULL,
    PRIMARY KEY (org, device)
);

-- Each replica's day (CON-6), rewritten by that replica only.
CREATE TABLE analytics_control_daily (
    org              BYTEA  NOT NULL,
    day              BIGINT NOT NULL,
    replica          BYTEA  NOT NULL,
    peak_sessions    BIGINT NOT NULL,
    netmap_updates   BIGINT NOT NULL,
    netmap_bytes     BIGINT NOT NULL,
    sync_p50_ms      BIGINT NOT NULL,
    sync_p95_ms      BIGINT NOT NULL,
    revision_lag_max BIGINT NOT NULL,
    db_tx_p95_ms     BIGINT NOT NULL,
    admin_calls      BIGINT NOT NULL,
    PRIMARY KEY (org, day, replica)
) PARTITION BY RANGE (day);

-- When each scheduled rule opened and closed (POL-6); rule is its id.
CREATE TABLE analytics_schedule_windows (
    org       BYTEA  NOT NULL,
    rule      TEXT   NOT NULL,
    opened_at BIGINT NOT NULL,
    closed_at BIGINT,
    devices   BIGINT NOT NULL,
    PRIMARY KEY (org, rule, opened_at)
);
CREATE INDEX analytics_schedule_windows_opened ON analytics_schedule_windows (opened_at);
