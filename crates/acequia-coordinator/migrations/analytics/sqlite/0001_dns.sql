-- The analytics store (docs/analytics.md §6): what nodes report, kept
-- apart from the directory database so its writes never wait for the
-- organization lock and its retention deletes never bloat the directory.
--
-- hour: hours since the Unix epoch (UTC); day: days since the epoch.
-- group_id: the group's local id, sixteen zero bytes for the organization
-- total (a device in several groups counts in each).
-- Owners are never stored: cells keep which of 64 buckets of a keyed hash
-- of their owners were seen (analytics_owners_daily), whose count is a
-- lower bound of the distinct people behind the cell, enough for the k
-- threshold.

CREATE TABLE analytics_cursor (
    org       BLOB    NOT NULL,
    device    BLOB    NOT NULL,
    last_hour INTEGER NOT NULL,
    PRIMARY KEY (org, device)
);

CREATE TABLE analytics_dns_hourly (
    org               BLOB    NOT NULL,
    hour              INTEGER NOT NULL,
    group_id          BLOB    NOT NULL,
    queries           INTEGER NOT NULL,
    mesh              INTEGER NOT NULL,
    forwarded         INTEGER NOT NULL,
    cache_hits        INTEGER NOT NULL,
    blocked           INTEGER NOT NULL,
    doh_blocked       INTEGER NOT NULL,
    canary            INTEGER NOT NULL,
    upstream_failures INTEGER NOT NULL,
    rate_limited      INTEGER NOT NULL,
    exit_forwarded    INTEGER NOT NULL,
    devices           INTEGER NOT NULL,
    dropped           INTEGER NOT NULL,
    PRIMARY KEY (org, hour, group_id)
);
CREATE INDEX analytics_dns_hourly_hour ON analytics_dns_hourly (hour);

CREATE TABLE analytics_dns_daily (
    org               BLOB    NOT NULL,
    day               INTEGER NOT NULL,
    group_id          BLOB    NOT NULL,
    queries           INTEGER NOT NULL,
    mesh              INTEGER NOT NULL,
    forwarded         INTEGER NOT NULL,
    cache_hits        INTEGER NOT NULL,
    blocked           INTEGER NOT NULL,
    doh_blocked       INTEGER NOT NULL,
    canary            INTEGER NOT NULL,
    upstream_failures INTEGER NOT NULL,
    rate_limited      INTEGER NOT NULL,
    exit_forwarded    INTEGER NOT NULL,
    devices           INTEGER NOT NULL,
    dropped           INTEGER NOT NULL,
    PRIMARY KEY (org, day, group_id)
);
CREATE INDEX analytics_dns_daily_day ON analytics_dns_daily (day);

CREATE TABLE analytics_dns_list_hourly (
    org      BLOB    NOT NULL,
    hour     INTEGER NOT NULL,
    group_id BLOB    NOT NULL,
    source   TEXT    NOT NULL,
    blocked  INTEGER NOT NULL,
    devices  INTEGER NOT NULL,
    PRIMARY KEY (org, hour, group_id, source)
);
CREATE INDEX analytics_dns_list_hourly_hour ON analytics_dns_list_hourly (hour);

CREATE TABLE analytics_dns_list_daily (
    org      BLOB    NOT NULL,
    day      INTEGER NOT NULL,
    group_id BLOB    NOT NULL,
    source   TEXT    NOT NULL,
    blocked  INTEGER NOT NULL,
    devices  INTEGER NOT NULL,
    PRIMARY KEY (org, day, group_id, source)
);
CREATE INDEX analytics_dns_list_daily_day ON analytics_dns_list_daily (day);

CREATE TABLE analytics_dns_override_hourly (
    org      BLOB    NOT NULL,
    hour     INTEGER NOT NULL,
    group_id BLOB    NOT NULL,
    entry    TEXT    NOT NULL,
    hits     INTEGER NOT NULL,
    devices  INTEGER NOT NULL,
    PRIMARY KEY (org, hour, group_id, entry)
);
CREATE INDEX analytics_dns_override_hourly_hour ON analytics_dns_override_hourly (hour);

CREATE TABLE analytics_dns_override_daily (
    org      BLOB    NOT NULL,
    day      INTEGER NOT NULL,
    group_id BLOB    NOT NULL,
    entry    TEXT    NOT NULL,
    hits     INTEGER NOT NULL,
    devices  INTEGER NOT NULL,
    PRIMARY KEY (org, day, group_id, entry)
);
CREATE INDEX analytics_dns_override_daily_day ON analytics_dns_override_daily (day);

-- Per device and day (tier B), only while the organization keeps it.
CREATE TABLE analytics_dns_device_daily (
    org        BLOB    NOT NULL,
    day        INTEGER NOT NULL,
    device     BLOB    NOT NULL,
    queries    INTEGER NOT NULL,
    blocked    INTEGER NOT NULL,
    forwarded  INTEGER NOT NULL,
    cache_hits INTEGER NOT NULL,
    PRIMARY KEY (org, day, device)
);
CREATE INDEX analytics_dns_device_daily_day ON analytics_dns_device_daily (day);

-- Blocked names (tier C), only names some list blocked.
CREATE TABLE analytics_dns_domain_daily (
    org      BLOB    NOT NULL,
    day      INTEGER NOT NULL,
    group_id BLOB    NOT NULL,
    domain   TEXT    NOT NULL,
    source   TEXT    NOT NULL,
    hits     INTEGER NOT NULL,
    PRIMARY KEY (org, day, group_id, domain, source)
);
CREATE INDEX analytics_dns_domain_daily_day ON analytics_dns_domain_daily (day);

-- Owner buckets per cell and day: dimension `group`, `list`, `entry` or
-- `domain`, key the list source, allowed-domain entry or name ('' for the
-- group itself).
CREATE TABLE analytics_owners_daily (
    org       BLOB    NOT NULL,
    day       INTEGER NOT NULL,
    group_id  BLOB    NOT NULL,
    dimension TEXT    NOT NULL,
    key       TEXT    NOT NULL,
    bucket    INTEGER NOT NULL,
    PRIMARY KEY (org, day, group_id, dimension, key, bucket)
);
CREATE INDEX analytics_owners_daily_day ON analytics_owners_daily (day);

-- Days whose hourly rows were rolled into the daily tables.
CREATE TABLE analytics_rollups (
    org BLOB    NOT NULL,
    day INTEGER NOT NULL,
    PRIMARY KEY (org, day)
);

-- Which list content was pinned for which group when (DNS-5): source is
-- the stable id of a URL and format, label its origin and format.
CREATE TABLE analytics_blocklist_pins (
    org         BLOB    NOT NULL,
    group_id    BLOB    NOT NULL,
    source      TEXT    NOT NULL,
    label       TEXT    NOT NULL,
    hash        BLOB    NOT NULL,
    pinned_at   INTEGER NOT NULL,
    unpinned_at INTEGER,
    PRIMARY KEY (org, group_id, source, pinned_at)
);
CREATE INDEX analytics_blocklist_pins_hash ON analytics_blocklist_pins (org, hash);

-- Reads collapsed for the audit: one audit row per actor and read within
-- ten minutes, counted here.
CREATE TABLE analytics_reads (
    org     BLOB    NOT NULL,
    actor   TEXT    NOT NULL,
    subject TEXT    NOT NULL,
    at      INTEGER NOT NULL,
    count   INTEGER NOT NULL,
    PRIMARY KEY (org, actor, subject)
);
