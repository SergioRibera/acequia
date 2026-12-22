-- The analytics store (docs/analytics.md §6): what nodes report, kept
-- apart from the directory tables so its writes never wait for the
-- organization lock. Same layout as on SQLite, except that the tables
-- that grow with time are partitioned by range: hourly tables per UTC day
-- (24 hours), daily tables per 32 days. The coordinator creates partitions
-- ahead of the rows it writes and drops expired ones whole (DROP TABLE, no
-- DELETE bloat); partitions are named `<table>_p<first hour or day>`.
--
-- hour: hours since the Unix epoch (UTC); day: days since the epoch.
-- group_id: the group's local id, sixteen zero bytes for the organization
-- total. Owners are never stored: cells keep which of 64 buckets of a
-- keyed hash of their owners were seen (analytics_owners_daily).

CREATE TABLE analytics_cursor (
    org       BYTEA  NOT NULL,
    device    BYTEA  NOT NULL,
    last_hour BIGINT NOT NULL,
    PRIMARY KEY (org, device)
);

CREATE TABLE analytics_dns_hourly (
    org               BYTEA  NOT NULL,
    hour              BIGINT NOT NULL,
    group_id          BYTEA  NOT NULL,
    queries           BIGINT NOT NULL,
    mesh              BIGINT NOT NULL,
    forwarded         BIGINT NOT NULL,
    cache_hits        BIGINT NOT NULL,
    blocked           BIGINT NOT NULL,
    doh_blocked       BIGINT NOT NULL,
    canary            BIGINT NOT NULL,
    upstream_failures BIGINT NOT NULL,
    rate_limited      BIGINT NOT NULL,
    exit_forwarded    BIGINT NOT NULL,
    devices           BIGINT NOT NULL,
    dropped           BIGINT NOT NULL,
    PRIMARY KEY (org, hour, group_id)
) PARTITION BY RANGE (hour);

CREATE TABLE analytics_dns_daily (
    org               BYTEA  NOT NULL,
    day               BIGINT NOT NULL,
    group_id          BYTEA  NOT NULL,
    queries           BIGINT NOT NULL,
    mesh              BIGINT NOT NULL,
    forwarded         BIGINT NOT NULL,
    cache_hits        BIGINT NOT NULL,
    blocked           BIGINT NOT NULL,
    doh_blocked       BIGINT NOT NULL,
    canary            BIGINT NOT NULL,
    upstream_failures BIGINT NOT NULL,
    rate_limited      BIGINT NOT NULL,
    exit_forwarded    BIGINT NOT NULL,
    devices           BIGINT NOT NULL,
    dropped           BIGINT NOT NULL,
    PRIMARY KEY (org, day, group_id)
) PARTITION BY RANGE (day);

CREATE TABLE analytics_dns_list_hourly (
    org      BYTEA  NOT NULL,
    hour     BIGINT NOT NULL,
    group_id BYTEA  NOT NULL,
    source   TEXT   NOT NULL,
    blocked  BIGINT NOT NULL,
    devices  BIGINT NOT NULL,
    PRIMARY KEY (org, hour, group_id, source)
) PARTITION BY RANGE (hour);

CREATE TABLE analytics_dns_list_daily (
    org      BYTEA  NOT NULL,
    day      BIGINT NOT NULL,
    group_id BYTEA  NOT NULL,
    source   TEXT   NOT NULL,
    blocked  BIGINT NOT NULL,
    devices  BIGINT NOT NULL,
    PRIMARY KEY (org, day, group_id, source)
) PARTITION BY RANGE (day);

CREATE TABLE analytics_dns_override_hourly (
    org      BYTEA  NOT NULL,
    hour     BIGINT NOT NULL,
    group_id BYTEA  NOT NULL,
    entry    TEXT   NOT NULL,
    hits     BIGINT NOT NULL,
    devices  BIGINT NOT NULL,
    PRIMARY KEY (org, hour, group_id, entry)
) PARTITION BY RANGE (hour);

CREATE TABLE analytics_dns_override_daily (
    org      BYTEA  NOT NULL,
    day      BIGINT NOT NULL,
    group_id BYTEA  NOT NULL,
    entry    TEXT   NOT NULL,
    hits     BIGINT NOT NULL,
    devices  BIGINT NOT NULL,
    PRIMARY KEY (org, day, group_id, entry)
) PARTITION BY RANGE (day);

CREATE TABLE analytics_dns_device_daily (
    org        BYTEA  NOT NULL,
    day        BIGINT NOT NULL,
    device     BYTEA  NOT NULL,
    queries    BIGINT NOT NULL,
    blocked    BIGINT NOT NULL,
    forwarded  BIGINT NOT NULL,
    cache_hits BIGINT NOT NULL,
    PRIMARY KEY (org, day, device)
) PARTITION BY RANGE (day);

CREATE TABLE analytics_dns_domain_daily (
    org      BYTEA  NOT NULL,
    day      BIGINT NOT NULL,
    group_id BYTEA  NOT NULL,
    domain   TEXT   NOT NULL,
    source   TEXT   NOT NULL,
    hits     BIGINT NOT NULL,
    PRIMARY KEY (org, day, group_id, domain, source)
) PARTITION BY RANGE (day);

CREATE TABLE analytics_owners_daily (
    org       BYTEA  NOT NULL,
    day       BIGINT NOT NULL,
    group_id  BYTEA  NOT NULL,
    dimension TEXT   NOT NULL,
    key       TEXT   NOT NULL,
    bucket    BIGINT NOT NULL,
    PRIMARY KEY (org, day, group_id, dimension, key, bucket)
) PARTITION BY RANGE (day);

CREATE TABLE analytics_rollups (
    org BYTEA  NOT NULL,
    day BIGINT NOT NULL,
    PRIMARY KEY (org, day)
);

CREATE TABLE analytics_blocklist_pins (
    org         BYTEA  NOT NULL,
    group_id    BYTEA  NOT NULL,
    source      TEXT   NOT NULL,
    label       TEXT   NOT NULL,
    hash        BYTEA  NOT NULL,
    pinned_at   BIGINT NOT NULL,
    unpinned_at BIGINT,
    PRIMARY KEY (org, group_id, source, pinned_at)
);
CREATE INDEX analytics_blocklist_pins_hash ON analytics_blocklist_pins (org, hash);

CREATE TABLE analytics_reads (
    org     BYTEA  NOT NULL,
    actor   TEXT   NOT NULL,
    subject TEXT   NOT NULL,
    at      BIGINT NOT NULL,
    count   BIGINT NOT NULL,
    PRIMARY KEY (org, actor, subject)
);
