-- The organization's DNS block lists. url: where it is downloaded from, or
-- 'acequia:<id>' for one imported from a file. name: equal to url until
-- someone names it. notify: tell people when it blocks a name; requests:
-- let them ask for it. rules, bytes: of the pinned content. problem: why
-- the last download was not used ('unreachable', 'empty', 'too-large').
CREATE TABLE dns_lists (
    org        BYTEA    NOT NULL REFERENCES orgs (id),
    id         BYTEA    NOT NULL,
    name       TEXT    NOT NULL,
    reason     TEXT    NOT NULL,
    url        TEXT    NOT NULL,
    file_name  TEXT,
    format     TEXT    NOT NULL CHECK (format IN ('hosts', 'domains', 'adblock')),
    notify     BIGINT NOT NULL CHECK (notify IN (0, 1)),
    requests   BIGINT NOT NULL CHECK (requests IN (0, 1)),
    created_at BIGINT NOT NULL,
    blake3     BYTEA,
    pinned_at  BIGINT,
    checked_at BIGINT,
    rules      BIGINT,
    problem    TEXT CHECK (problem IN ('unreachable', 'empty', 'too-large')),
    PRIMARY KEY (org, id),
    UNIQUE (org, url),
    CHECK ((blake3 IS NULL) = (pinned_at IS NULL))
);

-- Content of the lists, by BLAKE3, in parts of 128 KiB. uploaded: from a
-- file; rules: set once every part arrived and the hash was checked.
-- used_at: last time a list was seen using it.
CREATE TABLE dns_list_contents (
    org      BYTEA    NOT NULL REFERENCES orgs (id),
    blake3   BYTEA    NOT NULL,
    size     BIGINT NOT NULL,
    parts    BIGINT NOT NULL,
    uploaded BIGINT NOT NULL CHECK (uploaded IN (0, 1)),
    rules    BIGINT,
    used_at  BIGINT NOT NULL,
    PRIMARY KEY (org, blake3)
);

CREATE TABLE dns_list_parts (
    org    BYTEA    NOT NULL,
    blake3 BYTEA    NOT NULL,
    part   BIGINT NOT NULL,
    data   BYTEA    NOT NULL,
    PRIMARY KEY (org, blake3, part),
    FOREIGN KEY (org, blake3) REFERENCES dns_list_contents (org, blake3) ON DELETE CASCADE
);

-- Groups whose members' filters also block public DNS-over-HTTPS.
CREATE TABLE group_block_doh (
    org      BYTEA NOT NULL,
    group_id BYTEA NOT NULL,
    PRIMARY KEY (org, group_id),
    FOREIGN KEY (org, group_id) REFERENCES groups (org, id) ON DELETE CASCADE
);

INSERT INTO dns_lists (org, id, name, reason, url, format, notify, requests, created_at,
                       blake3, pinned_at, checked_at)
SELECT org, decode(md5(encode(org, 'hex') || url), 'hex'), url, '', url, MIN(format), 0, 1, 0,
       NULL::BYTEA, NULL::BIGINT, NULL::BIGINT
FROM group_blocklists GROUP BY org, url;

INSERT INTO group_block_doh (org, group_id)
SELECT g.org, g.group_id FROM group_dns_profile g
JOIN dns_profiles p ON p.org = g.org AND p.id = g.profile
WHERE p.block_doh = 1;
