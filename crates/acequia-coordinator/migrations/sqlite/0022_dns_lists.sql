-- The organization's DNS block lists. url: where it is downloaded from, or
-- 'acequia:<id>' for one imported from a file. name: equal to url until
-- someone names it. notify: tell people when it blocks a name; requests:
-- let them ask for it. rules, bytes: of the pinned content. problem: why
-- the last download was not used ('unreachable', 'empty', 'too-large').
CREATE TABLE dns_lists (
    org        BLOB    NOT NULL REFERENCES orgs (id),
    id         BLOB    NOT NULL,
    name       TEXT    NOT NULL,
    reason     TEXT    NOT NULL,
    url        TEXT    NOT NULL,
    file_name  TEXT,
    format     TEXT    NOT NULL CHECK (format IN ('hosts', 'domains', 'adblock')),
    notify     INTEGER NOT NULL CHECK (notify IN (0, 1)),
    requests   INTEGER NOT NULL CHECK (requests IN (0, 1)),
    created_at INTEGER NOT NULL,
    blake3     BLOB,
    pinned_at  INTEGER,
    checked_at INTEGER,
    rules      INTEGER,
    problem    TEXT CHECK (problem IN ('unreachable', 'empty', 'too-large')),
    PRIMARY KEY (org, id),
    UNIQUE (org, url),
    CHECK ((blake3 IS NULL) = (pinned_at IS NULL))
);

-- Content of the lists, by BLAKE3, in parts of 128 KiB. uploaded: from a
-- file; rules: set once every part arrived and the hash was checked.
-- used_at: last time a list was seen using it.
CREATE TABLE dns_list_contents (
    org      BLOB    NOT NULL REFERENCES orgs (id),
    blake3   BLOB    NOT NULL,
    size     INTEGER NOT NULL,
    parts    INTEGER NOT NULL,
    uploaded INTEGER NOT NULL CHECK (uploaded IN (0, 1)),
    rules    INTEGER,
    used_at  INTEGER NOT NULL,
    PRIMARY KEY (org, blake3)
);

CREATE TABLE dns_list_parts (
    org    BLOB    NOT NULL,
    blake3 BLOB    NOT NULL,
    part   INTEGER NOT NULL,
    data   BLOB    NOT NULL,
    PRIMARY KEY (org, blake3, part),
    FOREIGN KEY (org, blake3) REFERENCES dns_list_contents (org, blake3) ON DELETE CASCADE
);

-- Groups whose members' filters also block public DNS-over-HTTPS.
CREATE TABLE group_block_doh (
    org      BLOB NOT NULL,
    group_id BLOB NOT NULL,
    PRIMARY KEY (org, group_id),
    FOREIGN KEY (org, group_id) REFERENCES groups (org, id) ON DELETE CASCADE
);

INSERT INTO dns_lists (org, id, name, reason, url, format, notify, requests, created_at,
                       blake3, pinned_at, checked_at)
SELECT org, randomblob(16), url, '', url, MIN(format), 0, 1, 0,
       NULL, NULL, NULL
FROM group_blocklists GROUP BY org, url;

INSERT INTO group_block_doh (org, group_id)
SELECT g.org, g.group_id FROM group_dns_profile g
JOIN dns_profiles p ON p.org = g.org AND p.id = g.profile
WHERE p.block_doh = 1;
