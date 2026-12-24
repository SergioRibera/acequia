-- The organization's DNS rules: who may not look up what, when and until
-- when. effect: 'block' or 'allow'. block_doh: also block public
-- DNS-over-HTTPS. hours_*: days as bits from Monday, minutes after
-- midnight and an IANA zone; all NULL when it always applies. until_at:
-- when it ends; expired: it did, and was turned off. group_id: the group
-- whose own filter ('block') or allowed names ('allow') the rule is, which
-- the commands about groups edit.
CREATE TABLE dns_rules (
    org        BYTEA    NOT NULL REFERENCES orgs (id),
    id         BYTEA    NOT NULL,
    name       TEXT    NOT NULL,
    effect     TEXT    NOT NULL CHECK (effect IN ('block', 'allow')),
    enabled    BIGINT NOT NULL CHECK (enabled IN (0, 1)),
    block_doh  BIGINT NOT NULL CHECK (block_doh IN (0, 1)),
    hours_days BIGINT,
    hours_from BIGINT,
    hours_to   BIGINT,
    hours_zone TEXT,
    until_at   BIGINT,
    expired    BIGINT NOT NULL CHECK (expired IN (0, 1)),
    group_id   BYTEA,
    created_at BIGINT NOT NULL,
    created_by BYTEA,
    PRIMARY KEY (org, id),
    UNIQUE (org, group_id, effect),
    FOREIGN KEY (org, group_id) REFERENCES groups (org, id) ON DELETE CASCADE,
    CHECK ((hours_days IS NULL) = (hours_from IS NULL)),
    CHECK ((hours_days IS NULL) = (hours_to IS NULL)),
    CHECK ((hours_days IS NULL) = (hours_zone IS NULL))
);

-- Who a rule is for, and who is excepted. kind 'org': everyone, with an
-- empty target.
CREATE TABLE dns_rule_who (
    org      BYTEA    NOT NULL,
    rule     BYTEA    NOT NULL,
    excepted BIGINT NOT NULL CHECK (excepted IN (0, 1)),
    kind     TEXT    NOT NULL CHECK (kind IN ('org', 'group', 'user', 'device')),
    target   BYTEA    NOT NULL,
    PRIMARY KEY (org, rule, excepted, kind, target),
    FOREIGN KEY (org, rule) REFERENCES dns_rules (org, id) ON DELETE CASCADE
);

CREATE TABLE dns_rule_lists (
    org  BYTEA NOT NULL,
    rule BYTEA NOT NULL,
    list BYTEA NOT NULL,
    PRIMARY KEY (org, rule, list),
    FOREIGN KEY (org, rule) REFERENCES dns_rules (org, id) ON DELETE CASCADE,
    FOREIGN KEY (org, list) REFERENCES dns_lists (org, id)
);

CREATE TABLE dns_rule_names (
    org  BYTEA NOT NULL,
    rule BYTEA NOT NULL,
    name TEXT NOT NULL,
    PRIMARY KEY (org, rule, name),
    FOREIGN KEY (org, rule) REFERENCES dns_rules (org, id) ON DELETE CASCADE
);

-- What each group applied stays pinned by its list.
UPDATE dns_lists SET
    blake3 = (SELECT g.blake3 FROM group_blocklists g WHERE g.org = dns_lists.org
              AND g.url = dns_lists.url AND g.blake3 IS NOT NULL
              ORDER BY g.pinned_at DESC, g.group_id LIMIT 1),
    pinned_at = (SELECT g.pinned_at FROM group_blocklists g WHERE g.org = dns_lists.org
                 AND g.url = dns_lists.url AND g.blake3 IS NOT NULL
                 ORDER BY g.pinned_at DESC, g.group_id LIMIT 1)
WHERE blake3 IS NULL;

-- Each group's filter and allowed names become its two rules.
INSERT INTO dns_rules (org, id, name, effect, enabled, block_doh, expired, group_id, created_at)
SELECT g.org, decode(md5(encode(g.org, 'hex') || encode(g.id, 'hex') || 'block'), 'hex'), g.name, 'block', 1,
       CASE WHEN EXISTS (SELECT 1 FROM group_block_doh d
                         WHERE d.org = g.org AND d.group_id = g.id) THEN 1 ELSE 0 END,
       0, g.id, 0
FROM groups g
WHERE EXISTS (SELECT 1 FROM group_blocklists b WHERE b.org = g.org AND b.group_id = g.id)
   OR EXISTS (SELECT 1 FROM group_block_doh d WHERE d.org = g.org AND d.group_id = g.id);

INSERT INTO dns_rules (org, id, name, effect, enabled, block_doh, expired, group_id, created_at)
SELECT g.org, decode(md5(encode(g.org, 'hex') || encode(g.id, 'hex') || 'allow'), 'hex'), g.name, 'allow', 1, 0, 0, g.id, 0
FROM groups g
WHERE EXISTS (SELECT 1 FROM group_allowed_domains a WHERE a.org = g.org AND a.group_id = g.id);

INSERT INTO dns_rule_who (org, rule, excepted, kind, target)
SELECT org, id, 0, 'group', group_id FROM dns_rules;

INSERT INTO dns_rule_lists (org, rule, list)
SELECT r.org, r.id, l.id FROM dns_rules r
JOIN group_blocklists b ON b.org = r.org AND b.group_id = r.group_id
JOIN dns_lists l ON l.org = b.org AND l.url = b.url
WHERE r.effect = 'block';

INSERT INTO dns_rule_names (org, rule, name)
SELECT r.org, r.id, a.domain FROM dns_rules r
JOIN group_allowed_domains a ON a.org = r.org AND a.group_id = r.group_id
WHERE r.effect = 'allow';

DROP TABLE group_blocklists;
DROP TABLE group_allowed_domains;
DROP TABLE group_block_doh;
