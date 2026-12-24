-- Whether a rule tells the person when one of its names blocks.
ALTER TABLE dns_rules
    ADD COLUMN tell INTEGER NOT NULL DEFAULT 0 CHECK (tell IN (0, 1));
