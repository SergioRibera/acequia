-- Provider logins in progress and devices that joined by themselves.
--
-- A login row lives from the moment a node asks for the provider's page
-- until its code is redeemed or it expires (minutes). id is the BLAKE3 of
-- the state sent to the provider, so the callback finds it on any replica
-- and the state itself is never stored; code is the BLAKE3 of the one-time
-- code handed to the app. nonce and verifier are the coordinator's own
-- secrets towards the provider, useless without the provider's code.
CREATE TABLE logins (
    org           BLOB    NOT NULL REFERENCES orgs (id),
    id            BLOB    NOT NULL,
    provider      TEXT    NOT NULL,
    nonce         TEXT    NOT NULL,
    verifier      TEXT    NOT NULL,
    -- The static key of the session that started the login: only it may
    -- redeem the code.
    device_key    BLOB    NOT NULL,
    redirect      TEXT    NOT NULL,
    app_state     TEXT    NOT NULL,
    app_challenge TEXT    NOT NULL,
    created_at    INTEGER NOT NULL,
    expires_at    INTEGER NOT NULL,
    code          BLOB,
    -- The identity the provider vouched for, or why it was refused.
    issuer        TEXT,
    subject       TEXT,
    display       TEXT,
    failure       TEXT,
    PRIMARY KEY (org, id)
);
CREATE UNIQUE INDEX logins_code ON logins (org, code) WHERE code IS NOT NULL;
CREATE INDEX logins_expiry ON logins (org, expires_at);

-- Devices registered without an invite (open enrollment or a provider
-- login). new_account: the registration created its owner's account, which
-- joins the configured default groups once the device is admitted.
CREATE TABLE enrolled_devices (
    org         BLOB    NOT NULL,
    device_id   BLOB    NOT NULL,
    new_account INTEGER NOT NULL CHECK (new_account IN (0, 1)),
    PRIMARY KEY (org, device_id),
    FOREIGN KEY (org, device_id) REFERENCES devices (org, id) ON DELETE CASCADE
);
