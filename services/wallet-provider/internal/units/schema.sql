-- Wallet units of the wallet provider. The person is a pseudonym: there is no
-- name, e-mail or address here.
CREATE TABLE IF NOT EXISTS units (
    id            text PRIMARY KEY,
    handle        bytea NOT NULL UNIQUE,
    passkey       jsonb NOT NULL,
    code_hash     bytea NOT NULL UNIQUE,
    created_at    timestamptz NOT NULL,
    last_seen     timestamptz NOT NULL,
    revoked_at    timestamptz,
    revoke_reason text NOT NULL DEFAULT ''
);
-- A code of the network that activated the unit, not its address (Service.network).
ALTER TABLE units ADD COLUMN IF NOT EXISTS network bytea NOT NULL DEFAULT '';
CREATE TABLE IF NOT EXISTS unit_keys (
    id      text PRIMARY KEY,
    unit_id text NOT NULL REFERENCES units (id) ON DELETE CASCADE,
    sealed  bytea NOT NULL
);
CREATE INDEX IF NOT EXISTS unit_keys_unit ON unit_keys (unit_id);
-- Every WIA and KA. An index is never used twice.
CREATE TABLE IF NOT EXISTS attestations (
    list    text NOT NULL,
    idx     bigint NOT NULL,
    unit_id text NOT NULL REFERENCES units (id) ON DELETE CASCADE,
    at      timestamptz NOT NULL,
    until   timestamptz NOT NULL,
    revoked boolean NOT NULL DEFAULT false,
    PRIMARY KEY (list, idx)
);
CREATE INDEX IF NOT EXISTS attestations_unit ON attestations (unit_id);
