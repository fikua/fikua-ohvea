-- Tables of trust-lists. Idempotent: applied at every start. Unqualified:
-- they go to the role's own schema (search_path), which the platform creates
-- (ohvea_trust_lists); the role cannot create schemas.

-- One row per issued version of a list. Versions are never updated nor deleted.
CREATE TABLE IF NOT EXISTS versions (
    list_name        text        NOT NULL,
    sequence_number  integer     NOT NULL CHECK (sequence_number >= 1),
    issued_at        timestamptz NOT NULL,
    next_update      timestamptz NOT NULL,
    content_hash     text        NOT NULL,
    lote_json        bytea       NOT NULL,
    lote_jws         bytea       NOT NULL,
    PRIMARY KEY (list_name, sequence_number)
);
-- When each change of status was published. A date is never before its version.
ALTER TABLE versions ADD COLUMN IF NOT EXISTS status_dates jsonb NOT NULL DEFAULT '{}';
