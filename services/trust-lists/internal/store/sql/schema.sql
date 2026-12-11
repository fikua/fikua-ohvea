-- Schema of trust-lists. Idempotent: it is applied at every start.
CREATE SCHEMA IF NOT EXISTS trust_lists;

-- One row per issued version of a list. Versions are never updated nor deleted.
CREATE TABLE IF NOT EXISTS trust_lists.versions (
    list_name        text        NOT NULL,
    sequence_number  integer     NOT NULL CHECK (sequence_number >= 1),
    issued_at        timestamptz NOT NULL,
    next_update      timestamptz NOT NULL,
    content_hash     text        NOT NULL,
    lote_json        bytea       NOT NULL,
    lote_jws         bytea       NOT NULL,
    PRIMARY KEY (list_name, sequence_number)
);
