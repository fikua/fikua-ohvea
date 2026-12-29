-- The changes of the register, in order. Rows are never changed nor deleted:
-- CIR (EU) 2025/848, article 10, asks to keep them for 10 years.
CREATE TABLE IF NOT EXISTS changes (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at          TIMESTAMPTZ NOT NULL,
    kind        TEXT NOT NULL,
    application TEXT NOT NULL DEFAULT '',
    actor       TEXT NOT NULL,
    reason      TEXT NOT NULL DEFAULT '',
    identifier  TEXT NOT NULL,
    entity      JSONB,
    service     TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL DEFAULT '',
    lifts       TIMESTAMPTZ
);
-- For a table of before these columns.
ALTER TABLE changes ADD COLUMN IF NOT EXISTS lifts TIMESTAMPTZ;
ALTER TABLE changes ADD COLUMN IF NOT EXISTS identifiers TEXT[] NOT NULL DEFAULT '{}';
CREATE OR REPLACE RULE changes_no_update AS ON UPDATE TO changes DO INSTEAD NOTHING;
CREATE OR REPLACE RULE changes_no_delete AS ON DELETE TO changes DO INSTEAD NOTHING;

-- The index of each registration certificate in the status list. An index is
-- given once: a certificate that ends and comes back gets another row.
CREATE TABLE IF NOT EXISTS certificate_indexes (
    idx         BIGINT GENERATED ALWAYS AS IDENTITY (MINVALUE 0 START WITH 0) PRIMARY KEY,
    certificate TEXT NOT NULL,
    ended_at    TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS certificate_indexes_in_force ON certificate_indexes (certificate) WHERE ended_at IS NULL;
