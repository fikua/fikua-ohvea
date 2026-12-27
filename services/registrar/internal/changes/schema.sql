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
    entity      JSONB
);
CREATE OR REPLACE RULE changes_no_update AS ON UPDATE TO changes DO INSTEAD NOTHING;
CREATE OR REPLACE RULE changes_no_delete AS ON DELETE TO changes DO INSTEAD NOTHING;
