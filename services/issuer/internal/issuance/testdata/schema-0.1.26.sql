-- The tables of 0.1.26, without its comments.
CREATE TABLE IF NOT EXISTS issuance_records (id TEXT PRIMARY KEY, credential_type TEXT NOT NULL, credential_data JSONB NOT NULL DEFAULT '{}', source_type TEXT NOT NULL DEFAULT '', source_ref TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'pending', issuer_state TEXT NOT NULL DEFAULT '', created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS idx_issuance_records_status ON issuance_records(status);
CREATE UNIQUE INDEX IF NOT EXISTS idx_issuance_records_issuer_state ON issuance_records(issuer_state) WHERE issuer_state != '';
CREATE TABLE IF NOT EXISTS status_list_entries (idx BIGINT PRIMARY KEY, issuance_record_id TEXT NOT NULL REFERENCES issuance_records(id), status SMALLINT NOT NULL DEFAULT 0, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), updated_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE UNIQUE INDEX IF NOT EXISTS idx_status_list_entries_record ON status_list_entries(issuance_record_id);
CREATE TABLE IF NOT EXISTS status_list_seq (id SMALLINT PRIMARY KEY DEFAULT 1, next_idx BIGINT NOT NULL DEFAULT 0, CHECK (id = 1));
INSERT INTO status_list_seq (id, next_idx) VALUES (1, 0) ON CONFLICT (id) DO NOTHING;
