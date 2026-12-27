-- issuance_records: a fresh table, not shared with fikua-lab's Java
-- issuer/Postgres. The Java schema (Flyway V3-V5) carries pre_auth_code,
-- tx_code, and recipient_email columns for the pre-authorized_code and
-- Student ID/email flows this HAIP-only, PID-only issuer doesn't
-- implement — those are intentionally not replicated here. issuer_state
-- is new: it links a PAR-backed /authorize back to the issuance record
-- that triggered its credential offer, and has no Java counterpart.
--
-- Applied idempotently at boot (see cmd/issuer/main.go) — no migration
-- tool: every statement can run again.
CREATE TABLE IF NOT EXISTS issuance_records (
    id              TEXT PRIMARY KEY,
    credential_type TEXT NOT NULL,
    credential_data JSONB NOT NULL DEFAULT '{}',
    source_type     TEXT NOT NULL DEFAULT '',
    source_ref      TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'pending',
    issuer_state    TEXT NOT NULL DEFAULT '',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_issuance_records_status ON issuance_records(status);

-- Only one non-empty issuer_state should ever map to a given record —
-- enforced here rather than just in application code.
CREATE UNIQUE INDEX IF NOT EXISTS idx_issuance_records_issuer_state
    ON issuance_records(issuer_state) WHERE issuer_state != '';

-- status_list_entries: the entries in use of the IETF Token Status List
-- (draft-ietf-oauth-status-list-21; bits=2: 0=VALID, 1=INVALID/revoked,
-- 2=SUSPENDED — unused for now). One list, for the PID in both formats: the
-- other schemes are short-lived and have no status. Each issued credential
-- has its own random idx, so a record has one entry for each credential
-- (issuance.StatusListStore). Credentials issued before this feature shipped
-- have no entry and can never be revoked (a known, accepted limitation for
-- this lab issuer — no backfill).
CREATE TABLE IF NOT EXISTS status_list_entries (
    idx                 BIGINT PRIMARY KEY,
    issuance_record_id  TEXT NOT NULL REFERENCES issuance_records(id),
    status              SMALLINT NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- expires_at: when the entry can go. An entry of an earlier version has none:
-- its credential lasted a year at most from the day of its record.
ALTER TABLE status_list_entries ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
UPDATE status_list_entries SET expires_at = created_at + interval '367 days' WHERE expires_at IS NULL;

-- Until 0.1.26 this index was unique: one entry per record. It keeps its name
-- so that an earlier version, after a rollback, finds it and does not try to
-- make it unique again, which would stop its start.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_index
               WHERE indexrelid = to_regclass('idx_status_list_entries_record') AND indisunique) THEN
        DROP INDEX idx_status_list_entries_record;
    END IF;
END $$;
CREATE INDEX IF NOT EXISTS idx_status_list_entries_record
    ON status_list_entries(issuance_record_id);

-- status_list_seq: the counter that gave the idx until 0.1.26. Not used; it
-- stays for a rollback.
CREATE TABLE IF NOT EXISTS status_list_seq (
    id       SMALLINT PRIMARY KEY DEFAULT 1,
    next_idx BIGINT NOT NULL DEFAULT 0,
    CHECK (id = 1)
);
INSERT INTO status_list_seq (id, next_idx) VALUES (1, 0) ON CONFLICT (id) DO NOTHING;

-- wallet_attestations: where the Wallet Provider says whether the wallet of a
-- record (its WIA) or its key store (its KA) is revoked (EC TS3 §2.4.3). The
-- issuer asks every few hours, and revokes the PID with them. signer is the
-- public certificate of the provider: nothing here names the person.
CREATE TABLE IF NOT EXISTS wallet_attestations (
    issuance_record_id  TEXT NOT NULL REFERENCES issuance_records(id) ON DELETE CASCADE,
    uri                 TEXT NOT NULL,
    idx                 BIGINT NOT NULL,
    keep_until          TIMESTAMPTZ NOT NULL,
    signer              BYTEA NOT NULL,
    PRIMARY KEY (issuance_record_id, uri, idx)
);

-- reissue_grants: a refresh token of a wallet, by its hash. sealed is the
-- subject's data, encrypted with a key that only that token gives: the issuer
-- cannot read it alone. After data_until it is NULL, and the grant only serves
-- to revoke the credentials.
CREATE TABLE IF NOT EXISTS reissue_grants (
    token_hash          BYTEA PRIMARY KEY,
    issuance_record_id  TEXT NOT NULL REFERENCES issuance_records(id) ON DELETE CASCADE,
    holder              TEXT NOT NULL,
    sealed              BYTEA,
    data_until          TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reissue_grants_record ON reissue_grants(issuance_record_id);

-- activation_hash: the hash of the code that the person needs to accept the
-- offer (ARF 3.0 ISSU_05, ISSU_27c); NULL for an offer of an earlier version.
ALTER TABLE issuance_records ADD COLUMN IF NOT EXISTS activation_hash BYTEA;
ALTER TABLE issuance_records ADD COLUMN IF NOT EXISTS activation_tries SMALLINT NOT NULL DEFAULT 0;
