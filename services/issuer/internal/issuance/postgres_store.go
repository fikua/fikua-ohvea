package issuance

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
)

// PostgresStore is a Postgres-backed RecordStore. See db/schema.sql for
// the table it expects — applied idempotently at boot by the caller
// (cmd/issuer/main.go), not by this type.
type PostgresStore struct {
	db     *sql.DB
	newIdx func() (int64, error) // randomIdx, but in tests
}

// NewPostgresStore builds a PostgresStore around an already-open,
// already-pinged *sql.DB.
func NewPostgresStore(db *sql.DB) *PostgresStore {
	return &PostgresStore{db: db, newIdx: randomIdx}
}

const recordColumns = "id, credential_type, credential_data, source_type, source_ref, status, issuer_state, created_at, updated_at"

// Create inserts a new Record, defaulting credentialData to "{}" if
// empty — matching the in-memory Store's behavior.
func (s *PostgresStore) Create(credentialType, credentialData, sourceType, sourceRef string) Record {
	if credentialData == "" {
		credentialData = noData
	}
	id := session.RandomToken(16)
	row := s.db.QueryRowContext(context.Background(), `
		INSERT INTO issuance_records (id, credential_type, credential_data, source_type, source_ref, status)
		VALUES ($1, $2, $3::jsonb, $4, $5, 'pending')
		RETURNING `+recordColumns,
		id, credentialType, credentialData, sourceType, sourceRef,
	)
	rec, err := scanRecord(row)
	if err != nil {
		// Create has no error return in RecordStore (matching the
		// in-memory Store's signature) — a failure here means the
		// caller gets a zero-value Record, which will fail its
		// subsequent FindByID/nonce checks downstream rather than
		// silently succeeding.
		return Record{}
	}
	return rec
}

// FindByID is a non-destructive lookup, returning ok=false if absent.
func (s *PostgresStore) FindByID(id string) (Record, bool) {
	row := s.db.QueryRowContext(context.Background(), `SELECT `+recordColumns+` FROM issuance_records WHERE id = $1`, id)
	rec, err := scanRecord(row)
	if err != nil {
		return Record{}, false
	}
	return rec, true
}

// FindByIssuerState is a non-destructive lookup by issuer_state.
func (s *PostgresStore) FindByIssuerState(issuerState string) (Record, bool) {
	row := s.db.QueryRowContext(context.Background(), `SELECT `+recordColumns+` FROM issuance_records WHERE issuer_state = $1`, issuerState)
	rec, err := scanRecord(row)
	if err != nil {
		return Record{}, false
	}
	return rec, true
}

// UpdateStatus sets a record's status.
func (s *PostgresStore) UpdateStatus(id, status string) {
	_, _ = s.db.ExecContext(context.Background(),
		`UPDATE issuance_records SET status = $1, updated_at = now() WHERE id = $2`, status, id)
}

// CloseOffer implements RecordStore. The status in the WHERE clause makes
// the offer single-use: the row lock lets one of two concurrent updates
// match.
func (s *PostgresStore) CloseOffer(id, status string) (bool, error) {
	res, err := s.db.ExecContext(context.Background(), `
		UPDATE issuance_records SET status = $1, updated_at = now()
		WHERE id = $2 AND status = $3 AND created_at >= $4`,
		status, id, statusOfferCreated, time.Now().Add(-session.CredentialOfferTTL))
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// UpdateIssuerState sets a record's linked issuer_state.
func (s *PostgresStore) UpdateIssuerState(id, issuerState string) {
	_, _ = s.db.ExecContext(context.Background(),
		`UPDATE issuance_records SET issuer_state = $1, updated_at = now() WHERE id = $2`, issuerState, id)
}

// FindAll returns a page of records ordered by sortField/sortOrder
// (falling back to created_at/desc if either is not in allowedSortFields
// — the same allowlist the in-memory Store uses), plus the total record
// count. sortField/sortOrder are validated against that allowlist before
// being interpolated into the query, since they can't be passed as bind
// parameters for an ORDER BY clause.
func (s *PostgresStore) FindAll(offset, limit int, sortField, sortOrder string) ([]Record, int) {
	if !allowedSortFields[sortField] {
		sortField = "created_at"
	}
	if sortOrder != "asc" && sortOrder != "desc" {
		sortOrder = "desc"
	}

	var total int
	if err := s.db.QueryRowContext(context.Background(), `SELECT count(*) FROM issuance_records`).Scan(&total); err != nil {
		return nil, 0
	}

	query := fmt.Sprintf(`SELECT %s FROM issuance_records ORDER BY %s %s LIMIT $1 OFFSET $2`, recordColumns, sortField, sortOrder)
	rows, err := s.db.QueryContext(context.Background(), query, limit, offset)
	if err != nil {
		return nil, total
	}
	defer rows.Close()

	var records []Record
	for rows.Next() {
		rec, err := scanRecordRows(rows)
		if err != nil {
			return nil, total
		}
		records = append(records, rec)
	}
	return records, total
}

// rowScanner is satisfied by both *sql.Row and *sql.Rows.
type rowScanner interface {
	Scan(dest ...any) error
}

func scanRecord(row rowScanner) (Record, error) {
	return scanRecordRows(row)
}

func scanRecordRows(row rowScanner) (Record, error) {
	var rec Record
	var createdAt, updatedAt time.Time
	err := row.Scan(&rec.ID, &rec.CredentialType, &rec.CredentialData, &rec.SourceType, &rec.SourceRef, &rec.Status, &rec.IssuerState, &createdAt, &updatedAt)
	rec.CreatedAt, rec.UpdatedAt = createdAt, updatedAt
	return rec, err
}

// withRecordLocked runs do in a transaction that holds the record. An
// allocation and a revocation of one record go one after the other: at the same
// time, neither would see the other, and the new entry would stay valid.
func (s *PostgresStore) withRecordLocked(issuanceRecordID string, do func(*sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`SELECT 1 FROM issuance_records WHERE id = $1 FOR UPDATE`, issuanceRecordID); err != nil {
		return err
	}
	if err := do(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// AllocateIdx implements StatusListStore.
func (s *PostgresStore) AllocateIdx(issuanceRecordID string, expires time.Time) (idx int64, err error) {
	err = s.withRecordLocked(issuanceRecordID, func(tx *sql.Tx) error {
		idx, err = s.insertEntry(tx, issuanceRecordID, expires)
		return err
	})
	return idx, err
}

// insertEntry: the primary key decides between two allocations of the same idx.
// The second one inserts nothing and tries again.
func (s *PostgresStore) insertEntry(tx *sql.Tx, issuanceRecordID string, expires time.Time) (int64, error) {
	for range allocateTries {
		idx, err := s.newIdx()
		if err != nil {
			return 0, err
		}
		res, err := tx.Exec(`
			INSERT INTO status_list_entries (idx, issuance_record_id, status, expires_at)
			SELECT $1::bigint, $2::text, COALESCE(max(status), $3::smallint), $4::timestamptz
			FROM status_list_entries WHERE issuance_record_id = $2
			ON CONFLICT (idx) DO NOTHING`,
			idx, issuanceRecordID, StatusValid, expires)
		if err != nil {
			return 0, err
		}
		if n, err := res.RowsAffected(); err != nil || n == 1 {
			return idx, err
		}
	}
	return 0, errStatusListFull
}

// SetStatus implements StatusListStore.
func (s *PostgresStore) SetStatus(issuanceRecordID string, value uint8) bool {
	var n int64
	err := s.withRecordLocked(issuanceRecordID, func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE status_list_entries SET status = $1, updated_at = now() WHERE issuance_record_id = $2`,
			value, issuanceRecordID)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return err == nil && n > 0
}

// StatusOf implements StatusListStore.
func (s *PostgresStore) StatusOf(issuanceRecordID string) (uint8, bool) {
	var status sql.NullInt16
	err := s.db.QueryRowContext(context.Background(),
		`SELECT max(status) FROM status_list_entries WHERE issuance_record_id = $1`, issuanceRecordID).Scan(&status)
	return uint8(status.Int16), err == nil && status.Valid
}

// PurgeExpiredStatuses implements SubjectDataPurger.
func (s *PostgresStore) PurgeExpiredStatuses(ctx context.Context, now time.Time) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `DELETE FROM status_list_entries WHERE expires_at < $1 RETURNING issuance_record_id`, now)
	if err != nil {
		return 0, err
	}
	var records []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		records = append(records, id)
	}
	if err := errors.Join(rows.Err(), rows.Close()); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `
		DELETE FROM issuance_records r WHERE id = ANY($1)
		  AND NOT EXISTS (SELECT 1 FROM status_list_entries e WHERE e.issuance_record_id = r.id)`, records); err != nil {
		return 0, err
	}
	return int64(len(records)), tx.Commit()
}

// AllEntries implements StatusListStore.
func (s *PostgresStore) AllEntries() (map[int64]uint8, error) {
	rows, err := s.db.QueryContext(context.Background(), `SELECT idx, status FROM status_list_entries`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[int64]uint8)
	for rows.Next() {
		var idx int64
		var status uint8
		if err := rows.Scan(&idx, &status); err != nil {
			return nil, err
		}
		out[idx] = status
	}
	return out, rows.Err()
}

// PurgeSubjectData implements SubjectDataPurger. A record with a status list
// entry stays even when it was not issued (the signature failed): the entry
// refers to it.
func (s *PostgresStore) PurgeSubjectData(ctx context.Context, issuedBefore, createdBefore time.Time) (int64, error) {
	res, err := s.db.ExecContext(ctx, `
		UPDATE issuance_records SET credential_data = '{}'
		WHERE credential_data <> '{}' AND CASE WHEN status = $1 THEN updated_at < $2 ELSE created_at < $3 END`,
		statusIssued, issuedBefore, createdBefore)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	_, err = s.db.ExecContext(ctx, `
		DELETE FROM issuance_records r
		WHERE created_at < $1
		  AND NOT EXISTS (SELECT 1 FROM status_list_entries e WHERE e.issuance_record_id = r.id)
		  AND NOT EXISTS (SELECT 1 FROM reissue_grants g WHERE g.issuance_record_id = r.id AND g.sealed IS NOT NULL)`,
		createdBefore)
	return n, err
}

// PurgeReissueData implements SubjectDataPurger.
func (s *PostgresStore) PurgeReissueData(ctx context.Context, now time.Time) error {
	_, err := s.db.ExecContext(ctx, `UPDATE reissue_grants SET sealed = NULL WHERE sealed IS NOT NULL AND data_until < $1`, now)
	return err
}
