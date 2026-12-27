package issuance

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/walletunit"
)

// KeepWallet implements WalletStore.
func (s *PostgresStore) KeepWallet(ctx context.Context, recordID string, w walletunit.Status) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO wallet_attestations (issuance_record_id, uri, idx, keep_until, signer) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (issuance_record_id, uri, idx) DO UPDATE SET keep_until = excluded.keep_until, signer = excluded.signer`,
		recordID, w.URI, w.Index, w.Until, w.Signer)
	return err
}

// WalletKeptUntil implements WalletStore.
func (s *PostgresStore) WalletKeptUntil(ctx context.Context, recordID string) (time.Time, bool, error) {
	var until sql.NullTime
	err := s.db.QueryRowContext(ctx, `SELECT min(keep_until) FROM wallet_attestations WHERE issuance_record_id = $1`, recordID).Scan(&until)
	return until.Time, until.Valid, err
}

// WalletsToCheck implements WalletStore.
func (s *PostgresStore) WalletsToCheck(ctx context.Context, now time.Time) (map[string][]walletunit.Status, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT issuance_record_id, uri, idx, keep_until, signer FROM wallet_attestations w
		WHERE keep_until > $1
		  AND EXISTS (SELECT 1 FROM status_list_entries e WHERE e.issuance_record_id = w.issuance_record_id AND e.status = $2)`,
		now, StatusValid)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][]walletunit.Status{}
	for rows.Next() {
		var id string
		var w walletunit.Status
		if err := rows.Scan(&id, &w.URI, &w.Index, &w.Until, &w.Signer); err != nil {
			return nil, err
		}
		out[id] = append(out[id], w)
	}
	return out, rows.Err()
}

// AddGrant implements WalletStore.
func (s *PostgresStore) AddGrant(ctx context.Context, g Grant) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO reissue_grants (token_hash, issuance_record_id, holder, sealed, data_until) VALUES ($1, $2, $3, $4, $5)`,
		g.Hash[:], g.RecordID, g.Holder, g.Sealed, g.DataUntil)
	return err
}

// FindGrant implements WalletStore.
func (s *PostgresStore) FindGrant(ctx context.Context, hash grantKey) (Grant, bool, error) {
	g := Grant{Hash: hash}
	err := s.db.QueryRowContext(ctx, `
		SELECT issuance_record_id, holder, sealed, data_until FROM reissue_grants WHERE token_hash = $1`, hash[:]).
		Scan(&g.RecordID, &g.Holder, &g.Sealed, &g.DataUntil)
	if errors.Is(err, sql.ErrNoRows) {
		return Grant{}, false, nil
	}
	return g, err == nil, err
}

// EndReissue implements WalletStore.
func (s *PostgresStore) EndReissue(ctx context.Context, recordID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE reissue_grants SET sealed = NULL WHERE issuance_record_id = $1`, recordID)
	return err
}

// RestoreData implements WalletStore.
func (s *PostgresStore) RestoreData(ctx context.Context, recordID, data string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE issuance_records SET credential_data = $2::jsonb, updated_at = now() WHERE id = $1`, recordID, data)
	return err
}
