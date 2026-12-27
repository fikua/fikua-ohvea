package issuance

import (
	"context"
	"crypto/sha256"
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/walletunit"
)

// Grant is a refresh token: what lets one wallet unit have a record's
// credential again, or revoke it.
type Grant struct {
	Hash     [sha256.Size]byte // of the token
	RecordID string
	// Holder is the wallet unit that the token is for.
	Holder string
	// Sealed is the subject's data, that only the token opens; nil after
	// DataUntil.
	Sealed    []byte
	DataUntil time.Time
}

// WalletStore keeps what ties a record to a wallet unit.
type WalletStore interface {
	// KeepWallet remembers where to ask whether the wallet of recordID is
	// revoked.
	KeepWallet(ctx context.Context, recordID string, status walletunit.Status) error
	// WalletKeptUntil is the first end among the statuses kept for recordID; ok
	// is false when it has none.
	WalletKeptUntil(ctx context.Context, recordID string) (until time.Time, ok bool, err error)
	// WalletsToCheck returns, for each record with a valid status list entry,
	// the statuses of its wallet that are still kept.
	WalletsToCheck(ctx context.Context, now time.Time) (map[string][]walletunit.Status, error)
	// AddGrant stores a refresh token.
	AddGrant(ctx context.Context, grant Grant) error
	// FindGrant returns the grant of a token hash.
	FindGrant(ctx context.Context, hash [sha256.Size]byte) (grant Grant, ok bool, err error)
	// EndReissue forgets the data of the grants of recordID.
	EndReissue(ctx context.Context, recordID string) error
	// RestoreData puts back the data of a record for a new issuance.
	RestoreData(ctx context.Context, recordID, data string) error
}

type grantKey = [sha256.Size]byte

// KeepWallet implements WalletStore.
func (s *Store) KeepWallet(_ context.Context, recordID string, status walletunit.Status) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.wallets[recordID] == nil {
		s.wallets[recordID] = map[statusKey]walletunit.Status{}
	}
	s.wallets[recordID][statusKey{status.URI, status.Index}] = status
	return nil
}

type statusKey struct {
	uri string
	idx int64
}

// WalletKeptUntil implements WalletStore.
func (s *Store) WalletKeptUntil(_ context.Context, recordID string) (time.Time, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var first time.Time
	for _, w := range s.wallets[recordID] {
		if first.IsZero() || w.Until.Before(first) {
			first = w.Until
		}
	}
	return first, !first.IsZero(), nil
}

// WalletsToCheck implements WalletStore.
func (s *Store) WalletsToCheck(_ context.Context, now time.Time) (map[string][]walletunit.Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string][]walletunit.Status{}
	for id, wallets := range s.wallets {
		if v, ok := s.StatusOf(id); !ok || v != StatusValid {
			continue
		}
		for _, w := range wallets {
			if w.Until.After(now) {
				out[id] = append(out[id], w)
			}
		}
	}
	return out, nil
}

// AddGrant implements WalletStore.
func (s *Store) AddGrant(_ context.Context, grant Grant) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.grants[grant.Hash] = grant
	return nil
}

// FindGrant implements WalletStore.
func (s *Store) FindGrant(_ context.Context, hash grantKey) (Grant, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	grant, ok := s.grants[hash]
	return grant, ok, nil
}

// EndReissue implements WalletStore.
func (s *Store) EndReissue(_ context.Context, recordID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.forgetData(func(g Grant) bool { return g.RecordID == recordID })
	return nil
}

func (s *Store) forgetData(which func(Grant) bool) {
	for hash, g := range s.grants {
		if which(g) {
			g.Sealed = nil
			s.grants[hash] = g
		}
	}
}

// reissuable tells whether a grant still has data for recordID.
func (s *Store) reissuable(recordID string) bool {
	for _, g := range s.grants {
		if g.RecordID == recordID && g.Sealed != nil {
			return true
		}
	}
	return false
}

// remove deletes a record and everything of it. The caller holds s.mu.
func (s *Store) remove(recordID string) {
	delete(s.byIssuerState, s.records[recordID].IssuerState)
	delete(s.records, recordID)
	delete(s.wallets, recordID)
	delete(s.activations, recordID)
	for hash, g := range s.grants {
		if g.RecordID == recordID {
			delete(s.grants, hash)
		}
	}
}

// RestoreData implements WalletStore.
func (s *Store) RestoreData(_ context.Context, recordID, data string) error {
	s.mutate(recordID, func(r *Record) { r.CredentialData = data })
	return nil
}
