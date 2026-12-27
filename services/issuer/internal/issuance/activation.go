package issuance

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"math/big"
)

// ActivationTries is how many wrong codes close an offer.
const ActivationTries = 5

// newActivationCode is what the operator gives to the person after the identity
// check, by another channel than the offer: who only has the offer has nothing.
func newActivationCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1e8))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%08d", n), nil
}

func activationHash(recordID, code string) []byte {
	sum := sha256.Sum256([]byte(recordID + ":" + code))
	return sum[:]
}

// ActivationStore keeps the activation codes of the offers.
type ActivationStore interface {
	// SetActivation protects the offer of recordID with the code of hash.
	SetActivation(ctx context.Context, recordID string, hash []byte) error
	// TryActivation counts a try, and returns the hash and the tries so far,
	// this one included. A nil hash is an offer without code.
	TryActivation(ctx context.Context, recordID string) (hash []byte, tries int, err error)
}

// CheckActivation tells whether code opens the offer of recordID. After
// ActivationTries wrong ones it closes the offer, and left is 0.
func (a *AuthServerRecords) CheckActivation(ctx context.Context, recordID, code string) (ok bool, left int, err error) {
	hash, tries, err := a.records.TryActivation(ctx, recordID)
	if err != nil {
		return false, 0, err
	}
	left = max(ActivationTries-tries, 0)
	switch {
	case hash == nil:
		return true, left, nil
	case tries <= ActivationTries && subtle.ConstantTimeCompare(hash, activationHash(recordID, code)) == 1:
		return true, left, nil
	case left == 0:
		_, err = a.records.CloseOffer(recordID, statusOfferRejected)
	}
	return false, left, err
}

type activation struct {
	hash  []byte
	tries int
}

// SetActivation implements ActivationStore.
func (s *Store) SetActivation(_ context.Context, recordID string, hash []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.activations[recordID] = activation{hash: hash}
	return nil
}

// TryActivation implements ActivationStore.
func (s *Store) TryActivation(_ context.Context, recordID string) ([]byte, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.activations[recordID]
	a.tries++
	s.activations[recordID] = a
	return a.hash, a.tries, nil
}

// SetActivation implements ActivationStore.
func (s *PostgresStore) SetActivation(ctx context.Context, recordID string, hash []byte) error {
	_, err := s.db.ExecContext(ctx, `UPDATE issuance_records SET activation_hash = $2 WHERE id = $1`, recordID, hash)
	return err
}

// TryActivation implements ActivationStore.
func (s *PostgresStore) TryActivation(ctx context.Context, recordID string) (hash []byte, tries int, err error) {
	err = s.db.QueryRowContext(ctx, `
		UPDATE issuance_records SET activation_tries = activation_tries + 1 WHERE id = $1 AND activation_tries < 100
		RETURNING activation_hash, activation_tries`, recordID).Scan(&hash, &tries)
	return hash, tries, err
}
