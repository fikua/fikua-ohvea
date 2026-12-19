// Package session holds this issuer's ephemeral protocol state: the
// single-use nonces its Nonce Endpoint hands out, and credential offers
// stored for by-reference retrieval. In-memory only.
//
// The OAuth2 authorization server's own state (PAR requests, authorization
// codes, pending identifications, revoked tokens) lives in
// internal/authserver. Access tokens are not stored anywhere: they are
// self-contained RFC 9068 JWTs this issuer verifies in-process (see
// internal/accesstoken).
package session

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
	"time"
)

// Store is the in-memory session store.
type Store struct {
	mu               sync.Mutex
	nonces           map[string]struct{}
	credentialOffers map[string]credentialOffer
}

// CredentialOfferTTL is how long a credential offer can be read and
// accepted: enough to scan it, short enough that a copy of it soon has no
// use.
const CredentialOfferTTL = 15 * time.Minute

type credentialOffer struct {
	json      string
	createdAt time.Time
}

// NewStore builds an empty Store.
func NewStore() *Store {
	return &Store{
		nonces:           make(map[string]struct{}),
		credentialOffers: make(map[string]credentialOffer),
	}
}

// RandomToken returns a base64url, no-padding random token of n bytes.
func RandomToken(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

// GenerateNonce returns a fresh 32-byte random nonce candidate. It is not
// registered until passed to RegisterNonce.
func GenerateNonce() string {
	return RandomToken(32)
}

// RegisterNonce adds nonce to the single-use nonce store.
func (s *Store) RegisterNonce(nonce string) {
	s.mu.Lock()
	s.nonces[nonce] = struct{}{}
	s.mu.Unlock()
}

// ValidateNonce reports whether nonce is registered, consuming it
// (single-use) on success.
func (s *Store) ValidateNonce(nonce string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.nonces[nonce]
	if ok {
		delete(s.nonces, nonce)
	}
	return ok
}

// InvalidateNonce removes nonce from the store, if present. A no-op if
// it's already absent — which is the normal case for a c_nonce that came
// in on an access token rather than from the Nonce Endpoint, since this
// issuer never registered that one.
func (s *Store) InvalidateNonce(nonce string) {
	s.mu.Lock()
	delete(s.nonces, nonce)
	s.mu.Unlock()
}

// StoreCredentialOffer stores offerJSON under a fresh offer id, for
// by-reference credential offers (credential_offer_uri).
func (s *Store) StoreCredentialOffer(offerJSON string) string {
	id := RandomToken(16)
	s.mu.Lock()
	s.credentialOffers[id] = credentialOffer{json: offerJSON, createdAt: time.Now()}
	s.mu.Unlock()
	return id
}

// GetCredentialOffer is a non-destructive lookup of a stored offer's JSON
// — non-destructive because a wallet may legitimately retry the GET
// (e.g. after a network hiccup) before ever using the offer. An offer
// older than CredentialOfferTTL is dropped.
func (s *Store) GetCredentialOffer(id string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	offer, ok := s.credentialOffers[id]
	if ok && time.Since(offer.createdAt) > CredentialOfferTTL {
		delete(s.credentialOffers, id)
		return "", false
	}
	return offer.json, ok
}
