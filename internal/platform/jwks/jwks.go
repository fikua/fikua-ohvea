// Package jwks holds the public keys an identity provider publishes (a
// JWK Set URL), for services that verify its tokens.
package jwks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
)

// keysTTL is how long a fetched key set is used before it is fetched again.
const keysTTL = 10 * time.Minute

// refetchGap is the shortest time between two fetches for an unknown key id:
// a token with a made-up kid must not turn the issuer into a load on Keycloak.
const refetchGap = 30 * time.Second

// maxJWKSBytes caps the key set response.
const maxJWKSBytes = 1 << 20

var (
	// ErrUnknownKey: the set has no key with that id.
	ErrUnknownKey = errors.New("jwks: unknown key id")
	// ErrNoKeys: the set could not be fetched.
	ErrNoKeys = errors.New("jwks: no keys of the identity provider")
)

// Source holds an identity provider's public keys. It fetches them on first use,
// after keysTTL, and when a token names a key it does not know (Keycloak
// rotates keys and creates a key on first use). It tries at most once per
// refetchGap, so neither a made-up kid nor a Keycloak outage turns every
// request into a fetch.
type Source struct {
	url    string
	client *http.Client
	now    func() time.Time

	mu        sync.Mutex
	set       jwk.Set
	fetched   time.Time // last successful fetch
	attempted time.Time // last fetch, successful or not
}

// New builds a Source for the JWK Set at url; nil client means
// http.DefaultClient. Nothing is fetched until the first Key.
func New(url string, client *http.Client) *Source {
	if client == nil {
		client = http.DefaultClient
	}
	return &Source{url: url, client: client, now: time.Now}
}

// SetClock replaces time.Now, for tests.
func (s *Source) SetClock(now func() time.Time) { s.now = now }

// Key returns the key with id kid.
func (s *Source) Key(ctx context.Context, kid string) (jwk.Key, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	stale := s.set == nil || now.Sub(s.fetched) > keysTTL
	if stale && s.mayFetch(now) {
		// A failed refresh keeps the old keys.
		s.refresh(ctx, now)
	}
	if s.set == nil {
		return nil, ErrNoKeys
	}
	if k, ok := s.set.LookupKeyID(kid); ok {
		return k, nil
	}
	if !s.mayFetch(now) {
		return nil, ErrUnknownKey
	}
	if !s.refresh(ctx, now) {
		return nil, ErrNoKeys
	}
	if k, ok := s.set.LookupKeyID(kid); ok {
		return k, nil
	}
	return nil, ErrUnknownKey
}

// refresh fetches the keys and logs a failure.
func (s *Source) refresh(ctx context.Context, now time.Time) bool {
	if err := s.fetch(ctx, now); err != nil {
		slog.WarnContext(ctx, "identity provider keys not fetched", telemetry.ErrorAttrs("jwks.fetch", err)...)
		return false
	}
	return true
}

func (s *Source) mayFetch(now time.Time) bool {
	return s.attempted.IsZero() || now.Sub(s.attempted) >= refetchGap
}

// fetch replaces the key set. On failure it keeps the old one.
func (s *Source) fetch(ctx context.Context, now time.Time) error {
	s.attempted = now
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.url, nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("jwks: fetch keys: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks: fetch keys: status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes))
	if err != nil {
		return fmt.Errorf("jwks: read keys: %w", err)
	}
	set, err := jwk.Parse(body)
	if err != nil {
		return fmt.Errorf("jwks: parse keys: %w", err)
	}
	s.set, s.fetched = set, now
	return nil
}
