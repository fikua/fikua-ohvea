package session

import (
	"testing"
	"time"
)

func TestRandomTokensAreUnique(t *testing.T) {
	if a, b := RandomToken(16), RandomToken(16); a == "" || a == b {
		t.Errorf("tokens %q and %q must be non-empty and distinct", a, b)
	}
	first, second := GenerateNonce(), GenerateNonce()
	if first == second {
		t.Error("nonces must be distinct")
	}
}

func TestNonceIsSingleUse(t *testing.T) {
	s := NewStore()
	n := GenerateNonce()
	if s.ValidateNonce(n) {
		t.Fatal("an unregistered nonce must not validate")
	}
	s.RegisterNonce(n)
	if !s.ValidateNonce(n) {
		t.Fatal("a registered nonce validates once")
	}
	if s.ValidateNonce(n) {
		t.Fatal("a nonce must not validate twice")
	}
}

func TestInvalidateNonce(t *testing.T) {
	s := NewStore()
	s.RegisterNonce("n")
	s.InvalidateNonce("n")
	if s.ValidateNonce("n") {
		t.Error("an invalidated nonce must not validate")
	}
	s.InvalidateNonce("never-registered") // a no-op, not a panic
}

func TestCredentialOffersAreReadableRepeatedly(t *testing.T) {
	s := NewStore()
	id := s.StoreCredentialOffer(`{"credential_issuer":"x"}`)
	for i := 0; i < 2; i++ {
		if got, ok := s.GetCredentialOffer(id); !ok || got != `{"credential_issuer":"x"}` {
			t.Fatalf("read %d = %q, %v", i, got, ok)
		}
	}
	if _, ok := s.GetCredentialOffer("unknown"); ok {
		t.Error("an unknown offer must not be found")
	}
}

func TestCredentialOffersExpire(t *testing.T) {
	s := NewStore()
	id := s.StoreCredentialOffer("{}")
	s.credentialOffers[id] = credentialOffer{json: "{}", createdAt: time.Now().Add(-CredentialOfferTTL - time.Second)}
	if _, ok := s.GetCredentialOffer(id); ok {
		t.Error("an expired offer must not be found")
	}
}
