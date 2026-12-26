package oidcserver

import (
	"runtime"
	"testing"
	"testing/synctest"
	"time"
	"weak"
)

// A finished login is deleted at once (op calls DeleteAuthRequest). Its
// expiry timer must not keep the claims in memory until it runs.
func TestDeletedAuthRequestIsNotHeldByItsTimer(t *testing.T) {
	s := newStore()
	ref := func() weak.Pointer[authRequest] {
		req := &authRequest{id: "req-1", claims: map[string]any{"family_name": "Test"}}
		s.putAuthRequest(req)
		return weak.Make(req)
	}()
	s.deleteAuthRequest("req-1")
	for range 50 {
		runtime.GC()
		if ref.Value() == nil {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("the request is still in memory after its deletion")
}

// The timers must not delete an entry that is still valid.
func TestCodeAndRefreshTokenLastUntilTheirLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := newStore()
		s.putAuthCode("code", "req-1")
		s.putRefreshToken("token", "subject", "client", nil)

		time.Sleep(authCodeTTL - time.Second)
		if id, ok := s.consumeAuthCode("code"); !ok || id != "req-1" {
			t.Errorf("code refused before its limit: id = %q, ok = %v", id, ok)
		}
		time.Sleep(refreshTokenTTL - authCodeTTL)
		if _, ok := s.getRefreshToken("token"); !ok {
			t.Error("refresh token refused before its limit")
		}
	})
}

func TestRotatedRefreshTokenIsRefused(t *testing.T) {
	storage := NewStorage(nil, nil, "")
	req := &authRequest{id: "req-1", clientID: "client", subject: "subject"}
	_, first, _, err := storage.CreateAccessAndRefreshTokens(t.Context(), req, "")
	if err != nil {
		t.Fatal(err)
	}
	_, second, _, err := storage.CreateAccessAndRefreshTokens(t.Context(), req, first)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := storage.TokenRequestByRefreshToken(t.Context(), first); err == nil {
		t.Error("the replaced refresh token still works")
	}
	if _, err := storage.TokenRequestByRefreshToken(t.Context(), second); err != nil {
		t.Errorf("the new refresh token is refused: %v", err)
	}
}
