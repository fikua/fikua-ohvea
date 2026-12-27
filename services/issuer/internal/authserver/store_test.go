package authserver

import (
	"testing"
	"time"
)

func TestParRequestIsShortLived(t *testing.T) {
	s := NewStore()
	s.StoreParRequest("uri-1", map[string]string{"client_id": "w"})
	if p, ok := s.PeekParRequest("uri-1"); !ok || p["client_id"] != "w" {
		t.Fatalf("peek = %v, %v", p, ok)
	}

	s.StoreParRequest("uri-2", nil)
	s.mu.Lock()
	e := s.parRequests["uri-2"]
	e.CreatedAt = time.Now().Add(-2 * parRequestTTL)
	s.parRequests["uri-2"] = e
	s.mu.Unlock()
	if _, ok := s.PeekParRequest("uri-2"); ok {
		t.Error("an expired request_uri must not be usable")
	}
}

func TestRevocationDenylistExpires(t *testing.T) {
	s := NewStore()
	s.RevokeTokensForCode("never-issued") // no token minted from it: nothing to revoke
	s.RecordIssuedJTI("code", "jti")
	s.RevokeTokensForCode("code")
	if !s.IsRevoked("jti") {
		t.Fatal("jti must be revoked")
	}
	s.mu.Lock()
	s.revokedJTIs["jti"] = time.Now().Add(-time.Second)
	s.mu.Unlock()
	if s.IsRevoked("jti") {
		t.Error("a denylist entry older than its retention is dropped")
	}
	if _, kept := s.revokedJTIs["jti"]; kept {
		t.Error("the expired entry must be deleted on read")
	}
}

func TestCheckIdentifiedRequiresALiveSessionForTheSameRequestURI(t *testing.T) {
	s := NewStore()
	params := map[string]string{"scope": "x"}
	cookie := s.MarkIdentified("uri-1", "rec-1", params)

	if id, p, ok := s.CheckIdentified(cookie, "uri-1"); !ok || id != "rec-1" || p["scope"] != "x" {
		t.Fatalf("= %q, %v, %v", id, p, ok)
	}
	if _, _, ok := s.CheckIdentified("", "uri-1"); ok {
		t.Error("no cookie is not identified")
	}
	if _, _, ok := s.CheckIdentified("unknown", "uri-1"); ok {
		t.Error("an unknown cookie is not identified")
	}
	if _, _, ok := s.CheckIdentified(cookie, "uri-2"); ok {
		t.Error("a cookie is bound to its own request_uri")
	}
	s.mu.Lock()
	e := s.identifiedSessions[cookie]
	e.CreatedAt = time.Now().Add(-2 * identifiedSessionTTL)
	s.identifiedSessions[cookie] = e
	s.mu.Unlock()
	if _, _, ok := s.CheckIdentified(cookie, "uri-1"); ok {
		t.Error("an expired identification is not identified")
	}
}

func TestIdentifyReplayExpires(t *testing.T) {
	s := NewStore()
	s.StoreIdentifyReplay("tok", "https://x/r")
	if r, ok := s.GetIdentifyReplay("tok"); !ok || r != "https://x/r" {
		t.Fatalf("= %q, %v", r, ok)
	}
	s.mu.Lock()
	s.identifyReplay["tok"] = identifyReplayEntry{Redirect: "https://x/r", Expiry: time.Now().Add(-time.Second)}
	s.mu.Unlock()
	if _, ok := s.GetIdentifyReplay("tok"); ok {
		t.Error("an expired replay entry is absent")
	}
	if _, ok := s.GetIdentifyReplay("unknown"); ok {
		t.Error("an unknown token has no replay")
	}
}

func TestPendingAuthLifecycle(t *testing.T) {
	s := NewStore()
	tok := s.StorePendingAuth(map[string]string{"k": "v"})
	for i := 0; i < 2; i++ {
		if p, ok := s.GetPendingAuth(tok); !ok || p["k"] != "v" {
			t.Fatal("a pending authorization can be read repeatedly")
		}
	}
	if _, ok := s.ConsumePendingAuth(tok); !ok {
		t.Fatal("consume")
	}
	if _, ok := s.ConsumePendingAuth(tok); ok {
		t.Error("consume is single-use")
	}
	if _, ok := s.GetPendingAuth(tok); ok {
		t.Error("a consumed session is gone")
	}
}

func TestABrowserSessionEnds(t *testing.T) {
	s := NewStore()
	token := s.StorePendingAuth(map[string]string{"k": "v"})
	if s.IsBrowser(token, "") {
		t.Error("a session without a browser is open to all")
	}
	s.BindBrowser(token, "secret")
	if !s.IsBrowser(token, "secret") || s.IsBrowser(token, "other") {
		t.Error("the browser is not checked")
	}
	entry := s.browsers[token]
	entry.Expiry = time.Now().Add(-time.Second)
	s.browsers[token] = entry
	if s.IsBrowser(token, "secret") {
		t.Error("the session does not end")
	}
	s.BindBrowser("next", "secret")
	if _, ok := s.GetPendingAuth(token); ok {
		t.Error("the data of an old session stays")
	}
}
