package oidcserver

import (
	"runtime"
	"testing"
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
