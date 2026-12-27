package oidcserver

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"testing/synctest"
)

// The login takes the claims and deletes the verification session at once.
// Loading the page again still ends the login.
func TestLoginDeletesTheVerificationSessionWhenItReadsIt(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		b := newRetentionBridge(t)
		loginURL := b.start(t)
		u, err := url.Parse(loginURL)
		if err != nil {
			t.Fatal(err)
		}
		id, _ := b.storage.internalStore().getVerificationSession(u.Query().Get("id"))
		b.present(t, loginURL)
		if _, ok := b.sessions.FindVerification(id); !ok {
			t.Fatal("no session before the login reads it: this test would prove nothing")
		}
		code := b.finish(t, loginURL)
		if _, ok := b.sessions.FindVerification(id); ok {
			t.Error("the session is still in memory after the login read it")
		}
		b.get(t, loginURL, http.StatusFound)
		b.redeem(t, code)
	})
}

// The page reloads itself, and a person can have it in two tabs: each load ends
// the login, with one session. The race detector looks at the rest.
func TestLoadsOfTheLoginPageAtTheSameTime(t *testing.T) {
	b := newRetentionBridge(t)
	loginURL := b.start(t)
	b.present(t, loginURL)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			rec := httptest.NewRecorder()
			b.handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, loginURL, nil))
			if rec.Code != http.StatusSeeOther && rec.Code != http.StatusFound {
				t.Errorf("a load of the page = %d %s", rec.Code, rec.Body)
			}
		})
	}
	wg.Wait()
}
