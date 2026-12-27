package cscclient_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	cscclient "github.com/fikua/fikua-ohvea/pkg/cscclient"
)

// restartingDSS fails the first calls to signHash with status (0: it cuts the
// connection), and counts the authorizations: a SAD is for one signature.
func restartingDSS(t *testing.T, status int, failures int32) (client *cscclient.Client, authorized, signed *atomic.Int32) {
	t.Helper()
	authorized, signed = &atomic.Int32{}, &atomic.Int32{}
	answer := func(w http.ResponseWriter, body map[string]any) { _ = json.NewEncoder(w).Encode(body) }
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, map[string]any{"access_token": "token", "expires_in": 300})
	})
	mux.HandleFunc("POST /csc/v2/credentials/authorize", func(w http.ResponseWriter, _ *http.Request) {
		answer(w, map[string]any{"SAD": string('a' + rune(authorized.Add(1)))})
	})
	mux.HandleFunc("POST /csc/v2/signatures/signHash", func(w http.ResponseWriter, r *http.Request) {
		n := signed.Add(1)
		var body struct{ SAD string }
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body.SAD != string('a'+rune(n)) {
			t.Errorf("signature %d with the SAD %q, which is not its own", n, body.SAD)
		}
		switch {
		case n > failures:
			answer(w, map[string]any{"signatures": []string{"c2ln"}})
		case status == 0:
			panic(http.ErrAbortHandler)
		case status < 500 && status != 404: // the DSS itself refuses
			w.WriteHeader(status)
			answer(w, map[string]any{"error": "invalid_request"})
		default:
			w.WriteHeader(status)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return cscclient.New(cscclient.Config{BaseURL: srv.URL, RetryFor: 2 * time.Second}), authorized, signed
}

func TestAShortRestartOfTheDSSDoesNotLoseTheSignature(t *testing.T) {
	for _, status := range []int{0, 404, 502, 503, 504} {
		client, authorized, signed := restartingDSS(t, status, 2)
		got, err := client.SignHash(context.Background(), []byte("hash"), "oid")
		if err != nil || string(got) != "sig" {
			t.Errorf("%d: %q, %v", status, got, err)
		}
		if signed.Load() != 3 || authorized.Load() != 3 {
			t.Errorf("%d: %d signatures, %d authorizations, want 3 and 3", status, signed.Load(), authorized.Load())
		}
	}
}

func TestARefusalIsNotTriedAgain(t *testing.T) {
	for _, status := range []int{400, 401, 403, 409, 500} {
		client, _, signed := restartingDSS(t, status, 100)
		if _, err := client.SignHash(context.Background(), []byte("hash"), "oid"); err == nil {
			t.Errorf("%d: no error", status)
		}
		if signed.Load() != 1 {
			t.Errorf("%d: %d calls, want 1", status, signed.Load())
		}
	}
}

func TestTheRetryEnds(t *testing.T) {
	client, _, _ := restartingDSS(t, 503, 100)
	start := time.Now()
	if _, err := client.SignHash(context.Background(), []byte("hash"), "oid"); err == nil {
		t.Error("no error after the limit")
	}
	if took := time.Since(start); took < time.Second || took > 4*time.Second {
		t.Errorf("it took %s, want about the limit of 2s", took)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start = time.Now()
	if _, err := client.SignHash(ctx, []byte("hash"), "oid"); err == nil {
		t.Error("no error when the caller gives up")
	}
	if took := time.Since(start); took > time.Second {
		t.Errorf("it took %s after the caller gave up", took)
	}
}

// The 404 of the DSS itself, unlike the one of its proxy, is a refusal.
func TestA404OfTheDSSIsNotTriedAgain(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls++
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found"}`))
	}))
	defer srv.Close()
	client := cscclient.New(cscclient.Config{BaseURL: srv.URL, RetryFor: 2 * time.Second})
	if _, err := client.SignHash(context.Background(), []byte("hash"), "oid"); err == nil || calls != 1 {
		t.Errorf("%d calls, %v, want 1 call and an error", calls, err)
	}
}

// Every operation that the services use is tried again, not only SignHash.
func TestTheOtherOperationsAreTriedAgain(t *testing.T) {
	for name, operation := range map[string]func(*cscclient.Client) error{
		"CredentialInfo": func(c *cscclient.Client) error { _, err := c.CredentialInfo(context.Background()); return err },
		"SignDoc": func(c *cscclient.Client) error {
			_, err := c.SignDoc(context.Background(), []byte("{}"), cscclient.FormatJAdES)
			return err
		},
	} {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if calls++; calls == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"t","expires_in":300,"SAD":"s","DocumentWithSignature":["e30="]}`))
		}))
		if err := operation(cscclient.New(cscclient.Config{BaseURL: srv.URL, RetryFor: 2 * time.Second})); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		srv.Close()
	}
}
