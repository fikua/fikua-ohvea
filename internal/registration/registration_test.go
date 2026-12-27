package registration

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func jwt(t *testing.T, claims map[string]any) string {
	t.Helper()
	b, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return "e30." + base64.RawURLEncoding.EncodeToString(b) + ".c2ln"
}

func TestSource(t *testing.T) {
	now := time.Now()
	status, calls, path := http.StatusOK, 0, ""
	raw := jwt(t, map[string]any{"sub": "NTRES-X", "intended_use_id": "sign-in", "exp": now.Add(24 * time.Hour).Unix(),
		"credentials": []any{map[string]any{"format": "mso_mdoc", "meta": map[string]any{"doctype_value": "d"}}}})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		path = r.URL.String()
		w.WriteHeader(status)
		_, _ = w.Write([]byte(raw + "\n"))
	}))
	defer srv.Close()

	s := NewSource(srv.Client(), srv.URL+"/", "NTRES-X", "portal", "sign-in")
	s.now = func() time.Time { return now }
	get := func() (Certificate, error) { return s.Get(context.Background()) }

	cert, err := get()
	if err != nil || cert.Subject != "NTRES-X" || cert.Raw != raw || cert.Credentials[0].Types()[0] != "d" {
		t.Fatalf("got %+v, %v", cert, err)
	}
	if path != "/wrp/NTRES-X/services/portal/registration-certificate?intendedUseIdentifier=sign-in" {
		t.Errorf("asked for %s", path)
	}
	if _, _ = get(); calls != 1 {
		t.Errorf("%d downloads, want 1", calls)
	}

	// The registrar is down: the last one is good until it expires.
	status, now = http.StatusBadGateway, now.Add(2*time.Hour)
	if _, err := get(); err != nil {
		t.Errorf("with the registrar down: %v", err)
	}
	now = now.Add(23 * time.Hour)
	if _, err := get(); err == nil {
		t.Error("an expired certificate is returned")
	}

	// Not registered any more: at once.
	status, now = http.StatusOK, now.Add(-22*time.Hour)
	s.next = time.Time{}
	if _, err := get(); err != nil {
		t.Fatal(err)
	}
	status, now = http.StatusNotFound, now.Add(refreshAfter)
	if _, err := get(); !errors.Is(err, ErrNotRegistered) {
		t.Errorf("err = %v, want ErrNotRegistered", err)
	}
}

func TestParseRefuses(t *testing.T) {
	for _, raw := range []string{"", "a.b", "a.%%.c", "a.bm8.c"} {
		if _, err := parse(raw); err == nil {
			t.Errorf("%q is accepted", raw)
		}
	}
}
