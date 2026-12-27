package httpapi_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/fikua/fikua-ohvea/internal/platform/health"
	"github.com/fikua/fikua-ohvea/services/registrar/data"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/register"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/sign"
)

const base = "https://registrar.example"

var now = time.Date(2027, 1, 15, 12, 34, 56, 0, time.UTC)

func server(t *testing.T) *httptest.Server {
	t.Helper()
	reg, err := register.Load(data.Register, base)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := sign.NewDev(reg.Registrar.Name, reg.Registrar.Identifier)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	httpapi.New(register.NewLive(reg), seal, nil, base, "https://explorer.example/", func() time.Time { return now }).Routes(mux, health.Handler("", nil))
	srv := httptest.NewServer(httpapi.WithCORS(mux))
	t.Cleanup(srv.Close)
	return srv
}

func get(t *testing.T, u string) (*http.Response, []byte) {
	t.Helper()
	resp, err := http.Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, body
}

type payload struct {
	Iss        string          `json:"iss"`
	Iat        int64           `json:"iat"`
	Data       json.RawMessage `json:"data"`
	Pagination *struct {
		NextCursor  string `json:"next_cursor"`
		HasNextPage bool   `json:"has_next_page"`
	} `json:"pagination"`
}

// signed gets path and verifies the answer with the key of /jwks.
func signed(t *testing.T, srv *httptest.Server, path string) payload {
	t.Helper()
	resp, body := get(t, srv.URL+path)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: %d %s", path, resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/jwt" {
		t.Errorf("content type %q", ct)
	}
	if jku := resp.Header.Get("x-jku-url"); jku != base+"/jwks" {
		t.Errorf("x-jku-url %q", jku)
	}
	_, raw := get(t, srv.URL+"/jwks")
	set, err := jwk.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.Verify(body, jws.WithKeySet(set))
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	var p payload
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatal(err)
	}
	if p.Iss != base || p.Iat != now.Truncate(time.Hour).Unix() {
		t.Errorf("iss %q, iat %d", p.Iss, p.Iat)
	}
	return p
}

func TestListPages(t *testing.T) {
	srv := server(t)
	seen, cursor := 0, ""
	for range 3 {
		p := signed(t, srv, "/wrp?limit=1&"+url.Values{"legalName": {"sandbox"}}.Encode()+cursor)
		var parties []json.RawMessage
		if err := json.Unmarshal(p.Data, &parties); err != nil || len(parties) != 1 {
			t.Fatalf("data %s", p.Data)
		}
		seen++
		if !p.Pagination.HasNextPage {
			break
		}
		cursor = "&cursor=" + p.Pagination.NextCursor
	}
	if seen != 3 {
		t.Errorf("%d pages", seen)
	}
}

func TestListWithoutMatches(t *testing.T) {
	if p := signed(t, server(t), "/wrp?isIntermediary=true"); string(p.Data) != "[]" || p.Pagination.HasNextPage {
		t.Errorf("data %s", p.Data)
	}
}

func TestPartyHidesThePostalAddress(t *testing.T) {
	srv := server(t)
	for _, path := range []string{"/wrp", "/wrp/NTRES-SANDBOXRP", "/wrp/NTRES-SANDBOXRP/services/demo-portal"} {
		p := signed(t, srv, path)
		if s := string(p.Data); strings.Contains(s, "postalAddress") || strings.Contains(s, "SIMULATION - no postal") {
			t.Errorf("%s publishes the postal address", path)
		}
		if !strings.Contains(string(p.Data), `"serviceIdentifier":"demo-portal"`) {
			t.Errorf("%s: %s", path, p.Data)
		}
	}
}

func TestCheckIntendedUse(t *testing.T) {
	srv := server(t)
	for query, want := range map[string]string{
		"identifier=NTRES-SANDBOXRP&claimPath=birthdate&credentialFormat=dc%2Bsd-jwt": "true",
		"identifier=NTRES-SANDBOXRP&claimPath=%5B%22birthdate%22%5D":                  "true",
		"identifier=NTRES-SANDBOXRP&claimPath=email":                                  "false",
		"identifier=NTRES-SANDBOXPID&credentialMeta=urn:eudi:pid:1":                   "false",
	} {
		if p := signed(t, srv, "/wrp/check-intended-use?"+query); string(p.Data) != `{"isRegistered":`+want+`}` {
			t.Errorf("%s: %s", query, p.Data)
		}
	}
}

func TestStatus(t *testing.T) {
	srv := server(t)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for path, want := range map[string]int{
		"/":                                     http.StatusFound,
		"/health":                               http.StatusOK,
		"/wrp/unknown":                          http.StatusNotFound,
		"/wrp/NTRES-SANDBOXRP/services/unknown": http.StatusNotFound,
		"/wrp/check-intended-use?identifier=unknown": http.StatusNotFound,
		"/wrp/check-intended-use":                    http.StatusBadRequest,
		"/wrp/check-intended-use?legalName=a":        http.StatusBadRequest,
		"/wrp/check-intended-use?claimPath=%5B":      http.StatusBadRequest,
		"/wrp?unknown=a":                             http.StatusBadRequest,
		"/wrp?identifier=":                           http.StatusBadRequest,
		"/wrp?identifier=a&identifier=b":             http.StatusBadRequest,
		"/wrp?identifier=%zz":                        http.StatusBadRequest,
		"/wrp?credentialFormat=dc+sd-jwt":            http.StatusBadRequest,
		"/wrp?isIntermediary=yes":                    http.StatusBadRequest,
		"/wrp?limit=0":                               http.StatusBadRequest,
		"/wrp?limit=101":                             http.StatusBadRequest,
		"/wrp?cursor=!":                              http.StatusBadRequest,
	} {
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("%s: %d, want %d", path, resp.StatusCode, want)
		}
		if resp.Header.Get("Access-Control-Allow-Origin") != "*" {
			t.Errorf("%s: no CORS", path)
		}
	}
	resp, err := http.Post(srv.URL+"/wrp", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", resp.StatusCode)
	}
}
