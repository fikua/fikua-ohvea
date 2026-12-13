package operatorauth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

const (
	testIssuer   = "https://auth.example.test/realms/ohvea"
	testAudience = "https://issuer.example.test"
	testGroup    = "issuer-operators"
)

// realm is a fake identity provider: its signing keys and a JWKS endpoint.
type realm struct {
	t       *testing.T
	keys    map[string]jwk.Key // kid -> private key
	public  jwk.Set
	fetches atomic.Int32
	down    atomic.Bool
	server  *httptest.Server
}

func newRealm(t *testing.T) *realm {
	t.Helper()
	r := &realm{t: t, keys: map[string]jwk.Key{}, public: jwk.NewSet()}
	r.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		r.fetches.Add(1)
		if r.down.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(r.public)
	}))
	t.Cleanup(r.server.Close)
	r.addKey("k1")
	return r
}

func (r *realm) addKey(kid string) {
	r.t.Helper()
	raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		r.t.Fatal(err)
	}
	priv, err := jwk.Import(raw)
	if err != nil {
		r.t.Fatal(err)
	}
	_ = priv.Set(jwk.KeyIDKey, kid)
	_ = priv.Set(jwk.AlgorithmKey, jwa.ES256())
	pub, err := priv.PublicKey()
	if err != nil {
		r.t.Fatal(err)
	}
	r.keys[kid] = priv
	if err := r.public.AddKey(pub); err != nil {
		r.t.Fatal(err)
	}
}

// claims are the claims of a valid operator token; a test changes one.
func validClaims() map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":    testIssuer,
		"aud":    []string{testAudience, "account"},
		"sub":    "8b1c-operator",
		"typ":    "Bearer",
		"iat":    now.Unix(),
		"exp":    now.Add(5 * time.Minute).Unix(),
		"groups": []string{"other", testGroup},
	}
}

func (r *realm) token(kid string, claims map[string]any) string {
	r.t.Helper()
	tok := jwt.New()
	for k, v := range claims {
		if err := tok.Set(k, v); err != nil {
			r.t.Fatal(err)
		}
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), r.keys[kid]))
	if err != nil {
		r.t.Fatal(err)
	}
	return string(signed)
}

func (r *realm) guard() *Guard {
	return New(Config{Issuer: testIssuer, Audience: testAudience, Group: testGroup, JWKSURL: r.server.URL})
}

// call runs one request through g and returns the response and whether
// the protected handler ran, with the operator it saw.
func call(g *Guard, authorization string) (*httptest.ResponseRecorder, *Operator) {
	var seen *Operator
	h := g.Wrap(func(w http.ResponseWriter, r *http.Request) {
		op, ok := FromContext(r.Context())
		if ok {
			seen = &op
		}
		w.WriteHeader(http.StatusNoContent)
	})
	req := httptest.NewRequest(http.MethodGet, "/oid4vci/v1/issuance", nil)
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec, seen
}

func TestValidOperatorTokenPasses(t *testing.T) {
	r := newRealm(t)
	rec, op := call(r.guard(), "Bearer "+r.token("k1", validClaims()))
	if rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204: %s", rec.Code, rec.Body)
	}
	if op == nil || op.Subject != "8b1c-operator" {
		t.Fatalf("operator in context = %+v", op)
	}
}

func TestRefusedTokens(t *testing.T) {
	r := newRealm(t)
	with := func(key string, value any) string {
		c := validClaims()
		if value == nil {
			delete(c, key)
		} else {
			c[key] = value
		}
		return "Bearer " + r.token("k1", c)
	}
	cases := []struct {
		name          string
		authorization string
		status        int
		challenge     string
	}{
		{"no header", "", 401, "Bearer"},
		{"basic scheme", "Basic dXNlcjpwYXNz", 401, "Bearer"},
		{"empty bearer", "Bearer ", 401, "Bearer"},
		{"not a JWT", "Bearer abc", 401, `Bearer error="invalid_token"`},
		{"other issuer", with("iss", "https://auth.example.test/realms/other"), 401, `Bearer error="invalid_token"`},
		{"other audience", with("aud", []string{"account"}), 401, `Bearer error="invalid_token"`},
		{"expired", with("exp", time.Now().Add(-time.Hour).Unix()), 401, `Bearer error="invalid_token"`},
		{"ID token", with("typ", "ID"), 401, `Bearer error="invalid_token"`},
		{"no subject", with("sub", nil), 401, `Bearer error="invalid_token"`},
		{"not an operator", with("groups", []string{"other"}), 403, `Bearer error="insufficient_scope"`},
		{"no groups", with("groups", nil), 403, `Bearer error="insufficient_scope"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec, op := call(r.guard(), tc.authorization)
			if rec.Code != tc.status {
				t.Fatalf("status = %d, want %d: %s", rec.Code, tc.status, rec.Body)
			}
			if got := rec.Header().Get("WWW-Authenticate"); got != tc.challenge {
				t.Fatalf("WWW-Authenticate = %q, want %q", got, tc.challenge)
			}
			if op != nil {
				t.Fatal("the protected handler ran")
			}
		})
	}
}

func TestOnlyES256(t *testing.T) {
	r := newRealm(t)
	raw, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := jwk.Import(raw)
	_ = priv.Set(jwk.KeyIDKey, "k1")
	tok := jwt.New()
	for k, v := range validClaims() {
		_ = tok.Set(k, v)
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256(), priv))
	if err != nil {
		t.Fatal(err)
	}
	if rec, _ := call(r.guard(), "Bearer "+string(signed)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestTokenSignedByAnotherKeyIsRefused(t *testing.T) {
	r := newRealm(t)
	other := newRealm(t) // same kid k1, another key
	if rec, _ := call(r.guard(), "Bearer "+other.token("k1", validClaims())); rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

func TestNewKeyIsFetchedAfterTheGap(t *testing.T) {
	r := newRealm(t)
	g := r.guard()
	clock := time.Now()
	g.keys.SetClock(func() time.Time { return clock })

	if rec, _ := call(g, "Bearer "+r.token("k1", validClaims())); rec.Code != http.StatusNoContent {
		t.Fatalf("first call: status = %d", rec.Code)
	}
	r.addKey("k2") // Keycloak rotates its key
	if rec, _ := call(g, "Bearer "+r.token("k2", validClaims())); rec.Code != http.StatusUnauthorized {
		t.Fatalf("inside the gap: status = %d, want 401", rec.Code)
	}
	if n := r.fetches.Load(); n != 1 {
		t.Fatalf("fetches inside the gap = %d, want 1", n)
	}
	clock = clock.Add(30 * time.Second)
	if rec, _ := call(g, "Bearer "+r.token("k2", validClaims())); rec.Code != http.StatusNoContent {
		t.Fatalf("after the gap: status = %d, want 204", rec.Code)
	}
}

func TestIdentityProviderDown(t *testing.T) {
	r := newRealm(t)
	r.down.Store(true)
	g := r.guard()
	rec, _ := call(g, "Bearer "+r.token("k1", validClaims()))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503", rec.Code)
	}
	// Inside the gap, no new fetch.
	call(g, "Bearer "+r.token("k1", validClaims()))
	if n := r.fetches.Load(); n != 1 {
		t.Fatalf("fetches = %d, want 1", n)
	}
}

func TestKeysKeptWhenRefreshFails(t *testing.T) {
	r := newRealm(t)
	g := r.guard()
	clock := time.Now()
	g.keys.SetClock(func() time.Time { return clock })
	call(g, "Bearer "+r.token("k1", validClaims()))

	r.down.Store(true)
	clock = clock.Add(10*time.Minute + time.Second)
	if rec, _ := call(g, "Bearer "+r.token("k1", validClaims())); rec.Code != http.StatusNoContent {
		t.Fatalf("status = %d, want 204 with the old keys", rec.Code)
	}
}

func TestClosedRefusesEverything(t *testing.T) {
	ran := false
	rec := httptest.NewRecorder()
	Closed(func(http.ResponseWriter, *http.Request) { ran = true })(rec, httptest.NewRequest(http.MethodPost, "/", nil))
	if rec.Code != http.StatusServiceUnavailable || ran {
		t.Fatalf("status = %d, ran = %v", rec.Code, ran)
	}
}
