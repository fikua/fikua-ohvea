package pidaccess

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/fikua/fikua-ohvea/internal/platform/jwks"
	"github.com/fikua/fikua-ohvea/internal/platform/oidcsession"
	"github.com/fikua/fikua-ohvea/services/demo/internal/config"
	"github.com/fikua/fikua-ohvea/services/demo/internal/usecase"
)

const issuer = "https://auth.example.test/realms/ohvea"

type realm struct {
	key jwk.Key
	srv *httptest.Server
}

func newRealm(t *testing.T) *realm {
	t.Helper()
	raw, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, _ := jwk.Import(raw)
	_ = key.Set(jwk.KeyIDKey, "k1")
	r := &realm{key: key}
	r.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		pub, _ := key.PublicKey()
		set := jwk.NewSet()
		_ = set.AddKey(pub)
		_ = json.NewEncoder(w).Encode(set)
	}))
	t.Cleanup(r.srv.Close)
	return r
}

func (r *realm) idToken(t *testing.T, extra map[string]any) string {
	t.Helper()
	tok := jwt.New()
	now := time.Now()
	claims := map[string]any{"iss": issuer, "aud": "ohvea-demo", "sub": "user-1", "nonce": "n1",
		"iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()}
	for k, v := range extra {
		claims[k] = v
	}
	for k, v := range claims {
		_ = tok.Set(k, v)
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256(), r.key))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

func (r *realm) verifier() oidcsession.IDTokenVerifier {
	return oidcsession.IDTokenVerifier{Issuer: issuer, ClientID: "ohvea-demo", Keys: jwks.New(r.srv.URL, nil)}
}

func TestAcceptKeepsOnlyTheShownClaims(t *testing.T) {
	r := newRealm(t)
	tok := r.idToken(t, map[string]any{"identity_provider": IdentityProvider, "given_name": "Erika",
		"family_name": "Mustermann", "birthdate": "1984-01-26", "email": "erika@example.test"})
	id, err := accept(context.Background(), r.verifier(), oidcsession.Tokens{IDToken: tok, Nonce: "n1"})
	if err != nil {
		t.Fatal(err)
	}
	if id.Subject != "user-1" || id.Name != "Erika Mustermann" || len(id.Claims) != 3 || id.Claims["birthdate"] != "1984-01-26" {
		t.Fatalf("identity = %+v", id)
	}
}

func TestAcceptRefusesASignInWithoutTheWallet(t *testing.T) {
	r := newRealm(t)
	for name, extra := range map[string]map[string]any{
		"password":       {},
		"other provider": {"identity_provider": "google"},
	} {
		_, err := accept(context.Background(), r.verifier(), oidcsession.Tokens{IDToken: r.idToken(t, extra), Nonce: "n1"})
		var refusal *oidcsession.Refusal
		if !errors.As(err, &refusal) || refusal.Reason != "wallet_required" {
			t.Errorf("%s: %v", name, err)
		}
		if code, client := classify(err); code != "wallet_required" || !client {
			t.Errorf("%s classified %s %v", name, code, client)
		}
	}
}

func TestAcceptRefusesABadIDToken(t *testing.T) {
	r := newRealm(t)
	tok := r.idToken(t, map[string]any{"identity_provider": IdentityProvider})
	_, err := accept(context.Background(), r.verifier(), oidcsession.Tokens{IDToken: tok, Nonce: "other"})
	if err == nil {
		t.Fatal("wrong nonce accepted")
	}
	if code, client := classify(err); code != "invalid_id_token" || client {
		t.Errorf("classified %s %v", code, client)
	}
}

func TestNewRegistersTheCaseRoutes(t *testing.T) {
	env := usecase.Env{Config: config.Config{
		BaseURL: "https://demo-api.example.test", FrontURL: "https://demo.example.test",
		OIDC:       config.OIDC{Issuer: issuer, TokenURL: issuer + "/token", ClientID: "ohvea-demo", ClientSecret: "s"},
		SessionKey: make([]byte, 32),
	}, Keys: jwks.New("http://127.0.0.1:1", nil)}
	c, err := New(env)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	c.Routes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/cases/pid-access/auth/login", nil))
	loc := rec.Header().Get("Location")
	if c.ID() != ID || rec.Code != http.StatusFound || !contains(loc, "kc_idp_hint=eudi-wallet") ||
		!contains(loc, "redirect_uri=https%3A%2F%2Fdemo-api.example.test%2Fcases%2Fpid-access%2Fauth%2Fcallback") {
		t.Fatalf("login = %d %s", rec.Code, loc)
	}
}

func contains(s, sub string) bool { return strings.Contains(s, sub) }
