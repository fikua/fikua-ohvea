package sdjwtverify

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/cert"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
)

const (
	testAudience = "x509_hash:test-verifier"
	testNonce    = "test-nonce"
)

// presentationWith builds a presentation that is valid in every respect but
// for the issuer JWT claims given, which are added to (or replace) its own.
func presentationWith(t *testing.T, extra map[string]any) string {
	t.Helper()
	issuerKey, holderKey := newKey(t), newKey(t)

	der, err := x509.CreateCertificate(rand.Reader, certTemplate(), certTemplate(), &issuerKey.PublicKey, issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	var chain cert.Chain
	if err := chain.AddString(base64.StdEncoding.EncodeToString(der)); err != nil {
		t.Fatal(err)
	}
	holderJWK, err := jwk.Import(holderKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	claims := map[string]any{
		"vct":    "urn:test:pid",
		"cnf":    map[string]any{"jwk": holderJWK},
		"status": map[string]any{"status_list": map[string]any{"idx": 7, "uri": "https://issuer.example/status"}},
	}
	for name, value := range extra {
		claims[name] = value
	}
	sdJWT := sign(t, issuerKey, map[string]any{jws.TypeKey: "dc+sd-jwt", jws.X509CertChainKey: &chain}, claims) + "~"

	sum := sha256.Sum256([]byte(sdJWT))
	return sdJWT + sign(t, holderKey, map[string]any{jws.TypeKey: "kb+jwt"}, map[string]any{
		"aud":     testAudience,
		"nonce":   testNonce,
		"iat":     time.Now().Unix(),
		"sd_hash": base64.RawURLEncoding.EncodeToString(sum[:]),
	})
}

func newKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func certTemplate() *x509.Certificate {
	return &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-issuer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
}

func sign(t *testing.T, key *ecdsa.PrivateKey, header, claims map[string]any) string {
	t.Helper()
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	headers := jws.NewHeaders()
	for name, value := range header {
		if err := headers.Set(name, value); err != nil {
			t.Fatal(err)
		}
	}
	signed, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(headers)))
	if err != nil {
		t.Fatal(err)
	}
	return string(signed)
}

func TestShortLived(t *testing.T) {
	in := func(d time.Duration) int64 { return time.Now().Add(d).Unix() }
	const year = 365 * 24 * time.Hour
	for name, tt := range map[string]struct {
		claims map[string]any
		want   bool
	}{
		"24 hours":          {map[string]any{"iat": in(-time.Hour), "exp": in(23 * time.Hour)}, true},
		"more":              {map[string]any{"iat": in(-time.Hour), "exp": in(23*time.Hour + time.Minute)}, false},
		"no iat":            {map[string]any{"exp": in(time.Hour)}, false},
		"no exp":            {map[string]any{"iat": in(0)}, false},
		"iat in the future": {map[string]any{"iat": in(year - time.Hour), "exp": in(year)}, false},
		"iat after exp":     {map[string]any{"iat": in(2 * year), "exp": in(year)}, false},
	} {
		result, err := VerifyWithStatus(presentationWith(t, tt.claims), testAudience, testNonce)
		if err != nil || result.ShortLived != tt.want {
			t.Errorf("%s: %t, %v", name, result.ShortLived, err)
		}
	}
}

func TestAStatusThatIsNotAnObjectIsNotAMissingOne(t *testing.T) {
	for _, status := range []any{"revoked", []any{1}, nil, map[string]any{}} {
		result, err := VerifyWithStatus(presentationWith(t, map[string]any{"status": status}), testAudience, testNonce)
		if err != nil || result.Status == nil || len(result.Status) != 0 {
			t.Errorf("%v: %v, %v", status, result.Status, err)
		}
	}
}

func TestCredentialValidityPeriod(t *testing.T) {
	in := func(d time.Duration) int64 { return time.Now().Add(d).Unix() }

	tests := []struct {
		name    string
		claims  map[string]any
		wantErr string // empty: the presentation is accepted
	}{
		{"no exp and no nbf", nil, ""},
		{"inside the period", map[string]any{"nbf": in(-time.Hour), "exp": in(time.Hour)}, ""},
		{"expired", map[string]any{"exp": in(-time.Hour)}, "credential is expired"},
		{"expired just outside the skew", map[string]any{"exp": in(-validitySkew - time.Minute)}, "credential is expired"},
		{"expired inside the skew", map[string]any{"exp": in(-validitySkew + time.Minute)}, ""},
		{"not yet valid", map[string]any{"nbf": in(time.Hour)}, "credential is not yet valid"},
		{"not yet valid just outside the skew", map[string]any{"nbf": in(validitySkew + time.Minute)}, "credential is not yet valid"},
		{"not yet valid inside the skew", map[string]any{"nbf": in(validitySkew - time.Minute)}, ""},
		{"fractional NumericDate", map[string]any{"exp": float64(in(-time.Hour)) + 0.5}, "credential is expired"},
		{"exp is not a number", map[string]any{"exp": "2999-01-01"}, "exp is not a NumericDate"},
		{"nbf is null", map[string]any{"nbf": nil}, "nbf is not a NumericDate"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := VerifyWithStatus(presentationWith(t, tt.claims), testAudience, testNonce)

			// Accepted or not, the caller needs the status reference: it
			// must fetch the status list in both cases (HAIP §7).
			if result.Status == nil {
				t.Error("the result carries no status claim")
			}
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("want the presentation accepted, got %v", err)
				}
				return
			}
			var rejection *Error
			if !errors.As(err, &rejection) || !strings.Contains(rejection.Reason, tt.wantErr) {
				t.Fatalf("want a rejection with %q, got %v", tt.wantErr, err)
			}
			if result.Claims != nil || result.HolderKey != nil {
				t.Error("a rejected presentation returned claims or a holder key")
			}
		})
	}
}
