package accesstoken_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"

	fikuacrypto "github.com/fikua/fikua-ohvea/services/issuer/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

// forge signs claims with the AS key as an access token with the given typ,
// so a test can shape tokens the Minter would never produce.
func forge(t *testing.T, key *fikuacrypto.SigningKey, typ string, claims map[string]any) string {
	t.Helper()
	h := jws.NewHeaders()
	_ = h.Set(jws.TypeKey, typ)
	_ = h.Set(jws.KeyIDKey, key.KID())
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), key.Signer(), jws.WithProtectedHeaders(h)))
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func validClaims() map[string]any {
	return map[string]any{
		"iss": issuerURL, "aud": issuerURL, "sub": "wallet-1", "jti": "jti-1",
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
		"cnf":                map[string]any{"jkt": "thumb"},
		"issuance_record_id": "rec-1",
	}
}

func claimsWith(mod func(map[string]any)) map[string]any {
	c := validClaims()
	mod(c)
	return c
}

func TestVerify_AcceptsAForgedTokenWithValidClaims(t *testing.T) {
	// Guards the forge helper: every rejection below is due to the one
	// claim it changes, not to the helper itself.
	key := testASKey(t)
	for _, typ := range []string{"at+jwt", "application/at+jwt"} {
		claims, err := newVerifier(t, key, revoked{}).Verify(forge(t, key, typ, validClaims()))
		if err != nil || claims.JKT != "thumb" || claims.JTI != "jti-1" {
			t.Errorf("typ %q: %+v, %v", typ, claims, err)
		}
	}
}

func TestVerify_RejectsEveryOtherShapeAsInvalidToken(t *testing.T) {
	key := testASKey(t)
	v := newVerifier(t, key, revoked{"revoked-jti": true})

	for _, tc := range []struct {
		name  string
		token string
		want  string
	}{
		{"not a JWT", "garbage", "Invalid access token"},
		{"wrong typ", forge(t, key, "JWT", validClaims()), "typ must be at+jwt"},
		{"expired", forge(t, key, "at+jwt", claimsWith(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() })), "Invalid access token"},
		{"wrong issuer", forge(t, key, "at+jwt", claimsWith(func(c map[string]any) { c["iss"] = "https://other.test" })), "Invalid access token"},
		{"no jti", forge(t, key, "at+jwt", claimsWith(func(c map[string]any) { delete(c, "jti") })), "Invalid access token"},
		{"revoked", forge(t, key, "at+jwt", claimsWith(func(c map[string]any) { c["jti"] = "revoked-jti" })), "revoked"},
		{"no cnf", forge(t, key, "at+jwt", claimsWith(func(c map[string]any) { delete(c, "cnf") })), "not DPoP-bound"},
		{"cnf without jkt", forge(t, key, "at+jwt", claimsWith(func(c map[string]any) { c["cnf"] = map[string]any{} })), "not DPoP-bound"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := v.Verify(tc.token)
			exc, ok := err.(*oauth2.Exception)
			if !ok || exc.HTTPStatus != 401 || exc.Err.Code != oauth2.InvalidToken || !strings.Contains(exc.Err.Description, tc.want) {
				t.Fatalf("error = %v, want 401 invalid_token mentioning %q", err, tc.want)
			}
		})
	}
}
