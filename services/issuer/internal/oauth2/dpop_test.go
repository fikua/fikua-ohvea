package oauth2_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2/oauth2test"
)

func TestJTIStoreRejectsReplay(t *testing.T) {
	s := oauth2.NewJTIStore()
	if !s.Accept("a") || s.Accept("a") || !s.Accept("b") {
		t.Fatal("a jti is accepted once and only once")
	}
}

func TestJTIStoreEvictsWhenFull(t *testing.T) {
	s := oauth2.NewJTIStore()
	for i := 0; i < 10_000; i++ {
		if !s.Accept("jti-" + strconv.Itoa(i)) {
			t.Fatalf("jti %d rejected before the store was full", i)
		}
	}
	// One more forces the bounded eviction; the store keeps working.
	if !s.Accept("overflow") || s.Accept("overflow") {
		t.Fatal("the store must keep accepting and detecting replays after eviction")
	}
}

func TestSingleDPoPHeader(t *testing.T) {
	if v, err := oauth2.SingleDPoPHeader(nil); v != "" || err != nil {
		t.Errorf("absent header = %q, %v", v, err)
	}
	if v, err := oauth2.SingleDPoPHeader([]string{"proof"}); v != "proof" || err != nil {
		t.Errorf("one header = %q, %v", v, err)
	}
	_, err := oauth2.SingleDPoPHeader([]string{"a", "b"})
	assertOAuthError(t, err, 400, oauth2.InvalidRequest)
}

func assertOAuthError(t *testing.T, err error, status int, code string) {
	t.Helper()
	exc, ok := err.(*oauth2.Exception)
	if !ok {
		t.Fatalf("error = %v (%T), want *oauth2.Exception", err, err)
	}
	if exc.HTTPStatus != status || exc.Err.Code != code {
		t.Fatalf("error = %d %s (%s), want %d %s", exc.HTTPStatus, exc.Err.Code, exc.Err.Description, status, code)
	}
}

func TestValidateDPoPProofAcceptsAValidProof(t *testing.T) {
	key := oauth2test.NewKey(t)
	got, err := oauth2.ValidateDPoPProof(oauth2test.DPoPProof(t, key, "POST", parURL), "POST", parURL, "", oauth2.NewJTIStore())
	if err != nil {
		t.Fatal(err)
	}
	want, _ := oauth2.DPoPThumbprint(oauth2test.PublicJWK(t, key))
	if have, _ := oauth2.DPoPThumbprint(got); have != want {
		t.Errorf("returned key thumbprint %s, want %s", have, want)
	}
}

func TestValidateDPoPProofHTMIsCaseInsensitiveAndHTUIgnoresQuery(t *testing.T) {
	key := oauth2test.NewKey(t)
	proof := oauth2test.SignJWT(t, oauth2test.Opts{Typ: "dpop+jwt", JWK: oauth2test.PublicJWK(t, key), Signer: key},
		oauth2test.DPoPClaims("post", parURL+"?a=b#frag"))
	if _, err := oauth2.ValidateDPoPProof(proof, "POST", parURL, "", oauth2.NewJTIStore()); err != nil {
		t.Fatal(err)
	}
}

func TestValidateDPoPProofRejects(t *testing.T) {
	key := oauth2test.NewKey(t)
	other := oauth2test.NewKey(t)
	pub := oauth2test.PublicJWK(t, key)
	privJWK, err := jwk.Import(key)
	if err != nil {
		t.Fatal(err)
	}
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384JWK, _ := jwk.Import(p384.Public())

	valid := func() oauth2test.Opts { return oauth2test.Opts{Typ: "dpop+jwt", JWK: pub, Signer: key} }
	with := func(mod func(*oauth2test.Opts), claims map[string]any) string {
		o := valid()
		mod(&o)
		return oauth2test.SignJWT(t, o, claims)
	}
	noMod := func(*oauth2test.Opts) {}
	good := func() map[string]any { return oauth2test.DPoPClaims("POST", parURL) }
	without := func(name string) map[string]any {
		c := good()
		delete(c, name)
		return c
	}
	claim := func(name string, v any) map[string]any {
		c := good()
		c[name] = v
		return c
	}
	atoken := "the-access-token"

	for _, tc := range []struct {
		name  string
		proof string
		ath   string
		want  string
	}{
		{"missing", "", "", "Missing DPoP proof"},
		{"not a JWT", "garbage", "", "Invalid DPoP proof"},
		{"wrong typ", with(func(o *oauth2test.Opts) { o.Typ = "JWT" }, good()), "", "typ must be dpop+jwt"},
		{"no jwk header", with(func(o *oauth2test.Opts) { o.JWK = nil }, good()), "", "must contain jwk header"},
		{"private key in jwk", with(func(o *oauth2test.Opts) { o.JWK = privJWK }, good()), "", "must not contain a private key"},
		{"not ES256", oauth2test.SignJWT(t, oauth2test.Opts{Typ: "dpop+jwt", JWK: p384JWK, Signer: p384, Alg: jwa.ES384()}, good()), "", "must use ES256"},
		{"signature by another key", with(func(o *oauth2test.Opts) { o.Signer = other }, good()), "", "signature invalid"},
		{"htm mismatch", with(noMod, claim("htm", "GET")), "", "htm mismatch"},
		{"htu mismatch", with(noMod, claim("htu", testBaseURL+"/oid4vci/v1/token")), "", "htu mismatch"},
		{"htu unparseable", with(noMod, claim("htu", "http://a/%zz")), "", "htu mismatch"},
		{"no iat", with(noMod, without("iat")), "", "expired"},
		{"iat too old", with(noMod, claim("iat", time.Now().Add(-time.Hour).Unix())), "", "expired"},
		{"iat in the future", with(noMod, claim("iat", time.Now().Add(time.Hour).Unix())), "", "expired"},
		{"no jti", with(noMod, without("jti")), "", "jti replay"},
		{"ath mismatch", with(noMod, claim("ath", "wrong")), oauth2.ComputeATH(atoken), "ath mismatch"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := oauth2.ValidateDPoPProof(tc.proof, "POST", parURL, tc.ath, oauth2.NewJTIStore())
			assertOAuthError(t, err, 400, oauth2.InvalidRequest)
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}

	t.Run("replayed jti", func(t *testing.T) {
		store := oauth2.NewJTIStore()
		proof := oauth2test.DPoPProof(t, key, "POST", parURL)
		if _, err := oauth2.ValidateDPoPProof(proof, "POST", parURL, "", store); err != nil {
			t.Fatal(err)
		}
		_, err := oauth2.ValidateDPoPProof(proof, "POST", parURL, "", store)
		assertOAuthError(t, err, 400, oauth2.InvalidRequest)
	})

	t.Run("two signatures", func(t *testing.T) {
		h := jws.NewHeaders()
		_ = h.Set(jws.TypeKey, "dpop+jwt")
		_ = h.Set(jws.JWKKey, pub)
		out, err := jws.Sign([]byte(`{}`), jws.WithJSON(),
			jws.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(h)),
			jws.WithKey(jwa.ES256(), other, jws.WithProtectedHeaders(h)))
		if err != nil {
			t.Fatal(err)
		}
		_, err = oauth2.ValidateDPoPProof(string(out), "POST", parURL, "", oauth2.NewJTIStore())
		assertOAuthError(t, err, 400, oauth2.InvalidRequest)
	})
}

func TestValidateDPoPProofChecksATHWhenGiven(t *testing.T) {
	key := oauth2test.NewKey(t)
	token := "the-access-token"
	claims := oauth2test.DPoPClaims("POST", parURL)
	claims["ath"] = oauth2.ComputeATH(token)
	proof := oauth2test.SignJWT(t, oauth2test.Opts{Typ: "dpop+jwt", JWK: oauth2test.PublicJWK(t, key), Signer: key}, claims)
	if _, err := oauth2.ValidateDPoPProof(proof, "POST", parURL, oauth2.ComputeATH(token), oauth2.NewJTIStore()); err != nil {
		t.Fatal(err)
	}
}

func TestComputeATHIsBase64URLSHA256(t *testing.T) {
	// RFC 9449 §4.2 example: SHA-256 of this token, base64url.
	got := oauth2.ComputeATH("Kz~8mXK1EalYznwH-LC-1fBAo.4Ljp~zsPE_NeO.gxU")
	if got != "fUHyO2r2Z3DZ53EsNrWBb0xWXoaNy59IiKCAqksmQEo" {
		t.Errorf("ath = %s", got)
	}
}
