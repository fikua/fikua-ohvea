package oauth2_test

import (
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2/oauth2test"
)

func TestTokenRequestFromForm(t *testing.T) {
	req := oauth2.TokenRequestFromForm(map[string]string{
		"grant_type":            "authorization_code",
		"code":                  "c",
		"redirect_uri":          "https://w/cb",
		"code_verifier":         "v",
		"client_id":             "wallet",
		"client_assertion_type": oauth2.ClientAssertionType,
		"client_assertion":      "wia~pop",
	})
	if !req.IsAuthorizationCode() || req.Code != "c" || req.RedirectURI != "https://w/cb" || req.CodeVerifier != "v" ||
		req.ClientID != "wallet" || req.ClientAssertionType != oauth2.ClientAssertionType || req.ClientAssertion != "wia~pop" {
		t.Errorf("unexpected request %+v", req)
	}
	if oauth2.TokenRequestFromForm(map[string]string{"grant_type": "password"}).IsAuthorizationCode() {
		t.Error("only authorization_code is the supported grant")
	}
}

func TestDPoPToken(t *testing.T) {
	resp := oauth2.DPoPToken("tok")
	if resp.AccessToken != "tok" || resp.TokenType != "DPoP" || resp.ExpiresIn != int(oauth2.AccessTokenTTL.Seconds()) {
		t.Errorf("unexpected response %+v", resp)
	}
}

func TestRandomJTIIsUnique(t *testing.T) {
	if a, b := oauth2.RandomJTI(), oauth2.RandomJTI(); a == "" || a == b {
		t.Errorf("jtis %q and %q must be distinct and non-empty", a, b)
	}
}

func TestMinterMintsAnRFC9068DPoPBoundToken(t *testing.T) {
	key := oauth2test.LoadASKey(t)
	wallet := oauth2test.PublicJWK(t, oauth2test.NewKey(t))
	thumbprint, err := oauth2.DPoPThumbprint(wallet)
	if err != nil {
		t.Fatal(err)
	}

	token, jti, err := oauth2.NewMinter(key, testBaseURL, testBaseURL).Mint(oauth2.AccessTokenClaims{
		IssuanceRecordID: "rec-1", CNonce: "n-1", ClientID: "wallet-1", DPoPKey: wallet,
	})
	if err != nil {
		t.Fatal(err)
	}

	msg, err := jws.Parse([]byte(token))
	if err != nil {
		t.Fatal(err)
	}
	headers := msg.Signatures()[0].ProtectedHeaders()
	if typ, _ := headers.Type(); typ != oauth2.AccessTokenType {
		t.Errorf("typ = %q, want %q", typ, oauth2.AccessTokenType)
	}
	if kid, _ := headers.KeyID(); kid != key.KID() {
		t.Errorf("kid = %q, want %q", kid, key.KID())
	}

	parsed, err := jwt.Parse([]byte(token), jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := parsed.JwtID(); got != jti {
		t.Errorf("jti = %q, want %q", got, jti)
	}
	if iss, _ := parsed.Issuer(); iss != testBaseURL {
		t.Errorf("iss = %q", iss)
	}
	if sub, _ := parsed.Subject(); sub != "wallet-1" {
		t.Errorf("sub = %q", sub)
	}
	if aud, _ := parsed.Audience(); len(aud) != 1 || aud[0] != testBaseURL {
		t.Errorf("aud = %v", aud)
	}
	exp, _ := parsed.Expiration()
	iat, _ := parsed.IssuedAt()
	if exp.Sub(iat) != oauth2.AccessTokenTTL || time.Since(iat) > time.Minute {
		t.Errorf("unexpected lifetime iat=%v exp=%v", iat, exp)
	}
	var cnf map[string]any
	if err := parsed.Get("cnf", &cnf); err != nil || cnf["jkt"] != thumbprint {
		t.Errorf("cnf = %v (%v), want jkt %s", cnf, err, thumbprint)
	}
	var nonce, record string
	_ = parsed.Get("c_nonce", &nonce)
	_ = parsed.Get("issuance_record_id", &record)
	if nonce != "n-1" || record != "rec-1" {
		t.Errorf("c_nonce=%q issuance_record_id=%q", nonce, record)
	}
}

func TestMinterOmitsCNonceWhenEmpty(t *testing.T) {
	token, _, err := oauth2.NewMinter(oauth2test.LoadASKey(t), testBaseURL, testBaseURL).Mint(oauth2.AccessTokenClaims{
		ClientID: "wallet-1", DPoPKey: oauth2test.PublicJWK(t, oauth2test.NewKey(t)),
	})
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := jwt.Parse([]byte(token), jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Has("c_nonce") {
		t.Error("an empty c_nonce must not be a claim")
	}
}
