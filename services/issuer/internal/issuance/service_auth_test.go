package issuance

import (
	"context"
	"crypto/ecdsa"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/accesstoken"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/claimset"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2/oauth2test"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
)

type noRevocations struct{}

func (noRevocations) IsRevoked(string) bool { return false }

// asFixture is the resource-server side of the in-process AS: a service that
// verifies tokens minted by the real Minter.
type asFixture struct {
	svc    *Service
	minter *oauth2.Minter
	dpop   *ecdsa.PrivateKey
}

func newASFixture(t *testing.T) *asFixture {
	t.Helper()
	const base = oauth2test.BaseURL
	key := oauth2test.LoadASKey(t)
	keys := jwk.NewSet()
	if err := keys.AddKey(key.PublicJWK()); err != nil {
		t.Fatal(err)
	}
	verifier := accesstoken.New(base, base, keys, noRevocations{})
	return &asFixture{
		svc:    NewService(base, nil, session.NewStore(), NewStore(), nil, verifier, Credentials{Catalogue: pidCatalogue{}, Issuer: claimset.Issuer{Authority: "Test PID Provider", Country: "ES"}}),
		minter: oauth2.NewMinter(key, base, base),
		dpop:   oauth2test.NewKey(t),
	}
}

func (f *asFixture) token(t *testing.T) string {
	t.Helper()
	tok, _, err := f.minter.Mint(oauth2.AccessTokenClaims{
		IssuanceRecordID: "rec-1", ClientID: "wallet-1", DPoPKey: oauth2test.PublicJWK(t, f.dpop),
	})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// proof is a DPoP proof for path presenting accessToken, signed by key.
func proof(t *testing.T, key *ecdsa.PrivateKey, path, accessToken string) string {
	t.Helper()
	claims := oauth2test.DPoPClaims("POST", oauth2test.BaseURL+path)
	claims["ath"] = oauth2.ComputeATH(accessToken)
	return oauth2test.SignJWT(t, oauth2test.Opts{Typ: "dpop+jwt", JWK: oauth2test.PublicJWK(t, key), Signer: key}, claims)
}

func wantOAuth(t *testing.T, err error, status int, code string) {
	t.Helper()
	exc, ok := err.(*oauth2.Exception)
	if !ok || exc.HTTPStatus != status || exc.Err.Code != code {
		t.Fatalf("error = %v, want %d %s", err, status, code)
	}
}

func TestGenerateNonceWithoutATokenRegistersAFreshNonce(t *testing.T) {
	f := newASFixture(t)
	nonce, err := f.svc.GenerateNonce(context.Background(), "", "")
	if err != nil || nonce == "" {
		t.Fatalf("= %q, %v", nonce, err)
	}
	if !f.svc.sessions.ValidateNonce(nonce) {
		t.Error("the nonce handed out must be registered")
	}
}

func TestGenerateNonceWithATokenEnforcesItsDPoPBinding(t *testing.T) {
	f := newASFixture(t)
	ctx := context.Background()
	tok := f.token(t)

	if nonce, err := f.svc.GenerateNonce(ctx, tok, proof(t, f.dpop, "/oid4vci/v1/nonce", tok)); err != nil || nonce == "" {
		t.Fatalf("bound key = %q, %v", nonce, err)
	}

	_, err := f.svc.GenerateNonce(ctx, "garbage", "")
	wantOAuth(t, err, 401, oauth2.InvalidToken)

	_, err = f.svc.GenerateNonce(ctx, tok, "")
	wantOAuth(t, err, 400, oauth2.InvalidRequest)

	other := oauth2test.NewKey(t)
	_, err = f.svc.GenerateNonce(ctx, tok, proof(t, other, "/oid4vci/v1/nonce", tok))
	wantOAuth(t, err, 401, oauth2.InvalidToken)
}

func TestIssueCredentialChecksTheTokenThenTheRequest(t *testing.T) {
	f := newASFixture(t)
	ctx := context.Background()
	tok := f.token(t)
	good := func() string { return proof(t, f.dpop, "/oid4vci/v1/credential", tok) }

	_, _, err := f.svc.Credential(ctx, "garbage", "", "application/json", nil)
	wantOAuth(t, err, 401, oauth2.InvalidToken)

	_, _, err = f.svc.Credential(ctx, tok, "", "application/json", nil)
	wantOAuth(t, err, 400, oauth2.InvalidRequest)

	_, _, err = f.svc.Credential(ctx, tok, proof(t, oauth2test.NewKey(t), "/oid4vci/v1/credential", tok), "application/json", []byte(`{}`))
	wantOAuth(t, err, 401, oauth2.InvalidToken)

	for name, tc := range map[string]struct {
		body string
		code string
		want string
	}{
		"not JSON":           {`{`, oauth2.InvalidCredentialRequest, "Invalid request body"},
		"no configuration":   {`{}`, oauth2.InvalidCredentialRequest, "is required"},
		"identifier request": {`{"credential_identifier":"x"}`, oauth2.UnknownCredentialIdentifier, "not supported"},
		"unknown config":     {`{"credential_configuration_id":"urn:nope"}`, oauth2.UnknownCredentialConfiguration, "Unknown credential_configuration_id"},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := f.svc.Credential(ctx, tok, good(), "application/json", []byte(tc.body))
			wantOAuth(t, err, 400, tc.code)
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

// Who has no token gets that answer, and makes the issuer decrypt nothing.
func TestTheTokenIsCheckedBeforeTheRequestIsDecrypted(t *testing.T) {
	f := newASFixture(t)
	_, _, err := f.svc.Credential(context.Background(), "garbage", "", "application/jwt", []byte("not a jwe"))
	wantOAuth(t, err, 401, "invalid_token")
}
