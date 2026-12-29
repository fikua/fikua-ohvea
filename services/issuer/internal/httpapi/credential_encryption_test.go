package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/accesstoken"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/issuance"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2/oauth2test"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
)

type noRevokedTokens struct{}

func (noRevokedTokens) IsRevoked(string) bool { return false }

func TestTheCredentialEndpointReadsAnEncryptedRequest(t *testing.T) {
	const base = oauth2test.BaseURL
	key := oauth2test.LoadASKey(t)
	keys := jwk.NewSet()
	if err := keys.AddKey(key.PublicJWK()); err != nil {
		t.Fatal(err)
	}
	svc := issuance.NewService(base, signingKey(t), session.NewStore(), issuance.NewStore(), nil, accesstoken.New(base, base, keys, noRevokedTokens{}), issuance.Credentials{})
	mux := http.NewServeMux()
	NewHandler(base, nil, nil, signingKey(t), svc, nil, nil, nil).Routes(mux)

	dpop := oauth2test.NewKey(t)
	token, _, err := oauth2.NewMinter(key, base, base).Mint(oauth2.AccessTokenClaims{IssuanceRecordID: "rec-1", ClientID: "wallet-1", DPoPKey: oauth2test.PublicJWK(t, dpop)})
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct{ mediaType, body, want string }{
		"encrypted":               {"application/jwt", "not a request", "invalid_encryption_parameters"},
		"encrypted, with charset": {"application/jwt; charset=utf-8", "not a request", "invalid_encryption_parameters"},
		"plain":                   {"application/json; charset=utf-8", "not a request", "invalid_credential_request"},
		"more than a request has": {"application/json", `"` + strings.Repeat("a", maxCredentialRequest) + `"`, "too large"},
	} {
		claims := oauth2test.DPoPClaims("POST", base+"/oid4vci/v1/credential")
		claims["ath"] = oauth2.ComputeATH(token)
		req := httptest.NewRequest(http.MethodPost, "/oid4vci/v1/credential", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", tc.mediaType)
		req.Header.Set("Authorization", "DPoP "+token)
		req.Header.Set("DPoP", oauth2test.SignJWT(t, oauth2test.Opts{Typ: "dpop+jwt", JWK: oauth2test.PublicJWK(t, dpop), Signer: dpop}, claims))
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), tc.want) {
			t.Errorf("%s: %d %s, want %s", name, rec.Code, rec.Body, tc.want)
		}
	}
}
