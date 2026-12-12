package httpapi

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/claimset"
	fikuacrypto "github.com/fikua/fikua-ohvea/services/issuer/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/issuance"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
)

func signingKey(t *testing.T) *fikuacrypto.SigningKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := fikuacrypto.NewRemote(k, nil)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestJWKSPublishesEverySigner(t *testing.T) {
	def, padro := signingKey(t), signingKey(t)
	svc := issuance.NewService(testBaseURL, def, session.NewStore(), issuance.NewStore(), nil, nil, issuance.Credentials{
		BySchemes: map[string]issuance.Signer{"urn:fikua:padro:barcelona:1": {Key: padro, Issuer: claimset.Issuer{Authority: "PuB-EAA", Country: "ES"}}},
	})
	mux := http.NewServeMux()
	NewHandler(testBaseURL, nil, nil, def, svc, nil, nil, nil).Routes(mux)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/oid4vci/v1/jwks", nil))
	var set struct {
		Keys []map[string]any `json:"keys"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &set); err != nil {
		t.Fatal(err)
	}
	if rec.Code != 200 || len(set.Keys) != 2 || set.Keys[1]["kid"] != padro.KID() {
		t.Errorf("= %d %v", rec.Code, set.Keys)
	}
}
