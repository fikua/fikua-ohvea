package accesstoken_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/accesstoken"
	fikuacrypto "github.com/fikua/fikua-ohvea/services/issuer/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

const issuerURL = "https://issuer.test"

type revoked map[string]bool

func (r revoked) IsRevoked(jti string) bool { return r[jti] }

func testASKey(t *testing.T) *fikuacrypto.SigningKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509MarshalEC(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "as-key.pem"), der, 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := fikuacrypto.LoadAuthServerKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func mint(t *testing.T, key *fikuacrypto.SigningKey, issuer, audience string) (token, jti, jkt string) {
	t.Helper()
	dpop, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := jwk.Import(dpop.Public())
	if err != nil {
		t.Fatal(err)
	}
	jkt, err = oauth2.DPoPThumbprint(pub)
	if err != nil {
		t.Fatal(err)
	}
	token, jti, err = oauth2.NewMinter(key, issuer, audience).Mint(oauth2.AccessTokenClaims{
		IssuanceRecordID: "rec-1", CNonce: "n-1", ClientID: "wallet-1", DPoPKey: pub,
	})
	if err != nil {
		t.Fatal(err)
	}
	return token, jti, jkt
}

func newVerifier(t *testing.T, key *fikuacrypto.SigningKey, rev revoked) *accesstoken.Verifier {
	t.Helper()
	keys := jwk.NewSet()
	if err := keys.AddKey(key.PublicJWK()); err != nil {
		t.Fatal(err)
	}
	return accesstoken.New(issuerURL, issuerURL, keys, rev)
}

func TestVerify_AcceptsATokenMintedByTheInProcessAS(t *testing.T) {
	key := testASKey(t)
	token, jti, jkt := mint(t, key, issuerURL, issuerURL)

	claims, err := newVerifier(t, key, revoked{}).Verify(token)
	if err != nil {
		t.Fatal(err)
	}
	if claims.IssuanceRecordID != "rec-1" || claims.CNonce != "n-1" || claims.JKT != jkt || claims.JTI != jti {
		t.Fatalf("unexpected claims %+v", claims)
	}
}

func TestVerify_RejectsRevokedWrongAudienceAndForeignKey(t *testing.T) {
	key := testASKey(t)
	token, jti, _ := mint(t, key, issuerURL, issuerURL)

	if _, err := newVerifier(t, key, revoked{jti: true}).Verify(token); err == nil {
		t.Error("a revoked token must be rejected")
	}

	wrongAud, _, _ := mint(t, key, issuerURL, "https://other.test")
	if _, err := newVerifier(t, key, revoked{}).Verify(wrongAud); err == nil {
		t.Error("a token for another audience must be rejected")
	}

	if _, err := newVerifier(t, testASKey(t), revoked{}).Verify(token); err == nil {
		t.Error("a token signed by another key must be rejected")
	}
}
