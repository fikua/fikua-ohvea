package httpapi

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/walletprovider"
)

// failingSigner holds a real public key but cannot sign, like Fikua Sign
// when it is down.
type failingSigner struct{ crypto.Signer }

func (failingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errors.New("signing service unreachable")
}

func server(t *testing.T, failSigning bool) *httptest.Server {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	var signer crypto.Signer = priv
	if failSigning {
		signer = failingSigner{priv}
	}
	key, err := walletprovider.NewSigningKey(signer, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	NewHandler(walletprovider.NewService("https://wp.test", key, time.Hour)).Routes(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func holderJWK(t *testing.T) string {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k, err := jwk.Import(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(k)
	return string(raw)
}

func post(t *testing.T, srv *httptest.Server, body string) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(srv.URL+"/wallet-provider/issue-wia", "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestIssueWIAAnswers(t *testing.T) {
	ok := server(t, false)
	if code, out := post(t, ok, `{"client_id":"wallet-1","jwk":`+holderJWK(t)+`}`); code != 200 || out["wallet_attestation"] == nil && out["wia"] == nil {
		t.Errorf("issue = %d %v", code, out)
	}
	for body, want := range map[string]string{`{`: "invalid_json", `{"jwk":{}}`: "missing_client_id", `{"client_id":"w"}`: "missing_jwk", `{"client_id":"w","jwk":{"kty":"nope"}}`: "invalid_jwk"} {
		if code, out := post(t, ok, body); code != 400 || out["error"] != want {
			t.Errorf("%s = %d %v, want 400 %s", body, code, out, want)
		}
	}
	if code, out := post(t, server(t, true), `{"client_id":"wallet-1","jwk":`+holderJWK(t)+`}`); code != 500 || out["error"] != "signing_failed" {
		t.Errorf("signing failure = %d %v", code, out)
	}
}
