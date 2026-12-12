package cscclient_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	cscclient "github.com/fikua/fikua-ohvea/pkg/cscclient"
)

// certificate returns a self-signed certificate (DER) for pub, signed with priv.
func certificate(t *testing.T, pub any, priv any) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tenant"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		t.Fatalf("creating certificate: %v", err)
	}
	return der
}

// signingDSS is a fake DSS that holds key and signs each hash with it, as
// the real one does for signHash. chain is what credentials/info returns.
func signingDSS(t *testing.T, key *ecdsa.PrivateKey, chain [][]byte, signatures int) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 300})
	})
	mux.HandleFunc("POST /csc/v2/credentials/info", func(w http.ResponseWriter, _ *http.Request) {
		certs := make([]string, 0, len(chain))
		for _, der := range chain {
			certs = append(certs, base64.StdEncoding.EncodeToString(der))
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"key":  map[string]any{"algo": []string{"1.2.840.10045.2.1"}},
			"cert": map[string]any{"certificates": certs},
		})
	})
	mux.HandleFunc("POST /csc/v2/credentials/authorize", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"SAD": "sad"})
	})
	mux.HandleFunc("POST /csc/v2/signatures/signHash", func(w http.ResponseWriter, r *http.Request) {
		// As Fikua Sign (CSC v2.1): signAlgo is required, hashes and
		// signatures are Base64.
		var in struct {
			Hashes   []string `json:"hashes"`
			SignAlgo string   `json:"signAlgo"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.SignAlgo != "1.2.840.10045.4.3.2" {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request", "error_description": "Only ES256: signAlgo must be 1.2.840.10045.4.3.2"})
			return
		}
		hash, err := base64.StdEncoding.DecodeString(in.Hashes[0])
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		sig, _ := ecdsa.SignASN1(rand.Reader, key, hash)
		out := make([]string, signatures)
		for i := range out {
			out[i] = base64.StdEncoding.EncodeToString(sig)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"signatures": out})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func p256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func TestSignerSignsWithTheRemoteKey(t *testing.T) {
	key := p256(t)
	leaf := certificate(t, &key.PublicKey, key)
	srv := signingDSS(t, key, [][]byte{leaf}, 1)
	ctx := context.Background()

	signer, err := cscclient.NewSigner(ctx, newClient(srv.URL))
	if err != nil {
		t.Fatalf("NewSigner: %v", err)
	}
	if !signer.Public().(*ecdsa.PublicKey).Equal(&key.PublicKey) {
		t.Fatal("Public is not the credential's key")
	}
	digest := sha256.Sum256([]byte("payload"))
	sig, err := signer.Sign(nil, digest[:], nil)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if !ecdsa.VerifyASN1(&key.PublicKey, digest[:], sig) {
		t.Fatal("signature does not verify with the credential's key")
	}
	got, err := signer.LeafDER(ctx)
	if err != nil || string(got) != string(leaf) {
		t.Fatalf("LeafDER: %v", err)
	}
}

func TestCredentialInfoReturnsTheChain(t *testing.T) {
	key := p256(t)
	leaf := certificate(t, &key.PublicKey, key)
	srv := signingDSS(t, key, [][]byte{leaf, leaf}, 1)

	info, err := newClient(srv.URL).CredentialInfo(context.Background())
	if err != nil {
		t.Fatalf("CredentialInfo: %v", err)
	}
	if len(info.ChainDER) != 2 || len(info.KeyAlgorithmOIDs) != 1 {
		t.Fatalf("unexpected info: %d certificates, %v", len(info.ChainDER), info.KeyAlgorithmOIDs)
	}
}

func TestNewSignerFailsWithoutAUsableChain(t *testing.T) {
	key := p256(t)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	cases := map[string][][]byte{
		"no chain":      {},
		"not a cert":    {[]byte("garbage")},
		"not an EC key": {certificate(t, edPub, edPriv)},
	}
	for name, chain := range cases {
		t.Run(name, func(t *testing.T) {
			srv := signingDSS(t, key, chain, 1)
			if _, err := cscclient.NewSigner(context.Background(), newClient(srv.URL)); err == nil {
				t.Fatal("want an error")
			}
		})
	}
}

func TestSignHashFailsWithoutExactlyOneSignature(t *testing.T) {
	key := p256(t)
	srv := signingDSS(t, key, nil, 2)
	digest := sha256.Sum256([]byte("x"))
	if _, err := newClient(srv.URL).SignHash(context.Background(), digest[:], "2.16.840.1.101.3.4.2.1"); err == nil {
		t.Fatal("want an error when the DSS returns two signatures")
	}
}

func TestATokenErrorStopsTheCall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	ctx := context.Background()
	c := newClient(srv.URL)
	if _, err := c.CredentialInfo(ctx); err == nil {
		t.Fatal("CredentialInfo: want the token error")
	}
	if _, err := c.SignHash(ctx, make([]byte, 32), "2.16.840.1.101.3.4.2.1"); err == nil {
		t.Fatal("SignHash: want the token error")
	}
	if _, err := c.SignDoc(ctx, []byte("{}"), cscclient.FormatJAdES); err == nil {
		t.Fatal("SignDoc: want the token error")
	}
}

func TestTheTokenIsReused(t *testing.T) {
	key := p256(t)
	leaf := certificate(t, &key.PublicKey, key)
	tokens := 0
	srv := signingDSS(t, key, [][]byte{leaf}, 1)
	counting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth2/token" {
			tokens++
		}
		proxy, _ := http.NewRequestWithContext(r.Context(), r.Method, srv.URL+r.URL.Path, r.Body)
		proxy.Header = r.Header
		resp, err := http.DefaultClient.Do(proxy)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()
		w.WriteHeader(resp.StatusCode)
		var body any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		_ = json.NewEncoder(w).Encode(body)
	}))
	t.Cleanup(counting.Close)

	c := newClient(counting.URL)
	for range 3 {
		if _, err := c.CredentialInfo(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if tokens != 1 {
		t.Fatalf("want 1 token request, got %d", tokens)
	}
}

func TestAnAuthorizeErrorStopsTheSignature(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 300})
	})
	mux.HandleFunc("POST /csc/v2/credentials/authorize", func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "wrong PIN", http.StatusBadRequest)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	ctx := context.Background()
	c := newClient(srv.URL)
	if _, err := c.SignHash(ctx, make([]byte, 32), "2.16.840.1.101.3.4.2.1"); err == nil {
		t.Fatal("SignHash: want the authorize error")
	}
	if _, err := c.SignDoc(ctx, []byte("{}"), cscclient.FormatJAdES); err == nil {
		t.Fatal("SignDoc: want the authorize error")
	}
}

func TestSignHashErrorCarriesTheCSCReason(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 300})
	})
	mux.HandleFunc("POST /csc/v2/credentials/authorize", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"SAD": "sad"})
	})
	mux.HandleFunc("POST /csc/v2/signatures/signHash", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_request", "error_description": "Invalid SAD"})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	digest := sha256.Sum256([]byte("payload"))
	_, err := newClient(srv.URL).SignHash(context.Background(), digest[:], "2.16.840.1.101.3.4.2.1")
	if err == nil || !strings.Contains(err.Error(), "invalid_request: Invalid SAD") {
		t.Fatalf("err = %v, want the CSC error and its description", err)
	}
}
