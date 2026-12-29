package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/relying-party/internal/config"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
)

func TestLoadVerifierDisabledWithoutAccessKey(t *testing.T) {
	cfg := config.Config{CertsDir: t.TempDir(), VerifierBaseURL: "https://verifier.example.test"}
	svc, err := loadVerifier(cfg, session.NewStore())
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if svc != nil {
		t.Fatal("verifier built without access-key.pem")
	}
}

func writeAccessFiles(t *testing.T, dir string, withCert bool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, b []byte) {
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("access-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}))
	if !withCert {
		return
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "verifier"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"verifier.example.test"}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	write("access-cert.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestLoadVerifierWithAccessCertificate(t *testing.T) {
	dir := t.TempDir()
	writeAccessFiles(t, dir, true)
	cfg := config.Config{CertsDir: dir, VerifierBaseURL: "https://verifier.example.test"}
	svc, err := loadVerifier(cfg, session.NewStore())
	if err != nil || svc == nil {
		t.Fatalf("svc = %v, err = %v", svc, err)
	}
}

func TestLoadVerifierFailsWhenKeyWithoutCertificate(t *testing.T) {
	dir := t.TempDir()
	writeAccessFiles(t, dir, false)
	cfg := config.Config{CertsDir: dir, VerifierBaseURL: "https://verifier.example.test"}
	if _, err := loadVerifier(cfg, session.NewStore()); err == nil {
		t.Fatal("key without certificate accepted")
	}
}

// A verifier with a registration is not open: only its clients create sessions,
// and only for a use that the register has.
func TestARegisteredVerifierIsNotOpen(t *testing.T) {
	registrar := httptest.NewServer(http.NotFoundHandler())
	defer registrar.Close()
	dir := t.TempDir()
	writeAccessFiles(t, dir, true)
	clients := filepath.Join(dir, "clients.yaml")
	if err := os.WriteFile(clients, []byte(fmt.Sprintf("api_clients: [{client_id: demo, secret_sha256: %x, intended_uses: [sign-in]}]", sha256.Sum256([]byte("s")))), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		registration, secret, want string
		status                     int
	}{
		"without credentials":      {"NTRES-RP/portal", "", "", http.StatusUnauthorized},
		"a use without registry":   {"NTRES-RP/portal", "s", "not registered", http.StatusBadRequest},
		"without any registration": {"", "", "", http.StatusCreated},
	} {
		cfg := config.Config{CertsDir: dir, VerifierBaseURL: "https://verifier.example.test", OIDCClientsPath: clients, RegistrarURL: registrar.URL, Registration: tc.registration}
		service, err := loadVerifier(cfg, session.NewStore())
		if err != nil {
			t.Fatal(err)
		}
		mux := http.NewServeMux()
		verifierRoutes(cfg, service, mux)
		r := httptest.NewRequest(http.MethodPost, "/oid4vp/v1/session", strings.NewReader(`{"intended_use":"sign-in","credential_type":"urn:eudi:pid:1"}`))
		if tc.secret != "" {
			r.SetBasicAuth("demo", tc.secret)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.want) {
			t.Errorf("%s: %d %s", name, w.Code, w.Body)
		}
	}
}
