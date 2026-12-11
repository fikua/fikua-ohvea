package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writePEM(t *testing.T, dir, name, blockType string, der []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
}

func writeRaw(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func newECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func selfSignedCert(t *testing.T, priv *ecdsa.PrivateKey) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "issuer"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func pkcs8(t *testing.T, key any) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestLoadFromPEM(t *testing.T) {
	t.Run("loads the certificate and key with an x5c chain", func(t *testing.T) {
		dir := t.TempDir()
		priv := newECKey(t)
		writePEM(t, dir, "issuer-cert.pem", "CERTIFICATE", selfSignedCert(t, priv))
		writePEM(t, dir, "issuer-key.pem", "PRIVATE KEY", pkcs8(t, priv))

		key, err := LoadFromPEM(dir)
		if err != nil {
			t.Fatal(err)
		}
		if key.KID() == "" || len(key.X5CChain()) != 1 {
			t.Errorf("kid=%q chain=%d", key.KID(), len(key.X5CChain()))
		}
	})

	t.Run("no ephemeral fallback when the files are missing", func(t *testing.T) {
		_, err := LoadFromPEM(t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "FIKUA_DSS_URL") {
			t.Fatalf("err = %v", err)
		}
	})

	priv := newECKey(t)
	goodCert := selfSignedCert(t, priv)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		cert, key func(t *testing.T, dir string)
		want      string
	}{
		"certificate is not PEM": {
			cert: func(t *testing.T, d string) { writeRaw(t, d, "issuer-cert.pem", "nope") },
			key:  func(t *testing.T, d string) { writePEM(t, d, "issuer-key.pem", "PRIVATE KEY", pkcs8(t, priv)) },
			want: "no PEM block",
		},
		"certificate is not X.509": {
			cert: func(t *testing.T, d string) { writePEM(t, d, "issuer-cert.pem", "CERTIFICATE", []byte("junk")) },
			key:  func(t *testing.T, d string) { writePEM(t, d, "issuer-key.pem", "PRIVATE KEY", pkcs8(t, priv)) },
			want: "parsing certificate",
		},
		"key is not PEM": {
			cert: func(t *testing.T, d string) { writePEM(t, d, "issuer-cert.pem", "CERTIFICATE", goodCert) },
			key:  func(t *testing.T, d string) { writeRaw(t, d, "issuer-key.pem", "nope") },
			want: "no PEM block",
		},
		"key is not PKCS8": {
			cert: func(t *testing.T, d string) { writePEM(t, d, "issuer-cert.pem", "CERTIFICATE", goodCert) },
			key:  func(t *testing.T, d string) { writePEM(t, d, "issuer-key.pem", "PRIVATE KEY", []byte("junk")) },
			want: "parsing PKCS8",
		},
		"key is not EC": {
			cert: func(t *testing.T, d string) { writePEM(t, d, "issuer-cert.pem", "CERTIFICATE", goodCert) },
			key:  func(t *testing.T, d string) { writePEM(t, d, "issuer-key.pem", "PRIVATE KEY", pkcs8(t, rsaKey)) },
			want: "not an EC private key",
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			tc.cert(t, dir)
			tc.key(t, dir)
			if _, err := LoadFromPEM(dir); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
		})
	}

	t.Run("unreadable files are reported", func(t *testing.T) {
		dir := t.TempDir()
		// Directories satisfy the existence check but cannot be read as files.
		for _, n := range []string{"issuer-cert.pem", "issuer-key.pem"} {
			if err := os.Mkdir(filepath.Join(dir, n), 0o700); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := LoadFromPEM(dir); err == nil || !strings.Contains(err.Error(), "reading") {
			t.Fatalf("err = %v", err)
		}
		if err := os.Remove(filepath.Join(dir, "issuer-cert.pem")); err != nil {
			t.Fatal(err)
		}
		writePEM(t, dir, "issuer-cert.pem", "CERTIFICATE", goodCert)
		if _, err := LoadFromPEM(dir); err == nil || !strings.Contains(err.Error(), "reading") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestLoadAuthServerKey(t *testing.T) {
	priv := newECKey(t)
	sec1, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	for name, der := range map[string][]byte{"PKCS#8": pkcs8(t, priv), "SEC 1": sec1} {
		t.Run("loads "+name, func(t *testing.T) {
			dir := t.TempDir()
			writePEM(t, dir, "as-key.pem", "PRIVATE KEY", der)
			key, err := LoadAuthServerKey(dir)
			if err != nil {
				t.Fatal(err)
			}
			if key.KID() == "" || key.X5CChain() != nil {
				t.Errorf("kid=%q x5c=%v: the token key has an id and no certificate chain", key.KID(), key.X5CChain())
			}
		})
	}

	t.Run("missing key", func(t *testing.T) {
		if _, err := LoadAuthServerKey(t.TempDir()); err == nil || !strings.Contains(err.Error(), "as-key.pem") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("unreadable key", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.Mkdir(filepath.Join(dir, "as-key.pem"), 0o700); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadAuthServerKey(dir); err == nil || !strings.Contains(err.Error(), "reading") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("not PEM", func(t *testing.T) {
		dir := t.TempDir()
		writeRaw(t, dir, "as-key.pem", "nope")
		if _, err := LoadAuthServerKey(dir); err == nil || !strings.Contains(err.Error(), "no PEM block") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("not a key", func(t *testing.T) {
		dir := t.TempDir()
		writePEM(t, dir, "as-key.pem", "PRIVATE KEY", []byte("junk"))
		if _, err := LoadAuthServerKey(dir); err == nil || !strings.Contains(err.Error(), "parsing") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("not an EC key", func(t *testing.T) {
		dir := t.TempDir()
		writePEM(t, dir, "as-key.pem", "PRIVATE KEY", pkcs8(t, rsaKey))
		if _, err := LoadAuthServerKey(dir); err == nil || !strings.Contains(err.Error(), "not an EC private key") {
			t.Fatalf("err = %v", err)
		}
	})
}
