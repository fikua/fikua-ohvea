package crypto

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
)

// LoadFromPEM loads the issuer's signing key and certificate from
// <certsDir>/issuer-cert.pem + issuer-key.pem — mirroring the Java
// issuer's PemKeyLoader. There is no ephemeral fallback: a signing key
// this issuer's own credentials chain to but that no relying party
// trusts is worse than refusing to start, since it fails silently
// instead of loudly (see NewRemote/cmd/issuer/main.go's
// loadSigningKey, which prefers this only when FIKUA_DSS_URL is unset —
// remote signing via the Fikua DSS is the default in every real
// deployment).
func LoadFromPEM(certsDir string) (*SigningKey, error) {
	certPath := filepath.Join(certsDir, "issuer-cert.pem")
	keyPath := filepath.Join(certsDir, "issuer-key.pem")

	if !fileExists(certPath) || !fileExists(keyPath) {
		return nil, fmt.Errorf("crypto: no signing key configured — set FIKUA_DSS_URL for remote signing via the Fikua DSS, or place issuer-cert.pem + issuer-key.pem in %s", certsDir)
	}
	return loadFromPEM(certPath, keyPath)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func loadFromPEM(certPath, keyPath string) (*SigningKey, error) {
	certPEM, err := os.ReadFile(certPath)
	if err != nil {
		return nil, fmt.Errorf("crypto: reading %s: %w", certPath, err)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("crypto: reading %s: %w", keyPath, err)
	}

	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, fmt.Errorf("crypto: %s: no PEM block found", certPath)
	}
	cert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("crypto: parsing certificate: %w", err)
	}

	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("crypto: %s: no PEM block found", keyPath)
	}
	private, err := x509.ParsePKCS8PrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("crypto: parsing PKCS8 private key: %w", err)
	}
	ecPrivate, ok := private.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("crypto: %s: not an EC private key", keyPath)
	}

	pub, kid, x5cChain, err := buildPublicJWK(ecPrivate, [][]byte{cert.Raw})
	if err != nil {
		return nil, err
	}
	return &SigningKey{kid: kid, signer: ecPrivate, public: pub, x5cChain: x5cChain}, nil
}

// LoadAuthServerKey loads the key the in-process authorization server
// signs RFC 9068 access tokens with, from <certsDir>/as-key.pem (PKCS#8 or
// SEC 1 EC P-256).
//
// Deliberately a plain local key, separate from the credential-signing
// key: access tokens never leave this process, so no DSS round trip per
// /token call and no x5c chain are needed, and a leak of the token key
// does not let anyone forge credentials. There is no ephemeral fallback —
// a key regenerated on every restart would invalidate every token in
// flight.
func LoadAuthServerKey(certsDir string) (*SigningKey, error) {
	keyPath := filepath.Join(certsDir, "as-key.pem")
	if !fileExists(keyPath) {
		return nil, fmt.Errorf("crypto: no authorization-server signing key configured — place as-key.pem in %s", certsDir)
	}
	keyPEM, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, fmt.Errorf("crypto: reading %s: %w", keyPath, err)
	}
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		return nil, fmt.Errorf("crypto: %s: no PEM block found", keyPath)
	}
	private, err := parseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("crypto: parsing %s: %w", keyPath, err)
	}
	pub, kid, _, err := buildPublicJWK(private, nil)
	if err != nil {
		return nil, err
	}
	return &SigningKey{kid: kid, signer: private, public: pub}, nil
}

// parseECPrivateKey accepts both PKCS#8 ("BEGIN PRIVATE KEY") and SEC 1
// ("BEGIN EC PRIVATE KEY") encodings, since `openssl ecparam -genkey`
// emits the latter by default.
func parseECPrivateKey(der []byte) (*ecdsa.PrivateKey, error) {
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		ecKey, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, fmt.Errorf("not an EC private key")
		}
		return ecKey, nil
	}
	return x509.ParseECPrivateKey(der)
}
