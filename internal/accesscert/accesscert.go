// Package accesscert loads the access certificate of an issuer or a relying
// party (WRPAC, ETSI TS 119 411-8) and signs with its key.
package accesscert

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

const (
	// KeyFile and CertFile are the files, inside the certificates
	// directory, that hold the Verifier's wallet-relying-party access
	// certificate (ETSI TS 119 411-8) and its private key.
	KeyFile  = "access-key.pem"
	CertFile = "access-cert.pem"
)

// Exists reports whether the Verifier's access-certificate key file
// is present in certsDir. Its absence means the Verifier is not configured.
func Exists(certsDir string) bool {
	return fileExists(filepath.Join(certsDir, KeyFile))
}

// Load loads the Verifier's Request Object signing key from
// <certsDir>/access-key.pem (EC P-256, PKCS#8 or SEC 1) and
// <certsDir>/access-cert.pem (PEM, leaf first, optionally followed by
// intermediates).
//
// The key belongs to the relying party's own wallet-relying-party access
// certificate: in the EUDI trust framework the private key of an access
// certificate is kept by the relying party's system, not by a signing
// service. verifierBaseURL is the externally visible URL of the service; its host
// must be a DNS SAN of the leaf, because wallets check the request's
// client_id against this certificate.
//
// The x5c chain is the certificates of the file as given. The trust anchor
// (the access-certificate provider's CA, listed in the LoTE of access
// certificate providers) must not be in it: HAIP §6.1.1 forbids the anchor
// from appearing in x5c, since a wallet takes its anchors from the trust
// list and not from the request itself.
func Load(certsDir, verifierBaseURL string) (*Key, error) {
	keyPath := filepath.Join(certsDir, KeyFile)
	certPath := filepath.Join(certsDir, CertFile)

	private, err := readAccessKey(keyPath)
	if err != nil {
		return nil, err
	}
	chain, err := readCertificates(certPath)
	if err != nil {
		return nil, err
	}
	leaf := chain[0]

	leafPub, ok := leaf.PublicKey.(*ecdsa.PublicKey)
	if !ok || !leafPub.Equal(&private.PublicKey) {
		return nil, fmt.Errorf("accesscert: %s does not match the public key of the leaf certificate in %s", keyPath, certPath)
	}
	now := time.Now()
	if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
		return nil, fmt.Errorf("accesscert: leaf certificate in %s is not valid now (valid %s to %s)",
			certPath, leaf.NotBefore.UTC().Format(time.RFC3339), leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	if leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, fmt.Errorf("accesscert: leaf certificate in %s has no digitalSignature key usage", certPath)
	}
	host, err := hostOf(verifierBaseURL)
	if err != nil {
		return nil, err
	}
	if err := leaf.VerifyHostname(host); err != nil {
		return nil, fmt.Errorf("accesscert: leaf certificate in %s has no DNS SAN for the Verifier host %q: %w", certPath, host, err)
	}

	der := make([][]byte, len(chain))
	for i, c := range chain {
		der[i] = c.Raw
	}
	return NewKey(private, der)
}

func readAccessKey(path string) (*ecdsa.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("accesscert: reading %s: %w", path, err)
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("accesscert: %s: no PEM block found", path)
	}
	key, err := parseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("accesscert: parsing %s: %w", path, err)
	}
	return key, nil
}

func readCertificates(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("accesscert: reading %s: %w", path, err)
	}
	var certs []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("accesscert: parsing certificate in %s: %w", path, err)
		}
		certs = append(certs, c)
	}
	if len(certs) == 0 {
		return nil, fmt.Errorf("accesscert: %s: no CERTIFICATE block found", path)
	}
	return certs, nil
}

func hostOf(baseURL string) (string, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("accesscert: invalid Verifier base URL %q: %w", baseURL, err)
	}
	if u.Hostname() == "" {
		return "", errors.New("accesscert: Verifier base URL has no host")
	}
	return u.Hostname(), nil
}

// parseECPrivateKey accepts both PKCS#8 and SEC 1, which `openssl ecparam
// -genkey` still writes by default.
func parseECPrivateKey(der []byte) (*ecdsa.PrivateKey, error) {
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		ecKey, ok := key.(*ecdsa.PrivateKey)
		if !ok {
			return nil, errors.New("not an EC private key")
		}
		return ecKey, nil
	}
	return x509.ParseECPrivateKey(der)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
