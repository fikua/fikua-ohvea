// Package oauth2test builds the keys, DPoP proofs and client attestations the
// authorization-server tests present, so oauth2, authserver and httpapi tests
// share one implementation. Test support only: it is excluded from coverage
// like a _test.go file.
package oauth2test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/cert"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"

	fikuacrypto "github.com/fikua/fikua-ohvea/services/issuer/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/walletunit"
)

// BaseURL is the issuer URL the client attestations' PoP is minted for.
const BaseURL = "https://issuer.test"

func NewKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func PublicJWK(t testing.TB, priv *ecdsa.PrivateKey) jwk.Key {
	t.Helper()
	k, err := jwk.Import(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// Opts shapes a signed JWT: header values (typ, jwk, x5c) and the key and
// algorithm that produce the signature.
type Opts struct {
	Typ    string
	JWK    jwk.Key
	X5C    *cert.Chain
	Signer *ecdsa.PrivateKey
	Alg    jwa.SignatureAlgorithm
}

// SignJWT signs claims (marshalled as-is, so callers control every claim,
// including absent ones) into a compact JWS.
func SignJWT(t testing.TB, o Opts, claims map[string]any) string {
	t.Helper()
	if o.Alg.String() == "" {
		o.Alg = jwa.ES256()
	}
	h := jws.NewHeaders()
	if o.Typ != "" {
		_ = h.Set(jws.TypeKey, o.Typ)
	}
	if o.JWK != nil {
		_ = h.Set(jws.JWKKey, o.JWK)
	}
	if o.X5C != nil {
		_ = h.Set(jws.X509CertChainKey, o.X5C)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	out, err := jws.Sign(payload, jws.WithKey(o.Alg, o.Signer, jws.WithProtectedHeaders(h)))
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// DPoPClaims are the claims of a valid DPoP proof for htm/htu.
func DPoPClaims(htm, htu string) map[string]any {
	return map[string]any{"htm": htm, "htu": htu, "iat": time.Now().Unix(), "jti": RandomString()}
}

func RandomString() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// DPoPProof signs a valid DPoP proof with key for htm/htu.
func DPoPProof(t testing.TB, key *ecdsa.PrivateKey, htm, htu string) string {
	t.Helper()
	return SignJWT(t, Opts{Typ: "dpop+jwt", JWK: PublicJWK(t, key), Signer: key}, DPoPClaims(htm, htu))
}

// CA is a throwaway certificate authority.
type CA struct {
	Key  *ecdsa.PrivateKey
	Cert *x509.Certificate
}

func NewCA(t testing.TB) CA {
	t.Helper()
	key := NewKey(t)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test wallet provider CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return CA{Key: key, Cert: c}
}

// LeafChain issues a leaf for pub under the CA and returns it as an x5c chain.
func (c CA) LeafChain(t testing.TB, pub any) *cert.Chain {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "wallet provider"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, pub, c.Key)
	if err != nil {
		t.Fatal(err)
	}
	chain := &cert.Chain{}
	if err := chain.AddString(base64.StdEncoding.EncodeToString(der)); err != nil {
		t.Fatal(err)
	}
	return chain
}

// WIA is a Wallet Instance Attestation scenario: the provider key that signs
// it, the wallet key it is bound to, and the claims of both JWTs.
type WIA struct {
	Provider *ecdsa.PrivateKey
	Wallet   *ecdsa.PrivateKey
	Chain    *cert.Chain // the x5c of the WIA
	Claims   map[string]any
	Opts     func(*Opts) // changes the header of the WIA
	PopOpts  func(*Opts)
	Pop      map[string]any
}

// TrustAnyProvider accepts every wallet of every Wallet Provider.
func TrustAnyProvider(context.Context, []*x509.Certificate, walletunit.Instance) error { return nil }

func NewWIA(t testing.TB, clientID string) *WIA {
	t.Helper()
	w := &WIA{Provider: NewKey(t), Wallet: NewKey(t)}
	w.Chain = NewCA(t).LeafChain(t, w.Provider.Public())
	w.Claims = map[string]any{
		"sub": clientID,
		"exp": time.Now().Add(time.Hour).Unix(),
		"cnf": map[string]any{"jwk": JWKMap(t, PublicJWK(t, w.Wallet))},
	}
	w.Pop = map[string]any{"aud": BaseURL, "iat": time.Now().Unix(), "jti": RandomString()}
	return w
}

func JWKMap(t testing.TB, k jwk.Key) map[string]any {
	t.Helper()
	raw, err := json.Marshal(k)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// NewPoP signs another PoP: each one works once.
func (w *WIA) NewPoP(t testing.TB) string {
	w.Pop["jti"] = RandomString()
	_, pop := w.JWTs(t)
	return pop
}

// JWTs returns the WIA and PoP compact JWTs.
func (w *WIA) JWTs(t testing.TB) (wiaJWT, popJWT string) {
	t.Helper()
	opts := Opts{Typ: "oauth-client-attestation+jwt", Signer: w.Provider, X5C: w.Chain}
	if w.Opts != nil {
		w.Opts(&opts)
	}
	popO := Opts{Typ: "oauth-client-attestation-pop+jwt", Signer: w.Wallet}
	if w.PopOpts != nil {
		w.PopOpts(&popO)
	}
	return SignJWT(t, opts, w.Claims), SignJWT(t, popO, w.Pop)
}

// PKCS8PEM encodes priv as a PKCS#8 PEM, the format LoadAuthServerKey
// reads.
func PKCS8PEM(priv *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// RSALeafChain returns an x5c chain whose leaf carries an RSA key, which the
// WIA validator cannot use to verify an ES256 signature.
func (c CA) RSALeafChain(t testing.TB) *cert.Chain {
	t.Helper()
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "rsa leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.Cert, &rsaKey.PublicKey, c.Key)
	if err != nil {
		t.Fatal(err)
	}
	chain := &cert.Chain{}
	if err := chain.AddString(base64.StdEncoding.EncodeToString(der)); err != nil {
		t.Fatal(err)
	}
	return chain
}

// LoadASKey writes a fresh EC key as as-key.pem into a temp dir and loads it
// the way the issuer does at startup.
func LoadASKey(t testing.TB) *fikuacrypto.SigningKey {
	t.Helper()
	pemBytes, err := PKCS8PEM(NewKey(t))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "as-key.pem"), pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := fikuacrypto.LoadAuthServerKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// KeyAttestation signs a KA for keys with the Wallet Provider of w. change edits
// its claims.
func (w *WIA) KeyAttestation(t testing.TB, nonce string, change func(map[string]any), keys ...*ecdsa.PrivateKey) string {
	t.Helper()
	attested := make([]any, len(keys))
	for i, key := range keys {
		attested[i] = JWKMap(t, PublicJWK(t, key))
	}
	claims := map[string]any{
		"iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix(), "nonce": nonce, "attested_keys": attested,
		"key_storage": []string{"iso_18045_basic"}, "user_authentication": []string{"iso_18045_basic"},
		"key_storage_status": StatusClaim(7, 400*24*time.Hour),
	}
	if change != nil {
		change(claims)
	}
	return SignJWT(t, Opts{Typ: "key-attestation+jwt", Signer: w.Provider, X5C: w.Chain}, claims)
}

// StatusClaim is a client_status or key_storage_status, kept for period.
func StatusClaim(idx int, period time.Duration) map[string]any {
	return map[string]any{
		"status": map[string]any{"status_list": map[string]any{"idx": idx, "uri": "https://wp.test/list"}},
		"exp":    time.Now().Add(period).Unix(),
	}
}
