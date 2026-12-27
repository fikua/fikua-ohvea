// Package walletunit checks what a Wallet Provider says of a wallet unit: the
// WIA of the instance, the Key Attestation (KA) of its keys, and whether the
// provider revoked them later (EC TS3, OpenID4VCI 1.0 Appendix D).
package walletunit

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/fikua/fikua-ohvea/internal/statuslistcheck"
	"github.com/fikua/fikua-ohvea/internal/trust"
)

// ErrRevoked is the answer for a wallet unit, or a key store, that its provider
// revoked.
var ErrRevoked = errors.New("the wallet provider revoked it")

// ErrUnavailable is the answer when nobody can say now whether it is good.
var ErrUnavailable = errors.New("the wallet provider cannot be checked now")

// ErrContent is the answer for an attestation that lacks something, or whose
// content this issuer does not accept.
var ErrContent = errors.New("not accepted")

func content(text string) error { return fmt.Errorf("%w: %s", ErrContent, text) }

const (
	// maxWIALife is the longest life of a WIA (TS3 §2.4).
	maxWIALife = 24 * time.Hour
	clockSkew  = 5 * time.Minute
	// typeKeyAttestation is the typ of a KA (OpenID4VCI 1.0 Appendix D.1).
	typeKeyAttestation = "key-attestation+jwt"
)

// levels are the attack potentials of ISO/IEC 18045, the weakest first.
var levels = []string{"iso_18045_basic", "iso_18045_enhanced-basic", "iso_18045_moderate", "iso_18045_high"}

// LevelsFrom returns minimum and the levels above it; nil for an unknown one.
func LevelsFrom(minimum string) []string {
	i := slices.Index(levels, minimum)
	if i < 0 {
		return nil
	}
	return slices.Clone(levels[i:])
}

// Status is where a provider says that a WIA or a KA is revoked.
type Status struct {
	URI   string
	Index int64
	// Until is the end of the promise to keep that entry.
	Until time.Time
	// Signer is the certificate (DER) that signed the attestation: the list has
	// to be of the same provider.
	Signer []byte
}

// Instance is what a WIA says of the wallet.
type Instance struct {
	ClientID, Name, Version, Link string
	// KeyThumbprint is the key of the instance (cnf of the WIA).
	KeyThumbprint string
	IssuedUntil   time.Time
	// Status is nil when the WIA has none.
	Status *Status
}

// Keys is what a KA says of the keys of the credentials.
type Keys struct {
	Keys   []jwk.Key
	Nonce  string
	Status *Status
}

// Providers are the trusted Wallet Providers (trust.Lists).
type Providers interface {
	FindProvider(ctx context.Context, listURL string, chain []*x509.Certificate) (trust.Provider, error)
}

// FetchStatus reads one entry of a status list (statuslistcheck.Fetch).
type FetchStatus func(ctx context.Context, uri string, idx int64, trusted statuslistcheck.SignerCheck) (uint8, error)

// Checker checks wallet units against one trusted list.
type Checker struct {
	providers Providers
	listURL   string
	levels    []string
	fetch     FetchStatus
	now       func() time.Time
}

// NewChecker accepts the providers of listURL, and only keys protected at
// minimum level or above. A nil fetch is statuslistcheck.Fetch.
func NewChecker(providers Providers, listURL, minimum string, fetch FetchStatus) (*Checker, error) {
	accepted := LevelsFrom(minimum)
	if accepted == nil {
		return nil, fmt.Errorf("walletunit: unknown level %q", minimum)
	}
	if fetch == nil {
		fetch = statuslistcheck.Fetch
	}
	return &Checker{providers: providers, listURL: listURL, levels: accepted, fetch: fetch, now: time.Now}, nil
}

// Levels are the levels of protection that this issuer accepts for a key.
func (c *Checker) Levels() []string { return slices.Clone(c.levels) }

// CheckInstance checks the content of a WIA that chain signed, and that it is
// not revoked. A provider that is accepted only for tests may leave out what the
// OpenID specifications do not have.
func (c *Checker) CheckInstance(ctx context.Context, chain []*x509.Certificate, i Instance) error {
	provider, err := c.providers.FindProvider(ctx, c.listURL, chain)
	if err != nil {
		return err
	}
	if !provider.ForTests() {
		switch {
		case i.Name == "" || i.Version == "":
			return content("the WIA does not name the wallet and its version")
		case i.Status == nil:
			return content("the WIA has no client_status")
		case i.IssuedUntil.Sub(c.now()) > maxWIALife:
			return content("the WIA is valid for more than 24 hours")
		}
	}
	return c.checkStatus(ctx, provider, i.Status)
}

// CheckStatus asks again for the status of an attestation of before.
func (c *Checker) CheckStatus(ctx context.Context, s Status) error {
	signer, err := x509.ParseCertificate(s.Signer)
	if err != nil {
		return fmt.Errorf("walletunit: the kept certificate: %w", err)
	}
	provider, err := c.providers.FindProvider(ctx, c.listURL, []*x509.Certificate{signer})
	if err != nil {
		return unlessNotTrusted(err)
	}
	return c.checkStatus(ctx, provider, &s)
}

func (c *Checker) checkStatus(ctx context.Context, provider trust.Provider, s *Status) error {
	if s == nil {
		return nil
	}
	if !s.Until.After(c.now()) {
		return content("its status is not kept any more")
	}
	value, err := c.fetch(ctx, s.URI, s.Index, provider.CheckStatusSigner)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	if value != statuslistcheck.StatusValid {
		return ErrRevoked
	}
	return nil
}

func unlessNotTrusted(err error) error {
	if errors.Is(err, trust.ErrNotTrusted) {
		return err
	}
	return fmt.Errorf("%w: %w", ErrUnavailable, err)
}

// CheckKeys reads a KA: a trusted provider signed it, it is not revoked, and its
// keys are protected as this issuer asks. The caller checks the nonce.
func (c *Checker) CheckKeys(ctx context.Context, ka string) (Keys, error) {
	chain, payload, err := verify(ka)
	if err != nil {
		return Keys{}, err
	}
	provider, err := c.providers.FindProvider(ctx, c.listURL, chain)
	if err != nil {
		return Keys{}, unlessNotTrusted(err)
	}
	var claims struct {
		IssuedAt  *int64            `json:"iat"`
		Expires   *int64            `json:"exp"`
		Keys      []json.RawMessage `json:"attested_keys"`
		Storage   []string          `json:"key_storage"`
		User      []string          `json:"user_authentication"`
		Nonce     string            `json:"nonce"`
		KeyStatus json.RawMessage   `json:"key_storage_status"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return Keys{}, content("the KA claims cannot be read")
	}
	now := c.now()
	switch {
	case claims.IssuedAt == nil || time.Unix(*claims.IssuedAt, 0).After(now.Add(clockSkew)):
		return Keys{}, content("the KA iat is missing or in the future")
	case claims.Expires != nil && !time.Unix(*claims.Expires, 0).After(now):
		return Keys{}, content("the KA is expired")
	case !c.accepted(claims.Storage):
		return Keys{}, content("the KA does not declare the key storage that this issuer asks for")
	case !c.accepted(claims.User):
		return Keys{}, content("the KA does not declare the user authentication that this issuer asks for")
	}
	out := Keys{Nonce: claims.Nonce}
	seen := map[string]bool{}
	for _, raw := range claims.Keys {
		key, thumbprint, err := publicKey(raw)
		if err != nil {
			return Keys{}, err
		}
		if seen[thumbprint] {
			return Keys{}, content("the KA has the same key twice")
		}
		seen[thumbprint] = true
		out.Keys = append(out.Keys, key)
	}
	if len(out.Keys) == 0 {
		return Keys{}, content("the KA has no attested_keys")
	}
	if out.Status, err = ParseStatus(claims.KeyStatus, chain[0]); err != nil {
		return Keys{}, content("the KA key_storage_status: " + err.Error())
	}
	if out.Status == nil && !provider.ForTests() {
		return Keys{}, content("the KA has no key_storage_status")
	}
	return out, c.checkStatus(ctx, provider, out.Status)
}

func (c *Checker) accepted(declared []string) bool {
	return slices.ContainsFunc(declared, func(l string) bool { return slices.Contains(c.levels, l) })
}

// publicKey reads an attested key: a public P-256 one.
func publicKey(raw []byte) (jwk.Key, string, error) {
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return nil, "", content("an attested key cannot be read")
	}
	if private, err := jwk.IsPrivateKey(key); err != nil || private {
		return nil, "", content("an attested key is not a public key")
	}
	var public ecdsa.PublicKey
	if err := jwk.Export(key, &public); err != nil || public.Curve.Params().Name != "P-256" {
		return nil, "", content("an attested key is not a P-256 key")
	}
	thumbprint, err := Thumbprint(key)
	return key, thumbprint, err
}

// ParseStatus reads a client_status or a key_storage_status that signer
// signed. It is nil for an absent one.
func ParseStatus(raw json.RawMessage, signer *x509.Certificate) (*Status, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var in struct {
		Status map[string]any `json:"status"`
		Until  float64        `json:"exp"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return nil, errors.New("it cannot be read")
	}
	ref, ok := statuslistcheck.ParseRef(in.Status)
	if !ok {
		return nil, errors.New("it has no status_list")
	}
	if in.Until <= 0 {
		return nil, errors.New("it has no exp")
	}
	return &Status{URI: ref.URI, Index: ref.Idx, Until: time.Unix(int64(in.Until), 0), Signer: signer.Raw}, nil
}

// verify checks the signature of a KA with the certificate it brings.
func verify(ka string) ([]*x509.Certificate, []byte, error) {
	msg, err := jws.Parse([]byte(ka), jws.WithCompact())
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, nil, content("the KA is not a JWT with one signature")
	}
	headers := msg.Signatures()[0].ProtectedHeaders()
	if typ, _ := headers.Type(); typ != typeKeyAttestation {
		return nil, nil, content("the KA typ must be " + typeKeyAttestation)
	}
	x5c, ok := headers.X509CertChain()
	if !ok || x5c.Len() == 0 {
		return nil, nil, content("the KA has no x5c")
	}
	chain := make([]*x509.Certificate, x5c.Len())
	for i := range chain {
		b64, _ := x5c.Get(i)
		der, err := base64.StdEncoding.DecodeString(string(b64))
		if err == nil {
			chain[i], err = x509.ParseCertificate(der)
		}
		if err != nil {
			return nil, nil, content("the KA x5c cannot be read")
		}
	}
	key, ok := chain[0].PublicKey.(*ecdsa.PublicKey)
	if !ok {
		return nil, nil, content("the KA signer has no EC key")
	}
	payload, err := jws.Verify([]byte(ka), jws.WithKey(jwa.ES256(), key))
	if err != nil {
		return nil, nil, content("the KA signature is not valid")
	}
	return chain, payload, nil
}
