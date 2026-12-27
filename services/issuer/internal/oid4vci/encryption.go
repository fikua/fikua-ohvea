package oid4vci

import (
	"bytes"
	"crypto"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

// EncryptedMediaType is the media type of an encrypted Credential Request or
// Response (OID4VCI 1.0 §10).
const EncryptedMediaType = "application/jwt"

// encValues are the content encryptions of ETSI TS 119 472-3, CRYPTO-5-01.
var encValues = []string{"A128GCM", "A256GCM"}

// RequestKey decrypts the Credential Requests. It is new at each start, and
// proves nothing: a wallet reads it in the metadata just before it is used.
type RequestKey struct {
	private jwk.Key
	public  jwk.Key
}

// NewRequestKey generates a RequestKey.
func NewRequestKey() (*RequestKey, error) {
	key, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("oid4vci: generating the request encryption key: %w", err)
	}
	private, err := jwk.Import(key)
	if err != nil {
		return nil, fmt.Errorf("oid4vci: request encryption key: %w", err)
	}
	thumbprint, err := private.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, fmt.Errorf("oid4vci: request encryption key: %w", err)
	}
	for name, value := range map[string]any{
		jwk.KeyIDKey:     base64.RawURLEncoding.EncodeToString(thumbprint),
		jwk.AlgorithmKey: jwa.ECDH_ES(),
		jwk.KeyUsageKey:  "enc",
	} {
		if err := private.Set(name, value); err != nil {
			return nil, fmt.Errorf("oid4vci: request encryption key: %w", err)
		}
	}
	public, err := private.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("oid4vci: request encryption key: %w", err)
	}
	return &RequestKey{private: private, public: public}, nil
}

// Metadata is credential_request_encryption.
func (k *RequestKey) Metadata() map[string]any {
	return map[string]any{
		"jwks":                 map[string]any{"keys": []jwk.Key{k.public}},
		"enc_values_supported": encValues,
		"encryption_required":  false,
	}
}

func responseEncryptionMetadata() map[string]any {
	return map[string]any{
		"alg_values_supported": []string{jwa.ECDH_ES().String()},
		"enc_values_supported": encValues,
		"encryption_required":  false,
	}
}

var errEncryptedRequest = oauth2.BadRequest(oauth2.InvalidEncryptionParameters,
	"The request cannot be decrypted with the current key of credential_request_encryption")

// Decrypt returns the Credential Request of a compact JWE.
func (k *RequestKey) Decrypt(message []byte) ([]byte, error) {
	// Only the compact form, as §10 asks. The JSON forms have headers without
	// protection, where a compression could be.
	message = bytes.TrimSpace(message)
	if bytes.Count(message, []byte(".")) != 4 || bytes.ContainsAny(message, "{\"") {
		return nil, errEncryptedRequest
	}
	msg, err := jwe.Parse(message)
	if err != nil {
		return nil, errEncryptedRequest
	}
	// Before anything is decrypted: only what the metadata offers. It offers no
	// compression.
	headers := msg.ProtectedHeaders()
	enc, _ := headers.ContentEncryption()
	if headers.Has(jwe.CompressionKey) || !slices.Contains(encValues, enc.String()) {
		return nil, errEncryptedRequest
	}
	plain, err := jwe.Decrypt(message, jwe.WithKey(jwa.ECDH_ES(), k.private))
	if err != nil {
		return nil, errEncryptedRequest
	}
	return plain, nil
}

// ResponseEncryption is how the wallet wants its Credential Response.
type ResponseEncryption struct {
	key jwk.Key
	enc jwa.ContentEncryptionAlgorithm
}

// ResponseEncryption reads credential_response_encryption; nil when the request
// has none. encrypted says whether the request was: without that, an attacker
// could change the key, and OID4VCI 1.0 §8.2 forbids it.
func (r CredentialRequest) ResponseEncryption(encrypted bool) (*ResponseEncryption, error) {
	if raw := string(r.CredentialResponseEncryption); raw == "" || raw == "null" {
		return nil, nil
	}
	refuse := func(why string) (*ResponseEncryption, error) {
		return nil, oauth2.BadRequest(oauth2.InvalidEncryptionParameters, "credential_response_encryption: "+why)
	}
	if !encrypted {
		return refuse("the request must be encrypted too")
	}
	var params struct {
		JWK json.RawMessage `json:"jwk"`
		Enc string          `json:"enc"`
		Zip *string         `json:"zip"`
	}
	if err := json.Unmarshal(r.CredentialResponseEncryption, &params); err != nil {
		return refuse("not an object with jwk and enc")
	}
	if params.Zip != nil {
		return refuse("no compression is supported")
	}
	enc, ok := jwa.LookupContentEncryptionAlgorithm(params.Enc)
	if !ok || !slices.Contains(encValues, params.Enc) {
		return refuse("enc must be A128GCM or A256GCM")
	}
	key, err := publicEncryptionKey(params.JWK)
	if err != nil {
		return refuse(err.Error())
	}
	return &ResponseEncryption{key: key, enc: enc}, nil
}

func publicEncryptionKey(raw []byte) (jwk.Key, error) {
	key, err := jwk.ParseKey(raw)
	if err != nil {
		return nil, errors.New("jwk is not a valid key")
	}
	ec, ok := key.(jwk.ECDSAPublicKey)
	if private, err := jwk.IsPrivateKey(key); !ok || err != nil || private {
		return nil, errors.New("jwk must be a public EC key")
	}
	if curve, _ := ec.Crv(); curve != jwa.P256() {
		return nil, errors.New("jwk must be of the curve P-256")
	}
	if alg, ok := key.Algorithm(); !ok || alg.String() != jwa.ECDH_ES().String() {
		return nil, errors.New("the alg of jwk must be ECDH-ES")
	}
	if use, ok := key.KeyUsage(); ok && use != "enc" {
		return nil, errors.New("the use of jwk must be enc")
	}
	return key, nil
}

// Encrypt returns payload as a compact JWE for the wallet.
func (e *ResponseEncryption) Encrypt(payload []byte) ([]byte, error) {
	headers := jwe.NewHeaders()
	if kid, ok := e.key.KeyID(); ok {
		if err := headers.Set(jwe.KeyIDKey, kid); err != nil {
			return nil, fmt.Errorf("oid4vci: encrypting the response: %w", err)
		}
	}
	out, err := jwe.Encrypt(payload, jwe.WithKey(jwa.ECDH_ES(), e.key), jwe.WithContentEncryption(e.enc), jwe.WithProtectedHeaders(headers))
	if err != nil {
		return nil, fmt.Errorf("oid4vci: encrypting the response: %w", err)
	}
	return out, nil
}
