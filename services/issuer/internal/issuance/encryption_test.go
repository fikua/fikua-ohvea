package issuance

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

// encryptRequest is what a wallet does with the metadata of the issuer.
func encryptRequest(t *testing.T, s *Service, enc jwa.ContentEncryptionAlgorithm, body map[string]any, options ...jwe.EncryptOption) []byte {
	t.Helper()
	raw, err := json.Marshal(s.RequestKey().Metadata())
	if err != nil {
		t.Fatal(err)
	}
	var metadata struct {
		JWKS json.RawMessage `json:"jwks"`
	}
	if err := json.Unmarshal(raw, &metadata); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(metadata.JWKS), `"d"`) {
		t.Fatal("the metadata has the private key")
	}
	set, err := jwk.Parse(metadata.JWKS)
	if err != nil || set.Len() != 1 {
		t.Fatalf("jwks = %s, %v", metadata.JWKS, err)
	}
	key, _ := set.Key(0)
	kid, _ := key.KeyID()
	headers := jwe.NewHeaders()
	if err := headers.Set(jwe.KeyIDKey, kid); kid == "" || err != nil {
		t.Fatalf("kid %q, %v", kid, err)
	}
	payload, _ := json.Marshal(body)
	out, err := jwe.Encrypt(payload, append(options, jwe.WithKey(jwa.ECDH_ES(), key), jwe.WithContentEncryption(enc), jwe.WithProtectedHeaders(headers))...)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func walletEncryptionKey(t *testing.T, curve ecdh.Curve) (*ecdh.PrivateKey, map[string]any) {
	t.Helper()
	private, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public, err := jwk.Import(private.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	_ = public.Set(jwk.AlgorithmKey, jwa.ECDH_ES())
	_ = public.Set(jwk.KeyIDKey, "wallet-key")
	raw, _ := json.Marshal(public)
	var out map[string]any
	_ = json.Unmarshal(raw, &out)
	return private, out
}

func TestTheRequestAndTheResponseAreEncrypted(t *testing.T) {
	for _, enc := range []jwa.ContentEncryptionAlgorithm{jwa.A128GCM(), jwa.A256GCM()} {
		req, s := newCredentialRequest(t, "attestation_status_list")
		private, public := walletEncryptionKey(t, ecdh.P256())
		req.body["credential_response_encryption"] = map[string]any{"jwk": public, "enc": enc.String()}

		raw, mediaType, err := s.Credential(context.Background(), req.token, req.dpop, "application/jwt", encryptRequest(t, s, enc, req.body))
		if err != nil || mediaType != "application/jwt" {
			t.Fatalf("%s: %s, %v", enc, mediaType, err)
		}
		msg, err := jwe.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		kid, _ := msg.ProtectedHeaders().KeyID()
		if got, _ := msg.ProtectedHeaders().ContentEncryption(); got != enc || kid != "wallet-key" {
			t.Errorf("enc = %s, kid = %s", got, kid)
		}
		plain, err := jwe.Decrypt(raw, jwe.WithKey(jwa.ECDH_ES(), private))
		if err != nil {
			t.Fatal(err)
		}
		if vct := sdjwtPayload(t, credentialIn(t, plain))["vct"]; vct != "urn:eudi:pid:1" {
			t.Errorf("vct = %v", vct)
		}
	}
}

func TestOnlyTheRequestIsEncrypted(t *testing.T) {
	req, s := newCredentialRequest(t, "attestation_status_list")
	raw, mediaType, err := s.Credential(context.Background(), req.token, req.dpop, "application/jwt", encryptRequest(t, s, jwa.A256GCM(), req.body))
	if err != nil || mediaType != "application/json" || credentialIn(t, raw) == "" {
		t.Errorf("%s, %v", mediaType, err)
	}
}

func TestEncryptionIsRefused(t *testing.T) {
	_, good := walletEncryptionKey(t, ecdh.P256())
	_, p384 := walletEncryptionKey(t, ecdh.P384())
	change := func(name string, value any) map[string]any {
		out := map[string]any{}
		for k, v := range good {
			out[k] = v
		}
		out[name] = value
		return out
	}
	type params = map[string]any
	for name, tc := range map[string]struct {
		response any
		plain    bool
		enc      jwa.ContentEncryptionAlgorithm
		options  []jwe.EncryptOption
		otherKey bool
		change   func(t *testing.T, message []byte) []byte
	}{
		"a response key in a plain request":        {response: params{"jwk": good, "enc": "A256GCM"}, plain: true},
		"another enc for the response":             {response: params{"jwk": good, "enc": "A128CBC-HS256"}},
		"compression of the response":              {response: params{"jwk": good, "enc": "A256GCM", "zip": "DEF"}},
		"no key":                                   {response: params{"enc": "A256GCM"}},
		"a key of another curve":                   {response: params{"jwk": p384, "enc": "A256GCM"}},
		"a key off the curve":                      {response: params{"jwk": change("x", good["y"]), "enc": "A256GCM"}},
		"a key of another alg":                     {response: params{"jwk": change("alg", "ECDH-ES+A128KW"), "enc": "A256GCM"}},
		"a private key":                            {response: params{"jwk": change("d", good["x"]), "enc": "A256GCM"}},
		"not an object":                            {response: "yes"},
		"another enc for the request":              {enc: jwa.A128CBC_HS256()},
		"compression of the request":               {options: []jwe.EncryptOption{jwe.WithCompress(jwa.Deflate())}},
		"a key that is not the current one":        {otherKey: true},
		"a key to sign":                            {response: params{"jwk": change("use", "sig"), "enc": "A256GCM"}},
		"the JSON form":                            {change: jsonForm(nil)},
		"compression outside the protected header": {change: jsonForm(params{"zip": "DEF"})},
	} {
		t.Run(name, func(t *testing.T) {
			req, s := newCredentialRequest(t, "attestation_status_list")
			if tc.response != nil {
				req.body["credential_response_encryption"] = tc.response
			}
			if tc.enc == (jwa.ContentEncryptionAlgorithm{}) {
				tc.enc = jwa.A256GCM()
			}
			target := s
			if tc.otherKey {
				target = testService(t)
			}
			body, mediaType := encryptRequest(t, target, tc.enc, req.body, tc.options...), "application/jwt"
			if tc.plain {
				body, _ = json.Marshal(req.body)
				mediaType = "application/json"
			}
			if tc.change != nil {
				body = tc.change(t, body)
			}
			_, _, err := s.Credential(context.Background(), req.token, req.dpop, mediaType, body)
			var status *oauth2.Exception
			if !errors.As(err, &status) || status.Err.Code != "invalid_encryption_parameters" {
				t.Errorf("err = %v", err)
			}
			// Nothing was issued: the record is as it was, with no status entry.
			store := s.issuances.(*Store)
			rec, _ := store.FindByID(onlyRecord(t, store))
			if entries, err := store.AllEntries(); rec.Status == statusIssued || err != nil || len(entries) != 0 {
				t.Errorf("record %s, status entries %v, %v", rec.Status, entries, err)
			}
		})
	}
}

// jsonForm writes a compact JWE in the JSON form, with more in the header that
// is not protected.
func jsonForm(header map[string]any) func(*testing.T, []byte) []byte {
	return func(t *testing.T, message []byte) []byte {
		t.Helper()
		parts := strings.Split(string(message), ".")
		if len(parts) != 5 {
			t.Fatalf("%d parts", len(parts))
		}
		form := map[string]any{"protected": parts[0], "iv": parts[2], "ciphertext": parts[3], "tag": parts[4]}
		if header != nil {
			form["header"] = header
		}
		out, err := json.Marshal(form)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
}

func TestANullResponseEncryptionIsNone(t *testing.T) {
	req, s := newCredentialRequest(t, "attestation_status_list")
	req.body["credential_response_encryption"] = nil
	body, _ := json.Marshal(req.body)
	if _, mediaType, err := s.Credential(context.Background(), req.token, req.dpop, "application/json", body); err != nil || mediaType != "application/json" {
		t.Errorf("%s, %v", mediaType, err)
	}
}
