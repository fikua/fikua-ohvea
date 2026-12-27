package oauth2_test

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/internal/trust"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2/oauth2test"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/walletunit"
)

func TestClientAttestationHeaders(t *testing.T) {
	v := oauth2.NewClientAttestationValidator(oauth2test.TrustAnyProvider, testBaseURL)
	w := oauth2test.NewWIA(t, "wallet-1")
	wiaJWT, popJWT := w.JWTs(t)

	t.Run("valid", func(t *testing.T) {
		id, err := v.ValidateHeaders(context.Background(), wiaJWT, popJWT)
		if err != nil || id.ClientID != "wallet-1" {
			t.Fatalf("client_id = %v, %v", id, err)
		}
	})
	t.Run("both absent is not an error", func(t *testing.T) {
		if id, err := v.ValidateHeaders(context.Background(), "", ""); id.ClientID != "" || err != nil {
			t.Fatalf("= %v, %v", id, err)
		}
	})
	t.Run("only the PoP present", func(t *testing.T) {
		_, err := v.ValidateHeaders(context.Background(), "", popJWT)
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
	t.Run("only the WIA present", func(t *testing.T) {
		_, err := v.ValidateHeaders(context.Background(), wiaJWT, "")
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
}

func TestClientAttestationForm(t *testing.T) {
	v := oauth2.NewClientAttestationValidator(oauth2test.TrustAnyProvider, testBaseURL)
	wiaJWT, popJWT := oauth2test.NewWIA(t, "wallet-1").JWTs(t)

	if id, err := v.ValidateForm(context.Background(), "", ""); id.ClientID != "" || err != nil {
		t.Errorf("absent form assertion = %v, %v", id, err)
	}
	if id, err := v.ValidateForm(context.Background(), oauth2.ClientAssertionType, wiaJWT+"~"+popJWT); err != nil || id.ClientID != "wallet-1" {
		t.Errorf("valid form assertion = %v, %v", id, err)
	}
	for name, args := range map[string][2]string{
		"unsupported type":   {"urn:other", wiaJWT + "~" + popJWT},
		"missing assertion":  {oauth2.ClientAssertionType, ""},
		"one part":           {oauth2.ClientAssertionType, wiaJWT},
		"three parts":        {oauth2.ClientAssertionType, wiaJWT + "~" + popJWT + "~x"},
		"assertion w/o type": {"", wiaJWT + "~" + popJWT},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := v.ValidateForm(context.Background(), args[0], args[1])
			assertOAuthError(t, err, 401, oauth2.InvalidClient)
		})
	}
}

func TestClientAttestationResolvePrefersHeaders(t *testing.T) {
	v := oauth2.NewClientAttestationValidator(oauth2test.TrustAnyProvider, testBaseURL)
	headerWIA, headerPoP := oauth2test.NewWIA(t, "from-header").JWTs(t)
	formWIA, formPoP := oauth2test.NewWIA(t, "from-form").JWTs(t)
	form := formWIA + "~" + formPoP

	if id, err := v.Resolve(context.Background(), headerWIA, headerPoP, oauth2.ClientAssertionType, form); err != nil || id.ClientID != "from-header" {
		t.Errorf("headers present = %v, %v", id, err)
	}
	if id, err := v.Resolve(context.Background(), "", "", oauth2.ClientAssertionType, form); err != nil || id.ClientID != "from-form" {
		t.Errorf("form fallback = %v, %v", id, err)
	}
	if id, err := v.Resolve(context.Background(), "", "", "", ""); err != nil || id.ClientID != "" {
		t.Errorf("nothing = %v, %v", id, err)
	}
	if _, err := v.Resolve(context.Background(), headerWIA, "", oauth2.ClientAssertionType, form); err == nil {
		t.Error("a broken header attestation must not fall back to the form")
	}
}

func TestClientAttestationCnfJKT(t *testing.T) {
	v := oauth2.NewClientAttestationValidator(oauth2test.TrustAnyProvider, testBaseURL)
	w := oauth2test.NewWIA(t, "wallet-1")
	jkt, _ := oauth2.DPoPThumbprint(oauth2test.PublicJWK(t, w.Wallet))
	w.Claims["cnf"] = map[string]any{"jkt": jkt}
	w.PopOpts = func(o *oauth2test.Opts) { o.JWK = oauth2test.PublicJWK(t, w.Wallet) }
	wiaJWT, popJWT := w.JWTs(t)
	if id, err := v.ValidateHeaders(context.Background(), wiaJWT, popJWT); err != nil || id.ClientID != "wallet-1" {
		t.Fatalf("cnf.jkt = %v, %v", id, err)
	}

	t.Run("PoP header carries no jwk", func(t *testing.T) {
		w.PopOpts = nil
		wiaJWT, popJWT := w.JWTs(t)
		_, err := v.ValidateHeaders(context.Background(), wiaJWT, popJWT)
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
	t.Run("PoP jwk is another key", func(t *testing.T) {
		w.PopOpts = func(o *oauth2test.Opts) { o.JWK = oauth2test.PublicJWK(t, oauth2test.NewKey(t)) }
		wiaJWT, popJWT := w.JWTs(t)
		_, err := v.ValidateHeaders(context.Background(), wiaJWT, popJWT)
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
	t.Run("PoP is not a JWS", func(t *testing.T) {
		wiaJWT, _ := w.JWTs(t)
		_, err := v.ValidateHeaders(context.Background(), wiaJWT, "garbage")
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
}

func TestClientAttestationRejects(t *testing.T) {
	v := oauth2.NewClientAttestationValidator(oauth2test.TrustAnyProvider, testBaseURL)
	ago := func(d time.Duration) int64 { return time.Now().Add(-d).Unix() }

	for _, tc := range []struct {
		name   string
		mod    func(w *oauth2test.WIA)
		status int
		code   string
		want   string
	}{
		{"expired WIA", func(w *oauth2test.WIA) { w.Claims["exp"] = ago(time.Hour) }, 401, oauth2.InvalidClient, "has expired"},
		{"WIA without exp", func(w *oauth2test.WIA) { delete(w.Claims, "exp") }, 401, oauth2.InvalidClient, "no exp"},
		{"WIA without sub", func(w *oauth2test.WIA) { delete(w.Claims, "sub"); w.Claims["client_id"] = "x" }, 401, oauth2.InvalidClient, "no sub"},
		{"WIA of another typ", func(w *oauth2test.WIA) { w.Opts = func(o *oauth2test.Opts) { o.Typ = "JWT" } }, 401, oauth2.InvalidClient, "typ must be oauth-client-attestation+jwt"},
		{"PoP of another typ", func(w *oauth2test.WIA) { w.PopOpts = func(o *oauth2test.Opts) { o.Typ = "dpop+jwt" } }, 401, oauth2.InvalidClient, "typ must be oauth-client-attestation-pop+jwt"},
		{"WIA signed by a key other than its x5c", func(w *oauth2test.WIA) { w.Provider = oauth2test.NewKey(t) }, 401, oauth2.InvalidClient, "signature verification failed"},
		{"WIA with a jwk and no x5c", func(w *oauth2test.WIA) {
			w.Opts = func(o *oauth2test.Opts) { o.X5C, o.JWK = nil, oauth2test.PublicJWK(t, w.Provider) }
		}, 401, oauth2.InvalidClient, "x5c chain"},
		{"WIA provider with an RSA key", func(w *oauth2test.WIA) { w.Chain = oauth2test.NewCA(t).RSALeafChain(t) }, 401, oauth2.InvalidClient, "not an EC key"},
		{"no cnf", func(w *oauth2test.WIA) { delete(w.Claims, "cnf") }, 401, oauth2.InvalidClient, "missing cnf"},
		{"cnf without a key", func(w *oauth2test.WIA) { w.Claims["cnf"] = map[string]any{} }, 401, oauth2.InvalidClient, "missing cnf"},
		{"cnf.jwk not a key", func(w *oauth2test.WIA) { w.Claims["cnf"] = map[string]any{"jwk": map[string]any{"kty": "nope"}} }, 401, oauth2.InvalidClient, "missing cnf"},
		{"PoP signed by another key", func(w *oauth2test.WIA) { w.Wallet = oauth2test.NewKey(t) }, 401, oauth2.InvalidClient, "PoP signature"},
		{"PoP for another server", func(w *oauth2test.WIA) { w.Pop["aud"] = "https://elsewhere.test" }, 401, oauth2.InvalidClientAttestation, "aud"},
		{"PoP without aud", func(w *oauth2test.WIA) { delete(w.Pop, "aud") }, 401, oauth2.InvalidClientAttestation, "aud"},
		{"PoP without iat", func(w *oauth2test.WIA) { delete(w.Pop, "iat") }, 401, oauth2.InvalidClient, "no iat"},
		{"PoP iat too old", func(w *oauth2test.WIA) { w.Pop["iat"] = ago(time.Hour) }, 401, oauth2.InvalidClient, "iat too old"},
		{"PoP iat in the future", func(w *oauth2test.WIA) { w.Pop["iat"] = time.Now().Add(time.Hour).Unix() }, 401, oauth2.InvalidClient, "iat too old"},
		{"PoP expired", func(w *oauth2test.WIA) { w.Pop["exp"] = ago(time.Minute) }, 401, oauth2.InvalidClient, "PoP JWT has expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := oauth2test.NewWIA(t, "wallet-1")
			tc.mod(w)
			wiaJWT, popJWT := w.JWTs(t)
			_, err := v.ValidateHeaders(context.Background(), wiaJWT, popJWT)
			assertOAuthError(t, err, tc.status, tc.code)
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}

	t.Run("WIA with a malformed x5c", func(t *testing.T) {
		wiaJWT, popJWT := oauth2test.NewWIA(t, "wallet-1").JWTs(t)
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"ES256","typ":"oauth-client-attestation+jwt","x5c":["AAAA"]}`))
		_, rest, _ := strings.Cut(wiaJWT, ".")
		_, err := v.ValidateHeaders(context.Background(), header+"."+rest, popJWT)
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
	t.Run("WIA is not a JWS", func(t *testing.T) {
		_, popJWT := oauth2test.NewWIA(t, "wallet-1").JWTs(t)
		_, err := v.ValidateHeaders(context.Background(), "garbage", popJWT)
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
}

func TestClientAttestationChecksTheWalletProvider(t *testing.T) {
	w := oauth2test.NewWIA(t, "wallet-1")
	wiaJWT, popJWT := w.JWTs(t)

	for name, tc := range map[string]struct {
		answer error
		status int
		code   string
	}{
		"in the list":     {nil, 0, ""},
		"not in the list": {trust.ErrNotTrusted, 401, oauth2.InvalidClient},
		"no list":         {errors.New("the list is down"), 503, oauth2.ServerError},
	} {
		t.Run(name, func(t *testing.T) {
			var got []*x509.Certificate
			v := oauth2.NewClientAttestationValidator(func(_ context.Context, chain []*x509.Certificate, _ walletunit.Instance) error {
				got = chain
				return tc.answer
			}, testBaseURL)
			id, err := v.ValidateHeaders(context.Background(), wiaJWT, popJWT)
			if len(got) != 1 || !w.Provider.PublicKey.Equal(got[0].PublicKey) {
				t.Fatalf("checked chain %v, want the signer of the WIA", got)
			}
			if tc.answer == nil {
				if err != nil || id.ClientID != "wallet-1" {
					t.Errorf("= %v, %v", id, err)
				}
				return
			}
			assertOAuthError(t, err, tc.status, tc.code)
			if strings.Contains(err.Error(), "down") {
				t.Errorf("the answer shows the cause: %v", err)
			}
		})
	}
}
