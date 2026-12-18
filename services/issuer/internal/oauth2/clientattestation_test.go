package oauth2_test

import (
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2/oauth2test"
)

func TestClientAttestationHeaders(t *testing.T) {
	v := oauth2.NewClientAttestationValidator(nil, testBaseURL)
	w := oauth2test.NewWIA(t, "wallet-1")
	wiaJWT, popJWT := w.JWTs(t)

	t.Run("valid, jwk header and cnf.jwk", func(t *testing.T) {
		id, err := v.ValidateHeaders(wiaJWT, popJWT)
		if err != nil || id != "wallet-1" {
			t.Fatalf("client_id = %q, %v", id, err)
		}
	})
	t.Run("both absent is not an error", func(t *testing.T) {
		if id, err := v.ValidateHeaders("", ""); id != "" || err != nil {
			t.Fatalf("= %q, %v", id, err)
		}
	})
	t.Run("only the PoP present", func(t *testing.T) {
		_, err := v.ValidateHeaders("", popJWT)
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
	t.Run("only the WIA present", func(t *testing.T) {
		_, err := v.ValidateHeaders(wiaJWT, "")
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
}

func TestClientAttestationForm(t *testing.T) {
	v := oauth2.NewClientAttestationValidator(nil, testBaseURL)
	wiaJWT, popJWT := oauth2test.NewWIA(t, "wallet-1").JWTs(t)

	if id, err := v.ValidateForm("", ""); id != "" || err != nil {
		t.Errorf("absent form assertion = %q, %v", id, err)
	}
	if id, err := v.ValidateForm(oauth2.ClientAssertionType, wiaJWT+"~"+popJWT); err != nil || id != "wallet-1" {
		t.Errorf("valid form assertion = %q, %v", id, err)
	}
	for name, args := range map[string][2]string{
		"unsupported type":   {"urn:other", wiaJWT + "~" + popJWT},
		"missing assertion":  {oauth2.ClientAssertionType, ""},
		"one part":           {oauth2.ClientAssertionType, wiaJWT},
		"three parts":        {oauth2.ClientAssertionType, wiaJWT + "~" + popJWT + "~x"},
		"assertion w/o type": {"", wiaJWT + "~" + popJWT},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := v.ValidateForm(args[0], args[1])
			assertOAuthError(t, err, 401, oauth2.InvalidClient)
		})
	}
}

func TestClientAttestationResolvePrefersHeaders(t *testing.T) {
	v := oauth2.NewClientAttestationValidator(nil, testBaseURL)
	headerWIA, headerPoP := oauth2test.NewWIA(t, "from-header").JWTs(t)
	formWIA, formPoP := oauth2test.NewWIA(t, "from-form").JWTs(t)
	form := formWIA + "~" + formPoP

	if id, err := v.Resolve(headerWIA, headerPoP, oauth2.ClientAssertionType, form); err != nil || id != "from-header" {
		t.Errorf("headers present = %q, %v", id, err)
	}
	if id, err := v.Resolve("", "", oauth2.ClientAssertionType, form); err != nil || id != "from-form" {
		t.Errorf("form fallback = %q, %v", id, err)
	}
	if id, err := v.Resolve("", "", "", ""); err != nil || id != "" {
		t.Errorf("nothing = %q, %v", id, err)
	}
	if _, err := v.Resolve(headerWIA, "", oauth2.ClientAssertionType, form); err == nil {
		t.Error("a broken header attestation must not fall back to the form")
	}
}

func TestClientAttestationClientIDFallsBackToClaim(t *testing.T) {
	v := oauth2.NewClientAttestationValidator(nil, testBaseURL)
	w := oauth2test.NewWIA(t, "")
	delete(w.Claims, "sub")
	w.Claims["client_id"] = "claimed-client"
	wiaJWT, popJWT := w.JWTs(t)
	if id, err := v.ValidateHeaders(wiaJWT, popJWT); err != nil || id != "claimed-client" {
		t.Fatalf("client_id = %q, %v", id, err)
	}
}

func TestClientAttestationAudienceIsOptionalWhenNoneExpected(t *testing.T) {
	v := oauth2.NewClientAttestationValidator(nil, "")
	w := oauth2test.NewWIA(t, "wallet-1")
	delete(w.Pop, "aud")
	wiaJWT, popJWT := w.JWTs(t)
	if id, err := v.ValidateHeaders(wiaJWT, popJWT); err != nil || id != "wallet-1" {
		t.Fatalf("= %q, %v", id, err)
	}
}

func TestClientAttestationCnfJKT(t *testing.T) {
	v := oauth2.NewClientAttestationValidator(nil, testBaseURL)
	w := oauth2test.NewWIA(t, "wallet-1")
	jkt, _ := oauth2.DPoPThumbprint(oauth2test.PublicJWK(t, w.Wallet))
	w.Claims["cnf"] = map[string]any{"jkt": jkt}
	w.PopOpts = func(o *oauth2test.Opts) { o.JWK = oauth2test.PublicJWK(t, w.Wallet) }
	wiaJWT, popJWT := w.JWTs(t)
	if id, err := v.ValidateHeaders(wiaJWT, popJWT); err != nil || id != "wallet-1" {
		t.Fatalf("cnf.jkt = %q, %v", id, err)
	}

	t.Run("PoP header carries no jwk", func(t *testing.T) {
		w.PopOpts = nil
		wiaJWT, popJWT := w.JWTs(t)
		_, err := v.ValidateHeaders(wiaJWT, popJWT)
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
	t.Run("PoP jwk is another key", func(t *testing.T) {
		w.PopOpts = func(o *oauth2test.Opts) { o.JWK = oauth2test.PublicJWK(t, oauth2test.NewKey(t)) }
		wiaJWT, popJWT := w.JWTs(t)
		_, err := v.ValidateHeaders(wiaJWT, popJWT)
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
	t.Run("PoP is not a JWS", func(t *testing.T) {
		wiaJWT, _ := w.JWTs(t)
		_, err := v.ValidateHeaders(wiaJWT, "garbage")
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
}

func TestClientAttestationRejects(t *testing.T) {
	v := oauth2.NewClientAttestationValidator(nil, testBaseURL)
	ago := func(d time.Duration) int64 { return time.Now().Add(-d).Unix() }

	for _, tc := range []struct {
		name   string
		mod    func(w *oauth2test.WIA)
		status int
		code   string
		want   string
	}{
		{"expired WIA", func(w *oauth2test.WIA) { w.Claims["exp"] = ago(time.Hour) }, 401, oauth2.InvalidClient, "has expired"},
		{"no cnf", func(w *oauth2test.WIA) { delete(w.Claims, "cnf") }, 401, oauth2.InvalidClient, "missing cnf"},
		{"cnf without a key", func(w *oauth2test.WIA) { w.Claims["cnf"] = map[string]any{} }, 401, oauth2.InvalidClient, "missing cnf"},
		{"cnf.jwk not a key", func(w *oauth2test.WIA) { w.Claims["cnf"] = map[string]any{"jwk": map[string]any{"kty": "nope"}} }, 401, oauth2.InvalidClient, "missing cnf"},
		{"PoP signed by another key", func(w *oauth2test.WIA) { w.Wallet = oauth2test.NewKey(t) }, 401, oauth2.InvalidClient, "PoP signature"},
		{"PoP for another server", func(w *oauth2test.WIA) { w.Pop["aud"] = "https://elsewhere.test" }, 401, oauth2.InvalidClientAttestation, "aud"},
		{"PoP without aud", func(w *oauth2test.WIA) { delete(w.Pop, "aud") }, 401, oauth2.InvalidClientAttestation, "aud"},
		{"PoP iat too old", func(w *oauth2test.WIA) { w.Pop["iat"] = ago(time.Hour) }, 401, oauth2.InvalidClient, "iat too old"},
		{"PoP iat in the future", func(w *oauth2test.WIA) { w.Pop["iat"] = time.Now().Add(time.Hour).Unix() }, 401, oauth2.InvalidClient, "iat too old"},
		{"PoP expired", func(w *oauth2test.WIA) { w.Pop["exp"] = ago(time.Minute) }, 401, oauth2.InvalidClient, "PoP JWT has expired"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := oauth2test.NewWIA(t, "wallet-1")
			tc.mod(w)
			wiaJWT, popJWT := w.JWTs(t)
			_, err := v.ValidateHeaders(wiaJWT, popJWT)
			assertOAuthError(t, err, tc.status, tc.code)
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error %q does not mention %q", err, tc.want)
			}
		})
	}

	t.Run("WIA is not a JWS", func(t *testing.T) {
		_, popJWT := oauth2test.NewWIA(t, "wallet-1").JWTs(t)
		_, err := v.ValidateHeaders("garbage", popJWT)
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
	t.Run("WIA signed by a key other than its jwk header", func(t *testing.T) {
		w := oauth2test.NewWIA(t, "wallet-1")
		wiaJWT := oauth2test.SignJWT(t, oauth2test.Opts{JWK: oauth2test.PublicJWK(t, oauth2test.NewKey(t)), Signer: w.Provider}, w.Claims)
		_, popJWT := w.JWTs(t)
		_, err := v.ValidateHeaders(wiaJWT, popJWT)
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
	t.Run("WIA header has neither x5c nor jwk", func(t *testing.T) {
		w := oauth2test.NewWIA(t, "wallet-1")
		wiaJWT := oauth2test.SignJWT(t, oauth2test.Opts{Signer: w.Provider}, w.Claims)
		_, popJWT := w.JWTs(t)
		_, err := v.ValidateHeaders(wiaJWT, popJWT)
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
}

func TestClientAttestationX5CAndTrustAnchor(t *testing.T) {
	w := oauth2test.NewWIA(t, "wallet-1")
	trusted := oauth2test.NewCA(t)
	w.Chain = trusted.LeafChain(t, w.Provider.Public())
	wiaJWT, popJWT := w.JWTs(t)

	t.Run("no anchor accepts any self-consistent chain", func(t *testing.T) {
		v := oauth2.NewClientAttestationValidator(nil, testBaseURL)
		if id, err := v.ValidateHeaders(wiaJWT, popJWT); err != nil || id != "wallet-1" {
			t.Fatalf("= %q, %v", id, err)
		}
	})
	t.Run("leaf issued by the pinned anchor", func(t *testing.T) {
		v := oauth2.NewClientAttestationValidator(trusted.Cert, testBaseURL)
		if id, err := v.ValidateHeaders(wiaJWT, popJWT); err != nil || id != "wallet-1" {
			t.Fatalf("= %q, %v", id, err)
		}
	})
	t.Run("leaf not issued by the pinned anchor", func(t *testing.T) {
		v := oauth2.NewClientAttestationValidator(oauth2test.NewCA(t).Cert, testBaseURL)
		_, err := v.ValidateHeaders(wiaJWT, popJWT)
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
		if !strings.Contains(err.Error(), "trusted Wallet Provider") {
			t.Errorf("unexpected error %v", err)
		}
	})
	t.Run("header jwk without x5c when an anchor is pinned", func(t *testing.T) {
		selfSigned := oauth2test.NewWIA(t, "wallet-1")
		wiaJWT, popJWT := selfSigned.JWTs(t)
		_, err := oauth2.NewClientAttestationValidator(trusted.Cert, testBaseURL).ValidateHeaders(wiaJWT, popJWT)
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
		if !strings.Contains(err.Error(), "x5c chain") {
			t.Errorf("unexpected error %v", err)
		}
	})
	t.Run("leaf that is not an EC key", func(t *testing.T) {
		rsaChain := trusted.RSALeafChain(t)
		w2 := oauth2test.NewWIA(t, "wallet-1")
		w2.Chain = rsaChain
		wiaJWT, popJWT := w2.JWTs(t)
		_, err := oauth2.NewClientAttestationValidator(nil, testBaseURL).ValidateHeaders(wiaJWT, popJWT)
		assertOAuthError(t, err, 401, oauth2.InvalidClient)
	})
}
