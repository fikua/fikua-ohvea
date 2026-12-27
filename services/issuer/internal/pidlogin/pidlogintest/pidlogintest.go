// Package pidlogintest is an OpenID Provider for the tests of pidlogin.
package pidlogintest

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2/oauth2test"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/pidlogin"
)

// CallbackURL is where the provider sends the browser back.
const CallbackURL = "https://issuer.test/identify/pid/callback"

// Provider is an OpenID Provider that answers the code "good" with claims, and a
// Login that uses it. challenge has to be the one of the redirect.
func Provider(t testing.TB, challenge *string, claims map[string]any) *pidlogin.Login {
	t.Helper()
	key := oauth2test.NewKey(t)
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	mux.HandleFunc("POST /oauth/token", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256([]byte(r.FormValue("code_verifier")))
		if r.FormValue("code") != "good" || base64.RawURLEncoding.EncodeToString(sum[:]) != *challenge {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"id_token": oauth2test.SignJWT(t, oauth2test.Opts{Signer: key, Typ: "JWT"}, claims)})
	})
	mux.HandleFunc("GET /keys", func(w http.ResponseWriter, _ *http.Request) {
		set := jwk.NewSet()
		public := oauth2test.PublicJWK(t, key)
		_ = public.Set("alg", "ES256")
		_ = set.AddKey(public)
		_ = json.NewEncoder(w).Encode(set)
	})
	claims["iss"] = srv.URL
	return pidlogin.New(pidlogin.Config{Issuer: srv.URL, ClientID: "issuer", Scope: "pid", CallbackURL: CallbackURL, HTTPClient: srv.Client()})
}
