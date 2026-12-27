package oidcserver

import (
	"context"
	"crypto/subtle"
	"net/http"
)

// browserCookie has the secret of the browser that starts a login. Only that
// browser can see the login page, come back to it and get the authorization
// code (HAIP §5.1): somebody else who opens the same address, sent by the one
// who started it, would log that one in with their own credential.
//
// The prefix __Host- makes browsers refuse the cookie when another host of the
// domain sets it.
const browserCookie = "__Host-ohvea_browser"

type browserKeyContext struct{}

// BindBrowser gives the browser its cookie when it starts a login in provider,
// and tells the Storage which browser is asking. Without it, the Storage refuses
// every login.
func BindBrowser(provider http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := browserKey(r)
		if r.URL.Path == "/authorize" {
			if key == "" {
				key = randomToken(32)
			}
			http.SetCookie(w, &http.Cookie{
				Name: browserCookie, Value: key, Path: "/",
				MaxAge: int(authRequestTTL.Seconds()), HttpOnly: true,
				Secure: true, // also on http://localhost, which browsers trust (not Safari)
				// Lax: the client and the wallet's page bring the person with a link.
				SameSite: http.SameSiteLaxMode,
			})
		}
		provider.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), browserKeyContext{}, key)))
	})
}

// browserKey is the secret that the browser sends, empty when it has none. A
// second login in the same browser keeps it, so that the first one can end.
func browserKey(r *http.Request) string {
	cookie, err := r.Cookie(browserCookie)
	if err != nil {
		return ""
	}
	return cookie.Value
}

// startedIn says whether r comes from the browser that started the login.
func (a *authRequest) startedIn(r *http.Request) bool { return a.startedWith(browserKey(r)) }

func (a *authRequest) startedWith(key string) bool {
	return a.browserKey != "" && subtle.ConstantTimeCompare([]byte(a.browserKey), []byte(key)) == 1
}
