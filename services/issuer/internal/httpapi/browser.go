package httpapi

import (
	"crypto/rand"
	"net/http"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

// browserCookie names the browser that opens /authorize. The identification
// goes on only in that browser: who gets the link of a session of another person
// cannot identify for them.
const browserCookie = "__Host-identify"

// browserSecret returns the secret of the browser, and gives it one the first
// time. All its sessions share it, so two tabs work.
func browserSecret(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie(browserCookie); err == nil && c.Value != "" {
		return c.Value
	}
	secret := rand.Text()
	// Lax: the wallet, another site, sends the browser here.
	http.SetCookie(w, &http.Cookie{Name: browserCookie, Value: secret, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	return secret
}

// sameBrowser protects a page or a form of an identification session.
func (h *Handler) sameBrowser(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			writeAuthorizeError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid form body: "+err.Error()))
			return
		}
		session := r.PostForm.Get("session")
		if r.Method == http.MethodGet {
			session = r.URL.Query().Get("session")
		}
		var secret string
		if c, err := r.Cookie(browserCookie); err == nil {
			secret = c.Value
		}
		if err := h.authServer.CheckBrowser(session, secret); err != nil {
			writeAuthorizeError(w, err)
			return
		}
		next(w, r)
	}
}
