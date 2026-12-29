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
	if own := cookieValue(r, browserCookie); own != "" {
		return own
	}
	secret := rand.Text()
	// Lax: the wallet, another site, sends the browser here.
	http.SetCookie(w, &http.Cookie{Name: browserCookie, Value: secret, Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	return secret
}

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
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
		if err := h.authServer.CheckBrowser(session, cookieValue(r, browserCookie)); err != nil {
			writeAuthorizeError(w, err)
			return
		}
		next(w, r)
	}
}
