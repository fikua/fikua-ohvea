package httpapi

import (
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"unicode"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/audit"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/claimset"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/credentialconfig"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/pidlogin"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/residents"
)

// ByPID identifies the person of a scheme with their PID, and takes the data of
// the credential from a register, never from the person (ARF 3.0 ISSU_27a to
// ISSU_27c).
type ByPID struct {
	Login    *pidlogin.Login
	Register *residents.Register
	// Wallets are the origins of the redirect_uri of the wallets that can use
	// it. The attestation of a wallet does not say its redirect_uri, so without
	// this somebody could take the code of another person to their own page.
	Wallets []string
}

func (b ByPID) wallet(redirectURI string) bool {
	from := origin(redirectURI)
	return from != "" && slices.ContainsFunc(b.Wallets, func(w string) bool { return origin(w) == from })
}

// origin is the origin of a URL as browsers write it. It is empty when there is
// none, and for a host that is not ASCII: a browser and ToLower do not agree on
// some letters, so two different hosts would look the same here.
func origin(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Hostname() == "" || strings.ContainsFunc(u.Host, func(r rune) bool { return r > unicode.MaxASCII }) {
		return ""
	}
	host := strings.ToLower(u.Host)
	switch u.Scheme {
	case "https":
		host = strings.TrimSuffix(host, ":443")
	case "http":
		host = strings.TrimSuffix(host, ":80")
	}
	return u.Scheme + "://" + host
}

const (
	pidCallbackPath = "/identify/pid/callback"
	pidCookie       = "__Secure-pid_login"
	sourcePID       = "pid_presentation"
)

// PIDCallbackPath is where the OpenID Provider sends the browser back.
const PIDCallbackPath = pidCallbackPath

// Identification says how the person of each scheme shows who they are, when
// there is no offer. A scheme that is not in byPID takes the data that the
// person writes, only when selfDeclared: nobody checks it. Call it before
// Routes.
func (h *Handler) Identification(byPID map[string]ByPID, selfDeclared bool) {
	h.byPID, h.selfDeclared = byPID, selfDeclared
}

// howView is the page of a credential that does not take written data.
type howView struct {
	Session, Title, Text, Error string
	WithPID                     bool
}

// otherWay is how to identify for a session whose credential does not take the
// data that a person writes; ok is false for one that does.
func (h *Handler) otherWay(session string) (howView, bool) {
	if _, ok := h.pidMethod(session); ok {
		return howView{Session: session, WithPID: true, Title: "Identify with your PID",
			Text: "The issuer reads your name and date of birth from your PID, and looks for you in its register."}, true
	}
	if h.selfDeclared {
		return howView{}, false
	}
	return howView{Session: session, Title: "Ask the issuer for this credential",
		Text: "The issuer checks your identity in person first. Then it gives you an offer and an activation code."}, true
}

func (h *Handler) pidMethod(session string) (ByPID, bool) {
	configID, err := h.authServer.ResolveIdentifyScope(session)
	if err != nil {
		return ByPID{}, false
	}
	method, ok := h.byPID[credentialconfig.SchemeID(configID)]
	return method, ok
}

// identifyPID implements POST /identify/pid: the browser goes to present the PID.
func (h *Handler) identifyPID(w http.ResponseWriter, r *http.Request) {
	session := r.PostFormValue("session")
	method, ok := h.pidMethod(session)
	if _, isOffer, err := h.authServer.PendingOffer(session); err != nil || isOffer || !ok {
		writeAuthorizeError(w, oauth2.BadRequest(oauth2.InvalidRequest, "This session does not identify with a PID"))
		return
	}
	if !method.wallet(h.authServer.PendingRedirect(session)) {
		writeAuthorizeError(w, oauth2.BadRequest(oauth2.InvalidRequest, "This wallet cannot get the credential with the PID. Ask the issuer for an offer."))
		return
	}
	redirect, state, err := method.Login.Start(session)
	if err != nil {
		writeAuthorizeError(w, oauth2.ServiceUnavailable(oauth2.InvalidRequest, "Try again in some minutes"))
		return
	}
	// Lax: the way back is a navigation from another site.
	http.SetCookie(w, &http.Cookie{Name: pidCookie, Value: state, Path: pidCallbackPath, MaxAge: 600, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

// identifyPIDCallback implements GET /identify/pid/callback, the way back with
// the answer about the PID.
func (h *Handler) identifyPIDCallback(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: pidCookie, Path: pidCallbackPath, MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	q := r.URL.Query()
	session, person, method, err := h.finishPID(r, q.Get("state"), cookieValue(r, pidCookie), q.Get("code"))
	if errors.Is(err, pidlogin.ErrNotStarted) {
		writeAuthorizeError(w, oauth2.BadRequest(oauth2.InvalidRequest, "This browser did not start this identification, or it is over. Start again from the wallet."))
		return
	}
	if err != nil {
		slog.WarnContext(r.Context(), "person not identified with the PID", "error.type", "identification.pid", "error.message", err.Error())
		h.notIdentified(w, session, http.StatusBadGateway, "The PID could not be checked. Try again.")
		return
	}
	data, ok := method.Register.Find(person)
	if !ok {
		h.notIdentified(w, session, http.StatusForbidden, "The register has nobody with this name and date of birth.")
		return
	}
	h.completeFromRegister(w, r, session, data)
}

// finishPID ends the login in the method that started it.
func (h *Handler) finishPID(r *http.Request, state, cookie, code string) (string, residents.Person, ByPID, error) {
	for _, method := range h.byPID {
		session, person, err := method.Login.Finish(r.Context(), state, cookie, code)
		if errors.Is(err, pidlogin.ErrNotStarted) {
			continue
		}
		// The time of the session can end while the person is at the provider.
		if h.authServer.CheckBrowser(session, cookieValue(r, browserCookie)) != nil {
			return "", residents.Person{}, ByPID{}, pidlogin.ErrNotStarted
		}
		return session, person, method, err
	}
	return "", residents.Person{}, ByPID{}, pidlogin.ErrNotStarted
}

func (h *Handler) notIdentified(w http.ResponseWriter, session string, status int, problem string) {
	view, ok := h.otherWay(session)
	if !ok {
		writeAuthorizeError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid or expired identification session"))
		return
	}
	view.Error = problem
	renderPage(w, status, howTemplate, view)
}

func (h *Handler) completeFromRegister(w http.ResponseWriter, r *http.Request, session string, input map[string]string) {
	fields, err := h.identifyFormFor(session)
	if err != nil {
		writeAuthorizeError(w, err)
		return
	}
	data, err := claimset.Parse(fields, input)
	if err != nil {
		slog.ErrorContext(r.Context(), "an entry of the register is not valid", "error.type", "identification.register", "error.message", err.Error())
		h.notIdentified(w, session, http.StatusBadGateway, "Your data in the register is not complete. Ask the issuer.")
		return
	}
	redirect, cookieValue, err := h.authServer.CompleteIdentification(r.Context(), session, data, sourcePID, "")
	count(r.Context(), opIdentificationComplete, err)
	if err != nil {
		writeAuthorizeError(w, err)
		return
	}
	if cookieValue != "" {
		h.setIdentifiedCookie(w, cookieValue)
	}
	audit.IdentityVerified(r.Context())
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}
