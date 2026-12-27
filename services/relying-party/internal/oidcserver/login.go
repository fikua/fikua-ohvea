package oidcserver

import (
	"context"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"time"

	"rsc.io/qr"

	"github.com/zitadel/oidc/v3/pkg/op"

	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oidcclients"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/verifier"
	"github.com/fikua/fikua-ohvea/services/relying-party/web"
)

// LoginHandler is this bridge's replacement for a classic username/
// password login page: op.Client.LoginURL (see client.go) points every
// Relying Party's browser here instead. It starts an OID4VP verification
// session scoped to that Relying Party's own configuration (which
// credential, which claims — see oidcclients.Client), shows the QR code of
// its Authorization Request, and reads the verification session on each
// page load until it resolves — completing the AuthRequest and handing
// the browser back to op.AuthorizeCallback only once a real presentation
// has been verified. There is no other way to reach a "done" AuthRequest
// through this bridge: unlike a password form, a person cannot simply
// submit credentials here — the wallet has to actually answer.
type LoginHandler struct {
	storage      *Storage
	clients      *oidcclients.Registry
	verifier     *verifier.Service
	authCallback func(ctx context.Context, requestID string) string
	// walletURL is a web wallet that takes the request on its own URL
	// (WithWebWallet); empty when there is none.
	walletURL string
	// issuer is this bridge's own issuer identifier (baseURL+BasePath).
	// authCallback (op.AuthCallbackURL) builds an absolute URL from
	// whatever issuer op.IssuerFromContext finds on the context it is
	// called with — which is normally set by op's own request
	// interceptor (see op.CreateRouter), but /oidc/v1/login is this
	// bridge's OWN handler, mounted
	// alongside the op.Provider rather than behind it, so a request's
	// context here never carries that value. Every call site below
	// injects it explicitly via op.ContextWithIssuer instead of passing
	// r.Context() as-is — omitting this produces a relative,
	// unfollowable redirect (caught by this package's own
	// TestFullLoginToTokenFlow).
	issuer string
}

// NewLoginHandler builds a LoginHandler. authCallbackURL is
// op.AuthCallbackURL(provider) — threaded in from cmd/idp/main.go, which
// is the one place both the op.Provider and this handler are
// constructed, rather than this package importing op.Provider itself and
// creating a circular build step with whatever wires Storage into it.
// issuer is that same provider's own issuer identifier — see the
// LoginHandler.issuer field's doc comment for why this handler cannot
// simply read it off an incoming request's context the way op's own
// handlers do.
func NewLoginHandler(storage *Storage, clients *oidcclients.Registry, verifierService *verifier.Service, authCallbackURL func(context.Context, string) string, issuer string) *LoginHandler {
	return &LoginHandler{storage: storage, clients: clients, verifier: verifierService, authCallback: authCallbackURL, issuer: issuer}
}

// WithWebWallet adds to the login page a link that opens the request in a
// web wallet (walletURL, e.g. https://ohvea-wallet.fikua.com): a web app
// cannot receive the openid4vp:// scheme. Empty: no such link.
func (h *LoginHandler) WithWebWallet(walletURL string) *LoginHandler {
	h.walletURL = strings.TrimSuffix(walletURL, "/")
	return h
}

// callbackURL is authCallback with this bridge's own issuer injected
// into the context — see the issuer field's doc comment.
func (h *LoginHandler) callbackURL(ctx context.Context, requestID string) string {
	return h.authCallback(op.ContextWithIssuer(ctx, h.issuer), requestID)
}

// ServeHTTP handles GET /oidc/v1/login?id={authRequestID}. The first load
// starts the OID4VP verification session and shows its QR code. The page
// has no JavaScript: it reloads itself every loginRefreshSeconds. Each
// load reads the session; once the presentation is verified, it redirects
// the browser to op's callback, which mints the authorization code.
func (h *LoginHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	authRequestID := r.URL.Query().Get("id")
	if authRequestID == "" {
		http.Error(w, "missing id", http.StatusBadRequest)
		return
	}
	ar, ok := h.storage.internalStore().getAuthRequest(authRequestID)
	if !ok {
		http.Error(w, "unknown or expired login request", http.StatusNotFound)
		return
	}
	if ar.Done() {
		// Re-visiting a completed login (e.g. a refreshed tab) — send the
		// browser straight to the callback rather than starting a second,
		// pointless verification session.
		http.Redirect(w, r, h.callbackURL(r.Context(), ar.id), http.StatusFound)
		return
	}

	client, ok := h.clients.Lookup(ar.clientID)
	if !ok {
		// Cannot happen through op's own flow (CreateAuthRequest already
		// validated the client), but this handler is reachable directly
		// by URL, so it re-checks rather than trusting the query string.
		http.Error(w, "unknown client", http.StatusBadRequest)
		return
	}

	// Per OpenID4VP 1.0 §5.5, the AuthRequest's own scope names which
	// credential this login presents — see oidcclients.Registry.
	// ResolveCredentialScope's doc comment for why this is resolved
	// against a bridge-published catalogue rather than fixed on the
	// client's own registration.
	credentialScope, ok := h.clients.ResolveCredentialScope(ar.scopes)
	if !ok {
		http.Error(w, "the requested scope names no known credential to present", http.StatusBadRequest)
		return
	}

	verificationSessionID, ok := h.verificationSessionFor(ar)
	if !ok {
		result, err := h.verifier.CreateSession(verifier.CreateSessionRequest{
			Credentials: []verifier.CredentialRequest{{
				ID:             requestedCredentialID,
				CredentialType: credentialScope.CredentialType,
				Claims:         credentialScope.Claims,
			}},
			Internal: true,
		})
		if err != nil {
			http.Error(w, "failed to start verification: "+err.Error(), http.StatusBadGateway)
			return
		}
		h.storage.internalStore().linkVerificationSession(ar.id, result.SessionID)
		verificationSessionID = result.SessionID
	}

	release := releasedClaims{enabled: client.ReleaseClaims, names: credentialScope.Claims}
	switch state, errMsg := h.resolve(ar, verificationSessionID, release); state {
	case loginDone:
		http.Redirect(w, r, h.callbackURL(r.Context(), ar.id), http.StatusSeeOther)
		return
	case loginFailed:
		renderLoginPage(w, http.StatusOK, loginView{Error: errMsg})
		return
	}

	authorizeURL, ok := h.authorizationRequestURL(verificationSessionID)
	if !ok {
		http.Error(w, "verification session expired", http.StatusGone)
		return
	}
	svg, err := qrSVG(authorizeURL)
	if err != nil {
		http.Error(w, "failed to draw the QR code", http.StatusInternalServerError)
		return
	}
	// template.URL: html/template would otherwise replace the openid4vp:
	// scheme, which it does not know, with "#ZgotmplZ". The URL is built
	// here from the verifier's own values, with an escaped query.
	view := loginView{Refresh: loginRefreshSeconds, QR: svg, AuthorizeURL: template.URL(authorizeURL)} //nolint:gosec // built above, query escaped
	if h.walletURL != "" {
		// The same query on the web wallet's own URL.
		view.WebWalletURL = template.URL(h.walletURL + "/" + authorizeURL[len("openid4vp://"):]) //nolint:gosec // configured URL + escaped query
	}
	renderLoginPage(w, http.StatusOK, view)
}

// requestedCredentialID is the DCQL id of the one credential a login asks for.
const requestedCredentialID = "requested_credential"

// releasedClaims is what of a verified presentation a client receives in
// its ID Token: nothing unless the client has ReleaseClaims, and then only
// the claims the credential scope names.
type releasedClaims struct {
	enabled bool
	names   []string
}

func (r releasedClaims) from(disclosed map[string]any) map[string]any {
	if !r.enabled || len(r.names) == 0 {
		return nil
	}
	out := make(map[string]any, len(r.names))
	for _, name := range r.names {
		if v, ok := disclosed[name]; ok {
			out[name] = v
			continue
		}
		// "address.locality": the Verifier returns the object with only the
		// members that were asked for.
		object, _, _ := strings.Cut(name, ".")
		if v, ok := disclosed[object]; ok {
			out[object] = v
		}
	}
	return out
}

// verificationSessionFor returns the OID4VP session already started for
// this AuthRequest, if a previous page load began one — a page refresh
// must not mint a second QR/session for the same login.
func (h *LoginHandler) verificationSessionFor(ar *authRequest) (string, bool) {
	return h.storage.internalStore().getVerificationSession(ar.id)
}

// loginState is what the login page shows for an AuthRequest.
type loginState int

const (
	loginPending loginState = iota
	loginDone
	loginFailed
)

// resolve reads the verification session of ar. When the wallet's
// presentation is verified, it completes the AuthRequest: it sets the
// subject from SubjectID, and deletes the session. errMsg is set for loginFailed.
func (h *LoginHandler) resolve(ar *authRequest, verificationSessionID string, release releasedClaims) (state loginState, errMsg string) {
	if ar.Done() {
		return loginDone, ""
	}
	v, found := h.verifier.Session(verificationSessionID)
	if !found {
		// Another load of the page can complete the login, and delete the
		// session, between the two reads.
		if ar.Done() {
			return loginDone, ""
		}
		return loginPending, ""
	}
	switch v.Status {
	case "verified":
		if v.SubjectID == "" {
			// Should not happen: the verifier sets one for each verified
			// presentation. An ID Token with no subject is not acceptable.
			return loginFailed, "verification succeeded but produced no subject identifier"
		}
		ar.claims = release.from(v.VerifiedClaims[requestedCredentialID])
		ar.subject = v.SubjectID
		ar.doneAt = time.Now()
		h.verifier.Discard(verificationSessionID)
		return loginDone, ""
	case "failed":
		return loginFailed, v.Error
	default:
		return loginPending, ""
	}
}

// loginRefreshSeconds is how often the login page reloads itself while
// the presentation is pending. The page has no JavaScript: a meta refresh
// asks this handler again, and it redirects once the login is done.
const loginRefreshSeconds = 2

var loginPageTemplate = web.Page("login.html")

type loginView struct {
	Refresh      int
	QR           template.HTML
	AuthorizeURL template.URL
	WebWalletURL template.URL
	Error        string
}

func renderLoginPage(w http.ResponseWriter, status int, view loginView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = loginPageTemplate.Execute(w, view)
}

// authorizationRequestURL is the OID4VP Authorization Request the wallet
// scans: the client_id and the request_uri of the signed Request Object
// (OID4VP 1.0 §5.10, request by reference).
func (h *LoginHandler) authorizationRequestURL(verificationSessionID string) (string, bool) {
	v, ok := h.verifier.Session(verificationSessionID)
	if !ok {
		return "", false
	}
	q := url.Values{"client_id": {v.ClientID}, "request_uri": {h.verifier.RequestURI(verificationSessionID)}}
	return "openid4vp://?" + q.Encode(), true
}

// qrSVG draws text as a QR code in SVG, one rect per dark module, with a
// quiet zone of four modules (ISO/IEC 18004).
func qrSVG(text string) (template.HTML, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return "", err
	}
	const quiet = 4
	size := code.Size + 2*quiet
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="280" height="280" shape-rendering="crispEdges" role="img" aria-label="QR code of the presentation request"><rect width="%d" height="%d" fill="#fff"/><path fill="#000" d="`, size, size, size, size)
	for y := 0; y < code.Size; y++ {
		for x := 0; x < code.Size; x++ {
			if code.Black(x, y) {
				fmt.Fprintf(&b, "M%d %dh1v1h-1z", x+quiet, y+quiet)
			}
		}
	}
	b.WriteString(`"/></svg>`)
	// Only numbers and fixed markup: safe to mark as HTML.
	return template.HTML(b.String()), nil //nolint:gosec // generated from integers only
}
