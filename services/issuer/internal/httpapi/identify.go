package httpapi

import (
	"html/template"
	"io/fs"
	"net/http"
	"strings"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/audit"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/authserver"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/credentialconfig"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/web"
)

// The identification page is the one browser page of the authorization
// flow. The server renders it with html/template, and it has no
// JavaScript: its form posts back here and every answer is a redirect.
//
// TODO(x509): identification with a client certificate is not ported yet.
// It needs an mTLS route in Traefik for this host first (clientAuthType
// RequestClientCert and the passTLSClientCert middleware, as the old
// cert.fikua.com setup did). A handler can then read the forwarded
// certificate, pre-fill the form with its subject and call
// CompleteIdentification with source_type "x509_cert".

var (
	identifyTemplate = template.Must(template.ParseFS(web.Templates, "templates/identify.html"))
	staticFS         = mustSub(web.Static, "static")
)

// backendClaims are claims the issuer fills in itself. The form does not
// ask for them, and a posted value for them is ignored.
var backendClaims = map[string]bool{"issuing_authority": true, "issuing_country": true}

const (
	sourceManualForm = "manual_form"
	sourceRefManual  = "User manual input"
)

func mustSub(fsys fs.FS, dir string) fs.FS {
	sub, err := fs.Sub(fsys, dir)
	if err != nil {
		panic(err)
	}
	return sub
}

type identifyField struct {
	Name     string
	Label    string
	Type     string
	Required bool
	Value    string
	Missing  bool
}

type identifyView struct {
	Session string
	Error   string
	Fields  []identifyField
}

// identifyFields builds the form fields from the claim metadata of the
// credential being issued. Which fields are required and which are dates
// comes from the credential's own scheme, not from a fixed list.
func identifyFields(claims []credentialconfig.Claim) []identifyField {
	fields := make([]identifyField, 0, len(claims))
	for _, c := range claims {
		if len(c.Path) != 1 || backendClaims[c.Path[0]] {
			continue
		}
		f := identifyField{Name: c.Path[0], Label: c.Path[0], Type: "text", Required: c.Mandatory}
		if len(c.Display) > 0 && c.Display[0].Name != "" {
			f.Label = c.Display[0].Name
		}
		if c.IsDate {
			f.Type = "date"
		}
		fields = append(fields, f)
	}
	return fields
}

// identifyFormFor resolves the pending session's credential and returns
// its form fields. An unknown session, or a credential this issuer does
// not offer, is an error to show on the authorization error page.
func (h *Handler) identifyFormFor(session string) ([]identifyField, error) {
	credentialConfigID, err := h.authServer.ResolveIdentifyScope(session)
	if err != nil {
		return nil, err
	}
	claims, err := h.credentialClaims(credentialConfigID)
	if err != nil {
		return nil, oauth2.ServiceUnavailable(oauth2.InvalidRequest, "Could not load claim metadata: "+err.Error())
	}
	return identifyFields(claims), nil
}

// identifyPage implements GET /identify/?session=...: the identification
// form for the credential that the pending authorization asks for.
func (h *Handler) identifyPage(w http.ResponseWriter, r *http.Request) {
	session := r.URL.Query().Get("session")
	fields, err := h.identifyFormFor(session)
	if err != nil {
		writeAuthorizeError(w, err)
		return
	}
	renderIdentify(w, http.StatusOK, identifyView{Session: session, Fields: fields})
}

// identifyComplete implements POST /identify/complete, the form submit.
// It checks the required fields, marks the deferred authorization as
// identified (setting a cookie that names that session) and redirects the
// browser back to /authorize?request_uri=<original>, not to the client's
// own redirect_uri: FAPI 2.0 Security Profile §5.3.2.2 Note 3 requires
// that a second /authorize visit completes the OAuth2 response (see
// authserver.CompleteIdentification). Only the claims of the form are
// taken from the request; any other posted value is ignored.
func (h *Handler) identifyComplete(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeAuthorizeError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid form body: "+err.Error()))
		return
	}
	session := r.PostForm.Get("session")
	fields, err := h.identifyFormFor(session)
	if err != nil {
		writeAuthorizeError(w, err)
		return
	}

	data := make(map[string]any, len(fields))
	missing := false
	for i := range fields {
		value := strings.TrimSpace(r.PostForm.Get(fields[i].Name))
		fields[i].Value = value
		if value == "" {
			fields[i].Missing = fields[i].Required
			missing = missing || fields[i].Required
			continue
		}
		data[fields[i].Name] = value
	}
	if missing {
		renderIdentify(w, http.StatusUnprocessableEntity, identifyView{Session: session, Fields: fields, Error: "Fill in every required field."})
		return
	}

	redirect, cookieValue, err := h.authServer.CompleteIdentification(r.Context(), session, data, sourceManualForm, sourceRefManual)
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

// identifyReject implements POST /identify/reject, the "Deny access"
// button: the browser goes back to the client's redirect_uri with
// error=access_denied (RFC 6749 §4.1.2.1) instead of an authorization
// code.
func (h *Handler) identifyReject(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeAuthorizeError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid form body: "+err.Error()))
		return
	}
	redirect, err := h.authServer.RejectIdentification(r.PostForm.Get("session"))
	if err != nil {
		writeAuthorizeError(w, err)
		return
	}
	audit.IdentityRejected(r.Context())
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

func renderIdentify(w http.ResponseWriter, status int, view identifyView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = identifyTemplate.Execute(w, view)
}

// setIdentifiedCookie sets the opaque session cookie CompleteIdentification
// mints, read back by HandleAuthorize's second /authorize visit.
//
//   - HttpOnly: no script reads this cookie (the page has no JavaScript).
//     HttpOnly keeps it out of reach of an injected script all the same.
//   - Secure always: browsers store a Secure cookie on https:// and on
//     http://localhost (a secure context), which covers production behind
//     Traefik and local `make run`.
//   - SameSite=Lax: the navigation this cookie must survive is the 303
//     redirect of the form POST to /authorize, a same-site top-level GET,
//     which Lax always sends. Lax still keeps the cookie off cross-site
//     subrequests.
//   - Path=/oid4vci/v1/authorize: scoped to the one endpoint that reads
//     it, so it never rides along on other same-origin requests.
//   - MaxAge matches session.identifiedSessionTTL (60s), so the cookie
//     expires no later than the server-side session it names.
func (h *Handler) setIdentifiedCookie(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     authserver.IdentifiedCookieName,
		Value:    value,
		Path:     "/oid4vci/v1/authorize",
		MaxAge:   60,
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
	})
}
