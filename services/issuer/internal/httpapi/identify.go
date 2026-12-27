package httpapi

import (
	"errors"
	"fmt"
	"html/template"
	"log/slog"
	"net/http"
	"strings"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/audit"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/authserver"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/claimset"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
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
	identifyTemplate = web.Page("identify.html")
	offerTemplate    = web.Page("offer.html")
	howTemplate      = web.Page("identify_how.html")
)

const (
	sourceManualForm = "manual_form"
	sourceRefManual  = "User manual input"
)

// identifyField is one form input group, with what the person entered.
type identifyField struct {
	claimset.Field
	// Values holds the entered text by input name (the field ID, or its
	// place parts).
	Values  map[string]string
	Problem string
}

// Value is the entered text of input name.
func (f identifyField) Value(name string) string { return f.Values[name] }

// IsPlace, IsDate, IsInteger, IsCountry and IsCountries tell the template
// which inputs to draw.
func (f identifyField) IsPlace() bool     { return f.Type == registryclient.ValuePlace }
func (f identifyField) IsDate() bool      { return f.Type == registryclient.ValueDate }
func (f identifyField) IsInteger() bool   { return f.Type == registryclient.ValueInteger }
func (f identifyField) IsCountry() bool   { return f.Type == registryclient.ValueCountry }
func (f identifyField) IsCountries() bool { return f.Type == registryclient.ValueCountries }

type identifyView struct {
	Session string
	Error   string
	Fields  []identifyField
}

// PlaceLabels are the labels of a place's parts, in the order of
// claimset.Field.PlaceParts.
func (identifyView) PlaceLabels() []string { return []string{"Country", "Region", "Municipality"} }

// identifyFormFor resolves the pending session's credential and returns
// the fields the person fills in (claimset.SubjectFields). An unknown
// session, or a credential this issuer does not offer, is an error to show
// on the authorization error page.
func (h *Handler) identifyFormFor(session string) ([]claimset.Field, error) {
	credentialConfigID, err := h.authServer.ResolveIdentifyScope(session)
	if err != nil {
		return nil, err
	}
	def, _, ok := h.catalogue.Resolve(credentialConfigID)
	if !ok {
		return nil, oauth2.ServiceUnavailable(oauth2.InvalidRequest, "This issuer does not offer "+credentialConfigID)
	}
	return claimset.SubjectFields(def), nil
}

// formView pairs fields with the entered values and their problems.
func formView(session string, fields []claimset.Field, input, problems map[string]string) identifyView {
	view := identifyView{Session: session, Fields: make([]identifyField, len(fields))}
	for i, f := range fields {
		names := []string{f.ID}
		if f.Type == registryclient.ValuePlace {
			names = f.PlaceParts()
		}
		values := make(map[string]string, len(names))
		for _, n := range names {
			values[n] = input[n]
		}
		view.Fields[i] = identifyField{Field: f, Values: values, Problem: problems[f.ID]}
	}
	return view
}

// offerView is what the page of a credential offer shows. Never the
// subject's data: whoever has the offer can open the page.
type offerView struct {
	Session        string
	CredentialName string
	CredentialType string
	Error          string
}

// identifyPage implements GET /identify/?session=...: the identification
// form for the credential that the pending authorization asks for, or, when
// it comes from a credential offer, the page to accept or reject it.
func (h *Handler) identifyPage(w http.ResponseWriter, r *http.Request) {
	session := r.URL.Query().Get("session")
	credentialType, isOffer, err := h.authServer.PendingOffer(session)
	if err != nil {
		writeAuthorizeError(w, err)
		return
	}
	if isOffer {
		h.offerPage(w, http.StatusOK, session, credentialType, "")
		return
	}
	fields, err := h.identifyFormFor(session)
	if err != nil {
		writeAuthorizeError(w, err)
		return
	}
	if how, ok := h.otherWay(session); ok {
		renderPage(w, http.StatusOK, howTemplate, how)
		return
	}
	renderIdentify(w, http.StatusOK, formView(session, fields, nil, nil))
}

func (h *Handler) offerPage(w http.ResponseWriter, status int, session, credentialType, problem string) {
	view := offerView{Session: session, CredentialName: credentialType, CredentialType: credentialType, Error: problem}
	if def, _, ok := h.catalogue.Resolve(credentialType); ok && def.Rulebook.AttestationType != "" {
		view.CredentialName = def.Rulebook.AttestationType
	}
	renderPage(w, status, offerTemplate, view)
}

// offerAccept implements POST /identify/accept, the "Accept" button of a
// credential offer. Like identifyComplete, it sends the browser back to
// /authorize, which mints the code.
func (h *Handler) offerAccept(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeAuthorizeError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid form body: "+err.Error()))
		return
	}
	session := r.PostForm.Get("session")
	redirect, cookieValue, recordID, err := h.authServer.AcceptOffer(r.Context(), session, strings.TrimSpace(r.PostForm.Get("activation_code")))
	var wrong *authserver.WrongCodeError
	if errors.As(err, &wrong) {
		slog.InfoContext(r.Context(), "wrong activation code", "tries_left", wrong.Left)
		h.wrongCode(w, session, wrong.Left)
		return
	}
	count(r.Context(), opOfferAccept, err)
	if err != nil {
		writeAuthorizeError(w, err)
		return
	}
	if cookieValue != "" {
		h.setIdentifiedCookie(w, cookieValue)
		audit.OfferAnswered(r.Context(), recordID, true)
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

// wrongCode shows the offer again, or its end when no tries are left.
func (h *Handler) wrongCode(w http.ResponseWriter, session string, left int) {
	credentialType, _, err := h.authServer.PendingOffer(session)
	if err == nil && left == 0 {
		err = oauth2.BadRequest(oauth2.InvalidRequest, "The activation code was wrong too many times. Ask the issuer for a new offer.")
	}
	if err != nil {
		writeAuthorizeError(w, err)
		return
	}
	h.offerPage(w, http.StatusUnprocessableEntity, session, credentialType, fmt.Sprintf("The activation code is not right. Tries left: %d.", left))
}

// identifyComplete implements POST /identify/complete, the form submit.
// It checks the entered data (claimset.Parse), marks the deferred
// authorization as identified (setting a cookie that names that session)
// and redirects the browser back to /authorize?request_uri=<original>,
// not to the client's own redirect_uri: FAPI 2.0 Security Profile
// §5.3.2.2 Note 3 requires that a second /authorize visit completes the
// OAuth2 response (see authserver.CompleteIdentification). Only the
// inputs of the form are read; any other posted value is ignored.
func (h *Handler) identifyComplete(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeAuthorizeError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid form body: "+err.Error()))
		return
	}
	session := r.PostForm.Get("session")
	fields, err := h.identifyFormFor(session)
	if err == nil {
		if _, ok := h.otherWay(session); ok {
			err = oauth2.BadRequest(oauth2.InvalidRequest, "This credential does not take data that the person writes")
		}
	}
	if err != nil {
		writeAuthorizeError(w, err)
		return
	}

	input := make(map[string]string, len(r.PostForm))
	for k := range r.PostForm {
		input[k] = r.PostForm.Get(k)
	}
	data, err := claimset.Parse(fields, input)
	var inputErr *claimset.InputError
	if errors.As(err, &inputErr) {
		view := formView(session, fields, input, inputErr.Problems)
		view.Error = "Check the marked fields."
		renderIdentify(w, http.StatusUnprocessableEntity, view)
		return
	}
	if err != nil {
		writeAuthorizeError(w, oauth2.BadRequest(oauth2.InvalidRequest, err.Error()))
		return
	}

	redirect, cookieValue, err := h.authServer.CompleteIdentification(r.Context(), session, data, sourceManualForm, sourceRefManual)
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

// identifyReject implements POST /identify/reject, the "Deny access"
// button: the browser goes back to the client's redirect_uri with
// error=access_denied (RFC 6749 §4.1.2.1) instead of an authorization
// code.
func (h *Handler) identifyReject(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		writeAuthorizeError(w, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid form body: "+err.Error()))
		return
	}
	session := r.PostForm.Get("session")
	operation := opIdentificationReject
	if _, isOffer, err := h.authServer.PendingOffer(session); err == nil && isOffer {
		operation = opOfferReject
	}
	redirect, offerRecordID, err := h.authServer.RejectIdentification(r.Context(), session)
	count(r.Context(), operation, err)
	if err != nil {
		writeAuthorizeError(w, err)
		return
	}
	if offerRecordID != "" {
		audit.OfferAnswered(r.Context(), offerRecordID, false)
	} else {
		audit.IdentityRejected(r.Context())
	}
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

func renderIdentify(w http.ResponseWriter, status int, view identifyView) {
	renderPage(w, status, identifyTemplate, view)
}

func renderPage(w http.ResponseWriter, status int, page *template.Template, view any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = page.Execute(w, view)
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
