package httpapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/accesstoken"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/authserver"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2/oauth2test"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
)

const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

func s256(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// pidRegistry publishes one SD-JWT VC scheme, so the issuer metadata offers
// urn:eudi:pid:1 with two claims for the identification form.
type pidRegistry struct{}

func (pidRegistry) ListSchemes(context.Context) ([]registryclient.Definition, error) {
	return []registryclient.Definition{{
		Rulebook: registryclient.AttestationRulebook{AttestationType: "PID"},
		Scheme: registryclient.AttestationScheme{
			ID: "urn:eudi:pid:1", Version: "1",
			SupportedFormats: []registryclient.CredentialFormat{registryclient.FormatSDJWTVC},
			Schemas: []registryclient.FormatSchema{{
				Format: registryclient.FormatSDJWTVC, TypeIdentifier: "urn:eudi:pid:1",
				Claims: []registryclient.ClaimDefinition{
					{DataIdentifier: "given_name", Path: []string{"given_name"}, DataType: "string", ValueType: registryclient.ValueString, Presence: registryclient.PresenceMandatory},
					{DataIdentifier: "birth_date", Path: []string{"birth_date"}, DataType: "full-date", ValueType: registryclient.ValueDate, Presence: registryclient.PresenceOptional},
					{DataIdentifier: "birth_place", Path: []string{"place_of_birth"}, ValueType: registryclient.ValuePlace, Presence: registryclient.PresenceOptional},
					{DataIdentifier: "issuing_authority", Path: []string{"issuing_authority"}, ValueType: registryclient.ValueString, Presence: registryclient.PresenceMandatory, Source: registryclient.SourceIssuer},
				},
			}},
		},
	}}, nil
}

// offerRecords resolves the issuer_state of a credential offer. With a nil
// closed map, an offer stays open after its answer.
type offerRecords struct {
	noRecords
	byState map[string]string
	closed  map[string]bool
}

func (r offerRecords) FindOffer(_ context.Context, s string) (authserver.Offer, bool, error) {
	id, ok := r.byState[s]
	return authserver.Offer{RecordID: id, CredentialType: "urn:eudi:pid:1", Open: !r.closed[id]}, ok, nil
}

func (r offerRecords) CloseOffer(_ context.Context, id string, _ bool) (bool, error) {
	if r.closed[id] {
		return false, nil
	}
	if r.closed != nil {
		r.closed[id] = true
	}
	return true, nil
}

func (offerRecords) CreateRecord(context.Context, string, map[string]any, string, string) (string, error) {
	return "rec-created", nil
}

// wallet is a client of the AS: a registered attestation and a DPoP key.
type wallet struct {
	t      *testing.T
	wia    string
	client *oauth2test.WIA
	dpop   *ecdsa.PrivateKey
}

func newWallet(t *testing.T, clientID string) *wallet {
	t.Helper()
	client := oauth2test.NewWIA(t, clientID)
	wia, _ := client.JWTs(t)
	return &wallet{t: t, wia: wia, client: client, dpop: oauth2test.NewKey(t)}
}

func (w *wallet) proof(path string) string {
	return oauth2test.DPoPProof(w.t, w.dpop, "POST", testBaseURL+path)
}

// noFollow keeps redirects visible to the test.
var noFollow = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

type reply struct {
	status int
	header http.Header
	body   string
}

func (r reply) json(t *testing.T) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(r.body), &out); err != nil {
		t.Fatalf("body %q is not JSON: %v", r.body, err)
	}
	return out
}

func do(t *testing.T, req *http.Request) reply {
	t.Helper()
	resp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return reply{status: resp.StatusCode, header: resp.Header, body: string(body)}
}

func (e *env) postForm(t *testing.T, path string, form url.Values, headers map[string][]string) reply {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	e.addBrowser(req)
	for k, vs := range headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	return do(t, req)
}

func (e *env) postJSON(t *testing.T, path, body string) reply {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	return do(t, req)
}

func (e *env) get(t *testing.T, path, cookie string) reply {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+path, nil)
	if cookie != "" {
		req.Header.Set("Cookie", cookie)
	}
	e.addBrowser(req)
	r := do(t, req)
	for _, c := range (&http.Response{Header: r.header}).Cookies() {
		if c.Name == browserCookie {
			e.browser = c.Value
		}
	}
	return r
}

// addBrowser sends the cookie of the browser of this env, as a browser does.
func (e *env) addBrowser(req *http.Request) {
	if e.browser != "" {
		req.AddCookie(&http.Cookie{Name: browserCookie, Value: e.browser})
	}
}

func (w *wallet) attest() map[string][]string {
	return map[string][]string{
		oauth2.HeaderClientAttestation:    {w.wia},
		oauth2.HeaderClientAttestationPoP: {w.client.NewPoP(w.t)},
	}
}

func (w *wallet) withDPoP(path string, h map[string][]string) map[string][]string {
	h["DPoP"] = []string{w.proof(path)}
	return h
}

func parForm(extra map[string]string) url.Values {
	f := url.Values{
		"client_id": {"wallet-1"}, "redirect_uri": {"https://wallet.test/cb"}, "state": {"s1"}, "scope": {"urn:eudi:pid:1"},
		"response_type": {"code"}, "code_challenge": {s256(verifier)}, "code_challenge_method": {"S256"},
	}
	for k, v := range extra {
		if v == "" {
			f.Del(k)
		} else {
			f.Set(k, v)
		}
	}
	return f
}

func assertOAuth(t *testing.T, r reply, status int, code string) {
	t.Helper()
	if r.status != status {
		t.Fatalf("status = %d (%s), want %d %s", r.status, r.body, status, code)
	}
	if got := r.json(t)["error"]; got != code {
		t.Fatalf("error = %v (%s), want %s", got, r.body, code)
	}
}

// par pushes an authorization request bound to the wallet's DPoP key.
func (e *env) par(t *testing.T, w *wallet, extra map[string]string) string {
	t.Helper()
	r := e.postForm(t, "/oid4vci/v1/par", parForm(extra), w.withDPoP("/oid4vci/v1/par", w.attest()))
	if r.status != http.StatusCreated {
		t.Fatalf("PAR = %d %s", r.status, r.body)
	}
	return r.json(t)["request_uri"].(string)
}

func authorizePath(requestURI string) string {
	return "/oid4vci/v1/authorize?" + url.Values{"request_uri": {requestURI}, "client_id": {"wallet-1"}}.Encode()
}

// codeFrom follows a successful /authorize redirect to the wallet and returns
// the authorization code.
func codeFrom(t *testing.T, r reply) string {
	t.Helper()
	if r.status != http.StatusFound {
		t.Fatalf("authorize = %d %s, want 302", r.status, r.body)
	}
	u, err := url.Parse(r.header.Get("Location"))
	if err != nil || u.Host != "wallet.test" || u.Query().Get("state") != "s1" || u.Query().Get("iss") != testBaseURL {
		t.Fatalf("unexpected redirect %q (%v)", r.header.Get("Location"), err)
	}
	return u.Query().Get("code")
}

func tokenForm(code, v string) url.Values {
	return url.Values{"grant_type": {"authorization_code"}, "code": {code}, "code_verifier": {v}, "redirect_uri": {"https://wallet.test/cb"}}
}

func TestPAR(t *testing.T) {
	e := newEnv(t, pidRegistry{}, offerRecords{})
	w := newWallet(t, "wallet-1")

	t.Run("valid request returns a request_uri", func(t *testing.T) {
		r := e.postForm(t, "/oid4vci/v1/par", parForm(nil), w.withDPoP("/oid4vci/v1/par", w.attest()))
		if r.status != http.StatusCreated {
			t.Fatalf("status = %d %s", r.status, r.body)
		}
		body := r.json(t)
		if !strings.HasPrefix(body["request_uri"].(string), "urn:ietf:params:oauth:request_uri:") || body["expires_in"] != float64(60) {
			t.Errorf("body = %v", body)
		}
	})

	for _, tc := range []struct {
		name    string
		extra   map[string]string
		headers func() map[string][]string
		status  int
		code    string
	}{
		{"no client attestation", nil, func() map[string][]string { return map[string][]string{} }, 400, "invalid_request"},
		{"attestation without PoP", nil, func() map[string][]string {
			return map[string][]string{oauth2.HeaderClientAttestation: {w.wia}}
		}, 401, "invalid_client"},
		{"garbage attestation", nil, func() map[string][]string {
			return map[string][]string{oauth2.HeaderClientAttestation: {"x"}, oauth2.HeaderClientAttestationPoP: {w.client.NewPoP(w.t)}}
		}, 401, "invalid_client"},
		{"invalid DPoP proof", nil, func() map[string][]string {
			h := w.attest()
			h["DPoP"] = []string{"garbage"}
			return h
		}, 400, "invalid_request"},
		{"two DPoP headers", nil, func() map[string][]string {
			h := w.attest()
			h["DPoP"] = []string{w.proof("/oid4vci/v1/par"), w.proof("/oid4vci/v1/par")}
			return h
		}, 400, "invalid_request"},
		{"DPoP proof for the token endpoint", nil, func() map[string][]string {
			return w.withDPoP("/oid4vci/v1/token", w.attest())
		}, 400, "invalid_request"},
		{"missing PKCE", map[string]string{"code_challenge": ""}, func() map[string][]string { return w.attest() }, 400, "invalid_request"},
		{"plain PKCE", map[string]string{"code_challenge_method": "plain"}, func() map[string][]string { return w.attest() }, 400, "invalid_request"},
		{"hybrid response type", map[string]string{"response_type": "code id_token"}, func() map[string][]string { return w.attest() }, 400, "unsupported_response_type"},
		{"request_uri in a PAR", map[string]string{"request_uri": "urn:x"}, func() map[string][]string { return w.attest() }, 400, "invalid_request"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assertOAuth(t, e.postForm(t, "/oid4vci/v1/par", parForm(tc.extra), tc.headers()), tc.status, tc.code)
		})
	}

	t.Run("form body that cannot be parsed", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/oid4vci/v1/par", strings.NewReader("a=%zz"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		assertOAuth(t, do(t, req), 400, "invalid_request")
	})
}

// html asserts an HTML page with the given status.
func html(t *testing.T, r reply, status int) {
	t.Helper()
	if r.status != status || !strings.HasPrefix(r.header.Get("Content-Type"), "text/html") {
		t.Fatalf("= %d %s %q, want an HTML %d page", r.status, r.header.Get("Content-Type"), r.body, status)
	}
}

func TestAuthorize(t *testing.T) {
	e := newEnv(t, pidRegistry{}, offerRecords{byState: map[string]string{"offer-1": "rec-1"}})
	w := newWallet(t, "wallet-1")

	t.Run("missing and unknown request_uri render the error page", func(t *testing.T) {
		html(t, e.get(t, "/oid4vci/v1/authorize", ""), 400)
		html(t, e.get(t, authorizePath("urn:ietf:params:oauth:request_uri:nope"), ""), 400)
	})

	t.Run("request_uri presented by another client", func(t *testing.T) {
		uri := e.par(t, w, nil)
		r := e.get(t, "/oid4vci/v1/authorize?"+url.Values{"request_uri": {uri}, "client_id": {"someone-else"}}.Encode(), "")
		html(t, r, 400)
		if !strings.Contains(r.body, "different client") {
			t.Errorf("page does not explain the mismatch: %s", r.body)
		}
	})

	t.Run("PAR refuses a missing, relative or unparseable redirect_uri", func(t *testing.T) {
		// The issuer registers no redirect_uri: the request must name an
		// absolute one (fapi2-security-profile-final-ensure-request-object-without-redirect-uri-fails).
		for _, ru := range []string{"", "/cb", "http://[::1", "https://wallet.test/cb#frag"} {
			form := parForm(map[string]string{"redirect_uri": ru})
			if ru == "" {
				form.Del("redirect_uri")
			}
			r := e.postForm(t, "/oid4vci/v1/par", form, w.withDPoP("/oid4vci/v1/par", w.attest()))
			if r.status != http.StatusBadRequest || r.json(t)["error"] != "invalid_request" {
				t.Errorf("redirect_uri %q: PAR = %d %s", ru, r.status, r.body)
			}
		}
	})

	t.Run("not yet identified redirects to the identification page", func(t *testing.T) {
		uri := e.par(t, w, nil)
		r := e.get(t, authorizePath(uri), "")
		if r.status != http.StatusFound || !strings.HasPrefix(r.header.Get("Location"), testBaseURL+"/identify/?session=") {
			t.Fatalf("= %d %s", r.status, r.header.Get("Location"))
		}
		// The request_uri is not burnt by that first visit.
		if again := e.get(t, authorizePath(uri), ""); again.status != http.StatusFound {
			t.Errorf("second visit without a cookie = %d", again.status)
		}
	})
}

// identifyFlow drives PAR, the first /authorize visit and returns the
// identification session token.
func (e *env) identify(t *testing.T, w *wallet) (requestURI, session string) {
	t.Helper()
	requestURI = e.par(t, w, nil)
	r := e.get(t, authorizePath(requestURI), "")
	u, err := url.Parse(r.header.Get("Location"))
	if err != nil || u.Query().Get("session") == "" {
		t.Fatalf("no identification session in %q", r.header.Get("Location"))
	}
	return requestURI, u.Query().Get("session")
}

// capturingRecords records the credential data of the last identification.
type capturingRecords struct {
	offerRecords
	data map[string]any
}

func (c *capturingRecords) CreateRecord(_ context.Context, _ string, data map[string]any, _, _ string) (string, error) {
	c.data = data
	return "rec-created", nil
}

func TestCredentialOfferPage(t *testing.T) {
	e := newEnv(t, pidRegistry{}, offerRecords{
		byState: map[string]string{"offer-1": "rec-1", "offer-2": "rec-2"},
		closed:  map[string]bool{},
	})
	w := newWallet(t, "wallet-1")

	t.Run("the page asks for a decision and the accepted offer works once", func(t *testing.T) {
		uri, session := e.openOffer(t, w, "offer-1")
		page := e.get(t, "/identify/?session="+url.QueryEscape(session), "")
		html(t, page, 200)
		for _, want := range []string{"PID", "urn:eudi:pid:1", `action="/identify/accept"`, `formaction="/identify/reject"`, `value="` + session + `"`} {
			if !strings.Contains(page.body, want) {
				t.Errorf("page has no %s", want)
			}
		}
		if strings.Contains(page.body, "<script") || strings.Contains(page.body, "given_name") {
			t.Error("the offer page must have no JavaScript and no claims")
		}
		html(t, e.postForm(t, "/identify/complete", identifyForm(session, map[string]string{"given_name": "Eve"}), nil), 400)

		accepted := e.postForm(t, "/identify/accept", identifyForm(session, map[string]string{"activation_code": "12345678"}), nil)
		if accepted.status != http.StatusSeeOther {
			t.Fatalf("accept = %d %s", accepted.status, accepted.body)
		}
		cookie := setCookie(t, accepted)
		if code := codeFrom(t, e.get(t, authorizePath(uri), cookie.Name+"="+cookie.Value)); code == "" {
			t.Error("no code after the offer was accepted")
		}

		again := e.get(t, authorizePath(e.par(t, w, map[string]string{"issuer_state": "offer-1"})), "")
		html(t, again, 400)
		if !strings.Contains(again.body, "already used") {
			t.Errorf("page does not explain the closed offer: %s", again.body)
		}
	})

	t.Run("reject redirects with access_denied and closes the offer", func(t *testing.T) {
		_, session := e.openOffer(t, w, "offer-2")
		r := e.postForm(t, "/identify/reject", identifyForm(session, nil), nil)
		u, _ := url.Parse(r.header.Get("Location"))
		if r.status != http.StatusSeeOther || u.Query().Get("error") != "access_denied" {
			t.Fatalf("reject = %d %s", r.status, u)
		}
		html(t, e.get(t, authorizePath(e.par(t, w, map[string]string{"issuer_state": "offer-2"})), ""), 400)
	})

	t.Run("accept needs an offer and a readable form", func(t *testing.T) {
		_, session := e.identify(t, w)
		html(t, e.postForm(t, "/identify/accept", identifyForm(session, map[string]string{"activation_code": "12345678"}), nil), 400)
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/identify/accept", strings.NewReader("a=%zz"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		html(t, do(t, req), 400)
	})
}

func identifyForm(session string, values map[string]string) url.Values {
	form := url.Values{"session": {session}}
	for k, v := range values {
		form.Set(k, v)
	}
	return form
}

func TestIdentification(t *testing.T) {
	records := &capturingRecords{}
	e := newEnv(t, pidRegistry{}, records)
	w := newWallet(t, "wallet-1")

	t.Run("the page renders the form of the credential being identified", func(t *testing.T) {
		_, session := e.identify(t, w)
		r := e.get(t, "/identify/?session="+url.QueryEscape(session), "")
		if r.status != 200 || !strings.HasPrefix(r.header.Get("Content-Type"), "text/html") {
			t.Fatalf("= %d %s", r.status, r.body)
		}
		for _, want := range []string{`name="given_name"`, `type="date"`, `name="birth_date"`, "(optional)", `value="` + session + `"`,
			`name="birth_place.country"`, `name="birth_place.locality"`} {
			if !strings.Contains(r.body, want) {
				t.Errorf("page has no %s", want)
			}
		}
		if strings.Contains(r.body, "<script") {
			t.Error("the identification page must not carry JavaScript")
		}
		if strings.Contains(r.body, `name="issuing_authority"`) {
			t.Error("the page must not ask for a claim the issuer supplies")
		}
	})

	t.Run("an unknown session renders the error page", func(t *testing.T) {
		html(t, e.get(t, "/identify/?session=nope", ""), 400)
	})

	t.Run("a credential the issuer does not offer renders the error page", func(t *testing.T) {
		uri := e.par(t, w, map[string]string{"scope": "urn:unknown:1"})
		u, _ := url.Parse(e.get(t, authorizePath(uri), "").header.Get("Location"))
		html(t, e.get(t, "/identify/?session="+url.QueryEscape(u.Query().Get("session")), ""), 503)
	})

	t.Run("a missing required field renders the form again", func(t *testing.T) {
		_, session := e.identify(t, w)
		r := e.postForm(t, "/identify/complete", identifyForm(session, map[string]string{"birth_date": "1990-01-02"}), nil)
		if r.status != http.StatusUnprocessableEntity || !strings.Contains(r.body, "form-input--error") || !strings.Contains(r.body, `value="1990-01-02"`) {
			t.Fatalf("= %d %s", r.status, r.body)
		}
		// The session is not consumed: a corrected submit still works.
		if ok := e.postForm(t, "/identify/complete", identifyForm(session, map[string]string{"given_name": "Ada"}), nil); ok.status != http.StatusSeeOther {
			t.Errorf("corrected submit = %d %s", ok.status, ok.body)
		}
	})

	t.Run("complete sets the identified cookie and the second visit mints the code", func(t *testing.T) {
		uri, session := e.identify(t, w)
		form := identifyForm(session, map[string]string{"given_name": " Ada ", "issuing_authority": "forged", "extra": "x"})
		r := e.postForm(t, "/identify/complete", form, nil)
		if r.status != http.StatusSeeOther {
			t.Fatalf("complete = %d %s", r.status, r.body)
		}
		redirect := r.header.Get("Location")
		if !strings.HasPrefix(redirect, testBaseURL+"/oid4vci/v1/authorize?request_uri=") {
			t.Fatalf("redirect = %q", redirect)
		}
		// Only the claims of the form are kept, trimmed; empty optional
		// claims are left out.
		if len(records.data) != 1 || records.data["given_name"] != "Ada" {
			t.Errorf("credential data = %v", records.data)
		}
		cookie := setCookie(t, r)
		if !cookie.HttpOnly || !cookie.Secure || cookie.SameSite != http.SameSiteLaxMode || cookie.Path != "/oid4vci/v1/authorize" || cookie.MaxAge != 60 {
			t.Errorf("cookie attributes %+v", cookie)
		}

		// Without the cookie the second visit is just another first visit.
		if r := e.get(t, authorizePath(uri), ""); !strings.Contains(r.header.Get("Location"), "/identify/") {
			t.Errorf("no cookie must not mint a code, got %q", r.header.Get("Location"))
		}
		withCookie := e.get(t, authorizePath(uri), cookie.Name+"="+cookie.Value)
		if code := codeFrom(t, withCookie); code == "" {
			t.Error("the identified visit must carry a code")
		}

		// The authorization is done: the request_uri is spent, with or
		// without the cookie (fapi2-security-profile-final-par-attempt-reuse-request_uri).
		html(t, e.get(t, authorizePath(uri), cookie.Name+"="+cookie.Value), 400)
		html(t, e.get(t, authorizePath(uri), ""), 400)
	})

	t.Run("complete with an unknown session renders the error page", func(t *testing.T) {
		html(t, e.postForm(t, "/identify/complete", identifyForm("nope", map[string]string{"given_name": "Ada"}), nil), 400)
	})

	t.Run("reject redirects with access_denied and replays", func(t *testing.T) {
		_, session := e.identify(t, w)
		r := e.postForm(t, "/identify/reject", identifyForm(session, nil), nil)
		if r.status != http.StatusSeeOther {
			t.Fatalf("reject = %d %s", r.status, r.body)
		}
		u, _ := url.Parse(r.header.Get("Location"))
		if u.Host != "wallet.test" || u.Query().Get("error") != "access_denied" || u.Query().Get("state") != "s1" {
			t.Errorf("redirect = %s", u)
		}
		if replay := e.postForm(t, "/identify/reject", identifyForm(session, nil), nil); replay.header.Get("Location") != u.String() {
			t.Errorf("replay = %d %s", replay.status, replay.header.Get("Location"))
		}
	})

	t.Run("reject with an unknown session renders the error page", func(t *testing.T) {
		html(t, e.postForm(t, "/identify/reject", identifyForm("nope", nil), nil), 400)
	})
}

func setCookie(t *testing.T, r reply) *http.Cookie {
	t.Helper()
	rec := httptest.NewRecorder()
	rec.Header()["Set-Cookie"] = r.header.Values("Set-Cookie")
	cookies := (&http.Response{Header: rec.Header()}).Cookies()
	if len(cookies) != 1 || cookies[0].Name != authserver.IdentifiedCookieName {
		t.Fatalf("Set-Cookie = %v", r.header.Values("Set-Cookie"))
	}
	return cookies[0]
}

// openOffer runs PAR with an offer's issuer_state and the first /authorize
// visit, and returns the session of the offer page.
func (e *env) openOffer(t *testing.T, w *wallet, issuerState string) (requestURI, session string) {
	t.Helper()
	requestURI = e.par(t, w, map[string]string{"issuer_state": issuerState})
	r := e.get(t, authorizePath(requestURI), "")
	u, err := url.Parse(r.header.Get("Location"))
	if err != nil || u.Path != "/identify/" || u.Query().Get("session") == "" {
		t.Fatalf("an offer must lead to its page, got %d %q", r.status, r.header.Get("Location"))
	}
	return requestURI, u.Query().Get("session")
}

// code accepts offer-1 for a wallet and returns the authorization code.
func (e *env) code(t *testing.T, w *wallet) string {
	t.Helper()
	uri, session := e.openOffer(t, w, "offer-1")
	cookie := setCookie(t, e.postForm(t, "/identify/accept", identifyForm(session, map[string]string{"activation_code": "12345678"}), nil))
	return codeFrom(t, e.get(t, authorizePath(uri), cookie.Name+"="+cookie.Value))
}

func (e *env) token(t *testing.T, w *wallet, form url.Values) reply {
	t.Helper()
	return e.postForm(t, "/oid4vci/v1/token", form, w.withDPoP("/oid4vci/v1/token", w.attest()))
}

func (e *env) accessTokenVerifier(t *testing.T) *accesstoken.Verifier {
	t.Helper()
	keys := jwk.NewSet()
	if err := keys.AddKey(e.asKey.PublicJWK()); err != nil {
		t.Fatal(err)
	}
	return accesstoken.New(testBaseURL, testBaseURL, keys, e.as)
}

func TestTokenEndpoint(t *testing.T) {
	e := newEnv(t, pidRegistry{}, offerRecords{byState: map[string]string{"offer-1": "rec-1"}})
	w := newWallet(t, "wallet-1")

	t.Run("authorization_code with PKCE and DPoP issues a token the credential endpoint accepts", func(t *testing.T) {
		r := e.token(t, w, tokenForm(e.code(t, w), verifier))
		if r.status != 200 || r.header.Get("Cache-Control") != "no-store" {
			t.Fatalf("= %d %s cache=%q", r.status, r.body, r.header.Get("Cache-Control"))
		}
		body := r.json(t)
		if body["token_type"] != "DPoP" || body["expires_in"] != float64(300) {
			t.Fatalf("body = %v", body)
		}
		claims, err := e.accessTokenVerifier(t).Verify(body["access_token"].(string))
		if err != nil || claims.IssuanceRecordID != "rec-1" || claims.CNonce == "" {
			t.Fatalf("claims = %+v, %v", claims, err)
		}
		thumb, _ := oauth2.DPoPThumbprint(oauth2test.PublicJWK(t, w.dpop))
		if claims.JKT != thumb {
			t.Errorf("token bound to %s, want the wallet's DPoP key %s", claims.JKT, thumb)
		}
	})

	t.Run("client_id from HTTP Basic is checked against the attestation", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/oid4vci/v1/token", strings.NewReader(tokenForm(e.code(t, w), verifier).Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("wallet-1", "unused")
		req.Header.Set(oauth2.HeaderClientAttestation, w.wia)
		req.Header.Set(oauth2.HeaderClientAttestationPoP, w.client.NewPoP(w.t))
		req.Header.Set("DPoP", w.proof("/oid4vci/v1/token"))
		if r := do(t, req); r.status != 200 {
			t.Fatalf("= %d %s", r.status, r.body)
		}

		req, _ = http.NewRequest(http.MethodPost, e.srv.URL+"/oid4vci/v1/token", strings.NewReader(tokenForm(e.code(t, w), verifier).Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.SetBasicAuth("someone-else", "unused")
		req.Header.Set(oauth2.HeaderClientAttestation, w.wia)
		req.Header.Set(oauth2.HeaderClientAttestationPoP, w.client.NewPoP(w.t))
		req.Header.Set("DPoP", w.proof("/oid4vci/v1/token"))
		assertOAuth(t, do(t, req), 401, "invalid_client")
	})

	t.Run("wrong code_verifier", func(t *testing.T) {
		assertOAuth(t, e.token(t, w, tokenForm(e.code(t, w), "not-the-verifier")), 400, "invalid_grant")
	})

	t.Run("a reused code is rejected and revokes the token it minted", func(t *testing.T) {
		code := e.code(t, w)
		first := e.token(t, w, tokenForm(code, verifier))
		if first.status != 200 {
			t.Fatalf("first use = %d %s", first.status, first.body)
		}
		accessToken := first.json(t)["access_token"].(string)
		v := e.accessTokenVerifier(t)
		if _, err := v.Verify(accessToken); err != nil {
			t.Fatalf("the token is valid before the reuse: %v", err)
		}

		assertOAuth(t, e.token(t, w, tokenForm(code, verifier)), 400, "invalid_grant")
		if _, err := v.Verify(accessToken); err == nil || !strings.Contains(err.Error(), "revoked") {
			t.Errorf("the token must be revoked after the code is reused, got %v", err)
		}
	})

	t.Run("DPoP key other than the one bound at PAR", func(t *testing.T) {
		code := e.code(t, w)
		other := oauth2test.NewKey(t)
		h := w.attest()
		h["DPoP"] = []string{oauth2test.DPoPProof(t, other, "POST", testBaseURL+"/oid4vci/v1/token")}
		assertOAuth(t, e.postForm(t, "/oid4vci/v1/token", tokenForm(code, verifier), h), 400, "invalid_grant")
	})

	t.Run("code issued to another client", func(t *testing.T) {
		code := e.code(t, w)
		other := newWallet(t, "wallet-2")
		other.dpop = w.dpop
		assertOAuth(t, e.token(t, other, tokenForm(code, verifier)), 400, "invalid_grant")
	})

	t.Run("unsupported grant type", func(t *testing.T) {
		assertOAuth(t, e.token(t, w, url.Values{"grant_type": {"password"}}), 400, "unsupported_grant_type")
	})

	t.Run("no client attestation", func(t *testing.T) {
		h := map[string][]string{"DPoP": {w.proof("/oid4vci/v1/token")}}
		assertOAuth(t, e.postForm(t, "/oid4vci/v1/token", tokenForm("c", verifier), h), 400, "invalid_request")
	})

	t.Run("no DPoP proof", func(t *testing.T) {
		assertOAuth(t, e.postForm(t, "/oid4vci/v1/token", tokenForm(e.code(t, w), verifier), w.attest()), 400, "invalid_request")
	})

	t.Run("two DPoP headers", func(t *testing.T) {
		h := w.attest()
		h["DPoP"] = []string{w.proof("/oid4vci/v1/token"), w.proof("/oid4vci/v1/token")}
		assertOAuth(t, e.postForm(t, "/oid4vci/v1/token", tokenForm("c", verifier), h), 400, "invalid_request")
	})

	t.Run("form body that cannot be parsed", func(t *testing.T) {
		req, _ := http.NewRequest(http.MethodPost, e.srv.URL+"/oid4vci/v1/token", strings.NewReader("a=%zz"))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		assertOAuth(t, do(t, req), 400, "invalid_request")
	})
}

func TestMetadataAndJWKSHeaders(t *testing.T) {
	e := newEnv(t, pidRegistry{}, offerRecords{})
	r := e.get(t, "/oid4vci/v1/as/jwks", "")
	if r.status != 200 || r.header.Get("Content-Type") != "application/json" || r.header.Get("Cache-Control") != "max-age=600" {
		t.Errorf("jwks = %d %v", r.status, r.header)
	}
	meta := e.get(t, "/.well-known/oauth-authorization-server", "").json(t)
	if meta["require_pushed_authorization_requests"] != true || meta["authorization_response_iss_parameter_supported"] != true {
		t.Errorf("metadata = %v", meta)
	}
	issuerMeta := e.get(t, "/.well-known/openid-credential-issuer", "").json(t)
	if _, ok := issuerMeta["credential_configurations_supported"].(map[string]any)["urn:eudi:pid:1"]; !ok {
		t.Errorf("issuer metadata must offer the registry's scheme: %v", issuerMeta)
	}
}

func TestErrorWritersFallBackToServerError(t *testing.T) {
	rec := httptest.NewRecorder()
	writeOAuthError(rec, io.ErrUnexpectedEOF)
	if rec.Code != 500 || !strings.Contains(rec.Body.String(), "invalid_request") {
		t.Errorf("writeOAuthError = %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	writeAuthorizeError(rec, io.ErrUnexpectedEOF)
	if rec.Code != 500 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
		t.Errorf("writeAuthorizeError = %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
}

func TestIssuanceFields(t *testing.T) {
	e := newEnv(t, pidRegistry{}, offerRecords{})
	r := e.get(t, "/oid4vci/v1/issuance/fields?credential_type=urn:eudi:pid:1", "")
	if r.status != 200 {
		t.Fatalf("= %d %s", r.status, r.body)
	}
	for _, want := range []string{`"id":"given_name"`, `"type":"date"`, `"type":"place"`, `"required":true`} {
		if !strings.Contains(r.body, want) {
			t.Errorf("fields lack %s: %s", want, r.body)
		}
	}
	if strings.Contains(r.body, "issuing_authority") {
		t.Error("an issuer claim is not a field")
	}
	assertOAuth(t, e.get(t, "/oid4vci/v1/issuance/fields?credential_type=urn:nope", ""), 400, "invalid_request")
}
