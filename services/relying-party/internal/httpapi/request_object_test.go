package httpapi_test

import (
	"bytes"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
)

// requestObject is what a wallet reads: header and payload, with the
// signature checked with the certificate of the header.
type requestObject struct {
	header, payload map[string]any
}

func readRequestObject(t *testing.T, rec *httptest.ResponseRecorder) requestObject {
	t.Helper()
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/oauth-authz-req+jwt" {
		t.Fatalf("request object = %d %q %s", rec.Code, rec.Header().Get("Content-Type"), rec.Body)
	}
	var object requestObject
	header, _, _ := strings.Cut(rec.Body.String(), ".")
	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &object.header); err != nil {
		t.Fatal(err)
	}
	sdjwtAccReadJWT(t, rec.Body.String(), &object.payload)

	der, err := base64.StdEncoding.DecodeString(object.header["x5c"].([]any)[0].(string))
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := jws.Verify(rec.Body.Bytes(), jws.WithKey(jwa.ES256(), cert.PublicKey)); err != nil {
		t.Fatalf("the request object is not signed by its certificate: %v", err)
	}
	return object
}

func (a sdjwtAccAPI) create(t *testing.T, body any) (code int, created map[string]string) {
	t.Helper()
	rec := a.do(httptest.NewRequest(http.MethodPost, "/oid4vp/v1/session", bytes.NewReader(sdjwtAccJSON(body))))
	if rec.Code == http.StatusCreated {
		if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil {
			t.Fatal(err)
		}
	}
	return rec.Code, created
}

func (a sdjwtAccAPI) credentialQuery(t *testing.T, body any) map[string]any {
	t.Helper()
	code, created := a.create(t, body)
	if code != http.StatusCreated {
		t.Fatalf("create session = %d", code)
	}
	object := readRequestObject(t, a.do(httptest.NewRequest(http.MethodGet, created["request_uri"], nil)))
	return object.payload["dcql_query"].(map[string]any)["credentials"].([]any)[0].(map[string]any)
}

// ETSI TS 119 472-2 v1.3.1, OIDFVP-HAIP-REDIRECTS_RO-03.
func TestRequestObjectHeaderHasIAT(t *testing.T) {
	api := newSDJWTAccAPI(t)
	_, created := api.create(t, sdjwtAccObject{})
	object := readRequestObject(t, api.do(httptest.NewRequest(http.MethodGet, created["request_uri"], nil)))
	iat, ok := object.header["iat"].(float64)
	if age := time.Since(time.Unix(int64(iat), 0)); !ok || age < -time.Second || age > time.Minute {
		t.Errorf("header iat = %v, want now", object.header["iat"])
	}
	if _, ok := object.payload["wallet_nonce"]; ok {
		t.Error("wallet_nonce in a request that no wallet sent a nonce for")
	}
}

func TestDefaultRequestIsThePIDOfTheIssuer(t *testing.T) {
	api := newSDJWTAccAPI(t)
	for name, test := range map[string]struct{ format, meta, claims string }{
		"no format": {"", `{"vct_values":["urn:eudi:pid:1"]}`, `[{"path":["given_name"]},{"path":["family_name"]},{"path":["birthdate"]}]`},
		"mdoc": {"mso_mdoc", `{"doctype_value":"eu.europa.ec.eudi.pid.1"}`,
			`[{"path":["eu.europa.ec.eudi.pid.1","given_name"]},{"path":["eu.europa.ec.eudi.pid.1","family_name"]},{"path":["eu.europa.ec.eudi.pid.1","birth_date"]}]`},
	} {
		t.Run(name, func(t *testing.T) {
			query := api.credentialQuery(t, sdjwtAccObject{"format": test.format})
			if got := string(sdjwtAccJSON(query["meta"])); got != test.meta {
				t.Errorf("meta = %s, want %s", got, test.meta)
			}
			if got := string(sdjwtAccJSON(query["claims"])); got != test.claims {
				t.Errorf("claims = %s, want %s", got, test.claims)
			}
			if _, ok := query["trusted_authorities"]; ok {
				t.Error("trusted_authorities in a request that did not ask for it")
			}
		})
	}
}

// OpenID4VP 1.0 §5.10.
func TestWalletNonceComesBackSigned(t *testing.T) {
	api := newSDJWTAccAPI(t)
	_, created := api.create(t, sdjwtAccObject{})
	fetch := func(form url.Values) *httptest.ResponseRecorder { return api.postForm(created["request_uri"], form) }

	plain := readRequestObject(t, fetch(nil))
	for _, nonce := range []string{"first-nonce", "second-nonce"} {
		object := readRequestObject(t, fetch(url.Values{"wallet_nonce": {nonce}, "wallet_metadata": {"{}"}}))
		if object.payload["wallet_nonce"] != nonce {
			t.Errorf("wallet_nonce = %v, want %s", object.payload["wallet_nonce"], nonce)
		}
		// The rest of the request is the same one.
		delete(object.payload, "wallet_nonce")
		if got, want := string(sdjwtAccJSON(object.payload)), string(sdjwtAccJSON(plain.payload)); got != want {
			t.Errorf("payload = %s\nwant %s", got, want)
		}
	}
	if object := readRequestObject(t, fetch(nil)); object.payload["wallet_nonce"] != nil {
		t.Error("the nonce of a wallet stays in the session")
	}
	if rec := fetch(url.Values{"wallet_nonce": {strings.Repeat("a", 513)}}); rec.Code != http.StatusBadRequest {
		t.Errorf("nonce of 513 characters = %d, want 400", rec.Code)
	}
	if rec := api.postForm("/oid4vp/v1/request/unknown", url.Values{"wallet_nonce": {"n"}}); rec.Code != http.StatusNotFound {
		t.Errorf("unknown session = %d, want 404", rec.Code)
	}
}

// issuerOfCA is an issuer whose certificate names the key of its CA.
func issuerOfCA(t *testing.T, keyID string) sdjwtAccIssuer {
	t.Helper()
	ca := sdjwtAccCert(t, x509.Certificate{
		Subject: pkix.Name{CommonName: "CA " + keyID}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte(keyID),
	}, nil)
	return sdjwtAccCert(t, x509.Certificate{Subject: pkix.Name{CommonName: "Issuer"}, KeyUsage: x509.KeyUsageDigitalSignature}, &ca)
}

// withFakeAuthority adds a certificate that the issuer's CA did not make, with
// the issuer's own key and the key identifier of another authority.
func withFakeAuthority(t *testing.T, issuer sdjwtAccIssuer, keyID string) sdjwtAccIssuer {
	t.Helper()
	fake := issuerOfCA(t, keyID)
	issuer.chain = append(slices.Clone(issuer.chain), fake.chain...)
	return issuer
}

// HAIP 1.0 §5, OpenID4VP 1.0 §6.1.1.1 and §8.6.
func TestTrustedAuthorities(t *testing.T) {
	api := newSDJWTAccAPI(t)
	aki := base64.RawURLEncoding.EncodeToString([]byte("authority-1"))
	other := base64.RawURLEncoding.EncodeToString([]byte("authority-2"))
	ask := func(values ...string) sdjwtAccObject {
		return sdjwtAccObject{"credential_type": sdjwtAccVCT, "claims": []string{"given_name"},
			"trusted_authorities": []any{sdjwtAccObject{"type": "aki", "values": values}}}
	}
	want := `[{"type":"aki","values":["` + aki + `"]}]`
	if got := string(sdjwtAccJSON(api.credentialQuery(t, ask(aki))["trusted_authorities"])); got != want {
		t.Errorf("trusted_authorities = %s, want %s", got, want)
	}
	list := sdjwtAccObject{"credentials": []any{func() sdjwtAccObject { c := ask(aki); c["id"] = "one"; return c }()}}
	if got := string(sdjwtAccJSON(api.credentialQuery(t, list)["trusted_authorities"])); got != want {
		t.Errorf("in the credentials list, trusted_authorities = %s, want %s", got, want)
	}

	for name, test := range map[string]struct {
		values []string
		issuer sdjwtAccIssuer
		code   int
	}{
		"the authority asked for":       {[]string{aki}, issuerOfCA(t, "authority-1"), http.StatusOK},
		"one of two":                    {[]string{other, aki}, issuerOfCA(t, "authority-1"), http.StatusOK},
		"another authority":             {[]string{other}, issuerOfCA(t, "authority-1"), http.StatusBadRequest},
		"a certificate without the key": {[]string{aki}, sdjwtAccPlainIssuer(t), http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			_, created := api.create(t, ask(test.values...))
			request := api.request(t, created["request_uri"])
			card := sdjwtAccNewCard(t, sdjwtAccDisclose("given_name", "Ada"))
			card.issuer = test.issuer
			rec := api.postForm("/oid4vp/v1/response", url.Values{"state": {request.State}, "vp_token": {card.presentation(t, request)}})
			if rec.Code != test.code {
				t.Errorf("response = %d %s, want %d", rec.Code, rec.Body, test.code)
			}
			if test.code != http.StatusOK && !strings.Contains(rec.Body.String(), "trusted_authorities") {
				t.Errorf("the reason is not told: %s", rec.Body)
			}
		})
	}

	// Anyone can add a certificate to a chain. This one names the authority
	// asked for and signs nothing.
	t.Run("a made-up certificate in the chain", func(t *testing.T) {
		_, created := api.create(t, ask(other))
		request := api.request(t, created["request_uri"])
		card := sdjwtAccNewCard(t, sdjwtAccDisclose("given_name", "Ada"))
		card.issuer = withFakeAuthority(t, issuerOfCA(t, "authority-1"), "authority-2")
		rec := api.postForm("/oid4vp/v1/response", url.Values{"state": {request.State}, "vp_token": {card.presentation(t, request)}})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "trusted_authorities") {
			t.Errorf("response = %d %s", rec.Code, rec.Body)
		}
	})

	second := ask(other)
	second["trusted_authorities"] = append(second["trusted_authorities"].([]any), sdjwtAccObject{"type": "aki", "values": []string{"a+b/"}})
	mixed := sdjwtAccObject{"trusted_authorities": ask(aki)["trusted_authorities"], "credentials": []any{sdjwtAccObject{"id": "one", "credential_type": sdjwtAccVCT}}}
	for name, body := range map[string]sdjwtAccObject{
		"the second entry is wrong": second, "outside the credentials": mixed,
		"not a list": {"trusted_authorities": sdjwtAccObject{"type": "aki", "values": []string{aki}}},
	} {
		if code, _ := api.create(t, body); code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, code)
		}
	}

	for name, authority := range map[string]sdjwtAccObject{
		"a type that is not checked": {"type": "etsi_tl", "values": []string{"https://lotl.example.com"}},
		"no values":                  {"type": "aki"},
		"empty value":                {"type": "aki", "values": []string{""}},
		"not base64url":              {"type": "aki", "values": []string{"a+b/"}},
	} {
		if code, _ := api.create(t, sdjwtAccObject{"trusted_authorities": []any{authority}}); code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", name, code)
		}
	}
}

func TestAClaimWithAnEmptyNameIsAWrongRequest(t *testing.T) {
	if code, _ := newSDJWTAccAPI(t).create(t, sdjwtAccObject{"claims": []string{"address."}}); code != http.StatusBadRequest {
		t.Errorf("claim with an empty name = %d, want 400", code)
	}
}
