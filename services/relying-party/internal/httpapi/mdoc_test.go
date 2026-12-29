package httpapi_test

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/internal/accesscert"
	"github.com/fikua/fikua-ohvea/internal/statuslist"
	"github.com/fikua/fikua-ohvea/internal/statuslistcheck"
	"github.com/fikua/fikua-ohvea/internal/trust"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/verifier"
)

const (
	pidDocType = "eu.europa.ec.eudi.pid.1"
	mdlDocType = "org.iso.18013.5.1.mDL"
)

func mdocEncode(t *testing.T, v any) []byte {
	t.Helper()
	b, err := cbor.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func mdocTag24(t *testing.T, v any) cbor.Tag {
	t.Helper()
	return cbor.Tag{Number: 24, Content: mdocEncode(t, v)}
}

type mdocElement struct {
	name  string
	value any
}

// mdocCard is an mdoc and how the wallet presents it. The zero value of a
// field is the correct thing.
type mdocCard struct {
	issuer    sdjwtAccIssuer
	docType   string
	namespace string // empty: the docType
	elements  []mdocElement
	holder    *ecdsa.PrivateKey
	alg       int // empty: -7

	validFor  time.Duration  // empty: one hour
	mso       map[string]any // over the defaults; nil removes a member
	tamper    bool           // one value is not the one the issuer signed
	signer    *ecdsa.PrivateKey
	documents int // empty: one
	nonce     string
	// encryptionKey is the thumbprint of the key that encrypts the response,
	// nil when it is not encrypted.
	encryptionKey any
}

func newMdocCard(t *testing.T) mdocCard {
	t.Helper()
	return mdocCard{issuer: sdjwtAccPlainIssuer(t), docType: pidDocType, holder: sdjwtAccKey(t),
		elements: []mdocElement{{"given_name", "Ada"}, {"birth_date", cbor.Tag{Number: 1004, Content: "1815-12-10"}}}}
}

// mdocSign is a COSE_Sign1 (RFC 9052 §4.2). attached puts the payload in it.
func mdocSign(t *testing.T, key *ecdsa.PrivateKey, alg int, unprotected map[int]any, payload []byte, attached bool) []any {
	t.Helper()
	protected := mdocEncode(t, map[int]int{1: alg})
	digest := sha256.Sum256(mdocEncode(t, []any{"Signature1", protected, []byte{}, payload}))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	size := (key.Curve.Params().BitSize + 7) / 8
	signature := append(r.FillBytes(make([]byte, size)), s.FillBytes(make([]byte, size))...)
	if !attached {
		return []any{protected, unprotected, nil, signature}
	}
	return []any{protected, unprotected, payload, signature}
}

func (c mdocCard) presentation(t *testing.T, request sdjwtAccRequest, responseURI string) string {
	t.Helper()
	if c.namespace == "" {
		c.namespace = c.docType
	}
	if c.alg == 0 {
		c.alg = -7
	}
	if c.validFor == 0 {
		c.validFor = time.Hour
	}
	if c.signer == nil {
		c.signer = c.holder
	}
	if c.nonce == "" {
		c.nonce = request.Nonce
	}

	items, digests := []any{}, map[int]any{}
	for i, element := range c.elements {
		item := map[string]any{"digestID": i, "random": make([]byte, 16), "elementIdentifier": element.name, "elementValue": element.value}
		wrapped := mdocTag24(t, item)
		digest := sha256.Sum256(mdocEncode(t, wrapped))
		digests[i] = digest[:]
		if c.tamper {
			item["elementValue"] = "Mallory"
			wrapped = mdocTag24(t, item)
		}
		items = append(items, wrapped)
	}
	point, err := c.holder.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	date := func(d time.Duration) cbor.Tag {
		return cbor.Tag{Number: 0, Content: time.Now().Add(d).UTC().Format(time.RFC3339)}
	}
	mso := map[string]any{
		"version": "1.0", "digestAlgorithm": "SHA-256", "docType": c.docType,
		"valueDigests":  map[string]any{c.namespace: digests},
		"deviceKeyInfo": map[string]any{"deviceKey": map[int]any{1: 2, -1: 1, -2: point[1:33], -3: point[33:]}},
		"validityInfo":  map[string]any{"signed": date(-time.Hour), "validFrom": date(-time.Hour), "validUntil": date(c.validFor)},
	}
	for name, value := range c.mso {
		mso[name] = value
		if value == nil {
			delete(mso, name)
		}
	}
	var x5chain any = c.issuer.chain[0].Raw
	if len(c.issuer.chain) > 1 {
		list := []any{}
		for _, cert := range c.issuer.chain {
			list = append(list, cert.Raw)
		}
		x5chain = list
	}

	// OpenID4VP 1.0 §B.2.6.
	info := sha256.Sum256(mdocEncode(t, []any{request.ClientID, c.nonce, c.encryptionKey, responseURI}))
	transcript := []any{nil, nil, []any{"OpenID4VPHandover", info[:]}}
	deviceNameSpaces := mdocTag24(t, map[string]any{})
	signed := mdocEncode(t, mdocTag24(t, []any{"DeviceAuthentication", transcript, c.docType, deviceNameSpaces}))

	document := map[string]any{
		"docType": c.docType,
		"issuerSigned": map[string]any{
			"nameSpaces": map[string]any{c.namespace: items},
			"issuerAuth": mdocSign(t, c.issuer.key, c.alg, map[int]any{33: x5chain}, mdocEncode(t, mdocTag24(t, mso)), true),
		},
		"deviceSigned": map[string]any{
			"nameSpaces": deviceNameSpaces,
			"deviceAuth": map[string]any{"deviceSignature": mdocSign(t, c.signer, c.alg, map[int]any{}, signed, false)},
		},
	}
	documents := []any{document}
	for range c.documents - 1 {
		documents = append(documents, document)
	}
	return base64.RawURLEncoding.EncodeToString(mdocEncode(t, map[string]any{"version": "1.0", "documents": documents, "status": 0}))
}

// presentMdoc asks for the claims in mdoc and answers with the card. It
// returns the answer to the wallet and what the client reads.
func presentMdoc(t *testing.T, ask sdjwtAccObject, card mdocCard) (code int, wallet string, claims map[string]any) {
	t.Helper()
	return presentMdocTo(t, newSDJWTAccAPI(t), ask, card)
}

func presentMdocTo(t *testing.T, api sdjwtAccAPI, ask sdjwtAccObject, card mdocCard) (code int, wallet string, claims map[string]any) {
	t.Helper()
	if ask["format"] == nil {
		ask["format"] = "mso_mdoc"
	}
	_, created := api.create(t, ask)
	request := api.request(t, created["request_uri"])
	presentation := card.presentation(t, request, testBaseURL+"/oid4vp/v1/response")
	rec := api.postForm("/oid4vp/v1/response", url.Values{"state": {request.State}, "vp_token": {presentation}})

	poll := httptest.NewRequest(http.MethodGet, "/oid4vp/v1/result/"+created["session_id"], nil)
	poll.Header.Set("Authorization", "Bearer "+created["result_token"])
	var result struct {
		Status string         `json:"status"`
		Claims map[string]any `json:"claims"`
	}
	if err := json.Unmarshal(api.do(poll).Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if (result.Status == "success") != (rec.Code == http.StatusOK) {
		t.Errorf("the wallet gets %d and the client %q", rec.Code, result.Status)
	}
	return rec.Code, rec.Body.String(), result.Claims
}

func TestMdocIsAccepted(t *testing.T) {
	names := func(names ...string) sdjwtAccObject {
		return sdjwtAccObject{"claims": names, "credential_type": pidDocType}
	}
	for name, test := range map[string]struct {
		ask    sdjwtAccObject
		change func(*mdocCard)
		want   string
	}{
		"the PID":                          {names("given_name", "birth_date"), nil, `{"birth_date":"1815-12-10","given_name":"Ada"}`},
		"what was not asked is dropped":    {names("given_name"), nil, `{"given_name":"Ada"}`},
		"the algorithm ESP256 (-9)":        {names("given_name"), func(c *mdocCard) { c.alg = -9 }, `{"given_name":"Ada"}`},
		"a client that says mdoc":          {sdjwtAccObject{"claims": []string{"given_name"}, "format": "mdoc"}, nil, `{"given_name":"Ada"}`},
		"a driving licence, its namespace": {sdjwtAccObject{"claims": []string{"given_name"}, "credential_type": mdlDocType}, func(c *mdocCard) { c.docType, c.namespace = mdlDocType, "org.iso.18013.5.1" }, `{"given_name":"Ada"}`},
		"a type with the namespace the client says": {sdjwtAccObject{"claims": []string{"given_name"}, "credential_type": "com.example.card.1", "namespace": "com.example"},
			func(c *mdocCard) { c.docType, c.namespace = "com.example.card.1", "com.example" }, `{"given_name":"Ada"}`},
		"an issuer of the authority asked for": {sdjwtAccObject{"claims": []string{"given_name"}, "trusted_authorities": []any{sdjwtAccObject{"type": "aki", "values": []string{base64.RawURLEncoding.EncodeToString([]byte("authority-1"))}}}},
			func(c *mdocCard) { c.issuer = issuerOfCA(t, "authority-1") }, `{"given_name":"Ada"}`},
	} {
		t.Run(name, func(t *testing.T) {
			card := newMdocCard(t)
			if test.change != nil {
				test.change(&card)
			}
			code, wallet, claims := presentMdoc(t, test.ask, card)
			if got := string(sdjwtAccJSON(claims)); code != http.StatusOK || got != test.want {
				t.Errorf("%d %s, claims %s, want %s", code, wallet, got, test.want)
			}
		})
	}
}

func p384Issuer(t *testing.T) sdjwtAccIssuer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return sdjwtAccIssuer{key: key, chain: []*x509.Certificate{cert}}
}

func TestMdocIsRefused(t *testing.T) {
	only := func(name, date string) map[string]any {
		return map[string]any{"validityInfo": map[string]any{name: cbor.Tag{Number: 0, Content: date}}}
	}
	for name, test := range map[string]struct {
		change func(*mdocCard)
		reason string
	}{
		"a changed value":      {func(c *mdocCard) { c.tamper = true }, "digest mismatch"},
		"expired":              {func(c *mdocCard) { c.validFor = -time.Hour }, "expired"},
		"no end of validity":   {func(c *mdocCard) { c.mso = only("validFrom", "2020-01-01T00:00:00Z") }, "no validUntil"},
		"no start of validity": {func(c *mdocCard) { c.mso = only("validUntil", "2999-01-01T00:00:00Z") }, "no validFrom"},
		"not valid yet": {func(c *mdocCard) {
			c.mso = map[string]any{"validityInfo": map[string]any{
				"validFrom": cbor.Tag{Number: 0, Content: "2999-01-01T00:00:00Z"}, "validUntil": cbor.Tag{Number: 0, Content: "2999-01-02T00:00:00Z"}}}
		}, "not yet valid"},
		"signed with another key":  {func(c *mdocCard) { c.signer = sdjwtAccKey(t) }, "deviceSignature"},
		"made for another request": {func(c *mdocCard) { c.nonce = "another" }, "deviceSignature"},
		"another type":             {func(c *mdocCard) { c.docType = mdlDocType }, "docType"},
		"another namespace":        {func(c *mdocCard) { c.namespace = "com.example" }, "given_name"},
		"a missing claim":          {func(c *mdocCard) { c.elements = c.elements[1:] }, "given_name"},
		"an element twice":         {func(c *mdocCard) { c.elements = append(c.elements, mdocElement{"given_name", "Eve"}) }, "twice"},
		"an algorithm not allowed": {func(c *mdocCard) { c.alg = -35 }, "alg"},
		"two documents":            {func(c *mdocCard) { c.documents = 2 }, "2 documents"},
		"no device key":            {func(c *mdocCard) { c.mso = map[string]any{"deviceKeyInfo": nil} }, "deviceKeyInfo"},
		"a device key off the curve": {func(c *mdocCard) {
			c.mso = map[string]any{"deviceKeyInfo": map[string]any{"deviceKey": map[int]any{1: 2, -1: 1, -2: make([]byte, 32), -3: make([]byte, 32)}}}
		}, "deviceKey"},
		"a device key of P-384": {func(c *mdocCard) {
			c.mso = map[string]any{"deviceKeyInfo": map[string]any{"deviceKey": map[int]any{1: 2, -1: 2, -2: make([]byte, 48), -3: make([]byte, 48)}}}
		}, "P-256"},
		"a status that says nothing": {func(c *mdocCard) { c.mso = map[string]any{"status": map[string]any{}} }, "status_list"},
		// The verifier never calls an address that is not public: the list is
		// not available, and the credential is refused.
		"a status list out of reach": {func(c *mdocCard) {
			c.mso = map[string]any{"status": map[string]any{"status_list": map[string]any{"idx": 7, "uri": "https://127.0.0.1/list"}}}
		}, "status list"},
		"no status, for more than a day": {func(c *mdocCard) { c.validFor = 24 * time.Hour }, "no status"},
		"expired ten minutes ago":        {func(c *mdocCard) { c.validFor = -10 * time.Minute }, "expired"},
		"signed for another type":        {func(c *mdocCard) { c.mso = map[string]any{"docType": mdlDocType} }, "docType"},
	} {
		t.Run(name, func(t *testing.T) {
			card := newMdocCard(t)
			test.change(&card)
			code, wallet, claims := presentMdoc(t, sdjwtAccObject{"claims": []string{"given_name"}, "credential_type": pidDocType}, card)
			if code != http.StatusBadRequest || claims != nil || !strings.Contains(wallet, test.reason) {
				t.Errorf("%d %s, claims %v, want 400 with %q", code, wallet, claims, test.reason)
			}
		})
	}
	t.Run("an issuer with a key of P-384", func(t *testing.T) {
		card := newMdocCard(t)
		card.issuer = p384Issuer(t)
		if code, wallet, _ := presentMdoc(t, sdjwtAccObject{}, card); code != http.StatusBadRequest || !strings.Contains(wallet, "curve P-256") {
			t.Errorf("%d %s", code, wallet)
		}
	})
	t.Run("an issuer that was not asked for", func(t *testing.T) {
		code, wallet, _ := presentMdoc(t, sdjwtAccObject{"trusted_authorities": []any{sdjwtAccObject{"type": "aki", "values": []string{"b3RoZXI"}}}}, newMdocCard(t))
		if code != http.StatusBadRequest || !strings.Contains(wallet, "trusted_authorities") {
			t.Errorf("%d %s", code, wallet)
		}
	})
}

func TestMdocOfARevokedIssuerIsRefused(t *testing.T) {
	pki := newSDJWTAccPKI(t)
	revoked, good := pki.issuer(t, true), pki.issuer(t, true)
	pki.publish(t, pki.ca, time.Now().Add(time.Hour), revoked)
	for name, test := range map[string]struct {
		issuer sdjwtAccIssuer
		code   int
	}{"revoked": {revoked, http.StatusBadRequest}, "not revoked": {good, http.StatusOK}} {
		card := newMdocCard(t)
		card.issuer = test.issuer
		if code, wallet, _ := presentMdoc(t, sdjwtAccObject{}, func() mdocCard {
			card.elements = append(card.elements, mdocElement{"family_name", "Lovelace"})
			return card
		}()); code != test.code || strings.Contains(wallet, "revoked") != (test.code != http.StatusOK) {
			t.Errorf("%s: %d %s, want %d", name, code, wallet, test.code)
		}
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type listKey struct{ sdjwtAccIssuer }

func (k listKey) KID() string           { return "list" }
func (k listKey) Signer() crypto.Signer { return k.key }
func (k listKey) X5CChain() [][]byte    { return [][]byte{k.chain[0].Raw} }

// The status of an mdoc is read in the list that its MSO names, signed by the
// certificate that the MSO has for it.
func TestTheStatusOfAnMdocIsRead(t *testing.T) {
	const uri = "https://issuer.example/list"
	pki := newSDJWTAccPKI(t)
	signer := pki.issuer(t, false)
	list, err := statuslist.BuildCWT(map[int64]uint8{7: 1}, 100, uri, listKey{signer})
	if err != nil {
		t.Fatal(err)
	}
	serveList(t, uri, list)
	for name, c := range map[string]struct {
		idx         int
		certificate []byte
		reason      string // empty: accepted
	}{
		"valid":                         {3, pki.ca.chain[0].Raw, ""},
		"revoked":                       {7, pki.ca.chain[0].Raw, "INVALID"},
		"a list of another certificate": {3, newSDJWTAccPKI(t).ca.chain[0].Raw, "cannot be checked"},
	} {
		card := newMdocCard(t)
		card.mso = map[string]any{"status": map[string]any{"status_list": map[string]any{"idx": c.idx, "uri": uri, "certificate": c.certificate}}}
		code, wallet, _ := presentMdoc(t, sdjwtAccObject{"claims": []string{"given_name"}, "credential_type": pidDocType}, card)
		if (code == http.StatusOK) != (c.reason == "") || !strings.Contains(wallet, c.reason) {
			t.Errorf("%s: %d %s", name, code, wallet)
		}
	}
}

func serveList(t *testing.T, uri string, list []byte) {
	t.Helper()
	statuslistcheck.UseTestClient(t, &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != uri {
			return nil, errors.New("another address")
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(list)), Header: http.Header{}}, nil
	})})
}

// CIR (EU) 2024/2979, EAA-6.2.10.1-06.2.1: the MSO has no certificate for its
// list. The CA of the signer of the MSO signs for it, also when the trusted
// list names only the signer.
func TestTheCAOfTheMSOSignsForItsList(t *testing.T) {
	const uri = "https://issuer.example/list"
	pki, other := newSDJWTAccPKI(t), newSDJWTAccPKI(t)
	issuer := pki.issuer(t, true)
	pki.publish(t, pki.ca, time.Now().Add(time.Hour))
	listed := filepath.Join(t.TempDir(), "issuer.pem")
	if err := os.WriteFile(listed, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.chain[0].Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	lists, err := trust.New(trust.Config{TestProvidersFile: listed})
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		signer sdjwtAccIssuer
		code   int
	}{"the same CA": {pki.issuer(t, false), http.StatusOK}, "another CA": {other.issuer(t, false), http.StatusBadRequest}} {
		list, err := statuslist.BuildCWT(map[int64]uint8{7: 1}, 100, uri, listKey{c.signer})
		if err != nil {
			t.Fatal(err)
		}
		serveList(t, uri, list)
		card := newMdocCard(t)
		card.issuer = issuer
		card.mso = map[string]any{"status": map[string]any{"status_list": map[string]any{"idx": 3, "uri": uri}}}
		code, wallet, _ := presentMdocTo(t, newAPIWith(t, lists), sdjwtAccObject{"claims": []string{"given_name"}, "credential_type": pidDocType}, card)
		if code != c.code {
			t.Errorf("%s: %d %s", name, code, wallet)
		}
	}
}

// OpenID4VP 1.0 §B.2.2: what the wallet reads to choose a credential.
func TestMdocAlgorithmsInTheRequest(t *testing.T) {
	api := newSDJWTAccAPI(t)
	_, created := api.create(t, sdjwtAccObject{"format": "mso_mdoc"})
	object := readRequestObject(t, api.do(httptest.NewRequest(http.MethodGet, created["request_uri"], nil)))
	formats := object.payload["client_metadata"].(map[string]any)["vp_formats_supported"]
	if got, want := string(sdjwtAccJSON(formats)), `{"mso_mdoc":{"deviceauth_alg_values":[-7,-9],"issuerauth_alg_values":[-7,-9]}}`; got != want {
		t.Errorf("vp_formats_supported = %s, want %s", got, want)
	}
}

// OpenID4VP 1.0 §8.1: without "multiple", one presentation for each query.
func TestTwoPresentationsForOneQueryAreRefused(t *testing.T) {
	api := newSDJWTAccAPI(t)
	created, request := api.ask(t, "given_name")
	card := sdjwtAccNewCard(t, sdjwtAccDisclose("given_name", "Ada"))
	one, two := card.presentation(t, request), card.presentation(t, request)
	token := string(sdjwtAccJSON(sdjwtAccObject{"requested_credential": []string{one, two}}))
	rec := api.postForm("/oid4vp/v1/response", url.Values{"state": {request.State}, "vp_token": {token}})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "exactly one") {
		t.Errorf("session %s: %d %s", created["session_id"], rec.Code, rec.Body)
	}
}

// The mode of the published service: the response is encrypted, and the holder
// signs also the key that encrypts it.
func TestMdocInAnEncryptedResponse(t *testing.T) {
	service := verifier.NewService(testBaseURL, accesscert.NewTestKey(t), session.NewStore(), verifier.ResponseModeDirectPostJWT, sdjwtAccTrustAll{})
	mux := http.NewServeMux()
	httpapi.NewHandler(service).Routes(mux)
	api := sdjwtAccAPI{mux: mux, service: service}

	for name, test := range map[string]struct {
		signsTheKey bool
		code        int
	}{"signed for this key": {true, http.StatusOK}, "signed for no key": {false, http.StatusBadRequest}} {
		t.Run(name, func(t *testing.T) {
			_, created := api.create(t, sdjwtAccObject{"format": "mso_mdoc", "claims": []string{"given_name"}})
			request := api.request(t, created["request_uri"])
			object := readRequestObject(t, api.do(httptest.NewRequest(http.MethodGet, created["request_uri"], nil)))
			raw := sdjwtAccJSON(object.payload["client_metadata"].(map[string]any)["jwks"].(map[string]any)["keys"].([]any)[0])
			key, err := jwk.ParseKey(raw)
			if err != nil {
				t.Fatal(err)
			}
			thumbprint, err := key.Thumbprint(crypto.SHA256)
			if err != nil {
				t.Fatal(err)
			}
			card := newMdocCard(t)
			if test.signsTheKey {
				card.encryptionKey = thumbprint
			}
			presentation := card.presentation(t, request, testBaseURL+"/oid4vp/v1/response")
			payload := sdjwtAccJSON(sdjwtAccObject{"state": request.State, "vp_token": sdjwtAccObject{"requested_credential": []string{presentation}}})
			sealed, err := jwe.Encrypt(payload, jwe.WithKey(jwa.ECDH_ES(), key), jwe.WithContentEncryption(jwa.A256GCM()))
			if err != nil {
				t.Fatal(err)
			}
			rec := api.postForm("/oid4vp/v1/response", url.Values{"response": {string(sealed)}})
			if rec.Code != test.code {
				t.Errorf("%d %s, want %d", rec.Code, rec.Body, test.code)
			}
		})
	}
}
