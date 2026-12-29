package httpapi_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"html"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fikua/fikua-ohvea/internal/accesscert"
	"github.com/fikua/fikua-ohvea/internal/trust"
	fikuacrypto "github.com/fikua/fikua-ohvea/services/relying-party/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oidcserver"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/verifier"
)

// Acceptance tests of issue #85, from outside: a client asks for claims at
// the HTTP API, a test wallet reads the signed request and answers it, and
// the client reads the result. The last test does the same through the
// OpenID Connect bridge.

// The person of these tests does not exist.
const (
	sdjwtAccGiven    = "Testgiven"
	sdjwtAccFamily   = "Testfamily"
	sdjwtAccBirth    = "1970-01-02"
	sdjwtAccLocality = "Testville"
	sdjwtAccStreet   = "Teststreet 1"
	sdjwtAccForged   = "Testforged"
	sdjwtAccVCT      = "eu.europa.ec.eudi.pid.1"
)

var sdjwtAccPersonal = []string{sdjwtAccGiven, sdjwtAccFamily, sdjwtAccBirth, sdjwtAccLocality, sdjwtAccStreet, sdjwtAccForged}

type sdjwtAccObject = map[string]any

// ---- The issuer and the wallet ----

func sdjwtAccB64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func sdjwtAccHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return sdjwtAccB64(sum[:])
}

func sdjwtAccJSON(v any) []byte {
	raw, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return raw
}

// sdjwtAccDisclosure is one disclosure; its digest is what an issuer signs.
type sdjwtAccDisclosure string

func sdjwtAccDisclose(name string, value any) sdjwtAccDisclosure {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	return sdjwtAccDisclosure(sdjwtAccB64(sdjwtAccJSON([]any{sdjwtAccB64(salt), name, value})))
}

func (d sdjwtAccDisclosure) digest() string { return sdjwtAccHash(string(d)) }

func sdjwtAccDigests(disclosures ...sdjwtAccDisclosure) []string {
	out := []string{}
	for _, d := range disclosures {
		out = append(out, d.digest())
	}
	return out
}

func sdjwtAccKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// sdjwtAccJWT signs with ES256. A nil header or claim is left out.
func sdjwtAccJWT(t *testing.T, key *ecdsa.PrivateKey, header, claims sdjwtAccObject) string {
	t.Helper()
	parts := []string{}
	for _, object := range []sdjwtAccObject{header, claims} {
		clean := sdjwtAccObject{}
		for name, value := range object {
			if value != nil {
				clean[name] = value
			}
		}
		parts = append(parts, sdjwtAccB64(sdjwtAccJSON(clean)))
	}
	input := strings.Join(parts, ".")
	sum := sha256.Sum256([]byte(input))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + sdjwtAccB64(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}

// sdjwtAccIssuer signs credentials. chain is its x5c, leaf first.
type sdjwtAccIssuer struct {
	key   *ecdsa.PrivateKey
	chain []*x509.Certificate
}

var sdjwtAccSerial atomic.Int64

// sdjwtAccCert issues template to a new key; parent nil means self-signed.
func sdjwtAccCert(t *testing.T, template x509.Certificate, parent *sdjwtAccIssuer) sdjwtAccIssuer {
	t.Helper()
	key := sdjwtAccKey(t)
	template.SerialNumber = big.NewInt(1000 + sdjwtAccSerial.Add(1))
	template.NotBefore, template.NotAfter = time.Now().Add(-24*time.Hour), time.Now().Add(24*time.Hour)
	signer, signerKey := &template, key
	if parent != nil {
		signer, signerKey = parent.chain[0], parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, signer, &key.PublicKey, signerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return sdjwtAccIssuer{key: key, chain: []*x509.Certificate{cert}}
}

func sdjwtAccCA(t *testing.T) sdjwtAccIssuer {
	t.Helper()
	return sdjwtAccCert(t, x509.Certificate{
		Subject: pkix.Name{CommonName: "Test CA"}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}, nil)
}

// sdjwtAccPlainIssuer has a certificate that names no revocation list.
func sdjwtAccPlainIssuer(t *testing.T) sdjwtAccIssuer {
	t.Helper()
	return sdjwtAccCert(t, x509.Certificate{Subject: pkix.Name{CommonName: "Test issuer"}, KeyUsage: x509.KeyUsageDigitalSignature}, nil)
}

// sdjwtAccCard is a credential and how the wallet presents it.
type sdjwtAccCard struct {
	issuer sdjwtAccIssuer
	typ    any            // header typ of the credential
	kbTyp  any            // header typ of the key binding proof
	claims sdjwtAccObject // signed by the issuer, over the defaults; nil removes one
	sent   []sdjwtAccDisclosure
}

// sdjwtAccNewCard signs the digests of the disclosures at the first level,
// and sends all of them.
func sdjwtAccNewCard(t *testing.T, disclosures ...sdjwtAccDisclosure) sdjwtAccCard {
	t.Helper()
	return sdjwtAccCard{
		issuer: sdjwtAccPlainIssuer(t), typ: "dc+sd-jwt", kbTyp: "kb+jwt",
		claims: sdjwtAccObject{"_sd": sdjwtAccDigests(disclosures...)},
		sent:   disclosures,
	}
}

// presentation is the wallet's answer to a request.
func (c sdjwtAccCard) presentation(t *testing.T, request sdjwtAccRequest) string {
	t.Helper()
	holder := sdjwtAccKey(t)
	point, err := holder.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	x5c := []string{}
	for _, cert := range c.issuer.chain {
		x5c = append(x5c, base64.StdEncoding.EncodeToString(cert.Raw))
	}
	claims := sdjwtAccObject{
		"iss": "https://issuer.example.test", "vct": sdjwtAccVCT, "_sd_alg": "sha-256",
		"iat": time.Now().Unix(), "exp": time.Now().Add(12 * time.Hour).Unix(),
		"cnf": sdjwtAccObject{"jwk": sdjwtAccObject{"kty": "EC", "crv": "P-256", "x": sdjwtAccB64(point[1:33]), "y": sdjwtAccB64(point[33:])}},
	}
	for name, value := range c.claims {
		claims[name] = value
	}
	out := sdjwtAccJWT(t, c.issuer.key, sdjwtAccObject{"alg": "ES256", "typ": c.typ, "x5c": x5c}, claims) + "~"
	for _, d := range c.sent {
		out += string(d) + "~"
	}
	return out + sdjwtAccJWT(t, holder, sdjwtAccObject{"alg": "ES256", "typ": c.kbTyp}, sdjwtAccObject{
		"aud": request.ClientID, "nonce": request.Nonce, "iat": time.Now().Unix(), "sd_hash": sdjwtAccHash(out),
	})
}

// ---- The verifier, through its HTTP API ----

// sdjwtAccTrustAll finds every issuer in the trusted list: trust is not what
// these tests check.
type sdjwtAccTrustAll struct{}

func (sdjwtAccTrustAll) FindIssuer(context.Context, string, []*x509.Certificate) (trust.Provider, error) {
	return trust.Provider{}, nil
}

type sdjwtAccAPI struct {
	mux     *http.ServeMux
	service *verifier.Service
}

func newSDJWTAccAPI(t *testing.T) sdjwtAccAPI {
	t.Helper()
	return newAPIWith(t, sdjwtAccTrustAll{})
}

func newAPIWith(t *testing.T, issuers verifier.IssuerFinder) sdjwtAccAPI {
	t.Helper()
	service := verifier.NewService(testBaseURL, accesscert.NewTestKey(t), session.NewStore(), verifier.ResponseModeDirectPost, issuers)
	mux := http.NewServeMux()
	httpapi.NewHandler(service).Routes(mux)
	return sdjwtAccAPI{mux: mux, service: service}
}

func (a sdjwtAccAPI) do(req *http.Request) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	a.mux.ServeHTTP(rec, req)
	return rec
}

func (a sdjwtAccAPI) postForm(target string, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return a.do(req)
}

// sdjwtAccRequest is what the wallet reads in the signed request.
type sdjwtAccRequest struct {
	ClientID string `json:"client_id"`
	Nonce    string `json:"nonce"`
	State    string `json:"state"`
	DCQL     struct {
		Credentials []struct {
			Claims []struct {
				Path []any `json:"path"`
			} `json:"claims"`
		} `json:"credentials"`
	} `json:"dcql_query"`
}

func (a sdjwtAccAPI) request(t *testing.T, requestURI string) sdjwtAccRequest {
	t.Helper()
	rec := a.do(httptest.NewRequest(http.MethodGet, requestURI, nil))
	var request sdjwtAccRequest
	sdjwtAccReadJWT(t, rec.Body.String(), &request)
	if rec.Code != http.StatusOK || request.Nonce == "" || request.State == "" || request.ClientID == "" {
		t.Fatalf("GET %s = %d, request %+v", requestURI, rec.Code, request)
	}
	return request
}

func sdjwtAccReadJWT(t *testing.T, token string, into any) {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWT: %q", token)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(payload, into); err != nil {
		t.Fatal(err)
	}
}

// ask opens a session for the claims, as a client does.
func (a sdjwtAccAPI) ask(t *testing.T, claims ...string) (created map[string]string, request sdjwtAccRequest) {
	t.Helper()
	body := sdjwtAccJSON(sdjwtAccObject{"credential_type": sdjwtAccVCT, "format": "dc+sd-jwt", "claims": claims})
	rec := a.do(httptest.NewRequest(http.MethodPost, "/oid4vp/v1/session", bytes.NewReader(body)))
	if err := json.Unmarshal(rec.Body.Bytes(), &created); err != nil || rec.Code != http.StatusCreated {
		t.Fatalf("create session = %d %s (%v)", rec.Code, rec.Body, err)
	}
	return created, a.request(t, created["request_uri"])
}

// sdjwtAccOutcome is what the wallet and the client get.
type sdjwtAccOutcome struct {
	presentation string
	walletCode   int
	wallet       string
	client       string
}

func (a sdjwtAccAPI) present(t *testing.T, claims []string, card sdjwtAccCard) sdjwtAccOutcome {
	t.Helper()
	created, request := a.ask(t, claims...)
	presentation := card.presentation(t, request)
	wallet := a.postForm("/oid4vp/v1/response", url.Values{"state": {request.State}, "vp_token": {presentation}})
	poll := httptest.NewRequest(http.MethodGet, "/oid4vp/v1/result/"+created["session_id"], nil)
	poll.Header.Set("Authorization", "Bearer "+created["result_token"])
	client := a.do(poll)
	if client.Code != http.StatusOK {
		t.Fatalf("result = %d %s, want 200", client.Code, client.Body)
	}
	return sdjwtAccOutcome{presentation, wallet.Code, wallet.Body.String(), client.Body.String()}
}

// accepts checks that the client receives exactly these claims.
func (a sdjwtAccAPI) accepts(t *testing.T, claims []string, card sdjwtAccCard, want sdjwtAccObject) sdjwtAccOutcome {
	t.Helper()
	got := a.present(t, claims, card)
	if got.walletCode != http.StatusOK {
		t.Fatalf("the wallet got %d %s, want 200", got.walletCode, got.wallet)
	}
	var result sdjwtAccObject
	if err := json.Unmarshal([]byte(got.client), &result); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(result, sdjwtAccObject{"status": "success", "claims": want}) {
		t.Fatalf("result = %s, want success with exactly the claims %s", got.client, sdjwtAccJSON(want))
	}
	return got
}

// rejects checks that wallet and client are told why (a pattern), and that no
// claim comes out.
func (a sdjwtAccAPI) rejects(t *testing.T, claims []string, card sdjwtAccCard, why string) sdjwtAccOutcome {
	t.Helper()
	got := a.present(t, claims, card)
	if got.walletCode != http.StatusBadRequest {
		t.Fatalf("the wallet got %d %s, want 400; result = %s", got.walletCode, got.wallet, got.client)
	}
	for who, answer := range map[string]struct{ body, code string }{
		"wallet": {got.wallet, "invalid_presentation"},
		"client": {got.client, "verification_failed"},
	} {
		var result sdjwtAccObject
		if err := json.Unmarshal([]byte(answer.body), &result); err != nil {
			t.Fatal(err)
		}
		if _, ok := result["claims"]; ok || result["status"] != "error" || result["error"] != answer.code {
			t.Errorf("the %s got %s, want the error %s and no claims", who, answer.body, answer.code)
		}
		description, _ := result["error_description"].(string)
		if description == "" || !regexp.MustCompile(why).MatchString(description) {
			t.Errorf("the %s is told %q, want a reason that matches %q", who, description, why)
		}
		for _, value := range sdjwtAccPersonal {
			if strings.Contains(answer.body, value) {
				t.Errorf("the answer to the %s contains the person's data %q", who, value)
			}
		}
	}
	return got
}

// ---- Examples 1 to 7 ----

// sdjwtAccAddressCards are the two ways to sign an address whose fields are
// disclosed one by one. The wallet sends the disclosures of `send`.
func sdjwtAccAddressCards(t *testing.T, signed, send []sdjwtAccDisclosure) map[string]sdjwtAccCard {
	t.Helper()
	address := sdjwtAccObject{"country": "XX", "_sd": sdjwtAccDigests(signed...)}

	visible := sdjwtAccNewCard(t)
	visible.claims = sdjwtAccObject{"address": address}
	visible.sent = send

	recursive := sdjwtAccNewCard(t, sdjwtAccDisclose("address", address))
	recursive.sent = append(recursive.sent, send...)
	return map[string]sdjwtAccCard{"address is visible": visible, "address is a disclosure": recursive}
}

// Example 1: the client asks for address.locality and gets the town inside
// address, without the rest of the address.
func TestSDJWTExample1NestedClaimComesInsideItsObject(t *testing.T) {
	locality, street := sdjwtAccDisclose("locality", sdjwtAccLocality), sdjwtAccDisclose("street_address", sdjwtAccStreet)
	signed := []sdjwtAccDisclosure{street, locality}
	want := sdjwtAccObject{"address": sdjwtAccObject{"locality": sdjwtAccLocality}}

	t.Run("the request asks for the path", func(t *testing.T) {
		_, request := newSDJWTAccAPI(t).ask(t, "given_name", "address.locality")
		paths := [][]any{}
		for _, claim := range request.DCQL.Credentials[0].Claims {
			paths = append(paths, claim.Path)
		}
		if !reflect.DeepEqual(paths, [][]any{{"given_name"}, {"address", "locality"}}) {
			t.Fatalf("claim paths of the query = %v, want [[given_name] [address locality]]", paths)
		}
	})
	for sent, disclosures := range map[string][]sdjwtAccDisclosure{"only the town is sent": {locality}, "the street is sent too": signed} {
		for name, card := range sdjwtAccAddressCards(t, signed, disclosures) {
			t.Run(name+", "+sent, func(t *testing.T) {
				newSDJWTAccAPI(t).accepts(t, []string{"address.locality"}, card, want)
			})
		}
	}
}

// Example 2: name and birth date give the same result as before the issue.
func TestSDJWTExample2NameAndBirthDateAsToday(t *testing.T) {
	card := sdjwtAccNewCard(t, sdjwtAccDisclose("given_name", sdjwtAccGiven), sdjwtAccDisclose("birth_date", sdjwtAccBirth))
	newSDJWTAccAPI(t).accepts(t, []string{"given_name", "birth_date"}, card,
		sdjwtAccObject{"given_name": sdjwtAccGiven, "birth_date": sdjwtAccBirth})
}

// Example 3: a requested claim that is always visible is in the result.
func TestSDJWTExample3AlwaysVisibleClaimIsInTheResult(t *testing.T) {
	t.Run("first level", func(t *testing.T) {
		card := sdjwtAccNewCard(t, sdjwtAccDisclose("given_name", sdjwtAccGiven))
		card.claims["issuing_country"] = "XX"
		newSDJWTAccAPI(t).accepts(t, []string{"given_name", "issuing_country"}, card,
			sdjwtAccObject{"given_name": sdjwtAccGiven, "issuing_country": "XX"})
	})
	t.Run("inside an object", func(t *testing.T) {
		card := sdjwtAccNewCard(t)
		card.claims = sdjwtAccObject{"address": sdjwtAccObject{"country": "XX", "region": "Testregion"}}
		newSDJWTAccAPI(t).accepts(t, []string{"address.country"}, card,
			sdjwtAccObject{"address": sdjwtAccObject{"country": "XX"}})
	})
}

// Example 4: a claim that nobody asked for does not refuse the presentation,
// and the client does not get it.
func TestSDJWTExample4UnrequestedClaimIsAcceptedAndDropped(t *testing.T) {
	card := sdjwtAccNewCard(t, sdjwtAccDisclose("given_name", sdjwtAccGiven), sdjwtAccDisclose("family_name", sdjwtAccFamily))
	card.claims["issuing_country"] = "XX"
	newSDJWTAccAPI(t).accepts(t, []string{"given_name"}, card, sdjwtAccObject{"given_name": sdjwtAccGiven})
}

// Example 5: a requested claim is missing: rejected, and the answer names it.
func TestSDJWTExample5MissingClaimIsRejectedByName(t *testing.T) {
	t.Run("first level", func(t *testing.T) {
		card := sdjwtAccNewCard(t, sdjwtAccDisclose("given_name", sdjwtAccGiven), sdjwtAccDisclose("family_name", sdjwtAccFamily))
		card.sent = card.sent[:1]
		got := newSDJWTAccAPI(t).rejects(t, []string{"given_name", "family_name"}, card, `family_name`)
		if strings.Contains(got.wallet, "given_name") {
			t.Errorf("the answer %s names given_name, which is not missing", got.wallet)
		}
	})
	locality, street := sdjwtAccDisclose("locality", sdjwtAccLocality), sdjwtAccDisclose("street_address", sdjwtAccStreet)
	for name, card := range sdjwtAccAddressCards(t, []sdjwtAccDisclosure{locality, street}, []sdjwtAccDisclosure{street}) {
		t.Run("inside an object, "+name, func(t *testing.T) {
			newSDJWTAccAPI(t).rejects(t, []string{"address.locality"}, card, `address\W+locality`)
		})
	}
}

// Example 6: a repeated claim or a reserved name is rejected. Example 2 is
// the same card without the defect.
func TestSDJWTExample6RepeatedOrReservedClaimIsRejected(t *testing.T) {
	given := sdjwtAccDisclose("given_name", sdjwtAccGiven)
	for name, change := range map[string]func(*sdjwtAccCard){
		"a disclosure repeats a visible claim": func(c *sdjwtAccCard) { c.claims["given_name"] = sdjwtAccGiven },
		"the same disclosure twice":            func(c *sdjwtAccCard) { c.sent = append(c.sent, given) },
		"the same digest twice":                func(c *sdjwtAccCard) { c.claims["_sd"] = sdjwtAccDigests(given, given) },
		"two disclosures of the same claim": func(c *sdjwtAccCard) {
			c.sent = append(c.sent, sdjwtAccDisclose("given_name", sdjwtAccForged))
			c.claims["_sd"] = sdjwtAccDigests(c.sent...)
		},
		"a disclosure repeats a visible claim inside an object": func(c *sdjwtAccCard) {
			locality := sdjwtAccDisclose("locality", sdjwtAccLocality)
			c.claims["address"] = sdjwtAccObject{"locality": sdjwtAccLocality, "_sd": sdjwtAccDigests(locality)}
			c.sent = append(c.sent, locality)
		},
	} {
		t.Run(name, func(t *testing.T) {
			card := sdjwtAccNewCard(t, given)
			change(&card)
			newSDJWTAccAPI(t).rejects(t, []string{"given_name"}, card, ``)
		})
	}

	// The claim is removed from the visible ones: only the name is wrong.
	// SD-JWT VC §2.2.2.3 lists the claims that are never disclosures.
	for name, value := range map[string]any{
		"_sd":           []string{sdjwtAccHash("test")},
		"...":           sdjwtAccHash("test"),
		"iss":           "https://issuer.example.test",
		"nbf":           time.Now().Add(-time.Hour).Unix(),
		"exp":           time.Now().Add(time.Hour).Unix(),
		"vct#integrity": "sha256-dGVzdA==",
		"status":        sdjwtAccObject{"status_list": sdjwtAccObject{"idx": 1, "uri": "https://status.example.test/1"}},
	} {
		t.Run("a disclosure named "+name, func(t *testing.T) {
			card := sdjwtAccNewCard(t, given, sdjwtAccDisclose(name, value))
			if name != "_sd" {
				card.claims[name] = nil
			}
			newSDJWTAccAPI(t).rejects(t, []string{"given_name"}, card, ``)
		})
	}
}

// Example 7: another typ, or an _sd_alg that is not admitted, is rejected.
func TestSDJWTExample7OtherTypeOrHashIsRejected(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*sdjwtAccCard)
		why    string
	}{
		"credential typ JWT":        {func(c *sdjwtAccCard) { c.typ = "JWT" }, `\btyp\b`},
		"credential typ vc+sd-jwt":  {func(c *sdjwtAccCard) { c.typ = "vc+sd-jwt" }, `\btyp\b`},
		"credential without typ":    {func(c *sdjwtAccCard) { c.typ = nil }, `\btyp\b`},
		"key proof typ JWT":         {func(c *sdjwtAccCard) { c.kbTyp = "JWT" }, `\btyp\b`},
		"key proof without typ":     {func(c *sdjwtAccCard) { c.kbTyp = nil }, `\btyp\b`},
		"_sd_alg sha-512":           {func(c *sdjwtAccCard) { c.claims["_sd_alg"] = "sha-512" }, `_sd_alg`},
		"_sd_alg that is no string": {func(c *sdjwtAccCard) { c.claims["_sd_alg"] = 256 }, `_sd_alg`},
	} {
		t.Run(name, func(t *testing.T) {
			card := sdjwtAccNewCard(t, sdjwtAccDisclose("given_name", sdjwtAccGiven))
			tc.change(&card)
			newSDJWTAccAPI(t).rejects(t, []string{"given_name"}, card, tc.why)
		})
	}
	t.Run("without _sd_alg it is sha-256 and is accepted", func(t *testing.T) {
		card := sdjwtAccNewCard(t, sdjwtAccDisclose("given_name", sdjwtAccGiven))
		card.claims["_sd_alg"] = nil
		newSDJWTAccAPI(t).accepts(t, []string{"given_name"}, card, sdjwtAccObject{"given_name": sdjwtAccGiven})
	})
}

// ---- Examples 8 and 9: revocation ----

// sdjwtAccPKI is a CA that publishes its certificate and its revocation list
// on a local server.
type sdjwtAccPKI struct {
	server    *httptest.Server
	list      atomic.Pointer[[]byte] // nil: 404
	caCert    atomic.Pointer[[]byte] // nil: 404
	downloads atomic.Int32           // of the list
	requests  atomic.Int32           // all
	ca        sdjwtAccIssuer
}

// newSDJWTAccServer starts the server only: with the fake clock of
// testing/synctest it must start outside the bubble, and the CA inside.
// Without keep-alive no idle connection stops that clock.
func newSDJWTAccServer(t *testing.T) *sdjwtAccPKI {
	t.Helper()
	p := &sdjwtAccPKI{}
	serve := func(content *atomic.Pointer[[]byte], mediaType string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			p.requests.Add(1)
			if content == &p.list {
				p.downloads.Add(1)
			}
			body := content.Load()
			if body == nil {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", mediaType)
			_, _ = w.Write(*body)
		}
	}
	mux := http.NewServeMux()
	mux.Handle("GET /list.crl", serve(&p.list, "application/pkix-crl"))
	mux.Handle("GET /ca.cer", serve(&p.caCert, "application/pkix-cert"))
	p.server = httptest.NewUnstartedServer(mux)
	p.server.Config.SetKeepAlivesEnabled(false)
	p.server.Start()
	t.Cleanup(p.server.Close)
	return p
}

func (p *sdjwtAccPKI) startCA(t *testing.T) {
	t.Helper()
	p.ca = sdjwtAccCA(t)
	p.caCert.Store(&p.ca.chain[0].Raw)
}

func newSDJWTAccPKI(t *testing.T) *sdjwtAccPKI {
	t.Helper()
	p := newSDJWTAccServer(t)
	p.startCA(t)
	return p
}

// issuer is an issuer whose certificate names the list. withCA sends the CA
// certificate in the x5c; without it, the certificate says where it is.
func (p *sdjwtAccPKI) issuer(t *testing.T, withCA bool) sdjwtAccIssuer {
	t.Helper()
	template := x509.Certificate{
		Subject: pkix.Name{CommonName: "Test issuer"}, KeyUsage: x509.KeyUsageDigitalSignature,
		CRLDistributionPoints: []string{p.server.URL + "/list.crl"},
	}
	if !withCA {
		template.IssuingCertificateURL = []string{p.server.URL + "/ca.cer"}
	}
	issuer := sdjwtAccCert(t, template, &p.ca)
	if withCA {
		issuer.chain = append(issuer.chain, p.ca.chain[0])
	}
	return issuer
}

// publish signs the list with signer and puts it on the server.
func (p *sdjwtAccPKI) publish(t *testing.T, signer sdjwtAccIssuer, nextUpdate time.Time, revoked ...sdjwtAccIssuer) {
	t.Helper()
	list := &x509.RevocationList{
		Number: big.NewInt(sdjwtAccSerial.Add(1)), ThisUpdate: nextUpdate.Add(-12 * time.Hour), NextUpdate: nextUpdate,
	}
	for _, issuer := range revoked {
		list.RevokedCertificateEntries = append(list.RevokedCertificateEntries,
			x509.RevocationListEntry{SerialNumber: issuer.chain[0].SerialNumber, RevocationTime: list.ThisUpdate})
	}
	der, err := x509.CreateRevocationList(rand.Reader, list, signer.chain[0], signer.key)
	if err != nil {
		t.Fatal(err)
	}
	p.list.Store(&der)
}

func sdjwtAccCardOf(t *testing.T, issuer sdjwtAccIssuer) sdjwtAccCard {
	t.Helper()
	card := sdjwtAccNewCard(t, sdjwtAccDisclose("given_name", sdjwtAccGiven))
	card.issuer = issuer
	return card
}

var (
	sdjwtAccAskGiven  = []string{"given_name"}
	sdjwtAccWantGiven = sdjwtAccObject{"given_name": sdjwtAccGiven}
)

// Example 8: the certificate of the issuer is revoked: rejected. Another
// issuer of the same CA, not in the list, is accepted.
func TestSDJWTExample8RevokedIssuerIsRejected(t *testing.T) {
	for name, withCA := range map[string]bool{"CA certificate in the x5c": true, "CA certificate at its address": false} {
		t.Run(name, func(t *testing.T) {
			p := newSDJWTAccPKI(t)
			revoked, good := p.issuer(t, withCA), p.issuer(t, withCA)
			p.publish(t, p.ca, time.Now().Add(time.Hour), revoked)
			api := newSDJWTAccAPI(t)
			t.Run("revoked", func(t *testing.T) {
				api.rejects(t, sdjwtAccAskGiven, sdjwtAccCardOf(t, revoked), `(?i)revoked`)
			})
			t.Run("not revoked", func(t *testing.T) {
				api.accepts(t, sdjwtAccAskGiven, sdjwtAccCardOf(t, good), sdjwtAccWantGiven)
				if p.downloads.Load() == 0 {
					t.Error("accepted without a look at the revocation list")
				}
			})
		})
	}
}

// Example 9: the certificate names its list and the list cannot be
// consulted: rejected. "not revoked" of example 8 is the same card with a
// good list.
func TestSDJWTExample9UnavailableListIsRejected(t *testing.T) {
	later := time.Now().Add(time.Hour)
	for name, breakList := range map[string]func(*testing.T, *sdjwtAccPKI){
		"the server does not answer": func(_ *testing.T, p *sdjwtAccPKI) { p.server.Close() },
		"there is no list there":     func(*testing.T, *sdjwtAccPKI) {},
		"it is not a list": func(_ *testing.T, p *sdjwtAccPKI) {
			page := []byte("<html>maintenance</html>")
			p.list.Store(&page)
		},
		"the list has expired":          func(t *testing.T, p *sdjwtAccPKI) { p.publish(t, p.ca, time.Now().Add(-6*time.Hour)) },
		"another CA signed the list":    func(t *testing.T, p *sdjwtAccPKI) { p.publish(t, sdjwtAccCA(t), later) },
		"the CA certificate is missing": func(t *testing.T, p *sdjwtAccPKI) { p.publish(t, p.ca, later); p.caCert.Store(nil) },
	} {
		t.Run(name, func(t *testing.T) {
			p := newSDJWTAccPKI(t)
			breakList(t, p)
			newSDJWTAccAPI(t).rejects(t, sdjwtAccAskGiven, sdjwtAccCardOf(t, p.issuer(t, false)), `(?i)revo|crl`)
		})
	}
}

// "Un certificado sin dirección de lista de revocación no tiene nada que
// consultar": accepted, and nobody is asked.
func TestSDJWTCertificateWithoutListAddressIsAccepted(t *testing.T) {
	p := newSDJWTAccPKI(t)
	issuer := sdjwtAccCert(t, x509.Certificate{
		Subject: pkix.Name{CommonName: "Test issuer"}, KeyUsage: x509.KeyUsageDigitalSignature,
		IssuingCertificateURL: []string{p.server.URL + "/ca.cer"},
	}, &p.ca)
	newSDJWTAccAPI(t).accepts(t, sdjwtAccAskGiven, sdjwtAccCardOf(t, issuer), sdjwtAccWantGiven)
	if n := p.requests.Load(); n != 0 {
		t.Errorf("%d requests to the CA, want 0", n)
	}
}

// "La lista de revocación se guarda en memoria hasta que caduca": one
// download for several presentations, and a new one after nextUpdate.
func TestSDJWTRevocationListIsKeptUntilItExpires(t *testing.T) {
	p := newSDJWTAccServer(t)
	synctest.Test(t, func(t *testing.T) {
		p.startCA(t)
		issuer := p.issuer(t, true)
		p.publish(t, p.ca, time.Now().Add(time.Hour))
		api := newSDJWTAccAPI(t)
		for range 3 {
			api.accepts(t, sdjwtAccAskGiven, sdjwtAccCardOf(t, issuer), sdjwtAccWantGiven)
		}
		if n := p.downloads.Load(); n != 1 {
			t.Fatalf("%d downloads of the list for 3 presentations, want 1", n)
		}

		time.Sleep(2 * time.Hour) // fake clock
		p.publish(t, p.ca, time.Now().Add(time.Hour), issuer)
		api.rejects(t, sdjwtAccAskGiven, sdjwtAccCardOf(t, issuer), `(?i)revoked`)
		if n := p.downloads.Load(); n != 2 {
			t.Errorf("%d downloads of the list, want 2: one before and one after it expired", n)
		}
	})
}

// ---- Must never happen ----

// Must never happen: a claim that the issuer did not sign is accepted, asked
// for or not. Here the wallet is the attacker: its key proof is correct.
func TestSDJWTNeverAcceptsAClaimTheIssuerDidNotSign(t *testing.T) {
	given, locality := sdjwtAccDisclose("given_name", sdjwtAccGiven), sdjwtAccDisclose("locality", sdjwtAccLocality)
	forgedName, forgedLocality := sdjwtAccDisclose("family_name", sdjwtAccForged), sdjwtAccDisclose("locality", sdjwtAccForged)

	firstLevel := func(change func(*sdjwtAccCard)) sdjwtAccCard {
		card := sdjwtAccNewCard(t, given)
		card.sent = append(card.sent, forgedName)
		if change != nil {
			change(&card)
		}
		return card
	}
	type attack struct {
		claims []string
		card   sdjwtAccCard
	}
	attacks := map[string]attack{
		"first level, asked for":     {[]string{"given_name", "family_name"}, firstLevel(nil)},
		"first level, not asked for": {[]string{"given_name"}, firstLevel(nil)},
		"first level, its digest is only text of another claim": {[]string{"given_name", "family_name"}, firstLevel(func(c *sdjwtAccCard) {
			c.claims["nicknames"] = []string{forgedName.digest()}
			c.claims["note"] = forgedName.digest()
		})},
	}
	for name, card := range sdjwtAccAddressCards(t, []sdjwtAccDisclosure{locality}, []sdjwtAccDisclosure{forgedLocality}) {
		attacks["inside an object, "+name] = attack{[]string{"address.locality"}, card}
	}
	for name, card := range sdjwtAccAddressCards(t, []sdjwtAccDisclosure{locality}, []sdjwtAccDisclosure{locality, forgedLocality}) {
		attacks["inside an object, besides the signed one, "+name] = attack{[]string{"address.locality"}, card}
	}
	forgedAddress := sdjwtAccNewCard(t, given)
	forgedAddress.sent = append(forgedAddress.sent, sdjwtAccDisclose("address", sdjwtAccObject{"_sd": sdjwtAccDigests(forgedLocality)}), forgedLocality)
	attacks["a whole object"] = attack{[]string{"given_name", "address.locality"}, forgedAddress}

	for name, a := range attacks {
		t.Run(name, func(t *testing.T) {
			newSDJWTAccAPI(t).rejects(t, a.claims, a.card, ``)
		})
	}
}

// Must never happen: the person's data in the logs, for an accepted
// presentation and for each kind of rejected one.
func TestSDJWTNeverLogsPersonalData(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	given, family := sdjwtAccDisclose("given_name", sdjwtAccGiven), sdjwtAccDisclose("family_name", sdjwtAccFamily)
	locality := sdjwtAccDisclose("locality", sdjwtAccLocality)
	card := func(change func(*sdjwtAccCard)) sdjwtAccCard {
		c := sdjwtAccNewCard(t, given, family)
		change(&c)
		return c
	}
	p := newSDJWTAccPKI(t)
	revoked := p.issuer(t, true)
	p.publish(t, p.ca, time.Now().Add(time.Hour), revoked)
	unavailable := newSDJWTAccPKI(t).issuer(t, true)

	api := newSDJWTAccAPI(t)
	forbidden := append([]string{}, sdjwtAccPersonal...)
	for name, c := range map[string]sdjwtAccCard{
		"correct":           card(func(*sdjwtAccCard) {}),
		"nested":            sdjwtAccAddressCards(t, []sdjwtAccDisclosure{locality}, []sdjwtAccDisclosure{locality})["address is a disclosure"],
		"missing claim":     card(func(c *sdjwtAccCard) { c.sent = c.sent[1:] }),
		"repeated claim":    card(func(c *sdjwtAccCard) { c.claims["given_name"] = sdjwtAccGiven }),
		"other typ":         card(func(c *sdjwtAccCard) { c.typ = "JWT" }),
		"other _sd_alg":     card(func(c *sdjwtAccCard) { c.claims["_sd_alg"] = "sha-512" }),
		"not signed":        card(func(c *sdjwtAccCard) { c.sent = append(c.sent, sdjwtAccDisclose("email", sdjwtAccForged)) }),
		"broken disclosure": card(func(c *sdjwtAccCard) { c.sent = append(c.sent, sdjwtAccDisclosure(sdjwtAccForged)) }),
		"revoked issuer":    card(func(c *sdjwtAccCard) { c.issuer = revoked }),
		"unavailable list":  card(func(c *sdjwtAccCard) { c.issuer = unavailable }),
	} {
		asked := []string{"given_name", "family_name"}
		if name == "nested" {
			asked = []string{"address.locality"}
		}
		got := api.present(t, asked, c)
		if name == "correct" && got.walletCode != http.StatusOK {
			t.Fatalf("the correct presentation got %d %s", got.walletCode, got.wallet)
		}
		for _, part := range strings.Split(got.presentation, "~") {
			forbidden = append(forbidden, part)
			if jwt := strings.Split(part, "."); len(jwt) == 3 {
				forbidden = append(forbidden, jwt[1])
			}
		}
	}

	if !strings.Contains(logs.String(), "rejected") {
		t.Fatalf("the rejections are not in the captured logs: %q", logs.String())
	}
	for _, value := range forbidden {
		if strings.Contains(logs.String(), value) {
			t.Errorf("the logs contain %q", value)
		}
	}
}

// ---- The OpenID Connect bridge ----

// Examples 1 and 4 for a client of the bridge with release_claims: its ID
// Token has the town inside address, and nothing that it did not ask for.
func TestSDJWTExamples1And4IDTokenCarriesTheNestedClaim(t *testing.T) {
	const (
		redirect     = "https://client.example.test/callback"
		codeVerifier = "test-code-verifier-0123456789-abcdefghijklmno"
	)
	path := filepath.Join(t.TempDir(), "clients.yaml")
	if err := os.WriteFile(path, []byte(`
clients:
  - client_id: test-client
    token_endpoint_auth_method: none
    redirect_uris: ["`+redirect+`"]
    scope: "openid"
    release_claims: true
credential_scopes:
  - name: pid
    credential_type: "`+sdjwtAccVCT+`"
    claims: ["given_name", "address.locality"]
`), 0o600); err != nil {
		t.Fatal(err)
	}
	api := newSDJWTAccAPI(t)
	bridge, err := oidcserver.New(path, fikuacrypto.NewTestSigningKey(t), api.service, testBaseURL)
	if err != nil {
		t.Fatal(err)
	}
	api.mux.Handle("GET "+oidcserver.LoginPath, bridge.Login)
	api.mux.Handle(oidcserver.BasePath+"/", http.StripPrefix(oidcserver.BasePath, bridge.Provider))
	var cookies []*http.Cookie // of the one browser of this test (#115)
	follow := func(target string, wantStatus int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, target, nil)
		for _, cookie := range cookies {
			req.AddCookie(cookie)
		}
		rec := api.do(req)
		cookies = append(cookies, rec.Result().Cookies()...)
		if rec.Code != wantStatus {
			t.Fatalf("GET %s = %d %s, want %d", target, rec.Code, rec.Body, wantStatus)
		}
		return rec
	}

	// The browser starts the login and shows the request to the wallet.
	login := follow(testBaseURL+oidcserver.BasePath+"/authorize?"+url.Values{
		"client_id": {"test-client"}, "response_type": {"code"}, "scope": {"openid pid"}, "redirect_uri": {redirect},
		"state": {"xyz"}, "code_challenge": {sdjwtAccHash(codeVerifier)}, "code_challenge_method": {"S256"},
	}.Encode(), http.StatusFound).Header().Get("Location")
	page := follow(login, http.StatusOK)
	link := regexp.MustCompile(`href="(openid4vp://[^"]+)"`).FindStringSubmatch(page.Body.String())
	if link == nil {
		t.Fatal("the login page has no link for the wallet")
	}
	walletURL, err := url.Parse(html.UnescapeString(link[1]))
	if err != nil {
		t.Fatal(err)
	}
	request := api.request(t, walletURL.Query().Get("request_uri"))

	// The wallet sends the town, and two claims that nobody asked for.
	locality, street := sdjwtAccDisclose("locality", sdjwtAccLocality), sdjwtAccDisclose("street_address", sdjwtAccStreet)
	card := sdjwtAccNewCard(t, sdjwtAccDisclose("given_name", sdjwtAccGiven), sdjwtAccDisclose("family_name", sdjwtAccFamily))
	card.claims["address"] = sdjwtAccObject{"country": "XX", "_sd": sdjwtAccDigests(locality, street)}
	card.sent = append(card.sent, locality, street)
	var answer struct {
		RedirectURI string `json:"redirect_uri"`
	}
	if rec := api.postForm("/oid4vp/v1/response", url.Values{"state": {request.State}, "vp_token": {card.presentation(t, request)}}); rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &answer) != nil {
		t.Fatalf("the wallet got %d %s, want 200", rec.Code, rec.Body)
	}

	// The wallet sends the person back to the same browser (#115), which
	// finishes the login, and the client redeems the code.
	callback := follow(answer.RedirectURI, http.StatusSeeOther).Header().Get("Location")
	back, err := url.Parse(follow(callback, http.StatusFound).Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	rec := api.postForm(testBaseURL+oidcserver.BasePath+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "code": {back.Query().Get("code")}, "redirect_uri": {redirect},
		"client_id": {"test-client"}, "code_verifier": {codeVerifier},
	})
	var token struct {
		IDToken string `json:"id_token"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &token); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("token = %d %s (%v)", rec.Code, rec.Body, err)
	}
	var claims sdjwtAccObject
	sdjwtAccReadJWT(t, token.IDToken, &claims)
	if claims["given_name"] != sdjwtAccGiven || !reflect.DeepEqual(claims["address"], sdjwtAccObject{"locality": sdjwtAccLocality}) {
		t.Errorf("ID Token claims = %v, want given_name and only the town in address", claims)
	}
	for _, name := range []string{"family_name", "address.locality", "locality", "street_address"} {
		if value, ok := claims[name]; ok {
			t.Errorf("the ID Token has %s = %v", name, value)
		}
	}
}
