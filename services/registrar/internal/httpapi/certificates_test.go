package httpapi_test

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/fikua/fikua-ohvea/internal/platform/health"
	"github.com/fikua/fikua-ohvea/internal/platform/operatorauth"
	"github.com/fikua/fikua-ohvea/services/registrar/data"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/changes"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/register"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/sign"
)

type registrar struct {
	*httptest.Server
	provider *sign.Seal
	store    changes.Store
}

// newRegistrar is the whole service. The token "op" is the one of an operator.
func newRegistrar(t *testing.T, store changes.Store) registrar {
	t.Helper()
	reg, err := register.Load(data.Register, base)
	if err != nil {
		t.Fatal(err)
	}
	seal, err := sign.NewDev(reg.Registrar.Name, reg.Registrar.Identifier)
	if err != nil {
		t.Fatal(err)
	}
	provider, err := sign.NewDev(reg.CertificateProvider.Name, reg.CertificateProvider.Identifier)
	if err != nil {
		t.Fatal(err)
	}
	clock := func() time.Time { return now }
	live := register.NewLive(reg)
	desk, err := changes.Open(context.Background(), store, live, clock)
	if err != nil {
		t.Fatal(err)
	}
	guard := func(next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer op" {
				operatorauth.Refuse(w, operatorauth.ErrNoCredentials)
				return
			}
			next(w, r.WithContext(operatorauth.NewContext(r.Context(), operatorauth.Operator{Subject: "operator-1"})))
		}
	}
	mux := http.NewServeMux()
	httpapi.New(live, seal, nil, base, "https://explorer.example/", clock).WithCertificates(provider).Routes(mux, health.Handler("", nil))
	httpapi.NewDesk(desk, clock).Routes(mux, guard)
	srv := httptest.NewServer(httpapi.WithCORS(mux))
	t.Cleanup(srv.Close)
	return registrar{srv, provider, store}
}

func (s registrar) post(t *testing.T, token, path, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodPost, s.URL+path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

const certificatePath = "/wrp/NTRES-SANDBOXRP/services/demo-portal/registration-certificate?intendedUseIdentifier=demo-portal-pid-sign-in"

type certificate struct {
	Status struct {
		List struct {
			Idx int    `json:"idx"`
			URI string `json:"uri"`
		} `json:"status_list"`
	} `json:"status"`
}

// certificate gets a certificate and checks its signature: of its provider, not
// of the registrar.
func (s registrar) certificate(t *testing.T) certificate {
	t.Helper()
	resp, body := get(t, s.URL+certificatePath)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	payload, err := jws.Verify(body, jws.WithKey(jwa.ES256(), s.provider.Certificate().PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	header, _, _ := strings.Cut(string(body), ".")
	raw, _ := base64.RawURLEncoding.DecodeString(header)
	var h map[string]any
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	if h["typ"] != "rc-wrp+jwt" || h["x5c"] == nil || h["iat"] == nil || h["x5t#S256"] == nil {
		t.Errorf("header %v", h)
	}
	var c certificate
	if err := json.Unmarshal(payload, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

// status reads the status list, as a wallet does.
func (s registrar) status(t *testing.T, c certificate) byte {
	t.Helper()
	if c.Status.List.URI != base+"/status-lists/1" {
		t.Fatalf("list %q", c.Status.List.URI)
	}
	_, body := get(t, s.URL+"/status-lists/1")
	payload, err := jws.Verify(body, jws.WithKey(jwa.ES256(), s.provider.Certificate().PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Sub  string `json:"sub"`
		List struct {
			Lst string `json:"lst"`
		} `json:"status_list"`
	}
	if err := json.Unmarshal(payload, &p); err != nil || p.Sub != c.Status.List.URI {
		t.Fatalf("sub %q, %v", p.Sub, err)
	}
	packed, _ := base64.RawURLEncoding.DecodeString(p.List.Lst)
	z, err := zlib.NewReader(bytes.NewReader(packed))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(z)
	if err != nil {
		t.Fatal(err)
	}
	return raw[c.Status.List.Idx/4] >> (c.Status.List.Idx % 4 * 2) & 3
}

func TestAnOperatorSuspendsAService(t *testing.T) {
	s := newRegistrar(t, &changes.Memory{})
	c := s.certificate(t)
	if s.status(t, c) != 0 {
		t.Fatal("the certificate is not valid")
	}

	const path = "/operator/wrp/NTRES-SANDBOXRP/services/demo-portal/status"
	const body = `{"status":"suspended","reason":"asks for too much"}`
	if code, _ := s.post(t, "", path, body); code != http.StatusUnauthorized {
		t.Errorf("without a token: %d", code)
	}
	if code, _ := s.post(t, "op", path, `{"status":"suspended"}`); code != http.StatusBadRequest {
		t.Errorf("without a reason: %d", code)
	}
	if s.status(t, c) != 0 {
		t.Fatal("a refused request changed the register")
	}
	if code, out := s.post(t, "op", path, body); code != http.StatusNoContent {
		t.Fatalf("%d %s", code, out)
	}
	if s.status(t, c) != 1 {
		t.Error("the certificate of a suspended service is still valid")
	}
	if resp, _ := get(t, s.URL+certificatePath); resp.StatusCode != http.StatusNotFound {
		t.Errorf("a suspended service gets a certificate: %d", resp.StatusCode)
	}

	// The change is still there after a restart.
	again := newRegistrar(t, s.store)
	if resp, _ := get(t, again.URL+certificatePath); resp.StatusCode != http.StatusNotFound {
		t.Error("the restart lost the suspension")
	}
	if code, out := again.post(t, "op", path, `{"status":"revoked","reason":"confirmed"}`); code != http.StatusNoContent {
		t.Fatalf("%d %s", code, out)
	}
	if code, _ := again.post(t, "op", path, `{"status":"active","reason":"sorry"}`); code == http.StatusNoContent {
		t.Error("a revoked service came back")
	}
}

const newcomer = `{"legalPerson":{"legalName":["Sandbox Library (TEST)"]},"identifier":[{"identifier":"NTRES-SANDBOXLIB","type":"https://registrar.example/identifier-type/organization-identifier"}],
"country":"ES","postalAddress":["secret street"],"email":["a@example.com"],"policy":[{"type":"http://data.europa.eu/eudi/policy/privacy-statement","policyURI":"https://lib.example/privacy"}],"isPSB":true,
"supervisoryAuthority":{"name":"DPA","country":"ES","email":["dpa@example.com"]},"createdAt":"2027-01-01T00:00:00Z",
"services":[{"serviceTradeName":"Library card","serviceIdentifier":"library","supportURI":"https://lib.example/","srvDescription":[{"lang":"en","content":"Lends books."}],
"entitlements":["https://uri.etsi.org/19475/Entitlement/Service_Provider"],"isIntermediary":false,"status":"active","createdAt":"2027-01-01T00:00:00Z",
"intendedUses":[{"intendedUseIdentifier":"library-card","purpose":[{"lang":"en","content":"Get a card."}],"privacyPolicy":[{"type":"http://data.europa.eu/eudi/policy/privacy-statement","policyURI":"https://lib.example/privacy"}],"createdAt":"2027-01-01T00:00:00Z",
"credentials":[{"format":"dc+sd-jwt","meta":{"vct_values":["urn:eudi:pid:1"]},"claims":[{"path":["family_name"]}]}]}]}]}`

func apply(t *testing.T, s registrar, body string) string {
	t.Helper()
	code, out := s.post(t, "", "/applications", body)
	if code != http.StatusAccepted {
		t.Fatalf("%d %s", code, out)
	}
	var a struct{ Application string }
	if err := json.Unmarshal([]byte(out), &a); err != nil || a.Application == "" {
		t.Fatal(out, err)
	}
	return a.Application
}

func TestTheOnlineRegistration(t *testing.T) {
	stores := map[string]changes.Store{"memory": &changes.Memory{}}
	if url := os.Getenv("TEST_DATABASE_URL"); url != "" {
		pg, err := changes.OpenPostgres(context.Background(), schemaOf(t, url))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pg.Close)
		stores["postgres"] = pg
	}
	for name, store := range stores {
		t.Run(name, func(t *testing.T) {
			s := newRegistrar(t, store)
			id := apply(t, s, newcomer)
			if resp, _ := get(t, s.URL+"/wrp/NTRES-SANDBOXLIB"); resp.StatusCode != http.StatusNotFound {
				t.Fatal("registered without a decision")
			}
			decide := "/operator/applications/" + id
			if code, _ := s.post(t, "", decide, `{"approve":true,"reason":"ok"}`); code != http.StatusUnauthorized {
				t.Fatalf("anybody approves: %d", code)
			}
			if code, out := s.post(t, "op", decide, `{"approve":true,"reason":"takes part in the tests"}`); code != http.StatusNoContent {
				t.Fatalf("%d %s", code, out)
			}
			if code, _ := s.post(t, "op", decide, `{"approve":false,"reason":"changed my mind"}`); code != http.StatusConflict {
				t.Errorf("two decisions: %d", code)
			}
			if p := signed(t, s.Server, "/wrp/NTRES-SANDBOXLIB"); strings.Contains(string(p.Data), "secret street") {
				t.Error("the postal address is published")
			}
			if _, body := get(t, s.URL+"/applications/"+id); !strings.Contains(string(body), "approved") {
				t.Errorf("state %s", body)
			}

			refused := apply(t, s, strings.Replace(newcomer, "Lends books.", "Sells books.", 1))
			if code, _ := s.post(t, "op", "/operator/applications/"+refused, `{"approve":false,"reason":"no"}`); code != http.StatusNoContent {
				t.Fatal("not rejected")
			}
			if p := signed(t, s.Server, "/wrp/NTRES-SANDBOXLIB"); strings.Contains(string(p.Data), "Sells") {
				t.Error("a rejected change is published")
			}
			// Every step is in the log, with who and why.
			entries, err := store.All(context.Background())
			if err != nil || len(entries) != 4 || entries[1].Actor != "operator-1" || entries[1].Reason == "" {
				t.Errorf("log %+v, %v", entries, err)
			}
		})
	}
}

func TestAnApplicationIsRefused(t *testing.T) {
	s := newRegistrar(t, &changes.Memory{})
	for name, body := range map[string]string{
		"not JSON":          `hello`,
		"unknown member":    strings.Replace(newcomer, `"country"`, `"x":1,"country"`, 1),
		"no privacy":        strings.Replace(newcomer, `"intendedUseIdentifier":"library-card"`, `"intendedUseIdentifier":""`, 1),
		"deletes a service": strings.Replace(strings.Replace(newcomer, "NTRES-SANDBOXLIB", "NTRES-SANDBOXRP", 1), `"library"`, `"other"`, 1),
		"too large":         strings.Replace(newcomer, "Lends books.", strings.Repeat("a", 70<<10), 1),
	} {
		if code, _ := s.post(t, "", "/applications", body); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	for range 20 {
		_, _ = s.post(t, "", "/applications", `x`)
	}
	if code, _ := s.post(t, "", "/applications", newcomer); code != http.StatusTooManyRequests {
		t.Errorf("no limit: %d", code)
	}
}

func TestThePolicyIsPublic(t *testing.T) {
	s := newRegistrar(t, &changes.Memory{})
	resp, body := get(t, s.URL+"/policy")
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "0.4.0.19475.3.1") {
		t.Errorf("%d", resp.StatusCode)
	}
}
