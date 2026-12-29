package httpapi_test

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/fikua/fikua-ohvea/internal/sign"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/data/attestations"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/catalogue"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/sdjwtvc"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/web"
)

const pidUUID = "6c67113c-6536-4a85-b0b9-58d8793ddd5c"

func signedServer(t *testing.T) (*httptest.Server, *sign.Seal) {
	t.Helper()
	cat, err := catalogue.LoadFS(attestations.FS, ".")
	if err != nil {
		t.Fatal(err)
	}
	seal, err := sign.NewDev("Test catalogue", "VATES-00000000T")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	httpapi.NewHandler(cat, testBaseURL, web.OpenAPISpec).WithSeal(seal, time.Now).Routes(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, seal
}

func get(t *testing.T, address string) (int, []byte) {
	t.Helper()
	resp, err := http.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body
}

type page struct {
	Data struct {
		Total, Limit, Offset int
		Data                 []map[string]any
	}
}

func list(t *testing.T, srv *httptest.Server, seal *sign.Seal, query string) page {
	t.Helper()
	status, body := get(t, srv.URL+"/api/v1/schemas"+query)
	if status != http.StatusOK {
		t.Fatalf("%s: %d %s", query, status, body)
	}
	payload, err := jws.Verify(body, jws.WithKey(jwa.ES256(), seal.Certificate().PublicKey))
	if err != nil {
		t.Fatalf("the answer is not signed by the seal: %v", err)
	}
	var p page
	if err := json.Unmarshal(payload, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSchemasAreFilteredAndSigned(t *testing.T) {
	srv, seal := signedServer(t)
	for query, want := range map[string]int{
		"":                                         2,
		"?id=" + pidUUID:                           1,
		"?supportedFormats=mso_mdoc,jwt_vc_json":   1,
		"?supportedformat=dc%2Bsd-jwt":             2,
		"?attestationLoS=iso_18045_moderate":       1,
		"?bindingType=claim":                       0,
		"?trustedAuthoritiesFrameworkType=etsi_tl": 2,
		"?trustedAuthoritiesValue=https://ohvea-trust.fikua.com/lote/pid-providers":                             1,
		"?schemaUri=" + url.QueryEscape("https://registry.example/api/v1/schemes/urn:eudi:pid:1/1.7.1/doctype"): 1,
	} {
		if p := list(t, srv, seal, query); p.Data.Total != want || len(p.Data.Data) != want {
			t.Errorf("%s: %d found, want %d", query, p.Data.Total, want)
		}
	}
	p := list(t, srv, seal, "?limit=1&offset=1")
	if p.Data.Total != 2 || len(p.Data.Data) != 1 || p.Data.Offset != 1 {
		t.Errorf("second page: %+v", p.Data)
	}
	if p := list(t, srv, seal, "?offset=50"); p.Data.Total != 2 || p.Data.Data == nil || len(p.Data.Data) != 0 {
		t.Errorf("a page after the end: %+v", p.Data)
	}
}

func TestSchemasRefuseBadQueries(t *testing.T) {
	srv, _ := signedServer(t)
	for _, query := range []string{"?limit=0", "?limit=101", "?offset=-1", "?color=red", "?id=a&id=b"} {
		if status, _ := get(t, srv.URL+"/api/v1/schemas"+query); status != http.StatusBadRequest {
			t.Errorf("%s: %d", query, status)
		}
	}
	if status, _ := get(t, srv.URL+"/api/v1/schemas/"+pidUUID); status != http.StatusOK {
		t.Errorf("one schema: %d", status)
	}
	if status, _ := get(t, srv.URL+"/api/v1/schemas/none"); status != http.StatusNotFound {
		t.Errorf("unknown schema: %d", status)
	}
}

func TestOlderVersionsKeepTheirAddress(t *testing.T) {
	srv, _ := signedServer(t)
	_, old := get(t, srv.URL+"/api/v1/schemes/urn:fikua:padro:barcelona:1/0.1/type-metadata")
	status, current := get(t, srv.URL+"/api/v1/schemes/urn:fikua:padro:barcelona:1/0.2.0/type-metadata")
	if status != http.StatusOK || strings.Contains(string(old), "iss_reg_id") || !strings.Contains(string(current), "iss_reg_id") {
		t.Errorf("old %s\ncurrent %s", old, current)
	}
}

func TestDocTypeDocument(t *testing.T) {
	srv, _ := signedServer(t)
	status, body := get(t, srv.URL+"/api/v1/schemes/urn:eudi:pid:1/1.7.1/doctype")
	if status != http.StatusOK {
		t.Fatal(status)
	}
	var doc struct {
		DocType    string
		Namespaces map[string][]struct {
			Identifier string
			Encoding   string
			MaxLength  int
		}
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if e := doc.Namespaces["eu.europa.ec.eudi.pid.1"]; doc.DocType != "eu.europa.ec.eudi.pid.1" || len(e) != 26 || e[0].Encoding != "tstr" || e[0].MaxLength != 150 {
		t.Errorf("%s", body)
	}
	if status, _ := get(t, srv.URL+"/api/v1/schemes/urn:fikua:padro:barcelona:1/0.2.0/doctype"); status != http.StatusNotFound {
		t.Errorf("the padró has no mdoc: %d", status)
	}
}

func TestNestedDisclosureIsDeclared(t *testing.T) {
	srv, _ := signedServer(t)
	_, body := get(t, srv.URL+"/api/v1/schemes/urn:fikua:padro:barcelona:1/0.2.0/type-metadata")
	for _, want := range []string{`{"path":["nationalities",null],"sd":"always"}`, `{"path":["address"],"mandatory":true,"sd":"never"}`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("%s is not in %s", want, body)
		}
	}
}

// The hash in the catalogue is that of the bytes that are served.
func TestTheServedDocumentsHaveTheirHash(t *testing.T) {
	srv, _ := signedServer(t)
	_, body := get(t, srv.URL+"/api/v1/schemes")
	var schemes []struct {
		Scheme struct {
			SchemaURIs []struct{ URI string }
		}
	}
	if err := json.Unmarshal(body, &schemes); err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range schemes {
		for _, document := range s.Scheme.SchemaURIs {
			address, hash, _ := strings.Cut(document.URI, "#integrity=")
			status, served := get(t, strings.Replace(address, strings.TrimRight(testBaseURL, "/"), srv.URL, 1))
			if got := sdjwtvc.Integrity(served); status != http.StatusOK || got != hash {
				t.Errorf("%s: %d, %s", document.URI, status, got)
			}
			n++
		}
	}
	if n != 3 {
		t.Errorf("%d documents", n)
	}
}
