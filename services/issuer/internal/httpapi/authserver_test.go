package httpapi

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/authserver"
	fikuacrypto "github.com/fikua/fikua-ohvea/services/issuer/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/issuance"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2/oauth2test"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/walletunit"
	"github.com/fikua/fikua-ohvea/services/issuer/web"
)

const testBaseURL = "https://issuer.test"

type emptyRegistry struct{}

func (emptyRegistry) ListSchemes(context.Context) ([]registryclient.Definition, error) {
	return nil, nil
}

type noRecords struct{}

func (noRecords) FindOffer(context.Context, string) (authserver.Offer, bool, error) {
	return authserver.Offer{}, false, nil
}
func (noRecords) CloseOffer(context.Context, string, bool) (bool, error) { return false, nil }
func (noRecords) CreateRecord(context.Context, string, map[string]any, string, string) (string, error) {
	return "rec", nil
}

func (noRecords) CheckActivation(_ context.Context, _, code string) (bool, int, error) {
	return code == "12345678", 4, nil
}
func (noRecords) KeepWallet(context.Context, string, walletunit.Status) error  { return nil }
func (noRecords) AllowReissue(context.Context, string, string) (string, error) { return "", nil }
func (noRecords) Reissue(context.Context, string, string) (string, bool, error) {
	return "", false, nil
}

func asKeyFromTempDir(t *testing.T) *fikuacrypto.SigningKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "as-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	key, err := fikuacrypto.LoadAuthServerKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// newServer mounts the real route table (API + identification UI) with an
// empty attestation catalogue.
func newServer(t *testing.T) (*httptest.Server, *fikuacrypto.SigningKey) {
	t.Helper()
	env := newEnv(t, emptyRegistry{}, noRecords{})
	return env.srv, env.asKey
}

// env is the real route table mounted over a full in-process authorization
// server (real minter and client-attestation validation).
type env struct {
	srv   *httptest.Server
	asKey *fikuacrypto.SigningKey
	as    *authserver.Service
	store *issuance.Store
	// issued is a record of store with a revocable credential.
	issued string
	h      *Handler
	// browser is the cookie of the browser that identifies.
	browser string
}

func newEnv(t *testing.T, registry registryclient.Lister, records authserver.IssuanceRecords) *env {
	t.Helper()
	cache := registryclient.NewCache(registry)
	if err := cache.Start(context.Background(), time.Hour); err != nil {
		t.Fatal(err)
	}
	asKey := asKeyFromTempDir(t)
	minter := oauth2.NewMinter(asKey, testBaseURL, testBaseURL)
	as := authserver.NewService(testBaseURL, authserver.NewStore(), records, minter, oauth2test.TrustAnyProvider)
	mux := http.NewServeMux()
	store := issuance.NewStore()
	issued := store.Create("urn:eudi:pid:1", "", "", "").ID
	store.UpdateStatus(issued, "credential_issued")
	if _, err := store.AllocateIdx(issued, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	svc := issuance.NewService(testBaseURL, asKey, session.NewStore(), store, store, nil, issuance.Credentials{})
	h := NewHandler(testBaseURL, cache, []string{"urn:eudi:pid:1"}, nil, svc, as, asKey, web.OpenAPISpec)
	h.AllowOwnRevocation(oneGrant{issued})
	h.Identification(nil, true)
	h.Routes(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return &env{srv: srv, asKey: asKey, as: as, store: store, issued: issued, h: h}
}

func getJSON(t *testing.T, url string) map[string]any {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s: %d", url, resp.StatusCode)
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestIssuerIsItsOwnAuthorizationServer(t *testing.T) {
	srv, _ := newServer(t)

	issuerMeta := getJSON(t, srv.URL+"/.well-known/openid-credential-issuer")
	if _, present := issuerMeta["authorization_servers"]; present {
		t.Error("authorization_servers must be omitted: the issuer is its own AS (OID4VCI 1.0 §12.2.4)")
	}

	asMeta := getJSON(t, srv.URL+"/.well-known/oauth-authorization-server")
	if asMeta["issuer"] != testBaseURL || issuerMeta["credential_issuer"] != asMeta["issuer"] {
		t.Errorf("AS issuer %v must equal credential_issuer %v", asMeta["issuer"], issuerMeta["credential_issuer"])
	}
	for field, path := range map[string]string{
		"token_endpoint":                        "/oid4vci/v1/token",
		"authorization_endpoint":                "/oid4vci/v1/authorize",
		"pushed_authorization_request_endpoint": "/oid4vci/v1/par",
		"jwks_uri":                              "/oid4vci/v1/as/jwks",
	} {
		if asMeta[field] != testBaseURL+path {
			t.Errorf("%s = %v, want %s", field, asMeta[field], testBaseURL+path)
		}
	}
}

func TestAuthServerJWKSIsServedSeparatelyFromTheCredentialKey(t *testing.T) {
	srv, asKey := newServer(t)
	jwks := getJSON(t, srv.URL+"/oid4vci/v1/as/jwks")
	keys, _ := jwks["keys"].([]any)
	if len(keys) != 1 || keys[0].(map[string]any)["kid"] != asKey.KID() {
		t.Fatalf("unexpected AS JWK Set %v", jwks)
	}
}

func TestIdentificationPageAndAssets(t *testing.T) {
	srv, _ := newServer(t)

	get := func(path string) (int, string) {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	// An unknown session renders the HTML error page, not a form.
	if code, body := get("/identify/?session=nope"); code != 400 || !strings.Contains(body, "invalid_request") {
		t.Errorf("/identify/ = %d %s", code, body)
	}
	if code, body := get("/static/identify.css"); code != 200 || !strings.Contains(body, ".form-input") {
		t.Errorf("/static/identify.css = %d", code)
	}
	// A page names its styles by version: a release never meets old ones.
	if _, body := get("/identify/?session=nope"); !strings.Contains(body, `/static/brand/brand.css?v=`) {
		t.Error("the error page names its styles without a version")
	}
	// The issuer serves no portal and no API docs page: they are frontends.
	for _, p := range []string{"/", "/swagger"} {
		if code, _ := get(p); code != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", p, code)
		}
	}
	if code, body := get("/openapi.yaml"); code != 200 || !strings.Contains(body, "openapi:") {
		t.Errorf("/openapi.yaml = %d", code)
	}
	// The AS endpoints are POST/GET-only as registered.
	resp, err := http.Get(srv.URL + "/oid4vci/v1/token")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed && resp.StatusCode != http.StatusNotFound {
		t.Errorf("GET /oid4vci/v1/token = %d", resp.StatusCode)
	}
	// authorize with an unknown request_uri renders the HTML error page.
	resp, err = http.Get(srv.URL + "/oid4vci/v1/authorize?" + url.Values{"request_uri": {"urn:x"}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 400 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		t.Errorf("authorize error = %d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
}
