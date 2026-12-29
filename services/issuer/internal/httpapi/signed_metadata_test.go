package httpapi

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"

	"github.com/fikua/fikua-ohvea/internal/accesscert"
	"github.com/fikua/fikua-ohvea/internal/registration"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/issuance"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
)

// metadataServer is an issuer registered as NTRES-PID/pid-issuer.
func metadataServer(t *testing.T, access *accesscert.Key) http.Handler {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"sub": "NTRES-PID", "registry_uri": "https://registrar.example", "exp": time.Now().Add(time.Hour).Unix(),
		"srv_description":       []any{[]any{map[string]any{"lang": "en", "value": "Issues"}}},
		"provides_attestations": []any{map[string]any{"format": "dc+sd-jwt", "meta": map[string]any{"vct_values": []string{"urn:eudi:pid:1"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	registrar := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/wrp/NTRES-PID/services/pid-issuer/registration-certificate" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("e30." + base64.RawURLEncoding.EncodeToString(payload) + ".c2ln"))
	}))
	t.Cleanup(registrar.Close)

	svc := issuance.NewService(testBaseURL, signingKey(t), session.NewStore(), issuance.NewStore(), issuance.NewStore(), nil, issuance.Credentials{})
	h := NewHandler(testBaseURL, registryclient.NewCache(registryclient.New("https://registry.example")), nil, signingKey(t), svc, nil, nil, nil)
	h.Identify(access,
		registration.NewSource(registrar.Client(), registrar.URL, "NTRES-PID", "pid-issuer", ""),
		registration.NewSource(registrar.Client(), registrar.URL, "NTRES-PID", "not-registered", ""))
	mux := http.NewServeMux()
	h.Routes(mux)
	return mux
}

func getMetadata(h http.Handler, accept string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/.well-known/openid-credential-issuer", nil)
	if accept != "" {
		r.Header.Set("Accept", accept)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestSignedMetadata(t *testing.T) {
	access := accesscert.NewTestKey(t)
	h := metadataServer(t, access)

	w := getMetadata(h, "application/jwt")
	if got := w.Header().Get("Content-Type"); w.Code != http.StatusOK || got != "application/jwt" {
		t.Fatalf("%d %s", w.Code, got)
	}
	leaf, err := x509.ParseCertificate(access.LeafDER())
	if err != nil {
		t.Fatal(err)
	}
	payload, err := jws.Verify(w.Body.Bytes(), jws.WithKey(jwa.ES256(), leaf.PublicKey))
	if err != nil {
		t.Fatalf("not signed with the access certificate: %v", err)
	}
	msg, err := jws.Parse(w.Body.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	headers := msg.Signatures()[0].ProtectedHeaders()
	if typ, _ := headers.Type(); typ != "openidvci-issuer-metadata+jwt" {
		t.Errorf("typ = %q", typ)
	}
	if chain, ok := headers.X509CertChain(); !ok || chain.Len() != 1 {
		t.Error("no x5c")
	}

	var got struct {
		Sub        string `json:"sub"`
		Issuer     string `json:"credential_issuer"`
		IAT        int64  `json:"iat"`
		IssuerInfo []struct {
			Format string          `json:"format"`
			Data   json.RawMessage `json:"data"`
		} `json:"issuer_info"`
	}
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	if got.Sub != testBaseURL || got.Issuer != testBaseURL || got.IAT == 0 {
		t.Errorf("payload = %s", payload)
	}
	// The service that is not registered adds nothing, and stops nothing.
	if len(got.IssuerInfo) != 2 || got.IssuerInfo[0].Format != "registration_cert" || got.IssuerInfo[1].Format != "registrar_dataset" {
		t.Fatalf("issuer_info = %+v", got.IssuerInfo)
	}
	var data struct {
		Identifier string                           `json:"identifier"`
		Registry   string                           `json:"registryURI"`
		Provides   []any                            `json:"providesAttestations"`
		Service    []struct{ Lang, Content string } `json:"srvDescription"`
	}
	if err := json.Unmarshal(got.IssuerInfo[1].Data, &data); err != nil || data.Identifier != "NTRES-PID" || data.Registry == "" || len(data.Provides) != 1 ||
		len(data.Service) != 1 || data.Service[0].Lang == "" || data.Service[0].Content == "" {
		t.Errorf("dataset = %+v, %v", data, err)
	}
}

func TestMetadataIsJSONUnlessAsked(t *testing.T) {
	signed := metadataServer(t, accesscert.NewTestKey(t))
	for _, accept := range []string{"", "*/*", "application/json", "application/json, application/jwt", "application/jwt;q=0"} {
		if got := getMetadata(signed, accept).Header().Get("Content-Type"); got != "application/json" {
			t.Errorf("Accept %q: %s", accept, got)
		}
	}
	if got := getMetadata(metadataServer(t, nil), "application/jwt").Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("without an access certificate: %s", got)
	}
}
