package cscclient_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	cscclient "github.com/fikua/fikua-ohvea/pkg/cscclient"
)

// fakeDSS answers the three CSC calls of SignDoc and records the signDoc body.
func fakeDSS(t *testing.T, signDocBody *map[string]any, response map[string]any) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, r *http.Request) {
		if id, secret, ok := r.BasicAuth(); !ok || id != "client" || secret != "secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "token", "expires_in": 300})
	})
	mux.HandleFunc("POST /csc/v2/credentials/authorize", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"SAD": "sad"})
	})
	mux.HandleFunc("POST /csc/v2/signatures/signDoc", func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(signDocBody); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(response)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func newClient(baseURL string) *cscclient.Client {
	return cscclient.New(cscclient.Config{
		BaseURL: baseURL, ClientID: "client", ClientSecret: "secret",
		CredentialID: "cred-001", CredentialPassword: "pin",
	})
}

func TestSignDocJAdESReturnsTheDocumentWithSignature(t *testing.T) {
	var body map[string]any
	jws := "eyJhbGciOiJFUzI1NiJ9.e30.c2ln"
	srv := fakeDSS(t, &body, map[string]any{
		"DocumentWithSignature": []string{base64.StdEncoding.EncodeToString([]byte(jws))},
	})

	got, err := newClient(srv.URL).SignDoc(context.Background(), []byte(`{"LoTE":{}}`), cscclient.FormatJAdES)
	if err != nil {
		t.Fatalf("SignDoc: %v", err)
	}
	if string(got) != jws {
		t.Fatalf("got %q, want %q", got, jws)
	}
	if body["credentialID"] != "cred-001" || body["SAD"] != "sad" {
		t.Fatalf("credentialID/SAD not sent: %v", body)
	}
	doc := body["documents"].([]any)[0].(map[string]any)
	if doc["signature_format"] != "J" || doc["conformance_level"] != "AdES-B-B" || doc["signAlgo"] != "1.2.840.10045.4.3.2" {
		t.Fatalf("unexpected document parameters: %v", doc)
	}
	if raw, _ := base64.StdEncoding.DecodeString(doc["document"].(string)); string(raw) != `{"LoTE":{}}` {
		t.Fatalf("document not sent in standard Base64: %v", doc["document"])
	}
}

func TestSignDocCAdESReturnsTheSignatureObject(t *testing.T) {
	var body map[string]any
	srv := fakeDSS(t, &body, map[string]any{
		"SignatureObject": []string{base64.StdEncoding.EncodeToString([]byte("cms"))},
	})

	got, err := newClient(srv.URL).SignDoc(context.Background(), []byte("data"), cscclient.FormatCAdES)
	if err != nil {
		t.Fatalf("SignDoc: %v", err)
	}
	if string(got) != "cms" {
		t.Fatalf("got %q, want cms", got)
	}
}

func TestSignDocRefusesAnUnknownFormat(t *testing.T) {
	_, err := newClient("http://unused.invalid").SignDoc(context.Background(), []byte("x"), "P")
	if err == nil || !strings.Contains(err.Error(), "unsupported signature format") {
		t.Fatalf("want unsupported format error, got %v", err)
	}
}

func TestSignDocFailsWithoutExactlyOneResult(t *testing.T) {
	var body map[string]any
	srv := fakeDSS(t, &body, map[string]any{"DocumentWithSignature": []string{}})

	if _, err := newClient(srv.URL).SignDoc(context.Background(), []byte("<a/>"), cscclient.FormatXAdES); err == nil {
		t.Fatal("want an error when the DSS returns no signed document")
	}
}
