package sign_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/pkg/cscclient"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/sign"
)

func newDev(t *testing.T) *sign.Dev {
	t.Helper()
	d, err := sign.NewDev("EU", "Sandbox EU Scheme Operator (TEST)")
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestDevSignatureVerifiesWithTheCertificateInX5C(t *testing.T) {
	d := newDev(t)
	d.Now = func() time.Time { return time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC) }
	payload := []byte(`{"LoTE":{}}`)
	jws, err := d.SignJAdES(context.Background(), payload)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(string(jws), ".")
	if len(parts) != 3 {
		t.Fatalf("not a compact JWS: %s", jws)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[0])
	var h struct {
		Alg  string   `json:"alg"`
		X5C  []string `json:"x5c"`
		SigT string   `json:"sigT"`
		Crit []string `json:"crit"`
	}
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	if h.Alg != "ES256" || h.SigT != "2026-12-11T10:00:00Z" || len(h.X5C) != 1 || len(h.Crit) != 1 || h.Crit[0] != "sigT" {
		t.Errorf("header = %s", raw)
	}
	cert := d.Certificate
	if cert.Subject.Country[0] != "EU" || cert.Subject.Organization[0] != "Sandbox EU Scheme Operator (TEST)" {
		t.Errorf("subject = %v", cert.Subject)
	}
	v, err := sign.Verify(jws, cert)
	if err != nil {
		t.Fatal(err)
	}
	if string(v.Payload) != string(payload) || v.Certificate == nil || !v.Certificate.Equal(cert) {
		t.Errorf("verified = %+v", v)
	}
}

func TestVerifyRejects(t *testing.T) {
	d, other := newDev(t), newDev(t)
	jws, _ := d.SignJAdES(context.Background(), []byte(`{"a":1}`))
	parts := strings.Split(string(jws), ".")
	tampered := parts[0] + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"a":2}`)) + "." + parts[2]
	hdr := func(h string) string {
		return base64.RawURLEncoding.EncodeToString([]byte(h)) + "." + parts[1] + "." + parts[2]
	}
	tests := map[string]struct {
		jws  string
		cert *sign.Dev
	}{
		"not compact":       {"a.b", d},
		"tampered payload":  {tampered, d},
		"other key":         {string(jws), other},
		"bad header base64": {"!!." + parts[1] + "." + parts[2], d},
		"bad header json":   {hdr("{"), d},
		"wrong algorithm":   {hdr(`{"alg":"RS256"}`), d},
		"bad signature":     {parts[0] + "." + parts[1] + ".AAAA", d},
		"bad x5c":           {hdr(`{"alg":"ES256","x5c":["!!"]}`), d},
		"x5c not a cert":    {hdr(`{"alg":"ES256","x5c":["AAAA"]}`), d},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := sign.Verify([]byte(tc.jws), tc.cert.Certificate); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func TestCSCSignsDocAsJAdES(t *testing.T) {
	var format string
	mux := http.NewServeMux()
	mux.HandleFunc("POST /oauth2/token", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "t", "expires_in": 300})
	})
	mux.HandleFunc("POST /csc/v2/credentials/authorize", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"SAD": "sad"})
	})
	mux.HandleFunc("POST /csc/v2/signatures/signDoc", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Documents []struct {
				Format string `json:"signature_format"`
			} `json:"documents"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		format = body.Documents[0].Format
		_ = json.NewEncoder(w).Encode(map[string]any{"DocumentWithSignature": []string{base64.StdEncoding.EncodeToString([]byte("a.b.c"))}})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	var s sign.Signer = sign.CSC{Client: cscclient.New(cscclient.Config{BaseURL: srv.URL, ClientID: "c", ClientSecret: "s", CredentialID: "x", CredentialPassword: "p"})}
	got, err := s.SignJAdES(context.Background(), []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "a.b.c" || format != cscclient.FormatJAdES {
		t.Errorf("got %q with format %q", got, format)
	}
}
