package statuslistcheck

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/cert"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
)

// tokenOpts changes one thing of a valid Status List Token.
type tokenOpts struct {
	typ     string
	claims  map[string]any // replaces; a nil value removes
	noX5C   bool
	signKey *ecdsa.PrivateKey // not the key of the certificate
}

// statusListToken signs a Status List Token for uri over the given bitstring.
func statusListToken(t *testing.T, uri string, bitstring []byte, opts tokenOpts) []byte {
	t.Helper()
	var lst bytes.Buffer
	w := zlib.NewWriter(&lst)
	if _, err := w.Write(bitstring); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	claims := map[string]any{
		"sub":         uri,
		"iat":         time.Now().Unix(),
		"exp":         time.Now().Add(time.Hour).Unix(),
		"status_list": map[string]any{"bits": 2, "lst": base64.RawURLEncoding.EncodeToString(lst.Bytes())},
	}
	for name, value := range opts.claims {
		if value == nil {
			delete(claims, name)
			continue
		}
		claims[name] = value
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "status"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	headers := jws.NewHeaders()
	typ := tokenType
	if opts.typ != "" {
		typ = opts.typ
	}
	_ = headers.Set(jws.TypeKey, typ)
	if !opts.noX5C {
		var chain cert.Chain
		if err := chain.AddString(base64.StdEncoding.EncodeToString(der)); err != nil {
			t.Fatal(err)
		}
		_ = headers.Set(jws.X509CertChainKey, &chain)
	}
	if opts.signKey != nil {
		key = opts.signKey
	}
	signed, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), key, jws.WithProtectedHeaders(headers)))
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// fetch reads a list without the cache.
func fetch(ctx context.Context, client *http.Client, uri string, idx int64, trusted SignerCheck) (uint8, error) {
	return new(cache).status(ctx, client, uri, idx, trusted, time.Now())
}

func anySigner([]*x509.Certificate) error { return nil }

// list answers with a valid token for the URI it is asked at.
func list(t *testing.T, bitstring []byte, opts tokenOpts) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(statusListToken(t, "https://"+r.Host+r.URL.Path, bitstring, opts))
	}
}

func respond(body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(body) }
}

// serve starts a TLS server on 127.0.0.1 and returns its URL and a client
// that trusts it and treats 127.0.0.1, and no other address, as public.
func serve(t *testing.T, h http.Handler) (string, *http.Client) {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	client := newHTTPClient(func(a netip.Addr) bool { return a == netip.MustParseAddr("127.0.0.1") }, &tls.Config{RootCAs: roots})
	t.Cleanup(client.CloseIdleConnections)
	return srv.URL, client
}

func TestFetchReadsTheStatusOfAnEntry(t *testing.T) {
	// 2 bits per entry, least significant first: 0, 1, 2, 0.
	uri, client := serve(t, list(t, []byte{0b00_10_01_00}, tokenOpts{}))
	uri += "/"

	for idx, want := range []uint8{StatusValid, StatusInvalid, StatusSuspended, StatusValid} {
		got, err := fetch(context.Background(), client, uri, int64(idx), anySigner)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("entry %d: got status %d, want %d", idx, got, want)
		}
	}
	if _, err := fetch(context.Background(), client, uri, 4, anySigner); err == nil {
		t.Error("an entry outside the list was read")
	}
}

func TestFetchAcceptsOnlyHTTPS(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()

	for _, uri := range []string{srv.URL, "ftp://issuer.example/list", "file:///etc/hosts", "//issuer.example/list", "https:///list"} {
		if _, err := Fetch(context.Background(), uri, 0, anySigner); !errors.Is(err, errURINotAllowed) {
			t.Errorf("%s: want errURINotAllowed, got %v", uri, err)
		}
	}
	if called {
		t.Error("the http server got a request")
	}
}

// The default client must refuse a name that resolves to a loopback
// address, not only a literal one, before it opens the connection.
func TestFetchRefusesNonPublicAddresses(t *testing.T) {
	called := false
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}

	for _, uri := range []string{srv.URL, "https://localhost:" + u.Port()} {
		_, err := Fetch(context.Background(), uri, 0, anySigner)
		if !errors.Is(err, errAddressNotPublic) {
			t.Errorf("%s: want errAddressNotPublic, got %v", uri, err)
		}
		// The error goes back to the wallet: it must not say what the
		// name resolved to.
		if err != nil && uri != srv.URL && strings.Contains(err.Error(), "127.0.0.1") {
			t.Errorf("the error shows the resolved address: %v", err)
		}
	}
	if called {
		t.Error("the server got a request")
	}
}

func TestFetchChecksEachRedirect(t *testing.T) {
	plain := httptest.NewServer(respond(nil))
	defer plain.Close()

	tests := []struct {
		name   string
		target string
		want   error // nil: the redirect is followed
	}{
		{"to an allowed target", "/list", nil},
		{"to http", plain.URL, errURINotAllowed},
		{"to another address", "https://127.0.0.2/list", errAddressNotPublic},
		{"without end", "/", errTooManyRedirects},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mux := http.NewServeMux()
			mux.HandleFunc("/list", func(w http.ResponseWriter, r *http.Request) {
				_, _ = w.Write(statusListToken(t, "https://"+r.Host, []byte{0}, tokenOpts{}))
			})
			mux.Handle("/", http.RedirectHandler(tt.target, http.StatusFound))
			uri, client := serve(t, mux)

			if _, err := fetch(context.Background(), client, uri, 0, anySigner); !errors.Is(err, tt.want) {
				t.Errorf("want %v, got %v", tt.want, err)
			}
		})
	}
}

func TestFetchLimitsTheSize(t *testing.T) {
	t.Run("response", func(t *testing.T) {
		uri, client := serve(t, respond(make([]byte, maxResponseBytes+1)))
		if _, err := fetch(context.Background(), client, uri, 0, anySigner); !errors.Is(err, errTooLarge) {
			t.Errorf("want errTooLarge, got %v", err)
		}
	})
	t.Run("decompressed list", func(t *testing.T) {
		uri, client := serve(t, list(t, make([]byte, maxListBytes+1), tokenOpts{}))
		uri += "/"
		if _, err := fetch(context.Background(), client, uri, 0, anySigner); !errors.Is(err, errTooLarge) {
			t.Errorf("want errTooLarge, got %v", err)
		}
	})
	t.Run("largest list accepted", func(t *testing.T) {
		uri, client := serve(t, list(t, make([]byte, maxListBytes), tokenOpts{}))
		uri += "/"
		if _, err := fetch(context.Background(), client, uri, 0, anySigner); err != nil {
			t.Error(err)
		}
	})
}

func TestIsPublic(t *testing.T) {
	tests := map[string]bool{
		"104.21.77.162":        true,
		"172.67.209.242":       true,
		"2606:4700:3030::1":    true,
		"::ffff:104.21.77.162": true,
		"0.0.0.0":              false,
		"10.0.0.1":             false,
		"100.64.0.1":           false,
		"127.0.0.1":            false,
		"169.254.169.254":      false,
		"172.17.0.1":           false,
		"192.168.1.1":          false,
		"198.18.0.1":           false,
		"224.0.0.1":            false,
		"255.255.255.255":      false,
		"::":                   false,
		"::1":                  false,
		"::ffff:10.0.0.1":      false,
		"64:ff9b::a00:1":       false,
		"2002:a00:1::":         false,
		"2001:db8::1":          false,
		"fc00::1":              false,
		"fe80::1":              false,
		"ff02::1":              false,
	}
	for addr, want := range tests {
		if got := isPublic(netip.MustParseAddr(addr)); got != want {
			t.Errorf("isPublic(%s) = %v, want %v", addr, got, want)
		}
	}
	if isPublic(netip.Addr{}) {
		t.Error("the zero address is public")
	}
}

func TestFetchValidatesTheToken(t *testing.T) {
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Hour).Unix()
	for name, tc := range map[string]struct {
		opts tokenOpts
		want string
	}{
		"signed by another key": {tokenOpts{signKey: otherKey}, "signature"},
		"no certificate":        {tokenOpts{noX5C: true}, "x5c"},
		"another type":          {tokenOpts{typ: "JWT"}, "typ"},
		"another list":          {tokenOpts{claims: map[string]any{"sub": "https://issuer.example/other"}}, "sub"},
		"expired":               {tokenOpts{claims: map[string]any{"exp": past}}, "expired"},
		"no iat":                {tokenOpts{claims: map[string]any{"iat": nil}}, "iat"},
		"iat in the future":     {tokenOpts{claims: map[string]any{"iat": time.Now().Add(time.Hour).Unix()}}, "iat"},
		"no status_list":        {tokenOpts{claims: map[string]any{"status_list": nil}}, "status_list"},
		"bits that do not fit":  {tokenOpts{claims: map[string]any{"status_list": map[string]any{"bits": 3, "lst": "eA"}}}, "bits"},
	} {
		t.Run(name, func(t *testing.T) {
			uri, client := serve(t, list(t, []byte{0}, tc.opts))
			if _, err := fetch(context.Background(), client, uri+"/", 0, anySigner); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
		})
	}

	uri, client := serve(t, list(t, []byte{0}, tokenOpts{claims: map[string]any{"exp": nil}}))
	if _, err := fetch(context.Background(), client, uri+"/", 0, anySigner); err != nil {
		t.Errorf("exp is optional: %v", err)
	}
	refused := errors.New("not a revocation service")
	if _, err := fetch(context.Background(), client, uri+"/", 0, func([]*x509.Certificate) error { return refused }); !errors.Is(err, refused) {
		t.Errorf("signer not trusted: %v", err)
	}
	if _, err := fetch(context.Background(), client, uri+"/", -1, anySigner); err == nil {
		t.Error("a negative index was read")
	}
}
