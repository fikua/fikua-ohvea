package statuslistcheck

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
)

// statusListToken signs a Status List Token over the given bitstring.
func statusListToken(t *testing.T, bitstring []byte) []byte {
	t.Helper()
	var lst bytes.Buffer
	w := zlib.NewWriter(&lst)
	if _, err := w.Write(bitstring); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"status_list": map[string]any{"bits": 2, "lst": base64.RawURLEncoding.EncodeToString(lst.Bytes())},
	})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed, err := jws.Sign(payload, jws.WithKey(jwa.ES256(), key))
	if err != nil {
		t.Fatal(err)
	}
	return signed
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
	uri, client := serve(t, respond(statusListToken(t, []byte{0b00_10_01_00})))

	for idx, want := range []uint8{StatusValid, StatusInvalid, StatusSuspended, StatusValid} {
		got, err := fetch(context.Background(), client, uri, int64(idx))
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("entry %d: got status %d, want %d", idx, got, want)
		}
	}
	if _, err := fetch(context.Background(), client, uri, 4); err == nil {
		t.Error("an entry outside the list was read")
	}
}

func TestFetchAcceptsOnlyHTTPS(t *testing.T) {
	called := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { called = true }))
	defer srv.Close()

	for _, uri := range []string{srv.URL, "ftp://issuer.example/list", "file:///etc/hosts", "//issuer.example/list", "https:///list"} {
		if _, err := Fetch(context.Background(), uri, 0); !errors.Is(err, errURINotAllowed) {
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
		_, err := Fetch(context.Background(), uri, 0)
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
	list := respond(statusListToken(t, []byte{0}))
	plain := httptest.NewServer(list)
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
			mux.Handle("/list", list)
			mux.Handle("/", http.RedirectHandler(tt.target, http.StatusFound))
			uri, client := serve(t, mux)

			if _, err := fetch(context.Background(), client, uri, 0); !errors.Is(err, tt.want) {
				t.Errorf("want %v, got %v", tt.want, err)
			}
		})
	}
}

func TestFetchLimitsTheSize(t *testing.T) {
	t.Run("response", func(t *testing.T) {
		uri, client := serve(t, respond(make([]byte, maxResponseBytes+1)))
		if _, err := fetch(context.Background(), client, uri, 0); !errors.Is(err, errTooLarge) {
			t.Errorf("want errTooLarge, got %v", err)
		}
	})
	t.Run("decompressed list", func(t *testing.T) {
		uri, client := serve(t, respond(statusListToken(t, make([]byte, maxListBytes+1))))
		if _, err := fetch(context.Background(), client, uri, 0); !errors.Is(err, errTooLarge) {
			t.Errorf("want errTooLarge, got %v", err)
		}
	})
	t.Run("largest list accepted", func(t *testing.T) {
		uri, client := serve(t, respond(statusListToken(t, make([]byte, maxListBytes))))
		if _, err := fetch(context.Background(), client, uri, 0); err != nil {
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
