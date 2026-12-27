package statuslistcheck

import (
	"bytes"
	"compress/zlib"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"

	"github.com/fikua/fikua-ohvea/internal/statuslist"
)

type listKey struct {
	key *ecdsa.PrivateKey
	der []byte
}

func (k listKey) KID() string           { return "k" }
func (k listKey) Signer() crypto.Signer { return k.key }
func (k listKey) X5CChain() [][]byte    { return [][]byte{k.der} }

func newListKey(t *testing.T) listKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "list"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return listKey{key: key, der: der}
}

// identifierList is a valid list of revoked identifiers, but for what change does.
func identifierList(t *testing.T, k listKey, uri string, change func(headers, claims map[int]any)) []byte {
	t.Helper()
	must := func(v any) []byte {
		b, err := cbor.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	headers := map[int]any{1: -7, 16: typeIdentifiersCWT, 33: k.der}
	claims := map[int]any{2: uri, 4: time.Now().Add(time.Hour).Unix(), 6: time.Now().Unix(),
		65530: map[string]any{"identifiers": map[cbor.ByteString]any{"revoked-1": map[string]any{}}}}
	if change != nil {
		change(headers, claims)
	}
	protected, payload := must(headers), must(claims)
	digest := sha256.Sum256(must([]any{"Signature1", protected, []byte{}, payload}))
	r, s, err := ecdsa.Sign(rand.Reader, k.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return must([]any{protected, map[int]any{}, payload, append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)})
}

func TestCheckMdoc(t *testing.T) {
	k := newListKey(t)
	var reads atomic.Int32
	uri, client := serve(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reads.Add(1)
		at := "https://" + r.Host + r.URL.Path
		switch r.Header.Get("Accept") {
		case typeStatusCWT:
			list, err := statuslist.BuildCWT(map[int64]uint8{3: 1, 9: 2}, 100, at, k)
			if err != nil {
				t.Error(err)
			}
			_, _ = w.Write(list)
		case typeIdentifiersCWT:
			_, _ = w.Write(identifierList(t, k, at, nil))
		default:
			w.WriteHeader(http.StatusNotAcceptable)
		}
	}))
	inList := func(idx uint64) map[string]any { return map[string]any{"idx": idx, "uri": uri + "/list"} }
	inIDs := func(id string) map[string]any { return map[string]any{"id": []byte(id), "uri": uri + "/list"} }
	copies := new(cache)
	for name, c := range map[string]struct {
		status map[string]any
		want   string
	}{
		"valid in the status list":       {map[string]any{"status_list": inList(0)}, ""},
		"revoked in the status list":     {map[string]any{"status_list": inList(3)}, "INVALID"},
		"another status is not valid":    {map[string]any{"status_list": inList(9)}, "INVALID"},
		"out of the status list":         {map[string]any{"status_list": inList(5000)}, "out of the list"},
		"not in the identifier list":     {map[string]any{"identifier_list": inIDs("valid-1")}, ""},
		"in the identifier list":         {map[string]any{"identifier_list": inIDs("revoked-1")}, "INVALID"},
		"valid in one, revoked in other": {map[string]any{"status_list": inList(0), "identifier_list": inIDs("revoked-1")}, "INVALID"},
		"no identifier":                  {map[string]any{"identifier_list": map[string]any{"uri": uri}}, "no valid identifier_list"},
		"a status list without index":    {map[string]any{"status_list": map[string]any{"uri": uri}}, "no valid status_list"},
		"another mechanism":              {map[string]any{"other": 1}, "names no"},
	} {
		err := checkMdoc(t.Context(), copies, client, c.status, anySigner)
		if (c.want == "") != (err == nil) || err != nil && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// One read of each list, and one more for the index out of it.
	if n := reads.Load(); n != 3 {
		t.Errorf("%d reads", n)
	}
	if err := checkMdoc(t.Context(), new(cache), client, map[string]any{"status_list": inList(0)}, func([]*x509.Certificate) error { return errors.New("no") }); err == nil {
		t.Error("a signer that is not trusted")
	}
}

func TestIdentifierListIsVerified(t *testing.T) {
	k, other := newListKey(t), newListKey(t)
	const uri = "https://issuer.example/list"
	now := time.Now()
	for name, change := range map[string]func(h, c map[int]any){
		"another algorithm":  func(h, _ map[int]any) { h[1] = -35 },
		"another type":       func(h, _ map[int]any) { h[16] = typeStatusCWT },
		"no certificate":     func(h, _ map[int]any) { delete(h, 33) },
		"another key":        func(h, _ map[int]any) { h[33] = other.der },
		"another address":    func(_, c map[int]any) { c[2] = uri + "2" },
		"no exp":             func(_, c map[int]any) { delete(c, 4) },
		"expired":            func(_, c map[int]any) { c[4] = now.Add(-time.Hour).Unix() },
		"no iat":             func(_, c map[int]any) { delete(c, 6) },
		"in the future":      func(_, c map[int]any) { c[6] = now.Add(time.Hour).Unix() },
		"no identifiers":     func(_, c map[int]any) { delete(c, 65530) },
		"with a status list": func(_, c map[int]any) { c[65533] = map[string]any{"bits": 1, "lst": []byte{}} },
	} {
		if _, err := readIdentifiersCWT(identifierList(t, k, uri, change), uri, now, anySigner); err == nil {
			t.Error(name)
		}
	}
	if _, err := readIdentifiersCWT(identifierList(t, k, uri, nil), uri, now, anySigner); err != nil {
		t.Error(err)
	}
	if _, err := readIdentifiersCWT([]byte("x"), uri, now, anySigner); err == nil {
		t.Error("not CBOR")
	}
}

func TestStatusCWTHasOneBit(t *testing.T) {
	var lst bytes.Buffer
	w := zlib.NewWriter(&lst)
	_, _ = w.Write(make([]byte, 10))
	_ = w.Close()
	list := func(bits int) []byte {
		return identifierList(t, newListKey(t), "https://a.example/l", func(h, c map[int]any) {
			h[16] = typeStatusCWT
			delete(c, 65530)
			c[65533] = map[string]any{"bits": bits, "lst": lst.Bytes()}
		})
	}
	if _, err := readStatusCWT(list(1), "https://a.example/l", time.Now(), anySigner); err != nil {
		t.Error(err)
	}
	if _, err := readStatusCWT(list(2), "https://a.example/l", time.Now(), anySigner); err == nil {
		t.Error("a list of 2 bits")
	}
}
