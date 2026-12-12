package httpapi_test

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/trust-lists/data"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/build"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/health"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/httpapi"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/issuer"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/sign"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/store"
)

func server(t *testing.T, issue bool) (*httptest.Server, *issuer.Issuer, *build.Catalog) {
	t.Helper()
	cat, err := build.LoadYAML(data.FS, data.ListsFile)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := sign.NewDev(cat.Operator.Territory, cat.Operator.Name)
	if err != nil {
		t.Fatal(err)
	}
	cat.Operator.Signer = dev.Certificate
	b, err := build.New("https://ohvea-trust.example", cat.Operator, cat.Lists)
	if err != nil {
		t.Fatal(err)
	}
	st := store.NewMemory()
	iss := &issuer.Issuer{Builder: b, Store: st, Signer: dev}
	if issue {
		if _, err := iss.Once(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	mux := http.NewServeMux()
	httpapi.New(b, st).Routes(mux, health.Handler("", map[string]health.Check{"store:connection": st.Ping}))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, iss, &cat
}

func get(t *testing.T, url string) (*http.Response, string) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func TestCurrentSignedList(t *testing.T) {
	srv, _, _ := server(t, true)
	resp, body := get(t, srv.URL+"/lote/pid-providers")
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/jose" {
		t.Fatalf("%d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	if strings.Count(body, ".") != 2 || resp.Header.Get("ETag") == "" {
		t.Errorf("body = %q", body)
	}
}

func TestCurrentUnsignedJSON(t *testing.T) {
	srv, _, _ := server(t, true)
	resp, body := get(t, srv.URL+"/lote/lists.json")
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("%d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	var doc struct {
		LoTE struct {
			ListAndSchemeInformation struct{ LoTESequenceNumber int }
		}
	}
	if err := json.Unmarshal([]byte(body), &doc); err != nil || doc.LoTE.ListAndSchemeInformation.LoTESequenceNumber != 1 {
		t.Errorf("%v %s", err, body)
	}
	if !strings.Contains(body, "\n  ") {
		t.Error("not indented")
	}
}

func TestHistoryAndPastVersion(t *testing.T) {
	srv, iss, cat := server(t, true)
	cat.Lists[0].Entities[0].Service.Name = "x" // not used: the builder holds its own copy
	// Force a second version through the renewal rule.
	iss.Now = func() time.Time { return time.Now().AddDate(0, 6, -1) }
	if _, err := iss.Once(context.Background()); err != nil {
		t.Fatal(err)
	}
	resp, body := get(t, srv.URL+"/lote/pid-providers/history")
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	var h struct {
		List     string
		Versions []struct {
			Sequence int
			Location string
		}
	}
	if err := json.Unmarshal([]byte(body), &h); err != nil || h.List != "pid-providers" || len(h.Versions) != 2 ||
		h.Versions[1].Sequence != 2 || h.Versions[0].Location != "https://ohvea-trust.example/lote/pid-providers/1" {
		t.Fatalf("%v %s", err, body)
	}
	resp, past := get(t, srv.URL+"/lote/pid-providers/1")
	if resp.StatusCode != 200 || resp.Header.Get("Content-Type") != "application/jose" || strings.Count(past, ".") != 2 {
		t.Errorf("%d %s", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	_, current := get(t, srv.URL+"/lote/pid-providers")
	if current == past {
		t.Error("the current version is the first one")
	}
}

func TestNotFound(t *testing.T) {
	srv, _, _ := server(t, true)
	for _, p := range []string{"/lote/nope", "/lote/nope.json", "/lote/nope/history", "/lote/nope/1",
		"/lote/pid-providers/9", "/lote/pid-providers/x", "/lote/pid-providers/0", "/other"} {
		if resp, _ := get(t, srv.URL+p); resp.StatusCode != 404 {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
}

func TestListNotIssuedYetIs404AndIndexSaysSo(t *testing.T) {
	srv, _, _ := server(t, false)
	for _, p := range []string{"/lote/pid-providers", "/lote/pid-providers.json", "/lote/pid-providers/history", "/lote/pid-providers/1"} {
		if resp, _ := get(t, srv.URL+p); resp.StatusCode != 404 {
			t.Errorf("%s: %d", p, resp.StatusCode)
		}
	}
	_, body := get(t, srv.URL+"/lote")
	var index struct {
		Lists []map[string]any `json:"lists"`
	}
	if err := json.Unmarshal([]byte(body), &index); err != nil {
		t.Fatal(err)
	}
	for _, l := range index.Lists {
		if l["name"] == "pid-providers" {
			if _, issued := l["sequence"]; issued {
				t.Errorf("a list not issued yet has a sequence: %v", l)
			}
			return
		}
	}
	t.Error("the index lacks pid-providers")
}

func TestIndex(t *testing.T) {
	srv, _, _ := server(t, true)
	resp, body := get(t, srv.URL+"/lote")
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatal(resp.StatusCode)
	}
	for _, want := range []string{`"schemeOperator":"Sandbox EU Scheme Operator (TEST)"`, `"name":"pid-providers"`, `"sequence":1`,
		`"loteType":"http://uri.etsi.org/19602/LoTEType/EUPIDProvidersList"`, `"name":"pub-eaa-providers"`} {
		if !strings.Contains(body, want) {
			t.Errorf("the index lacks %q", want)
		}
	}
	// The service has no pages.
	if resp, _ := get(t, srv.URL+"/"); resp.StatusCode != 404 {
		t.Errorf("/ = %d, want 404", resp.StatusCode)
	}
}

func TestHealth(t *testing.T) {
	srv, _, _ := server(t, true)
	resp, body := get(t, srv.URL+"/health")
	if resp.StatusCode != 200 || !strings.Contains(body, `"pass"`) {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
}

func TestWithCORSLetsAnyOriginRead(t *testing.T) {
	h := httpapi.WithCORS(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/lote", nil))
	if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "*" {
		t.Errorf("Access-Control-Allow-Origin = %q, want *", got)
	}
}
