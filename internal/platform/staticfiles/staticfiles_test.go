package staticfiles

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
)

func files(t *testing.T, css string) *Files {
	t.Helper()
	return Must(New(fstest.MapFS{"static/brand/page.css": {Data: []byte(css)}}, "static"))
}

func TestTheAddressChangesWithTheContent(t *testing.T) {
	one, err := files(t, "a{}").URL("brand/page.css")
	if err != nil || !strings.HasPrefix(one, "/static/brand/page.css?v=") {
		t.Fatalf("URL = %q, %v", one, err)
	}
	if two, _ := files(t, "b{}").URL("brand/page.css"); two == one {
		t.Error("the same address for another content")
	}
	if _, err := files(t, "a{}").URL("other.css"); err == nil {
		t.Error("an unknown file has an address")
	}
}

func TestHandlerCachesForeverOnlyTheCurrentVersion(t *testing.T) {
	f := files(t, "a{}")
	current, _ := f.URL("brand/page.css")
	for target, want := range map[string]struct {
		code  int
		cache string
	}{
		current:                          {http.StatusOK, "public, max-age=31536000, immutable"},
		"/static/brand/page.css?v=older": {http.StatusOK, "public, max-age=86400"},
		"/static/brand/page.css":         {http.StatusOK, "public, max-age=86400"},
		"/static/brand/":                 {http.StatusNotFound, ""},
		"/static/nope.css":               {http.StatusNotFound, ""},
	} {
		w := httptest.NewRecorder()
		f.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, target, nil))
		if w.Code != want.code || w.Header().Get("Cache-Control") != want.cache {
			t.Errorf("%s = %d %q", target, w.Code, w.Header().Get("Cache-Control"))
		}
	}
}

func TestMustPanicsOnAnError(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("no panic")
		}
	}()
	Must(nil, http.ErrAbortHandler)
}

func TestPageNamesAFileByItsVersion(t *testing.T) {
	root := fstest.MapFS{"templates/page.html": {Data: []byte(`<link href="{{static "brand/page.css"}}">`)}}
	f := files(t, "a{}")
	var page strings.Builder
	if err := f.Page(root, "page.html").Execute(&page, nil); err != nil {
		t.Fatal(err)
	}
	if want, _ := f.URL("brand/page.css"); page.String() != `<link href="`+want+`">` {
		t.Errorf("page = %s", page.String())
	}
}

func TestNewRefusesAMissingFolder(t *testing.T) {
	for _, dir := range []string{"nope", "../static"} {
		if _, err := New(fstest.MapFS{}, dir); err == nil {
			t.Errorf("accepted %q", dir)
		}
	}
}
