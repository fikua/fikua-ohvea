// Package staticfiles serves the embedded styles, font and icons of a
// service's own pages.
//
// The edge (Cloudflare) and the browsers keep these files for hours, so each
// page names them with a version that is a hash of the content: a release that
// changes a file changes its address, and nobody sees a new page with old
// styles.
package staticfiles

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html/template"
	"io/fs"
	"net/http"
	"strings"
)

// Prefix is the path the files are served under.
const Prefix = "/static/"

// Files are the static files of a service.
type Files struct {
	fsys     fs.FS
	versions map[string]string
}

// New reads every file of the folder dir once, for its version.
func New(root fs.FS, dir string) (*Files, error) {
	fsys, err := fs.Sub(root, dir)
	if err != nil {
		return nil, fmt.Errorf("staticfiles: %w", err)
	}
	f := &Files{fsys: fsys, versions: map[string]string{}}
	err = fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		f.versions[name] = hex.EncodeToString(sum[:])[:10]
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("staticfiles: %w", err)
	}
	return f, nil
}

// Must panics when err is not nil: for files embedded in the binary.
func Must(f *Files, err error) *Files {
	if err != nil {
		panic(err)
	}
	return f
}

// URL is the versioned address of a file. An unknown name is an error, so a
// page that names one fails in its test.
func (f *Files) URL(name string) (string, error) {
	version, ok := f.versions[name]
	if !ok {
		return "", fmt.Errorf("staticfiles: no file %q", name)
	}
	return Prefix + name + "?v=" + version, nil
}

// Page parses templates/<name> of root. The template has the function static,
// the address of a file: {{static "page.css"}}. It panics on an error: the
// templates are embedded in the binary.
func (f *Files) Page(root fs.FS, name string) *template.Template {
	funcs := template.FuncMap{"static": f.URL}
	return template.Must(template.New(name).Funcs(funcs).ParseFS(root, "templates/"+name))
}

// Handler serves the files under Prefix. A current address never changes its
// content; any other (the font, named by the styles) lasts a day.
func (f *Files) Handler() http.Handler {
	files := http.StripPrefix(Prefix, http.FileServerFS(f.fsys))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		version, ok := f.versions[strings.TrimPrefix(r.URL.Path, Prefix)]
		switch {
		case !ok:
			http.NotFound(w, r)
			return
		case r.URL.Query().Get("v") == version:
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		default:
			w.Header().Set("Cache-Control", "public, max-age=86400")
		}
		files.ServeHTTP(w, r)
	})
}
