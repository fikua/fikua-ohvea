// Package web embeds the relying party's own pages so they ship inside the
// compiled binary. The service serves only the pages of its own protocol
// flow (the OpenID Provider's login page), rendered on the server with
// html/template and without JavaScript.
package web

import (
	"embed"
	"html/template"

	"github.com/fikua/fikua-ohvea/internal/platform/staticfiles"
)

//go:embed static
var staticFS embed.FS

// Static serves the styles, the font and the icons of the pages at /static/.
// static/brand is a copy of web/brand (scripts/sync-brand.sh).
var Static = staticfiles.Must(staticfiles.New(staticFS, "static"))

//go:embed templates/*.html
var templates embed.FS

// Page parses a template of templates/.
func Page(name string) *template.Template {
	return Static.Page(templates, name)
}
