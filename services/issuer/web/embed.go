// Package web embeds the issuer's own pages and the OpenAPI spec so they
// ship inside the compiled binary. The issuer serves only the pages of its
// authorization flow (the identification page and its error page), rendered on the server with
// html/template and without JavaScript. The issuer portal is a separate
// frontend in web/issuer-portal of the monorepo.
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

//go:embed openapi.yaml
var OpenAPISpec []byte
