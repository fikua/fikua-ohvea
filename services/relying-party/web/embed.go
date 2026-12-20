// Package web embeds the relying party's own pages so they ship inside the
// compiled binary. The service serves only the pages of its own protocol
// flow (the OpenID Provider's login page), rendered on the server with
// html/template and without JavaScript.
package web

import "embed"

// Templates holds the html/template sources of those pages.
//
//go:embed templates/*.html
var Templates embed.FS

// Static holds the font, the styles and the logo of those pages (static/brand
// is a copy of web/brand, see scripts/sync-brand.sh).
//
//go:embed static
var Static embed.FS
