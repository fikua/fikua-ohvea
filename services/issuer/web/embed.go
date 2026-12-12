// Package web embeds the issuer's own pages and the OpenAPI spec so they
// ship inside the compiled binary. The issuer serves only the pages of its
// authorization flow (the identification page and its error page), rendered on the server with
// html/template and without JavaScript. The issuer portal is a separate
// frontend in web/issuer-portal of the monorepo.
package web

import "embed"

// Static holds the assets of the identification page, served at /static/.
//
//go:embed static/*
var Static embed.FS

// Templates holds the html/template sources of those pages.
//
//go:embed templates/*.html
var Templates embed.FS

//go:embed openapi.yaml
var OpenAPISpec []byte
