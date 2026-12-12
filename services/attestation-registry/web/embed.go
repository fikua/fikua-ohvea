// Package web embeds the OpenAPI spec so it ships inside the compiled
// binary. The service has no pages: the Ohvea explorer (web/explorer in the
// monorepo) shows the catalogue from the JSON API.
package web

import _ "embed"

//go:embed openapi.yaml
var OpenAPISpec []byte
