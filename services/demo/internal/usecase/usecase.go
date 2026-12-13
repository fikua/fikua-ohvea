// Package usecase is what every use case of the demo has: an id, which is
// also its path (/cases/<id>/...), and its own routes. A new use case is a
// new package that the main program adds to its list; no other case
// changes.
package usecase

import (
	"net/http"

	"github.com/fikua/fikua-ohvea/internal/platform/jwks"
	"github.com/fikua/fikua-ohvea/services/demo/internal/config"
)

// Case is one use case of the demo.
type Case interface {
	// ID names the case in its paths and in the portal, e.g. "pid-access".
	ID() string
	// Routes registers the case's endpoints under Prefix(ID()).
	Routes(mux *http.ServeMux)
}

// Env is what a case is built with.
type Env struct {
	Config config.Config
	// Keys are the realm's public keys, shared by every case.
	Keys       *jwks.Source
	HTTPClient *http.Client
}

// Prefix is the path every endpoint of the case id hangs from.
func Prefix(id string) string { return "/cases/" + id }

// CallbackURL is the case's sign-in callback, registered at the realm's client.
func (e Env) CallbackURL(id string) string { return e.Config.BaseURL + Prefix(id) + "/auth/callback" }
