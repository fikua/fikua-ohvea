// Package httpapi is the demo backend's HTTP surface: the health endpoint,
// every use case's routes, and CORS for the demo portal only.
package httpapi

import (
	"net/http"

	"github.com/fikua/fikua-ohvea/internal/platform/health"
	"github.com/fikua/fikua-ohvea/services/demo/internal/usecase"
)

// Handler serves the cases. The backend has no other client than the
// portal: only its origin gets CORS, always with credentials (the session
// cookies).
func Handler(frontOrigin string, cases ...usecase.Case) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /health", health.Handler("", nil))
	for _, c := range cases {
		c.Routes(mux)
	}
	return withCORS(mux, frontOrigin)
}

func withCORS(next http.Handler, frontOrigin string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Vary", "Origin")
		if r.Header.Get("Origin") == frontOrigin {
			w.Header().Set("Access-Control-Allow-Origin", frontOrigin)
			w.Header().Set("Access-Control-Allow-Credentials", "true")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
