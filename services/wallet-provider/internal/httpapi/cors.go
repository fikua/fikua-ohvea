package httpapi

import (
	"net/http"
	"slices"
	"strings"
)

// WithCORS lets the wallet, and only it, call its account from its origin. The
// status lists and the information pages are public.
func WithCORS(next http.Handler, origins ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		public := r.Method == http.MethodGet && (strings.HasPrefix(r.URL.Path, base+"status-lists/") || r.URL.Path == base+"certification")
		origin := r.Header.Get("Origin")
		switch {
		case public:
			w.Header().Set("Access-Control-Allow-Origin", "*")
		case slices.Contains(origins, origin):
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
			w.Header().Add("Vary", "Origin")
		}
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
