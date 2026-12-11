package httpapi

import "net/http"

// WithCORS wraps next with permissive CORS headers — every route here is
// protocol-secured independently of the calling origin (signed sessions +
// nonce/HAIP checks on /oid4vp/v1/*, PKCE + a registered redirect_uri on
// /oidc/v1/*), so restricting the browser Origin adds no real security —
// CORS is not an access-control mechanism, it only gates whether a
// browser's own fetch()/XHR is allowed to read the response, and any
// non-browser caller bypasses it entirely. What it WOULD do if
// restrictive is block legitimate third-party wallets and web apps
// running from a different origin. The issuer has a near-identical copy
// (services/issuer/internal/httpapi/cors.go); services do not import each
// other, so the two are duplicated until extracted to pkg/.
func WithCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}
