// Package httpapi serves the read API of TS5 1.6.1 (Annex A.2): public,
// read-only, with signed answers.
package httpapi

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/register"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/sign"
)

const (
	contentTypeJWT = "application/jwt"
	headerJKU      = "x-jku-url"
	cacheControl   = "public, max-age=300"
)

// Handler serves the register.
type Handler struct {
	live    *register.Live
	seal    *sign.Seal
	answers *sign.Answers
	certs   *certificates
	ops     *telemetry.Operations
	baseURL string
	infoURL string
	now     func() time.Time
}

// New returns the handler of reg, whose answers seal signs. baseURL is the
// public URL of the API and infoURL the page for people.
func New(live *register.Live, seal *sign.Seal, ops *telemetry.Operations, baseURL, infoURL string, now func() time.Time) *Handler {
	return &Handler{live: live, seal: seal, answers: sign.NewAnswers(seal.Sign, now), ops: ops, baseURL: baseURL, infoURL: infoURL, now: now}
}

// Routes registers the routes on mux. health answers GET /health.
func (h *Handler) Routes(mux *http.ServeMux, health http.HandlerFunc) {
	mux.HandleFunc("GET /health", health)
	mux.Handle("GET /{$}", http.RedirectHandler(h.infoURL, http.StatusFound))
	mux.HandleFunc("GET /jwks", h.jwks)
	mux.HandleFunc("GET /wrp", h.list)
	mux.HandleFunc("GET /wrp/check-intended-use", h.checkIntendedUse)
	mux.HandleFunc("GET /wrp/{identifier}", h.party)
	mux.HandleFunc("GET /wrp/{identifier}/services/{serviceIdentifier}", h.service)
	mux.HandleFunc("GET /policy", policy)
	if h.certs != nil {
		mux.HandleFunc("GET /wrp/{identifier}/services/{serviceIdentifier}/registration-certificate", h.registrationCertificate)
		mux.HandleFunc("GET /status-lists/1", h.statusList)
	}
}

// WithCORS lets any origin read the register: it is public, read-only and
// carries no credentials. The explorer reads it from another origin.
func WithCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, operatorPath) {
			next.ServeHTTP(w, r) // no browser of another origin calls these
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Expose-Headers", headerJKU)
		next.ServeHTTP(w, r)
	})
}

// envelope is the payload of every signed answer (SignedWRP, SignedWRPArray
// and SignedIntendedUseCheckResult).
type envelope struct {
	Issuer     string      `json:"iss"`
	IssuedAt   int64       `json:"iat"`
	Data       any         `json:"data"`
	Pagination *pagination `json:"pagination,omitempty"`
}

type pagination struct {
	NextCursor  string `json:"next_cursor,omitempty"`
	HasNextPage bool   `json:"has_next_page"`
}

func (h *Handler) list(w http.ResponseWriter, r *http.Request) {
	q, limit, after, err := parseList(r.URL.RawQuery)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	page := h.live.Now().Find(q, limit, after)
	p := &pagination{}
	if page.Next != "" {
		p.NextCursor, p.HasNextPage = encodeCursor(page.Next), true
	}
	h.answer(w, r, page.Parties, p)
}

func (h *Handler) party(w http.ResponseWriter, r *http.Request) {
	p, ok := h.live.Now().Party(r.PathValue("identifier"))
	if !ok {
		notFound(w)
		return
	}
	h.answer(w, r, p, nil)
}

func (h *Handler) service(w http.ResponseWriter, r *http.Request) {
	p, ok := h.live.Now().Service(r.PathValue("identifier"), r.PathValue("serviceIdentifier"))
	if !ok {
		notFound(w)
		return
	}
	h.answer(w, r, p, nil)
}

func (h *Handler) checkIntendedUse(w http.ResponseWriter, r *http.Request) {
	q, err := parseCheck(r.URL.RawQuery)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if q.identifier != "" {
		if _, ok := h.live.Now().Party(q.identifier); !ok {
			notFound(w)
			return
		}
	}
	h.answer(w, r, map[string]bool{"isRegistered": h.live.Now().Covers(q.identifier, q.serviceIdentifier, q.use, h.now())}, nil)
}

// answer signs data and writes it.
func (h *Handler) answer(w http.ResponseWriter, r *http.Request, data any, p *pagination) {
	payload, err := json.Marshal(envelope{Issuer: h.baseURL, IssuedAt: h.answers.Start().Unix(), Data: data, Pagination: p})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	jws, err := h.answers.Sign(payload)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	h.ops.Record(r.Context(), "register.read", nil, classify)
	w.Header().Set("Content-Type", contentTypeJWT)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", cacheControl)
	w.Header().Set(headerJKU, h.baseURL+"/jwks")
	_, _ = w.Write(jws)
}

func classify(err error) (string, bool) {
	if errors.Is(err, sign.ErrBusy) {
		return "sign.busy", true
	}
	return "sign.failed", false
}

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	h.ops.Record(r.Context(), "register.read", err, classify)
	if errors.Is(err, sign.ErrBusy) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many different queries, try again in a minute", http.StatusTooManyRequests)
		return
	}
	http.Error(w, "the answer could not be signed", http.StatusServiceUnavailable)
}

func (h *Handler) jwks(w http.ResponseWriter, r *http.Request) {
	set, err := h.seal.JWKS()
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/jwk-set+json")
	w.Header().Set("Cache-Control", cacheControl)
	_ = json.NewEncoder(w).Encode(set)
}

func notFound(w http.ResponseWriter) { http.Error(w, "not found", http.StatusNotFound) }
