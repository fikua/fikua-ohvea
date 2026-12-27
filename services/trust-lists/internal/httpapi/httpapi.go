// Package httpapi serves the lists: public and read-only.
package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"

	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/build"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/model"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/profile"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/store"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/tl"
)

// ContentTypeJOSE is the media type of a compact JWS.
const ContentTypeJOSE = "application/jose"

// Handler serves the lists.
type Handler struct {
	builder *build.Builder
	store   store.Store
	infoURL string
	tls     []string // the trusted lists in XML
}

// WithTrustedLists serves the lists of TS 119 612 with these names, which
// package tl keeps in the same store.
func (h *Handler) WithTrustedLists(names []string) *Handler {
	h.tls = names
	return h
}

// trustedList serves the current version of a list in XML.
func (h *Handler) trustedList(w http.ResponseWriter, r *http.Request) {
	name, ok := strings.CutSuffix(r.PathValue("file"), ".xml")
	if !ok || !slices.Contains(h.tls, name) {
		notFound(w)
		return
	}
	v, err := h.store.Latest(r.Context(), name)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set(headerCacheControl, cacheFiveMinutes)
	w.Header().Set(headerContentType, tl.MimeType)
	_, _ = w.Write(v.JWS)
}

// New returns the handler of the lists of builder, read from st. infoURL is
// the page that shows the lists to people.
func New(b *build.Builder, st store.Store, infoURL string) *Handler {
	return &Handler{builder: b, store: st, infoURL: infoURL}
}

// Routes registers the routes on mux. health answers GET /health.
// The service has no pages: the Ohvea explorer (web/explorer) shows the
// lists from GET /lote, and GET / goes there. Every list publishes that
// address as its SchemeInformationURI (ETSI TS 119 602, clause 6.3.7).
func (h *Handler) Routes(mux *http.ServeMux, health http.HandlerFunc) {
	mux.HandleFunc("GET /health", health)
	mux.Handle("GET /{$}", http.RedirectHandler(h.infoURL, http.StatusFound))
	mux.HandleFunc("GET /lote", h.index)
	mux.HandleFunc("GET /tl/{file}", h.trustedList)
	mux.HandleFunc("GET /lote/{name}", h.current)
	mux.HandleFunc("GET /lote/{name}/history", h.history)
	mux.HandleFunc("GET /lote/{name}/{sequence}", h.past)
}

// WithCORS lets any origin read the lists: they are public, read-only and
// carry no credentials. The explorer reads them from another origin.
func WithCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		next.ServeHTTP(w, r)
	})
}

// known reports whether name is one of the configured lists.
func (h *Handler) known(name string) bool {
	for _, d := range h.builder.Lists() {
		if d.Name == name {
			return true
		}
	}
	return false
}

const (
	headerCacheControl = "Cache-Control"
	headerContentType  = "Content-Type"
	cacheFiveMinutes   = "public, max-age=300"
	contentTypeJSON    = "application/json; charset=utf-8"
)

func notFound(w http.ResponseWriter) { http.Error(w, "not found", http.StatusNotFound) }

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrNotFound) {
		notFound(w)
		return
	}
	// The route pattern, not the request path: the path is the caller's input.
	slog.ErrorContext(r.Context(), "list not served", append(telemetry.ErrorAttrs("list.read", err), "route", r.Pattern)...)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

func (h *Handler) current(w http.ResponseWriter, r *http.Request) {
	name, asJSON := strings.CutSuffix(r.PathValue("name"), ".json")
	if !h.known(name) {
		notFound(w)
		return
	}
	v, err := h.store.Latest(r.Context(), name)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set(headerCacheControl, cacheFiveMinutes)
	w.Header().Set("ETag", `"`+v.ContentHash[:16]+"-"+strconv.Itoa(v.Sequence)+`"`)
	if asJSON {
		var pretty bytes.Buffer
		if err := json.Indent(&pretty, v.JSON, "", "  "); err != nil {
			h.fail(w, r, err)
			return
		}
		w.Header().Set(headerContentType, contentTypeJSON)
		_, _ = w.Write(append(pretty.Bytes(), '\n'))
		return
	}
	w.Header().Set(headerContentType, ContentTypeJOSE)
	_, _ = w.Write(v.JWS)
}

func (h *Handler) past(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	seq, err := strconv.Atoi(r.PathValue("sequence"))
	if !h.known(name) || err != nil {
		notFound(w)
		return
	}
	v, err := h.store.Get(r.Context(), name, seq)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// An issued version never changes.
	w.Header().Set(headerCacheControl, "public, max-age=31536000, immutable")
	w.Header().Set(headerContentType, ContentTypeJOSE)
	_, _ = w.Write(v.JWS)
}

type historyEntry struct {
	Sequence          int        `json:"sequence"`
	ListIssueDateTime model.Time `json:"listIssueDateTime"`
	NextUpdate        model.Time `json:"nextUpdate"`
	ContentHash       string     `json:"contentHash"`
	Location          string     `json:"location"`
}

func (h *Handler) history(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !h.known(name) {
		notFound(w)
		return
	}
	versions, err := h.store.History(r.Context(), name)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	entries := make([]historyEntry, len(versions))
	for i, v := range versions {
		entries[i] = historyEntry{
			Sequence:          v.Sequence,
			ListIssueDateTime: model.Time{Time: v.IssuedAt},
			NextUpdate:        model.Time{Time: v.NextUpdate},
			ContentHash:       v.ContentHash,
			Location:          h.builder.Location(name) + "/" + strconv.Itoa(v.Sequence),
		}
	}
	w.Header().Set(headerCacheControl, cacheFiveMinutes)
	w.Header().Set(headerContentType, contentTypeJSON)
	_ = json.NewEncoder(w).Encode(map[string]any{"list": name, "versions": entries})
}

// indexEntry is one list in GET /lote. Sequence and the dates are absent
// while the list is not issued yet.
type indexEntry struct {
	Name              string      `json:"name"`
	Title             string      `json:"title"`
	LoTEType          string      `json:"loteType"`
	Location          string      `json:"location"`
	Sequence          int         `json:"sequence,omitempty"`
	ListIssueDateTime *model.Time `json:"listIssueDateTime,omitempty"`
	NextUpdate        *model.Time `json:"nextUpdate,omitempty"`
}

func (h *Handler) entries(ctx context.Context) ([]indexEntry, error) {
	entries := make([]indexEntry, 0, len(h.builder.Lists()))
	for _, d := range h.builder.Lists() {
		p, err := profile.Get(d.Profile)
		if err != nil {
			return nil, err
		}
		e := indexEntry{Name: d.Name, Title: d.Title, LoTEType: p.LoTEType, Location: h.builder.Location(d.Name)}
		v, err := h.store.Latest(ctx, d.Name)
		switch {
		case err == nil:
			e.Sequence = v.Sequence
			e.ListIssueDateTime = &model.Time{Time: v.IssuedAt}
			e.NextUpdate = &model.Time{Time: v.NextUpdate}
		case errors.Is(err, store.ErrNotFound):
		default:
			return nil, err
		}
		entries = append(entries, e)
	}
	return entries, nil
}

// index implements GET /lote: the scheme operator and every configured
// list, with its latest version when there is one.
func (h *Handler) index(w http.ResponseWriter, r *http.Request) {
	entries, err := h.entries(r.Context())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set(headerCacheControl, cacheFiveMinutes)
	w.Header().Set(headerContentType, contentTypeJSON)
	_ = json.NewEncoder(w).Encode(map[string]any{"schemeOperator": h.builder.Operator().Name, "lists": entries})
}
