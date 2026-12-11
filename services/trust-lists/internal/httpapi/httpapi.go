// Package httpapi serves the lists: public and read-only.
package httpapi

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/build"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/model"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/profile"
	"github.com/fikua/fikua-ohvea/services/trust-lists/internal/store"
)

//go:embed index.html.tmpl
var indexSource string

var indexTemplate = template.Must(template.New("index").Parse(indexSource))

// ContentTypeJOSE is the media type of a compact JWS.
const ContentTypeJOSE = "application/jose"

// Handler serves the lists.
type Handler struct {
	builder *build.Builder
	store   store.Store
}

// New returns the handler of the lists of builder, read from st.
func New(b *build.Builder, st store.Store) *Handler { return &Handler{builder: b, store: st} }

// Routes registers the routes on mux. health answers GET /health.
func (h *Handler) Routes(mux *http.ServeMux, health http.HandlerFunc) {
	mux.HandleFunc("GET /{$}", h.index)
	mux.HandleFunc("GET /health", health)
	mux.HandleFunc("GET /lote/{name}", h.current)
	mux.HandleFunc("GET /lote/{name}/history", h.history)
	mux.HandleFunc("GET /lote/{name}/{sequence}", h.past)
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
)

func notFound(w http.ResponseWriter) { http.Error(w, "not found", http.StatusNotFound) }

func (h *Handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, store.ErrNotFound) {
		notFound(w)
		return
	}
	// The route pattern, not the request path: the path is the caller's input.
	slog.ErrorContext(r.Context(), "serving a list", "route", r.Pattern, "error", err)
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
		w.Header().Set(headerContentType, "application/json; charset=utf-8")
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
	w.Header().Set(headerContentType, "application/json; charset=utf-8")
	_ = json.NewEncoder(w).Encode(map[string]any{"list": name, "versions": entries})
}

type indexRow struct {
	Name, Title, LoTEType string
	Issued                bool
	Sequence              int
	IssueDate, NextUpdate string
	Location              string
}

func (h *Handler) rows(ctx context.Context) ([]indexRow, error) {
	var rows []indexRow
	for _, d := range h.builder.Lists() {
		p, err := profile.Get(d.Profile)
		if err != nil {
			return nil, err
		}
		row := indexRow{Name: d.Name, Title: d.Title, LoTEType: p.LoTEType, Location: h.builder.Location(d.Name)}
		v, err := h.store.Latest(ctx, d.Name)
		switch {
		case err == nil:
			row.Issued, row.Sequence = true, v.Sequence
			row.IssueDate, row.NextUpdate = v.IssuedAt.Format("2006-01-02 15:04 UTC"), v.NextUpdate.Format("2006-01-02")
		case errors.Is(err, store.ErrNotFound):
		default:
			return nil, err
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func (h *Handler) index(w http.ResponseWriter, r *http.Request) {
	rows, err := h.rows(r.Context())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	var page bytes.Buffer
	data := map[string]any{"Operator": h.builder.Operator().Name, "Rows": rows}
	if err := indexTemplate.Execute(&page, data); err != nil {
		h.fail(w, r, err)
		return
	}
	w.Header().Set(headerContentType, "text/html; charset=utf-8")
	w.Header().Set(headerCacheControl, cacheFiveMinutes)
	_, _ = w.Write(page.Bytes())
}
