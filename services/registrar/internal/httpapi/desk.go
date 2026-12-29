package httpapi

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/operatorauth"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/changes"
	"github.com/fikua/fikua-ohvea/services/registrar/internal/model"
)

const operatorPath = "/operator/"

// Limits of what anybody can send.
const (
	maxBody                = 64 << 10
	maxApplicationsPerHour = 20
)

// Desk serves the online registration (ARF Reg_07): anybody applies, an
// operator decides.
type Desk struct {
	desk *changes.Desk
	now  func() time.Time

	mu    sync.Mutex
	hour  time.Time
	count int
}

// NewDesk returns the routes of desk.
func NewDesk(desk *changes.Desk, now func() time.Time) *Desk { return &Desk{desk: desk, now: now} }

// Routes registers the routes. guard lets only the operators in.
func (d *Desk) Routes(mux *http.ServeMux, guard func(http.HandlerFunc) http.HandlerFunc) {
	mux.HandleFunc("POST /applications", d.apply)
	mux.HandleFunc("GET /applications/{id}", d.state)
	mux.HandleFunc("GET /operator/changes", guard(d.log))
	mux.HandleFunc("POST /operator/applications/{id}", guard(d.decide))
	mux.HandleFunc("POST /operator/wrp/{identifier}/services/{serviceIdentifier}/status", guard(d.setStatus))
}

func (d *Desk) apply(w http.ResponseWriter, r *http.Request) {
	if !d.allow() {
		w.Header().Set("Retry-After", "3600")
		http.Error(w, "too many applications, try again in an hour", http.StatusTooManyRequests)
		return
	}
	var entity changes.Entity
	if !read(w, r, &entity) {
		return
	}
	id := rand.Text()
	if err := d.desk.Apply(r.Context(), id, entity); err != nil {
		refuse(w, err)
		return
	}
	write(w, http.StatusAccepted, map[string]string{"application": id, "state": "pending"})
}

func (d *Desk) state(w http.ResponseWriter, r *http.Request) {
	state, reason, err := d.desk.State(r.Context(), r.PathValue("id"))
	if err != nil {
		refuse(w, err)
		return
	}
	write(w, http.StatusOK, map[string]string{"state": state, "reason": reason})
}

func (d *Desk) log(w http.ResponseWriter, r *http.Request) {
	entries, err := d.desk.Log(r.Context())
	if err != nil {
		refuse(w, err)
		return
	}
	write(w, http.StatusOK, entries)
}

func (d *Desk) decide(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Approve bool   `json:"approve"`
		Reason  string `json:"reason"`
	}
	if !read(w, r, &in) || !reasoned(w, in.Reason) {
		return
	}
	d.done(w, d.desk.Decide(r.Context(), r.PathValue("id"), in.Approve, actor(r), in.Reason))
}

func (d *Desk) setStatus(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Status string `json:"status"`
		Reason string `json:"reason"`
	}
	if !read(w, r, &in) || !reasoned(w, in.Reason) {
		return
	}
	switch in.Status {
	case model.StatusActive, model.StatusSuspended, model.StatusRevoked:
	default:
		http.Error(w, "status is active, suspended or revoked", http.StatusBadRequest)
		return
	}
	d.done(w, d.desk.SetStatus(r.Context(), r.PathValue("identifier"), r.PathValue("serviceIdentifier"), in.Status, actor(r), in.Reason))
}

func (d *Desk) done(w http.ResponseWriter, err error) {
	if err != nil {
		refuse(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (d *Desk) allow() bool {
	hour := d.now().Truncate(time.Hour)
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.hour.Equal(hour) {
		d.hour, d.count = hour, 0
	}
	d.count++
	return d.count <= maxApplicationsPerHour
}

func actor(r *http.Request) string {
	op, _ := operatorauth.FromContext(r.Context())
	return op.Subject
}

// reasoned: a decision always has a reason, for whoever reads the log.
func reasoned(w http.ResponseWriter, reason string) bool {
	if reason == "" {
		http.Error(w, "a reason is needed", http.StatusBadRequest)
	}
	return reason != ""
}

func read(w http.ResponseWriter, r *http.Request, into any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		http.Error(w, "the body is not the JSON that is expected: "+err.Error(), http.StatusBadRequest)
		return false
	}
	return true
}

func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func refuse(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, changes.ErrNotFound):
		notFound(w)
	case errors.Is(err, changes.ErrDecided), errors.Is(err, changes.ErrStale), errors.Is(err, changes.ErrHeld):
		http.Error(w, err.Error(), http.StatusConflict)
	case errors.Is(err, changes.ErrUnknown):
		slog.Error("it is not known whether the change was kept", "error", err)
		http.Error(w, "it is not known yet whether the change was kept: look at the changes before you send it again", http.StatusServiceUnavailable)
	case errors.Is(err, changes.ErrStore):
		slog.Error("the change was not kept", "error", err)
		http.Error(w, "the change could not be kept", http.StatusServiceUnavailable)
	default:
		http.Error(w, err.Error(), http.StatusBadRequest)
	}
}
