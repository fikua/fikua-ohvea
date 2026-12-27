package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/fikua/fikua-ohvea/internal/platform/telemetry"
	"github.com/fikua/fikua-ohvea/internal/sign"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/model"
)

const (
	headerJKU    = "x-jku-url"
	defaultLimit = 20
	maxLimit     = 100
)

// schemaMeta is the SchemaMeta class of TS11 §4.3.1.
type schemaMeta struct {
	ID                 string                   `json:"id"`
	Version            string                   `json:"version"`
	RulebookURI        string                   `json:"rulebookURI"`
	TrustedAuthorities []model.TrustAuthority   `json:"trustedAuthorities,omitempty"`
	AttestationLoS     model.AssuranceLevel     `json:"attestationLoS"`
	BindingType        model.BindingType        `json:"bindingType"`
	SupportedFormats   []model.CredentialFormat `json:"supportedFormats"`
	SchemaURIs         []schemaURI              `json:"schemaURIs"`
}

type schemaPage struct {
	Total  int          `json:"total"`
	Limit  int          `json:"limit"`
	Offset int          `json:"offset"`
	Data   []schemaMeta `json:"data"`
}

// signed serves the catalogue API of TS11 §5.3 (Annex A.3), read methods only.
type signed struct {
	handler *Handler
	seal    *sign.Seal
	answers *sign.Answers
}

func (s *signed) routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/schemas", s.list)
	mux.HandleFunc("GET /api/v1/schemas/{schemaId}", s.one)
	mux.HandleFunc("GET /jwks", s.jwks)
}

func (s *signed) meta(def model.Definition) schemaMeta {
	d := s.handler.toDTO(def).Scheme
	return schemaMeta{
		ID: d.CatalogueID, Version: d.Version, RulebookURI: d.RulebookURI, TrustedAuthorities: d.TrustedAuthorities,
		AttestationLoS: d.AttestationLoS, BindingType: d.BindingType, SupportedFormats: d.SupportedFormats, SchemaURIs: d.SchemaURIs,
	}
}

func (s *signed) list(w http.ResponseWriter, r *http.Request) {
	q, err := parseSchemaQuery(r.URL.RawQuery)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	found := []schemaMeta{}
	for _, def := range s.handler.catalogue.All() {
		if m := s.meta(def); q.matches(m) {
			found = append(found, m)
		}
	}
	page := schemaPage{Total: len(found), Limit: q.limit, Offset: q.offset}
	from := min(q.offset, len(found))
	page.Data = found[from:min(from+q.limit, len(found))]
	s.answer(w, r, page)
}

func (s *signed) one(w http.ResponseWriter, r *http.Request) {
	for _, def := range s.handler.catalogue.All() {
		if def.Scheme.CatalogueID == r.PathValue("schemaId") {
			s.answer(w, r, s.meta(def))
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "no schema with this id"})
}

func (s *signed) answer(w http.ResponseWriter, r *http.Request, data any) {
	payload, err := json.Marshal(struct {
		Issuer   string `json:"iss"`
		IssuedAt int64  `json:"iat"`
		Data     any    `json:"data"`
	}{s.handler.baseURL, s.answers.Start().Unix(), data})
	var jws []byte
	if err == nil {
		jws, err = s.answers.Sign(payload)
	}
	if errors.Is(err, sign.ErrBusy) {
		w.Header().Set("Retry-After", "60")
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many different queries, try again in a minute"})
		return
	}
	if err != nil {
		slog.ErrorContext(r.Context(), "schema answer not signed", telemetry.ErrorAttrs("sign.failed", err)...)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the answer could not be signed"})
		return
	}
	w.Header().Set("Content-Type", "application/jwt")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.Header().Set(headerJKU, s.handler.baseURL+"/jwks")
	_, _ = w.Write(jws)
}

func (s *signed) jwks(w http.ResponseWriter, r *http.Request) {
	set, err := s.seal.JWKS()
	if err != nil {
		slog.ErrorContext(r.Context(), "jwks not built", telemetry.ErrorAttrs("jwks.failed", err)...)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "no keys"})
		return
	}
	writeJSON(w, http.StatusOK, set)
}

// schemaQuery is the query of GET /schemas. An empty field does not filter.
type schemaQuery struct {
	values        map[string]string // by lower-case parameter name
	limit, offset int
}

// The filters of TS11. §5.3.1 and Annex A.3 write the names in different
// cases, so the case does not matter here.
var schemaFilters = map[string]func(m schemaMeta, want string) bool{
	"id":               func(m schemaMeta, v string) bool { return m.ID == v },
	"supportedformats": hasFormat,
	"supportedformat":  hasFormat,
	"attestationlos":   func(m schemaMeta, v string) bool { return string(m.AttestationLoS) == v },
	"bindingtype":      func(m schemaMeta, v string) bool { return string(m.BindingType) == v },
	"trustedauthoritiesframeworktype": func(m schemaMeta, v string) bool {
		return hasAuthority(m, func(a model.TrustAuthority) bool { return string(a.FrameworkType) == v })
	},
	"trustedauthoritiesvalue": func(m schemaMeta, v string) bool {
		return hasAuthority(m, func(a model.TrustAuthority) bool { return a.Value == v })
	},
	"schemauri": func(m schemaMeta, v string) bool {
		return slices.ContainsFunc(m.SchemaURIs, func(s schemaURI) bool { return s.URI == v || withoutFragment(s.URI) == v })
	},
	"rulebookuri": func(m schemaMeta, v string) bool { return m.RulebookURI == v },
}

func hasFormat(m schemaMeta, v string) bool {
	return slices.ContainsFunc(strings.Split(v, ","), func(f string) bool {
		return slices.Contains(m.SupportedFormats, model.CredentialFormat(f))
	})
}

func hasAuthority(m schemaMeta, is func(model.TrustAuthority) bool) bool {
	return slices.ContainsFunc(m.TrustedAuthorities, is)
}

func withoutFragment(uri string) string {
	base, _, _ := strings.Cut(uri, "#")
	return base
}

func parseSchemaQuery(raw string) (schemaQuery, error) {
	q := schemaQuery{values: map[string]string{}, limit: defaultLimit}
	params, err := url.ParseQuery(raw)
	if err != nil {
		return q, errors.New("the query is not valid")
	}
	for name, values := range params {
		if len(values) != 1 {
			return q, fmt.Errorf("%s is repeated", name)
		}
		key := strings.ToLower(name)
		switch key {
		case "limit":
			if q.limit, err = strconv.Atoi(values[0]); err != nil || q.limit < 1 || q.limit > maxLimit {
				return q, fmt.Errorf("limit is a number from 1 to %d", maxLimit)
			}
		case "offset":
			if q.offset, err = strconv.Atoi(values[0]); err != nil || q.offset < 0 {
				return q, errors.New("offset is a number from 0")
			}
		default:
			if schemaFilters[key] == nil {
				return q, fmt.Errorf("unknown parameter %s", name)
			}
			q.values[key] = values[0]
		}
	}
	return q, nil
}

func (q schemaQuery) matches(m schemaMeta) bool {
	for name, want := range q.values {
		if want != "" && !schemaFilters[name](m, want) {
			return false
		}
	}
	return true
}
