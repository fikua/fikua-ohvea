// Package httpapi exposes the Catalogue of Attestations as a JSON API for
// machine consumers: the registry's own /schemes, and the catalogue API of TS11
// §5 (/schemas, signed answers). The write methods of TS11 do not exist here:
// a definition changes with a reviewed change of data/attestations.
package httpapi

import (
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/fikua/fikua-ohvea/internal/platform/health"
	"github.com/fikua/fikua-ohvea/internal/sign"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/catalogue"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/mdoc"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/model"
	"github.com/fikua/fikua-ohvea/services/attestation-registry/internal/sdjwtvc"
)

// Handler serves the attestation catalogue over HTTP.
type Handler struct {
	catalogue *catalogue.Catalogue
	baseURL   string
	spec      []byte
	signed    *signed
}

// NewHandler builds an httpapi Handler. baseURL is the public address of
// this service: schemaURIs start with it, whatever the request says. spec is
// the embedded OpenAPI document served at /openapi.yaml.
func NewHandler(c *catalogue.Catalogue, baseURL string, spec []byte) *Handler {
	return &Handler{catalogue: c, baseURL: strings.TrimRight(baseURL, "/"), spec: spec}
}

// WithSeal adds the catalogue API of TS11 §5, whose answers seal signs.
func (h *Handler) WithSeal(seal *sign.Seal, now func() time.Time) *Handler {
	h.signed = &signed{handler: h, seal: seal, answers: sign.NewAnswers(seal.Sign, now)}
	return h
}

// WithCORS lets any origin read the catalogue: it is public, read-only and
// carries no credentials. The Ohvea explorer reads it from another origin.
func WithCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Expose-Headers", headerJKU)
		next.ServeHTTP(w, r)
	})
}

// Routes registers this handler's endpoints on mux.
func (h *Handler) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/schemes", h.listSchemes)
	// {id} matches a single path segment; every scheme id we define uses
	// ":" (URN-style) but never "/", so this is sufficient and — unlike
	// {id...} — allows further static segments (/{version}/type-metadata)
	// after it.
	mux.HandleFunc("GET /api/v1/schemes/{id}", h.getScheme)
	// Versioned, immutable per FR-18/FR-19/FR-20: this is the only route
	// for the Type Metadata Document — there is deliberately no unversioned
	// alias, so a consumer's schemaURIs.uri always names an exact version
	// that will never change contents out from under it. Callers that want
	// "whatever the current version is" read scheme.version from
	// GET /api/v1/schemes/{id} and build this URL themselves.
	mux.HandleFunc("GET /api/v1/schemes/{id}/{version}/type-metadata", h.getDocument(model.FormatSDJWTVC))
	mux.HandleFunc("GET /api/v1/schemes/{id}/{version}/doctype", h.getDocument(model.FormatMDoc))
	mux.HandleFunc("GET /api/v1/schemes/{id}/{version}", h.getVersion)
	if h.signed != nil {
		h.signed.routes(mux)
	}
	mux.HandleFunc("GET /health", h.health)
	mux.HandleFunc("GET /openapi.yaml", h.openAPISpec)
}

func (h *Handler) listSchemes(w http.ResponseWriter, _ *http.Request) {
	all := h.catalogue.All()
	out := make([]definitionDTO, len(all))
	for i, d := range all {
		out[i] = h.toDTO(d)
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Handler) getVersion(w http.ResponseWriter, r *http.Request) {
	definition, err := h.catalogue.Version(r.PathValue("id"), r.PathValue("version"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, h.toDTO(definition))
}

func (h *Handler) getScheme(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id") // wildcard match: scheme ids like "urn:eudi:pid:1" contain no reserved chars needing extra decoding
	definition, err := h.catalogue.Get(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, h.toDTO(definition))
}

// schemaURI is the TS11 §4.3.2 Schema sub-class: a pointer, not a container.
// {formatIdentifier, uri} only — the claim content lives at uri, in a
// separate, format-native document (§4.3.4), not inlined here. uri carries
// a "#integrity=<sri-value>" suffix (TS11 §4.3.1/§4.3.2: "the URI MAY be
// suffixed with #integrity, the value of which SHALL be an 'integrity
// metadata' string as defined in Section 3 of [W3C SRI]") whenever this
// registry can compute one, so a consumer can verify the fetched document
// without trusting the transport (NFR-S-02). Distinct from SD-JWT VC §7's
// own integrity mechanism, which is a sibling JSON claim inside the token
// itself (`vct#integrity`) — not a URL fragment; that one is the token
// issuer's responsibility (fikua-lab-issuer), not this registry's.
type schemaURI struct {
	FormatIdentifier model.CredentialFormat `json:"formatIdentifier"`
	URI              string                 `json:"uri"`
}

// schemeDTO is AttestationScheme as served over HTTP: SchemaMeta's own
// fields, plus schemaURIs under the service's public address (the
// model package does no I/O and doesn't know its own deployed address).
// Schemas (this registry's internal claim content, keyed by format) rides
// along too — TS11 doesn't require it inline, but issuer/verifier consume
// it directly today and losing it would be a breaking API change; schemaURIs
// is what makes the response TS11-shaped without taking that away.
type schemeDTO struct {
	ID                 string                   `json:"id"`
	CatalogueID        string                   `json:"catalogueId,omitempty"`
	Version            string                   `json:"version"`
	RulebookURI        string                   `json:"rulebookUri,omitempty"`
	TrustedAuthorities []model.TrustAuthority   `json:"trustedAuthorities,omitempty"`
	AttestationLoS     model.AssuranceLevel     `json:"attestationLoS"`
	BindingType        model.BindingType        `json:"bindingType"`
	SupportedFormats   []model.CredentialFormat `json:"supportedFormats"`
	SchemaURIs         []schemaURI              `json:"schemaURIs"`
	Schemas            []model.FormatSchema     `json:"schemas"`
}

type definitionDTO struct {
	Rulebook model.AttestationRulebook `json:"rulebook"`
	Scheme   schemeDTO                 `json:"scheme"`
}

func (h *Handler) toDTO(def model.Definition) definitionDTO {
	uris := make([]schemaURI, 0, len(def.Scheme.Schemas))
	for _, s := range def.Scheme.Schemas {
		uris = append(uris, schemaURI{
			FormatIdentifier: s.Format,
			URI:              h.formatDocumentURI(def, s.Format),
		})
	}
	return definitionDTO{
		Rulebook: def.Rulebook,
		Scheme: schemeDTO{
			ID:                 def.Scheme.ID,
			CatalogueID:        def.Scheme.CatalogueID,
			Version:            def.Scheme.Version,
			RulebookURI:        def.Scheme.RulebookURI,
			TrustedAuthorities: def.Scheme.TrustedAuthorities,
			AttestationLoS:     def.Scheme.AttestationLoS,
			BindingType:        def.Scheme.BindingType,
			SupportedFormats:   def.Scheme.SupportedFormats,
			SchemaURIs:         uris,
			Schemas:            def.Scheme.Schemas,
		},
	}
}

// document builds the format-native schema document of one version of a scheme
// and the last segment of its address.
func document(def model.Definition, format model.CredentialFormat) (body any, name string, err error) {
	if format == model.FormatMDoc {
		body, err = mdoc.FromScheme(def)
		return body, "doctype", err
	}
	body, err = sdjwtvc.FromScheme(def)
	return body, "type-metadata", err
}

// formatDocumentURI is the absolute, version-addressed URL of the
// format-native schema document for one (scheme, format) pair, with its
// "#integrity" suffix.
func (h *Handler) formatDocumentURI(def model.Definition, format model.CredentialFormat) string {
	body, name, err := document(def, format)
	if err != nil {
		return ""
	}
	integrity, err := sdjwtvc.Integrity(body)
	if err != nil {
		return ""
	}
	return h.baseURL + "/api/v1/schemes/" + def.Scheme.ID + "/" + def.Scheme.Version + "/" + name + "#integrity=" + integrity
}

// getDocument serves the document of one format at the exact version named in
// the path. An older version keeps its address and its contents.
func (h *Handler) getDocument(format model.CredentialFormat) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		definition, err := h.catalogue.Version(r.PathValue("id"), r.PathValue("version"))
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		body, _, err := document(definition, format)
		if err != nil {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, body)
	}
}

func (h *Handler) health(w http.ResponseWriter, r *http.Request) {
	health.Handler("", nil)(w, r)
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (h *Handler) openAPISpec(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml")
	_, _ = w.Write(h.spec)
}
