package verifier

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"sync"

	"github.com/fikua/fikua-ohvea/internal/registration"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
)

// IntendedUses finds the registration certificate of an intended use of this
// Verifier.
type IntendedUses interface {
	Use(ctx context.Context, id string) (registration.Certificate, error)
}

// RegisteredService is one service of the register: the one that the access
// certificate of this Verifier names. All its requests are for that entity, so
// this Verifier is not an intermediary (ARF 3.0 RPI_01).
type RegisteredService struct {
	client                         *http.Client
	registrar, identifier, service string

	mu   sync.Mutex
	uses map[string]*registration.Source
}

// NewRegisteredService builds a RegisteredService from the register at
// registrar.
func NewRegisteredService(client *http.Client, registrar, identifier, service string) *RegisteredService {
	return &RegisteredService{client: client, registrar: registrar, identifier: identifier, service: service, uses: map[string]*registration.Source{}}
}

// Use returns the certificate of an intended use. id comes from this service's
// own configuration (scopes and clients), so the map has an end.
func (r *RegisteredService) Use(ctx context.Context, id string) (registration.Certificate, error) {
	r.mu.Lock()
	source, ok := r.uses[id]
	if !ok {
		source = registration.NewSource(r.client, r.registrar, r.identifier, r.service, id)
		r.uses[id] = source
	}
	r.mu.Unlock()
	cert, err := source.Get(ctx)
	if err != nil {
		return registration.Certificate{}, err
	}
	if cert.Subject != r.identifier || cert.IntendedUse != id {
		return registration.Certificate{}, fmt.Errorf("the registrar gave the certificate of %s, %s", cert.Subject, cert.IntendedUse)
	}
	return cert, nil
}

// WithRegistration makes this Verifier ask only for what is registered: each
// session names an intended use, and each request has its certificate (ARF 3.0
// RPRC_19 to 21).
func (s *Service) WithRegistration(uses IntendedUses) *Service {
	s.uses = uses
	return s
}

// registeredUse returns the certificate of the intended use of a session; nil
// for a Verifier without registration.
func (s *Service) registeredUse(ctx context.Context, id string) (*registration.Certificate, error) {
	if s.uses == nil {
		return nil, nil
	}
	if id == "" {
		return nil, oauth2.BadRequest(oauth2.InvalidRequest, "intended_use is required")
	}
	cert, err := s.uses.Use(ctx, id)
	if errors.Is(err, registration.ErrNotRegistered) {
		return nil, oauth2.BadRequest(oauth2.InvalidRequest, "The intended use is not registered")
	}
	if err != nil {
		// Without the certificate the wallet cannot tell the person what the
		// data is for: no request is made.
		slog.ErrorContext(ctx, "no registration certificate", "error.type", "registration.unavailable", "error.message", err.Error())
		return nil, &oauth2.Exception{HTTPStatus: http.StatusServiceUnavailable, Err: oauth2.Error{Code: oauth2.InvalidRequest, Description: "The registration of this service cannot be read now"}}
	}
	return &cert, nil
}

// registeredCredentials asks for everything that an intended use has.
func registeredCredentials(cert registration.Certificate) ([]session.DCQLCredentialQuery, error) {
	var out []session.DCQLCredentialQuery
	for i, c := range cert.Credentials {
		query := session.DCQLCredentialQuery{ID: fmt.Sprintf("credential_%d", i+1), Format: c.Format}
		if c.Format == FormatMsoMdoc {
			query.Meta = &session.DCQLMeta{DoctypeValue: c.Meta.DoctypeValue}
		} else {
			query.Meta = &session.DCQLMeta{VCTValues: c.Meta.VCTValues}
		}
		for _, claim := range c.Claim {
			path, ok := textPath(claim.Path)
			if !ok {
				return nil, oauth2.BadRequest(oauth2.InvalidRequest, fmt.Sprintf("The intended use %s has the claim %v, which this verifier cannot ask for", cert.IntendedUse, claim.Path))
			}
			query.Claims = append(query.Claims, session.DCQLClaimQuery{Path: path})
		}
		out = append(out, query)
	}
	return out, nil
}

// checkRegistered refuses a query for something that the intended use does not
// have (ARF 3.0 RPRC_21, Reg_10a). A registered object includes its members.
func checkRegistered(query session.DCQLQuery, cert registration.Certificate) error {
	for _, asked := range query.Credentials {
		var types []string
		if asked.Meta != nil {
			types = asked.Meta.VCTValues
			if asked.Meta.DoctypeValue != "" {
				types = []string{asked.Meta.DoctypeValue}
			}
		}
		allowed := func(path []string) bool {
			return slices.ContainsFunc(cert.Credentials, func(c registration.Credential) bool {
				if c.Format != asked.Format || !containsAll(c.Types(), types) {
					return false
				}
				return path == nil || slices.ContainsFunc(c.Claim, func(claim struct {
					Path []any `json:"path"`
				}) bool {
					registered, ok := textPath(claim.Path)
					return ok && len(registered) <= len(path) && slices.Equal(registered, path[:len(registered)])
				})
			})
		}
		if len(types) == 0 || !allowed(nil) {
			return oauth2.BadRequest(oauth2.InvalidRequest, fmt.Sprintf("The intended use %s has no credential %v", cert.IntendedUse, types))
		}
		for _, claim := range asked.Claims {
			if !allowed(claim.Path) {
				return oauth2.BadRequest(oauth2.InvalidRequest, fmt.Sprintf("The intended use %s does not have the claim %v", cert.IntendedUse, claim.Path))
			}
		}
	}
	return nil
}

func containsAll(list, wanted []string) bool {
	for _, w := range wanted {
		if !slices.Contains(list, w) {
			return false
		}
	}
	return true
}

// textPath is a path without the null steps at its end: every element of a list
// is the whole list. ok is false for a path with another step that is not a
// text: without it, the path would be of more data than the registered one.
func textPath(path []any) (out []string, ok bool) {
	for len(path) > 0 && path[len(path)-1] == nil {
		path = path[:len(path)-1]
	}
	for _, step := range path {
		text, isText := step.(string)
		if !isText {
			return nil, false
		}
		out = append(out, text)
	}
	return out, len(out) > 0
}

// verifierInfoOf is the verifier_info of a request (ETSI TS 119 472-2,
// OIDFVP-HAIP-COMMON-REQ-RO-01 to 16): the data of the register and the
// certificate that proves it.
func verifierInfoOf(cert *registration.Certificate) []verifierInfo {
	if cert == nil {
		return nil
	}
	return []verifierInfo{
		{Format: "registrar_dataset", Data: map[string]any{
			"identifier": cert.Subject, "srvDescription": registration.Dataset(cert.Description()), "registryURI": cert.RegistryURI,
			"intendedUseIdentifier": cert.IntendedUse, "purpose": registration.Dataset(cert.Purpose), "policyURI": cert.Privacy,
		}},
		{Format: "registration_cert", Data: cert.Encoded()},
	}
}

type verifierInfo struct {
	Format string `json:"format"`
	Data   any    `json:"data"`
}
