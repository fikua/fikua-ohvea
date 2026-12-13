// Package operatorauth protects the issuer's operator routes (create an
// offer, list issuance records, revoke): they accept only an access token of
// the operators' identity provider (Keycloak, realm ohvea) for this issuer,
// held by a member of the operators' group.
//
// The issuer is a resource server here (RFC 6750). The token comes from the
// issuer portal's backend; the browser never holds it.
package operatorauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jws"
	"github.com/lestrrat-go/jwx/v3/jwt"
)

// Config names what a token must carry.
type Config struct {
	// Issuer is the expected `iss`: the realm's URL.
	Issuer string
	// Audience is the expected `aud`: this issuer's base URL.
	Audience string
	// Group is the group the operator must belong to (claim `groups`).
	Group string
	// JWKSURL is where the realm publishes its keys.
	JWKSURL string
	// HTTPClient fetches the keys; nil means http.DefaultClient.
	HTTPClient *http.Client
}

// clockSkew is the tolerance on `exp`, `nbf` and `iat`.
const clockSkew = 30 * time.Second

// Operator is who called an operator route.
type Operator struct {
	// Subject is the token's `sub`: Keycloak's id of the user, not personal data.
	Subject string
}

type operatorKey struct{}

// NewContext returns ctx carrying op.
func NewContext(ctx context.Context, op Operator) context.Context {
	return context.WithValue(ctx, operatorKey{}, op)
}

// FromContext returns the operator a Guard let through.
func FromContext(ctx context.Context) (Operator, bool) {
	op, ok := ctx.Value(operatorKey{}).(Operator)
	return op, ok
}

// Guard checks the access token of every request to an operator route.
type Guard struct {
	cfg  Config
	keys *keySource
}

// New builds a Guard. It fetches the keys on the first request, not here:
// the issuer starts even when the identity provider is down.
func New(cfg Config) *Guard {
	client := cfg.HTTPClient
	if client == nil {
		client = http.DefaultClient
	}
	return &Guard{cfg: cfg, keys: newKeySource(cfg.JWKSURL, client)}
}

// Wrap lets a request reach next only with a valid operator token.
func (g *Guard) Wrap(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token, ok := bearer(r.Header.Get("Authorization"))
		if !ok {
			Refuse(w, errNoToken)
			return
		}
		op, err := g.Verify(r.Context(), token)
		if err != nil {
			Refuse(w, err)
			return
		}
		next(w, r.WithContext(NewContext(r.Context(), op)))
	}
}

// Closed refuses every request: the operator routes when no identity
// provider is configured. They never fall back to open.
func Closed(_ http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		writeError(w, http.StatusServiceUnavailable, "", "temporarily_unavailable", "Operator authentication is not configured")
	}
}

// refusal is a rejected token: the RFC 6750 §3.1 error code and status.
type refusal struct {
	status int
	code   string
	desc   string
}

func (e *refusal) Error() string { return e.code + ": " + e.desc }

var (
	errNoToken      = &refusal{http.StatusUnauthorized, "", "Bearer token required"}
	errInvalidToken = &refusal{http.StatusUnauthorized, "invalid_token", "Invalid access token"}
	errNotOperator  = &refusal{http.StatusForbidden, "insufficient_scope", "The user is not an issuer operator"}
	errKeys         = &refusal{http.StatusServiceUnavailable, "temporarily_unavailable", "The identity provider's keys are not available"}
)

// Verify checks an access token and returns its operator. Its error is
// for Refuse.
func (g *Guard) Verify(ctx context.Context, token string) (Operator, error) {
	kid, err := es256KeyID(token)
	if err != nil {
		return Operator{}, errInvalidToken
	}
	key, err := g.keys.key(ctx, kid)
	if errors.Is(err, errNoKeys) {
		return Operator{}, errKeys
	}
	if err != nil {
		return Operator{}, errInvalidToken
	}
	parsed, err := jwt.Parse([]byte(token),
		jwt.WithKey(jwa.ES256(), key),
		jwt.WithValidate(true),
		jwt.WithIssuer(g.cfg.Issuer),
		jwt.WithAudience(g.cfg.Audience),
		jwt.WithAcceptableSkew(clockSkew),
	)
	if err != nil {
		return Operator{}, errInvalidToken
	}
	// Keycloak types its access tokens in the payload; an ID token says "ID".
	var typ string
	if err := parsed.Get("typ", &typ); err != nil || typ != "Bearer" {
		return Operator{}, errInvalidToken
	}
	sub, _ := parsed.Subject()
	if sub == "" {
		return Operator{}, errInvalidToken
	}
	var groups []any
	if err := parsed.Get("groups", &groups); err != nil || !slices.Contains(groups, any(g.cfg.Group)) {
		return Operator{}, errNotOperator
	}
	return Operator{Subject: sub}, nil
}

// bearer reads an RFC 6750 §2.1 Authorization header.
func bearer(header string) (string, bool) {
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", false
	}
	token = strings.TrimSpace(token)
	return token, token != ""
}

// es256KeyID reads the header without verifying it: one signature, alg
// ES256 (the realm's only signing algorithm), and the key id.
func es256KeyID(token string) (string, error) {
	msg, err := jws.Parse([]byte(token))
	if err != nil || len(msg.Signatures()) != 1 {
		return "", errInvalidToken
	}
	headers := msg.Signatures()[0].ProtectedHeaders()
	alg, ok := headers.Algorithm()
	if !ok || alg != jwa.ES256() {
		return "", errInvalidToken
	}
	kid, ok := headers.KeyID()
	if !ok || kid == "" {
		return "", errInvalidToken
	}
	return kid, nil
}

// IsNotOperator tells whether Verify refused a valid token whose user is
// not in the operators' group.
func IsNotOperator(err error) bool { return errors.Is(err, errNotOperator) }

// ErrNoCredentials is the refusal of a request with neither a token nor a session.
var ErrNoCredentials error = errNoToken

// Refuse writes the RFC 6750 answer to err.
func Refuse(w http.ResponseWriter, err error) {
	var r *refusal
	if !errors.As(err, &r) {
		r = errInvalidToken
	}
	challenge := ""
	switch {
	case r.status == http.StatusServiceUnavailable:
	case r.code == "":
		challenge = "Bearer"
	default:
		challenge = `Bearer error="` + r.code + `"`
	}
	writeError(w, r.status, challenge, r.code, r.desc)
}

func writeError(w http.ResponseWriter, status int, challenge, code, desc string) {
	if challenge != "" {
		w.Header().Set("WWW-Authenticate", challenge)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if code == "" {
		code = "unauthorized"
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}
