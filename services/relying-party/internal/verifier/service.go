// Package verifier implements this service's OID4VP 1.0 Final Verifier
// role: creating a verification session, serving its signed Authorization
// Request (JAR, RFC 9101), receiving and verifying the wallet's VP Token,
// and answering the frontend's result poll.
//
// Ported from the Java fikua-verifier module's VerificationService, with
// its profile machinery removed. That service could switch protocol
// profiles at runtime out of a Postgres-backed ProfileStore; this one is
// HAIP-fixed and configured from env vars only — DCQL as the only query
// language, direct_post or direct_post.jwt as the only response modes,
// ES256 everywhere, and vp_formats_supported always published in
// client_metadata. A profile abstraction with exactly one profile in it is
// a lookup that can only return one answer.
package verifier

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/fikua/fikua-ohvea/internal/accesscert"
	"github.com/fikua/fikua-ohvea/internal/statuslistcheck"
	"github.com/fikua/fikua-ohvea/internal/trust"
	fikuacrypto "github.com/fikua/fikua-ohvea/services/relying-party/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/mdocverify"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/sdjwtverify"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
)

// APIPrefix is where this Verifier's wallet- and frontend-facing endpoints
// live, matching the Java verifier's paths exactly so an existing wallet
// deep link or frontend poll keeps working across the port.
const APIPrefix = "/oid4vp/v1"

// Credential format identifiers (OID4VP 1.0 Final Appendix B).
const (
	FormatSDJWTVC = "dc+sd-jwt"
	FormatMsoMdoc = "mso_mdoc"
)

// ResponseTypeVPToken is the only response_type OID4VP §5.2 defines.
const ResponseTypeVPToken = "vp_token"

// JARType is the JOSE `typ` of a signed Authorization Request Object (RFC
// 9101 §4), and the media type it must be served with — see
// httpapi's request handler, which had been serving application/json.
const JARType = "oauth-authz-req+jwt"

// Response modes (OID4VP §8.2). direct_post.jwt additionally encrypts the
// response to the Verifier's own key (HAIP §5).
const (
	ResponseModeDirectPost    = "direct_post"
	ResponseModeDirectPostJWT = "direct_post.jwt"
)

// requestObjectTTL is how long a Request Object's own `exp` allows it to be
// accepted by a wallet. Deliberately the same as the session TTL it is
// carried by (session.verificationSessionTTL, 5 minutes) — a Request Object
// outliving its session would only fail later and less clearly.
const requestObjectTTL = 5 * time.Minute

// maxWalletNonce is far above any real nonce: this Verifier signs what it gets.
const maxWalletNonce = 512

// Service implements the Verifier's four operations. Mirrors
// internal/authz.Service's shape: a struct of injected dependencies and one
// method per endpoint, with no HTTP types crossing the boundary.
type Service struct {
	baseURL    string
	signingKey *accesscert.Key
	sessions   *session.Store
	// responseMode is fixed per deployment rather than per session. HAIP
	// §5 mandates encrypted responses, so direct_post.jwt is the intended
	// value; plain direct_post stays reachable for interop debugging
	// against wallets that cannot encrypt yet.
	responseMode string
	issuers      IssuerFinder
	revocation   *trust.Revocation
	uses         IntendedUses // nil: no registration (tests, local runs)
}

// IssuerFinder finds the provider of a presented credential in the trusted
// list of its type (trust.Lists). An error refuses the credential.
type IssuerFinder interface {
	FindIssuer(ctx context.Context, credentialType string, chain []*x509.Certificate) (trust.Provider, error)
}

// NewService builds a Service. baseURL is this Verifier's own externally
// visible origin — its host becomes the client_id wallets check the
// Request Object's certificate against, and it prefixes the request_uri and
// response_uri wallets call back on. signingKey signs the Request Object
// (the key of the Verifier's access certificate, see accesscert.Load). A
// response-encryption key is no longer a Service-level dependency: OID4VP
// §8.3 / HAIP §5.5 require a fresh one per Authorization Request, so
// CreateSession generates one per session instead (see
// session.VerificationSession.EncryptionKey) — a single key reused across
// every session's client_metadata failed OIDF's
// VP1FinalCheckEncryptionKeyNotReused. issuers says which credential issuers
// are trusted.
func NewService(baseURL string, signingKey *accesscert.Key, sessions *session.Store, responseMode string, issuers IssuerFinder) *Service {
	if responseMode == "" {
		responseMode = ResponseModeDirectPostJWT
	}
	return &Service{
		baseURL:      baseURL,
		signingKey:   signingKey,
		sessions:     sessions,
		responseMode: responseMode,
		issuers:      issuers,
		revocation:   trust.NewRevocation(),
	}
}

// CredentialRequest is one credential the frontend wants requested: its own
// DCQL credential-query ID, a credential type (the SD-JWT VC `vct` or the
// mdoc docType), the claims to request, and which format to request them
// in.
//
// A claim of an SD-JWT VC that is inside an object is named with dots:
// "address.locality".
type CredentialRequest struct {
	ID             string
	CredentialType string
	Claims         []string
	Format         string
	// Namespace of the claims of an mdoc. Empty: the one of its type.
	Namespace string
	// TrustedAuthorities limits the issuers, on top of the trusted lists.
	TrustedAuthorities []session.DCQLTrustedAuthority
}

// CreateSessionRequest is what the frontend asks for: one or more
// credentials to request together in a single presentation. A
// single-element Credentials is the common case (e.g. a bare PID request);
// more than one means every credential listed is required in the same
// presentation — this Verifier has no notion of alternative/optional
// credential choices, so there is exactly one DCQLCredentialSet option
// naming all of them (see buildDCQLQuery).
type CreateSessionRequest struct {
	// IntendedUse is the registered use that the data is for. Credentials may
	// be empty then: the whole use is asked for.
	IntendedUse string
	Credentials []CredentialRequest
	// SamePerson names the claims that every credential has to have with the
	// same value. Empty: being presented together is enough.
	SamePerson []string
	// Internal: the outcome is read in process only (the OpenID Connect
	// bridge). See session.VerificationSession.Internal.
	Internal bool
	// RedirectURI is the page of the client where the person comes back, for
	// a presentation on the same device. Empty for one on another device.
	RedirectURI string
}

// CreateSessionResult is what the frontend gets back — everything it needs
// to render a QR code and start polling.
type CreateSessionResult struct {
	SessionID  string
	RequestURI string
	ClientID   string
	State      string
	// ResultToken is the secret the creator sends to read the verified
	// claims (GetResult). The session id is in the QR code; this token is
	// not. Empty for an internal session, whose claims only this process
	// reads.
	ResultToken string
}

// CreateSession builds a verification session: a fresh state and nonce, a
// DCQL query for the requested claims, and the signed Authorization Request
// the wallet will fetch from RequestURI.
func (s *Service) CreateSession(ctx context.Context, req CreateSessionRequest) (CreateSessionResult, error) {
	use, err := s.registeredUse(ctx, req.IntendedUse)
	if err != nil {
		return CreateSessionResult{}, err
	}
	if len(req.Credentials) == 0 && use == nil {
		return CreateSessionResult{}, fmt.Errorf("verifier: CreateSession requires at least one credential")
	}

	for _, credential := range req.Credentials {
		for _, name := range credential.Claims {
			if IsMdocFormat(credential.Format) {
				continue
			}
			path := strings.Split(name, ".")
			if slices.Contains(path, "") {
				return CreateSessionResult{}, oauth2.BadRequest(oauth2.InvalidRequest, "A requested claim has an empty name")
			}
			if path[0] == "cnf" || path[0] == "status" {
				// The key of the holder and the entry in the status list are
				// unique to the credential, and say nothing of the person.
				return CreateSessionResult{}, oauth2.BadRequest(oauth2.InvalidRequest, "The claim "+path[0]+" is for this verifier only")
			}
		}
		if err := checkAuthoritiesQuery(credential.TrustedAuthorities); err != nil {
			return CreateSessionResult{}, err
		}
	}

	if err := checkSamePersonQuery(req); err != nil {
		return CreateSessionResult{}, err
	}

	if req.RedirectURI != "" {
		// The bridge builds its own address; a client of the API sends it.
		if err := checkRedirectURI(req.RedirectURI); err != nil && !req.Internal {
			return CreateSessionResult{}, err
		}
	}

	sessionID := session.RandomToken(16)
	state := session.RandomToken(32)
	nonce := session.RandomToken(32)
	resultToken := ""
	if !req.Internal {
		resultToken = session.RandomToken(32)
	}

	dcql := buildDCQLQuery(req.Credentials)
	if use != nil && len(req.Credentials) == 0 {
		all, err := registeredCredentials(*use)
		if err != nil {
			return CreateSessionResult{}, err
		}
		dcql = allOf(all)
	}
	if use != nil {
		if err := checkRegistered(dcql, *use); err != nil {
			return CreateSessionResult{}, err
		}
	}
	clientID, err := s.clientID()
	if err != nil {
		return CreateSessionResult{}, err
	}

	var encryptionKey *fikuacrypto.ResponseEncryptionKey
	if s.responseMode == ResponseModeDirectPostJWT {
		// Fresh per session — see NewService's doc comment on why this
		// can no longer live on the Service itself.
		encryptionKey, err = fikuacrypto.GenerateResponseEncryptionKey()
		if err != nil {
			return CreateSessionResult{}, err
		}
	}
	clientMetadata, err := s.buildClientMetadata(dcql, encryptionKey)
	if err != nil {
		return CreateSessionResult{}, err
	}
	responseURI := s.baseURL + APIPrefix + "/response"

	requestJWT, err := s.signRequestObject(authorizationRequest{
		ResponseType:   ResponseTypeVPToken,
		ClientID:       clientID,
		ResponseMode:   s.responseMode,
		ResponseURI:    responseURI,
		Nonce:          nonce,
		State:          state,
		DCQLQuery:      dcql,
		ClientMetadata: clientMetadata,
		VerifierInfo:   verifierInfoOf(use),
		// OID4VP §5.10: a signed request addressed to a wallet that has no
		// pre-registered relationship with this Verifier uses the SIOPv2
		// audience value. `iss` is the client_id, as RFC 9101 §4 requires
		// of a request object the client itself signs.
		Audience: "https://self-issued.me/v2",
		Issuer:   clientID,
	})
	if err != nil {
		return CreateSessionResult{}, err
	}

	s.sessions.StoreVerification(session.VerificationSession{
		SessionID:     sessionID,
		State:         state,
		Nonce:         nonce,
		DCQLQuery:     dcql,
		ResponseMode:  s.responseMode,
		ClientID:      clientID,
		ResponseURI:   responseURI,
		RequestJWT:    requestJWT,
		EncryptionKey: encryptionKey,
		Internal:      req.Internal,
		SamePerson:    req.SamePerson,
		ResultToken:   resultToken,
		RedirectURI:   req.RedirectURI,
		Status:        "pending",
	})

	return CreateSessionResult{
		SessionID:   sessionID,
		RequestURI:  s.RequestURI(sessionID),
		ClientID:    clientID,
		State:       state,
		ResultToken: resultToken,
	}, nil
}

// GetRequestObject returns the signed Request Object (JAR) for sessionID,
// marking the session as request_sent. The caller must serve it as
// application/oauth-authz-req+jwt (JARType) — RFC 9101 §10.8 and OID4VP
// §5.10 both require it, and a wallet that content-negotiates will reject
// application/json. walletNonce is the nonce of the wallet, or "" when it sent
// none.
func (s *Service) GetRequestObject(sessionID, walletNonce string) (string, error) {
	if len(walletNonce) > maxWalletNonce {
		return "", oauth2.BadRequest(oauth2.InvalidRequest, "wallet_nonce is too long")
	}
	v, ok := s.sessions.FindVerification(sessionID)
	if !ok {
		return "", oauth2.NotFound(oauth2.InvalidRequest, "Session not found or expired")
	}
	requestJWT := v.RequestJWT
	if walletNonce != "" {
		var err error
		if requestJWT, err = s.withWalletNonce(requestJWT, walletNonce); err != nil {
			return "", err
		}
	}
	s.sessions.UpdateVerificationStatus(sessionID, "request_sent")
	return requestJWT, nil
}

// ResponseRequest is a wallet's POST to /oid4vp/v1/response. Exactly one of
// two shapes arrives: Response set (direct_post.jwt — everything else is
// inside the JWE), or VPToken plus State (plain direct_post).
type ResponseRequest struct {
	VPToken  string
	State    string
	Response string
}

// Result is the outcome of a verification, shaped for the JSON the Java
// verifier's VerificationResult record produced — the frontend polling
// /result/{id} reads these exact field names.
type Result struct {
	Status string `json:"status"`
	// Claims has those of every credential together. When two credentials have
	// the same claim, it is the one of the first credential of the request.
	Claims map[string]any `json:"claims,omitempty"`
	// Credentials has the claims of each credential by its id, only when more
	// than one was asked for.
	Credentials map[string]map[string]any `json:"credentials,omitempty"`
	// SamePersonBy is how the credentials are known to be of one person.
	SamePersonBy     string `json:"same_person_by,omitempty"`
	Error            string `json:"error,omitempty"`
	ErrorDescription string `json:"error_description,omitempty"`
}

// Result status values.
const (
	StatusSuccess = "success"
	StatusError   = "error"
)

// successResult says what was verified. With more than one credential, it says
// also what each one says and how they are known to be of the same person.
func successResult(v session.VerificationSession, claims map[string]map[string]any) Result {
	result := Result{Status: StatusSuccess, Claims: map[string]any{}}
	for _, cred := range slices.Backward(v.DCQLQuery.Credentials) {
		maps.Copy(result.Claims, claims[cred.ID])
	}
	if len(v.DCQLQuery.Credentials) > 1 {
		result.Credentials = claims
		result.SamePersonBy = samePersonBy(v)
	}
	return result
}

func errorResult(code, description string) Result {
	return Result{Status: StatusError, Error: code, ErrorDescription: description}
}

// HandleResponse verifies a wallet's VP Token and records the outcome
// against its session. It returns the result, plus the session it belonged
// to (empty when the state could not be resolved at all) so the caller can
// build the same-device redirect_uri OID4VP §8.2 expects.
//
// Note the two-layer error model this keeps from the Java original: a
// failed *verification* is a recorded, polled-for outcome (the frontend
// must be able to show "that presentation was rejected, and why"), while a
// malformed *request* — no state, no vp_token — is a plain protocol error
// that never touches a session.
func (s *Service) HandleResponse(ctx context.Context, req ResponseRequest) (Result, session.VerificationSession, error) {
	var rawVPToken any = req.VPToken
	state := req.State
	var v session.VerificationSession

	if req.Response != "" {
		// direct_post.jwt: state and vp_token are inside the JWE. The
		// session — and so its own response-encryption private key — has
		// to be found first, via the kid the JWE names, since a single
		// shared key would fail OID4VP §8.3/HAIP §5.5's "fresh key per
		// Authorization Request" (see session.VerificationSession.
		// EncryptionKey's doc comment).
		kid, err := fikuacrypto.PeekResponseEncryptionKID(req.Response)
		if err != nil {
			return errorResult("invalid_request", err.Error()), session.VerificationSession{}, nil
		}
		found, ok := s.sessions.FindVerificationByEncryptionKID(kid)
		if !ok {
			return errorResult("invalid_request", "Unknown or expired encryption key"), session.VerificationSession{}, nil
		}
		v = found

		decrypted, err := decryptResponse(v.EncryptionKey, req.Response)
		if err != nil {
			return errorResult("invalid_request", err.Error()), session.VerificationSession{}, nil
		}
		rawVPToken, state = decrypted.vpToken, decrypted.state
		if state == "" || allVPTokens(parseVPToken(rawVPToken), v.DCQLQuery) == nil {
			return errorResult("invalid_request", "Decrypted response is missing state or vp_token"), session.VerificationSession{}, nil
		}
		if state != v.State {
			return errorResult("invalid_request", "Decrypted state does not match this encryption key's session"), session.VerificationSession{}, nil
		}
	} else {
		if state == "" {
			return Result{}, session.VerificationSession{}, oauth2.BadRequest(oauth2.InvalidRequest, "Missing state parameter")
		}
		if req.VPToken == "" {
			return Result{}, session.VerificationSession{}, oauth2.BadRequest(oauth2.InvalidRequest, "Missing vp_token or response parameter")
		}
		found, ok := s.sessions.FindVerificationByState(state)
		if !ok {
			return errorResult("invalid_request", "Unknown or expired state parameter"), session.VerificationSession{}, nil
		}
		v = found
	}

	// One Authorization Request, one response. A second one must not replace
	// the outcome already recorded (OIDF
	// oid4vp-1final-verifier-replay-response).
	alreadyAnswered := errorResult("invalid_request", "This session already received a response")
	if v.HasOutcome() {
		return alreadyAnswered, session.VerificationSession{}, nil
	}

	vpTokens := allVPTokens(parseVPToken(rawVPToken), v.DCQLQuery)
	claims, err := s.verifyPresentations(ctx, v, vpTokens)
	if err != nil {
		if _, counted := s.sessions.UpdateVerificationResult(v.SessionID, "failed", nil, "", err.Error()); !counted {
			return alreadyAnswered, session.VerificationSession{}, nil
		}
		return errorResult("invalid_presentation", err.Error()), v, nil
	}

	// Two responses at the same time both arrive here: the first one counts.
	responseCode, counted := s.sessions.UpdateVerificationResult(v.SessionID, "verified", claims, session.RandomToken(16), "")
	if !counted {
		return alreadyAnswered, session.VerificationSession{}, nil
	}
	v.ResponseCode = responseCode
	return successResult(v, claims), v, nil
}

// verifyPresentations verifies every credential in the session's DCQL
// query against its matching entry in vpTokens (keyed by
// DCQLCredentialQuery.ID — see allVPTokens), then that they are of the same
// person (checkSamePerson). A single failure fails the whole presentation:
// this Verifier has no notion of a partially-successful multi-credential
// response.
func (s *Service) verifyPresentations(ctx context.Context, v session.VerificationSession, vpTokens map[string]string) (map[string]map[string]any, error) {
	claims := make(map[string]map[string]any, len(v.DCQLQuery.Credentials))

	for _, cred := range v.DCQLQuery.Credentials {
		vpToken, ok := vpTokens[cred.ID]
		if !ok || vpToken == "" {
			return nil, fmt.Errorf("not exactly one presentation for the requested credential %q", cred.ID)
		}
		credClaims, err := s.verifyPresentation(ctx, v, cred, vpToken)
		if err != nil {
			return nil, fmt.Errorf("credential %q: %w", cred.ID, err)
		}
		claims[cred.ID] = credClaims
	}

	if err := checkSamePerson(v, claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// verifyPresentation dispatches to the format-specific verifier for one
// credential, requires its issuer to be in the trusted list of its type (ARF
// 3.0 OIA_12 to OIA_15) with a certificate that is not revoked, then — for a credential that carries one — checks
// the presented credential's own Token Status List reference. HAIP §7 point
// 2.2.2.2 requires this fetch actually happen, not just that the
// presentation's signatures check out; a revoked credential's signature is
// still valid, that's the whole reason a separate status check exists. The
// format and docType come off cred, the session's own stored DCQL query
// for this credential ID, never off the response: a wallet must answer the
// question that was asked, not pick the format whose verification it
// prefers.
// The claims it returns are the requested ones and no other. The key of the
// holder does not leave this package: it is a unique element of the
// credential (ARF 3.0 OIA_16).
//
// Both formats answer the same questions: is it the type asked for, is its
// issuer trusted and not revoked, and is the credential itself not revoked.
func (s *Service) verifyPresentation(ctx context.Context, v session.VerificationSession, cred session.DCQLCredentialQuery, vpToken string) (map[string]any, error) {
	if cred.Format == FormatMsoMdoc {
		var thumbprint []byte
		if v.ResponseMode == ResponseModeDirectPostJWT {
			// OID4VP §B.2.6: the handover binds to the response-encryption
			// key only when the response was actually encrypted. Passing it
			// for an unencrypted response would fail every signature.
			var err error
			thumbprint, err = v.EncryptionKey.ThumbprintSHA256()
			if err != nil {
				return nil, err
			}
		}
		docType := ""
		if cred.Meta != nil {
			docType = cred.Meta.DoctypeValue
		}
		var issuer trust.Provider
		var signer []*x509.Certificate
		checkIssuer := func(chain []*x509.Certificate) (err error) {
			signer = chain
			issuer, err = s.checkIssuer(ctx, cred, docType, chain)
			return err
		}
		result, err := mdocverify.Verify(vpToken, docType, v.ClientID, v.Nonce, thumbprint, v.ResponseURI, checkIssuer)
		if err != nil {
			return nil, err
		}
		if err := checkStatus(ctx, result.Status, result.ShortLived, issuer, mdocStatusCheck(signer)); err != nil {
			return nil, err
		}
		return result.Select(claimPaths(cred))
	}

	result, verifyErr := sdjwtverify.VerifyWithStatus(vpToken, v.ClientID, v.Nonce)
	// The credential must be the type that was asked for (DCQL vct_values),
	// as the mdoc path checks its docType: a valid credential of another
	// type is not an answer (OID4VP 1.0 §6.4.1).
	if verifyErr == nil {
		verifyErr = checkVCT(cred, result.VCT)
	}
	var issuer trust.Provider
	if verifyErr == nil {
		issuer, verifyErr = s.checkIssuer(ctx, cred, result.VCT, result.IssuerChain)
	}
	// The status list fetch runs even when verifyErr is set: HAIP §7 point
	// 2.2.2.2 requires the Verifier check revocation status regardless of
	// whether the presentation is otherwise accepted (confirmed against
	// OIDF's invalid-signature/-KB-JWT-signature/-sd_hash conformance
	// tests, which all still require the fetch). status itself is read
	// off the issuer JWT's payload without waiting on its signature — see
	// sdjwtverify.unverifiedStatusClaim's doc comment on why that's safe.
	// Without a trusted issuer, issuer names no signer and the answer is
	// not used.
	if err := checkStatus(ctx, result.Status, result.ShortLived, issuer, checkSDJWTStatus); err != nil && verifyErr == nil {
		verifyErr = err
	}
	if verifyErr != nil {
		return nil, verifyErr
	}
	return sdjwtverify.Select(result.Claims, claimPaths(cred))
}

func claimPaths(cred session.DCQLCredentialQuery) [][]string {
	paths := make([][]string, 0, len(cred.Claims))
	for _, claim := range cred.Claims {
		paths = append(paths, claim.Path)
	}
	return paths
}

// checkIssuer requires the issuer to be one the query asked for, to be in the
// trusted list of the credential type, and to have a certificate that is not
// revoked.
func (s *Service) checkIssuer(ctx context.Context, cred session.DCQLCredentialQuery, credentialType string, chain []*x509.Certificate) (trust.Provider, error) {
	issuer, err := s.issuers.FindIssuer(ctx, credentialType, chain)
	if err != nil {
		return trust.Provider{}, err
	}
	if err := checkAuthorities(cred, issuer, chain); err != nil {
		return issuer, err
	}
	err = s.revocation.Check(ctx, issuer, chain)
	if errors.Is(err, trust.ErrRevoked) {
		return issuer, errors.New("the issuer certificate is revoked")
	}
	if err != nil {
		refusal := errors.New("the revocation of the issuer certificate cannot be checked")
		// The detail has addresses and network errors: for the operator, not
		// for the wallet.
		slog.WarnContext(ctx, refusal.Error(), "error.type", "issuer_revocation_unavailable", "error.message", err.Error())
		return issuer, refusal
	}
	return issuer, nil
}

// checkStatus checks the credential in the status list it names. This is the
// policy for a credential without reliable status (ARF 3.0 VCR_13, VCR_14):
//   - no status, and valid for 24 hours or less: accepted. It expires before
//     a revocation would arrive (VCR_01, VCR_01b).
//   - no status, and valid for longer: refused. Its issuer had to give one, and
//     nobody can say whether it is revoked.
//   - a status that cannot be read, or a mechanism that is not known: refused.
//
// An mdoc can name a status list or an identifier list (VCR_12); an SD-JWT VC, a
// status list.
//
// The issuers of the conformance tests are not bound by the second point, and
// their lists are read each time.
func checkStatus(ctx context.Context, status map[string]any, shortLived bool, issuer trust.Provider, check statusCheck) error {
	if status == nil {
		if shortLived || issuer.ForTests() {
			return nil
		}
		return errors.New("the credential has no status and is valid for more than 24 hours: it cannot be known whether it is revoked")
	}
	return check(ctx, status, issuer)
}

type statusCheck func(ctx context.Context, status map[string]any, issuer trust.Provider) error

// mdocStatusCheck is the check for an MSO that signer signed.
func mdocStatusCheck(signer []*x509.Certificate) statusCheck {
	return func(ctx context.Context, status map[string]any, issuer trust.Provider) error {
		return statuslistcheck.CheckMdoc(ctx, status, issuer.ForTests(), func(certificate *x509.Certificate) statuslistcheck.SignerCheck {
			return issuer.MdocStatusSigner(signer, certificate)
		})
	}
}

func checkSDJWTStatus(ctx context.Context, status map[string]any, issuer trust.Provider) error {
	ref, ok := statuslistcheck.ParseRef(status)
	if !ok {
		return errors.New("the status claim of the credential has no valid status_list")
	}
	if issuer.ForTests() {
		return statuslistcheck.CheckValidNow(ctx, ref, issuer.CheckStatusSigner)
	}
	return statuslistcheck.CheckValid(ctx, ref, issuer.CheckStatusSigner)
}

// checkVCT refuses a credential whose vct is not one the query asked for.
func checkVCT(cred session.DCQLCredentialQuery, vct string) error {
	if cred.Meta == nil || len(cred.Meta.VCTValues) == 0 {
		return nil
	}
	for _, want := range cred.Meta.VCTValues {
		if vct == want {
			return nil
		}
	}
	return fmt.Errorf("credential vct %q is not one of the requested %v", vct, cred.Meta.VCTValues)
}

// decryptedResponse is the plaintext of a direct_post.jwt JWE. vpToken is
// left as decoded JSON (string, or object keyed by DCQL credential id per
// OID4VP §8.1) rather than flattened here — allVPTokens is the one place
// that shape gets resolved, shared with the plain direct_post path.
type decryptedResponse struct {
	vpToken any
	state   string
}

func decryptResponse(key *fikuacrypto.ResponseEncryptionKey, jwe string) (decryptedResponse, error) {
	plaintext, err := key.Decrypt(jwe)
	if err != nil {
		return decryptedResponse{}, fmt.Errorf("failed to decrypt response: %w", err)
	}
	var payload struct {
		VPToken any    `json:"vp_token"`
		State   string `json:"state"`
	}
	if err := json.Unmarshal(plaintext, &payload); err != nil {
		return decryptedResponse{}, fmt.Errorf("decrypted response is not JSON: %w", err)
	}
	return decryptedResponse{vpToken: payload.VPToken, state: payload.State}, nil
}

// parseVPToken normalizes a vp_token into the shape allVPTokens expects.
// The plain direct_post path hands this a raw form-field string, which is
// either a single presentation on its own (single-credential, no object
// wrapper) or a JSON-encoded {credential_id: [...]} object (OID4VP §8.1,
// multi-credential) — form fields have no native JSON type, so a
// multi-credential wallet must serialize it. The direct_post.jwt path
// hands this an already-decoded any (string or map, see decryptResponse)
// and gets it back unchanged.
func parseVPToken(raw any) any {
	s, ok := raw.(string)
	if !ok {
		return raw
	}
	var decoded any
	if err := json.Unmarshal([]byte(s), &decoded); err == nil {
		if _, isObject := decoded.(map[string]any); isObject {
			return decoded
		}
	}
	return s
}

// allVPTokens resolves the several shapes vp_token takes into a map keyed
// by DCQL credential-query ID. OID4VP §8.1 makes it an object keyed by
// DCQL credential id whose values are arrays when more than one credential
// was requested (or, per some wallets, even for exactly one); a bare
// string is a single-credential response from a wallet that skips the
// object wrapper entirely. When raw is a bare string, it is attributed to
// query.Credentials[0].ID — correct only for a single-credential session,
// which is the only shape a bare-string wallet response can mean anyway
// (a wallet has no way to name a credential ID without the object form).
func allVPTokens(raw any, query session.DCQLQuery) map[string]string {
	switch v := raw.(type) {
	case string:
		if v == "" || len(query.Credentials) == 0 {
			return nil
		}
		return map[string]string{query.Credentials[0].ID: v}
	case map[string]any:
		tokens := make(map[string]string, len(v))
		for id, value := range v {
			if token := onlyOne(value); token != "" {
				tokens[id] = token
			}
		}
		return tokens
	}
	return nil
}

// onlyOne unwraps a vp_token entry's value — a bare string, or (per OID4VP
// §8.1) an array of strings. This Verifier never asks for more than one
// instance of a credential (DCQL multiple), so it takes no answer with
// another number.
func onlyOne(raw any) string {
	switch v := raw.(type) {
	case string:
		return v
	case []any:
		if len(v) == 1 {
			token, _ := v[0].(string)
			return token
		}
	}
	return ""
}

// GetResult answers the frontend's poll for a session's outcome. A session
// that exists but has not been presented to yet is reported as a "pending"
// error rather than a success with no claims — the frontend must be able to
// tell "not yet" from "done, and empty".
//
// The session id is in the QR code, so anyone who saw it can poll. The
// claims go only to the caller that sends the session's ResultToken (the
// session's creator); everyone else gets the status only. An internal
// session has no ResultToken: the bridge reads its claims in process.
func (s *Service) GetResult(sessionID, resultToken string) (Result, error) {
	v, ok := s.sessions.FindVerification(sessionID)
	if !ok {
		return Result{}, oauth2.NotFound("not_found", "Session not found")
	}
	if v.AwaitsReturn() {
		return errorResult("pending", "The person has not returned to the browser that started the session"), nil
	}
	switch v.Status {
	case "verified":
		if !resultTokenMatches(v.ResultToken, resultToken) {
			return Result{Status: StatusSuccess}, nil
		}
		return successResult(v, v.VerifiedClaims), nil
	case "failed":
		return errorResult("verification_failed", v.Error), nil
	default:
		return errorResult("pending", "Verification not yet completed"), nil
	}
}

// resultTokenMatches compares in constant time. An empty expected token
// (an internal session) never matches.
func resultTokenMatches(expected, got string) bool {
	return expected != "" && subtle.ConstantTimeCompare([]byte(expected), []byte(got)) == 1
}

// checkRedirectURI accepts an https address without fragment, and http only on
// this machine. The code goes in its query.
func checkRedirectURI(raw string) error {
	u, err := url.Parse(raw)
	local := err == nil && u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "https" && !local) {
		return oauth2.BadRequest(oauth2.InvalidRequest, "redirect_uri must be an https address without a fragment")
	}
	return nil
}

// ReturnURI is where the wallet sends the person of a same-device session: the
// page of its creator, with the response code (OID4VP §8.2, §14.2).
func ReturnURI(v session.VerificationSession) string {
	u, err := url.Parse(v.RedirectURI)
	if err != nil {
		return "" // cannot happen: checkRedirectURI parsed it
	}
	q := u.Query()
	q.Set("response_code", v.ResponseCode)
	u.RawQuery = q.Encode()
	return u.String()
}

// ConfirmClientReturn is the client of the API that says that the person came
// back with code. The client has to look for the session in the browser of that
// person first: that is what stops a presentation made by somebody else.
func (s *Service) ConfirmClientReturn(sessionID, resultToken, code string) {
	if v, ok := s.sessions.FindVerification(sessionID); ok && resultTokenMatches(v.ResultToken, resultToken) {
		s.sessions.ConfirmReturn(sessionID, code)
	}
}

// ConfirmReturn is ConfirmClientReturn for the bridge, in process.
func (s *Service) ConfirmReturn(sessionID, code string) bool {
	return s.sessions.ConfirmReturn(sessionID, code)
}

// RefuseReturn deletes the session when code is the right one, because the
// person came back to the wrong browser.
func (s *Service) RefuseReturn(sessionID, code string) bool {
	return s.sessions.RefuseReturn(sessionID, code)
}

// Discard deletes a session whose outcome was delivered: nothing of the person
// stays here, and no other response is accepted for it (ARF 3.0 RPI_10).
func (s *Service) Discard(sessionID string) {
	s.sessions.DeleteVerification(sessionID)
}

// Session returns the raw verification session state for sessionID,
// unlike GetResult's JSON Result — this is for an in-process caller that
// needs SubjectID (internal/oidcserver's login bridge, the only such
// caller today), which Result deliberately never carries: Result is the
// wallet/frontend-facing poll response, and SubjectID is not something
// that poll should ever expose (see session.VerificationSession.
// SubjectID's doc comment on what it is for).
func (s *Service) Session(sessionID string) (session.VerificationSession, bool) {
	return s.sessions.FindVerification(sessionID)
}

// RequestURI is where the wallet fetches the signed Request Object of
// sessionID (OID4VP request_uri).
func (s *Service) RequestURI(sessionID string) string {
	return s.baseURL + APIPrefix + "/request/" + sessionID
}

// ResultURI is where a same-device wallet is sent after a successful
// presentation (OID4VP §8.2's redirect_uri).
func (s *Service) ResultURI(sessionID string) string {
	return s.baseURL + APIPrefix + "/result/" + sessionID
}

// clientID is this Verifier's OID4VP Client Identifier. HAIP §5 is
// explicit and leaves no alternative: "For signed requests, the Verifier
// MUST use, and the Wallet MUST accept the Client Identifier Prefix
// x509_hash as defined in Section 5.9.3 of [OID4VP]" — not x509_san_dns,
// which OID4VP §5.9.3 defines as a separate, valid-but-not-HAIP-mandated
// scheme. Confirmed against an OIDF conformance run: a client_id of
// x509_san_dns:<host> made ExtractAndValidateX509HashClientId fail even
// though the x5c chain and signature both validated correctly — the test
// expects the hash scheme specifically, matching the spec text above.
func (s *Service) clientID() (string, error) {
	return s.certHash()
}

// certHash is `x509_hash:` plus base64url(SHA-256(leaf DER)) — this
// Verifier's Client Identifier per HAIP §5 / OID4VP §5.9.3. Derived from
// the signing key alone, which is why that key has to come with a real
// access certificate: a self-signed one would make every session's
// client_id valid only to a wallet that already trusts this exact
// throwaway cert.
func (s *Service) certHash() (string, error) {
	der := s.signingKey.LeafDER()
	if len(der) == 0 {
		return "", fmt.Errorf("verifier: x509_hash client_id requires a certificate, but the signing key has no x5c chain")
	}
	sum := sha256.Sum256(der)
	return "x509_hash:" + base64.RawURLEncoding.EncodeToString(sum[:]), nil
}

// buildClientMetadata assembles the client_metadata carried in the Request
// Object. vp_formats_supported is always present (OID4VP §5.1 requires it),
// listing every format actually requested across dcql's credentials (a
// mixed SD-JWT VC + mso_mdoc session advertises both). An encrypted
// response mode adds encryptionKey's public JWK and the content-encryption
// methods HAIP §5 requires be advertised. encryptionKey is this session's
// own — see CreateSession — never nil when the Service's responseMode is
// direct_post.jwt.
func (s *Service) buildClientMetadata(dcql session.DCQLQuery, encryptionKey *fikuacrypto.ResponseEncryptionKey) (map[string]any, error) {
	vpFormats := map[string]any{}
	for _, cred := range dcql.Credentials {
		switch cred.Format {
		case FormatMsoMdoc:
			// mso_mdoc advertises COSE algorithm identifiers, where ES256 is
			// -7 (RFC 9053 §2.1) — not the JOSE "ES256" string.
			// ES256, and ESP256: the same with the curve in the name.
			vpFormats[FormatMsoMdoc] = map[string]any{
				"issuerauth_alg_values": []int{-7, -9},
				"deviceauth_alg_values": []int{-7, -9},
			}
		case FormatSDJWTVC:
			vpFormats[FormatSDJWTVC] = map[string]any{
				"sd-jwt_alg_values": []string{"ES256"},
				"kb-jwt_alg_values": []string{"ES256"},
			}
		}
	}

	metadata := map[string]any{"vp_formats_supported": vpFormats}

	if s.responseMode == ResponseModeDirectPostJWT {
		publicJWK, err := encryptionKey.PublicJWK()
		if err != nil {
			return nil, err
		}
		metadata["jwks"] = map[string]any{"keys": []any{publicJWK}}
		metadata["encrypted_response_enc_values_supported"] = fikuacrypto.ResponseEncryptionEncValues
	}
	return metadata, nil
}

// buildDCQLQuery builds the DCQL query for one or more credentials, one
// session.DCQLCredentialQuery per CredentialRequest, keyed by its own ID.
// SD-JWT VC filters on vct_values, and a claim inside an object is named with
// dots ("address.locality"); mso_mdoc
// filters on a single doctype_value with two-segment [namespace, element]
// paths (see mdocNamespace).
//
// More than one credential adds a single CredentialSets entry naming every
// requested ID as the one option — this Verifier always requires every
// credential it asks for, it never offers a wallet a choice between
// alternatives, so one all-of option is the whole of what needs saying (see
// CreateSessionRequest's doc comment).
func buildDCQLQuery(requests []CredentialRequest) session.DCQLQuery {
	credentials := make([]session.DCQLCredentialQuery, 0, len(requests))

	for _, req := range requests {
		mdoc := IsMdocFormat(req.Format)
		claims := make([]session.DCQLClaimQuery, 0, len(req.Claims))
		query := session.DCQLCredentialQuery{ID: req.ID, TrustedAuthorities: req.TrustedAuthorities}

		if mdoc {
			namespace := cmp.Or(req.Namespace, mdocNamespace(req.CredentialType))
			for _, name := range req.Claims {
				claims = append(claims, session.DCQLClaimQuery{Path: []string{namespace, name}})
			}
			query.Format = FormatMsoMdoc
			query.Meta = &session.DCQLMeta{DoctypeValue: req.CredentialType}
		} else {
			for _, name := range req.Claims {
				claims = append(claims, session.DCQLClaimQuery{Path: strings.Split(name, ".")})
			}
			query.Format = FormatSDJWTVC
			query.Meta = &session.DCQLMeta{VCTValues: []string{req.CredentialType}}
		}
		query.Claims = claims

		credentials = append(credentials, query)
	}
	return allOf(credentials)
}

// allOf is the query for every one of credentials.
func allOf(credentials []session.DCQLCredentialQuery) session.DCQLQuery {
	dcql := session.DCQLQuery{Credentials: credentials}
	if len(credentials) > 1 {
		ids := make([]string, 0, len(credentials))
		for _, c := range credentials {
			ids = append(ids, c.ID)
		}
		dcql.CredentialSets = []session.DCQLCredentialSet{{Options: [][]string{ids}}}
	}
	return dcql
}

// mdocNamespace is the namespace of the elements of an mdoc type: the docType
// itself, as in the PID, except for the mDL (ISO/IEC 18013-5 §7.2.1).
func mdocNamespace(docType string) string {
	if docType == "org.iso.18013.5.1.mDL" {
		return "org.iso.18013.5.1"
	}
	return docType
}

// IsMdocFormat maps the frontend's requested format onto this Verifier's
// two. Aliases accepted for the same reason the Java version accepted them:
// existing callers say "mdoc" or "iso_mdl" as often as the spec's
// "mso_mdoc". Anything unrecognised (including empty) means SD-JWT VC,
// which is this ecosystem's primary format.
func IsMdocFormat(format string) bool {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case FormatMsoMdoc, "mdoc", "iso_mdl":
		return true
	default:
		return false
	}
}
