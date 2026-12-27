// This file is the AS's OAuth2 flow — HAIP only: authorization_code grant
// via PAR, with DPoP sender-constraining and ATCA client attestation
// mandatory throughout, and PKCE (S256) mandatory at the token endpoint.
// There is no pre-authorized_code profile; this AS does not implement
// one. Access tokens are RFC 9068 JWTs (see internal/oauth2.Minter).
//
// The AS reaches the issuer's issuance records only through the
// IssuanceRecords port.
package authserver

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/walletunit"
)

// boundClientIDKey is the internal (non-spec) key used to carry the
// attested client_id that made a PAR request through to the resulting
// authorization code's session metadata — see HandlePar's doc comment.
const boundClientIDKey = "_bound_client_id"

// pendingRequestURIKey is the internal (non-spec) key HandleAuthorize
// stashes the original request_uri under when it defers to
// identification. CompleteIdentification needs it to know which
// request_uri to mark identified (Store.MarkIdentified) and
// which /authorize call to redirect back to — the PAR params themselves
// never carry request_uri (HandlePar rejects it per RFC 9126 §2.1).
const pendingRequestURIKey = "_pending_request_uri"

// pendingOfferKey and pendingOfferTypeKey hold, in a pending
// authorization, the issuance record and credential type of the offer the
// person has to accept or reject; both empty when there is no offer.
// HandleAuthorize always sets them, so a client cannot push its own.
const (
	pendingOfferKey     = "_pending_offer"
	pendingOfferTypeKey = "_pending_offer_type"
)

// errOfferClosed answers for an offer that was used, rejected or expired.
func errOfferClosed() error {
	return oauth2.BadRequest(oauth2.InvalidRequest, "This credential offer was already used or has expired")
}

// IdentifiedCookieName is the opaque cookie CompleteIdentification sets
// and HandleAuthorize's second visit reads back, naming a completed
// identification bound to one request_uri — see Store's
// MarkIdentified/CheckIdentified for the actual state. Exported so the
// httpapi layer (which alone touches http.Cookie) uses the exact same
// name on both ends without duplicating the literal.
const IdentifiedCookieName = "fikua_as_identified"

// identifiedScope returns the credential_configuration_id a pending
// authorization's own params identify — its `scope`. Every
// HAIP-conformant wallet sends scope=<the credential_configuration_id it
// wants> on its PAR request (see fikua-lab-wallet's executeAuthCodeFlow,
// `scope: configId`). There is no fallback: a request with no scope (or
// one the issuer doesn't recognize) must fail loudly here rather than
// silently identifying the user for whatever credential a fallback
// happened to name — that would let the identification form and the
// issuance record disagree about which credential is actually being
// issued. Centralizing this one lookup keeps ResolveIdentifyScope (the
// identification form's claim metadata) and CompleteIdentification (the
// issuance record actually created) from ever disagreeing about which
// credential is being identified for.
func identifiedScope(params map[string]string) (string, error) {
	scope := params["scope"]
	if scope == "" {
		return "", oauth2.BadRequest(oauth2.InvalidRequest, "Missing scope: cannot determine which credential is being identified for")
	}
	return scope, nil
}

// requestURIPrefix is the PAR request_uri format prefix, per RFC 9126.
const requestURIPrefix = "urn:ietf:params:oauth:request_uri:"

// Offer is a credential offer, as its issuer_state resolves it.
type Offer struct {
	RecordID       string
	CredentialType string
	// Open is false once the offer was accepted, rejected or has expired.
	Open bool
}

// IssuanceRecords is the AS's only dependency on the Credential Issuer:
// the issuance records an authorization is bound to. Implemented
// in-process by the issuer's issuance package.
type IssuanceRecords interface {
	// FindOffer resolves the credential offer an issuer_state belongs to.
	// found is false when none matches — an ordinary outcome, since a
	// wallet may send no issuer_state or one this issuer never made.
	FindOffer(ctx context.Context, issuerState string) (offer Offer, found bool, err error)
	// CloseOffer records the person's answer to an open offer. ok is false
	// when it is not open any more: an offer has one answer.
	CloseOffer(ctx context.Context, recordID string, accepted bool) (ok bool, err error)
	// CheckActivation tells whether code is the one the operator gave for an
	// offer; left is how many tries remain, and with none the offer closes.
	CheckActivation(ctx context.Context, recordID, code string) (ok bool, left int, err error)
	// CreateRecord records a new issuance carrying the credential data
	// collected by the identification flow, returning its id.
	CreateRecord(ctx context.Context, credentialType string, credentialData map[string]any, sourceType, sourceRef string) (recordID string, err error)
	// KeepWallet remembers where the Wallet Provider says whether the wallet
	// that has recordID is revoked.
	KeepWallet(ctx context.Context, recordID string, status walletunit.Status) error
	// AllowReissue returns a refresh token of recordID for holder; empty when
	// that record cannot be issued again.
	AllowReissue(ctx context.Context, recordID, holder string) (token string, err error)
	// Reissue opens the record of a refresh token of holder again. ok is false
	// when there is none.
	Reissue(ctx context.Context, token, holder string) (recordID string, ok bool, err error)
}

// Service implements the authorization server's endpoints.
type Service struct {
	baseURL      string
	sessions     *Store
	records      IssuanceRecords
	minter       *oauth2.Minter
	jtis         *oauth2.JTIStore
	attestations *oauth2.ClientAttestationValidator
}

// NewService builds a Service. baseURL is this AS's own identifier (the
// issuer's base URL, e.g. "https://ohvea-issuer.fikua.com"), used as the
// expected `htu` of every DPoP proof presented here and the expected
// `aud` of every client-attestation PoP. records resolves and creates
// issuance records. minter signs the access tokens. checkWallet decides
// which wallets can be a client.
func NewService(baseURL string, sessions *Store, records IssuanceRecords, minter *oauth2.Minter, checkWallet oauth2.CheckWallet) *Service {
	return &Service{
		baseURL:      baseURL,
		sessions:     sessions,
		records:      records,
		minter:       minter,
		jtis:         oauth2.NewJTIStore(),
		attestations: oauth2.NewClientAttestationValidator(checkWallet, baseURL),
	}
}

// BuildAuthorizationRedirect adds the authorization response params
// (code, state, iss) to result.RedirectURI. Registered redirect_uris can
// already carry their own query string (RFC 6749 §3.1.2 explicitly
// allows this — the OIDF conformance suite's "matching callback
// parameters" test registers one with ?dummy1=lorem&dummy2=ipsum and
// requires it survive intact), so this must merge into any existing
// query rather than always starting a fresh "?". Shared by the httpapi
// layer's /authorize 302 and CompleteIdentification's JSON redirect
// field — both produce the exact same URL shape.
func BuildAuthorizationRedirect(result AuthorizeResult, issuer string) (string, error) {
	u, err := url.Parse(result.RedirectURI)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("code", result.Code)
	if result.State != "" {
		q.Set("state", result.State)
	}
	q.Set("iss", issuer)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// HandlePar implements the Pushed Authorization Request endpoint (RFC
// 9126). Client attestation is mandatory; code_challenge_method, if
// given, must be S256. Returns the request_uri and its 60s lifetime
// (enforced by parRequestTTL, not merely advertised).
//
// DPoP-PAR binding (RFC 9449 §10.1): a client may bind the eventual
// authorization code to a DPoP key either by sending a dpop_jkt form
// parameter, or by attaching a DPoP proof to the PAR request itself
// (in which case the proof's key thumbprint is treated as if it were
// dpop_jkt). Both mechanisms must be supported, and if both are used at
// once, the thumbprints must match — the resolved thumbprint, whichever
// path it came from, is stored on the PAR params under "dpop_jkt" so
// HandleAuthCodeToken can enforce it against the token endpoint's own
// DPoP proof later.
func (s *Service) HandlePar(ctx context.Context, params map[string]string, wiaHeader, popHeader, dpopHeader string) (requestURI string, expiresIn int, err error) {
	// RFC 9126 §2.1: request_uri is the one authorization-endpoint
	// parameter a pushed authorization request MUST NOT carry — it's
	// what this endpoint produces, not something a client can push in.
	if params["request_uri"] != "" {
		return "", 0, oauth2.BadRequest(oauth2.InvalidRequest, "request_uri must not be provided in a pushed authorization request")
	}

	wallet, attErr := s.attestations.Resolve(ctx, wiaHeader, popHeader, params["client_assertion_type"], params["client_assertion"])
	if attErr != nil {
		return "", 0, attErr
	}
	if wallet.ClientID == "" {
		return "", 0, oauth2.BadRequest(oauth2.InvalidRequest, "Client attestation is required")
	}
	// Bound to the authorization code at /authorize time and re-checked
	// against the /token endpoint's own client attestation in
	// HandleAuthCodeToken (RFC 6749 §4.1.3: the token endpoint must
	// reject a code presented by a client other than the one it was
	// issued to). boundClientID isn't a real OAuth2 param — it's an
	// internal key on the same params map that rides along through
	// StoreParRequest/StorePendingAuth to CreateAuthCode's session
	// metadata.
	params[boundClientIDKey] = wallet.ClientID

	// The issuer registers no clients (it authenticates them by their
	// wallet attestation), so no redirect_uri is registered either: the
	// request must name one (RFC 6749 §3.1.2.3, RFC 9126 §2), absolute.
	if err := checkRedirectURI(params["redirect_uri"]); err != nil {
		return "", 0, err
	}

	// FAPI 2.0 Security Profile §5.3.2.2-1: only the authorization_code
	// flow (response_type=code) is permitted — code id_token and other
	// hybrid/implicit response types would return an id_token via the
	// browser, where it can leak.
	if responseType, ok := params["response_type"]; ok && responseType != "code" {
		return "", 0, oauth2.BadRequest(oauth2.UnsupportedResponseType, "Only response_type=code is supported")
	}

	// FAPI 2.0 Security Profile §5.3.2.2-5 / RFC 7636: PKCE is mandatory,
	// not merely validated when present.
	if params["code_challenge"] == "" {
		return "", 0, oauth2.BadRequest(oauth2.InvalidRequest, "code_challenge is required")
	}
	if method := params["code_challenge_method"]; method != "S256" {
		return "", 0, oauth2.BadRequest(oauth2.InvalidRequest, "Only S256 code_challenge_method is supported")
	}

	if dpopHeader != "" {
		dpopKey, err := oauth2.ValidateDPoPProof(dpopHeader, "POST", s.baseURL+"/oid4vci/v1/par", "", s.jtis)
		if err != nil {
			return "", 0, err
		}
		thumbprint, err := oauth2.DPoPThumbprint(dpopKey)
		if err != nil {
			return "", 0, oauth2.BadRequest(oauth2.InvalidRequest, "Failed to compute DPoP thumbprint: "+err.Error())
		}
		if declared := params["dpop_jkt"]; declared != "" && declared != thumbprint {
			return "", 0, oauth2.BadRequest(oauth2.InvalidRequest, "dpop_jkt does not match the DPoP proof's key")
		}
		params["dpop_jkt"] = thumbprint
	}

	requestURI = requestURIPrefix + randomToken(16)
	s.sessions.StoreParRequest(requestURI, params)
	return requestURI, 60, nil
}

// AuthorizeResult is the outcome of GET /oid4vci/v1/authorize. Exactly
// one of two shapes applies: IdentifyRedirect non-empty means "302 the
// browser here instead, ignore the rest" (deferring to the end-user
// identification flow); otherwise Code/RedirectURI/State carry the
// completed OAuth2 authorization response.
type AuthorizeResult struct {
	Code             string
	RedirectURI      string
	State            string
	IdentifyRedirect string
	// Session is the identification session of IdentifyRedirect.
	Session string
}

// HandleAuthorize resolves a PAR request_uri into an authorization code.
//
// A first visit never mints a code: it defers to a page. Without an offer,
// that page identifies the person (CompleteIdentification). With the
// issuer_state of an open credential offer, the person accepts or rejects
// the offer (AcceptOffer, RejectIdentification): who holds an offer must
// not get its credential without a decision. An offer that was used,
// rejected or has expired is an error. An issuer_state this issuer never
// made is ignored, and the request defers to identification.
//
// Only a second visit, with identifiedCookie (Store.MarkIdentified) bound
// to this same request_uri, mints the code. FAPI 2.0 Security Profile
// §5.3.2.2 Note 3 requires it
// (fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds):
// the request_uri stays usable until the authorization is complete.
//
// queryClientID, if non-empty, is the client_id query parameter this
// GET request itself carried (distinct from the PAR-time client_id that
// minted requestURI). PAR §2.2 requires a request_uri be bound to the
// client that pushed it — RFC 9126's PAR-3-3 conformance check catches
// exactly this: presenting client A's request_uri while claiming to be
// client B. Checked on every visit.
func (s *Service) HandleAuthorize(ctx context.Context, requestURI, queryClientID, identifiedCookie string) (AuthorizeResult, error) {
	if requestURI == "" {
		return AuthorizeResult{}, oauth2.BadRequest(oauth2.InvalidRequest, "Missing request_uri")
	}

	// The second visit comes before the look-up of the PAR request: the
	// person may take longer on the page than the request_uri's 60 seconds
	// (see identifiedSessionEntry), and only identifiedSessionTTL bounds
	// this leg.
	if _, params, identified := s.sessions.CheckIdentified(identifiedCookie, requestURI); identified {
		if err := checkClient(queryClientID, params); err != nil {
			return AuthorizeResult{}, err
		}
		// ConsumeIdentified also ends the identified session and the
		// request_uri: a later visit with either gets an error, not a second
		// code (fapi2-security-profile-final-par-attempt-reuse-request_uri).
		if recordID, params, ok := s.sessions.ConsumeIdentified(identifiedCookie, requestURI); ok {
			code := s.sessions.CreateAuthCode(Data{
				SessionID: randomToken(16),
				Metadata:  authCodeMetadata(recordID, params),
			})
			return AuthorizeResult{Code: code, RedirectURI: params["redirect_uri"], State: params["state"]}, nil
		}
	}

	params, ok := s.sessions.PeekParRequest(requestURI)
	if !ok {
		return AuthorizeResult{}, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid or expired request_uri")
	}
	if err := checkClient(queryClientID, params); err != nil {
		return AuthorizeResult{}, err
	}

	var offer Offer
	if issuerState := params["issuer_state"]; issuerState != "" {
		found, ok, err := s.records.FindOffer(ctx, issuerState)
		if err != nil {
			return AuthorizeResult{}, errRecordsUnavailable(err)
		}
		if ok && !found.Open {
			return AuthorizeResult{}, errOfferClosed()
		}
		offer = found
	}

	pending := make(map[string]string, len(params)+3)
	for k, v := range params {
		pending[k] = v
	}
	pending[pendingRequestURIKey] = requestURI
	pending[pendingOfferKey] = offer.RecordID
	pending[pendingOfferTypeKey] = offer.CredentialType
	token := s.sessions.StorePendingAuth(pending)
	return AuthorizeResult{IdentifyRedirect: s.baseURL + "/identify/?session=" + token, Session: token}, nil
}

// checkClient refuses a request_uri presented by another client than the
// one that pushed it. queryClientID may be empty.
func checkClient(queryClientID string, params map[string]string) error {
	if queryClientID != "" && params["client_id"] != "" && queryClientID != params["client_id"] {
		return oauth2.BadRequest(oauth2.InvalidRequest, "request_uri is bound to a different client")
	}
	return nil
}

func errRecordsUnavailable(err error) error {
	return oauth2.ServiceUnavailable(oauth2.InvalidRequest, "Issuance records unavailable: "+err.Error())
}

// checkRedirectURI refuses a missing or relative redirect_uri.
func checkRedirectURI(raw string) error {
	if raw == "" {
		return oauth2.BadRequest(oauth2.InvalidRequest, "redirect_uri is required")
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Fragment != "" {
		return oauth2.BadRequest(oauth2.InvalidRequest, "redirect_uri must be an absolute URI without a fragment")
	}
	return nil
}

// authCodeMetadata carries everything HandleAuthCodeToken must re-check
// or mint into the access token, from the PAR params that produced this
// authorization code.
func authCodeMetadata(recordID string, params map[string]string) map[string]any {
	metadata := map[string]any{
		"issuanceRecordId": recordID,
		boundClientIDKey:   params[boundClientIDKey],
	}
	if codeChallenge := params["code_challenge"]; codeChallenge != "" {
		metadata["code_challenge"] = codeChallenge
	}
	if dpopJKT := params["dpop_jkt"]; dpopJKT != "" {
		metadata["dpop_jkt"] = dpopJKT
	}
	return metadata
}

// ResolveIdentifyScope is a non-destructive lookup for the identification
// page: given a pending-authorization session token (minted
// by HandleAuthorize's identify-redirect branch), returns the
// credential_configuration_id the identification form should collect
// claims for.
func (s *Service) ResolveIdentifyScope(sessionToken string) (credentialConfigID string, err error) {
	params, ok := s.sessions.GetPendingAuth(sessionToken)
	if !ok {
		return "", oauth2.BadRequest(oauth2.InvalidRequest, "Invalid or expired identification session")
	}
	return identifiedScope(params)
}

// BindBrowser ties an identification session to the browser that opened it.
func (s *Service) BindBrowser(sessionToken, secret string) {
	s.sessions.BindBrowser(sessionToken, secret)
}

// CheckBrowser refuses a session that another browser opened: its link was sent
// to somebody else, and the credential would go to the wallet of the sender.
func (s *Service) CheckBrowser(sessionToken, secret string) error {
	if !s.sessions.IsBrowser(sessionToken, secret) {
		return oauth2.BadRequest(oauth2.InvalidRequest, "This browser did not start this identification, or it is over. Start again from the wallet.")
	}
	return nil
}

// PendingRedirect is where the authorization of a session ends.
func (s *Service) PendingRedirect(sessionToken string) string {
	params, _ := s.sessions.GetPendingAuth(sessionToken)
	return params["redirect_uri"]
}

// PendingOffer returns the credential type of the offer a pending
// authorization is about; isOffer is false when it has none, and the
// person identifies instead.
func (s *Service) PendingOffer(sessionToken string) (credentialType string, isOffer bool, err error) {
	params, ok := s.sessions.GetPendingAuth(sessionToken)
	if !ok {
		return "", false, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid or expired identification session")
	}
	return params[pendingOfferTypeKey], params[pendingOfferKey] != "", nil
}

// AcceptOffer implements POST /identify/accept: the person accepts the
// credential offer. It closes the offer, so no other authorization can use
// it, and sends the browser back to /authorize like CompleteIdentification
// (same cookie, same replay). recordID is empty on a replay. code is the
// activation code: a wrong one gives a WrongCodeError.
func (s *Service) AcceptOffer(ctx context.Context, sessionToken, code string) (redirect, cookieValue, recordID string, err error) {
	if cached, ok := s.sessions.GetIdentifyReplay(sessionToken); ok {
		return cached, "", "", nil
	}
	if _, isOffer, err := s.PendingOffer(sessionToken); err != nil {
		return "", "", "", err
	} else if !isOffer {
		return "", "", "", oauth2.BadRequest(oauth2.InvalidRequest, "This session has no credential offer to accept")
	}
	// Before the session ends: the person can correct a typing error.
	if pending, ok := s.sessions.GetPendingAuth(sessionToken); ok {
		valid, left, err := s.records.CheckActivation(ctx, pending[pendingOfferKey], code)
		if err != nil {
			return "", "", "", errRecordsUnavailable(err)
		}
		if !valid {
			return "", "", "", &WrongCodeError{Left: left}
		}
	}
	params, ok := s.sessions.ConsumePendingAuth(sessionToken)
	if !ok {
		return "", "", "", oauth2.BadRequest(oauth2.InvalidRequest, "Invalid or expired identification session")
	}
	recordID = params[pendingOfferKey]
	if err := s.closeOffer(ctx, recordID, true); err != nil {
		return "", "", "", err
	}
	redirect, cookieValue = s.backToAuthorize(sessionToken, recordID, params)
	return redirect, cookieValue, recordID, nil
}

// WrongCodeError is the answer to a wrong activation code. With no tries left,
// the offer is closed.
type WrongCodeError struct{ Left int }

func (e *WrongCodeError) Error() string {
	return "the activation code is not right, tries left: " + strconv.Itoa(e.Left)
}

func (s *Service) closeOffer(ctx context.Context, recordID string, accepted bool) error {
	closed, err := s.records.CloseOffer(ctx, recordID, accepted)
	if err != nil {
		return errRecordsUnavailable(err)
	}
	if !closed {
		return errOfferClosed()
	}
	return nil
}

// backToAuthorize marks the pending authorization as identified against
// recordID and returns the redirect to the second /authorize visit, with
// the cookie that visit needs.
func (s *Service) backToAuthorize(sessionToken, recordID string, params map[string]string) (redirect, cookieValue string) {
	requestURI := params[pendingRequestURIKey]
	cookieValue = s.sessions.MarkIdentified(requestURI, recordID, params)
	redirect = s.baseURL + "/oid4vci/v1/authorize?request_uri=" + url.QueryEscape(requestURI)
	s.sessions.StoreIdentifyReplay(sessionToken, redirect)
	return redirect, cookieValue
}

// CompleteIdentification implements POST /identify/complete. It no
// longer completes the OAuth2 authorization response itself — per FAPI
// 2.0 Security Profile §5.3.2.2 Note 3
// (fapi2-security-profile-final-par-ensure-reused-request-uri-prior-to-auth-completion-succeeds),
// authentication must not be considered done until a *second* visit to
// /authorize observes it. So this only creates the issuance record and
// then marks the original request_uri's session as identified
// (Store.MarkIdentified), returning cookieValue for the httpapi
// layer to set on the response and a redirect straight back to
// /authorize?request_uri=<original> — whose second invocation (now
// finding a valid, matching session) is what actually mints the code and
// redirects to the client's own redirect_uri.
//
// Replay-safe for identifyReplayTTL: a retried POST for the same
// session (double form submit, flaky network) gets back the exact same
// redirect instead of "invalid or expired session", since the
// pending-authorization token itself is consumed destructively
// (single-use) on the first successful call. On a replay, cookieValue is
// returned empty — the browser's original Set-Cookie already landed, and
// minting a second live cookie for the same request_uri is unnecessary.
func (s *Service) CompleteIdentification(ctx context.Context, sessionToken string, credentialData map[string]any, sourceType, sourceRef string) (redirect string, cookieValue string, err error) {
	if cached, ok := s.sessions.GetIdentifyReplay(sessionToken); ok {
		return cached, "", nil
	}
	if _, isOffer, err := s.PendingOffer(sessionToken); err == nil && isOffer {
		return "", "", oauth2.BadRequest(oauth2.InvalidRequest, "This session is for a credential offer: accept or reject it")
	}

	params, ok := s.sessions.ConsumePendingAuth(sessionToken)
	if !ok {
		return "", "", oauth2.BadRequest(oauth2.InvalidRequest, "Invalid or expired identification session")
	}
	requestURI := params[pendingRequestURIKey]
	if requestURI == "" {
		// Can only happen if HandleAuthorize's identify-redirect branch
		// changes without this field staying in sync — fail loudly rather
		// than silently completing with no second-visit gate at all.
		return "", "", oauth2.BadRequest(oauth2.InvalidRequest, "Identification session is missing its request_uri")
	}

	scope, err := identifiedScope(params)
	if err != nil {
		return "", "", err
	}
	recordID, err := s.records.CreateRecord(ctx, scope, credentialData, sourceType, sourceRef)
	if err != nil {
		return "", "", errRecordsUnavailable(err)
	}

	// recordID and the original PAR params travel to the second /authorize
	// visit in the identified session entry (see identifiedSessionEntry).
	redirect, cookieValue = s.backToAuthorize(sessionToken, recordID, params)
	return redirect, cookieValue, nil
}

// RejectIdentification implements the user-cancels-authentication path:
// per RFC 6749 §4.1.2.1, when the resource owner denies the request, the
// authorization server redirects back to redirect_uri with
// error=access_denied (never a JSON error body — the client is waiting
// on a redirect, exactly like the success path). No issuance record is
// created. Replay-safe the same way CompleteIdentification is, and
// shares its replay cache — a session can be completed or rejected, but
// not both, and either outcome replays identically on a retried POST.
//
// With a credential offer, the rejection also closes the offer. recordID is
// that offer's issuance record; empty without one, or on a replay.
func (s *Service) RejectIdentification(ctx context.Context, sessionToken string) (redirect, recordID string, err error) {
	if cached, ok := s.sessions.GetIdentifyReplay(sessionToken); ok {
		return cached, "", nil
	}

	params, ok := s.sessions.ConsumePendingAuth(sessionToken)
	if !ok {
		return "", "", oauth2.BadRequest(oauth2.InvalidRequest, "Invalid or expired identification session")
	}

	u, err := url.Parse(params["redirect_uri"])
	if err != nil {
		return "", "", oauth2.BadRequest(oauth2.InvalidRequest, "Invalid redirect_uri: "+err.Error())
	}
	recordID = params[pendingOfferKey]
	if recordID != "" {
		if err := s.closeOffer(ctx, recordID, false); err != nil {
			return "", "", err
		}
	}
	q := u.Query()
	q.Set("error", "access_denied")
	q.Set("error_description", "The end-user denied the authorization request")
	if params["state"] != "" {
		q.Set("state", params["state"])
	}
	q.Set("iss", s.baseURL) // RFC 9207 §2: also in an error
	u.RawQuery = q.Encode()
	redirect = u.String()

	s.sessions.StoreIdentifyReplay(sessionToken, redirect)
	return redirect, recordID, nil
}

// authenticated is a wallet that proved who it is at the token endpoint.
type authenticated struct {
	wallet  walletunit.Instance
	dpopKey jwk.Key
	dpopJKT string
}

// holder names the wallet unit of a refresh token: its client, the key of its
// instance (ATCA §8) and its DPoP key. Another wallet unit has none of the two
// keys (ARF 3.0 ISSU_65).
func (a authenticated) holder() string {
	return strings.Join([]string{a.wallet.ClientID, a.wallet.KeyThumbprint, a.dpopJKT}, " ")
}

// authenticate validates the client attestation and the DPoP proof of a
// request to path.
func (s *Service) authenticate(ctx context.Context, req oauth2.TokenRequest, path, dpopHeader, wiaHeader, popHeader string) (authenticated, error) {
	// Resolve tries the header transport first (wiaHeader/popHeader), then
	// falls back to the request's own form-based assertion — mirroring
	// HandlePar's same precedence, so a client authenticating via
	// client_assertion/client_assertion_type at /token (instead of the
	// OAuth-Client-Attestation headers) is no longer silently ignored.
	wallet, err := s.attestations.Resolve(ctx, wiaHeader, popHeader, req.ClientAssertionType, req.ClientAssertion)
	if err != nil {
		return authenticated{}, err
	}
	if wallet.ClientID == "" {
		return authenticated{}, oauth2.BadRequest(oauth2.InvalidRequest, "Client attestation is required")
	}
	// RFC 6749 §5.2: an explicit client_id form parameter naming a
	// different client than the one this request's attestation
	// authenticates must be rejected — this AS doesn't use client_id
	// for authentication, but a mismatch here means the caller is trying
	// to claim an identity its attestation doesn't back.
	if req.ClientID != "" && req.ClientID != wallet.ClientID {
		return authenticated{}, oauth2.Unauthorized(oauth2.InvalidClient, "client_id does not match the attested client")
	}
	key, err := oauth2.ValidateDPoPProof(dpopHeader, "POST", s.baseURL+path, "", s.jtis)
	if err != nil {
		return authenticated{}, err
	}
	thumbprint, err := oauth2.DPoPThumbprint(key)
	if err != nil {
		return authenticated{}, oauth2.BadRequest(oauth2.InvalidRequest, "Failed to compute DPoP thumbprint: "+err.Error())
	}
	return authenticated{wallet: wallet, dpopKey: key, dpopJKT: thumbprint}, nil
}

const tokenPath = "/oid4vci/v1/token"

// HandleRefreshToken implements the refresh_token grant, for a new issuance of
// the same credential to the same wallet unit (OID4VCI 1.0 §13.5, HAIP §4.4).
// The refresh token does not change: it is bound to the keys of the wallet
// unit (FAPI 2.0 §5.3.2.1 does not want a rotation).
func (s *Service) HandleRefreshToken(ctx context.Context, req oauth2.TokenRequest, dpopHeader, wiaHeader, popHeader string) (oauth2.TokenResponse, error) {
	client, err := s.authenticate(ctx, req, tokenPath, dpopHeader, wiaHeader, popHeader)
	if err != nil {
		return oauth2.TokenResponse{}, err
	}
	recordID, ok, err := s.records.Reissue(ctx, req.RefreshToken, client.holder())
	if err != nil {
		return oauth2.TokenResponse{}, errRecordsUnavailable(err)
	}
	if !ok {
		return oauth2.TokenResponse{}, oauth2.BadRequest(oauth2.InvalidGrant, "Invalid refresh token")
	}
	response, _, err := s.mint(ctx, client, recordID)
	return response, err
}

// Holder authenticates the wallet unit of a request to path that is not for a
// token. The result is what AllowReissue got.
func (s *Service) Holder(ctx context.Context, req oauth2.TokenRequest, path, dpopHeader, wiaHeader, popHeader string) (string, error) {
	client, err := s.authenticate(ctx, req, path, dpopHeader, wiaHeader, popHeader)
	if err != nil {
		return "", err
	}
	return client.holder(), nil
}

// mint returns the access token of recordID for client, and remembers its
// wallet: the credential is revoked with it (TS3 §2.4.3).
func (s *Service) mint(ctx context.Context, client authenticated, recordID string) (oauth2.TokenResponse, string, error) {
	if status := client.wallet.Status; status != nil && recordID != "" {
		if err := s.records.KeepWallet(ctx, recordID, *status); err != nil {
			return oauth2.TokenResponse{}, "", errRecordsUnavailable(err)
		}
	}
	accessToken, jti, err := s.minter.Mint(oauth2.AccessTokenClaims{
		IssuanceRecordID: recordID,
		// The c_nonce travels inside the token, so the credential
		// endpoint can accept the wallet's first proof JWT without a
		// call to the Nonce Endpoint — which stays available for
		// subsequent ones.
		CNonce:   generateNonce(),
		ClientID: client.wallet.ClientID,
		DPoPKey:  client.dpopKey,
	})
	if err != nil {
		return oauth2.TokenResponse{}, "", oauth2.BadRequest(oauth2.InvalidRequest, "Failed to mint access token: "+err.Error())
	}
	return oauth2.DPoPToken(accessToken), jti, nil
}

// HandleAuthCodeToken implements the authorization_code grant at the
// token endpoint: client attestation and DPoP are validated, then the
// authorization code is consumed (irrecoverably — a subsequent PKCE
// failure does not un-consume it, matching upstream), then PKCE S256 is
// verified before minting a DPoP-bound RFC 9068 access token.
func (s *Service) HandleAuthCodeToken(ctx context.Context, req oauth2.TokenRequest, dpopHeader, wiaHeader, popHeader string) (oauth2.TokenResponse, error) {
	client, err := s.authenticate(ctx, req, tokenPath, dpopHeader, wiaHeader, popHeader)
	if err != nil {
		return oauth2.TokenResponse{}, err
	}

	if req.Code == "" {
		return oauth2.TokenResponse{}, oauth2.BadRequest(oauth2.InvalidGrant, "Missing authorization code")
	}
	sess, ok, reused := s.sessions.ConsumeAuthCode(req.Code)
	if !ok {
		if reused {
			// RFC 6749 §4.1.2: a reused authorization code must be
			// denied, and any access token it previously minted SHOULD
			// be revoked. The token is a stateless JWT, so "revoked"
			// means added to the denylist the access-token verifier
			// checks — see Store.RevokeTokensForCode.
			s.sessions.RevokeTokensForCode(req.Code)
		}
		return oauth2.TokenResponse{}, oauth2.BadRequest(oauth2.InvalidGrant, "Invalid authorization code")
	}

	// Authorization code binding to client (RFC 6749 §4.1.3): the client
	// presenting the code at /token must be the same one the PAR/authorize
	// request came from — not merely any client with valid attestation.
	if boundClientID, _ := sess.Metadata[boundClientIDKey].(string); boundClientID != "" && boundClientID != client.wallet.ClientID {
		return oauth2.TokenResponse{}, oauth2.BadRequest(oauth2.InvalidGrant, "Authorization code was not issued to this client")
	}

	// DPoP-PAR binding (RFC 9449 §10.1): if a dpop_jkt was bound to this
	// authorization at PAR time, the token endpoint's own DPoP proof must
	// be for that exact key.
	if boundJKT, _ := sess.Metadata["dpop_jkt"].(string); boundJKT != "" && client.dpopJKT != boundJKT {
		return oauth2.TokenResponse{}, oauth2.BadRequest(oauth2.InvalidGrant, "DPoP proof key does not match the one bound at the PAR endpoint")
	}

	// RFC 7636 §4.6: a missing code_verifier is a PKCE verification
	// failure like any other, and must be reported the same way
	// (invalid_grant) — not invalid_request, which the OIDF conformance
	// suite (RFC6749-5.2/RFC7636-4.6) treats as a distinct, wrong error.
	if req.CodeVerifier == "" {
		return oauth2.TokenResponse{}, oauth2.BadRequest(oauth2.InvalidGrant, "Missing code_verifier")
	}
	storedChallenge, _ := sess.Metadata["code_challenge"].(string)
	if storedChallenge == "" || !oauth2.VerifyPKCES256(req.CodeVerifier, storedChallenge) {
		return oauth2.TokenResponse{}, oauth2.BadRequest(oauth2.InvalidGrant, "PKCE verification failed")
	}

	issuanceRecordID, _ := sess.Metadata["issuanceRecordId"].(string)
	response, jti, err := s.mint(ctx, client, issuanceRecordID)
	if err != nil {
		return oauth2.TokenResponse{}, err
	}
	s.sessions.RecordIssuedJTI(req.Code, jti)
	if response.RefreshToken, err = s.records.AllowReissue(ctx, issuanceRecordID, client.holder()); err != nil {
		return oauth2.TokenResponse{}, errRecordsUnavailable(err)
	}
	return response, nil
}

// IsRevoked reports whether the access token identified by jti was
// revoked (its authorization code was reused). The access-token verifier
// calls it before honouring a token. See Store.RevokeTokensForCode for
// why a denylist is needed at all.
func (s *Service) IsRevoked(jti string) bool {
	return s.sessions.IsRevoked(jti)
}
