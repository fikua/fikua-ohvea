package issuance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/internal/statuslist"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/accesstoken"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/audit"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/claimset"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/credentialconfig"
	fikuacrypto "github.com/fikua/fikua-ohvea/services/issuer/internal/crypto"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/mdoc"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oid4vci"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/registryclient"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/sdjwt"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/session"
)

// statusListID is the only Status List Token this issuer serves — a
// single global list shared by every credential it issues (see
// db/schema.sql's status_list_entries doc comment for why one list is
// enough at this scale).
const statusListID = "pid"

// statusListCacheTTL bounds how often the status list token is rebuilt
// and re-signed (which, when signing via the Fikua DSS, is a network
// call) — independent of the token's own longer "ttl"/"exp" claims,
// which tell relying parties how long *they* may cache it. A revoke
// invalidates this cache immediately, so real staleness is bounded by
// min(statusListCacheTTL, time since last revoke). A new credential does not:
// the list has every index from the start, valid.
const statusListCacheTTL = 60 * time.Second

// expiredStatusGrace is how long the status of an expired credential stays,
// for a verifier whose clock is late.
const expiredStatusGrace = 24 * time.Hour

// Catalogue resolves the credential configurations this issuer issues
// (credentialconfig.Catalogue).
type Catalogue interface {
	Resolve(configID string) (registryclient.Definition, *registryclient.FormatSchema, bool)
}

// Signer is a key that signs credentials and the issuer values that go
// with it (issuing_authority and issuing_country of its certificate).
type Signer struct {
	Key    *fikuacrypto.SigningKey
	Issuer claimset.Issuer
}

// Credentials says what this issuer issues and who signs it. Issuer goes
// with the default key (NewService's issuerKey); BySchemes maps a scheme id
// to its own signer, for a scheme whose provider role has its own seal.
type Credentials struct {
	Catalogue Catalogue
	Issuer    claimset.Issuer
	BySchemes map[string]Signer
	// Keys reads the Key Attestations, that every credential then needs. Nil:
	// a wallet key without any attestation is accepted.
	Keys KeyChecker
}

// Service implements this issuer's OID4VCI credential issuance: the
// nonce, credential and notification endpoints, plus issuance-record
// management and the status list.
//
// The OAuth2 authorization server (internal/authserver) runs in the same
// process but is a separate concern: this service is the resource server,
// verifying the access tokens that AS mints (see internal/accesstoken)
// and holding no authorization state beyond the nonces its own Nonce
// Endpoint hands out.
type Service struct {
	requestKey *oid4vci.RequestKey
	baseURL    string
	issuerKey  *fikuacrypto.SigningKey
	sessions   *session.Store
	issuances  RecordStore
	statusList StatusListStore
	jtis       *oauth2.JTIStore
	tokens     *accesstoken.Verifier
	catalogue  Catalogue
	issuer     claimset.Issuer
	bySchemes  map[string]Signer
	// keyChecker is nil when this issuer takes keys without a KA.
	keyChecker KeyChecker

	statusCacheMu  sync.Mutex
	statusCacheJWT cachedStatusList
	statusCacheCWT cachedStatusList // for the credentials in mdoc
}

// NewService builds a Service. baseURL is this issuer's own Credential
// Issuer identifier (e.g. "https://ohvea-issuer.fikua.com"), used as both the
// SD-JWT/mdoc `iss`/docType binding and the expected proof/DPoP JWT
// `aud`/`htu`. tokens verifies the access tokens presented at the
// protected endpoints, against the in-process authorization server's key.
// issuances is either the in-memory Store (dev/no-Postgres fallback)
// or a PostgresStore. statusList is the same underlying store, typed as
// StatusListStore — see cmd/issuer/main.go's wiring. credentials says
// what this issuer issues.
func NewService(baseURL string, issuerKey *fikuacrypto.SigningKey, sessions *session.Store, issuances RecordStore, statusList StatusListStore, tokens *accesstoken.Verifier, credentials Credentials) *Service {
	requestKey, err := oid4vci.NewRequestKey()
	if err != nil {
		panic(err) // no random numbers: the service must not start
	}
	return &Service{
		requestKey: requestKey,
		baseURL:    baseURL,
		issuerKey:  issuerKey,
		sessions:   sessions,
		issuances:  issuances,
		statusList: statusList,
		jtis:       oauth2.NewJTIStore(),
		tokens:     tokens,
		catalogue:  credentials.Catalogue,
		issuer:     credentials.Issuer,
		bySchemes:  credentials.BySchemes,
		keyChecker: credentials.Keys,
	}
}

// TriggerIssuanceRequest is the POST /oid4vci/v1/issuance request body.
//
// CredentialData holds the subject's data as text, by input name: a data
// identifier of the scheme, or <id>.country / .region / .locality for a
// place (see claimset.Parse). The issuer adds its own claims.
type TriggerIssuanceRequest struct {
	CredentialType string         `json:"credential_type"`
	CredentialData map[string]any `json:"credential_data"`
	SourceType     string         `json:"source_type"`
	SourceRef      string         `json:"source_ref"`
}

// TriggerIssuanceResult is the POST /oid4vci/v1/issuance response body.
type TriggerIssuanceResult struct {
	IssuanceID         string `json:"issuance_id"`
	CredentialOfferURI string `json:"credential_offer_uri"`
	// ActivationCode is what the person needs to accept the offer. The operator
	// gives it by another channel, once.
	ActivationCode string `json:"activation_code"`
}

// TriggerIssuance creates an issuance record and an authorization_code
// credential offer carrying an issuer_state that links the wallet's
// later /authorize (via PAR) back to this record. The offer is served
// by reference (credential_offer_uri, resolved via GET
// /oid4vci/v1/credential-offer/{id}) rather than inlined in this
// response — OID4VCI §4.1's two delivery styles are equivalent, but the
// deep link a wallet actually scans/opens embeds this URI, not the
// offer object itself.
func (s *Service) TriggerIssuance(ctx context.Context, req TriggerIssuanceRequest) (TriggerIssuanceResult, error) {
	credentialType := req.CredentialType
	def, _, ok := s.catalogue.Resolve(credentialType)
	if !ok {
		return TriggerIssuanceResult{}, oauth2.BadRequest(oauth2.InvalidRequest, "This issuer does not issue credential_type "+strconv.Quote(credentialType))
	}
	credentialData, err := claimset.Parse(claimset.SubjectFields(def), textValues(req.CredentialData))
	if err != nil {
		return TriggerIssuanceResult{}, oauth2.BadRequest(oauth2.InvalidRequest, err.Error())
	}
	credentialDataJSON, err := json.Marshal(credentialData)
	if err != nil {
		return TriggerIssuanceResult{}, oauth2.BadRequest(oauth2.InvalidRequest, "Failed to trigger issuance: "+err.Error())
	}

	rec := s.issuances.Create(credentialType, string(credentialDataJSON), req.SourceType, req.SourceRef)

	issuerState := session.RandomToken(16)
	s.issuances.UpdateIssuerState(rec.ID, issuerState)

	code, err := newActivationCode()
	if err == nil {
		err = s.issuances.SetActivation(ctx, rec.ID, activationHash(rec.ID, code))
	}
	if err != nil {
		return TriggerIssuanceResult{}, oauth2.ServiceUnavailable(oauth2.ServerError, "Failed to protect the offer")
	}

	offer := oid4vci.AuthorizationCodeOffer(s.baseURL, credentialconfig.IDs(def, credentialType), issuerState)
	offerJSON, err := json.Marshal(offer)
	if err != nil {
		return TriggerIssuanceResult{}, oauth2.BadRequest(oauth2.InvalidRequest, "Failed to trigger issuance: "+err.Error())
	}
	offerID := s.sessions.StoreCredentialOffer(string(offerJSON))
	s.issuances.UpdateStatus(rec.ID, statusOfferCreated)

	offerURI := s.baseURL + "/oid4vci/v1/credential-offer/" + offerID
	return TriggerIssuanceResult{IssuanceID: rec.ID, CredentialOfferURI: offerURI, ActivationCode: code}, nil
}

// GetCredentialOffer resolves a by-reference credential offer id
// (from a credential_offer_uri) to its stored Credential Offer JSON.
func (s *Service) GetCredentialOffer(id string) (string, bool) {
	return s.sessions.GetCredentialOffer(id)
}

// GenerateNonce implements the Nonce Endpoint (OID4VCI 1.0 §7). It stays
// on the credential-issuer side, not the authorization server's: the spec
// defines it as a Credential Issuer endpoint, unauthenticated, and the
// nonces it hands out are bound to this issuer as the proof JWT's `aud`.
//
// A fresh nonce is always registered. If accessToken is present it is
// verified and its DPoP binding enforced, so a caller cannot use this
// endpoint to probe whether a token is valid without holding the matching
// key — but a token is not required, since a wallet legitimately calls
// this before it has one.
func (s *Service) GenerateNonce(ctx context.Context, accessToken, dpopHeader string) (string, error) {
	nonce := session.GenerateNonce()
	s.sessions.RegisterNonce(nonce)

	if accessToken != "" {
		claims, err := s.tokens.Verify(accessToken)
		if err != nil {
			return "", err
		}
		ath := oauth2.ComputeATH(accessToken)
		dpopKey, err := oauth2.ValidateDPoPProof(dpopHeader, "POST", s.baseURL+"/oid4vci/v1/nonce", ath, s.jtis)
		if err != nil {
			return "", err
		}
		if err := requireBoundThumbprint(claims.JKT, dpopKey, "DPoP key mismatch at nonce endpoint"); err != nil {
			return "", err
		}
	}
	return nonce, nil
}

// RequestKey decrypts the Credential Requests; its public half goes in the
// metadata.
func (s *Service) RequestKey() *oid4vci.RequestKey { return s.requestKey }

// Credential implements the credential endpoint, with the encryption of OID4VCI
// 1.0 §10: it reads an encrypted request, and answers as the wallet asks. An
// error is never encrypted (§8.3.1.2). It returns the body of the response and its media type.
func (s *Service) Credential(ctx context.Context, accessToken, dpopHeader, mediaType string, body []byte) ([]byte, string, error) {
	// Before anything is decrypted: that is work, only for who has a token.
	claims, err := s.authorizeCredential(accessToken, dpopHeader)
	if err != nil {
		return nil, "", err
	}
	encrypted := mediaType == oid4vci.EncryptedMediaType
	if encrypted {
		if body, err = s.requestKey.Decrypt(body); err != nil {
			return nil, "", err
		}
	}
	// Checked before the credential exists: it takes a status list entry.
	var req oid4vci.CredentialRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return nil, "", oauth2.BadRequest(oauth2.InvalidCredentialRequest, "Invalid request body: "+err.Error())
	}
	encryption, err := req.ResponseEncryption(encrypted)
	if err != nil {
		return nil, "", err
	}

	response, err := s.issueCredential(ctx, claims, req)
	if err != nil {
		return nil, "", err
	}
	payload, err := json.Marshal(response)
	if err != nil {
		return nil, "", fmt.Errorf("issuance: encoding the credential response: %w", err)
	}
	if encryption == nil {
		return payload, "application/json", nil
	}
	payload, err = encryption.Encrypt(payload)
	return payload, oid4vci.EncryptedMediaType, err
}

// authorizeCredential returns the claims of a verified access token that is used
// with its own DPoP key.
func (s *Service) authorizeCredential(accessToken, dpopHeader string) (accesstoken.Claims, error) {
	claims, err := s.tokens.Verify(accessToken)
	if err != nil {
		return accesstoken.Claims{}, err
	}
	ath := oauth2.ComputeATH(accessToken)
	dpopKey, err := oauth2.ValidateDPoPProof(dpopHeader, "POST", s.baseURL+"/oid4vci/v1/credential", ath, s.jtis)
	if err != nil {
		return accesstoken.Claims{}, err
	}
	return claims, requireBoundThumbprint(claims.JKT, dpopKey, "DPoP key mismatch")
}

// issueCredential issues what req asks for. Everything it needs about the
// authorization comes from claims, those of the verified access token: there is
// no authorization session to look up.
func (s *Service) issueCredential(ctx context.Context, claims accesstoken.Claims, req oid4vci.CredentialRequest) (oid4vci.CredentialResponse, error) {
	if req.CredentialConfigurationID == "" && req.CredentialIdentifier == "" {
		return oid4vci.CredentialResponse{}, oauth2.BadRequest(oauth2.InvalidCredentialRequest, "credential_configuration_id or credential_identifier is required")
	}
	if req.CredentialIdentifier != "" {
		return oid4vci.CredentialResponse{}, oauth2.BadRequest(oauth2.UnknownCredentialIdentifier, "Identifier-based credential requests are not supported")
	}
	def, schema, ok := s.catalogue.Resolve(req.CredentialConfigurationID)
	if !ok {
		return oid4vci.CredentialResponse{}, oauth2.BadRequest(oauth2.UnknownCredentialConfiguration, "Unknown credential_configuration_id: "+req.CredentialConfigurationID)
	}

	keys, keyStatus, err := s.holderKeys(ctx, req, claims.CNonce)
	if err != nil {
		return oid4vci.CredentialResponse{}, err
	}

	issuanceRecordID := claims.IssuanceRecordID
	if issuanceRecordID == "" {
		return oid4vci.CredentialResponse{}, oauth2.BadRequest(oauth2.InvalidRequest, "No issuance record linked to this access token. Use POST /oid4vci/v1/issuance to trigger credential issuance.")
	}
	rec, ok := s.issuances.FindByID(issuanceRecordID)
	if !ok || rec.CredentialData == "" || rec.CredentialData == noData {
		return oid4vci.CredentialResponse{}, oauth2.BadRequest(oauth2.InvalidRequest, "Issuance record has no credential data. Provide credential_data when triggering issuance.")
	}
	// The record is for one scheme; the wallet may ask for any format of it.
	if credentialconfig.SchemeID(rec.CredentialType) != def.Scheme.ID {
		return oid4vci.CredentialResponse{}, oauth2.BadRequest(oauth2.InvalidCredentialRequest, "The authorization is for "+rec.CredentialType+", not "+req.CredentialConfigurationID)
	}
	if keyStatus != nil && def.Rulebook.Revocable() {
		if err := s.issuances.KeepWallet(ctx, issuanceRecordID, *keyStatus); err != nil {
			return oid4vci.CredentialResponse{}, oauth2.ServiceUnavailable(oauth2.ServerError, "The key attestation could not be kept")
		}
	}
	if def, err = s.withinWalletStatus(ctx, def, issuanceRecordID); err != nil {
		return oid4vci.CredentialResponse{}, err
	}
	signer := s.signerFor(def.Scheme.ID)
	data, err := s.credentialData(def, rec, signer)
	if err != nil {
		return oid4vci.CredentialResponse{}, oauth2.BadRequest(oauth2.InvalidRequest, "Invalid issuance record: "+err.Error())
	}

	statuses := make([]*statusRef, len(keys))
	for i := range keys {
		if statuses[i], err = s.allocateStatus(def, issuanceRecordID); err != nil {
			return oid4vci.CredentialResponse{}, err
		}
	}
	credentials, err := buildAll(keys, func(i int) (string, error) {
		if schema.Format == registryclient.FormatMDoc {
			return s.buildMdocCredential(signer.Key, keys[i], schema, data, claimset.Validity(def), statuses[i])
		}
		return s.buildSDJWTCredential(signer.Key, keys[i], schema, data, claimset.Validity(def), statuses[i])
	})
	if err != nil {
		// The data was checked when the record was made: a failure here is
		// the issuer's own (signing, encoding), not the wallet's request.
		return oid4vci.CredentialResponse{}, oauth2.ServiceUnavailable(oauth2.ServerError, "The credential could not be built: "+err.Error())
	}

	s.issuances.UpdateStatus(issuanceRecordID, statusIssued)
	s.sessions.InvalidateNonce(claims.CNonce)

	audit.CredentialIssued(ctx, issuanceRecordID, req.CredentialConfigurationID, string(schema.Format))
	return oid4vci.SuccessResponse(credentials...), nil
}

// buildAll makes one credential per key, some at the same time: each one is a
// call to the signing service.
func buildAll(keys []jwk.Key, build func(i int) (string, error)) ([]string, error) {
	out := make([]string, len(keys))
	errs := make([]error, len(keys))
	slots := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for i := range keys {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			out[i], errs[i] = build(i)
		})
	}
	wg.Wait()
	return out, errors.Join(errs...)
}

// withinWalletStatus shortens the validity of a revocable credential, so that it
// ends while the Wallet Provider still says whether the wallet is revoked
// (TS3 §2.4.3).
func (s *Service) withinWalletStatus(ctx context.Context, def registryclient.Definition, recordID string) (registryclient.Definition, error) {
	if !def.Rulebook.Revocable() {
		return def, nil
	}
	until, ok, err := s.issuances.WalletKeptUntil(ctx, recordID)
	if err != nil {
		return def, oauth2.ServiceUnavailable(oauth2.ServerError, "Issuance records unavailable")
	}
	if left := time.Until(until); ok && left < claimset.Validity(def) {
		if left < time.Hour {
			return def, oauth2.BadRequest(oauth2.CredentialRequestDenied, "The wallet provider does not keep the status of this wallet long enough")
		}
		// Whole hours: an exact second, the same in each copy, would link them.
		def.Rulebook.MaxValiditySeconds = int64(left.Truncate(time.Hour).Seconds())
	}
	return def, nil
}

// requireBoundThumbprint enforces that the presented DPoP proof's key is
// the one the access token was sender-constrained to (RFC 9449 §6.1's
// cnf.jkt) — the pinning that stops a stolen access token being used with
// a different key. boundJKT comes from the verified token's own claims
// now, rather than from a session row shared with the token endpoint.
func requireBoundThumbprint(boundJKT string, presentedKey jwk.Key, mismatchMessage string) error {
	actual, err := oauth2.DPoPThumbprint(presentedKey)
	if err != nil {
		return oauth2.Unauthorized(oauth2.InvalidToken, "DPoP thumbprint verification failed")
	}
	if boundJKT != actual {
		return oauth2.Unauthorized(oauth2.InvalidToken, mismatchMessage)
	}
	return nil
}

// validateNonce checks the nonce of the key proofs against either this
// issuer's own single-use nonce store (a nonce handed out by the Nonce
// Endpoint) or the c_nonce the authorization server bound into the access
// token — the two-source check that lets a wallet present its first proof
// without a Nonce Endpoint round trip.
func (s *Service) validateNonce(nonce, tokenCNonce string) error {
	if nonce != "" && (s.sessions.ValidateNonce(nonce) || nonce == tokenCNonce) {
		return nil
	}
	return oauth2.BadRequest(oauth2.InvalidNonce, "Proof nonce does not match c_nonce")
}

// GetStatusListToken returns the signed Status List Token JWT for listID
// (only statusListID exists today), rebuilding and re-signing it only
// when the in-process cache has expired or been invalidated by a revoke
// — see statusListCacheTTL.
func (s *Service) GetStatusListToken(listID string) (string, error) {
	token, err := s.statusListAs(listID, &s.statusCacheJWT, func(entries map[int64]uint8, uri string) ([]byte, error) {
		token, err := statuslist.Build(entries, StatusListSize, uri, s.issuerKey)
		return []byte(token), err
	})
	return string(token), err
}

// GetStatusListCWT is GetStatusListToken for the credentials in mdoc.
func (s *Service) GetStatusListCWT(listID string) ([]byte, error) {
	return s.statusListAs(listID, &s.statusCacheCWT, func(entries map[int64]uint8, uri string) ([]byte, error) {
		return statuslist.BuildCWT(entries, StatusListSize, uri, s.issuerKey)
	})
}

type cachedStatusList struct {
	token []byte
	until time.Time
}

func (s *Service) statusListAs(listID string, cached *cachedStatusList, build func(map[int64]uint8, string) ([]byte, error)) ([]byte, error) {
	if listID != statusListID {
		return nil, oauth2.BadRequest(oauth2.InvalidRequest, "Unknown status list: "+listID)
	}

	s.statusCacheMu.Lock()
	defer s.statusCacheMu.Unlock()
	if cached.token != nil && time.Now().Before(cached.until) {
		return cached.token, nil
	}

	entries, err := s.statusList.AllEntries()
	if err != nil {
		return nil, oauth2.BadRequest(oauth2.InvalidRequest, "Failed to load status list entries: "+err.Error())
	}
	token, err := build(entries, s.baseURL+"/oid4vci/v1/status-list/"+statusListID)
	if err != nil {
		return nil, oauth2.BadRequest(oauth2.InvalidRequest, "Failed to build status list token: "+err.Error())
	}
	*cached = cachedStatusList{token: token, until: time.Now().Add(statusListCacheTTL)}
	return token, nil
}

// RevokeCredential marks every credential of issuanceRecordID INVALID in the
// status list. Idempotent: revoking an already-revoked credential is a
// no-op success. Fails if the record doesn't exist, isn't actually
// issued yet (draft), or has no status-list entry: a short-lived
// credential (allocateStatus), or one issued before this feature shipped
// (a known, accepted limitation, see db/schema.sql's status_list_entries
// doc comment).
func (s *Service) RevokeCredential(issuanceRecordID string) error {
	rec, ok := s.issuances.FindByID(issuanceRecordID)
	if !ok {
		return oauth2.BadRequest(oauth2.InvalidRequest, "Unknown issuance record: "+issuanceRecordID)
	}
	if rec.Status != statusIssued {
		return oauth2.BadRequest(oauth2.InvalidRequest, "Only an issued credential can be revoked (current status: "+rec.Status+")")
	}

	_, ok = s.statusList.StatusOf(issuanceRecordID)
	if !ok {
		return oauth2.BadRequest(oauth2.InvalidRequest, "This credential has no status list entry and cannot be revoked (short-lived, or issued before revocation support existed)")
	}

	if !s.statusList.SetStatus(issuanceRecordID, StatusInvalid) {
		return oauth2.BadRequest(oauth2.InvalidRequest, "Failed to revoke credential")
	}

	s.invalidateStatusListToken()
	if err := s.issuances.EndReissue(context.Background(), issuanceRecordID); err != nil {
		// Not fatal: a revoked record gives no credential (allocateStatus).
		slog.Error("data for a reissue not deleted", "error.type", "revocation.reissue_data", "error.message", err.Error())
	}
	return nil
}

// invalidateStatusListToken makes the next status list request rebuild
// the token, in its two forms.
func (s *Service) invalidateStatusListToken() {
	s.statusCacheMu.Lock()
	s.statusCacheJWT, s.statusCacheCWT = cachedStatusList{}, cachedStatusList{}
	s.statusCacheMu.Unlock()
}

// allocateStatus gives a revocable credential its status list entry. A
// short-lived one gets none: it is never revoked (ARF 3.0 VCR_01b), and
// the list is signed with the PID seal, which a verifier of another
// provider's attestation does not trust (ARF 3.0 PuBPNot_05).
func (s *Service) allocateStatus(def registryclient.Definition, issuanceRecordID string) (*statusRef, error) {
	if !def.Rulebook.Revocable() {
		return nil, nil
	}
	idx, err := s.statusList.AllocateIdx(issuanceRecordID, time.Now().Add(claimset.Validity(def)+expiredStatusGrace))
	if err != nil {
		return nil, oauth2.BadRequest(oauth2.InvalidRequest, "Failed to allocate status list index: "+err.Error())
	}
	// Another request with the same token, after the revocation: there is no
	// new credential. The entry is already invalid, so the list is built again.
	if v, _ := s.statusList.StatusOf(issuanceRecordID); v != StatusValid {
		s.invalidateStatusListToken()
		return nil, oauth2.BadRequest(oauth2.CredentialRequestDenied, "The credential was revoked")
	}
	return &statusRef{idx, s.baseURL + "/oid4vci/v1/status-list/" + statusListID}, nil
}

// statusClaim builds the IETF Token Status List "status" claim value
// (draft-ietf-oauth-status-list-21 §6.2's {status_list: {idx, uri}}
// shape), shared verbatim between the SD-JWT top-level claim and the
// status of the mdoc MSO.
func statusClaim(idx int64, uri string) map[string]any {
	return map[string]any{"status_list": map[string]any{"idx": idx, "uri": uri}}
}

// credentialData reads a record's subject data and adds the issuer's
// claims (claimset.Complete).
func (s *Service) credentialData(def registryclient.Definition, rec Record, signer Signer) (map[string]any, error) {
	var subject map[string]any
	if err := json.Unmarshal([]byte(rec.CredentialData), &subject); err != nil {
		return nil, fmt.Errorf("parsing credential_data: %w", err)
	}
	return claimset.Complete(def, subject, signer.Issuer, rec.ID, time.Now())
}

// signerFor returns the signer of a scheme: its own, or the default one.
func (s *Service) signerFor(schemeID string) Signer {
	if signer, ok := s.bySchemes[schemeID]; ok {
		return signer
	}
	return Signer{Key: s.issuerKey, Issuer: s.issuer}
}

// statusRef is the Token Status List entry of a credential; nil when the
// credential has none.
type statusRef struct {
	idx int64
	uri string
}

// textValues turns a JSON credential_data into the text values
// claimset.Parse reads: strings stay, numbers and booleans are formatted.
func textValues(in map[string]any) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		switch x := v.(type) {
		case nil:
		case string:
			out[k] = x
		default:
			out[k] = fmt.Sprint(x)
		}
	}
	return out
}

func (s *Service) buildSDJWTCredential(key *fikuacrypto.SigningKey, walletKey jwk.Key, schema *registryclient.FormatSchema, data map[string]any, validity time.Duration, status *statusRef) (string, error) {
	builder := sdjwt.NewBuilder(key).
		VCT(schema.TypeIdentifier).
		Issuer(s.baseURL).
		HolderKey(walletKey).
		X5CChain(key.X5CChain()).
		Validity(validity)
	if err := addSDJWTClaims(builder, schema, data); err != nil {
		return "", err
	}
	if status != nil {
		builder.PlainClaim("status", statusClaim(status.idx, status.uri))
	}
	return builder.Build()
}

func (s *Service) buildMdocCredential(key *fikuacrypto.SigningKey, walletKey jwk.Key, schema *registryclient.FormatSchema, data map[string]any, validity time.Duration, status *statusRef) (string, error) {
	builder := mdoc.NewBuilder(key).
		DocType(schema.TypeIdentifier).
		Namespace(mdocNamespace(schema)).
		DeviceKey(walletKey).
		X5CChain(key.X5CChain()).
		Validity(validity)
	if err := addMdocElements(builder, schema, data); err != nil {
		return "", err
	}
	if status != nil {
		builder.Status(statusClaim(status.idx, status.uri))
	}
	return builder.BuildBase64URL()
}

// mdocNamespace is the namespace of the schema's claims; the doctype when
// they name none.
func mdocNamespace(schema *registryclient.FormatSchema) string {
	for _, c := range schema.Claims {
		if c.Namespace != "" {
			return c.Namespace
		}
	}
	return schema.TypeIdentifier
}

// SigningKeys returns the keys that sign credentials: the default one
// first, then each scheme's own. The issuer's JWK Set publishes them all.
func (s *Service) SigningKeys() []*fikuacrypto.SigningKey {
	keys := []*fikuacrypto.SigningKey{s.issuerKey}
	ids := make([]string, 0, len(s.bySchemes))
	for id := range s.bySchemes {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		keys = append(keys, s.bySchemes[id].Key)
	}
	return keys
}
