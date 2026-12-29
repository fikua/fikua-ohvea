// Package session holds this service's ephemeral protocol state: the OID4VP
// Verifier's verification sessions (see VerificationSession). In-memory
// only, deleted when the TTL ends (RGPD art. 5.1.e), gone on restart.
package session

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"sync"
	"time"

	fikuacrypto "github.com/fikua/fikua-ohvea/services/relying-party/internal/crypto"
)

// Store is the in-memory session store.
type Store struct {
	mu sync.Mutex
	// verifications holds the OID4VP Verifier's sessions, and
	// verificationIDByState indexes them by the `state` a wallet echoes
	// back at /oid4vp/v1/response (there is nothing else in a direct_post
	// body to resolve a session from).
	verifications          map[string]*VerificationSession
	verificationIDByState  map[string]string
	verificationIDByEncKID map[string]string
}

// HasOutcome tells whether the session has received its one response.
func (v VerificationSession) HasOutcome() bool { return v.Status == "verified" || v.Status == "failed" }

// VerificationSession is one OID4VP verification: the Authorization
// Request sent to a wallet, and whatever came back. Ported from the Java
// verifier's SessionStore.VerificationSession record, with two shape
// changes.
//
// First, DCQLQuery is the marshalled query object rather than the JSON
// string the Java version stored: that version re-parsed its own JSON on
// every response to recover the format and doctype_value, which is a round
// trip through a string this process never needed to make.
//
// Second, the claims are held as a map instead of a JSON string, for the
// same reason — GetResult in Java deserialized what CreateSession had just
// serialized.
type VerificationSession struct {
	SessionID    string
	State        string
	Nonce        string
	DCQLQuery    DCQLQuery
	ResponseMode string
	ClientID     string
	ResponseURI  string
	RequestJWT   string
	// EncryptionKey is this session's own response-encryption keypair
	// (nil unless ResponseMode is direct_post.jwt). OID4VP §8.3 / HAIP
	// §5.5 require a Verifier supply an ephemeral key specific to each
	// Authorization Request — a key held on the Service and reused
	// across sessions failed VP1FinalCheckEncryptionKeyNotReused in OIDF
	// conformance testing, since the same public key showed up in two
	// different requests' client_metadata.
	EncryptionKey *fikuacrypto.ResponseEncryptionKey
	// Internal marks a session whose outcome only this process reads (the
	// OpenID Connect bridge): no redirect_uri for the wallet, and the
	// public result answers the status only, never the claims.
	Internal bool
	// ResultToken is the secret that unlocks the verified claims at the
	// public result endpoint. Only the session's creator gets it; it is
	// never in the QR code. Empty for an internal session.
	ResultToken string
	// RedirectURI is where the wallet sends the person after a presentation
	// on the same device, with ResponseCode. Empty: the request is for another
	// device (a QR code), and the outcome counts as soon as it arrives.
	RedirectURI string
	// ResponseCode is the secret that comes back with the person (OID4VP
	// §14.2). It is made when a presentation is accepted, and only that answer
	// has it. Empty before, and once it is used.
	ResponseCode string
	// Returned: the person came back to the browser that started the session.
	Returned bool
	// Status is one of: pending, request_sent, verified, failed.
	Status string
	// SamePerson names the claims that must be equal in every credential.
	SamePerson []string
	// VerifiedClaims is keyed by DCQLCredentialQuery.ID, one entry per
	// credential requested in DCQLQuery.Credentials. A single-credential
	// session (the common case) still has exactly one key here — there is
	// no separate flat-field path for it. The presentation itself is never
	// kept: nothing reads it once it is verified (RGPD art. 5.1.c).
	VerifiedClaims map[string]map[string]any
	// SubjectID is the `sub` of a login through the OpenID Connect bridge
	// (internal/oidcserver, its only reader): a random value, new for each
	// verified presentation. It says nothing of the credential. A value made
	// from its key would be a unique element that leaves the verifier, and
	// would let clients follow the person (ARF 3.0 OIA_16). A client that has
	// to know a person again asks for a claim that identifies them.
	SubjectID string
	Error     string
	CreatedAt time.Time
}

// DCQLQuery is the subset of the Digital Credentials Query Language (OID4VP
// 1.0 Final §6) this Verifier both builds and reads back. Held here, in the
// session package, because the session is what owns it for the duration of
// a verification — internal/verifier builds it and reads it back off the
// session when the response arrives.
type DCQLQuery struct {
	Credentials []DCQLCredentialQuery `json:"credentials"`
	// CredentialSets names which combinations of the above Credentials IDs
	// must be satisfied together (OID4VP §6.3.1). Omitted for a
	// single-credential query, where it would say nothing a bare
	// Credentials entry doesn't already require on its own.
	CredentialSets []DCQLCredentialSet `json:"credential_sets,omitempty"`
}

// DCQLCredentialSet is one entry of DCQLQuery.CredentialSets: Options is a
// list of alternative ID combinations, any one of which satisfies this set.
// This Verifier only ever emits a single option per set — HAIP is a fixed
// profile with no "either X or Y" credential choices — but Options stays a
// [][]string rather than []string to match the spec shape exactly, since a
// wallet's DCQL parser expects it.
type DCQLCredentialSet struct {
	Options [][]string `json:"options"`
}

// DCQLCredentialQuery is one credential's query (OID4VP §6.1).
type DCQLCredentialQuery struct {
	ID     string           `json:"id"`
	Format string           `json:"format"`
	Meta   *DCQLMeta        `json:"meta,omitempty"`
	Claims []DCQLClaimQuery `json:"claims,omitempty"`
	// TrustedAuthorities: the credential must come from one of them (OID4VP
	// §6.1.1). Omitted: any issuer that this Verifier trusts.
	TrustedAuthorities []DCQLTrustedAuthority `json:"trusted_authorities,omitempty"`
}

// DCQLTrustedAuthority is one Trusted Authorities Query (OID4VP §6.1.1).
type DCQLTrustedAuthority struct {
	Type   string   `json:"type"`
	Values []string `json:"values"`
}

// DCQLMeta is format-specific credential filtering (OID4VP §6.1): SD-JWT VC
// filters on vct_values, mso_mdoc on a single doctype_value. Only the field
// belonging to the query's format is emitted.
type DCQLMeta struct {
	VCTValues    []string `json:"vct_values,omitempty"`
	DoctypeValue string   `json:"doctype_value,omitempty"`
}

// DCQLClaimQuery names one requested claim (OID4VP §6.3). Path is a single
// segment for SD-JWT VC and two segments ([namespace, element]) for
// mso_mdoc.
type DCQLClaimQuery struct {
	Path      []string `json:"path"`
	Values    []string `json:"values,omitempty"`
	Essential *bool    `json:"essential,omitempty"`
}

// verificationSessionTTL is how long a verification session stays usable
// after creation. Far longer than parRequestTTL/authCodeTTL (60s each)
// because the human is in the loop for all of it: they have to notice the
// QR code, unlock a phone, open a wallet app, pick a credential and consent
// to releasing it — a minute is not enough, and a wallet that has to
// install or update first will take longer still. Five minutes is the same
// window the Java verifier put on the Request Object's own `exp`, so the
// session and the request it carries die together rather than one
// outliving the other; anything much beyond that is just a stale QR code on
// a screen somebody walked away from.
const verificationSessionTTL = 5 * time.Minute

// NewStore builds an empty Store.
func NewStore() *Store {
	return &Store{
		verifications:          make(map[string]*VerificationSession),
		verificationIDByState:  make(map[string]string),
		verificationIDByEncKID: make(map[string]string),
	}
}

// StoreVerification stores a freshly created verification session, stamping
// CreatedAt so the TTL is measured from here (any caller-set value is
// overwritten, matching CreateAuthCode).
func (s *Store) StoreVerification(v VerificationSession) {
	v.CreatedAt = time.Now()
	s.mu.Lock()
	s.verifications[v.SessionID] = &v
	s.verificationIDByState[v.State] = v.SessionID
	if v.EncryptionKey != nil {
		s.verificationIDByEncKID[v.EncryptionKey.KID()] = v.SessionID
	}
	s.mu.Unlock()
	// Nobody may ask for this session again, so its data cannot wait for a
	// read. A timer for each session needs no loop that main could forget to
	// start. It keeps only the id: with the session itself, a deleted one would
	// stay in memory until then.
	id := v.SessionID
	time.AfterFunc(verificationSessionTTL, func() { s.DeleteVerification(id) })
}

// FindVerification returns the session with this id. ok is false if unknown
// or past verificationSessionTTL. An expired session is treated exactly like
// one that never existed, so a wallet arriving late gets the same answer as
// one arriving with a bad id. StoreVerification's timer deletes it; the read
// checks the age too, for the instant before the timer runs.
func (s *Store) FindVerification(sessionID string) (VerificationSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.findVerificationLocked(sessionID)
}

// FindVerificationByState resolves the `state` a wallet echoes back at
// /oid4vp/v1/response to its session. Same expiry semantics as
// FindVerification.
func (s *Store) FindVerificationByState(state string) (VerificationSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sessionID, ok := s.verificationIDByState[state]
	if !ok {
		return VerificationSession{}, false
	}
	return s.findVerificationLocked(sessionID)
}

// FindVerificationByEncryptionKID resolves a direct_post.jwt response's own
// JWE `kid` (crypto.PeekResponseEncryptionKID) to its session — needed
// because each session now carries its own response-encryption key, so the
// session has to be known before it is known which private key to try
// decrypting with. Same expiry semantics as FindVerification.
func (s *Store) FindVerificationByEncryptionKID(kid string) (VerificationSession, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sessionID, ok := s.verificationIDByEncKID[kid]
	if !ok {
		return VerificationSession{}, false
	}
	return s.findVerificationLocked(sessionID)
}

// findVerificationLocked is FindVerification's body; callers hold s.mu.
func (s *Store) findVerificationLocked(sessionID string) (VerificationSession, bool) {
	v, ok := s.verifications[sessionID]
	if !ok {
		return VerificationSession{}, false
	}
	if time.Since(v.CreatedAt) > verificationSessionTTL {
		s.deleteVerificationLocked(v)
		return VerificationSession{}, false
	}
	return *v, true
}

// ConfirmReturn uses the response code of a verified session, once. False: the
// code is not the one of this session, or was already used.
func (s *Store) ConfirmReturn(sessionID, code string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.returnedLocked(sessionID, code)
	if ok {
		v.ResponseCode, v.Returned = "", true
	}
	return ok
}

// RefuseReturn deletes a verified session when code is its response code: the
// person came back to the wrong browser.
func (s *Store) RefuseReturn(sessionID, code string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.returnedLocked(sessionID, code)
	if ok {
		s.deleteVerificationLocked(v)
	}
	return ok
}

// returnedLocked returns the session when code is its response code.
func (s *Store) returnedLocked(sessionID, code string) (*VerificationSession, bool) {
	v, ok := s.findVerificationPointerLocked(sessionID)
	return v, ok && v.Status == "verified" && v.ResponseCode != "" &&
		subtle.ConstantTimeCompare([]byte(v.ResponseCode), []byte(code)) == 1
}

// DeleteVerification deletes a session before its time.
func (s *Store) DeleteVerification(sessionID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.verifications[sessionID]; ok {
		s.deleteVerificationLocked(v)
	}
}

func (s *Store) deleteVerificationLocked(v *VerificationSession) {
	delete(s.verifications, v.SessionID)
	delete(s.verificationIDByState, v.State)
	if v.EncryptionKey != nil {
		delete(s.verificationIDByEncKID, v.EncryptionKey.KID())
	}
}

// AwaitsReturn: the presentation is correct, but the person is not yet back in
// the browser that started the session. It does not count until then (HAIP
// §5.1).
func (v VerificationSession) AwaitsReturn() bool {
	return v.Status == "verified" && v.RedirectURI != "" && !v.Returned
}

// UpdateVerificationStatus advances a live session's status (pending →
// request_sent). A no-op for an unknown or expired session: the status is
// telemetry for the polling frontend, so there is nothing for a caller to
// handle. A session that already has an outcome keeps it: the address of the
// request is in the QR code, and anyone can ask for it again.
func (s *Store) UpdateVerificationStatus(sessionID, status string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if v, ok := s.findVerificationPointerLocked(sessionID); ok && !v.HasOutcome() {
		v.Status = status
	}
}

// UpdateVerificationResult records the outcome of a presentation against
// its session — status "verified" with claims per credential-query ID, or
// "failed" with the reason and claims nil. claims is keyed by
// DCQLCredentialQuery.ID.
// subjectID is only meaningful (non-empty) on a "verified" status — see
// VerificationSession.SubjectID's doc comment.
// It returns the response code of this presentation, when the person has to
// come back with one.
//
// Only the first outcome counts: counted is false, and nothing changes, when
// the session has one already or is gone.
func (s *Store) UpdateVerificationResult(sessionID, status string, claims map[string]map[string]any, subjectID, verifyErr string) (responseCode string, counted bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.findVerificationPointerLocked(sessionID)
	if !ok || v.HasOutcome() {
		return "", false
	}
	v.Status = status
	v.VerifiedClaims = claims
	v.SubjectID = subjectID
	v.Error = verifyErr
	if status == "verified" && v.RedirectURI != "" {
		responseCode = RandomToken(32)
	}
	v.ResponseCode, v.Returned = responseCode, false
	return responseCode, true
}

// findVerificationPointerLocked returns the stored session itself (not a
// copy) for in-place mutation, applying the same expiry as the read
// path so an expired session cannot be resurrected by an update.
func (s *Store) findVerificationPointerLocked(sessionID string) (*VerificationSession, bool) {
	v, ok := s.verifications[sessionID]
	if !ok {
		return nil, false
	}
	if time.Since(v.CreatedAt) > verificationSessionTTL {
		s.deleteVerificationLocked(v)
		return nil, false
	}
	return v, true
}

// RandomToken returns a base64url, no-padding random token of n bytes.
func RandomToken(n int) string {
	buf := make([]byte, n)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

// GenerateNonce returns a fresh 32-byte random nonce.
func GenerateNonce() string {
	return RandomToken(32)
}
