package verifier

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	joseCert "github.com/lestrrat-go/jwx/v3/cert"

	"github.com/fikua/fikua-ohvea/internal/trust"
	"github.com/fikua/fikua-ohvea/services/relying-party/internal/session"
)

// newTestService builds a Service wired to a fresh in-memory session.Store
// and a throwaway self-signed signing key (see testSigningKey), using
// direct_post (no response encryption) — the simpler of this Verifier's two
// response modes, sufficient to exercise CreateSession/HandleResponse/
// GetResult end to end without also standing up a JWE round trip.
func newTestService(t *testing.T) *Service {
	t.Helper()
	return NewService("https://verifier.example", testSigningKey(t), session.NewStore(), ResponseModeDirectPost, &fakeIssuers{})
}

// singleCredentialRequest is the one-credential PID request every
// single-credential test below uses — factored out for the same reason as
// pidAndPadroCredentials (see its doc comment).
func singleCredentialRequest() []CredentialRequest {
	return []CredentialRequest{
		{ID: "requested_credential", CredentialType: "eu.europa.ec.eudi.pid.1", Claims: []string{"given_name"}, Format: FormatSDJWTVC},
	}
}

func TestCreateSessionAndGetRequestObjectSingleCredential(t *testing.T) {
	svc := newTestService(t)

	result, err := svc.CreateSession(CreateSessionRequest{Credentials: singleCredentialRequest()})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	if result.SessionID == "" || result.State == "" || result.RequestURI == "" || result.ClientID == "" {
		t.Fatalf("CreateSession returned an incomplete result: %+v", result)
	}

	requestJWT, err := svc.GetRequestObject(result.SessionID)
	if err != nil {
		t.Fatalf("GetRequestObject: %v", err)
	}
	if requestJWT == "" {
		t.Fatal("expected a non-empty signed Request Object")
	}
}

func TestCreateSessionRejectsNoCredentials(t *testing.T) {
	svc := newTestService(t)
	if _, err := svc.CreateSession(CreateSessionRequest{}); err == nil {
		t.Fatal("expected an error when no credentials are requested")
	}
}

func TestGetRequestObjectUnknownSessionFails(t *testing.T) {
	svc := newTestService(t)
	if _, err := svc.GetRequestObject("does-not-exist"); err == nil {
		t.Fatal("expected an error for an unknown session")
	}
}

// createSingleCredentialSession creates a session requesting
// singleCredentialRequest and returns both the CreateSession result and
// the session's own nonce (needed to build a matching KB-JWT) — the
// single-credential counterpart of createMultiCredentialSession.
func createSingleCredentialSession(t *testing.T, svc *Service) (CreateSessionResult, string) {
	t.Helper()
	created, err := svc.CreateSession(CreateSessionRequest{Credentials: singleCredentialRequest()})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	sess, ok := svc.sessions.FindVerification(created.SessionID)
	if !ok {
		t.Fatal("session not found after creation")
	}
	return created, sess.Nonce
}

// TestHandleResponseSingleCredentialEndToEnd exercises the full
// single-credential path: CreateSession builds the DCQL query and nonce,
// a wallet-shaped SD-JWT VC presentation is built against that exact
// audience (the session's own client_id) and nonce, HandleResponse
// verifies it, and GetResult returns the same claims afterward.
func TestHandleResponseSingleCredentialEndToEnd(t *testing.T) {
	svc := newTestService(t)
	issuer := newTestIssuerKey(t)
	holderPriv, holderPub := testHolderKey(t)

	created, nonce := createSingleCredentialSession(t, svc)

	presentation := buildSDJWTPresentation(t, issuer, sdJWTPresentationOpts{
		vct:             "eu.europa.ec.eudi.pid.1",
		claims:          map[string]any{"given_name": "Alex"},
		holderPublicJWK: holderPub,
		holderPrivKey:   holderPriv,
		audience:        created.ClientID,
		nonce:           nonce,
	})

	result, respSession, err := svc.HandleResponse(context.Background(), ResponseRequest{
		VPToken: presentation,
		State:   created.State,
	})
	if err != nil {
		t.Fatalf("HandleResponse returned a protocol error: %v", err)
	}
	if result.Status != StatusSuccess {
		t.Fatalf("expected success, got status=%q error=%q description=%q", result.Status, result.Error, result.ErrorDescription)
	}
	if result.Claims["given_name"] != "Alex" {
		t.Fatalf("unexpected claims: %+v", result.Claims)
	}
	if respSession.SessionID != created.SessionID {
		t.Fatalf("HandleResponse returned session %q, want %q", respSession.SessionID, created.SessionID)
	}

	polled, err := svc.GetResult(created.SessionID, created.ResultToken)
	if err != nil {
		t.Fatalf("GetResult: %v", err)
	}
	if polled.Status != StatusSuccess || polled.Claims["given_name"] != "Alex" {
		t.Fatalf("GetResult mismatch: %+v", polled)
	}
}

// pidAndPadroCredentials is the PID + Barcelona padró attestation pair
// every multi-credential test below requests — factored out because
// SonarCloud's duplication check (and human readers) shouldn't have to
// look past the same two CredentialRequest literals three times to find
// what actually differs between these tests: which presentations are
// built and how the wallet responds.
func pidAndPadroCredentials() []CredentialRequest {
	return []CredentialRequest{
		{ID: "pid", CredentialType: "eu.europa.ec.eudi.pid.1", Claims: []string{"given_name"}, Format: FormatSDJWTVC},
		{ID: "padro_attestation", CredentialType: "urn:fikua:padro:barcelona:1", Claims: []string{"resident_municipality"}, Format: FormatSDJWTVC},
	}
}

// createMultiCredentialSession creates a session requesting
// pidAndPadroCredentials and returns both the CreateSession result and the
// session's own nonce (needed to build a matching KB-JWT).
func createMultiCredentialSession(t *testing.T, svc *Service) (CreateSessionResult, string) {
	t.Helper()
	created, err := svc.CreateSession(CreateSessionRequest{Credentials: pidAndPadroCredentials()})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	sess, ok := svc.sessions.FindVerification(created.SessionID)
	if !ok {
		t.Fatal("session not found after creation")
	}
	return created, sess.Nonce
}

// TestHandleResponseMultiCredentialSameHolderSucceeds is this feature's
// central case: a PID and a bound attestation (modeled on the Barcelona
// padró's cryptographically_bound_to relationship), presented together by
// the same holder, must verify and merge both credentials' claims.
func TestHandleResponseMultiCredentialSameHolderSucceeds(t *testing.T) {
	svc := newTestService(t)
	issuer := newTestIssuerKey(t)
	holderPriv, holderPub := testHolderKey(t)

	created, nonce := createMultiCredentialSession(t, svc)

	pidPresentation := buildSDJWTPresentation(t, issuer, sdJWTPresentationOpts{
		vct:             "eu.europa.ec.eudi.pid.1",
		claims:          map[string]any{"given_name": "Alex"},
		holderPublicJWK: holderPub,
		holderPrivKey:   holderPriv,
		audience:        created.ClientID,
		nonce:           nonce,
	})
	padroPresentation := buildSDJWTPresentation(t, issuer, sdJWTPresentationOpts{
		vct:             "urn:fikua:padro:barcelona:1",
		claims:          map[string]any{"resident_municipality": "Barcelona"},
		holderPublicJWK: holderPub,
		holderPrivKey:   holderPriv,
		audience:        created.ClientID,
		nonce:           nonce,
	})

	vpTokenJSON := map[string]any{
		"pid":               []any{pidPresentation},
		"padro_attestation": []any{padroPresentation},
	}
	rawBytes, err := json.Marshal(vpTokenJSON)
	if err != nil {
		t.Fatal(err)
	}

	result, _, err := svc.HandleResponse(context.Background(), ResponseRequest{
		VPToken: string(rawBytes),
		State:   created.State,
	})
	if err != nil {
		t.Fatalf("HandleResponse returned a protocol error: %v", err)
	}
	if result.Status != StatusSuccess {
		t.Fatalf("expected success, got status=%q error=%q description=%q", result.Status, result.Error, result.ErrorDescription)
	}
	if result.Claims["given_name"] != "Alex" || result.Claims["resident_municipality"] != "Barcelona" {
		t.Fatalf("expected merged claims from both credentials, got: %+v", result.Claims)
	}
}

// TestHandleResponseMultiCredentialDifferentHolderFails is the negative
// counterpart: two individually-valid credentials from DIFFERENT holders
// must be rejected as a whole — this is the actual security property
// cryptographically_bound_to depends on (see verifyCrossCredentialBinding).
func TestHandleResponseMultiCredentialDifferentHolderFails(t *testing.T) {
	svc := newTestService(t)
	issuer := newTestIssuerKey(t)
	holderAPriv, holderAPub := testHolderKey(t)
	holderBPriv, holderBPub := testHolderKey(t)

	created, nonce := createMultiCredentialSession(t, svc)

	pidPresentation := buildSDJWTPresentation(t, issuer, sdJWTPresentationOpts{
		vct:             "eu.europa.ec.eudi.pid.1",
		claims:          map[string]any{"given_name": "Alex"},
		holderPublicJWK: holderAPub,
		holderPrivKey:   holderAPriv,
		audience:        created.ClientID,
		nonce:           nonce,
	})
	// A genuine, individually-valid padró attestation — but bound to a
	// DIFFERENT holder key than the PID above.
	padroPresentation := buildSDJWTPresentation(t, issuer, sdJWTPresentationOpts{
		vct:             "urn:fikua:padro:barcelona:1",
		claims:          map[string]any{"resident_municipality": "Barcelona"},
		holderPublicJWK: holderBPub,
		holderPrivKey:   holderBPriv,
		audience:        created.ClientID,
		nonce:           nonce,
	})

	vpTokenJSON := map[string]any{
		"pid":               []any{pidPresentation},
		"padro_attestation": []any{padroPresentation},
	}
	rawBytes, err := json.Marshal(vpTokenJSON)
	if err != nil {
		t.Fatal(err)
	}

	result, _, err := svc.HandleResponse(context.Background(), ResponseRequest{
		VPToken: string(rawBytes),
		State:   created.State,
	})
	if err != nil {
		t.Fatalf("HandleResponse returned a protocol error: %v", err)
	}
	if result.Status != StatusError {
		t.Fatal("expected the presentation to be rejected for a holder-key mismatch, got success")
	}

	polled, err := svc.GetResult(created.SessionID, "")
	if err != nil {
		t.Fatalf("GetResult: %v", err)
	}
	if polled.Status != StatusError {
		t.Fatalf("expected GetResult to report the failure, got: %+v", polled)
	}
}

func TestHandleResponseMissingCredentialFails(t *testing.T) {
	svc := newTestService(t)
	issuer := newTestIssuerKey(t)
	holderPriv, holderPub := testHolderKey(t)

	created, nonce := createMultiCredentialSession(t, svc)

	// Only the PID is presented — the wallet withheld the padró attestation.
	pidPresentation := buildSDJWTPresentation(t, issuer, sdJWTPresentationOpts{
		vct:             "eu.europa.ec.eudi.pid.1",
		claims:          map[string]any{"given_name": "Alex"},
		holderPublicJWK: holderPub,
		holderPrivKey:   holderPriv,
		audience:        created.ClientID,
		nonce:           nonce,
	})
	vpTokenJSON := map[string]any{"pid": []any{pidPresentation}}
	rawBytes, err := json.Marshal(vpTokenJSON)
	if err != nil {
		t.Fatal(err)
	}

	result, _, err := svc.HandleResponse(context.Background(), ResponseRequest{
		VPToken: string(rawBytes),
		State:   created.State,
	})
	if err != nil {
		t.Fatalf("HandleResponse returned a protocol error: %v", err)
	}
	if result.Status != StatusError {
		t.Fatal("expected rejection when a requested credential is missing entirely")
	}
}

func TestHandleResponseWrongStateFails(t *testing.T) {
	svc := newTestService(t)
	// An unknown state is a rejected *verification result* (the frontend
	// must be able to show "that presentation was rejected, and why"), not
	// a Go error — see HandleResponse's doc comment on its two-layer error
	// model.
	result, _, err := svc.HandleResponse(context.Background(), ResponseRequest{
		VPToken: "irrelevant",
		State:   "unknown-state",
	})
	if err != nil {
		t.Fatalf("unexpected protocol error: %v", err)
	}
	if result.Status != StatusError {
		t.Fatalf("expected a rejected result for an unknown state, got: %+v", result)
	}
}

func TestHandleResponseMissingVPTokenFails(t *testing.T) {
	svc := newTestService(t)
	created, err := svc.CreateSession(CreateSessionRequest{Credentials: singleCredentialRequest()})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	_, _, err = svc.HandleResponse(context.Background(), ResponseRequest{State: created.State})
	if err == nil {
		t.Fatal("expected an error for a missing vp_token")
	}
}

func TestGetResultPendingBeforePresentation(t *testing.T) {
	svc := newTestService(t)
	created, err := svc.CreateSession(CreateSessionRequest{Credentials: singleCredentialRequest()})
	if err != nil {
		t.Fatalf("CreateSession: %v", err)
	}
	result, err := svc.GetResult(created.SessionID, created.ResultToken)
	if err != nil {
		t.Fatalf("GetResult: %v", err)
	}
	if result.Status != StatusError || result.Error != "pending" {
		t.Fatalf("expected a pending status before any presentation, got: %+v", result)
	}
}

func TestGetResultUnknownSessionFails(t *testing.T) {
	svc := newTestService(t)
	if _, err := svc.GetResult("does-not-exist", ""); err == nil {
		t.Fatal("expected an error for an unknown session")
	}
}

func TestResultURI(t *testing.T) {
	svc := newTestService(t)
	got := svc.ResultURI("abc123")
	want := "https://verifier.example" + APIPrefix + "/result/abc123"
	if got != want {
		t.Fatalf("ResultURI = %q, want %q", got, want)
	}
}

// TestInternalSessionResultHasNoClaims: the session id of a bridge login is
// in its QR code, so its public result must not carry the claims; the
// bridge reads them in process.
func TestInternalSessionResultHasNoClaims(t *testing.T) {
	svc := newTestService(t)
	issuer := newTestIssuerKey(t)
	holderPriv, holderPub := testHolderKey(t)

	created, err := svc.CreateSession(CreateSessionRequest{Credentials: singleCredentialRequest(), Internal: true})
	if err != nil {
		t.Fatal(err)
	}
	sess, _ := svc.sessions.FindVerification(created.SessionID)
	presentation := buildSDJWTPresentation(t, issuer, sdJWTPresentationOpts{
		vct: "eu.europa.ec.eudi.pid.1", claims: map[string]any{"given_name": "Alex"},
		holderPublicJWK: holderPub, holderPrivKey: holderPriv, audience: created.ClientID, nonce: sess.Nonce,
	})
	result, respSession, err := svc.HandleResponse(context.Background(), ResponseRequest{VPToken: presentation, State: created.State})
	if err != nil || result.Status != StatusSuccess || !respSession.Internal {
		t.Fatalf("HandleResponse = %+v internal=%v, %v", result, respSession.Internal, err)
	}

	polled, err := svc.GetResult(created.SessionID, created.ResultToken)
	if err != nil || polled.Status != StatusSuccess || len(polled.Claims) != 0 {
		t.Fatalf("public result = %+v, %v; want success without claims", polled, err)
	}
	inProcess, _ := svc.Session(created.SessionID)
	if inProcess.VerifiedClaims["requested_credential"]["given_name"] != "Alex" {
		t.Fatalf("the bridge must still read the claims: %+v", inProcess.VerifiedClaims)
	}
}

// TestHandleResponseRefusesAnotherVCT: a valid credential of a type that
// was not asked for is refused (OIDF oid4vp-1final-verifier-wrong-vct).
func TestHandleResponseRefusesAnotherVCT(t *testing.T) {
	svc := newTestService(t)
	issuer := newTestIssuerKey(t)
	holderPriv, holderPub := testHolderKey(t)
	created, nonce := createSingleCredentialSession(t, svc)

	presentation := buildSDJWTPresentation(t, issuer, sdJWTPresentationOpts{
		vct:             "urn:example:another-credential",
		claims:          map[string]any{"given_name": "Alex"},
		holderPublicJWK: holderPub,
		holderPrivKey:   holderPriv,
		audience:        created.ClientID,
		nonce:           nonce,
	})
	result, _, err := svc.HandleResponse(context.Background(), ResponseRequest{VPToken: presentation, State: created.State})
	if err != nil {
		t.Fatalf("HandleResponse returned a protocol error: %v", err)
	}
	if result.Status == StatusSuccess || !strings.Contains(result.ErrorDescription, "vct") {
		t.Fatalf("a credential of another vct was accepted: %+v", result)
	}
}

func TestCheckVCT(t *testing.T) {
	asked := session.DCQLCredentialQuery{Meta: &session.DCQLMeta{VCTValues: []string{"urn:eudi:pid:1", "eu.europa.ec.eudi.pid.1"}}}
	if checkVCT(asked, "urn:eudi:pid:1") != nil || checkVCT(asked, "eu.europa.ec.eudi.pid.1") != nil {
		t.Error("an asked vct was refused")
	}
	if checkVCT(asked, "urn:other") == nil || checkVCT(asked, "") == nil {
		t.Error("another or a missing vct was accepted")
	}
	if checkVCT(session.DCQLCredentialQuery{}, "anything") != nil {
		t.Error("a query without vct_values must not restrict the vct")
	}
}

// presentSingleCredential creates a session and presents a valid PID to it.
func presentSingleCredential(t *testing.T, svc *Service) (CreateSessionResult, string) {
	t.Helper()
	issuer := newTestIssuerKey(t)
	holderPriv, holderPub := testHolderKey(t)
	created, nonce := createSingleCredentialSession(t, svc)
	presentation := buildSDJWTPresentation(t, issuer, sdJWTPresentationOpts{
		vct: "eu.europa.ec.eudi.pid.1", claims: map[string]any{"given_name": "Alex"},
		holderPublicJWK: holderPub, holderPrivKey: holderPriv, audience: created.ClientID, nonce: nonce,
	})
	result, _, err := svc.HandleResponse(context.Background(), ResponseRequest{VPToken: presentation, State: created.State})
	if err != nil || result.Status != StatusSuccess {
		t.Fatalf("HandleResponse = %+v, %v", result, err)
	}
	return created, presentation
}

// TestGetResultClaimsNeedResultToken: the session id is in the QR code, so
// whoever saw it gets the status only (fikua-ohvea#61).
func TestGetResultClaimsNeedResultToken(t *testing.T) {
	svc := newTestService(t)
	created, _ := presentSingleCredential(t, svc)
	if created.ResultToken == "" {
		t.Fatal("an API session must get a result token")
	}
	for name, token := range map[string]string{"none": "", "wrong": "not-the-token"} {
		polled, err := svc.GetResult(created.SessionID, token)
		if err != nil || polled.Status != StatusSuccess || len(polled.Claims) != 0 {
			t.Fatalf("%s token: result = %+v, %v; want success without claims", name, polled, err)
		}
	}
	polled, err := svc.GetResult(created.SessionID, created.ResultToken)
	if err != nil || polled.Claims["given_name"] != "Alex" {
		t.Fatalf("with the token: result = %+v, %v; want the claims", polled, err)
	}
}

// TestHandleResponseRefusesSecondResponse: a completed session keeps its
// outcome; a second response is refused (fikua-ohvea#62).
func TestHandleResponseRefusesSecondResponse(t *testing.T) {
	svc := newTestService(t)
	created, presentation := presentSingleCredential(t, svc)

	again, _, err := svc.HandleResponse(context.Background(), ResponseRequest{VPToken: presentation, State: created.State})
	if err != nil || again.Status != StatusError || again.Error != "invalid_request" {
		t.Fatalf("second response = %+v, %v; want invalid_request", again, err)
	}
	polled, _ := svc.GetResult(created.SessionID, created.ResultToken)
	if polled.Status != StatusSuccess || polled.Claims["given_name"] != "Alex" {
		t.Fatalf("the first outcome must stay: %+v", polled)
	}
}

func TestResultTokenMatches(t *testing.T) {
	cases := []struct {
		expected, got string
		want          bool
	}{
		{"abc", "abc", true},
		{"abc", "abd", false},
		{"abc", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		if got := resultTokenMatches(c.expected, c.got); got != c.want {
			t.Errorf("resultTokenMatches(%q, %q) = %v, want %v", c.expected, c.got, got, c.want)
		}
	}
}

// fakeIssuers trusts every issuer, or refuses with err.
type fakeIssuers struct {
	err   error
	asked string
	chain []*x509.Certificate
}

func (f *fakeIssuers) FindIssuer(_ context.Context, credentialType string, chain []*x509.Certificate) (trust.Provider, error) {
	f.asked, f.chain = credentialType, chain
	return trust.Provider{Name: "Test Provider"}, f.err
}

// presentPID answers a new PID session with a credential of issuer.
func presentPID(t *testing.T, svc *Service, issuer testIssuerKey, status map[string]any) Result {
	t.Helper()
	holderPriv, holderPub := testHolderKey(t)
	created, nonce := createSingleCredentialSession(t, svc)
	presentation := buildSDJWTPresentation(t, issuer, sdJWTPresentationOpts{
		vct:             "eu.europa.ec.eudi.pid.1",
		claims:          map[string]any{"given_name": "Alex"},
		holderPublicJWK: holderPub,
		holderPrivKey:   holderPriv,
		audience:        created.ClientID,
		nonce:           nonce,
		status:          status,
	})
	result, _, err := svc.HandleResponse(context.Background(), ResponseRequest{VPToken: presentation, State: created.State})
	if err != nil {
		t.Fatalf("HandleResponse returned a protocol error: %v", err)
	}
	return result
}

func TestHandleResponseChecksTheIssuer(t *testing.T) {
	svc := newTestService(t)
	issuers := svc.issuers.(*fakeIssuers)
	issuer := newTestIssuerKey(t)

	if result := presentPID(t, svc, issuer, nil); result.Status != StatusSuccess {
		t.Fatalf("trusted issuer: %+v", result)
	}
	if issuers.asked != "eu.europa.ec.eudi.pid.1" || len(issuers.chain) != 1 || !bytes.Equal(issuers.chain[0].Raw, issuer.leafDER) {
		t.Errorf("asked for %q with %d certificates", issuers.asked, len(issuers.chain))
	}

	issuers.err = trust.ErrNotTrusted
	if result := presentPID(t, svc, issuer, nil); result.Status != StatusError || !strings.Contains(result.ErrorDescription, "not in the trusted list") {
		t.Errorf("issuer not in the list: %+v", result)
	}
}

func TestHandleResponseRefusesAStatusItCannotRead(t *testing.T) {
	svc := newTestService(t)
	for name, status := range map[string]map[string]any{
		"no status_list":   {"other": "x"},
		"uri not allowed":  {"status_list": map[string]any{"idx": 0, "uri": "http://issuer.example/status"}},
		"idx not a number": {"status_list": map[string]any{"idx": "0", "uri": "https://issuer.example/status"}},
	} {
		if result := presentPID(t, svc, newTestIssuerKey(t), status); result.Status != StatusError || !strings.Contains(result.ErrorDescription, "status") {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// The wallet learns that the check failed, not the address nor the reason.
func TestRevocationFailureDoesNotTellTheAddress(t *testing.T) {
	issuer := newTestIssuerKey(t)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test-issuer"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		CRLDistributionPoints: []string{"http://127.0.0.1:1/ca.crl"},
		IssuingCertificateURL: []string{"http://127.0.0.1:1/ca.crt"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &issuer.priv.PublicKey, issuer.priv)
	if err != nil {
		t.Fatal(err)
	}
	issuer.x5cChain = &joseCert.Chain{}
	if err := issuer.x5cChain.AddString(base64.StdEncoding.EncodeToString(der)); err != nil {
		t.Fatal(err)
	}
	result := presentPID(t, newTestService(t), issuer, nil)
	if result.Status != StatusError || !strings.HasSuffix(result.ErrorDescription, "the revocation of the issuer certificate cannot be checked") {
		t.Fatalf("got %+v", result)
	}
}

// The address of the request is in the QR code: whoever asks for it again must
// not reopen a session that has its outcome.
func TestTheRequestDoesNotReopenAnAnsweredSession(t *testing.T) {
	svc := newTestService(t)
	created, presentation := presentSingleCredential(t, svc)

	if _, err := svc.GetRequestObject(created.SessionID); err != nil {
		t.Fatal(err)
	}
	again, _, err := svc.HandleResponse(context.Background(), ResponseRequest{VPToken: presentation, State: created.State})
	if err != nil || again.Error != "invalid_request" {
		t.Errorf("second response = %+v, %v; want invalid_request", again, err)
	}
	if polled, _ := svc.GetResult(created.SessionID, created.ResultToken); polled.Status != StatusSuccess || polled.Claims["given_name"] != "Alex" {
		t.Errorf("the first outcome must stay: %+v", polled)
	}
}

// slowIssuers holds every presentation until all of them have arrived.
type slowIssuers struct{ all *sync.WaitGroup }

func (f *slowIssuers) FindIssuer(context.Context, string, []*x509.Certificate) (trust.Provider, error) {
	f.all.Done()
	f.all.Wait()
	return trust.Provider{}, nil
}

func TestOfTwoResponsesAtTheSameTimeOnlyOneCounts(t *testing.T) {
	var arrived, done sync.WaitGroup
	arrived.Add(2)
	svc := NewService("https://verifier.example", testSigningKey(t), session.NewStore(), ResponseModeDirectPost, &slowIssuers{all: &arrived})
	issuer := newTestIssuerKey(t)
	holderPriv, holderPub := testHolderKey(t)
	created, nonce := createSingleCredentialSession(t, svc)
	accepted := make(chan string, 2)
	for _, name := range []string{"Alex", "Eve"} {
		presentation := buildSDJWTPresentation(t, issuer, sdJWTPresentationOpts{
			vct: "eu.europa.ec.eudi.pid.1", claims: map[string]any{"given_name": name},
			holderPublicJWK: holderPub, holderPrivKey: holderPriv, audience: created.ClientID, nonce: nonce,
		})
		done.Go(func() {
			if result, _, err := svc.HandleResponse(context.Background(), ResponseRequest{VPToken: presentation, State: created.State}); err == nil && result.Status == StatusSuccess {
				accepted <- name
			}
		})
	}
	done.Wait()
	close(accepted)
	first := <-accepted
	if second, more := <-accepted; first == "" || more {
		t.Fatalf("accepted %q and %q, want only one", first, second)
	}
	if polled, _ := svc.GetResult(created.SessionID, created.ResultToken); polled.Claims["given_name"] != first {
		t.Errorf("the client reads %v, and the accepted one was %q", polled.Claims, first)
	}
}
