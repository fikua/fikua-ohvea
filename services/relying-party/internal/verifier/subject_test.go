package verifier

import (
	"context"
	"testing"
)

// The same credential, presented twice, gives two identifiers that have
// nothing in common: the `sub` of a login does not let anybody follow the
// person (ARF 3.0 OIA_16).
func TestSubjectIsNewForEachPresentation(t *testing.T) {
	svc := newTestService(t)
	holderPriv, holderPub := testHolderKey(t)
	issuer := newTestIssuerKey(t)
	seen := map[string]bool{}
	for range 2 {
		created, nonce := createSingleCredentialSession(t, svc)
		presentation := buildSDJWTPresentation(t, issuer, sdJWTPresentationOpts{
			vct: "eu.europa.ec.eudi.pid.1", claims: map[string]any{"given_name": "Erika"},
			holderPublicJWK: holderPub, holderPrivKey: holderPriv,
			audience: created.ClientID, nonce: nonce,
		})
		result, _, err := svc.HandleResponse(context.Background(), ResponseRequest{VPToken: presentation, State: created.State})
		if err != nil || result.Status != StatusSuccess {
			t.Fatalf("HandleResponse = %+v, %v", result, err)
		}
		v, ok := svc.Session(created.SessionID)
		if !ok || len(v.SubjectID) < 22 {
			t.Fatalf("subject = %q, want 128 random bits", v.SubjectID)
		}
		seen[v.SubjectID] = true
	}
	if len(seen) != 2 {
		t.Error("the same credential gave the same subject twice")
	}
}

// A discarded session is gone, and accepts no other response.
func TestDiscardDeletesTheSession(t *testing.T) {
	svc := newTestService(t)
	created, _ := createSingleCredentialSession(t, svc)
	svc.Discard(created.SessionID)
	if _, ok := svc.Session(created.SessionID); ok {
		t.Error("the session is still there")
	}
	result, _, err := svc.HandleResponse(context.Background(), ResponseRequest{VPToken: "x", State: created.State})
	if err != nil || result.Status != StatusError {
		t.Errorf("a response to a discarded session = %+v, %v; want an error result", result, err)
	}
	svc.Discard("unknown")
}
