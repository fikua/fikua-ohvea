package authserver

import (
	"context"
	"net/url"
	"testing"
)

// fakeRecords is an in-memory IssuanceRecords: byState maps issuer_state to
// a record id, created collects what CreateRecord was asked to store.
type fakeRecords struct {
	byState map[string]string
	created []string
}

func (f *fakeRecords) FindByIssuerState(_ context.Context, issuerState string) (string, bool, error) {
	id, ok := f.byState[issuerState]
	return id, ok, nil
}

func (f *fakeRecords) CreateRecord(_ context.Context, credentialType string, _ map[string]any, _, _ string) (string, error) {
	f.created = append(f.created, credentialType)
	return "rec-created", nil
}

func newTestService(records IssuanceRecords) (*Service, *Store) {
	store := NewStore()
	return &Service{baseURL: "https://issuer.test", sessions: store, records: records}, store
}

func storePar(store *Store, extra map[string]string) string {
	params := map[string]string{"client_id": "wallet-1", "redirect_uri": "https://wallet.test/cb", "state": "s1", "scope": "urn:eudi:pid:1"}
	for k, v := range extra {
		params[k] = v
	}
	uri := requestURIPrefix + "abc"
	store.StoreParRequest(uri, params)
	return uri
}

func TestAuthorize_IssuerStateResolvesRecordAndMintsCodeImmediately(t *testing.T) {
	svc, store := newTestService(&fakeRecords{byState: map[string]string{"st": "rec-1"}})
	uri := storePar(store, map[string]string{"issuer_state": "st"})

	res, err := svc.HandleAuthorize(context.Background(), uri, "wallet-1", "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Code == "" || res.IdentifyRedirect != "" || res.RedirectURI != "https://wallet.test/cb" || res.State != "s1" {
		t.Fatalf("unexpected result %+v", res)
	}
	data, ok, _ := store.ConsumeAuthCode(res.Code)
	if !ok || data.Metadata["issuanceRecordId"] != "rec-1" {
		t.Fatalf("code not bound to the resolved record: %+v ok=%v", data, ok)
	}
}

func TestAuthorize_WithoutRecordDefersToIdentificationThenSecondVisitMintsCode(t *testing.T) {
	records := &fakeRecords{}
	svc, store := newTestService(records)
	uri := storePar(store, nil)

	first, err := svc.HandleAuthorize(context.Background(), uri, "wallet-1", "")
	if err != nil {
		t.Fatal(err)
	}
	if first.Code != "" || first.IdentifyRedirect == "" {
		t.Fatalf("first visit must only redirect to identification, got %+v", first)
	}
	u, err := url.Parse(first.IdentifyRedirect)
	if err != nil || u.Path != "/identify/" {
		t.Fatalf("bad identify redirect %q (%v)", first.IdentifyRedirect, err)
	}
	token := u.Query().Get("session")

	scope, err := svc.ResolveIdentifyScope(token)
	if err != nil || scope != "urn:eudi:pid:1" {
		t.Fatalf("scope = %q, %v", scope, err)
	}

	redirect, cookie, err := svc.CompleteIdentification(context.Background(), token, map[string]any{"given_name": "Ada"}, "manual", "")
	if err != nil || cookie == "" {
		t.Fatalf("complete: redirect=%q cookie=%q err=%v", redirect, cookie, err)
	}
	if len(records.created) != 1 || records.created[0] != "urn:eudi:pid:1" {
		t.Fatalf("record not created through the port: %v", records.created)
	}

	second, err := svc.HandleAuthorize(context.Background(), uri, "wallet-1", cookie)
	if err != nil {
		t.Fatal(err)
	}
	data, ok, _ := store.ConsumeAuthCode(second.Code)
	if !ok || data.Metadata["issuanceRecordId"] != "rec-created" {
		t.Fatalf("second visit must mint a code bound to the created record: %+v ok=%v", data, ok)
	}

	// A cookie minted for one request_uri must not satisfy another.
	other := requestURIPrefix + "other"
	store.StoreParRequest(other, map[string]string{"client_id": "wallet-1", "redirect_uri": "https://wallet.test/cb"})
	res, err := svc.HandleAuthorize(context.Background(), other, "wallet-1", cookie)
	if err != nil || res.Code != "" || res.IdentifyRedirect == "" {
		t.Fatalf("cookie leaked across request_uris: %+v err=%v", res, err)
	}
}

func TestAuthorize_RequestURIBoundToItsClient(t *testing.T) {
	svc, store := newTestService(&fakeRecords{})
	uri := storePar(store, nil)
	if _, err := svc.HandleAuthorize(context.Background(), uri, "someone-else", ""); err == nil {
		t.Fatal("expected an error when request_uri is presented by another client")
	}
}

func TestRejectIdentification_RedirectsWithAccessDenied(t *testing.T) {
	svc, store := newTestService(&fakeRecords{})
	uri := storePar(store, nil)
	first, _ := svc.HandleAuthorize(context.Background(), uri, "wallet-1", "")
	token := mustSession(t, first.IdentifyRedirect)

	redirect, err := svc.RejectIdentification(token)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(redirect)
	if u.Query().Get("error") != "access_denied" || u.Query().Get("state") != "s1" {
		t.Fatalf("unexpected reject redirect %q", redirect)
	}
}

func TestRevocation_ReusedCodeRevokesItsToken(t *testing.T) {
	_, store := newTestService(&fakeRecords{})
	code := store.CreateAuthCode(Data{SessionID: "x", Metadata: map[string]any{}})
	if _, ok, _ := store.ConsumeAuthCode(code); !ok {
		t.Fatal("first consume must succeed")
	}
	store.RecordIssuedJTI(code, "jti-1")
	if _, ok, reused := store.ConsumeAuthCode(code); ok || !reused {
		t.Fatalf("second consume: ok=%v reused=%v", ok, reused)
	}
	if store.IsRevoked("jti-1") {
		t.Fatal("not revoked until RevokeTokensForCode runs")
	}
	store.RevokeTokensForCode(code)
	if !store.IsRevoked("jti-1") || store.IsRevoked("other") {
		t.Fatal("jti-1 must be revoked and only it")
	}
}

func mustSession(t *testing.T, redirect string) string {
	t.Helper()
	u, err := url.Parse(redirect)
	if err != nil || u.Query().Get("session") == "" {
		t.Fatalf("no session in %q", redirect)
	}
	return u.Query().Get("session")
}
