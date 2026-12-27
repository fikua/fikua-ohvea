package authserver

import (
	"context"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/walletunit"
)

// fakeRecords is an in-memory IssuanceRecords: byState maps issuer_state to
// a record id, closed has the offers that were answered, created collects what CreateRecord was asked to store.
type fakeRecords struct {
	byState map[string]string
	closed  map[string]bool
	created []string
	wallets []walletunit.Status
	holder  string // of the refresh token
}

func (f *fakeRecords) FindOffer(_ context.Context, issuerState string) (Offer, bool, error) {
	id, ok := f.byState[issuerState]
	if !ok {
		return Offer{}, false, nil
	}
	return Offer{RecordID: id, CredentialType: "urn:eudi:pid:1", Open: !f.closed[id]}, true, nil
}

func (f *fakeRecords) CloseOffer(_ context.Context, recordID string, _ bool) (bool, error) {
	if f.closed[recordID] {
		return false, nil
	}
	if f.closed == nil {
		f.closed = map[string]bool{}
	}
	f.closed[recordID] = true
	return true, nil
}

func (f *fakeRecords) CreateRecord(_ context.Context, credentialType string, _ map[string]any, _, _ string) (string, error) {
	f.created = append(f.created, credentialType)
	return "rec-created", nil
}

func (f *fakeRecords) CheckActivation(_ context.Context, _, code string) (bool, int, error) {
	return code == "12345678", 4, nil
}

func (f *fakeRecords) KeepWallet(_ context.Context, _ string, w walletunit.Status) error {
	f.wallets = append(f.wallets, w)
	return nil
}

func (f *fakeRecords) AllowReissue(_ context.Context, recordID, holder string) (string, error) {
	f.holder = holder
	return "refresh-" + recordID, nil
}

func (f *fakeRecords) Reissue(_ context.Context, token, holder string) (string, bool, error) {
	id, ok := strings.CutPrefix(token, "refresh-")
	return id, ok && holder == f.holder, nil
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

// openOffer starts an authorization with the issuer_state of rec-1's offer
// and returns its request_uri and the session of the page.
func openOffer(t *testing.T, svc *Service, store *Store, name string) (uri, session string) {
	t.Helper()
	uri = requestURIPrefix + name
	store.StoreParRequest(uri, parParams(map[string]string{"issuer_state": "st"}))
	res, err := svc.HandleAuthorize(context.Background(), uri, "wallet-1", "")
	if err != nil {
		t.Fatal(err)
	}
	if res.Code != "" {
		t.Fatalf("an offer must not mint a code without the person's decision: %+v", res)
	}
	return uri, mustSession(t, res.IdentifyRedirect)
}

func TestOffer_AcceptedOnceMintsACodeForItsRecord(t *testing.T) {
	ctx := context.Background()
	svc, store := newTestService(&fakeRecords{byState: map[string]string{"st": "rec-1"}})
	uri, session := openOffer(t, svc, store, "a")
	_, rival := openOffer(t, svc, store, "b")

	if credentialType, isOffer, err := svc.PendingOffer(session); err != nil || !isOffer || credentialType != "urn:eudi:pid:1" {
		t.Fatalf("pending offer = %q, %v, %v", credentialType, isOffer, err)
	}
	_, _, err := svc.CompleteIdentification(ctx, session, map[string]any{"given_name": "Eve"}, "manual", "")
	wantErr(t, err, 400, oauth2.InvalidRequest, "accept or reject")

	redirect, cookie, recordID, err := svc.AcceptOffer(ctx, session, "12345678")
	if err != nil || cookie == "" || recordID != "rec-1" {
		t.Fatalf("accept = %q, %q, %q, %v", redirect, cookie, recordID, err)
	}
	if replay, cookie, _, err := svc.AcceptOffer(ctx, session, "12345678"); err != nil || replay != redirect || cookie != "" {
		t.Fatalf("a second click must replay without a new cookie: %q, %q, %v", replay, cookie, err)
	}

	// A page that was already open for the same offer cannot use it.
	_, _, _, err = svc.AcceptOffer(ctx, rival, "12345678")
	wantErr(t, err, 400, oauth2.InvalidRequest, "already used")
	// Nor can a new authorization.
	late := requestURIPrefix + "c"
	store.StoreParRequest(late, parParams(map[string]string{"issuer_state": "st"}))
	_, err = svc.HandleAuthorize(ctx, late, "wallet-1", "")
	wantErr(t, err, 400, oauth2.InvalidRequest, "already used")

	res, err := svc.HandleAuthorize(ctx, uri, "wallet-1", cookie)
	if err != nil {
		t.Fatal(err)
	}
	if data, ok, _ := store.ConsumeAuthCode(res.Code); !ok || data.Metadata["issuanceRecordId"] != "rec-1" {
		t.Fatalf("code not bound to the offer's record: %+v ok=%v", data, ok)
	}
}

func TestOffer_RejectedIsClosed(t *testing.T) {
	ctx := context.Background()
	svc, store := newTestService(&fakeRecords{byState: map[string]string{"st": "rec-1"}})
	_, session := openOffer(t, svc, store, "a")
	_, rival := openOffer(t, svc, store, "b")

	redirect, recordID, err := svc.RejectIdentification(ctx, session)
	if err != nil || recordID != "rec-1" {
		t.Fatalf("reject = %q, %q, %v", redirect, recordID, err)
	}
	if u, _ := url.Parse(redirect); u.Query().Get("error") != "access_denied" {
		t.Errorf("redirect = %q", redirect)
	}
	_, _, _, err = svc.AcceptOffer(ctx, rival, "12345678")
	wantErr(t, err, 400, oauth2.InvalidRequest, "already used")
	_, rejectedTwice, err := svc.RejectIdentification(ctx, rival)
	if err == nil || rejectedTwice != "" {
		t.Errorf("the rival session was consumed: %q, %v", rejectedTwice, err)
	}
}

func TestAcceptOffer_NeedsAnOffer(t *testing.T) {
	ctx := context.Background()
	svc, store := newTestService(&fakeRecords{})
	_, _, _, err := svc.AcceptOffer(ctx, "nope", "12345678")
	wantErr(t, err, 400, oauth2.InvalidRequest, "expired identification session")

	// A client cannot push the server's own keys to skip identification.
	uri := storePar(store, map[string]string{pendingOfferKey: "rec-of-someone", pendingOfferTypeKey: "x"})
	res, err := svc.HandleAuthorize(ctx, uri, "wallet-1", "")
	if err != nil {
		t.Fatal(err)
	}
	session := mustSession(t, res.IdentifyRedirect)
	_, _, _, err = svc.AcceptOffer(ctx, session, "12345678")
	wantErr(t, err, 400, oauth2.InvalidRequest, "no credential offer")
	// The refusal leaves the session usable.
	if _, _, err := svc.CompleteIdentification(ctx, session, map[string]any{"given_name": "Ada"}, "manual", ""); err != nil {
		t.Error(err)
	}
}

// The person may take longer on the page than the request_uri lives.
func TestAuthorize_SecondVisitOutlivesTheRequestURI(t *testing.T) {
	ctx := context.Background()
	svc, store := newTestService(&fakeRecords{byState: map[string]string{"st": "rec-1"}})
	uri, session := openOffer(t, svc, store, "a")
	_, cookie, _, err := svc.AcceptOffer(ctx, session, "12345678")
	if err != nil {
		t.Fatal(err)
	}
	expired := store.parRequests[uri]
	expired.CreatedAt = time.Now().Add(-2 * parRequestTTL)
	store.parRequests[uri] = expired

	_, err = svc.HandleAuthorize(ctx, uri, "someone-else", cookie)
	wantErr(t, err, 400, oauth2.InvalidRequest, "different client")
	if res, err := svc.HandleAuthorize(ctx, uri, "wallet-1", cookie); err != nil || res.Code == "" {
		t.Fatalf("second visit = %+v, %v", res, err)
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

	redirect, _, err := svc.RejectIdentification(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(redirect)
	if u.Query().Get("error") != "access_denied" || u.Query().Get("state") != "s1" || u.Query().Get("iss") != svc.baseURL {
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
