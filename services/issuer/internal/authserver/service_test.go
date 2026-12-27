package authserver

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2/oauth2test"
)

const (
	baseURL  = oauth2test.BaseURL
	verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)

func challengeOf(v string) string {
	sum := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// fixture is a full authorization server (real minter and client
// attestation validator) plus one registered wallet: its attestation and the
// DPoP key it proves possession of.
type fixture struct {
	t       *testing.T
	svc     *Service
	store   *Store
	records *fakeRecords
	wia     string
	client  *oauth2test.WIA
	dpopKey *ecdsa.PrivateKey
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	store := NewStore()
	records := &fakeRecords{byState: map[string]string{}}
	minter := oauth2.NewMinter(oauth2test.LoadASKey(t), baseURL, baseURL)
	client := oauth2test.NewWIA(t, "wallet-1")
	wia, _ := client.JWTs(t)
	return &fixture{
		t: t, store: store, records: records, wia: wia, client: client,
		svc:     NewService(baseURL, store, records, minter, oauth2test.TrustAnyProvider),
		dpopKey: oauth2test.NewKey(t),
	}
}

func (f *fixture) pop() string { return f.client.NewPoP(f.t) }

func (f *fixture) proof(path string) string {
	return oauth2test.DPoPProof(f.t, f.dpopKey, "POST", baseURL+path)
}

func parParams(extra map[string]string) map[string]string {
	params := map[string]string{
		"client_id": "wallet-1", "redirect_uri": "https://wallet.test/cb", "state": "s1", "scope": "urn:eudi:pid:1",
		"response_type": "code", "code_challenge": challengeOf(verifier), "code_challenge_method": "S256",
	}
	for k, v := range extra {
		if v == "" {
			delete(params, k)
		} else {
			params[k] = v
		}
	}
	return params
}

// code runs PAR (bound to the fixture's DPoP key) and accepts a new offer of
// rec-1, returning an authorization code.
func (f *fixture) code() string {
	f.t.Helper()
	f.records.byState["st"] = "rec-1"
	f.records.closed = nil
	uri, _, err := f.svc.HandlePar(context.Background(), parParams(map[string]string{"issuer_state": "st"}), f.wia, f.pop(), f.proof("/oid4vci/v1/par"))
	if err != nil {
		f.t.Fatal(err)
	}
	ctx := context.Background()
	page, err := f.svc.HandleAuthorize(ctx, uri, "wallet-1", "")
	if err != nil {
		f.t.Fatal(err)
	}
	_, cookie, _, err := f.svc.AcceptOffer(ctx, mustSession(f.t, page.IdentifyRedirect), "12345678")
	if err != nil {
		f.t.Fatal(err)
	}
	res, err := f.svc.HandleAuthorize(ctx, uri, "wallet-1", cookie)
	if err != nil {
		f.t.Fatal(err)
	}
	return res.Code
}

func (f *fixture) token(req oauth2.TokenRequest) (oauth2.TokenResponse, error) {
	return f.svc.HandleAuthCodeToken(context.Background(), req, f.proof("/oid4vci/v1/token"), f.wia, f.pop())
}

func wantErr(t *testing.T, err error, status int, code, mention string) {
	t.Helper()
	exc, ok := err.(*oauth2.Exception)
	if !ok {
		t.Fatalf("error = %v (%T), want *oauth2.Exception", err, err)
	}
	if exc.HTTPStatus != status || exc.Err.Code != code || !strings.Contains(exc.Err.Description, mention) {
		t.Fatalf("error = %d %s %q, want %d %s mentioning %q", exc.HTTPStatus, exc.Err.Code, exc.Err.Description, status, code, mention)
	}
}

func TestHandlePar(t *testing.T) {
	f := newFixture(t)

	t.Run("stores the request and returns its request_uri and lifetime", func(t *testing.T) {
		uri, expires, err := f.svc.HandlePar(context.Background(), parParams(nil), f.wia, f.pop(), "")
		if err != nil || expires != 60 || !strings.HasPrefix(uri, requestURIPrefix) {
			t.Fatalf("= %q, %d, %v", uri, expires, err)
		}
		params, ok := f.store.PeekParRequest(uri)
		if !ok || params[boundClientIDKey] != "wallet-1" {
			t.Errorf("stored params %v (found %v) must carry the attested client", params, ok)
		}
	})

	t.Run("a DPoP proof on the PAR binds its key as dpop_jkt", func(t *testing.T) {
		uri, _, err := f.svc.HandlePar(context.Background(), parParams(nil), f.wia, f.pop(), f.proof("/oid4vci/v1/par"))
		if err != nil {
			t.Fatal(err)
		}
		want, _ := oauth2.DPoPThumbprint(oauth2test.PublicJWK(t, f.dpopKey))
		if params, _ := f.store.PeekParRequest(uri); params["dpop_jkt"] != want {
			t.Errorf("dpop_jkt = %q, want %q", params["dpop_jkt"], want)
		}
	})

	t.Run("a declared dpop_jkt that matches the proof is accepted", func(t *testing.T) {
		want, _ := oauth2.DPoPThumbprint(oauth2test.PublicJWK(t, f.dpopKey))
		if _, _, err := f.svc.HandlePar(context.Background(), parParams(map[string]string{"dpop_jkt": want}), f.wia, f.pop(), f.proof("/oid4vci/v1/par")); err != nil {
			t.Fatal(err)
		}
	})

	for _, tc := range []struct {
		name   string
		extra  map[string]string
		wia    string
		pop    string
		dpop   string
		status int
		code   string
		want   string
	}{
		{"request_uri pushed in", map[string]string{"request_uri": "urn:x"}, f.wia, f.pop(), "", 400, oauth2.InvalidRequest, "request_uri must not"},
		{"no client attestation", nil, "", "", "", 400, oauth2.InvalidRequest, "Client attestation is required"},
		{"broken client attestation", nil, "garbage", f.pop(), "", 401, oauth2.InvalidClient, "Invalid client attestation"},
		{"hybrid response type", map[string]string{"response_type": "code id_token"}, f.wia, f.pop(), "", 400, oauth2.UnsupportedResponseType, "response_type=code"},
		{"no PKCE challenge", map[string]string{"code_challenge": ""}, f.wia, f.pop(), "", 400, oauth2.InvalidRequest, "code_challenge is required"},
		{"plain PKCE", map[string]string{"code_challenge_method": "plain"}, f.wia, f.pop(), "", 400, oauth2.InvalidRequest, "S256"},
		{"no PKCE method", map[string]string{"code_challenge_method": ""}, f.wia, f.pop(), "", 400, oauth2.InvalidRequest, "S256"},
		{"invalid DPoP", nil, f.wia, f.pop(), "garbage", 400, oauth2.InvalidRequest, "Invalid DPoP proof"},
		{"DPoP for another endpoint", nil, f.wia, f.pop(), f.proof("/oid4vci/v1/token"), 400, oauth2.InvalidRequest, "htu mismatch"},
		{"dpop_jkt of another key", map[string]string{"dpop_jkt": "other"}, f.wia, f.pop(), f.proof("/oid4vci/v1/par"), 400, oauth2.InvalidRequest, "dpop_jkt does not match"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := f.svc.HandlePar(context.Background(), parParams(tc.extra), tc.wia, tc.pop, tc.dpop)
			wantErr(t, err, tc.status, tc.code, tc.want)
		})
	}
}

func TestHandleAuthorizeErrors(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	_, err := f.svc.HandleAuthorize(ctx, "", "", "")
	wantErr(t, err, 400, oauth2.InvalidRequest, "Missing request_uri")

	_, err = f.svc.HandleAuthorize(ctx, requestURIPrefix+"unknown", "", "")
	wantErr(t, err, 400, oauth2.InvalidRequest, "Invalid or expired request_uri")

	// An expired request_uri is indistinguishable from an unknown one.
	uri := requestURIPrefix + "old"
	f.store.StoreParRequest(uri, parParams(nil))
	f.store.mu.Lock()
	entry := f.store.parRequests[uri]
	entry.CreatedAt = time.Now().Add(-2 * parRequestTTL)
	f.store.parRequests[uri] = entry
	f.store.mu.Unlock()
	_, err = f.svc.HandleAuthorize(ctx, uri, "wallet-1", "")
	wantErr(t, err, 400, oauth2.InvalidRequest, "Invalid or expired request_uri")
	if _, ok := f.store.PeekParRequest(uri); ok {
		t.Error("an expired request_uri must be dropped")
	}

	// An unknown issuer_state is an ordinary miss and defers to identification.
	uri = requestURIPrefix + "stale"
	f.store.StoreParRequest(uri, parParams(map[string]string{"issuer_state": "stale"}))
	res, err := f.svc.HandleAuthorize(ctx, uri, "wallet-1", "")
	if err != nil || res.IdentifyRedirect == "" {
		t.Fatalf("stale issuer_state = %+v, %v", res, err)
	}
}

type failingRecords struct{ fakeRecords }

func (*failingRecords) FindOffer(context.Context, string) (Offer, bool, error) {
	return Offer{}, false, errors.New("db down")
}

func (*failingRecords) CloseOffer(context.Context, string, bool) (bool, error) {
	return false, errors.New("db down")
}

func (*failingRecords) CreateRecord(context.Context, string, map[string]any, string, string) (string, error) {
	return "", errors.New("db down")
}

func TestIssuanceRecordsUnavailableIsA503(t *testing.T) {
	store := NewStore()
	svc := &Service{baseURL: baseURL, sessions: store, records: &failingRecords{}}

	uri := requestURIPrefix + "x"
	store.StoreParRequest(uri, parParams(map[string]string{"issuer_state": "st"}))
	_, err := svc.HandleAuthorize(context.Background(), uri, "wallet-1", "")
	wantErr(t, err, 503, oauth2.InvalidRequest, "db down")

	pending := store.StorePendingAuth(map[string]string{"scope": "urn:eudi:pid:1", pendingRequestURIKey: uri})
	_, _, err = svc.CompleteIdentification(context.Background(), pending, nil, "manual", "")
	wantErr(t, err, 503, oauth2.InvalidRequest, "db down")
}

func TestIdentificationErrors(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	if _, err := f.svc.ResolveIdentifyScope("nope"); err == nil {
		t.Error("an unknown session must not resolve a scope")
	}
	_, _, err := f.svc.CompleteIdentification(ctx, "nope", nil, "manual", "")
	wantErr(t, err, 400, oauth2.InvalidRequest, "Invalid or expired identification session")
	_, _, err = f.svc.RejectIdentification(context.Background(), "nope")
	wantErr(t, err, 400, oauth2.InvalidRequest, "Invalid or expired identification session")

	noURI := f.store.StorePendingAuth(map[string]string{"scope": "urn:eudi:pid:1"})
	_, _, err = f.svc.CompleteIdentification(ctx, noURI, nil, "manual", "")
	wantErr(t, err, 400, oauth2.InvalidRequest, "missing its request_uri")

	noScope := f.store.StorePendingAuth(map[string]string{pendingRequestURIKey: requestURIPrefix + "x"})
	_, _, err = f.svc.CompleteIdentification(ctx, noScope, nil, "manual", "")
	wantErr(t, err, 400, oauth2.InvalidRequest, "Missing scope")

	badRedirect := f.store.StorePendingAuth(map[string]string{"redirect_uri": "http://[::1"})
	_, _, err = f.svc.RejectIdentification(context.Background(), badRedirect)
	wantErr(t, err, 400, oauth2.InvalidRequest, "Invalid redirect_uri")
}

func TestIdentificationIsReplaySafe(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()

	uri := requestURIPrefix + "r1"
	f.store.StoreParRequest(uri, parParams(nil))
	first, _ := f.svc.HandleAuthorize(ctx, uri, "wallet-1", "")
	token := mustSession(t, first.IdentifyRedirect)

	redirect, cookie, err := f.svc.CompleteIdentification(ctx, token, map[string]any{"given_name": "Ada"}, "manual", "")
	if err != nil || cookie == "" || !strings.HasPrefix(redirect, baseURL+"/oid4vci/v1/authorize?request_uri=") {
		t.Fatalf("= %q, %q, %v", redirect, cookie, err)
	}
	again, cookie2, err := f.svc.CompleteIdentification(ctx, token, nil, "manual", "")
	if err != nil || again != redirect || cookie2 != "" {
		t.Fatalf("replay = %q, %q, %v: the same redirect and no second cookie", again, cookie2, err)
	}
	if len(f.records.created) != 1 {
		t.Errorf("a replay must not create a second record, got %d", len(f.records.created))
	}

	uri2 := requestURIPrefix + "r2"
	f.store.StoreParRequest(uri2, parParams(nil))
	second, _ := f.svc.HandleAuthorize(ctx, uri2, "wallet-1", "")
	token2 := mustSession(t, second.IdentifyRedirect)
	denied, _, err := f.svc.RejectIdentification(context.Background(), token2)
	if err != nil {
		t.Fatal(err)
	}
	if replay, _, err := f.svc.RejectIdentification(context.Background(), token2); err != nil || replay != denied {
		t.Fatalf("reject replay = %q, %v", replay, err)
	}
	if replay, _, err := f.svc.CompleteIdentification(ctx, token2, nil, "manual", ""); err != nil || replay != denied {
		t.Fatalf("a rejected session cannot then be completed: %q, %v", replay, err)
	}
}

func TestRejectOmitsStateWhenThereIsNone(t *testing.T) {
	f := newFixture(t)
	token := f.store.StorePendingAuth(map[string]string{"redirect_uri": "https://wallet.test/cb"})
	redirect, _, err := f.svc.RejectIdentification(context.Background(), token)
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := url.Parse(redirect); u.Query().Has("state") || u.Query().Get("error") != "access_denied" {
		t.Errorf("redirect = %q", redirect)
	}
}

func TestBuildAuthorizationRedirect(t *testing.T) {
	got, err := BuildAuthorizationRedirect(AuthorizeResult{Code: "c", RedirectURI: "https://w/cb?dummy1=lorem", State: "s"}, baseURL)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(got)
	q := u.Query()
	if q.Get("dummy1") != "lorem" || q.Get("code") != "c" || q.Get("state") != "s" || q.Get("iss") != baseURL {
		t.Errorf("redirect %q must keep the registered query and add code, state and iss", got)
	}

	noState, _ := BuildAuthorizationRedirect(AuthorizeResult{Code: "c", RedirectURI: "https://w/cb"}, baseURL)
	if strings.Contains(noState, "state=") {
		t.Errorf("redirect %q must omit an empty state", noState)
	}

	if _, err := BuildAuthorizationRedirect(AuthorizeResult{RedirectURI: "http://[::1"}, baseURL); err == nil {
		t.Error("an unparseable redirect_uri must be an error")
	}
}

func TestHandleAuthCodeTokenMintsADPoPBoundToken(t *testing.T) {
	f := newFixture(t)
	resp, err := f.token(oauth2.TokenRequest{Code: f.code(), CodeVerifier: verifier, ClientID: "wallet-1"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.AccessToken == "" || resp.TokenType != "DPoP" || resp.ExpiresIn != int(oauth2.AccessTokenTTL.Seconds()) {
		t.Fatalf("unexpected response %+v", resp)
	}
}

func TestHandleAuthCodeTokenRejects(t *testing.T) {
	f := newFixture(t)
	other := oauth2test.NewKey(t)
	otherWIA, otherPoP := oauth2test.NewWIA(t, "wallet-2").JWTs(t)

	for _, tc := range []struct {
		name   string
		run    func() error
		status int
		code   string
		want   string
	}{
		{"broken attestation", func() error {
			_, err := f.svc.HandleAuthCodeToken(context.Background(), oauth2.TokenRequest{Code: f.code(), CodeVerifier: verifier}, f.proof("/oid4vci/v1/token"), "garbage", f.pop())
			return err
		}, 401, oauth2.InvalidClient, "Invalid client attestation"},
		{"no attestation", func() error {
			_, err := f.svc.HandleAuthCodeToken(context.Background(), oauth2.TokenRequest{Code: f.code(), CodeVerifier: verifier}, f.proof("/oid4vci/v1/token"), "", "")
			return err
		}, 400, oauth2.InvalidRequest, "Client attestation is required"},
		{"client_id of another client", func() error {
			_, err := f.token(oauth2.TokenRequest{Code: f.code(), CodeVerifier: verifier, ClientID: "wallet-2"})
			return err
		}, 401, oauth2.InvalidClient, "does not match the attested client"},
		{"no DPoP proof", func() error {
			_, err := f.svc.HandleAuthCodeToken(context.Background(), oauth2.TokenRequest{Code: f.code(), CodeVerifier: verifier}, "", f.wia, f.pop())
			return err
		}, 400, oauth2.InvalidRequest, "Missing DPoP proof"},
		{"no code", func() error {
			_, err := f.token(oauth2.TokenRequest{CodeVerifier: verifier})
			return err
		}, 400, oauth2.InvalidGrant, "Missing authorization code"},
		{"unknown code", func() error {
			_, err := f.token(oauth2.TokenRequest{Code: "nope", CodeVerifier: verifier})
			return err
		}, 400, oauth2.InvalidGrant, "Invalid authorization code"},
		{"code issued to another client", func() error {
			_, err := f.svc.HandleAuthCodeToken(context.Background(), oauth2.TokenRequest{Code: f.code(), CodeVerifier: verifier}, f.proof("/oid4vci/v1/token"), otherWIA, otherPoP)
			return err
		}, 400, oauth2.InvalidGrant, "not issued to this client"},
		{"DPoP key other than the one bound at PAR", func() error {
			_, err := f.svc.HandleAuthCodeToken(context.Background(), oauth2.TokenRequest{Code: f.code(), CodeVerifier: verifier},
				oauth2test.DPoPProof(t, other, "POST", baseURL+"/oid4vci/v1/token"), f.wia, f.pop())
			return err
		}, 400, oauth2.InvalidGrant, "DPoP proof key does not match"},
		{"no code_verifier", func() error {
			_, err := f.token(oauth2.TokenRequest{Code: f.code()})
			return err
		}, 400, oauth2.InvalidGrant, "Missing code_verifier"},
		{"wrong code_verifier", func() error {
			_, err := f.token(oauth2.TokenRequest{Code: f.code(), CodeVerifier: "not-the-verifier"})
			return err
		}, 400, oauth2.InvalidGrant, "PKCE verification failed"},
		{"expired code", func() error {
			code := f.code()
			f.store.mu.Lock()
			d := f.store.authCodes[code]
			d.CreatedAt = time.Now().Add(-2 * authCodeTTL)
			f.store.authCodes[code] = d
			f.store.mu.Unlock()
			_, err := f.token(oauth2.TokenRequest{Code: code, CodeVerifier: verifier})
			return err
		}, 400, oauth2.InvalidGrant, "Invalid authorization code"},
		{"code without a stored challenge", func() error {
			code := f.store.CreateAuthCode(Data{Metadata: map[string]any{}})
			_, err := f.token(oauth2.TokenRequest{Code: code, CodeVerifier: verifier})
			return err
		}, 400, oauth2.InvalidGrant, "PKCE verification failed"},
	} {
		t.Run(tc.name, func(t *testing.T) { wantErr(t, tc.run(), tc.status, tc.code, tc.want) })
	}
}

func TestReusingACodeRevokesTheTokenItMinted(t *testing.T) {
	f := newFixture(t)
	code := f.code()
	req := oauth2.TokenRequest{Code: code, CodeVerifier: verifier}
	if _, err := f.token(req); err != nil {
		t.Fatal(err)
	}
	jti := f.store.issuedJTIByCode[code]
	if jti == "" || f.svc.IsRevoked(jti) {
		t.Fatalf("jti %q must be recorded and not yet revoked", jti)
	}

	_, err := f.token(req)
	wantErr(t, err, 400, oauth2.InvalidGrant, "Invalid authorization code")
	if !f.svc.IsRevoked(jti) {
		t.Error("the token minted from a reused code must be revoked")
	}
}

func TestRefreshToken(t *testing.T) {
	f := newFixture(t)
	f.client.Claims["client_status"] = oauth2test.StatusClaim(3, 40*24*time.Hour)
	f.wia, _ = f.client.JWTs(t)
	first, err := f.token(oauth2.TokenRequest{Code: f.code(), CodeVerifier: verifier})
	if err != nil || first.RefreshToken == "" {
		t.Fatalf("%+v, %v", first, err)
	}
	refresh := func(token string, dpop *ecdsa.PrivateKey, client *oauth2test.WIA) (oauth2.TokenResponse, error) {
		wia, _ := client.JWTs(t)
		return f.svc.HandleRefreshToken(context.Background(), oauth2.TokenRequest{RefreshToken: token},
			oauth2test.DPoPProof(t, dpop, "POST", baseURL+"/oid4vci/v1/token"), wia, client.NewPoP(t))
	}
	again, err := refresh(first.RefreshToken, f.dpopKey, f.client)
	if err != nil || again.AccessToken == "" || again.RefreshToken != "" {
		t.Fatalf("%+v, %v", again, err)
	}
	if got := f.records.wallets; len(got) != 2 || got[0].Index != 3 {
		t.Errorf("wallets kept: %+v", got)
	}
	// Another wallet unit has not the keys of this one (ISSU_65).
	_, err = refresh(first.RefreshToken, oauth2test.NewKey(t), f.client)
	wantErr(t, err, 400, oauth2.InvalidGrant, "refresh token")
	_, err = refresh(first.RefreshToken, f.dpopKey, oauth2test.NewWIA(t, "wallet-1"))
	wantErr(t, err, 400, oauth2.InvalidGrant, "refresh token")
	_, err = refresh("", f.dpopKey, f.client)
	wantErr(t, err, 400, oauth2.InvalidGrant, "refresh token")
}
