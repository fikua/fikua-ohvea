package issuance

import (
	"context"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/internal/statuslistcheck"
	"github.com/fikua/fikua-ohvea/internal/trust"
	"github.com/fikua/fikua-ohvea/services/issuer/db"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2/oauth2test"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/walletunit"
)

type anyProvider struct{}

func (anyProvider) FindProvider(context.Context, string, []*x509.Certificate) (trust.Provider, error) {
	return trust.Provider{}, nil
}

func withKeyAttestation(t *testing.T, s *Service) {
	t.Helper()
	valid := func(context.Context, string, int64, statuslistcheck.SignerCheck) (uint8, error) { return 0, nil }
	c, err := walletunit.NewChecker(anyProvider{}, "", "iso_18045_basic", valid)
	if err != nil {
		t.Fatal(err)
	}
	s.keyChecker = c
}

func freshNonce(t *testing.T, s *Service) string {
	t.Helper()
	nonce, err := s.GenerateNonce(context.Background(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	return nonce
}

// send makes the credential request with these proofs and returns the number of
// credentials, and the first one.
func send(t *testing.T, s *Service, req credentialRequest, proofs map[string]any) ([]string, error) {
	t.Helper()
	body, _ := json.Marshal(map[string]any{"credential_configuration_id": "urn:eudi:pid:1", "proofs": proofs})
	raw, _, err := s.Credential(context.Background(), req.token, req.dpop, "application/json", body)
	if err != nil {
		return nil, err
	}
	var out struct {
		Credentials []struct{ Credential string }
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	var credentials []string
	for _, c := range out.Credentials {
		credentials = append(credentials, c.Credential)
	}
	return credentials, nil
}

func keysOf(t *testing.T, n int) []*ecdsa.PrivateKey {
	t.Helper()
	out := make([]*ecdsa.PrivateKey, n)
	for i := range out {
		out[i] = oauth2test.NewKey(t)
	}
	return out
}

func jwtProof(t *testing.T, signer *ecdsa.PrivateKey, nonce string) string {
	t.Helper()
	return oauth2test.SignJWT(t, oauth2test.Opts{Typ: "openid4vci-proof+jwt", JWK: oauth2test.PublicJWK(t, signer), Signer: signer},
		map[string]any{"aud": oauth2test.BaseURL, "iat": time.Now().Unix(), "nonce": nonce})
}

func statusIndex(t *testing.T, credential string) any {
	t.Helper()
	return sdjwtPayload(t, credential)["status"].(map[string]any)["status_list"].(map[string]any)["idx"]
}

func TestABatchHasOneCredentialPerKey(t *testing.T) {
	req, s := newCredentialRequest(t, "attestation_status_list")
	withKeyAttestation(t, s)
	keys := keysOf(t, 3)
	ka := oauth2test.NewWIA(t, "wallet-1").KeyAttestation(t, freshNonce(t, s), nil, keys...)
	credentials, err := send(t, s, req, map[string]any{"attestation": []string{ka}})
	if err != nil || len(credentials) != 3 {
		t.Fatalf("%d credentials, %v", len(credentials), err)
	}
	var indexes []any
	for i, c := range credentials {
		got := sdjwtPayload(t, c)["cnf"].(map[string]any)["jwk"].(map[string]any)["x"]
		if want := oauth2test.JWKMap(t, oauth2test.PublicJWK(t, keys[i]))["x"]; got != want {
			t.Errorf("credential %d is bound to %v, want %v", i, got, want)
		}
		if slices.Contains(indexes, statusIndex(t, c)) {
			t.Error("two credentials of a batch share the status index")
		}
		indexes = append(indexes, statusIndex(t, c))
	}
}

func TestABatchWithoutAttestation(t *testing.T) {
	req, s := newCredentialRequest(t, "attestation_status_list")
	nonce, keys := freshNonce(t, s), keysOf(t, 2)
	credentials, err := send(t, s, req, map[string]any{"jwt": []string{jwtProof(t, keys[0], nonce), jwtProof(t, keys[1], nonce)}})
	if err != nil || len(credentials) != 2 {
		t.Fatalf("%d credentials, %v", len(credentials), err)
	}
}

func TestProofsThatAreRefused(t *testing.T) {
	wallet := oauth2test.NewWIA(t, "wallet-1")
	for name, tc := range map[string]struct {
		attested bool // this issuer asks for a KA
		proofs   func(s *Service) map[string]any
		code     string
	}{
		"a key without attestation": {true, func(s *Service) map[string]any {
			return map[string]any{"jwt": []string{jwtProof(t, oauth2test.NewKey(t), freshNonce(t, s))}}
		}, oauth2.InvalidProof},
		"a KA with another nonce": {true, func(*Service) map[string]any {
			return map[string]any{"attestation": []string{wallet.KeyAttestation(t, "old", nil, oauth2test.NewKey(t))}}
		}, oauth2.InvalidNonce},
		"a KA without nonce": {true, func(*Service) map[string]any {
			return map[string]any{"attestation": []string{wallet.KeyAttestation(t, "", nil, oauth2test.NewKey(t))}}
		}, oauth2.InvalidNonce},
		"too many keys": {true, func(s *Service) map[string]any {
			return map[string]any{"attestation": []string{wallet.KeyAttestation(t, freshNonce(t, s), nil, keysOf(t, BatchSize+1)...)}}
		}, oauth2.InvalidCredentialRequest},
		"two proof types": {true, func(s *Service) map[string]any {
			return map[string]any{"attestation": []string{"a"}, "jwt": []string{"b"}}
		}, oauth2.InvalidProof},
		"a wallet that is not kept until the end": {true, func(s *Service) map[string]any {
			short := func(c map[string]any) { c["key_storage_status"] = oauth2test.StatusClaim(1, time.Minute) }
			return map[string]any{"attestation": []string{wallet.KeyAttestation(t, freshNonce(t, s), short, oauth2test.NewKey(t))}}
		}, oauth2.CredentialRequestDenied},
		"the same key twice": {false, func(s *Service) map[string]any {
			key, nonce := oauth2test.NewKey(t), freshNonce(t, s)
			return map[string]any{"jwt": []string{jwtProof(t, key, nonce), jwtProof(t, key, nonce)}}
		}, oauth2.InvalidProof},
		"two nonces": {false, func(s *Service) map[string]any {
			return map[string]any{"jwt": []string{jwtProof(t, oauth2test.NewKey(t), freshNonce(t, s)), jwtProof(t, oauth2test.NewKey(t), freshNonce(t, s))}}
		}, oauth2.InvalidNonce},
	} {
		t.Run(name, func(t *testing.T) {
			req, s := newCredentialRequest(t, "attestation_status_list")
			if tc.attested {
				withKeyAttestation(t, s)
			}
			_, err := send(t, s, req, tc.proofs(s))
			wantOAuth(t, err, 400, tc.code)
		})
	}
}

func TestTheCredentialEndsBeforeTheStatusOfTheWallet(t *testing.T) {
	req, s := newCredentialRequest(t, "attestation_status_list")
	withKeyAttestation(t, s)
	forty := func(c map[string]any) {
		c["key_storage_status"] = oauth2test.StatusClaim(1, 40*24*time.Hour-1234*time.Second)
	}
	ka := oauth2test.NewWIA(t, "wallet-1").KeyAttestation(t, freshNonce(t, s), forty, oauth2test.NewKey(t))
	credentials, err := send(t, s, req, map[string]any{"attestation": []string{ka}})
	if err != nil {
		t.Fatal(err)
	}
	exp := time.Unix(int64(sdjwtPayload(t, credentials[0])["exp"].(float64)), 0)
	if left := time.Until(exp); left > 40*24*time.Hour || left < 38*24*time.Hour {
		t.Errorf("the credential lasts %s", left)
	}
	if exp.Unix()%3600 != 0 {
		t.Errorf("exp %s is not a whole hour: it links the copies of a batch", exp)
	}
}

func TestARevokedWalletTakesItsCredentialWithIt(t *testing.T) {
	req, s := newCredentialRequest(t, "attestation_status_list")
	withKeyAttestation(t, s)
	ka := oauth2test.NewWIA(t, "wallet-1").KeyAttestation(t, freshNonce(t, s), nil, oauth2test.NewKey(t))
	if _, err := send(t, s, req, map[string]any{"attestation": []string{ka}}); err != nil {
		t.Fatal(err)
	}
	records, _ := s.issuances.FindAll(0, 1, "", "")
	id := records[0].ID
	for _, step := range []struct {
		answer error
		want   uint8
	}{{nil, StatusValid}, {walletunit.ErrUnavailable, StatusValid}, {walletunit.ErrRevoked, StatusInvalid}} {
		s.checkWallets(context.Background(), func(_ context.Context, w walletunit.Status) error {
			if w.Index != 7 {
				t.Errorf("asked for %+v", w)
			}
			return step.answer
		}, time.Now())
		if got, _ := s.statusList.StatusOf(id); got != step.want {
			t.Errorf("after %v the status is %d", step.answer, got)
		}
	}
	s.checkWallets(context.Background(), func(context.Context, walletunit.Status) error {
		t.Error("a revoked credential is asked for again")
		return nil
	}, time.Now())
}

func TestReissueInMemory(t *testing.T) { testReissue(t, NewStore()) }

func TestReissuePostgres(t *testing.T) { testReissue(t, NewPostgresStore(testDB(t, db.Schema))) }

func testReissue(t *testing.T, s purgeStore) {
	t.Helper()
	ctx := context.Background()
	const data = `{"given_name": "Test"}`
	records := NewAuthServerRecords(s)
	rec := s.Create("urn:fikua:padro:barcelona:1", data, "", "")
	token, err := records.AllowReissue(ctx, rec.ID, "wallet-1 key dpop")
	if err != nil || token == "" {
		t.Fatalf("%q, %v", token, err)
	}
	s.UpdateStatus(rec.ID, statusIssued)

	dataOf := func() string {
		got, ok := s.FindByID(rec.ID)
		if !ok {
			return "deleted"
		}
		return got.CredentialData
	}
	// A day later the data is gone, and the wallet brings it back.
	purge(ctx, s, time.Now().Add(SubjectDataLimit))
	if dataOf() != noData {
		t.Fatalf("data after a day: %s", dataOf())
	}
	if _, ok, err := records.Reissue(ctx, token, "wallet-1 other dpop"); ok || err != nil {
		t.Errorf("another wallet unit got it: %v", err)
	}
	if _, ok, err := records.Reissue(ctx, "guess", "wallet-1 key dpop"); ok || err != nil {
		t.Errorf("a token that does not exist: %v", err)
	}
	if id, ok, err := records.Reissue(ctx, token, "wallet-1 key dpop"); id != rec.ID || !ok || err != nil {
		t.Fatalf("%s, %v, %v", id, ok, err)
	}
	if dataOf() != data {
		t.Errorf("restored data: %s", dataOf())
	}
	purge(ctx, s, time.Now().Add(IssuedDataLimit))
	if dataOf() != noData {
		t.Errorf("the restored data stays: %s", dataOf())
	}

	// After the limit there is no data to give, only the record to revoke.
	if _, err := s.AllocateIdx(rec.ID, time.Now().Add(2*ReissueLimit)); err != nil {
		t.Fatal(err)
	}
	purge(ctx, s, time.Now().Add(ReissueLimit+time.Hour))
	if _, ok, _ := records.Reissue(ctx, token, "wallet-1 key dpop"); ok {
		t.Error("the data is there after its limit")
	}
	if id, ok, err := records.RecordOf(ctx, token, "wallet-1 key dpop"); id != rec.ID || !ok || err != nil {
		t.Errorf("the person cannot revoke: %v", err)
	}
	purge(ctx, s, time.Now().Add(3*ReissueLimit))
	if dataOf() != "deleted" {
		t.Errorf("the record stays: %s", dataOf())
	}
	if _, ok, _ := records.RecordOf(ctx, token, "wallet-1 key dpop"); ok {
		t.Error("the grant of a deleted record stays")
	}
}

func TestWalletStatusesInMemory(t *testing.T) { testWalletStatuses(t, NewStore()) }

func TestWalletStatusesPostgres(t *testing.T) {
	testWalletStatuses(t, NewPostgresStore(testDB(t, db.Schema)))
}

func testWalletStatuses(t *testing.T, s purgeStore) {
	t.Helper()
	ctx, now := context.Background(), time.Now()
	rec := s.Create("urn:eudi:pid:1", "", "", "").ID
	if _, ok, err := s.WalletKeptUntil(ctx, rec); ok || err != nil {
		t.Errorf("a record without wallet: %v", err)
	}
	for i, until := range []time.Time{now.Add(48 * time.Hour), now.Add(24 * time.Hour), now.Add(24 * time.Hour)} {
		if err := s.KeepWallet(ctx, rec, walletunit.Status{URI: "https://wp.test/list", Index: int64(min(i, 1)), Until: until, Signer: []byte{1}}); err != nil {
			t.Fatal(err)
		}
	}
	if until, ok, err := s.WalletKeptUntil(ctx, rec); !ok || err != nil || until.Sub(now).Round(time.Minute) != 24*time.Hour {
		t.Errorf("kept until %s, %v", until, err)
	}
	count := func(at time.Time) int {
		t.Helper()
		all, err := s.WalletsToCheck(ctx, at)
		if err != nil {
			t.Fatal(err)
		}
		return len(all[rec])
	}
	if n := count(now); n != 0 {
		t.Errorf("%d to check without a credential", n)
	}
	if _, err := s.AllocateIdx(rec, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if a, b := count(now), count(now.Add(30*time.Hour)); a != 2 || b != 1 {
		t.Errorf("to check: %d now, %d later", a, b)
	}
	s.SetStatus(rec, StatusInvalid)
	if n := count(now); n != 0 {
		t.Errorf("%d to check after the revocation", n)
	}
}
