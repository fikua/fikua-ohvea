package httpapi

import (
	"context"
	"net/http"
	"net/url"
	"testing"

	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
)

// oneGrant knows the refresh token of one record, for any holder.
type oneGrant struct{ record string }

func (g oneGrant) RecordOf(_ context.Context, token, holder string) (string, bool, error) {
	return g.record, token == "good" && holder != "", nil
}

func TestThePersonRevokesFromTheWallet(t *testing.T) {
	env := newEnv(t, emptyRegistry{}, noRecords{})
	send := func(w *wallet, token, path string) reply {
		return env.postForm(t, ownRevocationPath, url.Values{"refresh_token": {token}}, map[string][]string{
			oauth2.HeaderClientAttestation: {w.wia}, oauth2.HeaderClientAttestationPoP: {w.client.NewPoP(t)}, "DPoP": {w.proof(path)},
		})
	}
	w := newWallet(t, "wallet-1")
	if r := send(w, "good", ownRevocationPath); r.status != http.StatusNoContent {
		t.Fatalf("= %d %s", r.status, r.body)
	}
	if v, _ := env.store.StatusOf(env.issued); v != 1 {
		t.Error("the credential is not revoked")
	}
	if r := send(w, "guess", ownRevocationPath); r.status != 400 || r.json(t)["error"] != oauth2.InvalidGrant {
		t.Errorf("another token: %d %s", r.status, r.body)
	}
	if r := send(w, "good", "/oid4vci/v1/token"); r.status != 400 {
		t.Errorf("a proof for another endpoint: %d %s", r.status, r.body)
	}
	r := env.postForm(t, ownRevocationPath, url.Values{"refresh_token": {"good"}}, nil)
	if r.status != 400 && r.status != 401 {
		t.Errorf("without attestation: %d %s", r.status, r.body)
	}
}
