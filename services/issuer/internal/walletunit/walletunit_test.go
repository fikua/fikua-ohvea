package walletunit_test

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/fikua/fikua-ohvea/internal/statuslistcheck"
	"github.com/fikua/fikua-ohvea/internal/trust"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/oauth2/oauth2test"
	"github.com/fikua/fikua-ohvea/services/issuer/internal/walletunit"
)

type providers struct{ err error }

func (p providers) FindProvider(context.Context, string, []*x509.Certificate) (trust.Provider, error) {
	return trust.Provider{Name: "wallet provider"}, p.err
}

func status(value uint8, err error) walletunit.FetchStatus {
	return func(context.Context, string, int64, statuslistcheck.SignerCheck) (uint8, error) { return value, err }
}

func checker(t *testing.T, p providers, minimum string, fetch walletunit.FetchStatus) *walletunit.Checker {
	t.Helper()
	c, err := walletunit.NewChecker(p, "https://trust.test/list", minimum, fetch)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestWhatAWIAHasToSay(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(claims map[string]any)
		fetch  walletunit.FetchStatus
		list   error
		code   string // "" is accepted
	}{
		"complete":          {fetch: status(0, nil)},
		"no name":           {change: func(c map[string]any) { delete(c, "wallet_name") }, code: oauth2.InvalidClient},
		"no version":        {change: func(c map[string]any) { delete(c, "wallet_version") }, code: oauth2.InvalidClient},
		"no status":         {change: func(c map[string]any) { delete(c, "client_status") }, code: oauth2.InvalidClient},
		"a broken status":   {change: func(c map[string]any) { c["client_status"] = "good" }, code: oauth2.InvalidClient},
		"a status not kept": {change: func(c map[string]any) { c["client_status"] = oauth2test.StatusClaim(1, -time.Hour) }, code: oauth2.InvalidClient},
		"more than a day":   {change: func(c map[string]any) { c["exp"] = time.Now().Add(25 * time.Hour).Unix() }, code: oauth2.InvalidClient},
		"revoked":           {fetch: status(1, nil), code: oauth2.InvalidClient},
		"suspended":         {fetch: status(2, nil), code: oauth2.InvalidClient},
		"no list":           {fetch: status(0, errors.New("down")), code: oauth2.ServerError},
		"another provider":  {list: trust.ErrNotTrusted, code: oauth2.InvalidClient},
	} {
		t.Run(name, func(t *testing.T) {
			if tc.fetch == nil {
				tc.fetch = status(0, nil)
			}
			w := oauth2test.NewWIA(t, "wallet-1")
			w.Claims["wallet_name"], w.Claims["wallet_version"] = "Test Wallet", "1.2"
			w.Claims["client_status"] = oauth2test.StatusClaim(5, 40*24*time.Hour)
			if tc.change != nil {
				tc.change(w.Claims)
			}
			v := oauth2.NewClientAttestationValidator(checker(t, providers{tc.list}, "iso_18045_basic", tc.fetch).CheckInstance, oauth2test.BaseURL)
			wia, pop := w.JWTs(t)
			got, err := v.ValidateHeaders(context.Background(), wia, pop)
			if tc.code == "" {
				if err != nil || got.Name != "Test Wallet" || got.Version != "1.2" || got.Status == nil || got.Status.Index != 5 || got.KeyThumbprint == "" {
					t.Fatalf("%+v, %v", got, err)
				}
				if _, err := v.ValidateHeaders(context.Background(), wia, pop); err == nil {
					t.Error("the same proof was accepted twice")
				}
				return
			}
			var refused *oauth2.Exception
			if !errors.As(err, &refused) || refused.Err.Code != tc.code {
				t.Errorf("= %v, want %s", err, tc.code)
			}
		})
	}
}

func TestKeyAttestation(t *testing.T) {
	w := oauth2test.NewWIA(t, "wallet-1")
	a, b := oauth2test.NewKey(t), oauth2test.NewKey(t)
	good := checker(t, providers{}, "iso_18045_basic", status(0, nil))
	keys, err := good.CheckKeys(context.Background(), w.KeyAttestation(t, "n-1", nil, a, b))
	if err != nil || len(keys.Keys) != 2 || keys.Nonce != "n-1" || keys.Status == nil || keys.Status.Index != 7 {
		t.Fatalf("%+v, %v", keys, err)
	}
	set := func(name string, value any) func(map[string]any) {
		return func(c map[string]any) { c[name] = value }
	}
	for name, tc := range map[string]struct {
		c      *walletunit.Checker
		change func(map[string]any)
		want   error
	}{
		"expired":             {good, set("exp", time.Now().Add(-time.Hour).Unix()), walletunit.ErrContent},
		"no iat":              {good, set("iat", nil), walletunit.ErrContent},
		"of the future":       {good, set("iat", time.Now().Add(time.Hour).Unix()), walletunit.ErrContent},
		"no storage":          {good, set("key_storage", nil), walletunit.ErrContent},
		"unknown storage":     {good, set("key_storage", []string{"very good"}), walletunit.ErrContent},
		"no authentication":   {good, set("user_authentication", nil), walletunit.ErrContent},
		"no status":           {good, set("key_storage_status", nil), walletunit.ErrContent},
		"no keys":             {good, set("attested_keys", []any{}), walletunit.ErrContent},
		"a weak key store":    {checker(t, providers{}, "iso_18045_high", status(0, nil)), nil, walletunit.ErrContent},
		"a revoked key store": {checker(t, providers{}, "iso_18045_basic", status(1, nil)), nil, walletunit.ErrRevoked},
		"no list":             {checker(t, providers{}, "iso_18045_basic", status(0, errors.New("down"))), nil, walletunit.ErrUnavailable},
		"another provider":    {checker(t, providers{trust.ErrNotTrusted}, "iso_18045_basic", status(0, nil)), nil, trust.ErrNotTrusted},
	} {
		if _, err := tc.c.CheckKeys(context.Background(), w.KeyAttestation(t, "n", tc.change, a)); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
	}
	if _, err := good.CheckKeys(context.Background(), w.KeyAttestation(t, "n", nil, a, a)); err == nil {
		t.Error("the same key twice was accepted")
	}
	forged := *w
	forged.Provider = oauth2test.NewKey(t)
	if _, err := good.CheckKeys(context.Background(), forged.KeyAttestation(t, "n", nil, a)); err == nil {
		t.Error("a KA signed by another key was accepted")
	}
	if _, err := good.CheckKeys(context.Background(), "nope"); err == nil {
		t.Error("something else was accepted")
	}
}

func TestAStatusIsAskedAgain(t *testing.T) {
	w := oauth2test.NewWIA(t, "wallet-1")
	keys, err := checker(t, providers{}, "iso_18045_basic", status(0, nil)).CheckKeys(context.Background(), w.KeyAttestation(t, "n", nil, oauth2test.NewKey(t)))
	if err != nil {
		t.Fatal(err)
	}
	if err := checker(t, providers{}, "iso_18045_basic", status(1, nil)).CheckStatus(context.Background(), *keys.Status); !errors.Is(err, walletunit.ErrRevoked) {
		t.Errorf("= %v", err)
	}
}

func TestLevels(t *testing.T) {
	if got := walletunit.LevelsFrom("iso_18045_moderate"); len(got) != 2 || got[1] != "iso_18045_high" {
		t.Errorf("levels %v", got)
	}
	if _, err := walletunit.NewChecker(providers{}, "", "none", nil); err == nil {
		t.Error("an unknown level was accepted")
	}
}
