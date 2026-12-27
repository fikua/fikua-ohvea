package walletprovider

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v3/jwk"

	"github.com/fikua/fikua-ohvea/internal/pgtest"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/passkeytest"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/units"
	"github.com/fikua/fikua-ohvea/services/wallet-provider/internal/wscd"
)

const walletURL = "https://wallet.example"

// countingDevice knows the keys that are in it.
type countingDevice struct {
	wscd.Device
	keys map[string]string // sealed key: unit
	// during runs before each new key.
	during func()
}

func (d *countingDevice) Create(owner string) (*ecdsa.PublicKey, []byte, error) {
	if d.during != nil {
		d.during()
	}
	public, sealed, err := d.Device.Create(owner)
	d.keys[string(sealed)] = owner
	return public, sealed, err
}

func (d *countingDevice) Destroy(owner string, sealed []byte) error {
	for key, unit := range d.keys {
		if unit == owner && (sealed == nil || key == string(sealed)) {
			delete(d.keys, key)
		}
	}
	return nil
}

type fixture struct {
	*Service
	t       *testing.T
	device  *countingDevice
	clock   time.Time
	passkey *passkeytest.Passkey
	account Account
}

// eachStore runs a test in memory, and on PostgreSQL when there is one.
func eachStore(t *testing.T, test func(t *testing.T, f *fixture)) {
	stores := map[string]units.Store{"memory": units.NewMemory()}
	if url := pgtest.URL(t); url != "" {
		pg, err := units.OpenPostgres(t.Context(), url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pg.Close)
		stores["postgres"] = pg
	}
	for name, store := range stores {
		t.Run(name, func(t *testing.T) { test(t, newFixture(t, store)) })
	}
}

func newFixture(t *testing.T, store units.Store) *fixture {
	t.Helper()
	private, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"}, NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &private.PublicKey, private)
	if err != nil {
		t.Fatal(err)
	}
	key, err := NewSigningKey(private, [][]byte{der})
	if err != nil {
		t.Fatal(err)
	}
	software, err := wscd.NewSoftware()
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, device: &countingDevice{Device: software, keys: map[string]string{}}, clock: time.Now(), passkey: passkeytest.New(walletURL, "wallet.example")}
	if f.Service, err = NewService(Config{BaseURL: "https://wp.example", WalletURL: walletURL, WalletName: "W", MaxKeys: 1 << 30}, key, store, f.device); err != nil {
		t.Fatal(err)
	}
	f.now = func() time.Time { return f.clock }
	begun, err := f.BeginAccount()
	if err != nil {
		t.Fatal(err)
	}
	if f.account, err = f.FinishAccount(t.Context(), begun.ID, f.passkey.Create(raw(begun.Options))); err != nil {
		t.Fatal(err)
	}
	return f
}

func raw(v any) json.RawMessage {
	out, _ := json.Marshal(v)
	return out
}

func (f *fixture) make(n int) (Keys, error) {
	return f.CreateKeys(f.t.Context(), f.account.Session, KeysRequest{Count: n, Nonce: "n"})
}

func (f *fixture) wia() error {
	private, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	public, _ := jwk.Import(&private.PublicKey)
	_, err := f.IssueWIA(f.t.Context(), f.account.Session, WIARequest{ClientID: walletURL, Version: "1", JWK: raw(public)})
	return err
}

func (f *fixture) sign(key string) error {
	digest := sha256.Sum256([]byte("x"))
	begun, err := f.BeginSign(f.t.Context(), f.account.Session, []SignItem{{KeyID: key, Digest: base64.RawURLEncoding.EncodeToString(digest[:])}})
	if err != nil {
		return err
	}
	_, err = f.FinishSign(f.t.Context(), f.account.Session, begun.ID, f.passkey.Get(raw(begun.Options)))
	return err
}

func want(t *testing.T, what string, err error, code string) {
	t.Helper()
	var refusal *RequestError
	if got := errors.As(err, &refusal); code == "" && err != nil || code != "" && (!got || refusal.Code != code) {
		t.Errorf("%s: %v, want %q", what, err, code)
	}
}

func TestASessionInUseEndsAnHourAfterThePasskey(t *testing.T) {
	f := newFixture(t, units.NewMemory())
	keys, err := f.make(1)
	want(t, "a new session", err, "")
	for range 14 { // 56 minutes, never idle
		f.clock = f.clock.Add(4 * time.Minute)
		want(t, "in the hour", f.wia(), "")
	}
	// A signature is a passkey confirmation: the hour starts again.
	want(t, "signature", f.sign(keys.Keys[0].ID), "")
	for range 15 {
		f.clock = f.clock.Add(4 * time.Minute)
		want(t, "after a signature", f.wia(), "")
	}
	f.clock = f.clock.Add(time.Minute)
	want(t, "after the hour", f.wia(), "login_required")
}

func TestAnIdleSessionEnds(t *testing.T) {
	f := newFixture(t, units.NewMemory())
	f.clock = f.clock.Add(sessionIdle + time.Second)
	want(t, "idle", f.wia(), "login_required")
}

func TestARevocationNeedsARecentPasskey(t *testing.T) {
	f := newFixture(t, units.NewMemory())
	for range 2 {
		f.clock = f.clock.Add(3 * time.Minute)
		want(t, "WIA", f.wia(), "")
	}
	_, err := f.RevokeOwn(t.Context(), f.account.Session)
	want(t, "six minutes after the passkey", err, "login_required")
	want(t, "the wallet is still alive", f.wia(), "")
	begun, _ := f.BeginLogin()
	account, err := f.FinishLogin(t.Context(), begun.ID, f.passkey.Get(raw(begun.Options)))
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.RevokeOwn(t.Context(), account.Session)
	want(t, "just after the passkey", err, "")
}

func TestARevocationEndsTheKeysInTheDevice(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		if _, err := f.make(3); err != nil || len(f.device.keys) != 3 {
			t.Fatalf("%v, %d keys", err, len(f.device.keys))
		}
		if _, err := f.RevokeOwn(t.Context(), f.account.Session); err != nil || len(f.device.keys) != 0 {
			t.Errorf("%v, %d keys stay", err, len(f.device.keys))
		}
	})
}

func TestARevocationWhileTheKeysAreMade(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		f.device.during = func() {
			f.device.during = nil
			if err := f.Revoke(context.Background(), f.account.UnitID, ReasonOperator); err != nil {
				t.Error(err)
			}
		}
		keys, err := f.make(2)
		want(t, "keys of a revoked unit", err, "wallet_revoked")
		if n, _, _ := f.store.CountKeys(t.Context(), f.account.UnitID); n != 0 || len(f.device.keys) != 0 || keys.KeyAttestation != "" {
			t.Errorf("%d keys in the store, %d in the device, KA %q", n, len(f.device.keys), keys.KeyAttestation)
		}
	})
}

func TestTheNumberOfKeysHasALimit(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		for range maxUnitKeys / maxBatch {
			if _, err := f.make(maxBatch); err != nil {
				t.Fatal(err)
			}
		}
		_, err := f.make(1)
		want(t, "one more for the unit", err, "too_many_keys")

		// Two requests at the same time: both pass the first count.
		one := []units.Key{{ID: random(8), UnitID: f.account.UnitID, Sealed: []byte("x")}}
		if err := f.store.AddKeys(t.Context(), f.account.UnitID, one, units.Limits{Unit: maxUnitKeys, All: 1 << 30}); !errors.Is(err, units.ErrFull) {
			t.Errorf("the store: %v", err)
		}
		if err := f.store.AddKeys(t.Context(), f.account.UnitID, one, units.Limits{Unit: 1 << 30, All: maxUnitKeys}); !errors.Is(err, units.ErrFull) {
			t.Errorf("the store, all the units: %v", err)
		}
		if len(f.device.keys) != maxUnitKeys {
			t.Errorf("%d keys in the device", len(f.device.keys))
		}
	})
}

func TestTheDeviceHasALimitForAllTheUnits(t *testing.T) {
	f := newFixture(t, units.NewMemory())
	f.cfg.MaxKeys = 3
	_, err := f.make(3)
	want(t, "up to the limit", err, "")
	_, err = f.make(1)
	want(t, "over it", err, "too_many_keys")
}

func TestDeletedKeysLeaveTheDevice(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		keys, err := f.make(2)
		if err != nil {
			t.Fatal(err)
		}
		first := keys.Keys[0].ID
		// The wallet repeats a deletion whose answer it did not get.
		for _, ids := range [][]string{{first}, {first}, {first, "unknown", keys.Keys[1].ID}} {
			if err := f.DeleteKeys(t.Context(), f.account.Session, ids); err != nil {
				t.Errorf("%v: %v", ids, err)
			}
		}
		if len(f.device.keys) != 0 {
			t.Errorf("%d keys stay in the device", len(f.device.keys))
		}
	})
}
