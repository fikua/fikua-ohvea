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
	"strings"
	"sync"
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
	mu   sync.Mutex
	keys map[string]string // sealed key: unit
	most int               // that were in it at the same time
	// during runs before each new key, and leaving before each key that ends.
	during, leaving func()
	broken          bool // it destroys nothing
}

func (d *countingDevice) Create(owner string) (*ecdsa.PublicKey, []byte, error) {
	if d.during != nil {
		d.during()
	}
	public, sealed, err := d.Device.Create(owner)
	d.mu.Lock()
	defer d.mu.Unlock()
	d.keys[string(sealed)] = owner
	d.most = max(d.most, len(d.keys))
	return public, sealed, err
}

func (d *countingDevice) Sign(owner string, sealed, digest []byte) ([]byte, error) {
	d.mu.Lock()
	_, ok := d.keys[string(sealed)]
	d.mu.Unlock()
	if !ok {
		return nil, wscd.ErrNoKey
	}
	return d.Device.Sign(owner, sealed, digest)
}

func (d *countingDevice) Destroy(owner string, sealed []byte) error {
	if d.leaving != nil {
		d.leaving()
	}
	if d.broken {
		return errors.New("the device fails")
	}
	d.mu.Lock()
	defer d.mu.Unlock()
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
	if f.Service, err = NewService(Config{BaseURL: "https://wp.example", WalletURL: walletURL, WalletName: "W", MaxKeys: 1 << 30, MaxNewUnits: 100, MaxNetworkKeys: 1 << 30}, key, store, f.device); err != nil {
		t.Fatal(err)
	}
	f.now = func() time.Time { return f.clock }
	begun, err := f.BeginAccount("net")
	if err != nil {
		t.Fatal(err)
	}
	if f.account, err = f.FinishAccount(t.Context(), "net", begun.ID, f.passkey.Create(raw(begun.Options))); err != nil {
		t.Fatal(err)
	}
	return f
}

func raw(v any) json.RawMessage {
	out, _ := json.Marshal(v)
	return out
}

// aDayLater makes the unit an old one, with a new session.
func (f *fixture) aDayLater() {
	f.t.Helper()
	f.clock = f.clock.Add(newUnit + time.Minute)
	begun, err := f.BeginLogin()
	if err != nil {
		f.t.Fatal(err)
	}
	if f.account, err = f.FinishLogin(f.t.Context(), begun.ID, f.passkey.Get(raw(begun.Options)), f.account.UnitID); err != nil {
		f.t.Fatal(err)
	}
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
	_, err := f.RevokeOwn(t.Context(), f.account.Session, f.account.UnitID)
	want(t, "six minutes after the passkey", err, "login_required")
	want(t, "the wallet is still alive", f.wia(), "")
	begun, _ := f.BeginLogin()
	account, err := f.FinishLogin(t.Context(), begun.ID, f.passkey.Get(raw(begun.Options)), f.account.UnitID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.RevokeOwn(t.Context(), account.Session, account.UnitID)
	want(t, "just after the passkey", err, "")
}

func TestARevocationEndsTheKeysInTheDevice(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		if _, err := f.make(3); err != nil || len(f.device.keys) != 3 {
			t.Fatalf("%v, %d keys", err, len(f.device.keys))
		}
		if _, err := f.RevokeOwn(t.Context(), f.account.Session, f.account.UnitID); err != nil || len(f.device.keys) != 0 {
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
		if n, _ := f.store.CountKeys(t.Context(), f.account.UnitID, time.Time{}); n.Unit != 0 || len(f.device.keys) != 0 || keys.KeyAttestation != "" {
			t.Errorf("%d keys in the store, %d in the device, KA %q", n.Unit, len(f.device.keys), keys.KeyAttestation)
		}
	})
}

func TestTheNumberOfKeysHasALimit(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		f.aDayLater()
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
	f.aDayLater()
	f.cfg.MaxKeys = 3
	_, err := f.make(3)
	want(t, "up to the limit", err, "")
	_, err = f.make(1)
	want(t, "over it", err, "no_room")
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

// parallel asks for keys 40 times at the same time, and returns how many it got.
func (f *fixture) parallel(sessions []string, each int) int {
	var wg sync.WaitGroup
	got := make([]int, 40)
	for i := range got {
		wg.Go(func() {
			keys, err := f.CreateKeys(f.t.Context(), sessions[i%len(sessions)], KeysRequest{Count: each, Nonce: "n"})
			var refusal *RequestError
			if err != nil && (!errors.As(err, &refusal) || !strings.HasPrefix(refusal.Code, "too_many_keys") && refusal.Code != "no_room") {
				f.t.Error(err)
			}
			got[i] = len(keys.Keys)
		})
	}
	wg.Wait()
	total := 0
	for _, n := range got {
		total += n
	}
	return total
}

func TestTheLimitsHoldForRequestsAtTheSameTime(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		f.aDayLater()
		if got := f.parallel([]string{f.account.Session}, 25); got < maxUnitKeys/2 || got > maxUnitKeys || f.device.most > maxUnitKeys {
			t.Errorf("the unit has %d keys, and the device had %d", got, f.device.most)
		}
		if len(f.making) != 0 {
			t.Errorf("room that nobody uses: %v", f.making)
		}
	})
}

// newUnits activates more wallets of the first day.
func (f *fixture) newUnits(n int) []string {
	f.t.Helper()
	out := make([]string, n)
	for i := range out {
		begun, err := f.BeginAccount("net")
		if err != nil {
			f.t.Fatal(err)
		}
		account, err := f.FinishAccount(f.t.Context(), "net", begun.ID, passkeytest.New(walletURL, "wallet.example").Create(raw(begun.Options)))
		if err != nil {
			f.t.Fatal(err)
		}
		out[i] = account.Session
	}
	return out
}

func TestNewWalletsDoNotTakeTheRoomOfTheOthers(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		f.aDayLater()
		f.cfg.MaxKeys = 100
		many := f.newUnits(4)
		if got := f.parallel(many, 5); got > 50 || got < 25 || f.device.most > 50 {
			t.Errorf("the new wallets have %d keys, and the device had %d", got, f.device.most)
		}
		_, err := f.make(50)
		want(t, "a wallet of before", err, "")

		// The operator sees who has the keys.
		all, err := f.Units(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range all {
			if u.ID == f.account.UnitID && u.Keys != 50 {
				t.Errorf("%d keys for the operator", u.Keys)
			}
		}
	})
}

func TestANewWalletGetsFewerKeys(t *testing.T) {
	f := newFixture(t, units.NewMemory())
	_, err := f.make(maxBatch)
	want(t, "the first", err, "")
	_, err = f.make(maxNewUnitKeys - maxBatch + 1)
	want(t, "over the limit of the first day", err, "too_many_keys_today")
	f.aDayLater()
	_, err = f.make(maxBatch)
	want(t, "the next day", err, "")
}

func TestAFailureLeavesNoKeys(t *testing.T) {
	f := newFixture(t, units.NewMemory())
	made := 0
	broken := &brokenDevice{countingDevice: f.device, after: &made}
	f.Service.device = broken
	if _, err := f.make(5); err == nil {
		t.Fatal("no error")
	}
	if made != 3 || len(f.device.keys) != 0 || len(f.making) != 0 {
		t.Errorf("%d made, %d stay, %v", made, len(f.device.keys), f.making)
	}
}

// brokenDevice fails after three keys.
type brokenDevice struct {
	*countingDevice
	after *int
}

func (d *brokenDevice) Create(owner string) (*ecdsa.PublicKey, []byte, error) {
	if *d.after == 3 {
		return nil, nil, errors.New("the device fails")
	}
	*d.after++
	return d.countingDevice.Create(owner)
}

// The store counts and adds under one lock: many processes do not pass the limit.
func TestTheStoreHoldsTheLimit(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		limits := units.Limits{Unit: 1000, All: 10}
		var ids []string
		for range 8 {
			u := units.Unit{ID: random(8), Handle: []byte(random(8)), CodeHash: []byte(random(8)), CreatedAt: f.clock, LastSeen: f.clock}
			if err := f.store.CreateUnit(t.Context(), u); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, u.ID)
		}
		var wg sync.WaitGroup
		for i := range 40 {
			wg.Go(func() {
				unit := ids[i%len(ids)]
				key := []units.Key{{ID: random(8), UnitID: unit, Sealed: []byte("x")}}
				if err := f.store.AddKeys(t.Context(), unit, key, limits); err != nil && !errors.Is(err, units.ErrFull) {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if n, err := f.store.CountKeys(t.Context(), f.account.UnitID, time.Time{}); err != nil || n.All != 10 {
			t.Errorf("%+v, %v", n, err)
		}
	})
}

// A revocation and new keys at the same time: no key stays for a revoked unit.
func TestNoKeyStaysAfterARevocation(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		var wg sync.WaitGroup
		for i := range 20 {
			wg.Go(func() {
				if i == 10 {
					if err := f.Revoke(context.Background(), f.account.UnitID, ReasonOperator); err != nil {
						t.Error(err)
					}
					return
				}
				key := []units.Key{{ID: random(8), UnitID: f.account.UnitID, Sealed: []byte("x")}}
				if err := f.store.AddKeys(t.Context(), f.account.UnitID, key, units.Limits{Unit: 99, All: 99}); err != nil && !errors.Is(err, units.ErrRevoked) {
					t.Error(err)
				}
			})
		}
		wg.Wait()
		if n, err := f.store.CountKeys(t.Context(), f.account.UnitID, time.Time{}); err != nil || n.All != 0 {
			t.Errorf("%+v, %v", n, err)
		}
	})
}

// The person has two wallets, and one of them is revoked: the other one does not
// hear that it is revoked, because the browser would offer to delete it.
func TestThePasskeyOfAnotherWallet(t *testing.T) {
	f := newFixture(t, units.NewMemory())
	login := func(expected string) error {
		begun, err := f.BeginLogin()
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.FinishLogin(t.Context(), begun.ID, f.passkey.Get(raw(begun.Options)), expected)
		return err
	}
	want(t, "the own unit", login(f.account.UnitID), "")
	want(t, "a browser that does not know", login(""), "")
	other := f.newUnit("net", passkeytest.New(walletURL, "wallet.example"))
	want(t, "another unit", login(other.UnitID), "another_wallet")
	own := f.passkey
	f.passkey = passkeytest.New(walletURL, "wallet.example")
	f.passkey.Create(raw(must(f.BeginAccount("net")).Options)) // a passkey of no unit
	want(t, "a passkey of nobody, in a browser with a wallet", login(f.account.UnitID), "another_wallet")
	want(t, "a passkey of nobody, and the provider lost the wallet", login("lost"), "account_unknown")
	want(t, "a passkey of nobody, in a new browser", login(""), "account_unknown")
	f.passkey = own
	want(t, "the own unit after that", login(f.account.UnitID), "")
	if err := f.Revoke(t.Context(), f.account.UnitID, ReasonOperator); err != nil {
		t.Fatal(err)
	}
	want(t, "another unit, that is revoked", login(other.UnitID), "another_wallet")
	want(t, "the own unit, that is revoked", login(f.account.UnitID), "wallet_revoked")
	// There is nothing to go back to: the browser can delete the revoked wallet.
	f.passkey = passkeytest.New(walletURL, "wallet.example")
	f.passkey.Create(raw(must(f.BeginAccount("net")).Options))
	want(t, "a passkey of nobody, in a browser with a revoked wallet", login(f.account.UnitID), "wallet_revoked")
	third := passkeytest.New(walletURL, "wallet.example")
	f.newUnit("net", third)
	f.passkey = third
	want(t, "the passkey of another wallet, in a browser with a revoked one", login(f.account.UnitID), "wallet_revoked")
	// The database fails: this is not an answer about the wallet.
	f.passkey = passkeytest.New(walletURL, "wallet.example")
	f.passkey.Create(raw(must(f.BeginAccount("net")).Options))
	f.Service.store = noUnits{f.store}
	var refusal *RequestError
	if err := login(other.UnitID); err == nil || errors.As(err, &refusal) {
		t.Errorf("without a database: %v", err)
	}
	f.passkey = third
	if err := login(other.UnitID); err == nil || errors.As(err, &refusal) {
		t.Errorf("without a database, and the passkey of another wallet: %v", err)
	}
}

// noUnits is a database that fails when it reads a unit.
type noUnits struct{ units.Store }

func (noUnits) Unit(context.Context, string) (units.Unit, error) {
	return units.Unit{}, errors.New("connection lost")
}

func must(c Ceremony, err error) Ceremony {
	if err != nil {
		panic(err)
	}
	return c
}

func (f *fixture) newUnit(address string, passkey *passkeytest.Passkey) Account {
	f.t.Helper()
	begun := must(f.BeginAccount(address))
	account, err := f.FinishAccount(f.t.Context(), address, begun.ID, passkey.Create(raw(begun.Options)))
	if err != nil {
		f.t.Fatal(err)
	}
	return account
}

func TestANetworkActivatesOnlySomeWallets(t *testing.T) {
	f := newFixture(t, units.NewMemory()) // the first of "net"
	f.cfg.MaxNewUnits = 3
	// All of them begin before any ends.
	var begun []Ceremony
	for range 6 {
		begun = append(begun, must(f.BeginAccount("net")))
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	done := 0
	for _, c := range begun {
		wg.Go(func() {
			_, err := f.FinishAccount(t.Context(), "net", c.ID, passkeytest.New(walletURL, "wallet.example").Create(raw(c.Options)))
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				done++
				return
			}
			want(t, "over the limit", err, "too_many_wallets")
		})
	}
	wg.Wait()
	if done != 2 {
		t.Errorf("%d more wallets", done)
	}
	_, err := f.BeginAccount("net")
	want(t, "before the passkey", err, "too_many_wallets")
	f.newUnit("another network", passkeytest.New(walletURL, "wallet.example"))
	f.clock = f.clock.Add(newUnit + time.Second)
	f.newUnit("net", passkeytest.New(walletURL, "wallet.example"))
	if _, err := f.Reclaim(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(f.activated) != 1 || len(f.activated["net"]) != 1 {
		t.Errorf("it keeps old addresses: %v", f.activated)
	}
}

func TestTheKeysOfAnUnusedWalletGo(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		unused := f.newUnit("net", passkeytest.New(walletURL, "wallet.example"))
		if _, err := f.CreateKeys(t.Context(), unused.Session, KeysRequest{Count: 4, Nonce: "n"}); err != nil {
			t.Fatal(err)
		}
		mine, err := f.make(3)
		if err != nil {
			t.Fatal(err)
		}
		f.clock = f.clock.Add(unusedKeys - newUnit)
		if n, err := f.Reclaim(t.Context()); n != 0 || err != nil {
			t.Errorf("too early: %d, %v", n, err)
		}
		f.aDayLater() // the person opens this one
		if n, err := f.Reclaim(t.Context()); n != 4 || err != nil || len(f.device.keys) != 3 {
			t.Errorf("%d keys, %v, and %d in the device", n, err, len(f.device.keys))
		}
		want(t, "the wallet in use signs", f.sign(mine.Keys[0].ID), "")
	})
}

// lostAnswer keeps the keys, and says that it failed.
type lostAnswer struct{ units.Store }

func (l lostAnswer) AddKeys(ctx context.Context, unit string, keys []units.Key, limits units.Limits) error {
	return errors.Join(l.Store.AddKeys(ctx, unit, keys, limits), errors.New("connection lost"))
}

func TestALostAnswerLeavesNoKeys(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		store := f.store
		f.Service.store = lostAnswer{store}
		if _, err := f.make(5); err == nil {
			t.Fatal("no error")
		}
		n, err := store.CountKeys(t.Context(), f.account.UnitID, time.Time{})
		if err != nil || n.Unit != 0 || len(f.device.keys) != 0 {
			t.Errorf("%+v, %v, %d in the device", n, err, len(f.device.keys))
		}
	})
}

func TestOnlyTheNewKeysCountAsNew(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		if _, err := f.make(3); err != nil {
			t.Fatal(err)
		}
		f.aDayLater()
		young := f.newUnit("net", passkeytest.New(walletURL, "wallet.example"))
		if _, err := f.CreateKeys(t.Context(), young.Session, KeysRequest{Count: 2, Nonce: "n"}); err != nil {
			t.Fatal(err)
		}
		if n, err := f.store.CountKeys(t.Context(), young.UnitID, f.clock.Add(-newUnit)); err != nil || n != (units.Counts{Unit: 2, All: 5, New: 2, Network: 5}) {
			t.Errorf("%+v, %v", n, err)
		}
	})
}

// The device destroys a part of the keys and the process ends: the next time
// finds the others, and those that the device did not destroy.
func TestReclaimGoesOnAfterAFailure(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		if _, err := f.make(3); err != nil {
			t.Fatal(err)
		}
		f.clock = f.clock.Add(unusedKeys + time.Minute)
		f.device.broken = true
		if n, err := f.Reclaim(t.Context()); n != 0 || err != nil {
			t.Errorf("%d, %v", n, err)
		}
		f.device.broken = false
		store := f.store
		f.Service.store = noDeletes{store}
		if _, err := f.Reclaim(t.Context()); err == nil || len(f.device.keys) != 0 {
			t.Errorf("%v, %d in the device", err, len(f.device.keys))
		}
		f.Service.store = store
		if c, err := store.CountKeys(t.Context(), f.account.UnitID, time.Time{}); err != nil || c.All != 3 {
			t.Errorf("the store forgot keys: %+v, %v", c, err)
		}
		if n, err := f.Reclaim(t.Context()); n != 3 || err != nil {
			t.Errorf("%d, %v", n, err)
		}
		if c, err := store.CountKeys(t.Context(), f.account.UnitID, time.Time{}); err != nil || c.All != 0 {
			t.Errorf("%+v, %v", c, err)
		}
	})
}

// noDeletes is a database that fails when it deletes.
type noDeletes struct{ units.Store }

func (noDeletes) DeleteKeys(context.Context, string, []string) ([]units.Key, error) {
	return nil, errors.New("connection lost")
}

// The keys of one wallet go, and meanwhile the person of the other one comes back.
func TestReclaimLeavesWhoComesBack(t *testing.T) {
	f := newFixture(t, units.NewMemory())
	second := f.newUnit("net", passkeytest.New(walletURL, "wallet.example"))
	for _, a := range []Account{f.account, second} {
		if _, err := f.CreateKeys(t.Context(), a.Session, KeysRequest{Count: 1, Nonce: "n"}); err != nil {
			t.Fatal(err)
		}
	}
	f.clock = f.clock.Add(unusedKeys + time.Minute)
	f.device.leaving = func() {
		f.device.leaving = nil
		for _, id := range []string{f.account.UnitID, second.UnitID} {
			u, _ := f.store.Unit(t.Context(), id)
			_ = f.store.Seen(t.Context(), id, u.Passkey, f.clock)
		}
	}
	if n, err := f.Reclaim(t.Context()); n != 1 || err != nil || len(f.device.keys) != 1 {
		t.Errorf("%d, %v, %d in the device", n, err, len(f.device.keys))
	}
}

// The person logs in while the keys of their wallet go: the others stay.
func TestALoginStopsTheReclaim(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		if _, err := f.make(5); err != nil {
			t.Fatal(err)
		}
		f.clock = f.clock.Add(unusedKeys + time.Minute)
		begun := must(f.BeginLogin())
		answer := f.passkey.Get(raw(begun.Options))
		in := make(chan error, 1)
		f.device.leaving = func() {
			f.device.leaving = nil
			go func() {
				_, err := f.FinishLogin(context.Background(), begun.ID, answer, f.account.UnitID)
				in <- err
			}()
			select {
			case <-in:
				t.Error("the login did not wait for the key")
			case <-time.After(50 * time.Millisecond):
			}
		}
		n, err := f.Reclaim(t.Context())
		if failed := <-in; err != nil || failed != nil {
			t.Fatal(err, failed)
		}
		again, err := f.Reclaim(t.Context())
		c, _ := f.store.CountKeys(t.Context(), f.account.UnitID, time.Time{})
		if n < 1 || again != 0 || err != nil || c.Unit != 5-n || len(f.device.keys) != 5-n {
			t.Errorf("%d and %d destroyed, %v, %d in the store, %d in the device", n, again, err, c.Unit, len(f.device.keys))
		}
	})
}

func TestWhichLimitItSays(t *testing.T) {
	f := newFixture(t, units.NewMemory())
	f.cfg.MaxNetworkKeys = maxNewUnitKeys
	for _, n := range []int{maxBatch, maxNewUnitKeys - maxBatch} {
		if _, err := f.make(n); err != nil {
			t.Fatal(err)
		}
	}
	_, err := f.make(1)
	want(t, "a new wallet, and tomorrow there is no room either", err, "too_many_keys_network")
	f.cfg.MaxNetworkKeys = maxUnitKeys
	f.aDayLater()
	for range 2 {
		if _, err := f.make(maxBatch); err != nil {
			t.Fatal(err)
		}
	}
	_, err = f.make(maxBatch)
	want(t, "a wallet with keys of its own to delete", err, "too_many_keys")
}

func TestARevokedUnitHasNoNetwork(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		if err := f.Revoke(t.Context(), f.account.UnitID, ReasonOperator); err != nil {
			t.Fatal(err)
		}
		if u, err := f.store.Unit(t.Context(), f.account.UnitID); err != nil || len(u.Network) != 0 {
			t.Errorf("%x, %v", u.Network, err)
		}
	})
}

func TestAKeyThatTheDeviceDoesNotHave(t *testing.T) {
	f := newFixture(t, units.NewMemory())
	keys, err := f.make(1)
	if err != nil {
		t.Fatal(err)
	}
	clear(f.device.keys)
	want(t, "signature", f.sign(keys.Keys[0].ID), "key_unknown")
}

// Many days, many wallets: one network does not take the room of the others.
func TestTheKeysOfANetworkHaveALimit(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		f.cfg.MaxKeys, f.cfg.MaxNewUnits, f.cfg.MaxNetworkKeys = 3000, 5, 300
		type wallet struct {
			passkey *passkeytest.Passkey
			unit    string
		}
		var wallets []wallet
		total := 0
		for range 6 {
			f.clock = f.clock.Add(newUnit + time.Minute)
			for range 5 {
				passkey := passkeytest.New(walletURL, "wallet.example")
				wallets = append(wallets, wallet{passkey, f.newUnit("greedy", passkey).UnitID})
			}
			for _, w := range wallets {
				begun := must(f.BeginLogin())
				account, err := f.FinishLogin(t.Context(), begun.ID, w.passkey.Get(raw(begun.Options)), w.unit)
				if err != nil {
					t.Fatal(err)
				}
				for {
					keys, err := f.CreateKeys(t.Context(), account.Session, KeysRequest{Count: 20, Nonce: "n"})
					if total += len(keys.Keys); err != nil {
						break
					}
				}
			}
		}
		if total != 300 {
			t.Errorf("one network has %d keys", total)
		}
		f.clock = f.clock.Add(newUnit + time.Minute)
		young := f.newUnit("greedy", passkeytest.New(walletURL, "wallet.example"))
		_, err := f.CreateKeys(t.Context(), young.Session, KeysRequest{Count: 1, Nonce: "n"})
		want(t, "one more", err, "too_many_keys_network")
		other := f.newUnit("another", passkeytest.New(walletURL, "wallet.example"))
		_, err = f.CreateKeys(t.Context(), other.Session, KeysRequest{Count: 1, Nonce: "n"})
		want(t, "another network", err, "")
		c, err := f.store.CountKeys(t.Context(), young.UnitID, f.clock)
		if err != nil || c.Network != 300 || c.All != 301 {
			t.Errorf("%+v, %v", c, err)
		}
		if err := f.store.AddKeys(t.Context(), young.UnitID, []units.Key{{ID: random(8), UnitID: young.UnitID, Sealed: []byte("x")}},
			units.Limits{Unit: 99, All: 9999, Network: 300}); !errors.Is(err, units.ErrFull) {
			t.Errorf("the store: %v", err)
		}
	})
}

func TestTheLimitOfANetworkHoldsAtTheSameTime(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		f.cfg.MaxNetworkKeys = 40
		if got := f.parallel(f.newUnits(6), 5); got > 40 || got < 20 || f.device.most > 40 {
			t.Errorf("%d keys, and the device had %d", got, f.device.most)
		}
	})
}

// Units of before the codes of the networks are not one network.
func TestAUnitWithoutNetwork(t *testing.T) {
	eachStore(t, func(t *testing.T, f *fixture) {
		for i := range 2 {
			u := units.Unit{ID: random(8), Handle: []byte(random(8)), CodeHash: []byte(random(8)), CreatedAt: f.clock, LastSeen: f.clock}
			if err := f.store.CreateUnit(t.Context(), u); err != nil {
				t.Fatal(err)
			}
			if err := f.store.AddKeys(t.Context(), u.ID, []units.Key{{ID: random(8), UnitID: u.ID, Sealed: []byte("x")}}, units.Limits{Unit: 9, All: 9, Network: 1}); err != nil {
				t.Errorf("%d: %v", i, err)
			}
		}
	})
}

func TestTheCodeOfANetwork(t *testing.T) {
	f := newFixture(t, units.NewMemory())
	code := func(secret, address string) string {
		cfg := f.cfg
		cfg.Secret = secret
		s, err := NewService(cfg, f.key, f.store, f.device)
		if err != nil {
			t.Fatal(err)
		}
		return string(s.network(address))
	}
	first, restarted := code("a", "x"), code("a", "x")
	if first != restarted {
		t.Error("a restart changes the codes")
	}
	// Without a secret, each process has its own.
	local, another := code("", "x"), code("", "x")
	if first == code("a", "y") || first == code("b", "x") || local == another {
		t.Error("two codes are the same")
	}
	if u, err := f.store.Unit(t.Context(), f.account.UnitID); err != nil || string(u.Network) != string(f.network("net")) {
		t.Errorf("%x, %v", u.Network, err)
	}
}
